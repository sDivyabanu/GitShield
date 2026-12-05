//! Minimal, defensive GitHub REST API client.
//!
//! * Pagination follows `Link: rel="next"` only on the configured API host.
//! * Primary and secondary rate limits are honored (short waits are slept,
//!   long waits become [`GhError::RateLimited`]).
//! * Idempotent requests are retried on transient failures with backoff.
//! * Archive downloads follow redirects manually and only to GitHub hosts;
//!   the token is never forwarded to the redirect target.

use crate::auth::Credentials;
use serde_json::Value;
use std::io::Read;
use std::time::Duration;

pub const DEFAULT_API_URL: &str = "https://api.github.com";
const API_VERSION: &str = "2022-11-28";
/// Longest rate-limit wait GitShield sleeps through before giving up.
const MAX_RATE_WAIT_SECS: u64 = 60;

#[derive(Debug, thiserror::Error)]
pub enum GhError {
    #[error(
        "GitHub rejected the credentials (HTTP 401). Run `gh auth login` again or check the token"
    )]
    Unauthorized,
    #[error("access denied by GitHub (HTTP 403) for {path}: {message}")]
    Forbidden { path: String, message: String },
    #[error("not found on GitHub (HTTP 404): {0}")]
    NotFound(String),
    #[error("GitHub rate limit reached; it resets in about {reset_in_secs} seconds")]
    RateLimited { reset_in_secs: u64 },
    #[error("GitHub API error (HTTP {status}) for {path}: {message}")]
    Api {
        status: u16,
        path: String,
        message: String,
    },
    #[error("network error talking to GitHub: {0}")]
    Network(String),
    #[error("unexpected response from GitHub: {0}")]
    Decode(String),
    #[error("download refused: {0}")]
    Download(String),
}

impl GhError {
    pub fn is_not_found(&self) -> bool {
        matches!(self, GhError::NotFound(_))
    }
    /// True for 403/404 answers, which usually mean "this token cannot see it".
    pub fn is_access_problem(&self) -> bool {
        matches!(self, GhError::NotFound(_) | GhError::Forbidden { .. })
    }
}

pub struct GitHub {
    agent: ureq::Agent,
    download_agent: ureq::Agent,
    base: String,
    creds: Credentials,
    sleep: fn(Duration),
}

impl std::fmt::Debug for GitHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GitHub")
            .field("base", &self.base)
            .field("source", &self.creds.source)
            .finish()
    }
}

/// Parsed scopes of a classic OAuth/PAT token (empty for fine-grained tokens
/// and GitHub App tokens, which do not report scopes).
#[derive(Debug, Clone, Default)]
pub struct WhoAmI {
    pub login: String,
    pub account_type: String,
    pub scopes: Option<Vec<String>>,
    pub two_factor: Option<bool>,
}

fn user_agent() -> &'static str {
    concat!("gitshield/", env!("CARGO_PKG_VERSION"))
}

impl GitHub {
    pub fn new(creds: Credentials, api_url: Option<&str>) -> Self {
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(15))
            .timeout(Duration::from_secs(120))
            .user_agent(user_agent())
            .redirects(0)
            .build();
        let download_agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(15))
            .timeout(Duration::from_secs(600))
            .user_agent(user_agent())
            .redirects(0)
            .build();
        GitHub {
            agent,
            download_agent,
            base: api_url
                .unwrap_or(DEFAULT_API_URL)
                .trim_end_matches('/')
                .to_string(),
            creds,
            sleep: std::thread::sleep,
        }
    }

    #[cfg(test)]
    pub(crate) fn without_sleep(mut self) -> Self {
        self.sleep = |_| {};
        self
    }

    pub fn credentials_source(&self) -> &'static str {
        self.creds.source.describe()
    }

    fn url(&self, path: &str) -> String {
        if path.starts_with("https://") || path.starts_with("http://") {
            path.to_string()
        } else {
            format!("{}{}", self.base, path)
        }
    }

    fn request(&self, method: &str, url: &str) -> ureq::Request {
        self.agent
            .request(method, url)
            .set("Accept", "application/vnd.github+json")
            .set("X-GitHub-Api-Version", API_VERSION)
            .set(
                "Authorization",
                &format!("Bearer {}", self.creds.token.expose()),
            )
    }

    /// Execute a request with retries and rate-limit handling.
    fn send(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Result<ureq::Response, GhError> {
        let mut url = self.url(path);
        let mut redirects = 0;
        let idempotent = matches!(method, "GET" | "PUT" | "DELETE" | "HEAD");
        let mut attempt = 0u32;
        loop {
            attempt += 1;
            let req = self.request(method, &url);
            let res = match body {
                Some(b) => req.send_json(b.clone()),
                None => req.call(),
            };
            match res {
                // Renamed/transferred repositories answer 301/307 with a new API URL.
                Ok(r) if (300..400).contains(&r.status()) => {
                    let loc = r.header("location").unwrap_or_default().to_string();
                    if redirects < 3 && loc.starts_with(&self.base) {
                        redirects += 1;
                        attempt -= 1;
                        url = loc;
                        continue;
                    }
                    return Err(GhError::Api {
                        status: r.status(),
                        path: path.to_string(),
                        message: "unexpected redirect".into(),
                    });
                }
                Ok(r) => return Ok(r),
                Err(ureq::Error::Status(code, resp)) => {
                    if let Some(wait) = rate_limit_wait(code, &resp) {
                        if wait <= MAX_RATE_WAIT_SECS && attempt <= 3 {
                            (self.sleep)(Duration::from_secs(wait.max(1)));
                            continue;
                        }
                        return Err(GhError::RateLimited {
                            reset_in_secs: wait,
                        });
                    }
                    if code >= 500 && idempotent && attempt <= 3 {
                        (self.sleep)(Duration::from_millis(500 * (1 << attempt)));
                        continue;
                    }
                    return Err(status_error(code, path, resp));
                }
                Err(ureq::Error::Transport(t)) => {
                    if idempotent && attempt <= 3 {
                        (self.sleep)(Duration::from_millis(500 * (1 << attempt)));
                        continue;
                    }
                    return Err(GhError::Network(t.to_string()));
                }
            }
        }
    }

    pub fn get(&self, path: &str) -> Result<Value, GhError> {
        let r = self.send("GET", path, None)?;
        decode(r)
    }

    /// GET that maps 404 to `None`.
    pub fn get_optional(&self, path: &str) -> Result<Option<Value>, GhError> {
        match self.get(path) {
            Ok(v) => Ok(Some(v)),
            Err(GhError::NotFound(_)) => Ok(None),
            Err(e) => Err(e),
        }
    }

    pub fn post(&self, path: &str, body: &Value) -> Result<Value, GhError> {
        decode(self.send("POST", path, Some(body))?)
    }

    pub fn put(&self, path: &str, body: &Value) -> Result<Value, GhError> {
        decode(self.send("PUT", path, Some(body))?)
    }

    pub fn patch(&self, path: &str, body: &Value) -> Result<Value, GhError> {
        decode(self.send("PATCH", path, Some(body))?)
    }

    /// Fetch every page of a list endpoint, up to `max_items`. Returns the
    /// items and whether the list was truncated by the limit.
    pub fn paginate(&self, path: &str, max_items: usize) -> Result<(Vec<Value>, bool), GhError> {
        let sep = if path.contains('?') { '&' } else { '?' };
        let mut next = Some(format!("{path}{sep}per_page=100"));
        let mut items = Vec::new();
        while let Some(p) = next.take() {
            let r = self.send("GET", &p, None)?;
            let link = r.header("link").map(str::to_string);
            let v = decode(r)?;
            let page = match v {
                Value::Array(a) => a,
                // Some list endpoints wrap results (e.g. {"total_count":..,"workflows":[..]}).
                Value::Object(mut o) => o
                    .iter_mut()
                    .find(|(_, v)| v.is_array())
                    .map(|(_, v)| std::mem::take(v))
                    .and_then(|v| match v {
                        Value::Array(a) => Some(a),
                        _ => None,
                    })
                    .unwrap_or_default(),
                _ => return Err(GhError::Decode(format!("{path}: expected a list"))),
            };
            for item in page {
                if items.len() >= max_items {
                    return Ok((items, true));
                }
                items.push(item);
            }
            next = link
                .as_deref()
                .and_then(next_link)
                .filter(|u| u.starts_with(&self.base));
        }
        Ok((items, false))
    }

    /// Identity and token metadata for the authenticated user.
    pub fn whoami(&self) -> Result<WhoAmI, GhError> {
        let r = self.send("GET", "/user", None)?;
        let scopes = r.header("x-oauth-scopes").map(|s| {
            s.split(',')
                .map(|x| x.trim().to_string())
                .filter(|x| !x.is_empty())
                .collect()
        });
        let v = decode(r)?;
        Ok(WhoAmI {
            login: v["login"]
                .as_str()
                .ok_or_else(|| GhError::Decode("/user has no login".into()))?
                .to_string(),
            account_type: v["type"].as_str().unwrap_or("User").to_string(),
            scopes,
            two_factor: v["two_factor_authentication"].as_bool(),
        })
    }

    /// Download a binary (repository tarball). Redirects are followed only to
    /// HTTPS GitHub hosts (or the configured API host in tests) and without
    /// the token.
    pub fn download(&self, path: &str, max_bytes: u64) -> Result<Vec<u8>, GhError> {
        let first = match self.request("GET", &self.url(path)).call() {
            Ok(r) => r,
            Err(ureq::Error::Status(code, r)) => return Err(status_error(code, path, r)),
            Err(ureq::Error::Transport(t)) => return Err(GhError::Network(t.to_string())),
        };
        // With redirects disabled, ureq returns 3xx responses as `Ok`.
        let resp = if (300..400).contains(&first.status()) {
            let location = first
                .header("location")
                .ok_or_else(|| GhError::Download("redirect without Location".into()))?
                .to_string();
            if !self.allowed_redirect(&location) {
                return Err(GhError::Download(format!(
                    "redirect to an unexpected host was refused: {}",
                    host_of(&location).unwrap_or("?")
                )));
            }
            let r = self
                .download_agent
                .get(&location)
                .call()
                .map_err(|e| match e {
                    ureq::Error::Status(c, r) => status_error(c, path, r),
                    ureq::Error::Transport(t) => GhError::Network(t.to_string()),
                })?;
            if (300..400).contains(&r.status()) {
                return Err(GhError::Download("too many redirects".into()));
            }
            r
        } else {
            first
        };
        let mut buf = Vec::new();
        resp.into_reader()
            .take(max_bytes + 1)
            .read_to_end(&mut buf)
            .map_err(|e| GhError::Network(e.to_string()))?;
        if buf.len() as u64 > max_bytes {
            return Err(GhError::Download(format!(
                "archive is larger than the {} MiB limit",
                max_bytes / (1024 * 1024)
            )));
        }
        Ok(buf)
    }

    fn allowed_redirect(&self, url: &str) -> bool {
        if url.starts_with(&self.base) {
            return true;
        }
        if !url.starts_with("https://") {
            return false;
        }
        match host_of(url) {
            Some(h) => {
                let h = h.to_ascii_lowercase();
                h == "codeload.github.com"
                    || h == "github.com"
                    || h.ends_with(".githubusercontent.com")
            }
            None => false,
        }
    }
}

fn host_of(url: &str) -> Option<&str> {
    let rest = url.split_once("://")?.1;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    if authority.contains('@') {
        return None;
    }
    Some(authority.split(':').next().unwrap_or(authority))
}

fn decode(r: ureq::Response) -> Result<Value, GhError> {
    if r.status() == 204 {
        return Ok(Value::Null);
    }
    let mut text = String::new();
    r.into_reader()
        .take(64 * 1024 * 1024)
        .read_to_string(&mut text)
        .map_err(|e| GhError::Network(e.to_string()))?;
    if text.trim().is_empty() {
        return Ok(Value::Null);
    }
    serde_json::from_str(&text).map_err(|e| GhError::Decode(e.to_string()))
}

fn rate_limit_wait(code: u16, resp: &ureq::Response) -> Option<u64> {
    if code != 403 && code != 429 {
        return None;
    }
    if let Some(secs) = resp
        .header("retry-after")
        .and_then(|v| v.trim().parse::<u64>().ok())
    {
        return Some(secs);
    }
    if resp.header("x-ratelimit-remaining") == Some("0") {
        let reset = resp
            .header("x-ratelimit-reset")
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(0);
        let now = chrono::Utc::now().timestamp();
        return Some((reset - now).max(1) as u64);
    }
    None
}

fn status_error(code: u16, path: &str, resp: ureq::Response) -> GhError {
    let message = resp
        .into_json::<Value>()
        .ok()
        .and_then(|v| v["message"].as_str().map(str::to_string))
        .unwrap_or_default();
    let message = gitshield_core::redact::scrub_text(&message);
    match code {
        401 => GhError::Unauthorized,
        403 => GhError::Forbidden {
            path: path.to_string(),
            message,
        },
        404 => GhError::NotFound(path.to_string()),
        _ => GhError::Api {
            status: code,
            path: path.to_string(),
            message,
        },
    }
}

/// Extract the `rel="next"` URL from a `Link` header.
pub fn next_link(header: &str) -> Option<String> {
    header.split(',').find_map(|part| {
        let mut pieces = part.split(';');
        let url = pieces.next()?.trim();
        let is_next = pieces.any(|p| p.trim() == "rel=\"next\"");
        (is_next && url.starts_with('<') && url.ends_with('>'))
            .then(|| url[1..url.len() - 1].to_string())
    })
}

/// Validate `owner/repo` (GitHub's allowed characters only).
pub fn parse_repo_slug(s: &str) -> Result<(String, String), String> {
    let s = s.trim().trim_end_matches(".git");
    let s = s
        .strip_prefix("https://github.com/")
        .unwrap_or(s)
        .trim_end_matches('/');
    let (owner, repo) = s
        .split_once('/')
        .ok_or_else(|| format!("'{s}' is not in owner/repo form"))?;
    let ok_owner = !owner.is_empty()
        && owner.len() <= 39
        && owner.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        && !owner.starts_with('-');
    let ok_repo = !repo.is_empty()
        && repo.len() <= 100
        && repo != "."
        && repo != ".."
        && repo
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    if ok_owner && ok_repo {
        Ok((owner.to_string(), repo.to_string()))
    } else {
        Err(format!("'{s}' is not a valid GitHub owner/repo name"))
    }
}

/// Percent-encode a path segment (branch names, file paths).
pub fn encode_segment(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Percent-encode a file path, keeping `/` separators.
pub fn encode_path(p: &str) -> String {
    p.split('/')
        .map(encode_segment)
        .collect::<Vec<_>>()
        .join("/")
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::auth::{Token, TokenSource};

    pub fn client(server: &mockito::Server) -> GitHub {
        let creds = Credentials {
            token: Token::new("test-token-value").unwrap(),
            source: TokenSource::GitShieldEnv,
        };
        GitHub::new(creds, Some(&server.url())).without_sleep()
    }

    #[test]
    fn link_header_parsing() {
        let h = r#"<https://api.github.com/x?page=2>; rel="next", <https://api.github.com/x?page=5>; rel="last""#;
        assert_eq!(next_link(h).unwrap(), "https://api.github.com/x?page=2");
        assert!(next_link(r#"<https://a/x?page=1>; rel="prev""#).is_none());
    }

    #[test]
    fn repo_slug_validation() {
        assert_eq!(
            parse_repo_slug("octo-org/my.repo_1").unwrap(),
            ("octo-org".into(), "my.repo_1".into())
        );
        assert!(parse_repo_slug("https://github.com/a/b.git").is_ok());
        for bad in [
            "noslash", "a/b/c", "../x", "a/..", "a b/c", "-a/b", "a/b;rm",
        ] {
            assert!(parse_repo_slug(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn encoding() {
        assert_eq!(encode_segment("feat/x y"), "feat%2Fx%20y");
        assert_eq!(
            encode_path(".github/workflows/a b.yml"),
            ".github/workflows/a%20b.yml"
        );
    }

    #[test]
    fn redirect_policy() {
        let s = mockito::Server::new();
        let gh = client(&s);
        assert!(gh.allowed_redirect("https://codeload.github.com/o/r/tar.gz/main"));
        assert!(!gh.allowed_redirect("http://codeload.github.com/o/r"));
        assert!(!gh.allowed_redirect("https://evil.example/o/r"));
        assert!(!gh.allowed_redirect("https://codeload.github.com@evil.example/"));
        assert!(!gh.allowed_redirect("https://github.com.evil.example/"));
    }

    #[test]
    fn pagination_and_auth_header() {
        let mut s = mockito::Server::new();
        let base = s.url();
        let p1 = s
            .mock("GET", "/user/repos?per_page=100")
            .match_header("authorization", "Bearer test-token-value")
            .match_header("x-github-api-version", API_VERSION)
            .with_header(
                "link",
                &format!("<{base}/user/repos?per_page=100&page=2>; rel=\"next\""),
            )
            .with_body(r#"[{"id":1},{"id":2}]"#)
            .create();
        let p2 = s
            .mock("GET", "/user/repos?per_page=100&page=2")
            .with_body(r#"[{"id":3}]"#)
            .expect(2)
            .create();
        let gh = client(&s);
        let (items, truncated) = gh.paginate("/user/repos", 100).unwrap();
        assert_eq!(items.len(), 3);
        assert!(!truncated);
        let (items, truncated) = gh.paginate("/user/repos", 2).unwrap();
        assert_eq!(items.len(), 2);
        assert!(truncated);
        p1.expect_at_least(1).assert();
        p2.assert();
    }

    #[test]
    fn pagination_refuses_foreign_next_links() {
        let mut s = mockito::Server::new();
        s.mock("GET", "/x?per_page=100")
            .with_header("link", "<https://evil.example/x?page=2>; rel=\"next\"")
            .with_body("[1]")
            .create();
        let (items, _) = client(&s).paginate("/x", 10).unwrap();
        assert_eq!(items.len(), 1);
    }

    #[test]
    fn status_mapping_and_retries() {
        let mut s = mockito::Server::new();
        s.mock("GET", "/a").with_status(401).create();
        s.mock("GET", "/b").with_status(404).create();
        s.mock("GET", "/c")
            .with_status(403)
            .with_body(r#"{"message":"Resource not accessible by integration"}"#)
            .create();
        let flaky = s.mock("GET", "/d").with_status(502).expect(4).create();
        s.mock("GET", "/e")
            .with_status(403)
            .with_header("x-ratelimit-remaining", "0")
            .with_header("x-ratelimit-reset", "99999999999")
            .create();
        let gh = client(&s);
        assert!(matches!(gh.get("/a"), Err(GhError::Unauthorized)));
        assert!(gh.get_optional("/b").unwrap().is_none());
        match gh.get("/c") {
            Err(GhError::Forbidden { message, .. }) => assert!(message.contains("not accessible")),
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            gh.get("/d"),
            Err(GhError::Api { status: 502, .. })
        ));
        flaky.assert();
        assert!(matches!(gh.get("/e"), Err(GhError::RateLimited { .. })));
    }

    #[test]
    fn post_is_not_retried() {
        let mut s = mockito::Server::new();
        let m = s.mock("POST", "/p").with_status(500).expect(1).create();
        assert!(client(&s).post("/p", &serde_json::json!({})).is_err());
        m.assert();
    }

    #[test]
    fn whoami_reads_scopes() {
        let mut s = mockito::Server::new();
        s.mock("GET", "/user")
            .with_header("x-oauth-scopes", "repo, read:org")
            .with_body(r#"{"login":"octo","type":"User","two_factor_authentication":true}"#)
            .create();
        let w = client(&s).whoami().unwrap();
        assert_eq!(w.login, "octo");
        assert_eq!(w.scopes.unwrap(), vec!["repo", "read:org"]);
        assert_eq!(w.two_factor, Some(true));
    }

    #[test]
    fn download_limits_and_redirects() {
        let mut s = mockito::Server::new();
        let base = s.url();
        s.mock("GET", "/tar")
            .with_status(302)
            .with_header("location", &format!("{base}/blob"))
            .create();
        s.mock("GET", "/blob")
            .match_header("authorization", mockito::Matcher::Missing)
            .with_body(vec![7u8; 100])
            .create();
        s.mock("GET", "/evil")
            .with_status(302)
            .with_header("location", "https://evil.example/x")
            .create();
        let gh = client(&s);
        assert_eq!(gh.download("/tar", 1000).unwrap().len(), 100);
        assert!(matches!(gh.download("/tar", 10), Err(GhError::Download(_))));
        assert!(matches!(
            gh.download("/evil", 1000),
            Err(GhError::Download(_))
        ));
    }
}
