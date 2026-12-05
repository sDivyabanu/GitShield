//! GitHub credential resolution.
//!
//! Tokens are never accepted as command-line arguments (they would end up in
//! shell history and process listings) and never written to disk by
//! GitShield. They are read, in order, from:
//!
//! 1. `GITSHIELD_GITHUB_TOKEN`
//! 2. `GH_TOKEN`
//! 3. `GITHUB_TOKEN` (set automatically inside GitHub Actions)
//! 4. the GitHub CLI credential store, via `gh auth token`

use std::fmt;
use std::process::{Command, Stdio};

/// A credential that cannot be printed by accident.
#[derive(Clone)]
pub struct Token(String);

impl Token {
    pub fn new(value: impl Into<String>) -> Option<Token> {
        let v = value.into().trim().to_string();
        let valid = !v.is_empty() && v.len() <= 1024 && v.chars().all(|c| c.is_ascii_graphic());
        valid.then_some(Token(v))
    }

    /// The raw value, for building the `Authorization` header only.
    pub(crate) fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Token(<redacted>)")
    }
}

/// Where a token came from. Shown in reports; never the value itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenSource {
    GitShieldEnv,
    GhTokenEnv,
    GithubTokenEnv,
    GhCli,
}

impl TokenSource {
    pub fn describe(self) -> &'static str {
        match self {
            TokenSource::GitShieldEnv => "GITSHIELD_GITHUB_TOKEN environment variable",
            TokenSource::GhTokenEnv => "GH_TOKEN environment variable",
            TokenSource::GithubTokenEnv => "GITHUB_TOKEN environment variable",
            TokenSource::GhCli => "GitHub CLI (gh auth token)",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Credentials {
    pub token: Token,
    pub source: TokenSource,
}

#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error(
        "no GitHub credentials found. Run `gh auth login` (recommended), or set the \
         GITSHIELD_GITHUB_TOKEN environment variable to a fine-grained token"
    )]
    Missing,
}

/// Resolve credentials from the environment, then the GitHub CLI.
pub fn resolve_credentials() -> Result<Credentials, AuthError> {
    resolve_with(|k| std::env::var(k).ok(), gh_cli_token)
}

pub(crate) fn resolve_with(
    env: impl Fn(&str) -> Option<String>,
    gh: impl Fn() -> Option<String>,
) -> Result<Credentials, AuthError> {
    for (var, source) in [
        ("GITSHIELD_GITHUB_TOKEN", TokenSource::GitShieldEnv),
        ("GH_TOKEN", TokenSource::GhTokenEnv),
        ("GITHUB_TOKEN", TokenSource::GithubTokenEnv),
    ] {
        if let Some(token) = env(var).and_then(Token::new) {
            return Ok(Credentials { token, source });
        }
    }
    gh().and_then(Token::new)
        .map(|token| Credentials {
            token,
            source: TokenSource::GhCli,
        })
        .ok_or(AuthError::Missing)
}

fn gh_cli_token() -> Option<String> {
    let gh = gitshield_engine::external::find_executable("gh")?;
    let out = Command::new(gh)
        .args(["auth", "token", "--hostname", "github.com"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8(out.stdout).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_debug_never_reveals_value() {
        let t = Token::new(format!("{}{}", "ghp_", "a".repeat(36))).unwrap();
        assert_eq!(format!("{t:?}"), "Token(<redacted>)");
        assert!(!format!(
            "{:?}",
            Credentials {
                token: t,
                source: TokenSource::GhCli
            }
        )
        .contains("aaaa"));
    }

    #[test]
    fn invalid_tokens_rejected() {
        assert!(Token::new("").is_none());
        assert!(Token::new("  ").is_none());
        assert!(Token::new("has space").is_none());
        assert!(Token::new("line\nbreak").is_none());
    }

    #[test]
    fn resolution_order() {
        let env = |k: &str| match k {
            "GH_TOKEN" => Some("from-gh-token".to_string()),
            "GITHUB_TOKEN" => Some("from-github-token".to_string()),
            _ => None,
        };
        let c = resolve_with(env, || Some("from-cli".into())).unwrap();
        assert_eq!(c.source, TokenSource::GhTokenEnv);
        assert_eq!(c.token.expose(), "from-gh-token");
        let c = resolve_with(|_| None, || Some("from-cli\n".into())).unwrap();
        assert_eq!(c.source, TokenSource::GhCli);
        assert_eq!(c.token.expose(), "from-cli");
        assert!(resolve_with(|_| Some(String::new()), || None).is_err());
    }
}
