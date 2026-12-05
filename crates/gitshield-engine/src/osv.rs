//! OSV.dev vulnerability lookups.
//!
//! Data sent: only `(ecosystem, package name, version)` triples taken from
//! lockfiles. No file contents, paths, repository names or credentials are
//! ever transmitted. Lookups are opt-in for local scans (`--osv`) and can be
//! disabled everywhere with `--offline`.

use crate::deps::PackageRef;
use crate::Target;
use gitshield_core::{
    Category, Cleanup, Confidence, DetectionMethod, Finding, Resource, ResourceKind, Severity,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

pub const DEFAULT_OSV_URL: &str = "https://api.osv.dev";
const BATCH: usize = 500;
/// Upper bound on advisory detail requests per scan.
const MAX_DETAILS: usize = 300;

#[derive(Debug, thiserror::Error)]
pub enum OsvError {
    #[error("OSV request failed: {0}")]
    Http(String),
    #[error("OSV returned an unexpected response: {0}")]
    Decode(String),
}

pub struct OsvClient {
    base: String,
    agent: ureq::Agent,
}

#[derive(Debug, Deserialize)]
struct BatchResponse {
    results: Vec<BatchResult>,
}

#[derive(Debug, Deserialize)]
struct BatchResult {
    #[serde(default)]
    vulns: Vec<VulnId>,
}

#[derive(Debug, Deserialize)]
struct VulnId {
    id: String,
}

impl OsvClient {
    pub fn new(base: Option<&str>) -> Self {
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(15))
            .timeout(Duration::from_secs(60))
            .user_agent(concat!("gitshield/", env!("CARGO_PKG_VERSION")))
            .build();
        OsvClient {
            base: base
                .unwrap_or(DEFAULT_OSV_URL)
                .trim_end_matches('/')
                .to_string(),
            agent,
        }
    }

    fn post(&self, path: &str, body: &Value) -> Result<Value, OsvError> {
        let url = format!("{}{}", self.base, path);
        let mut last = String::new();
        for attempt in 0..3 {
            match self.agent.post(&url).send_json(body.clone()) {
                Ok(r) => return r.into_json().map_err(|e| OsvError::Decode(e.to_string())),
                Err(ureq::Error::Status(code, _)) if code >= 500 || code == 429 => {
                    last = format!("HTTP {code}");
                }
                Err(ureq::Error::Status(code, _)) => {
                    return Err(OsvError::Http(format!("HTTP {code}")))
                }
                Err(e) => last = e.to_string(),
            }
            std::thread::sleep(Duration::from_millis(250 * (1 << attempt)));
        }
        Err(OsvError::Http(last))
    }

    fn get(&self, path: &str) -> Result<Value, OsvError> {
        let url = format!("{}{}", self.base, path);
        match self.agent.get(&url).call() {
            Ok(r) => r.into_json().map_err(|e| OsvError::Decode(e.to_string())),
            Err(ureq::Error::Status(code, _)) => Err(OsvError::Http(format!("HTTP {code}"))),
            Err(e) => Err(OsvError::Http(e.to_string())),
        }
    }

    /// Return the advisory ids affecting each package.
    pub fn query(&self, packages: &[PackageRef]) -> Result<BTreeMap<usize, Vec<String>>, OsvError> {
        let mut out = BTreeMap::new();
        for (chunk_index, chunk) in packages.chunks(BATCH).enumerate() {
            let queries: Vec<Value> = chunk
                .iter()
                .map(|p| json!({"package": {"name": p.name, "ecosystem": p.ecosystem}, "version": p.version}))
                .collect();
            let resp = self.post("/v1/querybatch", &json!({ "queries": queries }))?;
            let parsed: BatchResponse =
                serde_json::from_value(resp).map_err(|e| OsvError::Decode(e.to_string()))?;
            if parsed.results.len() != chunk.len() {
                return Err(OsvError::Decode(
                    "result count does not match query count".into(),
                ));
            }
            for (i, r) in parsed.results.into_iter().enumerate() {
                if !r.vulns.is_empty() {
                    out.insert(
                        chunk_index * BATCH + i,
                        r.vulns.into_iter().map(|v| v.id).collect(),
                    );
                }
            }
        }
        Ok(out)
    }

    /// Look up packages and convert advisories into findings.
    pub fn findings(
        &self,
        packages: &[PackageRef],
        target: &Target,
    ) -> Result<Vec<Finding>, OsvError> {
        let hits = self.query(packages)?;
        let ids: BTreeSet<String> = hits.values().flatten().cloned().collect();
        let mut details: BTreeMap<String, Value> = BTreeMap::new();
        for id in ids.iter().take(MAX_DETAILS) {
            if !id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
            {
                continue;
            }
            if let Ok(v) = self.get(&format!("/v1/vulns/{id}")) {
                details.insert(id.clone(), v);
            }
        }
        let mut out = Vec::new();
        for (idx, vuln_ids) in hits {
            let pkg = &packages[idx];
            for id in vuln_ids {
                out.push(advisory_finding(pkg, &id, details.get(&id), target));
            }
        }
        Ok(out)
    }
}

fn severity_of(detail: Option<&Value>) -> Severity {
    let label = detail
        .and_then(|d| d.get("database_specific"))
        .and_then(|d| d.get("severity"))
        .and_then(|s| s.as_str())
        .unwrap_or("");
    Severity::parse(label).unwrap_or(Severity::Medium)
}

/// RustSec (and some other databases) publish *informational* advisories, such
/// as "unmaintained" or "unsound" notices, that are not vulnerabilities. The
/// kind is stored in `affected[].database_specific.informational`.
fn informational_kind(detail: Option<&Value>) -> Option<String> {
    detail?.get("affected")?.as_array()?.iter().find_map(|a| {
        a.pointer("/database_specific/informational")
            .and_then(|i| i.as_str())
            .filter(|s| !s.trim().is_empty())
            .map(|s| s.trim().to_ascii_lowercase())
    })
}

fn fixed_versions(detail: Option<&Value>, pkg: &PackageRef) -> Vec<String> {
    let mut out = Vec::new();
    let Some(affected) = detail
        .and_then(|d| d.get("affected"))
        .and_then(|a| a.as_array())
    else {
        return out;
    };
    for a in affected {
        let name = a
            .pointer("/package/name")
            .and_then(|n| n.as_str())
            .unwrap_or("");
        if !name.eq_ignore_ascii_case(&pkg.name) {
            continue;
        }
        for r in a
            .get("ranges")
            .and_then(|r| r.as_array())
            .into_iter()
            .flatten()
        {
            for e in r
                .get("events")
                .and_then(|e| e.as_array())
                .into_iter()
                .flatten()
            {
                if let Some(f) = e.get("fixed").and_then(|f| f.as_str()) {
                    out.push(f.to_string());
                }
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

fn advisory_finding(
    pkg: &PackageRef,
    id: &str,
    detail: Option<&Value>,
    target: &Target,
) -> Finding {
    let summary = detail
        .and_then(|d| d.get("summary"))
        .and_then(|s| s.as_str())
        .unwrap_or("No summary available")
        .to_string();
    let malicious = id.starts_with("MAL-");
    let informational = if malicious {
        None
    } else {
        informational_kind(detail)
    };
    let mut res = Resource::new(ResourceKind::Dependency, &pkg.source);
    target.apply(&mut res);
    let coordinate = format!("{}@{} ({})", pkg.name, pkg.version, pkg.ecosystem);
    let fixed = fixed_versions(detail, pkg);
    let (rule, title) = if malicious {
        (
            "GS-OSV-MALICIOUS",
            format!("Known malicious package: {coordinate}"),
        )
    } else if let Some(kind) = &informational {
        (
            "GS-OSV-ADVISORY",
            format!("{id}: dependency flagged as {kind}: {coordinate}"),
        )
    } else {
        (
            "GS-OSV-VULN",
            format!("{id}: vulnerable dependency {coordinate}"),
        )
    };
    let b = Finding::builder(rule, title)
        .method(DetectionMethod::VulnerabilityDatabase)
        .detector("osv.dev")
        .resource(res)
        .evidence(format!("{coordinate} matches {id}"))
        .reference(format!("https://osv.dev/vulnerability/{id}"))
        .discriminator(format!("{id}:{}:{}", pkg.name, pkg.version));
    if malicious {
        b.severity(Severity::Critical)
            .confidence(Confidence::Confirmed)
            .category(Category::Malware)
            .explanation(format!("OSV lists this exact package version as malicious ({id}): {summary}. Installing it runs attacker-controlled code."))
            .recommendation("Remove the package, delete node_modules / virtual environments, reinstall from a clean lockfile, and rotate credentials on every machine and CI runner that installed it.")
            .cleanup(Cleanup::manual("Dependency removal must be done by the maintainers, followed by credential rotation."))
            .build()
    } else if let Some(kind) = informational {
        b.severity(Severity::Low)
            .confidence(Confidence::High)
            .category(Category::Dependency)
            .explanation(format!(
                "{summary} (advisory {id}). This is an informational '{kind}' notice, not a known vulnerability: \
                 the package is not known to be exploitable, but problems may no longer be fixed."
            ))
            .recommendation(if fixed.is_empty() {
                "Plan a migration to a maintained alternative named in the advisory, or accept and document the risk.".to_string()
            } else {
                format!("Upgrade to: {}.", fixed.join(", "))
            })
            .cleanup(Cleanup::manual(
                "Replacing a dependency is a code change for the maintainers.",
            ))
            .build()
    } else {
        let rec = if fixed.is_empty() {
            "No fixed version is listed; evaluate mitigations or alternatives.".to_string()
        } else {
            format!("Upgrade to a fixed version: {}.", fixed.join(", "))
        };
        b.severity(severity_of(detail))
            .confidence(Confidence::High)
            .category(Category::Vulnerability)
            .explanation(format!("{summary} (advisory {id})."))
            .recommendation(rec)
            .cleanup(Cleanup::manual(
                "Upgrade the dependency and regenerate the lockfile.",
            ))
            .build()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pkg(name: &str) -> PackageRef {
        PackageRef {
            ecosystem: "npm".into(),
            name: name.into(),
            version: "1.0.0".into(),
            source: "package-lock.json".into(),
        }
    }

    #[test]
    fn maps_vulnerabilities_and_malicious_packages() {
        let mut server = mockito::Server::new();
        let batch = server
            .mock("POST", "/v1/querybatch")
            .with_header("content-type", "application/json")
            .with_body(r#"{"results":[{"vulns":[{"id":"GHSA-aaaa-bbbb-cccc"}]},{},{"vulns":[{"id":"MAL-2025-1"}]}]}"#)
            .create();
        let detail = server
            .mock("GET", "/v1/vulns/GHSA-aaaa-bbbb-cccc")
            .with_body(r#"{"summary":"Prototype pollution","database_specific":{"severity":"HIGH"},
              "affected":[{"package":{"name":"a"},"ranges":[{"events":[{"introduced":"0"},{"fixed":"1.2.3"}]}]}]}"#)
            .create();
        let mal = server
            .mock("GET", "/v1/vulns/MAL-2025-1")
            .with_body(r#"{"summary":"Malicious code in c"}"#)
            .create();
        let client = OsvClient::new(Some(&server.url()));
        let f = client
            .findings(&[pkg("a"), pkg("b"), pkg("c")], &Target::default())
            .unwrap();
        batch.assert();
        detail.assert();
        mal.assert();
        assert_eq!(f.len(), 2);
        let v = f.iter().find(|f| f.rule_id == "GS-OSV-VULN").unwrap();
        assert_eq!(v.severity, Severity::High);
        assert!(v.recommendation.contains("1.2.3"));
        let m = f.iter().find(|f| f.rule_id == "GS-OSV-MALICIOUS").unwrap();
        assert!(m.is_confirmed_malicious());
    }

    #[test]
    fn informational_advisories_are_not_reported_as_vulnerabilities() {
        let mut server = mockito::Server::new();
        let _batch = server
            .mock("POST", "/v1/querybatch")
            .with_body(r#"{"results":[{"vulns":[{"id":"RUSTSEC-2026-0001"}]}]}"#)
            .create();
        let _detail = server
            .mock("GET", "/v1/vulns/RUSTSEC-2026-0001")
            .with_body(
                r#"{"summary":"a is unmaintained",
                  "affected":[{"package":{"name":"a"},"database_specific":{"informational":"unmaintained"},
                  "ranges":[{"type":"SEMVER","events":[{"introduced":"0.0.0-0"}]}]}]}"#,
            )
            .create();
        let client = OsvClient::new(Some(&server.url()));
        let f = client.findings(&[pkg("a")], &Target::default()).unwrap();
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule_id, "GS-OSV-ADVISORY");
        assert_eq!(f[0].severity, Severity::Low);
        assert_eq!(f[0].category, Category::Dependency);
        assert!(f[0].title.contains("unmaintained"));
        assert!(!f[0].title.contains("vulnerable"));
    }

    #[test]
    fn request_contains_only_coordinates() {
        let mut server = mockito::Server::new();
        let m = server
            .mock("POST", "/v1/querybatch")
            .match_body(mockito::Matcher::Json(
                json!({"queries":[{"package":{"name":"a","ecosystem":"npm"},"version":"1.0.0"}]}),
            ))
            .with_body(r#"{"results":[{}]}"#)
            .create();
        let client = OsvClient::new(Some(&server.url()));
        assert!(client
            .findings(&[pkg("a")], &Target::default())
            .unwrap()
            .is_empty());
        m.assert();
    }

    #[test]
    fn errors_are_reported_not_swallowed() {
        let mut server = mockito::Server::new();
        server
            .mock("POST", "/v1/querybatch")
            .with_status(400)
            .create();
        let client = OsvClient::new(Some(&server.url()));
        assert!(client.findings(&[pkg("a")], &Target::default()).is_err());
        let mut server2 = mockito::Server::new();
        server2
            .mock("POST", "/v1/querybatch")
            .with_body(r#"{"results":[]}"#)
            .create();
        let client = OsvClient::new(Some(&server2.url()));
        assert!(matches!(
            client.query(&[pkg("a")]),
            Err(OsvError::Decode(_))
        ));
    }
}
