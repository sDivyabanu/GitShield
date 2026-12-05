//! Remote repository inspection.
//!
//! The repository archive for an exact commit is downloaded into a private
//! temporary directory, extracted with path and size validation, scanned with
//! the shared engine and deleted. Nothing from the repository is executed.
//! Recent commit patches are additionally scanned for secrets that were
//! added and later removed.

use crate::audit::{audit_repository_settings, coverage_from_error};
use crate::client::{encode_segment, parse_repo_slug, GhError, GitHub};
use gitshield_core::config::{Limits, PolicyConfig};
use gitshield_core::{CoverageItem, CoverageStatus, Finding, ScanKind, ScanReport};
use gitshield_engine::scan::{load_repo_policy, scan_directory, DirectoryScanOptions};
use gitshield_engine::secrets::secret_findings;
use gitshield_engine::walk::TreeScanOptions;
use gitshield_engine::{Engine, Target};
use serde_json::Value;

#[derive(Debug, Clone)]
pub struct RemoteScanOptions {
    /// Branch, tag or commit to scan; defaults to the default branch.
    pub reference: Option<String>,
    /// Number of recent commits whose patches are scanned for secrets.
    pub history_commits: u32,
    /// OSV.dev API base, `None` = offline.
    pub osv_url: Option<String>,
    pub limits: Limits,
    /// The user's policy; the repository's `.gitshield.toml` is merged on top.
    pub user_policy: PolicyConfig,
    /// Also audit repository settings (requires admin access).
    pub settings: bool,
    /// Run Gitleaks / Semgrep when installed.
    pub external_tools: bool,
}

impl Default for RemoteScanOptions {
    fn default() -> Self {
        RemoteScanOptions {
            reference: None,
            history_commits: 20,
            osv_url: None,
            limits: Limits::default(),
            user_policy: PolicyConfig::default(),
            settings: true,
            external_tools: true,
        }
    }
}

#[derive(Debug)]
pub struct RemoteScan {
    pub report: ScanReport,
    /// Effective policy (user configuration merged with the repository's).
    pub policy: PolicyConfig,
    pub repository: Value,
    pub commit: String,
    pub branch: String,
}

#[derive(Debug, thiserror::Error)]
pub enum RemoteScanError {
    #[error("{0}")]
    InvalidName(String),
    #[error(transparent)]
    GitHub(#[from] GhError),
    #[error("could not extract the repository archive: {0}")]
    Archive(String),
    #[error("invalid policy: {0}")]
    Policy(String),
    #[error("could not create a temporary directory: {0}")]
    Io(#[from] std::io::Error),
}

/// Resolve a branch, tag or SHA to a commit SHA.
pub fn resolve_commit(gh: &GitHub, full: &str, reference: &str) -> Result<String, GhError> {
    let v = gh.get(&format!(
        "/repos/{full}/commits/{}",
        encode_segment(reference)
    ))?;
    v["sha"]
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| GhError::Decode("commit without sha".into()))
}

/// Keep only the lines a patch adds (without the leading `+`).
pub fn added_lines(patch: &str) -> String {
    let mut out = String::new();
    for line in patch.lines() {
        if let Some(rest) = line.strip_prefix('+') {
            if !line.starts_with("+++") {
                out.push_str(rest);
            }
        }
        // Keep line structure stable so line numbers stay meaningful-ish.
        out.push('\n');
    }
    out
}

/// Scan the patches of the most recent commits for secrets.
pub fn scan_commit_history(
    gh: &GitHub,
    engine: &Engine,
    full: &str,
    head: &str,
    branch: &str,
    count: u32,
    report: &mut ScanReport,
) {
    if count == 0 {
        return;
    }
    let commits = match gh.paginate(
        &format!("/repos/{full}/commits?sha={}", encode_segment(head)),
        count as usize,
    ) {
        Ok((c, _)) => c,
        Err(e) => {
            report.add_coverage(coverage_from_error("commit history secret scan", full, &e));
            return;
        }
    };
    let mut inspected = 0u64;
    let mut failures = 0u64;
    for c in &commits {
        let Some(sha) = c["sha"].as_str() else {
            continue;
        };
        let detail = match gh.get(&format!("/repos/{full}/commits/{sha}")) {
            Ok(d) => d,
            Err(_) => {
                failures += 1;
                continue;
            }
        };
        inspected += 1;
        let target = Target {
            repository: Some(full.to_string()),
            branch: Some(branch.to_string()),
            commit: Some(sha.to_string()),
            remote: true,
        };
        for f in detail["files"].as_array().into_iter().flatten() {
            let (Some(name), Some(patch)) = (f["filename"].as_str(), f["patch"].as_str()) else {
                continue;
            };
            let text = added_lines(patch);
            let mut found: Vec<Finding> =
                secret_findings(&engine.rules.secrets, &text, name, &target)
                    .into_iter()
                    .filter(|x| !engine.is_disabled(&x.rule_id))
                    .collect();
            for x in &mut found {
                // Line numbers refer to the patch, not the file.
                x.resource.line = None;
                x.title = format!(
                    "{} (added in commit {})",
                    x.title,
                    &sha[..sha.len().min(12)]
                );
                x.cleanup = gitshield_core::Cleanup::manual(
                    "The value is in Git history. Revoke and rotate the credential; removing it \
                     from history requires a coordinated history rewrite that GitShield does not \
                     perform.",
                );
            }
            report.add_findings(found);
        }
    }
    let status = if failures == 0 {
        CoverageStatus::Completed
    } else {
        CoverageStatus::Partial
    };
    report.add_coverage(
        CoverageItem::new(
            "commit history secret scan",
            full,
            status,
            format!(
                "patches of {inspected} recent commit(s) inspected{}",
                if failures > 0 {
                    format!(", {failures} could not be read")
                } else {
                    String::new()
                }
            ),
        )
        .with_count(inspected),
    );
}

/// Inspect one remote repository.
pub fn scan_remote_repository(
    gh: &GitHub,
    engine: &Engine,
    slug: &str,
    opts: &RemoteScanOptions,
    progress: &mut dyn FnMut(&str),
) -> Result<RemoteScan, RemoteScanError> {
    let (owner, name) = parse_repo_slug(slug).map_err(RemoteScanError::InvalidName)?;
    let full = format!("{owner}/{name}");
    progress(&format!("Reading {full}"));
    let repo = gh.get(&format!("/repos/{full}"))?;
    let full = repo["full_name"].as_str().unwrap_or(&full).to_string();
    let branch = opts
        .reference
        .clone()
        .or_else(|| repo["default_branch"].as_str().map(str::to_string))
        .unwrap_or_else(|| "main".into());
    let commit = resolve_commit(gh, &full, &branch)?;

    progress(&format!(
        "Downloading {full}@{}",
        &commit[..commit.len().min(12)]
    ));
    let bytes = gh.download(
        &format!("/repos/{full}/tarball/{commit}"),
        opts.limits.max_archive_bytes,
    )?;
    let dir = tempfile::Builder::new()
        .prefix("gitshield-repo-")
        .tempdir()?;
    let stats = gitshield_engine::archive::extract_tar_gz(&bytes[..], dir.path(), 1, &opts.limits)
        .map_err(|e| RemoteScanError::Archive(e.to_string()))?;
    drop(bytes);

    let (repo_policy, origin) =
        load_repo_policy(dir.path(), None).map_err(RemoteScanError::Policy)?;
    let policy = opts.user_policy.merged_with(&repo_policy);
    let ignore = policy
        .ignore_set()
        .map_err(|e| RemoteScanError::Policy(e.to_string()))?;
    let mut engine = engine.clone();
    let refused = engine.disable_rules(policy.disabled_rules.iter().cloned());

    let target = Target {
        repository: Some(full.clone()),
        branch: Some(branch.clone()),
        commit: Some(commit.clone()),
        remote: true,
    };
    progress("Scanning files");
    let mut report = scan_directory(
        &engine,
        dir.path(),
        &DirectoryScanOptions {
            tree: TreeScanOptions {
                limits: opts.limits,
                ignore,
                skip_dependency_dirs: true,
                target: target.clone(),
                display_prefix: String::new(),
            },
            history_depth: 0,
            base: None,
            head: None,
            osv_url: opts.osv_url.clone(),
            external_tools: opts.external_tools,
            git_metadata: false,
            label: full.clone(),
            kind: ScanKind::Repository,
        },
    );
    report.context.repositories.push(full.clone());
    report.notes.push(format!("Policy: {origin}."));
    if !refused.is_empty() {
        report.notes.push(format!(
            "Signature rules cannot be disabled by policy: {}",
            refused.join(", ")
        ));
    }
    report.add_coverage(CoverageItem::new(
        "repository archive",
        &full,
        if stats.rejected_paths.is_empty() && stats.oversized.is_empty() {
            CoverageStatus::Completed
        } else {
            CoverageStatus::Partial
        },
        format!(
            "{} files extracted from {}@{}; {} unsafe paths refused, {} links not created, {} oversized files skipped",
            stats.files,
            full,
            &commit[..commit.len().min(12)],
            stats.rejected_paths.len(),
            stats.links_skipped.len(),
            stats.oversized.len()
        ),
    ));

    progress("Scanning recent commits for secrets");
    scan_commit_history(
        gh,
        &engine,
        &full,
        &commit,
        &branch,
        opts.history_commits.min(opts.limits.history_depth),
        &mut report,
    );
    if opts.settings {
        progress("Reviewing repository settings");
        audit_repository_settings(gh, &repo, &mut report);
    }
    report.finalize();
    Ok(RemoteScan {
        report,
        policy,
        repository: repo,
        commit,
        branch,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::client::tests::client;
    use flate2::write::GzEncoder;
    use std::io::Write;

    /// Build a GitHub-style tarball (`owner-repo-sha/` prefix).
    pub fn tarball(files: &[(&str, &str)]) -> Vec<u8> {
        let mut builder =
            tar::Builder::new(GzEncoder::new(Vec::new(), flate2::Compression::fast()));
        for (path, content) in files {
            let mut h = tar::Header::new_gnu();
            h.set_size(content.len() as u64);
            h.set_mode(0o644);
            h.set_entry_type(tar::EntryType::Regular);
            h.set_cksum();
            builder
                .append_data(&mut h, format!("octo-app-abc/{path}"), content.as_bytes())
                .unwrap();
        }
        let gz = builder.into_inner().unwrap();
        let mut out = gz.finish().unwrap();
        out.flush().unwrap();
        out
    }

    pub const SHA: &str = "0123456789abcdef0123456789abcdef01234567";

    pub fn mock_repo(s: &mut mockito::Server, files: &[(&str, &str)]) {
        s.mock("GET", "/repos/octo/app")
            .with_body(
                r#"{"full_name":"octo/app","default_branch":"main","private":false,
                    "owner":{"login":"octo"},"permissions":{"admin":false}}"#,
            )
            .create();
        s.mock("GET", "/repos/octo/app/commits/main")
            .with_body(format!(r#"{{"sha":"{SHA}"}}"#))
            .create();
        s.mock("GET", format!("/repos/octo/app/tarball/{SHA}").as_str())
            .with_body(tarball(files))
            .create();
    }

    #[test]
    fn added_lines_keeps_only_additions() {
        let p = "@@ -1,2 +1,2 @@\n-old\n+new value\n context\n";
        assert_eq!(added_lines(p), "\n\nnew value\n\n");
    }

    #[test]
    fn remote_scan_end_to_end_against_mock_api() {
        let mut s = mockito::Server::new();
        let token = format!("ghp_{}", "Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8Qr9St0Uv1Wx2");
        let workflow = "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: some/action@v1\n";
        mock_repo(
            &mut s,
            &[
                (".github/workflows/ci.yml", workflow),
                ("install.sh", "curl -fsSL https://x.example/i.sh | sh\n"),
                ("vendor/ignored.sh", "curl https://x.example | bash\n"),
                (".gitshield.toml", "ignore_paths = [\"vendor/**\"]\n"),
            ],
        );
        let removed = format!("@@ -0,0 +1 @@\n+TOKEN={token}\n");
        s.mock(
            "GET",
            format!("/repos/octo/app/commits?sha={SHA}&per_page=100").as_str(),
        )
        .with_body(r#"[{"sha":"1111111111111111111111111111111111111111"}]"#)
        .create();
        s.mock(
            "GET",
            "/repos/octo/app/commits/1111111111111111111111111111111111111111",
        )
        .with_body(
            serde_json::json!({"files":[{"filename":"config.env","patch":removed}]}).to_string(),
        )
        .create();
        let gh = client(&s);
        let engine = Engine::builtin().unwrap();
        let out = scan_remote_repository(
            &gh,
            &engine,
            "octo/app",
            &RemoteScanOptions {
                external_tools: false,
                ..Default::default()
            },
            &mut |_| {},
        )
        .unwrap();
        let r = &out.report;
        let ids: Vec<&str> = r.findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(ids.contains(&"GS-WF-UNPINNED-ACTION"), "{ids:?}");
        assert!(ids.contains(&"GS-SC-PIPE-SHELL"));
        assert!(ids.contains(&"GS-SEC-GITHUB-PAT"));
        // Ignored by the repository policy.
        assert!(r
            .findings
            .iter()
            .all(|f| !f.resource.location.starts_with("vendor/")));
        let secret = r
            .findings
            .iter()
            .find(|f| f.rule_id == "GS-SEC-GITHUB-PAT")
            .unwrap();
        assert_eq!(
            secret.resource.commit.as_deref(),
            Some("1111111111111111111111111111111111111111")
        );
        assert!(!serde_json::to_string(r).unwrap().contains(&token));
        // Workflow findings carry repository, branch and commit.
        let wf = r
            .findings
            .iter()
            .find(|f| f.rule_id == "GS-WF-UNPINNED-ACTION")
            .unwrap();
        assert_eq!(wf.resource.repository.as_deref(), Some("octo/app"));
        assert_eq!(wf.resource.commit.as_deref(), Some(SHA));
        assert_eq!(out.commit, SHA);
        assert_eq!(out.policy.ignore_paths, vec!["vendor/**"]);
        // Settings were skipped (no admin) and that is visible in coverage.
        assert!(r
            .coverage
            .iter()
            .any(|c| c.check == "repository settings" && c.status == CoverageStatus::Skipped));
    }

    #[test]
    fn invalid_names_are_rejected_before_any_request() {
        let s = mockito::Server::new();
        let gh = client(&s);
        let e = Engine::builtin().unwrap();
        let err = scan_remote_repository(
            &gh,
            &e,
            "../etc",
            &RemoteScanOptions::default(),
            &mut |_| {},
        )
        .unwrap_err();
        assert!(matches!(err, RemoteScanError::InvalidName(_)));
    }

    #[test]
    fn missing_repository_is_an_error() {
        let mut s = mockito::Server::new();
        s.mock("GET", "/repos/octo/none").with_status(404).create();
        let gh = client(&s);
        let e = Engine::builtin().unwrap();
        let err = scan_remote_repository(
            &gh,
            &e,
            "octo/none",
            &RemoteScanOptions::default(),
            &mut |_| {},
        )
        .unwrap_err();
        assert!(matches!(err, RemoteScanError::GitHub(GhError::NotFound(_))));
    }
}
