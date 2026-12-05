//! Directory / repository scan orchestration shared by `gitshield inspect
//! directory`, the GitHub Actions integration and remote repository scans.

use crate::osv::OsvClient;
use crate::walk::{scan_tree, TreeScanOptions};
use crate::{external, git, Engine};
use gitshield_core::config::{parse_repo_policy, PolicyConfig, REPO_POLICY_FILE};
use gitshield_core::{CoverageItem, CoverageStatus, ResourceKind, ScanKind, ScanReport};
use std::path::Path;

#[derive(Debug, Clone)]
pub struct DirectoryScanOptions {
    pub tree: TreeScanOptions,
    /// Number of commits to inspect for secrets in history (0 = skip).
    pub history_depth: u32,
    /// Base and head revisions for change analysis (pushes / pull requests).
    pub base: Option<String>,
    pub head: Option<String>,
    /// OSV API base URL; `None` disables vulnerability lookups (offline).
    pub osv_url: Option<String>,
    /// Run Gitleaks / Semgrep when installed.
    pub external_tools: bool,
    /// Analyze `.git/config` and hooks (local repositories only; never in CI,
    /// where `.git` was created by the checkout action).
    pub git_metadata: bool,
    /// Human readable target label for coverage records.
    pub label: String,
    pub kind: ScanKind,
}

impl Default for DirectoryScanOptions {
    fn default() -> Self {
        DirectoryScanOptions {
            tree: TreeScanOptions::default(),
            history_depth: 0,
            base: None,
            head: None,
            osv_url: None,
            external_tools: false,
            git_metadata: true,
            label: String::new(),
            kind: ScanKind::Directory,
        }
    }
}

/// Load the repository policy. With `base` set, the policy comes from the base
/// revision so that a change under review cannot weaken its own scan.
pub fn load_repo_policy(root: &Path, base: Option<&str>) -> Result<(PolicyConfig, String), String> {
    match base {
        Some(rev) => match git::read_at_revision(root, rev, REPO_POLICY_FILE) {
            Ok(Some(text)) => parse_repo_policy(&text, &format!("{REPO_POLICY_FILE}@{rev}"))
                .map(|p| (p, format!("{REPO_POLICY_FILE} from base revision {rev}")))
                .map_err(|e| e.to_string()),
            Ok(None) => Ok((
                PolicyConfig::default(),
                format!("defaults (no {REPO_POLICY_FILE} at base revision)"),
            )),
            Err(e) => Err(e.to_string()),
        },
        None => {
            let p = root.join(REPO_POLICY_FILE);
            match std::fs::symlink_metadata(&p) {
                Ok(m) if m.is_file() && m.len() <= 1024 * 1024 => {
                    let text = std::fs::read_to_string(&p).map_err(|e| e.to_string())?;
                    parse_repo_policy(&text, REPO_POLICY_FILE)
                        .map(|c| (c, format!("{REPO_POLICY_FILE} in working tree")))
                        .map_err(|e| e.to_string())
                }
                Ok(_) => Err(format!(
                    "{REPO_POLICY_FILE} is not a regular file under 1 MiB"
                )),
                Err(_) => Ok((PolicyConfig::default(), "defaults".into())),
            }
        }
    }
}

/// Scan a directory and produce a finalized report.
pub fn scan_directory(engine: &Engine, root: &Path, opts: &DirectoryScanOptions) -> ScanReport {
    let mut report = ScanReport::new(opts.kind, &engine.rules.version());
    let label = if opts.label.is_empty() {
        root.display().to_string()
    } else {
        opts.label.clone()
    };
    report.scope.push(label.clone());

    // 1. Files: signatures, static rules, secrets, workflows, dependencies.
    let tree = scan_tree(engine, root, &opts.tree);
    report.add_coverage(tree.coverage("file content analysis", &label));
    for e in tree.errors.iter().take(20) {
        report.notes.push(format!("Could not read: {e}"));
    }
    let packages = tree.packages.clone();
    report.add_findings(tree.findings);

    let is_git = git::git_dir(root).is_some();

    // 2. Local Git metadata (config + hooks).
    if opts.git_metadata && is_git {
        let f = git::analyze_repository_metadata(root, &label, engine);
        report.add_coverage(CoverageItem::new(
            "git configuration and hooks",
            &label,
            CoverageStatus::Completed,
            "parsed .git/config and active hooks",
        ));
        report.add_findings(f);
    }

    // 3. History.
    if opts.history_depth > 0 {
        if is_git {
            match git::scan_history(root, opts.history_depth, engine, &opts.tree.target) {
                Ok((f, n)) => {
                    report.add_coverage(
                        CoverageItem::new(
                            "git history secret scan",
                            &label,
                            CoverageStatus::Completed,
                            format!(
                                "{n} most recent commits inspected (limit {})",
                                opts.history_depth
                            ),
                        )
                        .with_count(n as u64),
                    );
                    report.add_findings(f);
                }
                Err(e) => report.add_coverage(CoverageItem::new(
                    "git history secret scan",
                    &label,
                    CoverageStatus::Failed,
                    e.to_string(),
                )),
            }
        } else {
            report.add_coverage(CoverageItem::new(
                "git history secret scan",
                &label,
                CoverageStatus::Skipped,
                "not a Git repository",
            ));
        }
    }

    // 4. Change analysis.
    if let (Some(base), Some(head)) = (&opts.base, &opts.head) {
        match git::changed_files(root, base, head) {
            Ok(changes) => {
                report.add_coverage(
                    CoverageItem::new(
                        "change analysis",
                        &label,
                        CoverageStatus::Completed,
                        format!("{} files changed between base and head", changes.len()),
                    )
                    .with_count(changes.len() as u64),
                );
                report.add_findings(git::analyze_changes(&changes, &opts.tree.target));
            }
            Err(e) => report.add_coverage(CoverageItem::new(
                "change analysis",
                &label,
                CoverageStatus::Failed,
                e.to_string(),
            )),
        }
    }

    // 5. External tools.
    if opts.external_tools {
        for run in [
            external::run_gitleaks(root, &label, false, engine, &opts.tree.target),
            external::run_semgrep(root, &label, engine, &opts.tree.target),
        ] {
            report.add_coverage(run.coverage);
            report.add_findings(run.findings);
        }
    }

    // 6. Vulnerability lookups.
    match &opts.osv_url {
        Some(url) if !packages.is_empty() => {
            let client = OsvClient::new(Some(url));
            match client.findings(&packages, &opts.tree.target) {
                Ok(f) => {
                    report.add_coverage(
                        CoverageItem::new(
                            "dependency vulnerabilities (OSV.dev)",
                            &label,
                            CoverageStatus::Completed,
                            format!("{} locked package versions checked", packages.len()),
                        )
                        .with_count(packages.len() as u64),
                    );
                    report.add_findings(f);
                }
                Err(e) => report.add_coverage(CoverageItem::new(
                    "dependency vulnerabilities (OSV.dev)",
                    &label,
                    CoverageStatus::Failed,
                    e.to_string(),
                )),
            }
        }
        Some(_) => report.add_coverage(CoverageItem::new(
            "dependency vulnerabilities (OSV.dev)",
            &label,
            CoverageStatus::Skipped,
            "no lockfiles with exact versions found",
        )),
        None => report.add_coverage(CoverageItem::new(
            "dependency vulnerabilities (OSV.dev)",
            &label,
            CoverageStatus::Skipped,
            "offline mode: no data was sent to OSV.dev",
        )),
    }

    // The policy's ignore_paths apply to every file-based finding, including
    // history and external tool results, not only to the tree walk.
    let before = report.findings.len();
    report.findings.retain(|f| {
        !matches!(
            f.resource.kind,
            ResourceKind::File
                | ResourceKind::Workflow
                | ResourceKind::Dependency
                | ResourceKind::Commit
        ) || !opts.tree.ignore.is_match(&f.resource.location)
    });
    let suppressed = before - report.findings.len();
    if suppressed > 0 {
        report.notes.push(format!(
            "{suppressed} history or external-tool finding(s) in paths ignored by policy were suppressed."
        ));
    }

    report.finalize();
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use gitshield_core::ScanStatus;

    #[test]
    fn directory_scan_builds_complete_report() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join(".github/workflows")).unwrap();
        std::fs::write(dir.path().join(".github/workflows/ci.yml"), "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: other/thing@v1\n").unwrap();
        std::fs::write(
            dir.path().join("setup.sh"),
            "curl https://get.example | sh\n",
        )
        .unwrap();
        let e = Engine::builtin().unwrap();
        let r = scan_directory(&e, dir.path(), &DirectoryScanOptions::default());
        assert_eq!(r.status, ScanStatus::Complete);
        assert!(r
            .findings
            .iter()
            .any(|f| f.rule_id == "GS-WF-UNPINNED-ACTION"));
        assert!(r.findings.iter().any(|f| f.rule_id == "GS-SC-PIPE-SHELL"));
        assert!(r
            .coverage
            .iter()
            .any(|c| c.check.contains("OSV") && c.status == CoverageStatus::Skipped));
        assert!(r.risk.score > 0);
    }

    #[test]
    fn ignore_paths_apply_to_history_findings() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path();
        let git = |args: &[&str]| {
            let o = std::process::Command::new("git")
                .args([
                    "-c",
                    "commit.gpgsign=false",
                    "-c",
                    "core.hooksPath=.nohooks",
                ])
                .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"])
                .args(args)
                .current_dir(p)
                .output()
                .unwrap();
            assert!(o.status.success());
        };
        git(&["init", "-q"]);
        std::fs::create_dir_all(p.join("fixtures")).unwrap();
        let token = format!("ghp_{}", "Zx9Cv8Bn7Mm6Ll5Kk4Jj3Hh2Gg1Ff0Dd9Ss8");
        std::fs::write(
            p.join("fixtures/t.txt"),
            format!(
                "T={token}
"
            ),
        )
        .unwrap();
        std::fs::write(
            p.join("app.txt"),
            format!(
                "T={token}
"
            ),
        )
        .unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "x"]);
        let mut b = globset::GlobSetBuilder::new();
        b.add(globset::Glob::new("fixtures/**").unwrap());
        let opts = DirectoryScanOptions {
            tree: TreeScanOptions {
                ignore: b.build().unwrap(),
                ..Default::default()
            },
            history_depth: 5,
            ..Default::default()
        };
        let r = scan_directory(&Engine::builtin().unwrap(), p, &opts);
        assert!(r
            .findings
            .iter()
            .all(|f| !f.resource.location.starts_with("fixtures/")));
        assert!(r.findings.iter().any(|f| f.resource.location == "app.txt"));
    }

    #[test]
    fn policy_loading_from_tree_and_errors() {
        let dir = tempfile::tempdir().unwrap();
        let (p, origin) = load_repo_policy(dir.path(), None).unwrap();
        assert_eq!(p, PolicyConfig::default());
        assert_eq!(origin, "defaults");
        std::fs::write(dir.path().join(".gitshield.toml"), "fail_on = \"medium\"\n").unwrap();
        let (p, _) = load_repo_policy(dir.path(), None).unwrap();
        assert_eq!(p.fail_on.as_deref(), Some("medium"));
        std::fs::write(dir.path().join(".gitshield.toml"), "bogus = 1\n").unwrap();
        assert!(load_repo_policy(dir.path(), None).is_err());
    }

    #[test]
    fn change_analysis_failure_makes_scan_incomplete() {
        let dir = tempfile::tempdir().unwrap();
        let e = Engine::builtin().unwrap();
        let opts = DirectoryScanOptions {
            base: Some("main".into()),
            head: Some("HEAD".into()),
            ..Default::default()
        };
        let r = scan_directory(&e, dir.path(), &opts);
        assert_eq!(r.status, ScanStatus::Incomplete);
    }
}
