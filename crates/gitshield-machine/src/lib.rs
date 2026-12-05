//! One-time local machine inspection (no background service, no daemon).
//!
//! Windows is the first supported platform for system-level checks
//! (processes, autostart registry values, startup folders, scheduled tasks,
//! network connections). Developer-environment checks, temporary-directory
//! scanning and explicit path scanning work on every platform. On other
//! platforms the system checks are recorded as `unsupported` in the report
//! rather than silently skipped.

pub mod commandline;
pub mod devenv;
pub mod parse;
pub mod quarantine;
#[cfg(windows)]
pub mod windows;

use devenv::{inspect_dev_environment, DevPaths};
use gitshield_core::config::Limits;
use gitshield_core::pathsafe::is_protected_system_path;
use gitshield_core::{
    Cleanup, CleanupAction, CoverageItem, CoverageStatus, Finding, ResourceKind, ScanKind,
    ScanReport,
};
use gitshield_engine::walk::{scan_tree, TreeScanOptions};
use gitshield_engine::Engine;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct MachineOptions {
    pub limits: Limits,
    /// Additional files or directories to scan in full.
    pub paths: Vec<PathBuf>,
    /// Additional roots containing Git repositories.
    pub repo_roots: Vec<PathBuf>,
    /// Run OS-level checks (processes, autostart, tasks, network).
    pub system_checks: bool,
    /// Scan temporary directories.
    pub temp_dirs: bool,
    /// Run developer-environment checks.
    pub dev_environment: bool,
    /// Override detected developer paths (tests).
    pub dev_paths: Option<DevPaths>,
}

impl Default for MachineOptions {
    fn default() -> Self {
        MachineOptions {
            limits: Limits::default(),
            paths: Vec::new(),
            repo_roots: Vec::new(),
            system_checks: true,
            temp_dirs: true,
            dev_environment: true,
            dev_paths: None,
        }
    }
}

/// Inspect the local machine. `progress` receives a short description of each
/// phase as it starts.
pub fn inspect_machine(
    engine: &Engine,
    opts: &MachineOptions,
    progress: &mut dyn FnMut(&str),
) -> ScanReport {
    let mut report = ScanReport::new(ScanKind::Machine, &engine.rules.version());
    report.context.hostname = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .ok();
    report.scope.push("local machine".into());

    // System-level checks.
    if opts.system_checks {
        progress(
            "Inspecting processes, autostart entries, scheduled tasks and network connections",
        );
        system_checks(engine, &mut report);
    } else {
        report.add_coverage(CoverageItem::new(
            "system checks",
            "local machine",
            CoverageStatus::Skipped,
            "disabled with --skip-system",
        ));
    }

    // Temporary directories.
    if opts.temp_dirs {
        progress("Scanning temporary directories");
        let mut temps = vec![std::env::temp_dir()];
        if cfg!(windows) {
            if let Some(w) = std::env::var_os("SystemRoot") {
                temps.push(PathBuf::from(w).join("Temp"));
            }
        }
        temps.sort();
        temps.dedup();
        let limits = Limits {
            max_files: opts.limits.max_files.min(50_000),
            max_depth: opts.limits.max_depth.min(8),
            ..opts.limits
        };
        for t in temps {
            if t.is_dir() {
                scan_path(engine, &t, &limits, "temporary directory", &mut report);
            }
        }
    }

    // Developer environment.
    if opts.dev_environment {
        progress("Inspecting developer tools, AI agent configuration, SSH and local repositories");
        let paths = opts
            .dev_paths
            .clone()
            .or_else(|| DevPaths::detect(&opts.repo_roots));
        match paths {
            Some(p) => {
                let d = inspect_dev_environment(engine, &p, &opts.limits);
                report.add_findings(d.findings);
                for c in d.coverage {
                    report.add_coverage(c);
                }
                report.context.repositories = d.repositories;
            }
            None => report.add_coverage(CoverageItem::new(
                "developer environment",
                "home directory",
                CoverageStatus::Failed,
                "could not determine the home directory",
            )),
        }
    }

    // Explicit paths.
    for p in &opts.paths {
        progress(&format!("Scanning {}", p.display()));
        report.scope.push(p.display().to_string());
        if p.is_dir() {
            scan_path(engine, p, &opts.limits, "requested path", &mut report);
        } else if p.is_file() {
            scan_single_file(engine, p, &opts.limits, &mut report);
        } else {
            report.add_coverage(CoverageItem::new(
                "requested path",
                p.display().to_string(),
                CoverageStatus::Failed,
                "path does not exist or is not accessible",
            ));
        }
    }

    apply_cleanup_policy(&mut report.findings);
    report.notes.push("GitShield performed a one-time inspection. It does not run in the background and cannot detect activity after this scan.".into());
    report.notes.push(
        "No file contents or credentials were sent to any external service during this inspection."
            .into(),
    );
    report.finalize();
    report
}

#[cfg(windows)]
fn system_checks(engine: &Engine, report: &mut ScanReport) {
    let s = windows::inspect_system(engine);
    report.add_findings(s.findings);
    for c in s.coverage {
        report.add_coverage(c);
    }
}

#[cfg(not(windows))]
fn system_checks(_engine: &Engine, report: &mut ScanReport) {
    for check in [
        "running processes",
        "autostart entries",
        "scheduled tasks",
        "network connections",
    ] {
        report.add_coverage(CoverageItem::new(
            check,
            std::env::consts::OS,
            CoverageStatus::Unsupported,
            "system-level checks are currently implemented for Windows only",
        ));
    }
}

fn scan_path(engine: &Engine, root: &Path, limits: &Limits, check: &str, report: &mut ScanReport) {
    let out = scan_tree(
        engine,
        root,
        &TreeScanOptions {
            limits: *limits,
            ..Default::default()
        },
    );
    report.add_coverage(out.coverage(check, &root.display().to_string()));
    for mut f in out.findings {
        // Make locations absolute so cleanup can act on them.
        if f.resource.kind == ResourceKind::File {
            f.resource.location = root.join(&f.resource.location).display().to_string();
            f.id = gitshield_core::finding::finding_id(&f.rule_id, &f.resource, "");
        }
        report.findings.push(f);
    }
}

fn scan_single_file(engine: &Engine, path: &Path, limits: &Limits, report: &mut ScanReport) {
    let shown = path.display().to_string();
    match std::fs::metadata(path) {
        Ok(m) if m.len() <= limits.max_file_bytes => match std::fs::read(path) {
            Ok(bytes) => {
                let name = path
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_default();
                for mut f in engine.scan_file(
                    &gitshield_engine::FileInput {
                        rel_path: &name,
                        bytes: &bytes,
                    },
                    &gitshield_engine::Target::local(),
                    &|_| None,
                ) {
                    f.resource.location = shown.clone();
                    f.id = gitshield_core::finding::finding_id(&f.rule_id, &f.resource, "");
                    report.findings.push(f);
                }
                report.add_coverage(
                    CoverageItem::new(
                        "requested path",
                        &shown,
                        CoverageStatus::Completed,
                        "file scanned",
                    )
                    .with_count(1),
                );
            }
            Err(e) => report.add_coverage(CoverageItem::new(
                "requested path",
                &shown,
                CoverageStatus::Failed,
                e.to_string(),
            )),
        },
        Ok(_) => match gitshield_core::hashing::sha256_file(path, 512 * 1024 * 1024) {
            Ok(h) => {
                if let Some(f) = engine.check_hash(&shown, &h, &gitshield_engine::Target::local()) {
                    report.findings.push(f);
                }
                report.add_coverage(CoverageItem::new(
                    "requested path",
                    &shown,
                    CoverageStatus::Partial,
                    "file larger than the content-scan limit; hash signatures only",
                ));
            }
            Err(e) => report.add_coverage(CoverageItem::new(
                "requested path",
                &shown,
                CoverageStatus::Failed,
                e.to_string(),
            )),
        },
        Err(e) => report.add_coverage(CoverageItem::new(
            "requested path",
            &shown,
            CoverageStatus::Failed,
            e.to_string(),
        )),
    }
}

fn inside_git_worktree(path: &Path) -> bool {
    path.ancestors().skip(1).any(|a| a.join(".git").exists())
}

fn inside_package_dir(path: &Path) -> bool {
    path.components().any(|c| {
        let s = c.as_os_str().to_string_lossy().to_ascii_lowercase();
        matches!(
            s.as_str(),
            "node_modules" | "site-packages" | ".cargo" | ".rustup" | "go" | ".m2" | ".gradle"
        )
    })
}

/// Decide which findings may actually be quarantined on this machine.
///
/// * Only files that exist, are not links and are outside protected system
///   locations are eligible.
/// * Heuristic (non-signature) findings are never offered for files inside Git
///   working trees or package-manager directories: those are better handled
///   through version control or by reinstalling dependencies.
pub fn apply_cleanup_policy(findings: &mut [Finding]) {
    for f in findings.iter_mut() {
        if f.cleanup.action != CleanupAction::Quarantine {
            continue;
        }
        let path = PathBuf::from(&f.resource.location);
        let reason = if f.resource.kind != ResourceKind::File || !path.is_absolute() {
            Some("Only files can be quarantined.")
        } else if !std::fs::symlink_metadata(&path)
            .map(|m| m.is_file())
            .unwrap_or(false)
        {
            Some("The file no longer exists or is not a regular file.")
        } else if is_protected_system_path(&path) {
            Some("The file is in a protected operating-system or program location; GitShield never modifies these. Use Microsoft Defender or reinstall the affected software.")
        } else if !f.is_confirmed_malicious() && inside_git_worktree(&path) {
            Some("Heuristic finding inside a Git repository: remove or fix it through version control so the change is reviewable.")
        } else if !f.is_confirmed_malicious() && inside_package_dir(&path) {
            Some("Heuristic finding inside a package-manager directory: remove the package and reinstall from a clean lockfile instead.")
        } else {
            None
        };
        if let Some(r) = reason {
            f.cleanup = Cleanup::manual(r);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gitshield_core::{Category, Confidence, Resource, Severity};

    fn dev_paths(home: &Path) -> DevPaths {
        DevPaths {
            home: home.to_path_buf(),
            config_dir: home.join("cfg"),
            repo_roots: vec![],
        }
    }

    #[test]
    fn inspects_explicit_paths_and_marks_quarantine_candidates() {
        let home = tempfile::tempdir().unwrap();
        let scan = tempfile::tempdir().unwrap();
        let sample = scan.path().join("sample.bin");
        std::fs::write(&sample, b"GitShield harmless test fixture: this file simulates a known-bad sample for detection tests.\n").unwrap();
        let opts = MachineOptions {
            paths: vec![scan.path().to_path_buf(), scan.path().join("missing")],
            system_checks: false,
            temp_dirs: false,
            dev_paths: Some(dev_paths(home.path())),
            ..Default::default()
        };
        let e = Engine::builtin().unwrap();
        let mut phases = Vec::new();
        let r = inspect_machine(&e, &opts, &mut |p| phases.push(p.to_string()));
        let f = r
            .findings
            .iter()
            .find(|f| f.rule_id == "GS-SIG-TEST-HASH")
            .expect("signature finding");
        assert!(Path::new(&f.resource.location).is_absolute());
        assert!(f.cleanup.available, "{:?}", f.cleanup);
        assert_eq!(
            r.status,
            gitshield_core::ScanStatus::Incomplete,
            "missing path must make the scan incomplete"
        );
        assert!(phases.iter().any(|p| p.contains("Scanning")));
    }

    #[test]
    fn heuristics_in_git_worktrees_are_not_quarantined() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("repo/.git")).unwrap();
        let file = dir.path().join("repo/x.ps1");
        std::fs::write(&file, "x").unwrap();
        let mut f = vec![Finding::builder("GS-SC-PS-CRADLE", "t")
            .severity(Severity::High)
            .confidence(Confidence::High)
            .category(Category::SuspiciousCode)
            .resource(Resource::file(file.display().to_string()))
            .cleanup(Cleanup::quarantine("x"))
            .build()];
        apply_cleanup_policy(&mut f);
        assert!(!f[0].cleanup.available);
        assert!(f[0].cleanup.reason.contains("Git repository"));
    }

    #[test]
    fn missing_files_are_not_quarantine_candidates() {
        let mut f = vec![Finding::builder("GS-SIG-EICAR", "t")
            .category(Category::Malware)
            .confidence(Confidence::Confirmed)
            .resource(Resource::file(
                std::env::temp_dir()
                    .join("gitshield-does-not-exist.bin")
                    .display()
                    .to_string(),
            ))
            .cleanup(Cleanup::quarantine("x"))
            .build()];
        apply_cleanup_policy(&mut f);
        assert!(!f[0].cleanup.available);
    }

    #[cfg(not(windows))]
    #[test]
    fn non_windows_system_checks_are_reported_unsupported() {
        let home = tempfile::tempdir().unwrap();
        let opts = MachineOptions {
            temp_dirs: false,
            dev_paths: Some(dev_paths(home.path())),
            ..Default::default()
        };
        let r = inspect_machine(&Engine::builtin().unwrap(), &opts, &mut |_| {});
        assert!(r
            .coverage
            .iter()
            .any(|c| c.status == CoverageStatus::Unsupported));
    }

    #[cfg(windows)]
    #[test]
    fn windows_system_checks_run_read_only() {
        let home = tempfile::tempdir().unwrap();
        let opts = MachineOptions {
            temp_dirs: false,
            dev_paths: Some(dev_paths(home.path())),
            ..Default::default()
        };
        let r = inspect_machine(&Engine::builtin().unwrap(), &opts, &mut |_| {});
        for check in [
            "running processes",
            "registry autostart locations",
            "startup folders",
            "scheduled tasks",
            "network connections",
        ] {
            assert!(
                r.coverage.iter().any(|c| c.check == check),
                "missing coverage for {check}: {:?}",
                r.coverage
            );
        }
    }
}
