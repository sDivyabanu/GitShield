//! `gitshield inspect ...`: one-time inspections.

use crate::context::{finish_scan, App, OutputOptions};
use crate::error::{CliError, CliResult};
use crate::ui::Ui;
use clap::{Args, Subcommand, ValueEnum};
use gitshield_core::config::PolicyConfig;
use gitshield_core::{CoverageItem, CoverageStatus, ScanKind, ScanReport};
use gitshield_engine::scan::{load_repo_policy, scan_directory, DirectoryScanOptions};
use gitshield_engine::walk::TreeScanOptions;
use gitshield_engine::Target;
use gitshield_github::audit::{audit_account, AuditOptions};
use gitshield_github::repo::{scan_remote_repository, RemoteScanOptions};
use gitshield_github::GitHub;
use gitshield_machine::{inspect_machine, MachineOptions};
use gitshield_report::Format;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum FormatArg {
    Html,
    Json,
    Both,
}

impl From<FormatArg> for Format {
    fn from(f: FormatArg) -> Format {
        match f {
            FormatArg::Html => Format::Html,
            FormatArg::Json => Format::Json,
            FormatArg::Both => Format::Both,
        }
    }
}

#[derive(Args, Debug, Clone)]
pub struct OutputArgs {
    /// Report format.
    #[arg(long, value_enum, default_value = "both")]
    pub format: FormatArg,
    /// Directory for report files (default: the configured report_dir, or the GitShield data directory).
    #[arg(long, value_name = "DIR")]
    pub output: Option<PathBuf>,
}

impl OutputArgs {
    pub fn resolve(&self, app: &App) -> OutputOptions {
        OutputOptions {
            format: self.format.into(),
            dir: app.output_dir(self.output.as_deref()),
        }
    }
}

#[derive(Subcommand, Debug)]
pub enum InspectCommand {
    /// Inspect this computer: processes, autostart, scheduled tasks, network,
    /// temporary folders, developer tools, AI agents and local repositories.
    Machine(MachineArgs),
    /// Audit the security of your GitHub account and the repositories you own.
    Account(AccountArgs),
    /// Inspect one GitHub repository (content, recent history and settings).
    Repository(RepositoryArgs),
    /// Inspect a local directory or repository checkout (also used in CI).
    Directory(DirectoryArgs),
    /// Machine inspection plus account audit plus a scan of every owned repository.
    Everything(EverythingArgs),
}

#[derive(Args, Debug)]
pub struct MachineArgs {
    /// Additional file or directory to scan in full (repeatable).
    #[arg(long = "path", value_name = "PATH")]
    pub paths: Vec<PathBuf>,
    /// Additional folder that contains Git repositories (repeatable).
    #[arg(long = "repo-root", value_name = "DIR")]
    pub repo_roots: Vec<PathBuf>,
    /// Skip operating-system checks (processes, autostart, tasks, network).
    #[arg(long)]
    pub skip_system: bool,
    /// Skip scanning temporary folders.
    #[arg(long)]
    pub skip_temp: bool,
    /// Skip developer environment checks.
    #[arg(long)]
    pub skip_dev: bool,
    #[command(flatten)]
    pub out: OutputArgs,
}

#[derive(Args, Debug)]
pub struct AccountArgs {
    /// Maximum number of owned repositories to audit.
    #[arg(long, default_value_t = 300)]
    pub max_repos: usize,
    /// Include forks.
    #[arg(long)]
    pub include_forks: bool,
    /// Include archived repositories.
    #[arg(long)]
    pub include_archived: bool,
    /// Also download and scan the content of every audited repository.
    #[arg(long)]
    pub scan_repositories: bool,
    /// Do not query OSV.dev for dependency vulnerabilities.
    #[arg(long)]
    pub offline: bool,
    /// GitHub Actions mode: annotations and job summary, no spinner.
    #[arg(long)]
    pub ci: bool,
    #[command(flatten)]
    pub out: OutputArgs,
}

#[derive(Args, Debug)]
pub struct RepositoryArgs {
    /// Repository as OWNER/REPO.
    pub repository: String,
    /// Branch, tag or commit to inspect (default: the default branch).
    #[arg(long = "ref", value_name = "REF")]
    pub reference: Option<String>,
    /// Number of recent commits whose changes are scanned for secrets.
    #[arg(long, default_value_t = 20)]
    pub history: u32,
    /// Do not query OSV.dev for dependency vulnerabilities.
    #[arg(long)]
    pub offline: bool,
    /// Skip repository settings checks.
    #[arg(long)]
    pub no_settings: bool,
    /// Do not run Gitleaks or Semgrep even if installed.
    #[arg(long)]
    pub no_external: bool,
    /// GitHub Actions mode: annotations and job summary, no spinner.
    #[arg(long)]
    pub ci: bool,
    #[command(flatten)]
    pub out: OutputArgs,
}

#[derive(Args, Debug)]
pub struct DirectoryArgs {
    /// Directory to inspect.
    pub path: PathBuf,
    /// Base revision for change analysis (pull request base or push "before").
    #[arg(long, requires = "head")]
    pub base: Option<String>,
    /// Head revision for change analysis.
    #[arg(long, requires = "base")]
    pub head: Option<String>,
    /// Number of recent commits scanned for secrets (default: configured history_depth).
    #[arg(long)]
    pub history: Option<u32>,
    /// Do not query OSV.dev for dependency vulnerabilities.
    #[arg(long)]
    pub offline: bool,
    /// Do not run Gitleaks or Semgrep even if installed.
    #[arg(long)]
    pub no_external: bool,
    /// GitHub Actions mode: policy from the base revision, annotations, job summary.
    #[arg(long)]
    pub ci: bool,
    #[command(flatten)]
    pub out: OutputArgs,
}

#[derive(Args, Debug)]
pub struct EverythingArgs {
    /// Skip operating-system checks.
    #[arg(long)]
    pub skip_system: bool,
    /// Maximum number of owned repositories to scan.
    #[arg(long, default_value_t = 100)]
    pub max_repos: usize,
    /// Do not query OSV.dev for dependency vulnerabilities.
    #[arg(long)]
    pub offline: bool,
    #[command(flatten)]
    pub out: OutputArgs,
}

impl InspectCommand {
    pub fn is_ci(&self) -> bool {
        match self {
            InspectCommand::Account(a) => a.ci,
            InspectCommand::Repository(a) => a.ci,
            InspectCommand::Directory(a) => a.ci,
            _ => false,
        }
    }
}

pub fn run(ui: &mut Ui, cmd: InspectCommand) -> CliResult {
    let app = App::load()?;
    match cmd {
        InspectCommand::Machine(a) => machine(ui, &app, a),
        InspectCommand::Account(a) => account(ui, &app, a),
        InspectCommand::Repository(a) => repository(ui, &app, a),
        InspectCommand::Directory(a) => directory(ui, &app, a),
        InspectCommand::Everything(a) => everything(ui, &app, a),
    }
}

/// API base override for GitHub Enterprise Server and tests. Only HTTPS, or
/// plain HTTP to the local machine, is accepted.
pub fn api_url() -> CliResult<Option<String>> {
    match std::env::var("GITSHIELD_GITHUB_API_URL") {
        Ok(u) if !u.is_empty() => {
            let local = u.starts_with("http://127.0.0.1") || u.starts_with("http://localhost");
            if u.starts_with("https://") || local {
                Ok(Some(u))
            } else {
                Err(CliError::usage(
                    "GITSHIELD_GITHUB_API_URL must use https:// (or http://127.0.0.1 for local testing)",
                ))
            }
        }
        _ => Ok(None),
    }
}

pub fn github() -> CliResult<GitHub> {
    let creds = gitshield_github::resolve_credentials()?;
    Ok(GitHub::new(creds, api_url()?.as_deref()))
}

fn check_paths(paths: &[PathBuf], what: &str) -> CliResult<()> {
    for p in paths {
        if !p.exists() {
            return Err(CliError::usage(format!(
                "{what} {} does not exist",
                p.display()
            )));
        }
    }
    Ok(())
}

fn machine_report(ui: &mut Ui, app: &App, a: &MachineArgs) -> CliResult<ScanReport> {
    check_paths(&a.paths, "path")?;
    check_paths(&a.repo_roots, "repository root")?;
    let engine = app.engine(&app.config.policy, ui)?;
    let mut repo_roots: Vec<PathBuf> = app
        .config
        .repository_roots
        .iter()
        .map(PathBuf::from)
        .collect();
    repo_roots.extend(a.repo_roots.iter().cloned());
    let opts = MachineOptions {
        limits: app.config.limits,
        paths: a.paths.clone(),
        repo_roots,
        system_checks: !a.skip_system,
        temp_dirs: !a.skip_temp,
        dev_environment: !a.skip_dev,
        dev_paths: None,
    };
    Ok(inspect_machine(&engine, &opts, &mut |m| ui.step(m)))
}

fn machine(ui: &mut Ui, app: &App, a: MachineArgs) -> CliResult {
    let report = machine_report(ui, app, &a)?;
    let policy = app.config.policy.policy()?;
    finish_scan(ui, &report, &policy, &a.out.resolve(app))
}

/// Merge `other` into `into` (findings, coverage, notes and context).
pub fn absorb(into: &mut ScanReport, other: ScanReport) {
    into.findings.extend(other.findings);
    into.coverage.extend(other.coverage);
    into.notes.extend(other.notes);
    into.actions.extend(other.actions);
    for s in other.scope {
        if !into.scope.contains(&s) {
            into.scope.push(s);
        }
    }
    for r in other.context.repositories {
        if !into.context.repositories.contains(&r) {
            into.context.repositories.push(r);
        }
    }
    if into.context.github_account.is_none() {
        into.context.github_account = other.context.github_account;
    }
    if into.context.auth_method.is_none() {
        into.context.auth_method = other.context.auth_method;
    }
    if into.context.hostname.is_none() {
        into.context.hostname = other.context.hostname;
    }
}

/// Scan the content of each repository and merge the results into `report`.
fn scan_repositories(
    ui: &mut Ui,
    app: &App,
    gh: &GitHub,
    report: &mut ScanReport,
    offline: bool,
) -> CliResult<()> {
    let engine = app.engine(&app.config.policy, ui)?;
    let repos = report.context.repositories.clone();
    for (i, name) in repos.iter().enumerate() {
        ui.step(&format!("[{}/{}] Scanning {name}", i + 1, repos.len()));
        let opts = RemoteScanOptions {
            history_commits: app.config.limits.history_depth.min(20),
            osv_url: app.osv_url(offline),
            limits: app.config.limits,
            user_policy: app.config.policy.clone(),
            settings: false,
            ..Default::default()
        };
        match scan_remote_repository(gh, &engine, name, &opts, &mut |_| {}) {
            Ok(scan) => {
                let mut r = scan.report;
                r.scope.clear();
                absorb(report, r);
            }
            Err(e) => report.add_coverage(CoverageItem::new(
                "repository content scan",
                name,
                CoverageStatus::Failed,
                e.to_string(),
            )),
        }
    }
    Ok(())
}

fn account(ui: &mut Ui, app: &App, a: AccountArgs) -> CliResult {
    ui.ci = a.ci;
    let gh = github()?;
    let engine = app.engine(&app.config.policy, ui)?;
    let opts = AuditOptions {
        max_repos: a.max_repos,
        include_forks: a.include_forks,
        include_archived: a.include_archived,
        only: Vec::new(),
    };
    let mut report = audit_account(&gh, &engine.rules.version(), &opts, &mut |m| ui.step(m))?;
    if a.scan_repositories {
        scan_repositories(ui, app, &gh, &mut report, a.offline)?;
        report.finalize();
    }
    let policy = app.config.policy.policy()?;
    finish_scan(ui, &report, &policy, &a.out.resolve(app))
}

fn repository(ui: &mut Ui, app: &App, a: RepositoryArgs) -> CliResult {
    ui.ci = a.ci;
    gitshield_github::client::parse_repo_slug(&a.repository).map_err(CliError::usage)?;
    if let Some(r) = &a.reference {
        gitshield_engine::git::validate_revision(r).map_err(|e| CliError::usage(e.to_string()))?;
    }
    let gh = github()?;
    let engine = app.engine(&app.config.policy, ui)?;
    let opts = RemoteScanOptions {
        reference: a.reference.clone(),
        history_commits: a.history,
        osv_url: app.osv_url(a.offline),
        limits: app.config.limits,
        user_policy: app.config.policy.clone(),
        settings: !a.no_settings,
        external_tools: !a.no_external,
    };
    let scan = scan_remote_repository(&gh, &engine, &a.repository, &opts, &mut |m| ui.step(m))
        .map_err(|e| match e {
            gitshield_github::repo::RemoteScanError::GitHub(g) => CliError::from(g),
            gitshield_github::repo::RemoteScanError::InvalidName(m) => CliError::usage(m),
            other => CliError::general(other.to_string()),
        })?;
    let mut report = scan.report;
    report.context.auth_method = Some(gh.credentials_source().to_string());
    let policy = scan.policy.policy()?;
    finish_scan(ui, &report, &policy, &a.out.resolve(app))
}

/// Effective policy for a local directory scan.
fn directory_policy(
    app: &App,
    root: &Path,
    base: Option<&str>,
    ci: bool,
) -> CliResult<(PolicyConfig, String)> {
    // In CI the policy comes from the base revision so a change cannot
    // weaken its own scan; locally the working tree's file applies.
    let base = if ci { base } else { None };
    let (repo, origin) = load_repo_policy(root, base)
        .map_err(|e| CliError::usage(format!("invalid repository policy: {e}")))?;
    Ok((app.config.policy.merged_with(&repo), origin))
}

fn directory(ui: &mut Ui, app: &App, a: DirectoryArgs) -> CliResult {
    ui.ci = a.ci;
    let meta = std::fs::metadata(&a.path)
        .map_err(|e| CliError::usage(format!("cannot open {}: {e}", a.path.display())))?;
    if !meta.is_dir() {
        return Err(CliError::usage(format!(
            "{} is not a directory",
            a.path.display()
        )));
    }
    for r in [&a.base, &a.head].into_iter().flatten() {
        gitshield_engine::git::validate_revision(r).map_err(|e| CliError::usage(e.to_string()))?;
    }
    let (policy_cfg, origin) = directory_policy(app, &a.path, a.base.as_deref(), a.ci)?;
    let ignore = policy_cfg.ignore_set()?;
    let engine = app.engine(&policy_cfg, ui)?;
    let label = a
        .path
        .canonicalize()
        .map(|p| {
            let s = p.display().to_string();
            s.strip_prefix(r"\\?\").map(str::to_string).unwrap_or(s)
        })
        .unwrap_or_else(|_| a.path.display().to_string());
    let target = if a.ci {
        Target {
            repository: std::env::var("GITHUB_REPOSITORY").ok(),
            branch: std::env::var("GITHUB_HEAD_REF")
                .ok()
                .filter(|s| !s.is_empty())
                .or_else(|| std::env::var("GITHUB_REF_NAME").ok()),
            commit: a.head.clone().or_else(|| std::env::var("GITHUB_SHA").ok()),
            remote: false,
        }
    } else {
        Target::local()
    };
    ui.step(&format!("Scanning {label}"));
    let opts = DirectoryScanOptions {
        tree: TreeScanOptions {
            limits: app.config.limits,
            ignore,
            skip_dependency_dirs: true,
            target,
            display_prefix: String::new(),
        },
        history_depth: a.history.unwrap_or(app.config.limits.history_depth),
        base: a.base.clone(),
        head: a.head.clone(),
        osv_url: app.osv_url(a.offline),
        external_tools: !a.no_external,
        git_metadata: !a.ci,
        label: if a.ci {
            std::env::var("GITHUB_REPOSITORY").unwrap_or(label)
        } else {
            label
        },
        kind: ScanKind::Directory,
    };
    let mut report = scan_directory(&engine, &a.path, &opts);
    // Quarantine is only performed by `defend machine` on absolute paths;
    // directory findings are fixed through version control or a machine scan.
    let in_git = gitshield_engine::git::git_dir(&a.path).is_some();
    for f in &mut report.findings {
        if f.cleanup.action == gitshield_core::CleanupAction::Quarantine {
            f.cleanup = gitshield_core::Cleanup::manual(if in_git {
                "Remove or fix the file through version control so the change is reviewable."
            } else {
                "Review the file. To quarantine it reversibly, run `gitshield inspect machine --path <file>` and then `gitshield defend machine`."
            });
        }
    }
    report.notes.push(format!("Policy: {origin}."));
    if a.ci {
        report.context.ci_event = std::env::var("GITHUB_EVENT_NAME").ok();
        if let Ok(repo) = std::env::var("GITHUB_REPOSITORY") {
            report.context.repositories.push(repo);
        }
    }
    let policy = policy_cfg.policy()?;
    finish_scan(ui, &report, &policy, &a.out.resolve(app))
}

fn everything(ui: &mut Ui, app: &App, a: EverythingArgs) -> CliResult {
    let engine = app.engine(&app.config.policy, ui)?;
    let mut report = ScanReport::new(ScanKind::Everything, &engine.rules.version());
    let m = machine_report(
        ui,
        app,
        &MachineArgs {
            paths: Vec::new(),
            repo_roots: Vec::new(),
            skip_system: a.skip_system,
            skip_temp: false,
            skip_dev: false,
            out: a.out.clone(),
        },
    )?;
    absorb(&mut report, m);
    match github() {
        Ok(gh) => {
            let opts = AuditOptions {
                max_repos: a.max_repos,
                ..Default::default()
            };
            match audit_account(&gh, &engine.rules.version(), &opts, &mut |m| ui.step(m)) {
                Ok(acct) => {
                    absorb(&mut report, acct);
                    scan_repositories(ui, app, &gh, &mut report, a.offline)?;
                }
                Err(e) => report.add_coverage(CoverageItem::new(
                    "GitHub account audit",
                    "github.com",
                    CoverageStatus::Failed,
                    gitshield_core::redact::scrub_text(&e.to_string()),
                )),
            }
        }
        Err(e) => report.add_coverage(CoverageItem::new(
            "GitHub account audit",
            "github.com",
            CoverageStatus::Skipped,
            e.message,
        )),
    }
    report.finalize();
    let policy = app.config.policy.policy()?;
    finish_scan(ui, &report, &policy, &a.out.resolve(app))
}
