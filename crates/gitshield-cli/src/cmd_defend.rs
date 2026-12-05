//! `gitshield defend ...`: approved, reversible cleanup.

use crate::cmd_inspect::{github, OutputArgs};
use crate::context::{load_state, written_lines, App};
use crate::error::{code, CliError, CliResult};
use crate::ui::Ui;
use clap::{Args, Subcommand};
use gitshield_core::config::quarantine_dir;
use gitshield_core::{ActionOutcome, ActionRecord, CleanupAction, Finding, ScanKind, ScanReport};
use gitshield_engine::{Engine, FileInput, Target};
use gitshield_github::remediate::{
    apply_remediation, plan_remediation, preview, remediation_report,
};
use gitshield_github::repo::{scan_remote_repository, RemoteScanOptions};
use gitshield_machine::quarantine::Vault;
use std::path::{Path, PathBuf};

#[derive(Subcommand, Debug)]
pub enum DefendCommand {
    /// Quarantine files flagged by the latest machine inspection (reversible).
    Machine(DefendMachineArgs),
    /// Fix repository findings through a new branch and pull request.
    Repository(DefendRepositoryArgs),
}

#[derive(Args, Debug)]
pub struct DefendMachineArgs {
    /// Only act on these finding ids (repeatable). Default: every eligible finding.
    #[arg(long = "finding", value_name = "FINDING-ID")]
    pub findings: Vec<String>,
    /// Show what would be quarantined without changing anything.
    #[arg(long)]
    pub dry_run: bool,
    /// Refuse to act on inspection results older than this many hours.
    #[arg(long, default_value_t = 24)]
    pub max_age_hours: i64,
    #[command(flatten)]
    pub out: OutputArgs,
}

#[derive(Args, Debug)]
pub struct DefendRepositoryArgs {
    /// Repository as OWNER/REPO.
    pub repository: String,
    /// Branch to fix (default: the default branch).
    #[arg(long = "ref", value_name = "BRANCH")]
    pub reference: Option<String>,
    /// Name of the new branch (must start with gitshield/).
    #[arg(long)]
    pub branch: Option<String>,
    /// Show the changes without creating a branch or pull request.
    #[arg(long)]
    pub dry_run: bool,
    /// Do not query OSV.dev.
    #[arg(long)]
    pub offline: bool,
    #[command(flatten)]
    pub out: OutputArgs,
}

pub fn run(ui: &mut Ui, cmd: DefendCommand) -> CliResult {
    let app = App::load()?;
    match cmd {
        DefendCommand::Machine(a) => machine(ui, &app, a),
        DefendCommand::Repository(a) => repository(ui, &app, a),
    }
}

/// Check that the file still exists and still triggers the same rule, so
/// nothing is quarantined on the basis of stale results.
fn reverify(engine: &Engine, f: &Finding) -> Result<(), String> {
    let path = Path::new(&f.resource.location);
    let meta =
        std::fs::symlink_metadata(path).map_err(|_| "the file no longer exists".to_string())?;
    if !meta.is_file() {
        return Err("the path is no longer a regular file".into());
    }
    let actual = gitshield_core::hashing::sha256_file(path, 512 * 1024 * 1024)
        .map_err(|e| format!("cannot read the file: {e}"))?;
    if let Some(expected) = &f.sha256 {
        return if expected.eq_ignore_ascii_case(&actual) {
            Ok(())
        } else {
            Err(
                "the file changed since the inspection; run `gitshield inspect machine` again"
                    .into(),
            )
        };
    }
    if meta.len() > 8 * 1024 * 1024 {
        return Err("the file is too large to re-verify; run the inspection again".into());
    }
    let bytes = std::fs::read(path).map_err(|e| format!("cannot read the file: {e}"))?;
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    let still = engine
        .scan_file(
            &FileInput {
                rel_path: &name,
                bytes: &bytes,
            },
            &Target::local(),
            &|_| None,
        )
        .iter()
        .any(|x| x.rule_id == f.rule_id);
    if still {
        Ok(())
    } else {
        Err("the file no longer matches the rule; run `gitshield inspect machine` again".into())
    }
}

fn write_action_report(app: &App, report: &ScanReport, out: &OutputArgs) -> CliResult<()> {
    let policy = app.config.policy.policy()?;
    let o = out.resolve(app);
    let written = gitshield_report::write_reports(report, &o.dir, o.format, &policy)?;
    println!();
    for l in written_lines(&written) {
        println!("{l}");
    }
    Ok(())
}

fn machine(ui: &mut Ui, app: &App, a: DefendMachineArgs) -> CliResult {
    let source = match load_state(ScanKind::Machine)? {
        Some(r) => r,
        None => load_state(ScanKind::Everything)?.ok_or_else(|| {
            CliError::usage("no machine inspection results")
                .with_hint("Run `gitshield inspect machine` first.")
        })?,
    };
    let age = chrono::Utc::now() - source.finished_at;
    if age.num_hours() >= a.max_age_hours {
        return Err(CliError::usage(format!(
            "the latest machine inspection is {} hours old",
            age.num_hours()
        ))
        .with_hint(
            "Run `gitshield inspect machine` again so decisions are based on current results.",
        ));
    }
    for id in &a.findings {
        if !source.findings.iter().any(|f| &f.id == id) {
            return Err(CliError::usage(format!(
                "{id} is not in the latest machine inspection"
            )));
        }
    }
    let mut candidates: Vec<Finding> = source
        .findings
        .iter()
        .filter(|f| a.findings.is_empty() || a.findings.contains(&f.id))
        .cloned()
        .collect();
    gitshield_machine::apply_cleanup_policy(&mut candidates);
    let engine = app.engine(&app.config.policy, ui)?;

    let mut report = ScanReport::new(ScanKind::Remediation, &engine.rules.version());
    report.scope.push("local machine".into());
    report.context = source.context.clone();
    let mut eligible = Vec::new();
    for f in candidates {
        if !(f.cleanup.available && f.cleanup.action == CleanupAction::Quarantine) {
            if !a.findings.is_empty() {
                report.actions.push(
                    ActionRecord::new(
                        "quarantine",
                        &f.resource.location,
                        ActionOutcome::Skipped,
                        f.cleanup.reason.clone(),
                    )
                    .for_finding(&f.id),
                );
            }
            continue;
        }
        match reverify(&engine, &f) {
            Ok(()) => eligible.push(f),
            Err(why) => report.actions.push(
                ActionRecord::new(
                    "quarantine",
                    &f.resource.location,
                    ActionOutcome::Skipped,
                    why,
                )
                .for_finding(&f.id),
            ),
        }
    }
    for r in &report.actions {
        ui.info(&format!("Skipping {}: {}", r.target, r.detail));
    }
    if eligible.is_empty() {
        println!("No files are eligible for quarantine.");
        report.finalize();
        write_action_report(app, &report, &a.out)?;
        return Ok(code::OK);
    }
    println!("Files to quarantine ({}):", eligible.len());
    for f in &eligible {
        println!(
            "  {}  {} [{} / {}]",
            f.id,
            f.title,
            f.severity.as_str(),
            f.confidence.as_str()
        );
        println!("      {}", f.resource.location);
        println!("      {}", f.cleanup.reason);
    }
    println!();
    println!(
        "Quarantined files are encoded, hash-verified and kept in {}.",
        quarantine_dir().display()
    );
    println!("Restore any of them with: gitshield quarantine restore <FINDING-ID>");
    if a.dry_run {
        for f in &eligible {
            report.actions.push(
                ActionRecord::new(
                    "quarantine",
                    &f.resource.location,
                    ActionOutcome::DryRun,
                    "dry run: not moved",
                )
                .for_finding(&f.id),
            );
        }
        report.findings = eligible;
        report.finalize();
        write_action_report(app, &report, &a.out)?;
        return Ok(code::OK);
    }
    if !ui.confirm(&format!("Quarantine {} file(s)?", eligible.len()))? {
        return Err(CliError::usage("cancelled; no files were changed"));
    }
    let vault = Vault::open(&quarantine_dir()).map_err(|e| CliError::general(e.to_string()))?;
    let mut failures = 0;
    for f in &eligible {
        ui.step(&format!("Quarantining {}", f.resource.location));
        let rec = match vault.quarantine(&PathBuf::from(&f.resource.location), f) {
            Ok(entry) => ActionRecord::new(
                "quarantine",
                &f.resource.location,
                ActionOutcome::Succeeded,
                format!("moved to the vault (sha256 {})", entry.sha256),
            )
            .with_recovery(format!("gitshield quarantine restore {}", f.id)),
            Err(e) => {
                failures += 1;
                ActionRecord::new(
                    "quarantine",
                    &f.resource.location,
                    ActionOutcome::Failed,
                    e.to_string(),
                )
            }
        }
        .for_finding(&f.id);
        report.actions.push(rec);
    }
    ui.done();
    for r in &report.actions {
        println!("  [{}] {} — {}", r.outcome.as_str(), r.target, r.detail);
    }
    report.findings = eligible;
    report.finalize();
    write_action_report(app, &report, &a.out)?;
    if failures > 0 {
        Err(CliError::general(format!(
            "{failures} file(s) could not be quarantined"
        )))
    } else {
        Ok(code::OK)
    }
}

fn repository(ui: &mut Ui, app: &App, a: DefendRepositoryArgs) -> CliResult {
    gitshield_github::client::parse_repo_slug(&a.repository).map_err(CliError::usage)?;
    if let Some(r) = &a.reference {
        gitshield_engine::git::validate_revision(r).map_err(|e| CliError::usage(e.to_string()))?;
    }
    let gh = github()?;
    let engine = app.engine(&app.config.policy, ui)?;
    let opts = RemoteScanOptions {
        reference: a.reference.clone(),
        history_commits: 0,
        osv_url: app.osv_url(a.offline),
        limits: app.config.limits,
        user_policy: app.config.policy.clone(),
        settings: false,
        external_tools: false,
    };
    let scan = scan_remote_repository(&gh, &engine, &a.repository, &opts, &mut |m| ui.step(m))
        .map_err(|e| match e {
            gitshield_github::repo::RemoteScanError::GitHub(g) => CliError::from(g),
            other => CliError::general(other.to_string()),
        })?;
    let plan = plan_remediation(&gh, &engine, &scan, &mut |m| ui.step(m));
    ui.done();
    let version = engine.rules.version();
    if plan.is_empty() {
        println!(
            "No automatic fixes are available for {} at {}.",
            plan.repository,
            &plan.base_commit[..12.min(plan.base_commit.len())]
        );
        if !plan.manual.is_empty() {
            println!(
                "{} finding(s) need manual follow-up; see the report.",
                plan.manual.len()
            );
        }
        let r = remediation_report(&scan, &plan, None, &version);
        write_action_report(app, &r, &a.out)?;
        return Ok(code::OK);
    }
    println!(
        "Proposed changes for {} (base {}):",
        plan.repository, plan.base_branch
    );
    println!();
    print!("{}", preview(&engine, &plan));
    println!();
    if !plan.credentials_to_rotate.is_empty() {
        println!("These credentials must be revoked and rotated regardless (removing them from files does not invalidate them):");
        for c in &plan.credentials_to_rotate {
            println!("  - {c}");
        }
        println!();
    }
    if !plan.manual.is_empty() {
        println!("{} finding(s) cannot be fixed automatically and stay in the report for manual follow-up.", plan.manual.len());
    }
    let branch = a.branch.clone().unwrap_or_else(|| {
        format!(
            "gitshield/remediate-{}-{}",
            &plan.base_commit[..12.min(plan.base_commit.len())],
            chrono::Utc::now().format("%Y%m%d%H%M%S")
        )
    });
    if a.dry_run {
        println!("Dry run: no branch or pull request was created.");
        let r = remediation_report(&scan, &plan, None, &version);
        write_action_report(app, &r, &a.out)?;
        return Ok(code::OK);
    }
    if !ui.confirm(&format!(
        "Create branch {branch} in {} and open a pull request with these changes?",
        plan.repository
    ))? {
        return Err(CliError::usage("cancelled; nothing was changed on GitHub"));
    }
    let result = apply_remediation(&gh, &plan, &branch, &mut |m| ui.step(m));
    ui.done();
    let r = remediation_report(&scan, &plan, Some(&result), &version);
    write_action_report(app, &r, &a.out)?;
    match result {
        Ok(applied) => {
            println!("Pull request opened: {}", applied.pull_request);
            println!(
                "Review and merge it on GitHub. To discard, close it and delete branch {}.",
                applied.branch
            );
            Ok(code::OK)
        }
        Err(gitshield_github::remediate::RemediationError::GitHub(e)) => Err(CliError::from(e)),
        Err(e) => Err(CliError::general(e.to_string())),
    }
}
