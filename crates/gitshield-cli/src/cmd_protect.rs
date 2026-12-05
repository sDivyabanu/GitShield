//! `gitshield protect install`: automatic protection with GitHub Actions.

use crate::cmd_inspect::{github, OutputArgs};
use crate::context::{written_lines, App};
use crate::error::{code, CliError, CliResult};
use crate::ui::Ui;
use clap::{Args, Subcommand};
use gitshield_core::ActionOutcome;
use gitshield_github::audit::{list_owned_repositories, AuditOptions};
use gitshield_github::client::parse_repo_slug;
use gitshield_github::protect::{
    execute_install, plan_install, resolve_pin, setup_central_repository, setup_report,
    PlannedStep, CENTRAL_REPO_NAME, DEFAULT_GITSHIELD_REPO,
};

#[derive(Subcommand, Debug)]
pub enum ProtectCommand {
    /// Install GitShield workflows into repositories (by pull request) and set up the central auditor.
    Install(InstallArgs),
}

#[derive(Args, Debug)]
pub struct InstallArgs {
    /// Repositories to protect, as OWNER/REPO.
    pub repositories: Vec<String>,
    /// Protect every repository you own (forks and archived repositories excluded).
    #[arg(long)]
    pub all: bool,
    /// Create the private gitshield-security repository with the scheduled account auditor.
    #[arg(long)]
    pub central: bool,
    /// GitShield branch or tag the workflows are pinned to (resolved to a commit SHA).
    #[arg(long, default_value = "main")]
    pub gitshield_ref: String,
    /// Repository GitShield workflows are taken from.
    #[arg(long, default_value = DEFAULT_GITSHIELD_REPO)]
    pub gitshield_repo: String,
    /// Maximum number of repositories with --all.
    #[arg(long, default_value_t = 300)]
    pub max_repos: usize,
    /// Show the plan without changing anything.
    #[arg(long)]
    pub dry_run: bool,
    #[command(flatten)]
    pub out: OutputArgs,
}

pub fn run(ui: &mut Ui, cmd: ProtectCommand) -> CliResult {
    let ProtectCommand::Install(a) = cmd;
    if a.repositories.is_empty() && !a.all && !a.central {
        return Err(CliError::usage(
            "nothing to do: name repositories, or pass --all and/or --central",
        ));
    }
    for r in &a.repositories {
        parse_repo_slug(r).map_err(CliError::usage)?;
    }
    gitshield_engine::git::validate_revision(&a.gitshield_ref)
        .map_err(|e| CliError::usage(e.to_string()))?;
    let app = App::load()?;
    let gh = github()?;
    ui.step("Identifying the authenticated account");
    let who = gh.whoami()?;
    ui.step(&format!(
        "Resolving {}@{}",
        a.gitshield_repo, a.gitshield_ref
    ));
    let pin = resolve_pin(&gh, &a.gitshield_repo, &a.gitshield_ref).map_err(CliError::general)?;

    let mut repos = Vec::new();
    if a.all {
        ui.step("Listing your repositories");
        let (list, truncated) = list_owned_repositories(
            &gh,
            &AuditOptions {
                max_repos: a.max_repos,
                ..Default::default()
            },
        )?;
        if truncated {
            ui.warn(&format!(
                "only the first {} repositories are included (--max-repos)",
                a.max_repos
            ));
        }
        repos.extend(list);
    }
    for r in &a.repositories {
        let v = gh.get(&format!("/repos/{r}"))?;
        let name = v["full_name"].as_str().unwrap_or_default().to_string();
        if !repos
            .iter()
            .any(|x| x["full_name"].as_str() == Some(name.as_str()))
        {
            repos.push(v);
        }
    }
    // The central auditor repository is configured separately.
    repos.retain(|r| r["name"].as_str() != Some(CENTRAL_REPO_NAME));
    ui.step("Checking which repositories already have GitShield");
    let plan = plan_install(&gh, &repos);
    ui.done();

    println!(
        "GitShield version for workflows: {}@{} ({})",
        pin.repository, pin.sha, pin.label
    );
    println!();
    println!("Plan:");
    for s in &plan {
        println!("  - {}", s.describe());
    }
    if a.central {
        println!(
            "  - {}/{CENTRAL_REPO_NAME}: create as PRIVATE if missing and open a pull request adding the daily account auditor",
            who.login
        );
    }
    let installs = plan
        .iter()
        .filter(|s| matches!(s, PlannedStep::Install { .. }))
        .count();
    if installs == 0 && !a.central {
        println!();
        println!("Nothing to change.");
        return Ok(code::OK);
    }
    println!();
    println!("Every change is proposed as a pull request on a new branch; nothing is pushed to a default branch.");
    if a.dry_run {
        println!("Dry run: nothing was changed.");
        return Ok(code::OK);
    }
    let what = match (installs, a.central) {
        (0, true) => "Set up the central auditor repository?".to_string(),
        (n, false) => format!("Open {n} pull request(s)?"),
        (n, true) => format!("Open {n} pull request(s) and set up the central auditor repository?"),
    };
    if !ui.confirm(&what)? {
        return Err(CliError::usage("cancelled; nothing was changed"));
    }
    let mut actions = execute_install(&gh, &pin, &plan, &mut |m| ui.step(m));
    if a.central {
        actions.extend(setup_central_repository(&gh, &who.login, &pin, &mut |m| {
            ui.step(m)
        }));
    }
    ui.done();
    println!();
    for r in &actions {
        println!("  [{}] {} — {}", r.outcome.as_str(), r.target, r.detail);
    }
    let rules = gitshield_engine::rules::RuleSet::builtin()
        .map(|r| r.version())
        .unwrap_or_default();
    let report = setup_report(actions, &pin, &rules);
    let failures = report
        .actions
        .iter()
        .filter(|r| r.outcome == ActionOutcome::Failed)
        .count();
    let policy = app.config.policy.policy()?;
    let o = a.out.resolve(&app);
    let written = gitshield_report::write_reports(&report, &o.dir, o.format, &policy)?;
    println!();
    for l in written_lines(&written) {
        println!("{l}");
    }
    println!();
    println!("After merging, require the \"GitShield\" status check in a branch ruleset (docs/branch-protection.md).");
    if failures > 0 {
        Err(CliError::general(format!(
            "{failures} setup step(s) failed; see above"
        )))
    } else {
        Ok(code::OK)
    }
}
