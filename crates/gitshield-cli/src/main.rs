//! `gitshield` — protect every commit, secure every repository.

mod ci;
mod cmd_defend;
mod cmd_init;
mod cmd_inspect;
mod cmd_protect;
mod cmd_results;
mod context;
mod error;
mod summary;
mod ui;

use clap::{Parser, Subcommand};
use error::{code, CliError, CliResult};
use ui::Ui;

#[derive(Parser, Debug)]
#[command(
    name = "gitshield",
    version,
    about = "Protect every commit. Secure every repository.",
    long_about = "GitShield inspects your machine, GitHub account and repositories for malware, \
                  exposed secrets, risky workflows and supply-chain threats, explains what it found, \
                  and helps you clean up safely.\n\nGitHub credentials are read from \
                  GITSHIELD_GITHUB_TOKEN, GH_TOKEN, GITHUB_TOKEN or the GitHub CLI (`gh auth login`); \
                  they are never accepted as command-line arguments.",
    disable_help_subcommand = false,
    propagate_version = true
)]
pub struct Cli {
    /// Only print results and errors.
    #[arg(long, short, global = true)]
    pub quiet: bool,
    /// Answer yes to confirmation prompts (required in non-interactive sessions).
    #[arg(long, short = 'y', global = true)]
    pub yes: bool,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Set up GitShield's data directory and configuration, and check prerequisites.
    Init(cmd_init::InitArgs),
    /// Run a one-time inspection (machine, account, repository, directory, everything).
    Inspect {
        #[command(subcommand)]
        target: cmd_inspect::InspectCommand,
    },
    /// Clean up approved findings: quarantine files or open fix pull requests.
    Defend {
        #[command(subcommand)]
        target: cmd_defend::DefendCommand,
    },
    /// Set up automatic protection with GitHub Actions.
    Protect {
        #[command(subcommand)]
        command: cmd_protect::ProtectCommand,
    },
    /// List findings from the latest scans.
    Findings(cmd_results::FindingsArgs),
    /// Create report files.
    Report {
        #[command(subcommand)]
        command: cmd_results::ReportCommand,
    },
    /// List or restore quarantined files.
    Quarantine {
        #[command(subcommand)]
        command: cmd_results::QuarantineCommand,
    },
    /// Show version information.
    Version,
}

fn run(cli: Cli) -> CliResult {
    let mut ui = Ui::new(cli.quiet, false, cli.yes);
    match cli.command {
        Command::Init(a) => cmd_init::run(&mut ui, a),
        Command::Inspect { target } => {
            ui.ci = target.is_ci();
            cmd_inspect::run(&mut ui, target)
        }
        Command::Defend { target } => cmd_defend::run(&mut ui, target),
        Command::Protect { command } => cmd_protect::run(&mut ui, command),
        Command::Findings(a) => cmd_results::findings(a),
        Command::Report { command } => cmd_results::report(command),
        Command::Quarantine { command } => cmd_results::quarantine(&mut ui, command),
        Command::Version => {
            cmd_init::version();
            Ok(code::OK)
        }
    }
}

fn main() {
    let cli = Cli::parse();
    let exit = match run(cli) {
        Ok(c) => c,
        Err(e) => report_error(&e),
    };
    std::process::exit(exit);
}

fn report_error(e: &CliError) -> i32 {
    eprintln!("error: {}", e.message);
    if let Some(h) = &e.hint {
        eprintln!("hint: {h}");
    }
    e.code
}
