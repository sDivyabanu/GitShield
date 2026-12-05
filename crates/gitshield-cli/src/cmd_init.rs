//! `gitshield init` and `gitshield version`.

use crate::error::{code, CliError, CliResult};
use crate::ui::Ui;
use clap::Args;
use gitshield_core::config::{gitshield_home, user_config_path, UserConfig};
use gitshield_engine::external::find_executable;

#[derive(Args, Debug)]
pub struct InitArgs {
    /// Overwrite an existing configuration file with defaults.
    #[arg(long)]
    pub force: bool,
    /// Skip the GitHub credential check.
    #[arg(long)]
    pub offline: bool,
}

const CONFIG_HEADER: &str = "# GitShield configuration.\n\
# Credentials are never stored here: GitShield reads GITSHIELD_GITHUB_TOKEN,\n\
# GH_TOKEN, GITHUB_TOKEN or the GitHub CLI login at run time.\n\
# See docs/configuration.md for every option.\n\n";

pub fn run(ui: &mut Ui, args: InitArgs) -> CliResult {
    let home = gitshield_home();
    for sub in ["", "state", "reports", "quarantine", "signatures"] {
        let d = home.join(sub);
        std::fs::create_dir_all(&d)
            .map_err(|e| CliError::general(format!("cannot create {}: {e}", d.display())))?;
    }
    println!("GitShield data directory: {}", home.display());

    let cfg_path = user_config_path();
    if cfg_path.exists() && !args.force {
        UserConfig::load(&cfg_path)?;
        println!(
            "Configuration:            {} (existing, valid)",
            cfg_path.display()
        );
    } else {
        if cfg_path.exists()
            && !ui.confirm(&format!("Replace {} with defaults?", cfg_path.display()))?
        {
            return Err(CliError::usage(
                "cancelled; the configuration was not changed",
            ));
        }
        let cfg = UserConfig {
            osv_lookups: Some(true),
            ..UserConfig::default()
        };
        let text = format!("{CONFIG_HEADER}{}", cfg.to_toml());
        std::fs::write(&cfg_path, text)
            .map_err(|e| CliError::general(format!("cannot write {}: {e}", cfg_path.display())))?;
        println!("Configuration:            {} (created)", cfg_path.display());
    }

    println!();
    println!("Tools:");
    for (tool, purpose, required) in [
        ("git", "repository history and change analysis", true),
        ("gh", "GitHub sign-in (`gh auth login`)", false),
        ("gitleaks", "additional secret detection", false),
        ("semgrep", "additional static analysis", false),
    ] {
        match find_executable(tool) {
            Some(p) => println!("  [found]   {tool:<9} {}", p.display()),
            None => println!(
                "  [{}] {tool:<9} {purpose}",
                if required { "MISSING" } else { "missing" }
            ),
        }
    }

    if !args.offline {
        println!();
        ui.step("Checking GitHub credentials");
        match gitshield_github::resolve_credentials() {
            Ok(creds) => {
                let source = creds.source.describe();
                let gh = gitshield_github::GitHub::new(creds, None);
                match gh.whoami() {
                    Ok(w) => {
                        ui.done();
                        println!("GitHub:   signed in as {} via {source}", w.login);
                    }
                    Err(e) => {
                        ui.done();
                        println!("GitHub:   credentials from {source} could not be verified: {e}");
                    }
                }
            }
            Err(e) => {
                ui.done();
                println!("GitHub:   not configured — {e}");
            }
        }
    }
    println!();
    println!("Next steps:");
    println!("  gitshield inspect machine                  one-time inspection of this computer");
    println!("  gitshield inspect account                  audit your GitHub account");
    println!("  gitshield inspect repository OWNER/REPO    inspect a repository");
    println!(
        "  gitshield protect install --all --central  automatic protection with GitHub Actions"
    );
    Ok(code::OK)
}

pub fn version() {
    let rules = gitshield_engine::rules::RuleSet::builtin()
        .map(|r| r.version())
        .unwrap_or_else(|e| format!("invalid ({e})"));
    println!("gitshield {}", env!("CARGO_PKG_VERSION"));
    println!("rules:          {rules}");
    println!(
        "report schema:  {}",
        gitshield_core::report::REPORT_SCHEMA_VERSION
    );
    println!(
        "platform:       {}-{}",
        std::env::consts::OS,
        std::env::consts::ARCH
    );
}
