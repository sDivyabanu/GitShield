//! `gitshield findings`, `gitshield report create` and `gitshield quarantine`.

use crate::cmd_inspect::OutputArgs;
use crate::context::{load_state, written_lines, App};
use crate::error::{code, CliError, CliResult};
use crate::ui::Ui;
use clap::{Args, Subcommand, ValueEnum};
use gitshield_core::config::quarantine_dir;
use gitshield_core::{Confidence, Finding, ScanKind, ScanReport, Severity};
use gitshield_machine::quarantine::Vault;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
pub enum KindArg {
    Machine,
    Account,
    Repository,
    Directory,
    Everything,
}

impl From<KindArg> for ScanKind {
    fn from(k: KindArg) -> ScanKind {
        match k {
            KindArg::Machine => ScanKind::Machine,
            KindArg::Account => ScanKind::Account,
            KindArg::Repository => ScanKind::Repository,
            KindArg::Directory => ScanKind::Directory,
            KindArg::Everything => ScanKind::Everything,
        }
    }
}

const ALL_KINDS: [KindArg; 5] = [
    KindArg::Machine,
    KindArg::Account,
    KindArg::Repository,
    KindArg::Directory,
    KindArg::Everything,
];

#[derive(Args, Debug)]
pub struct FindingsArgs {
    /// Only show findings from the latest scan of this kind.
    #[arg(long, value_enum)]
    pub kind: Option<KindArg>,
    /// Minimum severity: info, low, medium, high, critical.
    #[arg(long, default_value = "info")]
    pub severity: String,
    /// Minimum confidence: low, medium, high, confirmed.
    #[arg(long, default_value = "low")]
    pub confidence: String,
    /// Show full details for one finding id.
    #[arg(long, value_name = "FINDING-ID")]
    pub id: Option<String>,
    /// Print JSON instead of a table.
    #[arg(long)]
    pub json: bool,
}

fn latest_reports(kind: Option<KindArg>) -> CliResult<Vec<ScanReport>> {
    let kinds: Vec<KindArg> = match kind {
        Some(k) => vec![k],
        None => ALL_KINDS.to_vec(),
    };
    let mut out = Vec::new();
    for k in kinds {
        if let Some(r) = load_state(k.into())? {
            out.push(r);
        }
    }
    Ok(out)
}

fn print_details(f: &Finding) {
    println!("{}  {}", f.id, f.title);
    println!("  Rule:           {}", f.rule_id);
    println!(
        "  Severity:       {} (confidence {})",
        f.severity.as_str(),
        f.confidence.as_str()
    );
    println!("  Classification: {}", f.classification());
    println!("  Category:       {}", f.category.label());
    println!("  Detected by:    {} {}", f.method.as_str(), f.detector);
    println!("  Location:       {}", f.resource.display());
    if let Some(ev) = f.evidence.as_deref().filter(|e| !e.is_empty()) {
        println!("  Evidence:       {ev}");
    }
    println!("  Why it matters: {}", f.explanation);
    println!("  What to do:     {}", f.recommendation);
    println!(
        "  Cleanup:        {} — {}",
        if f.cleanup.available {
            "available"
        } else {
            "not automatic"
        },
        f.cleanup.reason
    );
    if f.rotate_credential {
        println!(
            "  Credential:     revoke and rotate it; removing it from files does not invalidate it"
        );
    }
    for r in &f.references {
        println!("  Reference:      {r}");
    }
}

pub fn findings(args: FindingsArgs) -> CliResult {
    let min_sev = Severity::parse(&args.severity)
        .ok_or_else(|| CliError::usage(format!("unknown severity '{}'", args.severity)))?;
    let min_conf = Confidence::parse(&args.confidence)
        .ok_or_else(|| CliError::usage(format!("unknown confidence '{}'", args.confidence)))?;
    let reports = latest_reports(args.kind)?;
    if reports.is_empty() {
        return Err(CliError::usage("no scan results yet").with_hint(
            "Run `gitshield inspect machine` (or account / repository / directory) first.",
        ));
    }
    if let Some(id) = &args.id {
        let found = reports
            .iter()
            .flat_map(|r| r.findings.iter())
            .find(|f| &f.id == id);
        return match found {
            Some(f) if args.json => {
                println!(
                    "{}",
                    serde_json::to_string_pretty(f)
                        .map_err(|e| CliError::general(e.to_string()))?
                );
                Ok(code::OK)
            }
            Some(f) => {
                print_details(f);
                Ok(code::OK)
            }
            None => Err(CliError::usage(format!(
                "no finding {id} in the latest results"
            ))),
        };
    }
    let mut rows: Vec<(&ScanReport, &Finding)> = reports
        .iter()
        .flat_map(|r| r.findings.iter().map(move |f| (r, f)))
        .filter(|(_, f)| f.severity >= min_sev && f.confidence >= min_conf)
        .collect();
    rows.sort_by(|a, b| {
        b.1.severity
            .cmp(&a.1.severity)
            .then(b.1.confidence.cmp(&a.1.confidence))
    });
    if args.json {
        let list: Vec<&Finding> = rows.iter().map(|(_, f)| *f).collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&list).map_err(|e| CliError::general(e.to_string()))?
        );
        return Ok(code::OK);
    }
    for r in &reports {
        println!(
            "{} — {} ({}){}",
            r.kind.title(),
            r.finished_at.format("%Y-%m-%d %H:%M UTC"),
            r.scope.join(", "),
            if r.status == gitshield_core::ScanStatus::Incomplete {
                " [incomplete]"
            } else {
                ""
            }
        );
    }
    println!();
    if rows.is_empty() {
        println!("No findings match the filters.");
        return Ok(code::OK);
    }
    println!(
        "{:<16} {:<8} {:<9} {:<10} TITLE / LOCATION",
        "ID", "SEVERITY", "CONFIDENCE", "CLEANUP"
    );
    for (_, f) in &rows {
        let cleanup = if f.cleanup.available {
            match f.cleanup.action {
                gitshield_core::CleanupAction::Quarantine => "quarantine",
                gitshield_core::CleanupAction::RemediationPatch => "pr-fix",
                _ => "-",
            }
        } else if f.cleanup.action == gitshield_core::CleanupAction::Manual {
            "manual"
        } else {
            "-"
        };
        println!(
            "{:<16} {:<8} {:<10} {:<10} {}",
            f.id,
            f.severity.as_str(),
            f.confidence.as_str(),
            cleanup,
            f.title
        );
        println!("{:<47} {}", "", f.resource.display());
    }
    println!();
    println!(
        "{} finding(s). Details: gitshield findings --id <FINDING-ID>",
        rows.len()
    );
    Ok(code::OK)
}

#[derive(Subcommand, Debug)]
pub enum ReportCommand {
    /// Create HTML/JSON report files from a saved JSON report or the latest scan.
    Create(ReportCreateArgs),
}

#[derive(Args, Debug)]
pub struct ReportCreateArgs {
    /// JSON report written by GitShield.
    #[arg(long, value_name = "FILE", conflicts_with = "kind")]
    pub from: Option<PathBuf>,
    /// Use the latest scan of this kind.
    #[arg(long, value_enum)]
    pub kind: Option<KindArg>,
    #[command(flatten)]
    pub out: OutputArgs,
}

pub fn report(cmd: ReportCommand) -> CliResult {
    let ReportCommand::Create(a) = cmd;
    let app = App::load()?;
    let report = match (&a.from, a.kind) {
        (Some(p), _) => gitshield_report::load_json(p)?,
        (None, Some(k)) => load_state(k.into())?.ok_or_else(|| {
            CliError::usage(format!("no saved {} scan", ScanKind::from(k).as_str()))
        })?,
        (None, None) => {
            // Most recent of any kind.
            latest_reports(None)?
                .into_iter()
                .max_by_key(|r| r.finished_at)
                .ok_or_else(|| {
                    CliError::usage("no scan results yet; run `gitshield inspect ...` first")
                })?
        }
    };
    let policy = app.config.policy.policy()?;
    let out = a.out.resolve(&app);
    let written = gitshield_report::write_reports(&report, &out.dir, out.format, &policy)?;
    println!(
        "Report for {} ({}):",
        report.kind.title(),
        report.scope.join(", ")
    );
    for l in written_lines(&written) {
        println!("{l}");
    }
    Ok(code::OK)
}

#[derive(Subcommand, Debug)]
pub enum QuarantineCommand {
    /// List quarantined files.
    List,
    /// Restore a quarantined file to its original location (never overwrites).
    Restore {
        /// Finding id shown by `gitshield quarantine list`.
        finding_id: String,
    },
}

pub fn quarantine(ui: &mut Ui, cmd: QuarantineCommand) -> CliResult {
    let vault = Vault::open(&quarantine_dir()).map_err(|e| CliError::general(e.to_string()))?;
    match cmd {
        QuarantineCommand::List => {
            let entries = vault.list().map_err(|e| CliError::general(e.to_string()))?;
            if entries.is_empty() {
                println!("The quarantine is empty ({}).", vault.dir().display());
                return Ok(code::OK);
            }
            println!(
                "{:<16} {:<20} {:<10} ORIGINAL PATH / FINDING",
                "FINDING ID", "QUARANTINED (UTC)", "STATE"
            );
            for e in &entries {
                println!(
                    "{:<16} {:<20} {:<10} {}",
                    e.finding_id,
                    e.quarantined_at.format("%Y-%m-%d %H:%M"),
                    if e.restored_at.is_some() {
                        "restored"
                    } else {
                        "held"
                    },
                    e.original_path
                );
                println!(
                    "{:<48} {} ({}, sha256 {}…)",
                    "",
                    e.title,
                    e.rule_id,
                    &e.sha256[..e.sha256.len().min(16)]
                );
            }
            Ok(code::OK)
        }
        QuarantineCommand::Restore { finding_id } => {
            if !gitshield_core::finding::is_valid_finding_id(&finding_id) {
                return Err(CliError::usage(format!(
                    "'{finding_id}' is not a GitShield finding id (GS-XXXXXXXXXXXX)"
                )));
            }
            let entries = vault.list().map_err(|e| CliError::general(e.to_string()))?;
            let entry = entries
                .iter()
                .find(|e| e.finding_id == finding_id && e.restored_at.is_none())
                .ok_or_else(|| CliError::usage(format!("{finding_id} is not in the quarantine")))?;
            ui.info(&format!(
                "Restoring {} — flagged as: {} ({}).",
                entry.original_path, entry.title, entry.rule_id
            ));
            if !ui.confirm("Restore this file? It was quarantined because it looked dangerous.")? {
                return Err(CliError::usage("cancelled; nothing was restored"));
            }
            let restored = vault
                .restore(&finding_id)
                .map_err(|e| CliError::general(e.to_string()))?;
            println!("Restored {} (hash verified).", restored.original_path);
            Ok(code::OK)
        }
    }
}
