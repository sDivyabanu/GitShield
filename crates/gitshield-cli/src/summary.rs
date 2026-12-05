//! Human-readable scan summaries (stdout).

use crate::context::written_lines;
use gitshield_core::{Policy, ScanReport, ScanStatus, Severity, Verdict};
use gitshield_report::WrittenReports;

fn trunc(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(n.saturating_sub(1)).collect();
        t.push('…');
        t
    }
}

pub fn print_summary(
    report: &ScanReport,
    policy: &Policy,
    verdict: Verdict,
    written: &WrittenReports,
) {
    println!();
    println!("GitShield {}", report.kind.title());
    println!("  Scope:    {}", report.scope.join(", "));
    println!(
        "  Status:   {}",
        match report.status {
            ScanStatus::Complete => "all checks completed",
            ScanStatus::Incomplete => "INCOMPLETE — some checks could not run (see below)",
        }
    );
    println!(
        "  Risk:     {} (score {}/100)",
        report.risk.level.label(),
        report.risk.score
    );
    let counts: Vec<String> = Severity::ALL
        .iter()
        .rev()
        .map(|s| (s, report.count(*s)))
        .filter(|(_, n)| *n > 0)
        .map(|(s, n)| format!("{n} {}", s.as_str()))
        .collect();
    println!(
        "  Findings: {}",
        if counts.is_empty() {
            "none".to_string()
        } else {
            counts.join(", ")
        }
    );
    println!(
        "  Verdict:  {} (fails on {}+ severity with {}+ confidence, or confirmed malware)",
        verdict.label(),
        policy.fail_severity.as_str(),
        policy.fail_confidence.as_str()
    );

    if !report.findings.is_empty() {
        println!();
        println!("Top findings:");
        for f in report.findings.iter().take(15) {
            let blocking = if policy.is_blocking(f) { "!" } else { " " };
            println!(
                " {blocking}{:<15} {:<8} {:<9} {}",
                f.id,
                f.severity.as_str(),
                f.confidence.as_str(),
                trunc(&f.title, 70)
            );
            println!("  {:<15} {}", "", trunc(&f.resource.display(), 90));
        }
        if report.findings.len() > 15 {
            println!(
                "  … {} more in the report (`gitshield findings`).",
                report.findings.len() - 15
            );
        }
    }

    let rotate: Vec<_> = report.credentials_to_rotate().collect();
    if !rotate.is_empty() {
        println!();
        println!("Credentials to revoke and rotate now ({}):", rotate.len());
        for f in rotate.iter().take(10) {
            println!("  - {} ({})", f.title, trunc(&f.resource.display(), 80));
        }
    }

    let incomplete: Vec<_> = report.incomplete_checks().collect();
    if !incomplete.is_empty() {
        println!();
        println!("Checks that did not fully run:");
        for c in incomplete.iter().take(15) {
            println!(
                "  - {} [{}]: {}",
                c.check,
                c.status.as_str(),
                trunc(&c.detail, 110)
            );
        }
    }

    if report.findings.is_empty() {
        println!();
        println!(
            "No issues were observed by the checks that ran. This is not a guarantee: \
             GitShield can only detect what its rules and data sources cover."
        );
    }
    let quarantinable = report
        .findings
        .iter()
        .filter(|f| {
            f.cleanup.available && f.cleanup.action == gitshield_core::CleanupAction::Quarantine
        })
        .count();
    let patchable = report
        .findings
        .iter()
        .filter(|f| {
            f.cleanup.available
                && f.cleanup.action == gitshield_core::CleanupAction::RemediationPatch
        })
        .count();
    let machine = matches!(
        report.kind,
        gitshield_core::ScanKind::Machine | gitshield_core::ScanKind::Everything
    );
    if quarantinable > 0 && machine {
        println!();
        println!(
            "{quarantinable} file(s) can be quarantined (reversibly): gitshield defend machine"
        );
    }
    if patchable > 0 {
        if let Some(repo) = report.context.repositories.first() {
            println!();
            println!("{patchable} finding(s) can be fixed by pull request: gitshield defend repository {repo}");
        }
    }
    println!();
    for l in written_lines(written) {
        println!("{l}");
    }
}
