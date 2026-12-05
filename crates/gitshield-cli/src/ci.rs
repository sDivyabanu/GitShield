//! GitHub Actions integration: job summary and annotations.
//!
//! Only titles, severities and locations are published; evidence (which may
//! include redacted fragments of code) stays in the report artifact.

use gitshield_core::{Finding, Policy, ResourceKind, ScanReport, Verdict};
use gitshield_report::WrittenReports;
use std::io::Write;

/// Escape data for a workflow command message.
pub fn escape_data(s: &str) -> String {
    s.replace('%', "%25")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
}

/// Escape a workflow command property value.
pub fn escape_property(s: &str) -> String {
    escape_data(s).replace(':', "%3A").replace(',', "%2C")
}

fn md(s: &str) -> String {
    s.replace('|', r"\|")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace(['\r', '\n'], " ")
}

pub fn annotation(f: &Finding, blocking: bool) -> Option<String> {
    if !matches!(
        f.resource.kind,
        ResourceKind::File | ResourceKind::Workflow | ResourceKind::Dependency
    ) {
        return None;
    }
    let level = if blocking { "error" } else { "warning" };
    let mut props = format!("file={}", escape_property(&f.resource.location));
    if let Some(l) = f.resource.line {
        props.push_str(&format!(",line={l}"));
    }
    props.push_str(&format!(
        ",title={}",
        escape_property(&format!(
            "GitShield {} ({})",
            f.rule_id,
            f.severity.as_str()
        ))
    ));
    Some(format!("::{level} {props}::{}", escape_data(&f.title)))
}

pub fn summary_markdown(report: &ScanReport, policy: &Policy, verdict: Verdict) -> String {
    let mut s = String::new();
    s.push_str(&format!("## GitShield: {}\n\n", verdict.label()));
    s.push_str(&format!(
        "**{}** · risk {} ({}/100) · {} finding(s) · scan {}\n\n",
        md(&report.scope.join(", ")),
        report.risk.level.label(),
        report.risk.score,
        report.findings.len(),
        if report.status == gitshield_core::ScanStatus::Complete {
            "complete"
        } else {
            "**incomplete**"
        }
    ));
    if !report.findings.is_empty() {
        s.push_str("| | Severity | Confidence | Finding | Location |\n|---|---|---|---|---|\n");
        for f in report.findings.iter().take(30) {
            s.push_str(&format!(
                "| {} | {} | {} | {} | `{}` |\n",
                if policy.is_blocking(f) {
                    "❌"
                } else {
                    "⚠️"
                },
                f.severity.as_str(),
                f.confidence.as_str(),
                md(&f.title),
                md(&f.resource.display()).replace('`', "'")
            ));
        }
        if report.findings.len() > 30 {
            s.push_str(&format!(
                "\n…and {} more in the report artifact.\n",
                report.findings.len() - 30
            ));
        }
    } else {
        s.push_str("No issues were observed by the checks that ran.\n");
    }
    let incomplete: Vec<_> = report.incomplete_checks().collect();
    if !incomplete.is_empty() {
        s.push_str("\n### Checks that did not fully run\n\n");
        for c in incomplete {
            s.push_str(&format!(
                "- {} ({}): {}\n",
                md(&c.check),
                c.status.as_str(),
                md(&c.detail)
            ));
        }
    }
    let rotate = report.credentials_to_rotate().count();
    if rotate > 0 {
        s.push_str(&format!(
            "\n> **{rotate} credential(s) were exposed.** Revoke and rotate them; deleting them from the code does not invalidate them.\n"
        ));
    }
    s.push_str("\nFull HTML and JSON reports are attached to this run as artifacts.\n");
    s
}

/// Emit annotations and append the job summary.
pub fn publish(report: &ScanReport, policy: &Policy, verdict: Verdict, _written: &WrittenReports) {
    for f in report.findings.iter().take(50) {
        if let Some(a) = annotation(f, policy.is_blocking(f)) {
            println!("{a}");
        }
    }
    if let Some(path) = std::env::var_os("GITHUB_STEP_SUMMARY") {
        if let Ok(mut file) = std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(path)
        {
            let _ = file.write_all(summary_markdown(report, policy, verdict).as_bytes());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gitshield_core::{Category, Confidence, Resource, Severity};

    #[test]
    fn workflow_command_injection_is_escaped() {
        let f = Finding::builder("GS-X", "evil\n::add-mask::x")
            .severity(Severity::High)
            .confidence(Confidence::High)
            .category(Category::SuspiciousCode)
            .resource(Resource::file("a,b:c%.sh").with_line(3))
            .build();
        let a = annotation(&f, true).unwrap();
        assert!(a.starts_with("::error file=a%2Cb%3Ac%25.sh,line=3,title=GitShield GS-X (high)::"));
        assert!(!a.contains('\n'));
        assert!(a.ends_with("evil%0A::add-mask::x"));
    }

    #[test]
    fn markdown_is_neutralized() {
        let f = Finding::builder("GS-X", "a|b<script>")
            .resource(Resource::file("x.sh"))
            .build();
        let mut r = ScanReport::new(gitshield_core::ScanKind::Directory, "t");
        r.findings.push(f);
        r.finalize();
        let m = summary_markdown(&r, &Policy::default(), Verdict::Warn);
        assert!(m.contains(r"a\|b&lt;script&gt;"));
    }
}
