//! Standalone HTML security report.
//!
//! The document is self-contained (inline CSS, inline SVG logo), contains no
//! JavaScript, and declares a Content-Security-Policy that forbids scripts and
//! remote resources. Every piece of scanned data is HTML-escaped.

use gitshield_core::finding::{Category, CleanupStatus, Finding, Severity};
use gitshield_core::report::{ActionOutcome, CoverageStatus, ScanReport, ScanStatus};
use gitshield_core::scoring::{Policy, RiskLevel};
use std::fmt::Write;

/// Escape text for HTML element content and attribute values.
pub fn escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 16);
    for c in input.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            '`' => out.push_str("&#96;"),
            c if c.is_control() && c != '\n' && c != '\t' => out.push('\u{FFFD}'),
            c => out.push(c),
        }
    }
    out
}

const STYLE: &str = r#"
:root{--bg:#f4f6f9;--panel:#fff;--text:#14213d;--muted:#4b5567;--border:#d7dce5;--brand:#0b3d91;--brand2:#1c6dd0;
--crit:#8b1a1a;--high:#b3400a;--med:#8a5a00;--low:#1d4ed8;--info:#4b5563;--ok:#166534}
@media (prefers-color-scheme:dark){:root{--bg:#0f1520;--panel:#172131;--text:#e7ecf3;--muted:#a9b4c4;--border:#2c3a50;--brand:#8fb8ff;--brand2:#5aa0ff}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:15px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif}
header.top{background:linear-gradient(120deg,#0b3d91,#1c6dd0);color:#fff;padding:22px 32px}
header.top .row{display:flex;align-items:center;gap:16px;flex-wrap:wrap;max-width:1180px;margin:0 auto}
header.top h1{margin:0;font-size:22px;letter-spacing:.2px}
header.top .tag{opacity:.9;font-size:13px}
header.top .meta{margin-left:auto;text-align:right;font-size:13px;opacity:.95}
main{max-width:1180px;margin:0 auto;padding:24px 32px 48px}
section{background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:20px 22px;margin:0 0 20px}
h2{font-size:18px;margin:0 0 12px;color:var(--brand)}
h3{font-size:15px;margin:16px 0 8px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:14px}
.card{border:1px solid var(--border);border-radius:10px;padding:14px 16px;background:var(--panel)}
.card .k{font-size:12px;text-transform:uppercase;letter-spacing:.6px;color:var(--muted)}
.card .v{font-size:26px;font-weight:700;margin-top:4px}
.card.alert{border-color:var(--crit)} .card.alert .v{color:var(--crit)}
.verdict{display:inline-block;padding:4px 12px;border-radius:999px;font-weight:700;color:#fff}
.verdict.FAIL{background:var(--crit)} .verdict.WARN{background:var(--med)} .verdict.PASS{background:var(--ok)} .verdict.INCONCLUSIVE{background:#5b21b6}
.sev{display:inline-block;min-width:74px;text-align:center;padding:2px 8px;border-radius:6px;font-size:12px;font-weight:700;color:#fff;text-transform:uppercase}
.sev.critical{background:var(--crit)} .sev.high{background:var(--high)} .sev.medium{background:var(--med)} .sev.low{background:var(--low)} .sev.info{background:var(--info)}
.pill{display:inline-block;padding:1px 8px;border-radius:999px;font-size:12px;border:1px solid var(--border);color:var(--muted)}
.pill.confirmed{border-color:var(--crit);color:var(--crit);font-weight:700}
.bars{display:grid;gap:8px}
.bar{display:grid;grid-template-columns:90px 1fr 40px;align-items:center;gap:10px}
.bar .track{background:var(--bg);border-radius:6px;height:14px;overflow:hidden;border:1px solid var(--border)}
.bar .fill{height:100%}
table{width:100%;border-collapse:collapse;font-size:14px}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--border);vertical-align:top}
th{font-size:12px;text-transform:uppercase;letter-spacing:.5px;color:var(--muted)}
td.wrap,code{word-break:break-word}
code,pre{font-family:ui-monospace,SFMono-Regular,Consolas,"Liberation Mono",monospace;font-size:13px}
pre{white-space:pre-wrap;word-break:break-word;background:var(--bg);border:1px solid var(--border);border-radius:8px;padding:10px 12px;margin:8px 0}
details.finding{border:1px solid var(--border);border-radius:8px;margin:10px 0;background:var(--panel)}
details.finding>summary{cursor:pointer;padding:10px 12px;display:flex;gap:10px;align-items:center;flex-wrap:wrap;list-style:none}
details.finding>summary::-webkit-details-marker{display:none}
details.finding>summary::before{content:"\25B8";color:var(--muted)}
details.finding[open]>summary::before{content:"\25BE"}
details.finding .body{padding:0 16px 14px}
.title{font-weight:600}
.loc{color:var(--muted);font-size:13px}
.st-completed,.st-succeeded{color:var(--ok);font-weight:600}
.st-failed{color:var(--crit);font-weight:700}
.st-partial{color:var(--med);font-weight:700}
.st-skipped,.st-unsupported,.st-dry-run{color:var(--muted)}
.notice{border-left:4px solid var(--brand2);padding:10px 14px;background:var(--bg);border-radius:6px;margin:10px 0}
.notice.warn{border-color:var(--med)}
.notice.bad{border-color:var(--crit)}
ul.tight{margin:6px 0;padding-left:20px}
footer{color:var(--muted);font-size:12px;text-align:center;padding:12px}
@media (max-width:700px){main{padding:16px}header.top{padding:16px}header.top .meta{text-align:left;margin-left:0}.bar{grid-template-columns:70px 1fr 30px}th:nth-child(4),td:nth-child(4){display:none}}
@media print{body{background:#fff;color:#000}header.top{background:#0b3d91 !important;-webkit-print-color-adjust:exact;print-color-adjust:exact}
section{break-inside:avoid-page;border-color:#999}details.finding{break-inside:avoid}details.finding::details-content{content-visibility:visible;display:block}
details.finding .body{display:block}.sev,.verdict{-webkit-print-color-adjust:exact;print-color-adjust:exact}}
"#;

const LOGO: &str = r##"<svg width="40" height="44" viewBox="0 0 40 44" aria-hidden="true"><path d="M20 2 4 8v12c0 11 7 19 16 22 9-3 16-11 16-22V8L20 2z" fill="#fff" opacity=".95"/><path d="M20 7 9 11v9c0 8 5 14 11 16 6-2 11-8 11-16v-9L20 7z" fill="#1c6dd0"/><path d="m14 21 4.5 4.5L27 17" stroke="#fff" stroke-width="3" fill="none" stroke-linecap="round" stroke-linejoin="round"/></svg>"##;

fn sev_badge(s: Severity) -> String {
    format!("<span class=\"sev {0}\">{0}</span>", s.as_str())
}

fn sev_color(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "var(--crit)",
        Severity::High => "var(--high)",
        Severity::Medium => "var(--med)",
        Severity::Low => "var(--low)",
        Severity::Info => "var(--info)",
    }
}

fn status_class(s: &str) -> String {
    format!("st-{}", s.replace(' ', "-"))
}

/// Render a complete HTML document for a report.
pub fn render(report: &ScanReport, policy: &Policy) -> String {
    let mut h = String::with_capacity(64 * 1024);
    let verdict = policy.evaluate(&report.findings, report.status == ScanStatus::Complete);
    let title = format!("GitShield — {}", report.kind.title());
    let _ = write!(
        h,
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'\">\n\
<meta name=\"referrer\" content=\"no-referrer\">\n<meta name=\"generator\" content=\"gitshield {ver}\">\n\
<title>{title}</title>\n<style>{STYLE}</style>\n</head>\n<body>\n",
        ver = escape(&report.tool.version),
        title = escape(&title),
    );

    // 1-4: branding, time, scope, context.
    let _ = write!(
        h,
        "<header class=\"top\"><div class=\"row\">{LOGO}<div><h1>GitShield</h1><div class=\"tag\">Protect every commit. Secure every repository.</div></div>\
<div class=\"meta\"><div><strong>{kind}</strong></div><div>Started {start} UTC</div><div>Finished {end} UTC</div><div>Report ID {id}</div></div></div></header>\n<main>\n",
        kind = escape(report.kind.title()),
        start = report.started_at.format("%Y-%m-%d %H:%M:%S"),
        end = report.finished_at.format("%Y-%m-%d %H:%M:%S"),
        id = escape(&report.id),
    );

    // 7: overall summary.
    let incomplete: Vec<_> = report.incomplete_checks().collect();
    let rotate: Vec<&Finding> = report.credentials_to_rotate().collect();
    let unresolved: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|f| {
            f.severity >= Severity::Medium
                && !matches!(
                    f.cleanup.status,
                    CleanupStatus::Completed | CleanupStatus::NotApplicable
                )
        })
        .collect();
    let _ = write!(
        h,
        "<section aria-labelledby=\"s-summary\"><h2 id=\"s-summary\">Security summary</h2>"
    );
    let _ = write!(
        h,
        "<p>Policy verdict: <span class=\"verdict {v}\">{v}</span> &nbsp; Risk: <strong>{level}</strong> (score {score}/100)</p>",
        v = verdict.label(),
        level = escape(report.risk.level.label()),
        score = report.risk.score
    );
    if report.status == ScanStatus::Incomplete {
        h.push_str("<div class=\"notice bad\"><strong>Incomplete scan.</strong> One or more checks failed or ran only partially. The absence of findings in the affected areas proves nothing — see <em>Failed or incomplete checks</em>.</div>");
    }
    if report.risk.level == RiskLevel::NoneObserved {
        h.push_str("<div class=\"notice\">No issues were observed by the checks that ran. This is not a guarantee that the system or repository is free of malware or vulnerabilities; it reflects only the checks, rules and access listed in this report.</div>");
    }
    let _ = write!(
        h,
        "<div class=\"cards\">\
<div class=\"card\"><div class=\"k\">Findings</div><div class=\"v\">{total}</div></div>\
<div class=\"card{ca}\"><div class=\"k\">Confirmed malicious</div><div class=\"v\">{conf}</div></div>\
<div class=\"card{cb}\"><div class=\"k\">Critical / High</div><div class=\"v\">{ch}</div></div>\
<div class=\"card{cc}\"><div class=\"k\">Credentials to rotate</div><div class=\"v\">{rot}</div></div>\
<div class=\"card{cd}\"><div class=\"k\">Incomplete checks</div><div class=\"v\">{inc}</div></div>\
<div class=\"card\"><div class=\"k\">Risk score</div><div class=\"v\">{score}</div></div></div>",
        total = report.findings.len(),
        conf = report.risk.confirmed_malicious,
        ca = if report.risk.confirmed_malicious > 0 { " alert" } else { "" },
        ch = report.count(Severity::Critical) + report.count(Severity::High),
        cb = if report.count(Severity::Critical) + report.count(Severity::High) > 0 { " alert" } else { "" },
        rot = rotate.len(),
        cc = if rotate.is_empty() { "" } else { " alert" },
        inc = incomplete.len(),
        cd = if incomplete.is_empty() { "" } else { " alert" },
        score = report.risk.score,
    );
    if !report.risk.contributions.is_empty() {
        h.push_str("<h3>Why this score</h3><table><thead><tr><th>Category</th><th>Findings</th><th>Points</th></tr></thead><tbody>");
        for c in &report.risk.contributions {
            let _ = write!(
                h,
                "<tr><td>{}</td><td>{}</td><td>{:.1}</td></tr>",
                escape(&c.category),
                c.findings,
                c.points
            );
        }
        h.push_str("</tbody></table><p class=\"loc\">Score = Σ severity weight (critical 40, high 20, medium 8, low 2) × confidence factor (confirmed 1.0, high 0.85, medium 0.6, low 0.3), capped at 100.</p>");
    }
    h.push_str("</section>\n");

    // 3-6: scope, context, repositories, coverage.
    h.push_str("<section aria-labelledby=\"s-scope\"><h2 id=\"s-scope\">Scope and context</h2><table><tbody>");
    let _ = write!(
        h,
        "<tr><th>Scope</th><td class=\"wrap\">{}</td></tr>",
        escape(&report.scope.join(", "))
    );
    let _ = write!(
        h,
        "<tr><th>Operating system</th><td>{}</td></tr>",
        escape(&report.context.os)
    );
    if let Some(host) = &report.context.hostname {
        let _ = write!(h, "<tr><th>Host</th><td>{}</td></tr>", escape(host));
    }
    if let Some(acct) = &report.context.github_account {
        let _ = write!(
            h,
            "<tr><th>GitHub account</th><td>{}</td></tr>",
            escape(acct)
        );
    }
    if let Some(auth) = &report.context.auth_method {
        let _ = write!(
            h,
            "<tr><th>Authentication</th><td>{}</td></tr>",
            escape(auth)
        );
    }
    if let Some(ev) = &report.context.ci_event {
        let _ = write!(h, "<tr><th>CI event</th><td>{}</td></tr>", escape(ev));
    }
    let _ = write!(
        h,
        "<tr><th>GitShield</th><td>{} {} · rules {}</td></tr></tbody></table>",
        escape(&report.tool.name),
        escape(&report.tool.version),
        escape(&report.tool.rules_version)
    );
    if !report.context.repositories.is_empty() {
        let _ = write!(
            h,
            "<h3>Repositories scanned ({})</h3><ul class=\"tight\">",
            report.context.repositories.len()
        );
        for r in &report.context.repositories {
            let _ = write!(h, "<li><code>{}</code></li>", escape(r));
        }
        h.push_str("</ul>");
    }
    h.push_str("<h3>Coverage</h3><table><thead><tr><th>Check</th><th>Target</th><th>Status</th><th>Detail</th></tr></thead><tbody>");
    for c in &report.coverage {
        let _ = write!(
            h,
            "<tr><td>{}</td><td class=\"wrap\"><code>{}</code></td><td class=\"{}\">{}</td><td class=\"wrap\">{}</td></tr>",
            escape(&c.check),
            escape(&c.target),
            status_class(c.status.as_str()),
            c.status.as_str(),
            escape(&c.detail)
        );
    }
    h.push_str("</tbody></table>");
    if !report.notes.is_empty() {
        h.push_str("<h3>Notes and limitations</h3><ul class=\"tight\">");
        for n in &report.notes {
            let _ = write!(h, "<li>{}</li>", escape(n));
        }
        h.push_str("</ul>");
    }
    h.push_str("</section>\n");

    // 8: findings by severity.
    h.push_str("<section aria-labelledby=\"s-sev\"><h2 id=\"s-sev\">Findings by severity</h2><div class=\"bars\">");
    let max = Severity::ALL
        .iter()
        .map(|s| report.count(*s))
        .max()
        .unwrap_or(0)
        .max(1);
    for s in Severity::ALL {
        let n = report.count(s);
        let _ = write!(
            h,
            "<div class=\"bar\">{}<div class=\"track\" role=\"img\" aria-label=\"{} {} findings\"><div class=\"fill\" style=\"width:{}%;background:{}\"></div></div><strong>{}</strong></div>",
            sev_badge(s),
            n,
            s.as_str(),
            n * 100 / max,
            sev_color(s),
            n
        );
    }
    h.push_str("</div></section>\n");

    // 9: threat details.
    let _ = write!(h, "<section aria-labelledby=\"s-details\"><h2 id=\"s-details\">Threat details and evidence ({})</h2>", report.findings.len());
    if report.findings.is_empty() {
        h.push_str("<p>No findings were produced by the checks that ran.</p>");
    }
    for f in &report.findings {
        render_finding(&mut h, f);
    }
    h.push_str("</section>\n");

    // 10: affected files and commits.
    if !report.findings.is_empty() {
        h.push_str("<section aria-labelledby=\"s-files\"><h2 id=\"s-files\">Affected files, resources and commits</h2><table><thead><tr><th>Severity</th><th>Resource</th><th>Commit</th><th>Finding</th></tr></thead><tbody>");
        for f in &report.findings {
            let _ = write!(
                h,
                "<tr><td>{}</td><td class=\"wrap\"><code>{}</code></td><td><code>{}</code></td><td class=\"wrap\">{} <span class=\"loc\">{}</span></td></tr>",
                sev_badge(f.severity),
                escape(&f.resource.display()),
                escape(f.resource.commit.as_deref().map(short_sha).unwrap_or("—")),
                escape(&f.title),
                escape(&f.id)
            );
        }
        h.push_str("</tbody></table></section>\n");
    }

    // 11: remediation actions.
    h.push_str(
        "<section aria-labelledby=\"s-actions\"><h2 id=\"s-actions\">Remediation actions</h2>",
    );
    if report.actions.is_empty() {
        h.push_str("<p>No remediation actions were performed in this run. Use <code>gitshield defend machine</code> or <code>gitshield defend repository &lt;owner/repo&gt;</code> to review and approve cleanup.</p>");
    } else {
        h.push_str("<table><thead><tr><th>Time (UTC)</th><th>Action</th><th>Target</th><th>Outcome</th><th>Detail / recovery</th></tr></thead><tbody>");
        for a in &report.actions {
            let outcome = a.outcome.as_str();
            let _ = write!(
                h,
                "<tr><td>{}</td><td>{}</td><td class=\"wrap\"><code>{}</code></td><td class=\"{}\">{}</td><td class=\"wrap\">{}{}</td></tr>",
                a.timestamp.format("%H:%M:%S"),
                escape(&a.action),
                escape(&a.target),
                status_class(outcome),
                outcome,
                escape(&a.detail),
                a.recovery.as_ref().map(|r| format!("<br><span class=\"loc\">Recovery: {}</span>", escape(r))).unwrap_or_default()
            );
        }
        h.push_str("</tbody></table>");
        if report
            .actions
            .iter()
            .any(|a| a.outcome == ActionOutcome::Failed)
        {
            h.push_str("<div class=\"notice bad\">At least one action failed. Affected items remain unresolved.</div>");
        }
    }
    h.push_str("</section>\n");

    // 12: unresolved threats.
    let _ = write!(h, "<section aria-labelledby=\"s-unresolved\"><h2 id=\"s-unresolved\">Unresolved threats ({})</h2>", unresolved.len());
    if unresolved.is_empty() {
        h.push_str("<p>No medium-or-higher findings remain open.</p>");
    } else {
        h.push_str("<table><thead><tr><th>Severity</th><th>Finding</th><th>Cleanup</th><th>Why</th></tr></thead><tbody>");
        for f in &unresolved {
            let _ = write!(
                h,
                "<tr><td>{}</td><td class=\"wrap\">{}<br><code class=\"loc\">{}</code></td><td>{}</td><td class=\"wrap\">{}</td></tr>",
                sev_badge(f.severity),
                escape(&f.title),
                escape(&f.resource.display()),
                escape(f.cleanup.status.as_str()),
                escape(&f.cleanup.reason)
            );
        }
        h.push_str("</tbody></table>");
    }
    h.push_str("</section>\n");

    // 13: credentials requiring rotation.
    let _ = write!(h, "<section aria-labelledby=\"s-rotate\"><h2 id=\"s-rotate\">Credentials requiring rotation ({})</h2>", rotate.len());
    if rotate.is_empty() {
        h.push_str("<p>No exposed credentials were detected by the checks that ran.</p>");
    } else {
        h.push_str("<div class=\"notice bad\"><strong>Removing a secret from the latest version does not invalidate it.</strong> Revoke and rotate each credential below first, then remove it from code and, where necessary, from Git history.</div><table><thead><tr><th>Type</th><th>Location</th><th>Commit</th><th>Redacted evidence</th></tr></thead><tbody>");
        for f in &rotate {
            let _ = write!(
                h,
                "<tr><td>{}</td><td class=\"wrap\"><code>{}</code></td><td><code>{}</code></td><td class=\"wrap\"><code>{}</code></td></tr>",
                escape(&f.title),
                escape(&f.resource.display()),
                escape(f.resource.commit.as_deref().map(short_sha).unwrap_or("—")),
                escape(f.evidence.as_deref().unwrap_or(""))
            );
        }
        h.push_str("</tbody></table>");
    }
    h.push_str("</section>\n");

    // 14: failed / incomplete checks.
    let _ = write!(h, "<section aria-labelledby=\"s-failed\"><h2 id=\"s-failed\">Failed or incomplete checks ({})</h2>", incomplete.len());
    if incomplete.is_empty() {
        h.push_str("<p>Every check that ran completed. Skipped and unsupported checks are listed under Coverage.</p>");
    } else {
        h.push_str("<ul class=\"tight\">");
        for c in &incomplete {
            let _ = write!(
                h,
                "<li><strong>{}</strong> on <code>{}</code> — <span class=\"{}\">{}</span>: {}</li>",
                escape(&c.check),
                escape(&c.target),
                status_class(c.status.as_str()),
                c.status.as_str(),
                escape(&c.detail)
            );
        }
        h.push_str("</ul>");
    }
    let skipped = report
        .coverage
        .iter()
        .filter(|c| {
            matches!(
                c.status,
                CoverageStatus::Skipped | CoverageStatus::Unsupported
            )
        })
        .count();
    if skipped > 0 {
        let _ = write!(h, "<p class=\"loc\">{skipped} check(s) were skipped or are unsupported with the current platform or permissions.</p>");
    }
    h.push_str("</section>\n");

    // 15: prevention.
    h.push_str("<section aria-labelledby=\"s-prevent\"><h2 id=\"s-prevent\">Recommended prevention steps</h2><ul class=\"tight\">");
    for p in prevention_steps(report) {
        let _ = write!(h, "<li>{}</li>", escape(&p));
    }
    h.push_str("</ul></section>\n");

    let _ = write!(
        h,
        "</main>\n<footer>Generated by GitShield {} · JSON schema {} · This report reflects only the checks listed above and is not a guarantee of security.</footer>\n</body>\n</html>\n",
        escape(&report.tool.version),
        escape(&report.schema_version)
    );
    h
}

fn short_sha(s: &str) -> &str {
    &s[..s.len().min(12)]
}

fn render_finding(h: &mut String, f: &Finding) {
    let confidence_class = if f.confidence == gitshield_core::Confidence::Confirmed {
        " confirmed"
    } else {
        ""
    };
    let _ = write!(
        h,
        "<details class=\"finding\"><summary>{sev}<span class=\"title\">{title}</span><span class=\"pill{cc}\">{class}</span><span class=\"pill\">confidence: {conf}</span><span class=\"loc\">{loc}</span></summary><div class=\"body\">",
        sev = sev_badge(f.severity),
        title = escape(&f.title),
        cc = confidence_class,
        class = escape(f.classification()),
        conf = f.confidence.as_str(),
        loc = escape(&f.resource.display()),
    );
    let _ = write!(h, "<p>{}</p>", escape(&f.explanation));
    if let Some(ev) = &f.evidence {
        let _ = write!(h, "<h3>Evidence (redacted)</h3><pre>{}</pre>", escape(ev));
    }
    let _ = write!(
        h,
        "<h3>Recommended action</h3><p>{}</p>",
        escape(&f.recommendation)
    );
    let _ = write!(
        h,
        "<table><tbody><tr><th>Finding ID</th><td><code>{}</code></td></tr><tr><th>Rule</th><td><code>{}</code> · {} · {}</td></tr><tr><th>Category</th><td>{}</td></tr>",
        escape(&f.id),
        escape(&f.rule_id),
        escape(f.method.as_str()),
        escape(&f.detector),
        escape(f.category.label())
    );
    if let Some(b) = &f.resource.branch {
        let _ = write!(
            h,
            "<tr><th>Branch</th><td><code>{}</code></td></tr>",
            escape(b)
        );
    }
    if let Some(c) = &f.resource.commit {
        let _ = write!(
            h,
            "<tr><th>Commit</th><td><code>{}</code></td></tr>",
            escape(c)
        );
    }
    if let Some(s) = &f.sha256 {
        let _ = write!(
            h,
            "<tr><th>SHA-256</th><td><code>{}</code></td></tr>",
            escape(s)
        );
    }
    let _ = write!(
        h,
        "<tr><th>Cleanup</th><td>{} — {}{}</td></tr>",
        escape(f.cleanup.status.as_str()),
        if f.cleanup.available {
            "available: "
        } else {
            "not automated: "
        },
        escape(&f.cleanup.reason)
    );
    if f.rotate_credential {
        h.push_str("<tr><th>Credential</th><td><strong>Rotate this credential.</strong></td></tr>");
    }
    for r in &f.references {
        if r.starts_with("https://") {
            // Rendered as text, not a link, so the report never navigates anywhere.
            let _ = write!(
                h,
                "<tr><th>Reference</th><td><code>{}</code></td></tr>",
                escape(r)
            );
        }
    }
    h.push_str("</tbody></table></div></details>\n");
}

fn prevention_steps(report: &ScanReport) -> Vec<String> {
    let has = |c: Category| report.findings.iter().any(|f| f.category == c);
    let mut v = Vec::new();
    if has(Category::Secret) {
        v.push("Enable GitHub secret scanning and push protection, and keep credentials in a secret manager or encrypted CI secrets.".into());
    }
    if has(Category::Workflow) {
        v.push("Pin every third-party action to a full commit SHA, declare least-privilege `permissions`, and protect `.github/` with CODEOWNERS.".into());
    }
    if has(Category::Dependency) || has(Category::Vulnerability) {
        v.push("Commit lockfiles, install with `npm ci --ignore-scripts` / hash-pinned pip requirements in CI, and enable Dependabot alerts.".into());
    }
    if has(Category::Malware) || has(Category::SuspiciousCode) {
        v.push("Investigate how flagged files arrived (downloads, packages, compromised accounts) and rotate credentials stored on affected machines.".into());
    }
    if has(Category::GitConfig) {
        v.push("Review global and repository Git configuration for hooks, filters and URL rewrites you did not set up yourself.".into());
    }
    if has(Category::Persistence) {
        v.push("Review startup entries and scheduled tasks regularly; remove those you cannot attribute to installed software.".into());
    }
    if has(Category::AccountSecurity) {
        v.push("Require branch protection or rulesets on default branches, review collaborators and deploy keys, and enable two-factor authentication.".into());
    }
    v.push("Install GitShield automatic protection (`gitshield protect install`) and require its check through branch protection or a repository ruleset.".into());
    v.push("Re-run `gitshield inspect machine` after installing new tools or packages; GitShield does not monitor continuously.".into());
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use gitshield_core::finding::{Confidence, Resource};
    use gitshield_core::report::{ActionRecord, CoverageItem, ScanKind};

    fn sample() -> ScanReport {
        let mut r = ScanReport::new(ScanKind::Repository, "rules@1");
        r.scope.push("owner/repo".into());
        r.context.github_account = Some("octo".into());
        r.context.repositories.push("owner/repo".into());
        r.add_coverage(CoverageItem::new(
            "files",
            "owner/repo",
            CoverageStatus::Completed,
            "10 files",
        ));
        r.add_findings(vec![
            Finding::builder("GS-X", "<script>alert(1)</script> title")
                .severity(Severity::High)
                .confidence(Confidence::High)
                .category(Category::SuspiciousCode)
                .resource(
                    Resource::file("src/<img src=x onerror=alert(1)>.js")
                        .with_line(3)
                        .with_commit("abcdef0123456789"),
                )
                .explanation("explains \"quoted\" & <b>bold</b>")
                .evidence("payload </pre><script>evil()</script>")
                .recommendation("do it")
                .reference("https://example.com/ref")
                .build(),
            Finding::builder("GS-SEC", "GitHub token")
                .severity(Severity::Critical)
                .confidence(Confidence::High)
                .category(Category::Secret)
                .rotate_credential(true)
                .evidence("ghp_…[REDACTED 40 chars]")
                .build(),
        ]);
        r.actions.push(
            ActionRecord::new("quarantine", "C:/x.exe", ActionOutcome::Succeeded, "moved")
                .with_recovery("gitshield quarantine restore GS-1"),
        );
        r.finalize();
        r
    }

    #[test]
    fn escaping_neutralizes_markup() {
        assert_eq!(
            escape("<a href='x'>&\"`"),
            "&lt;a href=&#39;x&#39;&gt;&amp;&quot;&#96;"
        );
        assert_eq!(escape("a\u{1b}[31m"), "a\u{FFFD}[31m");
    }

    #[test]
    fn scanned_content_is_never_executable() {
        let html = render(&sample(), &Policy::default());
        assert!(!html.contains("<script"), "raw script tag rendered");
        assert!(!html.contains("<img src=x"));
        assert!(!html.contains("</pre><script>"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(html.contains("default-src 'none'"));
        assert!(
            !html.to_lowercase().contains("<a href"),
            "reports contain no links"
        );
    }

    #[test]
    fn contains_all_required_sections() {
        let html = render(&sample(), &Policy::default());
        for s in [
            "GitShield",
            "Security summary",
            "Scope and context",
            "Coverage",
            "Findings by severity",
            "Threat details and evidence",
            "Affected files",
            "Remediation actions",
            "Unresolved threats",
            "Credentials requiring rotation",
            "Failed or incomplete checks",
            "Recommended prevention steps",
            "Started",
            "octo",
            "owner/repo",
            "@media print",
        ] {
            assert!(html.contains(s), "missing section: {s}");
        }
        assert!(html.contains("verdict FAIL"));
        assert!(html.contains("gitshield quarantine restore GS-1"));
    }

    #[test]
    fn never_claims_absolute_security() {
        let mut r = ScanReport::new(ScanKind::Machine, "rules@1");
        r.finalize();
        let html = render(&r, &Policy::default()).to_lowercase();
        assert!(!html.contains("100% secure"));
        assert!(!html.contains("100% clean"));
        assert!(html.contains("not a guarantee"));
        assert!(html.contains("verdict pass"));
    }

    #[test]
    fn incomplete_scans_are_flagged() {
        let mut r = ScanReport::new(ScanKind::Account, "rules@1");
        r.add_coverage(CoverageItem::new(
            "repos",
            "x",
            CoverageStatus::Failed,
            "HTTP 500",
        ));
        r.finalize();
        let html = render(&r, &Policy::default());
        assert!(html.contains("Incomplete scan"));
        assert!(html.contains("verdict INCONCLUSIVE"));
        assert!(html.contains("HTTP 500"));
    }
}
