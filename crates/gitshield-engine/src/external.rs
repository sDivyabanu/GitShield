//! Optional integration with Gitleaks (secrets) and Semgrep (static analysis).
//!
//! Both tools run locally; GitShield never asks them to upload anything
//! (Semgrep runs with `--metrics=off` against a bundled local rule file).
//! Their output is parsed and re-redacted before becoming findings. If a tool
//! is not installed, its check is recorded as skipped and the built-in
//! detectors still run.

use crate::{Engine, Target};
use gitshield_core::{
    Category, Cleanup, Confidence, CoverageItem, CoverageStatus, DetectionMethod, Finding,
    Resource, Severity,
};
use serde_json::Value;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const SEMGREP_RULES: &str = include_str!("../../../rules/semgrep/gitshield.yml");

/// Locate an executable on PATH without invoking a shell.
pub fn find_executable(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    let exts: Vec<String> = if cfg!(windows) {
        std::env::var("PATHEXT")
            .unwrap_or_else(|_| ".EXE;.CMD;.BAT".into())
            .split(';')
            .map(|e| e.to_ascii_lowercase())
            .collect()
    } else {
        vec![String::new()]
    };
    for dir in std::env::split_paths(&path) {
        for ext in &exts {
            let candidate = dir.join(format!("{name}{ext}"));
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

/// Express a path reported by an external tool relative to the scanned root,
/// with forward slashes. Tools report paths either relative to their working
/// directory (`repo/src/a.js` when invoked on `repo`) or absolute; both must
/// map to the repository-relative path every other finding uses, or policy
/// `ignore_paths` and CI annotations would not match.
pub fn relative_to_root(root: &Path, reported: &str) -> String {
    fn norm(p: &str) -> String {
        let p = p.replace('\\', "/");
        let p = p.strip_prefix("./").unwrap_or(&p);
        p.trim_end_matches('/').to_string()
    }
    let file = norm(reported);
    let root = norm(&root.to_string_lossy());
    if root.is_empty() || root == "." {
        return file;
    }
    let prefix_len = root.len();
    let has_root_prefix = file.len() > prefix_len
        && file.is_char_boundary(prefix_len)
        && file.as_bytes()[prefix_len] == b'/'
        && if cfg!(windows) {
            file[..prefix_len].eq_ignore_ascii_case(&root)
        } else {
            file[..prefix_len] == root
        };
    if has_root_prefix {
        file[prefix_len + 1..].to_string()
    } else {
        file
    }
}

/// Remove ANSI escape sequences (colours, cursor movement) from tool output
/// so error messages stay readable in reports and CI annotations.
pub fn strip_ansi(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\u{1b}' {
            out.push(c);
            continue;
        }
        match chars.peek() {
            // CSI: ESC [ parameters... final byte in @..~
            Some('[') => {
                chars.next();
                for f in chars.by_ref() {
                    if ('@'..='~').contains(&f) {
                        break;
                    }
                }
            }
            // OSC: ESC ] ... terminated by BEL or ESC \
            Some(']') => {
                chars.next();
                while let Some(f) = chars.next() {
                    if f == '\u{7}' {
                        break;
                    }
                    if f == '\u{1b}' && chars.peek() == Some(&'\\') {
                        chars.next();
                        break;
                    }
                }
            }
            // Other two-character escapes.
            Some(_) => {
                chars.next();
            }
            None => {}
        }
    }
    out
}

/// The most useful line of a tool's error output: the last non-empty line,
/// without escape sequences.
fn tool_error(stderr: &[u8], fallback: &str) -> String {
    let text = strip_ansi(&String::from_utf8_lossy(stderr));
    text.lines()
        .map(str::trim)
        .rfind(|l| !l.is_empty())
        .unwrap_or(fallback)
        .to_string()
}

/// Result of running an external tool.
pub struct ExternalRun {
    pub findings: Vec<Finding>,
    pub coverage: CoverageItem,
}

fn skipped(check: &str, target: &str, why: &str) -> ExternalRun {
    ExternalRun {
        findings: Vec::new(),
        coverage: CoverageItem::new(check, target, CoverageStatus::Skipped, why),
    }
}

/// The Gitleaks configuration GitShield always uses: Gitleaks' own default
/// rules. Passing it explicitly stops Gitleaks from loading a `.gitleaks.toml`
/// from the scanned repository, which a pull request could otherwise use to
/// allowlist its own secrets or to break the scan.
pub const GITLEAKS_CONFIG: &str =
    "# Written by GitShield: Gitleaks default rules only.\n[extend]\nuseDefault = true\n";

/// Command-line arguments for Gitleaks. `config` is GitShield's own config
/// file and `ignore_dir` an empty directory, so neither the repository's
/// `.gitleaks.toml` nor its `.gitleaksignore` is consulted.
pub fn gitleaks_args(
    history: bool,
    root: &Path,
    report: &Path,
    config: &Path,
    ignore_dir: &Path,
) -> Vec<OsString> {
    let mut args: Vec<OsString> = [
        if history { "git" } else { "dir" },
        "--no-banner",
        "--no-color",
        "--redact",
        "--exit-code",
        "0",
        "--report-format",
        "json",
    ]
    .iter()
    .map(OsString::from)
    .collect();
    args.push("--report-path".into());
    args.push(report.into());
    args.push("--config".into());
    args.push(config.into());
    args.push("--gitleaks-ignore-path".into());
    args.push(ignore_dir.into());
    args.push(root.into());
    args
}

/// Run Gitleaks against a directory (`history = false`) or Git history.
///
/// `label` is how the scanned target is shown in the report (for example
/// `owner/repo`); `root` is where its files are on disk, often a temporary
/// directory whose path must not leak into shareable reports.
pub fn run_gitleaks(
    root: &Path,
    label: &str,
    history: bool,
    engine: &Engine,
    target: &Target,
) -> ExternalRun {
    let check = if history {
        "gitleaks (git history)"
    } else {
        "gitleaks (files)"
    };
    let shown = label.to_string();
    let Some(exe) = find_executable("gitleaks") else {
        return skipped(
            check,
            &shown,
            "gitleaks is not installed; GitShield's built-in secret rules were used instead",
        );
    };
    let tmp = match tempfile::tempdir() {
        Ok(t) => t,
        Err(e) => return failed(check, &shown, &e.to_string()),
    };
    let report = tmp.path().join("gitleaks.json");
    let config = tmp.path().join("gitshield-gitleaks.toml");
    let ignore_dir = tmp.path().join("no-ignore-file");
    if let Err(e) =
        std::fs::write(&config, GITLEAKS_CONFIG).and_then(|_| std::fs::create_dir(&ignore_dir))
    {
        return failed(check, &shown, &e.to_string());
    }
    let mut cmd = Command::new(exe);
    cmd.args(gitleaks_args(history, root, &report, &config, &ignore_dir))
        // Environment overrides would take precedence over the repository
        // file but not over --config; remove them anyway for clarity.
        .env_remove("GITLEAKS_CONFIG")
        .env_remove("GITLEAKS_CONFIG_TOML")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let out = match cmd.output() {
        Ok(o) => o,
        Err(e) => return failed(check, &shown, &e.to_string()),
    };
    if !out.status.success() {
        return failed(check, &shown, &tool_error(&out.stderr, "gitleaks failed"));
    }
    let text = std::fs::read_to_string(&report).unwrap_or_else(|_| "[]".into());
    match parse_gitleaks(&text, root, engine, target) {
        Ok(findings) => ExternalRun {
            coverage: CoverageItem::new(
                check,
                &shown,
                CoverageStatus::Completed,
                format!("{} findings", findings.len()),
            ),
            findings,
        },
        Err(e) => failed(check, &shown, &e),
    }
}

fn failed(check: &str, target: &str, why: &str) -> ExternalRun {
    ExternalRun {
        findings: Vec::new(),
        coverage: CoverageItem::new(check, target, CoverageStatus::Failed, why),
    }
}

/// Parse a Gitleaks JSON report. The `Secret` field is ignored entirely and
/// the `Match` field is passed through GitShield's own redaction.
pub fn parse_gitleaks(
    text: &str,
    root: &Path,
    engine: &Engine,
    target: &Target,
) -> Result<Vec<Finding>, String> {
    let v: Value =
        serde_json::from_str(text).map_err(|e| format!("invalid gitleaks report: {e}"))?;
    let arr = v.as_array().ok_or("gitleaks report is not an array")?;
    let mut out = Vec::new();
    for item in arr {
        let rule = item
            .get("RuleID")
            .and_then(|x| x.as_str())
            .unwrap_or("unknown");
        let desc = item
            .get("Description")
            .and_then(|x| x.as_str())
            .unwrap_or(rule);
        let file = item.get("File").and_then(|x| x.as_str()).unwrap_or("");
        let line = item.get("StartLine").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
        let commit = item
            .get("Commit")
            .and_then(|x| x.as_str())
            .filter(|c| !c.is_empty());
        let matched = item.get("Match").and_then(|x| x.as_str()).unwrap_or("");
        let mut res = Resource::file(relative_to_root(root, file));
        if line > 0 {
            res = res.with_line(line);
        }
        if let Some(c) = commit {
            res = res.with_commit(c);
        }
        target.apply(&mut res);
        let rule_id = format!(
            "GS-GITLEAKS-{}",
            rule.to_ascii_uppercase()
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
                .take(40)
                .collect::<String>()
        );
        out.push(
            Finding::builder(rule_id, format!("{desc} (gitleaks)"))
                .severity(Severity::High)
                .confidence(Confidence::Medium)
                .category(Category::Secret)
                .method(DetectionMethod::ExternalTool)
                .detector("gitleaks")
                .resource(res)
                .explanation("Gitleaks detected a credential pattern.")
                .evidence(engine.redact(matched))
                .recommendation("Revoke and rotate the credential; removing it from files does not invalidate it.")
                .cleanup(Cleanup::manual("Rotate the credential, then remove it from the code."))
                .rotate_credential(true)
                .build(),
        );
    }
    Ok(out)
}

/// Run Semgrep with GitShield's bundled rules. See [`run_gitleaks`] for
/// `root` and `label`.
pub fn run_semgrep(root: &Path, label: &str, engine: &Engine, target: &Target) -> ExternalRun {
    let check = "semgrep (bundled rules)";
    let shown = label.to_string();
    let Some(exe) = find_executable("semgrep") else {
        return skipped(
            check,
            &shown,
            "semgrep is not installed; GitShield's built-in static rules were used instead",
        );
    };
    let tmp = match tempfile::tempdir() {
        Ok(t) => t,
        Err(e) => return failed(check, &shown, &e.to_string()),
    };
    let rules = tmp.path().join("gitshield-semgrep.yml");
    if let Err(e) = std::fs::write(&rules, SEMGREP_RULES) {
        return failed(check, &shown, &e.to_string());
    }
    let out = Command::new(exe)
        .arg("scan")
        .arg("--config")
        .arg(&rules)
        .arg("--json")
        .arg("--metrics=off")
        .arg("--disable-version-check")
        .arg("--quiet")
        .arg("--timeout")
        .arg("30")
        .arg(root)
        .env("SEMGREP_SEND_METRICS", "off")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output();
    let out = match out {
        Ok(o) => o,
        Err(e) => return failed(check, &shown, &e.to_string()),
    };
    // Semgrep exits 0 or 1 when findings exist; >1 is an error.
    if out.status.code().unwrap_or(2) > 1 {
        return failed(check, &shown, &tool_error(&out.stderr, "semgrep failed"));
    }
    match parse_semgrep(&String::from_utf8_lossy(&out.stdout), root, engine, target) {
        Ok(findings) => ExternalRun {
            coverage: CoverageItem::new(
                check,
                &shown,
                CoverageStatus::Completed,
                format!("{} findings", findings.len()),
            ),
            findings,
        },
        Err(e) => failed(check, &shown, &e),
    }
}

pub fn parse_semgrep(
    text: &str,
    root: &Path,
    engine: &Engine,
    target: &Target,
) -> Result<Vec<Finding>, String> {
    let v: Value =
        serde_json::from_str(text).map_err(|e| format!("invalid semgrep output: {e}"))?;
    let results = v
        .get("results")
        .and_then(|r| r.as_array())
        .ok_or("semgrep output has no results")?;
    let mut out = Vec::new();
    for r in results {
        let check_id = r
            .get("check_id")
            .and_then(|x| x.as_str())
            .unwrap_or("semgrep");
        let path = r.get("path").and_then(|x| x.as_str()).unwrap_or("");
        let rel = relative_to_root(root, path);
        let line = r
            .pointer("/start/line")
            .and_then(|x| x.as_u64())
            .unwrap_or(0) as u32;
        let msg = r
            .pointer("/extra/message")
            .and_then(|x| x.as_str())
            .unwrap_or("");
        let sev = match r
            .pointer("/extra/severity")
            .and_then(|x| x.as_str())
            .unwrap_or("")
        {
            "ERROR" => Severity::High,
            "WARNING" => Severity::Medium,
            _ => Severity::Low,
        };
        let lines = r
            .pointer("/extra/lines")
            .and_then(|x| x.as_str())
            .unwrap_or("");
        let short = check_id.rsplit('.').next().unwrap_or(check_id);
        let mut res = Resource::file(rel).with_line(line.max(1));
        target.apply(&mut res);
        out.push(
            Finding::builder(
                format!("GS-SEMGREP-{}", short.to_ascii_uppercase()),
                format!("Semgrep: {short}"),
            )
            .severity(sev)
            .confidence(Confidence::Medium)
            .category(Category::SuspiciousCode)
            .method(DetectionMethod::ExternalTool)
            .detector("semgrep")
            .resource(res)
            .explanation(msg.to_string())
            .evidence(engine.redact(lines.lines().next().unwrap_or("")))
            .recommendation("Review the flagged code path for injection or unsafe deserialization.")
            .cleanup(Cleanup::manual(
                "Code changes must be made by the maintainers.",
            ))
            .build(),
        );
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gitleaks_report_is_parsed_and_redacted() {
        let e = Engine::builtin().unwrap();
        let tok = format!("ghp_{}", "Ab3dE5gH7jK9mN1pQ3sT5vW7yZ9bC1dF3hJ5");
        let report = format!(
            r#"[{{"RuleID":"github-pat","Description":"GitHub PAT","File":"src\\a.js","StartLine":3,"Commit":"abc","Secret":"{tok}","Match":"token = {tok}"}}]"#
        );
        let f = parse_gitleaks(&report, Path::new("."), &e, &Target::default()).unwrap();
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].resource.location, "src/a.js");
        assert_eq!(f[0].resource.commit.as_deref(), Some("abc"));
        assert_eq!(f[0].rule_id, "GS-GITLEAKS-GITHUB-PAT");
        assert!(!serde_json::to_string(&f).unwrap().contains(&tok));
        assert!(parse_gitleaks("{}", Path::new("."), &e, &Target::default()).is_err());
        assert!(parse_gitleaks("not json", Path::new("."), &e, &Target::default()).is_err());
    }

    #[test]
    fn tool_paths_are_made_relative_to_the_scan_root() {
        // Gitleaks invoked on the relative directory `repo` (as in CI).
        assert_eq!(
            relative_to_root(Path::new("repo"), "repo/config/settings.py"),
            "config/settings.py"
        );
        assert_eq!(
            relative_to_root(Path::new("./repo/"), "./repo/a.js"),
            "a.js"
        );
        // Absolute roots, both separators.
        assert_eq!(
            relative_to_root(Path::new("/tmp/scan"), "/tmp/scan/src/x.py"),
            "src/x.py"
        );
        assert_eq!(
            relative_to_root(Path::new(r"C:\t\scan"), r"C:\t\scan\src\x.py"),
            "src/x.py"
        );
        // Already relative, or a sibling that only shares a name prefix.
        assert_eq!(relative_to_root(Path::new("repo"), "src/a.js"), "src/a.js");
        assert_eq!(
            relative_to_root(Path::new("repo"), "repository/a.js"),
            "repository/a.js"
        );
        assert_eq!(relative_to_root(Path::new("."), "./a/b.rs"), "a/b.rs");
    }

    #[test]
    fn gitleaks_paths_match_policy_ignore_paths() {
        let e = Engine::builtin().unwrap();
        let tok = format!("ghp_{}", "Ab3dE5gH7jK9mN1pQ3sT5vW7yZ9bC1dF3hJ5");
        let report = format!(
            r#"[{{"RuleID":"github-pat","Description":"GitHub PAT","File":"repo/config/settings.py","StartLine":7,"Match":"t = {tok}"}}]"#
        );
        let f = parse_gitleaks(&report, Path::new("repo"), &e, &Target::default()).unwrap();
        assert_eq!(f[0].resource.location, "config/settings.py");
        assert_eq!(f[0].resource.line, Some(7));
    }

    #[test]
    fn coverage_shows_the_label_not_the_temporary_path() {
        let e = Engine::builtin().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let tmp = dir.path().display().to_string();
        for run in [
            run_gitleaks(dir.path(), "owner/repo", false, &e, &Target::default()),
            run_semgrep(dir.path(), "owner/repo", &e, &Target::default()),
        ] {
            assert_eq!(run.coverage.target, "owner/repo");
            assert!(!run.coverage.detail.contains(&tmp));
        }
    }

    #[test]
    fn gitleaks_never_reads_repository_configuration() {
        let args = gitleaks_args(
            false,
            Path::new("repo"),
            Path::new("/t/report.json"),
            Path::new("/t/gitshield-gitleaks.toml"),
            Path::new("/t/no-ignore-file"),
        );
        let args: Vec<String> = args
            .iter()
            .map(|a| a.to_string_lossy().replace('\\', "/"))
            .collect();
        let after = |flag: &str| {
            let i = args.iter().position(|a| a == flag).unwrap();
            args[i + 1].clone()
        };
        assert_eq!(args[0], "dir");
        assert_eq!(after("--config"), "/t/gitshield-gitleaks.toml");
        assert_eq!(after("--gitleaks-ignore-path"), "/t/no-ignore-file");
        assert_eq!(args.last().unwrap(), "repo");
        assert!(args.contains(&"--no-color".to_string()));
        assert!(args.contains(&"--redact".to_string()));
        // The config extends Gitleaks' defaults and adds no allowlist.
        assert!(GITLEAKS_CONFIG.contains("useDefault = true"));
        assert!(!GITLEAKS_CONFIG.contains("allowlist"));
        let parsed: toml::Value = toml::from_str(GITLEAKS_CONFIG).unwrap();
        assert_eq!(parsed["extend"]["useDefault"].as_bool(), Some(true));
    }

    #[test]
    fn tool_errors_are_free_of_escape_codes() {
        let raw = "\u{1b}[90m11:43AM\u{1b}[0m \u{1b}[31mFTL\u{1b}[0m \u{1b}[1munable to load gitleaks config\u{1b}[0m\n\n";
        assert_eq!(
            tool_error(raw.as_bytes(), "x"),
            "11:43AM FTL unable to load gitleaks config"
        );
        assert_eq!(strip_ansi("\u{1b}]0;title\u{7}ok"), "ok");
        assert_eq!(strip_ansi("plain"), "plain");
        assert_eq!(tool_error(b"", "gitleaks failed"), "gitleaks failed");
    }

    #[test]
    fn semgrep_output_is_parsed() {
        let e = Engine::builtin().unwrap();
        let root = Path::new("/scan");
        let out = r#"{"results":[{"check_id":"tmp.gitshield.python.unsafe-deserialization","path":"/scan/app/x.py","start":{"line":7},"extra":{"message":"pickle","severity":"ERROR","lines":"pickle.loads(data)"}}],"errors":[]}"#;
        let f = parse_semgrep(out, root, &e, &Target::default()).unwrap();
        assert_eq!(f[0].severity, Severity::High);
        assert_eq!(f[0].resource.line, Some(7));
        assert!(f[0].resource.location.ends_with("app/x.py"));
        assert!(parse_semgrep("{}", root, &e, &Target::default()).is_err());
    }

    #[test]
    fn missing_tools_are_skipped_honestly() {
        // Use an empty PATH-like lookup by checking a name that cannot exist.
        assert!(find_executable("gitshield-definitely-missing-tool").is_none());
    }

    #[test]
    fn bundled_semgrep_rules_are_present() {
        assert!(SEMGREP_RULES.contains("rules:"));
        assert!(SEMGREP_RULES.contains("gitshield.python.unsafe-deserialization"));
    }
}
