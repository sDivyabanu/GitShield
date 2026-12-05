//! Built-in secret detection. Secret values are only ever held in memory for
//! the duration of matching; findings carry redacted evidence exclusively.

use crate::content::shannon_entropy;
use crate::rules::SecretRule;
use crate::Target;
use gitshield_core::redact::{redact_spans, scrub_text};
use gitshield_core::{Category, Cleanup, DetectionMethod, Finding, Resource};

/// A secret located in a line of text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretMatch {
    pub rule_index: usize,
    /// 1-based line number.
    pub line: u32,
    /// Byte offsets of the secret within the line.
    pub start: usize,
    pub end: usize,
}

/// Lines longer than this are only scanned in their first part (minified
/// bundles can have multi-megabyte lines).
const MAX_LINE_SCAN: usize = 64 * 1024;

/// Values that are obviously placeholders, not credentials.
pub fn is_placeholder(secret: &str) -> bool {
    let lower = secret.to_ascii_lowercase();
    const MARKERS: &[&str] = &[
        "example",
        "xxxx",
        "your_",
        "your-",
        "yourtoken",
        "<",
        ">",
        "${",
        "{{",
        "$(",
        "%(",
        "dummy",
        "placeholder",
        "changeme",
        "change_me",
        "redacted",
        "****",
        "sample",
        "fake",
        "test_token",
        "insert",
        "replace",
        "todo",
        "process.env",
        "os.environ",
        "getenv",
        "secrets.",
        "env.",
    ];
    if MARKERS.iter().any(|m| lower.contains(m)) {
        return true;
    }
    // A single repeated character ("aaaaaaaa", "00000000").
    let mut chars = secret.chars();
    if let Some(first) = chars.next() {
        if chars.all(|c| c == first) {
            return true;
        }
    }
    false
}

fn line_prefilter(rule: &SecretRule, lower_line: &str) -> bool {
    rule.keywords
        .iter()
        .any(|k| lower_line.contains(k.as_str()))
}

/// Find all secrets in `text`.
pub fn find_secrets(rules: &[SecretRule], text: &str) -> Vec<SecretMatch> {
    let mut out = Vec::new();
    for (idx, raw_line) in text.lines().enumerate() {
        let line = truncate_line(raw_line);
        let lower = line.to_ascii_lowercase();
        for (ri, rule) in rules.iter().enumerate() {
            if !line_prefilter(rule, &lower) {
                continue;
            }
            for caps in rule.regex.captures_iter(line) {
                let Some(m) = caps.name("secret") else {
                    continue;
                };
                let value = m.as_str();
                if is_placeholder(value) {
                    continue;
                }
                if let Some(min) = rule.min_entropy {
                    if shannon_entropy(value) < min {
                        continue;
                    }
                }
                // Private keys: an encrypted key is much less severe, handled by caller.
                out.push(SecretMatch {
                    rule_index: ri,
                    line: (idx + 1) as u32,
                    start: m.start(),
                    end: m.end(),
                });
            }
        }
    }
    // When a specific rule and the generic assignment rule hit the same span,
    // keep the specific one.
    dedup_overlaps(rules, &mut out);
    out
}

fn truncate_line(line: &str) -> &str {
    if line.len() <= MAX_LINE_SCAN {
        return line;
    }
    let mut end = MAX_LINE_SCAN;
    while !line.is_char_boundary(end) {
        end -= 1;
    }
    &line[..end]
}

fn dedup_overlaps(rules: &[SecretRule], matches: &mut Vec<SecretMatch>) {
    let generic = |m: &SecretMatch| rules[m.rule_index].id == "GS-SEC-GENERIC-ASSIGNMENT";
    let snapshot = matches.clone();
    matches.retain(|m| {
        if !generic(m) {
            return true;
        }
        !snapshot
            .iter()
            .any(|o| !generic(o) && o.line == m.line && o.start < m.end && m.start < o.end)
    });
}

/// Redact every secret found in a single line. Used for evidence produced by
/// other detectors, so a static-rule finding on a line that also contains a
/// token never leaks it.
pub fn redact_line(rules: &[SecretRule], line: &str) -> String {
    let matches = find_secrets(rules, line);
    let spans: Vec<(usize, usize)> = matches.iter().map(|m| (m.start, m.end)).collect();
    scrub_text(&redact_spans(line, &spans))
}

/// Build an evidence window around a match: at most ~80 bytes on each side,
/// with all secrets on the line redacted.
pub fn evidence_window(rules: &[SecretRule], line: &str, start: usize, end: usize) -> String {
    let line = truncate_line(line);
    let mut s = start.saturating_sub(80);
    while s > 0 && !line.is_char_boundary(s) {
        s -= 1;
    }
    let mut e = (end + 80).min(line.len());
    while e < line.len() && !line.is_char_boundary(e) {
        e += 1;
    }
    let window = &line[s..e];
    let mut spans: Vec<(usize, usize)> = find_secrets(rules, window)
        .iter()
        .map(|m| (m.start, m.end))
        .collect();
    // The matched span is always redacted, even if it is cut by the window.
    spans.push((start.max(s) - s, end.min(e).max(start.max(s)) - s));
    let mut redacted = scrub_text(&redact_spans(window, &spans));
    if s > 0 {
        redacted.insert(0, '…');
    }
    if e < line.len() {
        redacted.push('…');
    }
    redacted
}

/// Convert secret matches in `text` into findings.
pub fn secret_findings(
    rules: &[SecretRule],
    text: &str,
    rel_path: &str,
    target: &Target,
) -> Vec<Finding> {
    let matches = find_secrets(rules, text);
    if matches.is_empty() {
        return Vec::new();
    }
    let lines: Vec<&str> = text.lines().collect();
    matches
        .into_iter()
        .map(|m| {
            let rule = &rules[m.rule_index];
            let line = lines.get((m.line - 1) as usize).copied().unwrap_or("");
            let evidence = evidence_window(rules, line, m.start, m.end);
            let encrypted_key = rule.id == "GS-SEC-PRIVATE-KEY"
                && text.contains("ENCRYPTED")
                && text.contains("Proc-Type");
            let mut severity = rule.severity;
            if encrypted_key {
                severity = gitshield_core::Severity::Medium;
            }
            let rotate_hint = if rule.rotate_url.is_empty() {
                String::new()
            } else {
                format!(" Rotate it at {}.", rule.rotate_url)
            };
            let cleanup = if target.remote {
                Cleanup::patch(
                    "GitShield can remove the value from the latest version on a remediation branch. \
                     This does NOT revoke the credential, and the value stays in Git history.",
                )
            } else {
                Cleanup::manual(
                    "Revoke and rotate the credential, then remove it from the file and from Git history if committed.",
                )
            };
            let mut resource = Resource::file(rel_path).with_line(m.line);
            target.apply(&mut resource);
            Finding::builder(rule.id.clone(), rule.title.clone())
                .severity(severity)
                .confidence(rule.confidence)
                .category(Category::Secret)
                .method(DetectionMethod::SecretRule)
                .resource(resource)
                .explanation(format!(
                    "A {} credential pattern was found. Anyone with read access to this {} can use it.",
                    rule.service,
                    if target.repository.is_some() { "repository (including its history)" } else { "file" }
                ))
                .evidence(evidence)
                .recommendation(format!(
                    "Revoke and rotate this credential immediately; deleting it from the file does not invalidate it.{rotate_hint} Then move it to a secret manager or environment variable."
                ))
                .cleanup(cleanup)
                .rotate_credential(true)
                .discriminator(format!("{}:{}", m.start, m.end))
                .build()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::RuleSet;

    fn rules() -> Vec<SecretRule> {
        RuleSet::builtin().unwrap().secrets
    }

    fn gh_token() -> String {
        format!("ghp_{}", "Ab3dE5gH7jK9mN1pQ3sT5vW7yZ9bC1dF3hJ5")
    }

    #[test]
    fn detects_github_token_and_redacts() {
        let tok = gh_token();
        let text = format!("const t = \"{tok}\";\n");
        let f = secret_findings(&rules(), &text, "src/a.js", &Target::default());
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule_id, "GS-SEC-GITHUB-PAT");
        assert!(f[0].rotate_credential);
        let json = serde_json::to_string(&f).unwrap();
        assert!(!json.contains(&tok), "secret leaked: {json}");
        assert!(f[0].evidence.as_ref().unwrap().contains("REDACTED"));
        assert_eq!(f[0].resource.line, Some(1));
    }

    #[test]
    fn detects_many_credential_types() {
        let samples = [
            (
                "GS-SEC-AWS-ACCESS-KEY-ID",
                format!("key = {}{}", "AKIA", "Q7RT3XZ9W2MNB4KD"),
            ),
            (
                "GS-SEC-PRIVATE-KEY",
                format!("-----BEGIN {}PRIVATE KEY-----", "RSA "),
            ),
            (
                "GS-SEC-SLACK-TOKEN",
                format!("{}-1234567890-abcdefghij", "xoxb"),
            ),
            (
                "GS-SEC-STRIPE-LIVE",
                format!("{}{}", "sk_live_", "4eC39HqLyjWDarjtT1zdp7dc"),
            ),
            (
                "GS-SEC-NPM-TOKEN",
                format!("{}{}", "npm_", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"),
            ),
            (
                "GS-SEC-DB-URL",
                "DATABASE_URL=postgres://app:S3cr3tPw0rd@db.internal:5432/app".to_string(),
            ),
            (
                "GS-SEC-GENERIC-ASSIGNMENT",
                "password = \"Tr0ub4dor&3xQ\"".to_string(),
            ),
        ];
        let rules = rules();
        for (id, line) in samples {
            let m = find_secrets(&rules, &line);
            assert!(
                m.iter().any(|m| rules[m.rule_index].id == id),
                "expected {id} in {line}"
            );
        }
    }

    #[test]
    fn placeholders_and_low_entropy_values_are_ignored() {
        let rules = rules();
        for line in [
            "password = \"changeme123\"",
            "password = \"${DB_PASSWORD}\"",
            "api_key = \"aaaaaaaaaaaa\"",
            "token = \"<your token here>\"",
            "AKIAIOSFODNN7EXAMPLE",
            "password = \"process.env.PASSWORD\"",
        ] {
            assert!(
                find_secrets(&rules, line).is_empty(),
                "false positive: {line}"
            );
        }
    }

    #[test]
    fn generic_rule_defers_to_specific_rule() {
        let rules = rules();
        let line = format!("token = \"{}\"", gh_token());
        let m = find_secrets(&rules, &line);
        assert_eq!(m.len(), 1);
        assert_eq!(rules[m[0].rule_index].id, "GS-SEC-GITHUB-PAT");
    }

    #[test]
    fn redact_line_hides_all_secrets() {
        let rules = rules();
        let tok = gh_token();
        let line = format!("curl -H 'Authorization: token {tok}' https://api.github.com");
        let r = redact_line(&rules, &line);
        assert!(!r.contains(&tok));
        assert!(r.contains("api.github.com"));
    }

    #[test]
    fn remote_targets_offer_patch_cleanup() {
        let text = format!("x={}\n", gh_token());
        let t = Target {
            repository: Some("o/r".into()),
            remote: true,
            ..Target::default()
        };
        let f = secret_findings(&rules(), &text, "a.txt", &t);
        assert!(f[0].cleanup.available);
        assert_eq!(f[0].resource.repository.as_deref(), Some("o/r"));
    }

    #[test]
    fn huge_lines_are_bounded() {
        let rules = rules();
        let line = format!("{}{}", "a".repeat(200_000), gh_token());
        // The token is beyond the scan window, so it is not reported, but the call returns quickly.
        assert!(find_secrets(&rules, &line).is_empty());
    }
}
