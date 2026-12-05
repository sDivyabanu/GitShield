//! Redaction helpers. Every piece of evidence that leaves a detector passes
//! through these functions so raw secret values never reach terminal output,
//! reports, logs or state files.

/// Maximum number of characters of evidence kept in a finding.
pub const MAX_EVIDENCE_CHARS: usize = 240;

/// Replace a secret with a non-reversible marker.
///
/// Only a short, non-sensitive prefix is kept (at most 4 characters, and only
/// when the secret is long enough that the prefix reveals a token *type* such
/// as `ghp_` or `AKIA` rather than meaningful entropy).
pub fn redact_secret(secret: &str) -> String {
    let len = secret.chars().count();
    if len >= 16 {
        let prefix: String = secret.chars().take(4).collect();
        format!("{prefix}…[REDACTED {len} chars]")
    } else {
        format!("[REDACTED {len} chars]")
    }
}

/// Replace byte ranges of `line` with redaction markers. Ranges may overlap
/// and need not be sorted; invalid ranges are clamped.
pub fn redact_spans(line: &str, spans: &[(usize, usize)]) -> String {
    let mut spans: Vec<(usize, usize)> = spans
        .iter()
        .map(|&(s, e)| (s.min(line.len()), e.min(line.len())))
        .filter(|(s, e)| s < e)
        .collect();
    spans.sort();
    // Merge overlapping spans.
    let mut merged: Vec<(usize, usize)> = Vec::new();
    for (s, e) in spans {
        if let Some(last) = merged.last_mut() {
            if s <= last.1 {
                last.1 = last.1.max(e);
                continue;
            }
        }
        merged.push((s, e));
    }
    let mut out = String::with_capacity(line.len());
    let mut cursor = 0;
    for (s, e) in merged {
        // Snap to char boundaries so we never split a UTF-8 sequence.
        let s = floor_char_boundary(line, s);
        let e = ceil_char_boundary(line, e);
        if s < cursor {
            continue;
        }
        out.push_str(&line[cursor..s]);
        out.push_str(&redact_secret(&line[s..e]));
        cursor = e;
    }
    out.push_str(&line[cursor..]);
    out
}

fn floor_char_boundary(s: &str, mut i: usize) -> usize {
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn ceil_char_boundary(s: &str, mut i: usize) -> usize {
    while i < s.len() && !s.is_char_boundary(i) {
        i += 1;
    }
    i
}

/// Make evidence safe to store and display: strip control characters (which
/// could forge terminal escape sequences), collapse whitespace and truncate.
pub fn sanitize_evidence(input: &str) -> String {
    let mut out = String::with_capacity(input.len().min(MAX_EVIDENCE_CHARS + 8));
    let mut count = 0;
    let mut last_space = false;
    for ch in input.chars() {
        let ch = if ch.is_control() || ch.is_whitespace() {
            ' '
        } else {
            ch
        };
        if ch == ' ' {
            if last_space {
                continue;
            }
            last_space = true;
        } else {
            last_space = false;
        }
        if count >= MAX_EVIDENCE_CHARS {
            out.push('…');
            break;
        }
        out.push(ch);
        count += 1;
    }
    out.trim().to_string()
}

/// Redact well known credential shapes that may appear inside arbitrary text
/// (error messages, command lines, URLs). This is a safety net used on any
/// free text GitShield prints that did not come from a secret detector.
pub fn scrub_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for token in split_keep_delims(input) {
        if looks_like_credential(token) {
            out.push_str(&redact_secret(token));
        } else if let Some(scrubbed) = scrub_url_userinfo(token) {
            out.push_str(&scrubbed);
        } else {
            out.push_str(token);
        }
    }
    out
}

fn split_keep_delims(input: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0;
    for (i, ch) in input.char_indices() {
        if ch.is_whitespace() || matches!(ch, '"' | '\'' | '=' | ',' | ';' | '(' | ')') {
            if start < i {
                parts.push(&input[start..i]);
            }
            parts.push(&input[i..i + ch.len_utf8()]);
            start = i + ch.len_utf8();
        }
    }
    if start < input.len() {
        parts.push(&input[start..]);
    }
    parts
}

const CREDENTIAL_PREFIXES: &[&str] = &[
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "glpat-",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "xoxs-",
    "sk_live_",
    "rk_live_",
    "sk-ant-",
    "npm_",
    "AKIA",
    "ASIA",
];

fn looks_like_credential(token: &str) -> bool {
    token.len() >= 16
        && CREDENTIAL_PREFIXES.iter().any(|p| token.starts_with(p))
        && token
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
}

/// `https://user:password@host/path` -> `https://user:[REDACTED]@host/path`.
fn scrub_url_userinfo(token: &str) -> Option<String> {
    let scheme_end = token.find("://")?;
    let rest = &token[scheme_end + 3..];
    let at = rest.find('@')?;
    let slash = rest.find('/').unwrap_or(rest.len());
    if at > slash {
        return None;
    }
    let userinfo = &rest[..at];
    let colon = userinfo.find(':')?;
    Some(format!(
        "{}://{}:[REDACTED]@{}",
        &token[..scheme_end],
        &userinfo[..colon],
        &rest[at + 1..]
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_token() -> String {
        // Built at runtime so this test file never contains a token-shaped literal.
        format!("{}{}", "ghp_", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8")
    }

    #[test]
    fn long_secrets_keep_only_type_prefix() {
        let t = fake_token();
        let r = redact_secret(&t);
        assert!(r.starts_with("ghp_"));
        assert!(!r.contains("a1B2"));
        assert!(r.contains("REDACTED 40 chars"));
    }

    #[test]
    fn short_secrets_are_fully_hidden() {
        let r = redact_secret("hunter2");
        assert_eq!(r, "[REDACTED 7 chars]");
    }

    #[test]
    fn spans_are_replaced_and_merged() {
        let line = "password=supersecretvalue123 other";
        let start = line.find("super").unwrap();
        let end = start + "supersecretvalue123".len();
        let r = redact_spans(line, &[(start, end), (start + 2, end - 2)]);
        assert!(!r.contains("supersecret"));
        assert!(r.starts_with("password="));
        assert!(r.ends_with(" other"));
    }

    #[test]
    fn spans_handle_multibyte_and_out_of_range() {
        let line = "clé=ŝecretŝecretŝecret";
        let r = redact_spans(line, &[(3, 100)]);
        assert!(!r.contains("ecretŝecret"));
        let unchanged = redact_spans("abc", &[(5, 9)]);
        assert_eq!(unchanged, "abc");
    }

    #[test]
    fn evidence_is_sanitized_and_truncated() {
        let nasty = format!("a\x1b[31mred\x07\n\tb{}", "x".repeat(1000));
        let s = sanitize_evidence(&nasty);
        assert!(!s.contains('\x1b'));
        assert!(!s.contains('\x07'));
        assert!(s.chars().count() <= MAX_EVIDENCE_CHARS + 1);
        assert!(s.ends_with('…'));
    }

    #[test]
    fn scrub_text_hides_tokens_and_url_passwords() {
        let t = fake_token();
        let msg = format!("failed with token {t} for https://bob:pa55word@example.com/x");
        let s = scrub_text(&msg);
        assert!(!s.contains(&t));
        assert!(!s.contains("pa55word"));
        assert!(s.contains("https://bob:[REDACTED]@example.com/x"));
        assert_eq!(scrub_text("plain text stays"), "plain text stays");
    }
}
