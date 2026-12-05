//! GitHub Actions workflow analysis and safe workflow patching.

use crate::Target;
use gitshield_core::{
    Category, Cleanup, Confidence, DetectionMethod, Finding, Resource, ResourceKind, Severity,
};
use regex::Regex;
use std::collections::BTreeSet;
use std::sync::OnceLock;
use yaml_rust2::{Yaml, YamlLoader};

/// A parsed `uses:` reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionRef {
    /// The full `uses:` value.
    pub raw: String,
    /// `owner/repo`.
    pub owner_repo: String,
    /// Sub-path inside the repository (for `owner/repo/path@ref`).
    pub path: Option<String>,
    pub reference: String,
    /// Pinned to a full commit SHA (40 hex for SHA-1, 64 hex for SHA-256 repositories).
    pub pinned: bool,
    /// Maintained by GitHub (`actions/*`, `github/*`).
    pub first_party: bool,
}

pub fn is_full_sha(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64) && s.chars().all(|c| c.is_ascii_hexdigit())
}

/// Parse `owner/repo[/path]@ref`. Returns `None` for local (`./...`) and
/// `docker://` references.
pub fn parse_uses(value: &str) -> Option<ActionRef> {
    let v = value.trim().trim_matches(|c| c == '"' || c == '\'');
    if v.starts_with("./") || v.starts_with("docker://") || v.starts_with('.') {
        return None;
    }
    let (target, reference) = v.rsplit_once('@')?;
    let mut parts = target.split('/');
    let owner = parts.next()?;
    let repo = parts.next()?;
    if owner.is_empty() || repo.is_empty() || reference.is_empty() {
        return None;
    }
    let rest: Vec<&str> = parts.collect();
    let owner_l = owner.to_ascii_lowercase();
    Some(ActionRef {
        raw: v.to_string(),
        owner_repo: format!("{owner}/{repo}"),
        path: if rest.is_empty() {
            None
        } else {
            Some(rest.join("/"))
        },
        reference: reference.to_string(),
        pinned: is_full_sha(reference),
        first_party: owner_l == "actions" || owner_l == "github",
    })
}

fn untrusted_context_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"\$\{\{[^}]*\b(github\.event\.(issue\.(title|body)|pull_request\.(title|body|head\.ref|head\.label|head\.repo\.default_branch)|comment\.body|review\.body|review_comment\.body|discussion\.(title|body)|pages\.[^}]*\.page_name|commits\.[^}]*\.(message|author\.(email|name))|head_commit\.(message|author\.(email|name))|workflow_run\.(head_branch|head_commit\.message|display_title))|github\.head_ref)\b[^}]*\}\}",
        )
        .expect("static regex")
    })
}

fn line_of(text: &str, needle: &str) -> Option<u32> {
    text.lines()
        .position(|l| l.contains(needle))
        .map(|i| (i + 1) as u32)
}

fn triggers(doc: &Yaml) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    // YAML 1.1 parsers turn `on` into `true`; yaml-rust2 keeps the string.
    let on = match &doc["on"] {
        Yaml::BadValue => &doc[true_key()],
        v => v,
    };
    match on {
        Yaml::String(s) => {
            out.insert(s.clone());
        }
        Yaml::Array(a) => {
            for v in a {
                if let Some(s) = v.as_str() {
                    out.insert(s.to_string());
                }
            }
        }
        Yaml::Hash(h) => {
            for k in h.keys() {
                if let Some(s) = k.as_str() {
                    out.insert(s.to_string());
                }
            }
        }
        _ => {}
    }
    out
}

fn true_key() -> &'static str {
    "true"
}

fn permission_is_write_all(v: &Yaml) -> bool {
    matches!(v.as_str(), Some("write-all"))
}

fn finding(
    rule: &str,
    title: &str,
    sev: Severity,
    conf: Confidence,
    rel_path: &str,
    line: Option<u32>,
    target: &Target,
) -> gitshield_core::finding::FindingBuilder {
    let mut res = Resource::new(ResourceKind::Workflow, rel_path);
    if let Some(l) = line {
        res = res.with_line(l);
    }
    target.apply(&mut res);
    Finding::builder(rule, title)
        .severity(sev)
        .confidence(conf)
        .category(Category::Workflow)
        .method(DetectionMethod::WorkflowAnalysis)
        .resource(res)
}

/// Collect every `uses:` value with the job it belongs to.
fn collect_uses(doc: &Yaml) -> Vec<String> {
    let mut out = Vec::new();
    if let Yaml::Hash(jobs) = &doc["jobs"] {
        for (_, job) in jobs {
            if let Some(u) = job["uses"].as_str() {
                out.push(u.to_string());
            }
            if let Yaml::Array(steps) = &job["steps"] {
                for step in steps {
                    if let Some(u) = step["uses"].as_str() {
                        out.push(u.to_string());
                    }
                }
            }
        }
    }
    out
}

/// Analyze one workflow file.
pub fn analyze_workflow(rel_path: &str, text: &str, target: &Target) -> Vec<Finding> {
    let mut out = Vec::new();
    let docs = match YamlLoader::load_from_str(text) {
        Ok(d) => d,
        Err(e) => {
            out.push(
                finding(
                    "GS-WF-PARSE",
                    "Workflow file could not be parsed",
                    Severity::Low,
                    Confidence::High,
                    rel_path,
                    None,
                    target,
                )
                .explanation(format!(
                    "The workflow is not valid YAML ({e}). GitHub will not run it, and GitShield could not analyze it."
                ))
                .recommendation("Fix the YAML syntax.")
                .cleanup(Cleanup::manual("Fix the YAML syntax by hand."))
                .build(),
            );
            return out;
        }
    };
    let Some(doc) = docs.first() else {
        return out;
    };
    let trig = triggers(doc);
    let remote = target.remote;

    // --- Unpinned actions ---------------------------------------------------
    let mut seen = BTreeSet::new();
    for u in collect_uses(doc) {
        if !seen.insert(u.clone()) {
            continue;
        }
        if let Some(a) = parse_uses(&u) {
            if a.pinned {
                continue;
            }
            let (sev, rule, why) = if a.first_party {
                (
                    Severity::Low,
                    "GS-WF-UNPINNED-FIRST-PARTY",
                    "This GitHub-maintained action is referenced by a mutable tag or branch.",
                )
            } else {
                (
                    Severity::Medium,
                    "GS-WF-UNPINNED-ACTION",
                    "This third-party action is referenced by a mutable tag or branch. Whoever controls that repository can change the code your workflow runs, including stealing secrets (as happened in the tj-actions/changed-files compromise).",
                )
            };
            let cleanup = if remote {
                Cleanup::patch("GitShield can pin the reference to the commit SHA the tag currently points to.")
            } else {
                Cleanup::manual("Replace the tag with the full commit SHA it points to.")
            };
            out.push(
                finding(
                    rule,
                    &format!("Action not pinned to a commit SHA: {}", a.raw),
                    sev,
                    Confidence::High,
                    rel_path,
                    line_of(text, &a.raw),
                    target,
                )
                .explanation(why)
                .evidence(format!("uses: {}", a.raw))
                .recommendation(format!(
                    "Pin to a full commit SHA: `uses: {}@<sha> # {}`, and let Dependabot keep it updated.",
                    a.owner_repo, a.reference
                ))
                .cleanup(cleanup)
                .discriminator(a.raw.clone())
                .build(),
            );
        }
    }

    // --- Permissions ---------------------------------------------------------
    let top_perms = &doc["permissions"];
    if permission_is_write_all(top_perms) {
        out.push(
            finding(
                "GS-WF-WRITE-ALL",
                "Workflow grants write-all token permissions",
                Severity::High,
                Confidence::High,
                rel_path,
                line_of(text, "write-all"),
                target,
            )
            .explanation("Every job receives a GITHUB_TOKEN that can write to code, releases, packages and settings-adjacent APIs. A single compromised step can then push malicious code.")
            .recommendation("Set `permissions: contents: read` at the top level and grant individual write scopes only to the jobs that need them.")
            .cleanup(Cleanup::manual("Choose the minimum scopes each job needs."))
            .build(),
        );
    }
    let mut any_job_perms = false;
    if let Yaml::Hash(jobs) = &doc["jobs"] {
        for (name, job) in jobs {
            let jp = &job["permissions"];
            if !matches!(jp, Yaml::BadValue) {
                any_job_perms = true;
            }
            if permission_is_write_all(jp) {
                let jn = name.as_str().unwrap_or("?");
                out.push(
                    finding(
                        "GS-WF-JOB-WRITE-ALL",
                        &format!("Job '{jn}' grants write-all token permissions"),
                        Severity::High,
                        Confidence::High,
                        rel_path,
                        line_of(text, "write-all"),
                        target,
                    )
                    .explanation("The job's GITHUB_TOKEN can write to every scope.")
                    .recommendation("Grant only the scopes the job needs.")
                    .cleanup(Cleanup::manual("Choose the minimum scopes the job needs."))
                    .discriminator(jn.to_string())
                    .build(),
                );
            }
        }
    }
    if matches!(top_perms, Yaml::BadValue) && !any_job_perms {
        let cleanup = if remote {
            Cleanup::patch("GitShield can add a read-only top-level `permissions` block. Jobs that need write access must then request it explicitly.")
        } else {
            Cleanup::manual("Add `permissions: contents: read` at the top level.")
        };
        out.push(
            finding(
                "GS-WF-NO-PERMISSIONS",
                "Workflow does not declare token permissions",
                Severity::Low,
                Confidence::Medium,
                rel_path,
                None,
                target,
            )
            .explanation("Without a `permissions` block the GITHUB_TOKEN gets the repository default, which is read/write on older repositories and organizations.")
            .recommendation("Declare `permissions: contents: read` at the top level and widen per job only where needed.")
            .cleanup(cleanup)
            .build(),
        );
    }

    // --- pull_request_target / workflow_run with untrusted checkout ----------
    let privileged_trigger = trig.contains("pull_request_target") || trig.contains("workflow_run");
    if privileged_trigger {
        let checks_out_untrusted = text.lines().any(|l| {
            let l = l.trim();
            l.starts_with("ref:")
                && (l.contains("github.event.pull_request.head")
                    || l.contains("github.head_ref")
                    || l.contains("refs/pull/")
                    || l.contains("github.event.workflow_run.head"))
        });
        if checks_out_untrusted {
            out.push(
                finding(
                    "GS-WF-PRT-CHECKOUT",
                    "Privileged workflow checks out untrusted pull request code",
                    Severity::Critical,
                    Confidence::High,
                    rel_path,
                    line_of(text, "ref:"),
                    target,
                )
                .explanation("`pull_request_target` and `workflow_run` run with repository secrets and a write-capable token. Checking out the pull request's head lets anyone who opens a PR run code with those privileges (\"pwn request\").")
                .recommendation("Use the `pull_request` trigger for building or testing PR code. If privileged follow-up is required, pass data through artifacts and never execute PR code in the privileged job.")
                .cleanup(Cleanup::manual("Restructure the workflow; an automatic rewrite could break it."))
                .build(),
            );
        } else if trig.contains("pull_request_target") {
            out.push(
                finding(
                    "GS-WF-PRT-TRIGGER",
                    "Workflow uses the privileged pull_request_target trigger",
                    Severity::Medium,
                    Confidence::Medium,
                    rel_path,
                    line_of(text, "pull_request_target"),
                    target,
                )
                .explanation("`pull_request_target` runs with secrets for pull requests from forks. It is safe only if no step ever processes untrusted PR content.")
                .recommendation("Prefer `pull_request`. If you must use `pull_request_target`, never check out or execute PR code.")
                .cleanup(Cleanup::manual("Review the workflow manually."))
                .build(),
            );
        }
    }

    // --- Script injection ----------------------------------------------------
    let re = untrusted_context_regex();
    for (i, line) in text.lines().enumerate() {
        if let Some(m) = re.find(line) {
            out.push(
                finding(
                    "GS-WF-SCRIPT-INJECTION",
                    "Untrusted event data interpolated into a script",
                    Severity::High,
                    Confidence::High,
                    rel_path,
                    Some((i + 1) as u32),
                    target,
                )
                .explanation("Attacker-controlled text (issue/PR titles and bodies, branch names, commit messages) is expanded directly into the workflow before the shell runs, so crafted input can execute arbitrary commands with the workflow's token and secrets.")
                .evidence(m.as_str())
                .recommendation("Pass the value through an environment variable (`env: TITLE: ${{ github.event.issue.title }}`) and reference it as \"$TITLE\" in the script.")
                .cleanup(Cleanup::manual("Move the expression into an `env:` entry by hand."))
                .discriminator((i + 1).to_string())
                .build(),
            );
        }
    }

    // --- Secrets handling ------------------------------------------------------
    let lower = text.to_ascii_lowercase();
    if lower.contains("tojson(secrets)") || lower.contains("tojson( secrets )") {
        out.push(
            finding(
                "GS-WF-SECRETS-DUMP",
                "Workflow serializes all repository secrets",
                Severity::High,
                Confidence::High,
                rel_path,
                line_of(&lower, "tojson(secrets").or_else(|| line_of(&lower, "tojson( secrets")),
                target,
            )
            .explanation("`toJSON(secrets)` exposes every secret to a single step. Credential-stealing workflows injected into compromised repositories use exactly this to exfiltrate secrets.")
            .recommendation("Reference only the specific secrets a step needs. If you did not write this, treat the repository as compromised and rotate all secrets.")
            .cleanup(Cleanup::manual("Remove the step and rotate secrets if it was not authored by your team."))
            .build(),
        );
    }
    for (i, line) in text.lines().enumerate() {
        let l = line.to_ascii_lowercase();
        if l.contains("secrets.")
            && (l.contains("curl ") || l.contains("wget ") || l.contains("invoke-webrequest"))
            && (l.contains("http://") || l.contains("https://"))
        {
            out.push(
                finding(
                    "GS-WF-SECRET-TO-NETWORK",
                    "Secret sent directly to a network request",
                    Severity::Medium,
                    Confidence::Medium,
                    rel_path,
                    Some((i + 1) as u32),
                    target,
                )
                .explanation("A secret is placed directly on a command line that contacts a URL. Verify the destination is a service you trust.")
                .evidence(gitshield_core::redact::scrub_text(line.trim()))
                .recommendation("Confirm the destination. Prefer passing secrets via environment variables to trusted tools.")
                .cleanup(Cleanup::manual("Review the step."))
                .discriminator((i + 1).to_string())
                .build(),
            );
        }
    }

    // --- Self-hosted runners exposed to pull requests ----------------------------
    if (trig.contains("pull_request") || trig.contains("pull_request_target"))
        && lower.contains("self-hosted")
    {
        out.push(
            finding(
                "GS-WF-SELF-HOSTED-PR",
                "Self-hosted runner reachable from pull requests",
                Severity::Medium,
                Confidence::Medium,
                rel_path,
                line_of(&lower, "self-hosted"),
                target,
            )
            .explanation("Pull requests can run arbitrary code on a self-hosted runner. On public repositories, fork PRs can persist on and pivot from that machine.")
            .recommendation("Use GitHub-hosted runners for pull requests, or require approval for all outside contributors and use ephemeral runners.")
            .cleanup(Cleanup::manual("Change runner configuration manually."))
            .build(),
        );
    }

    // --- Insecure commands ----------------------------------------------------
    if lower.contains("actions_allow_unsecure_commands") && lower.contains("true") {
        out.push(
            finding(
                "GS-WF-UNSECURE-COMMANDS",
                "Deprecated insecure workflow commands are re-enabled",
                Severity::High,
                Confidence::High,
                rel_path,
                line_of(&lower, "actions_allow_unsecure_commands"),
                target,
            )
            .explanation("`ACTIONS_ALLOW_UNSECURE_COMMANDS` re-enables `set-env`/`add-path`, which let any process that prints to the log inject environment variables into later steps.")
            .recommendation("Remove the variable and use `$GITHUB_ENV` / `$GITHUB_PATH`.")
            .cleanup(Cleanup::manual("Remove the variable."))
            .build(),
        );
    }
    out
}

/// Replace mutable action references with commit SHAs.
///
/// `resolve` maps an action reference to the full SHA its tag currently points
/// to. References it cannot resolve are left unchanged. Returns the new text
/// and the list of `(original, sha)` replacements.
pub fn pin_actions(
    text: &str,
    resolve: &mut dyn FnMut(&ActionRef) -> Option<String>,
) -> (String, Vec<(String, String)>) {
    let re = Regex::new(r#"^(\s*-?\s*uses:\s*)(['"]?)([^'"\s#]+)(['"]?)(.*)$"#).expect("static");
    let mut changes = Vec::new();
    let mut out = String::with_capacity(text.len() + 256);
    for line in text.split_inclusive('\n') {
        let (body, nl) = match line.strip_suffix('\n') {
            Some(b) => match b.strip_suffix('\r') {
                Some(b2) => (b2, "\r\n"),
                None => (b, "\n"),
            },
            None => (line, ""),
        };
        if let Some(c) = re.captures(body) {
            let value = &c[3];
            if let Some(a) = parse_uses(value) {
                if !a.pinned {
                    if let Some(sha) = resolve(&a).filter(|s| is_full_sha(s)) {
                        let target = match &a.path {
                            Some(p) => format!("{}/{}", a.owner_repo, p),
                            None => a.owner_repo.clone(),
                        };
                        out.push_str(&format!(
                            "{}{}{}@{}{} # {}{}",
                            &c[1], &c[2], target, sha, &c[4], a.reference, nl
                        ));
                        changes.push((a.raw.clone(), sha));
                        continue;
                    }
                }
            }
        }
        out.push_str(body);
        out.push_str(nl);
    }
    (out, changes)
}

/// Insert a read-only top-level `permissions` block before `jobs:`. Returns
/// `None` if the workflow already declares top-level permissions or has no
/// top-level `jobs:` key.
pub fn add_read_only_permissions(text: &str) -> Option<String> {
    if text.lines().any(|l| l.starts_with("permissions:")) {
        return None;
    }
    let nl = if text.contains("\r\n") { "\r\n" } else { "\n" };
    let mut out = String::with_capacity(text.len() + 64);
    let mut inserted = false;
    for line in text.split_inclusive('\n') {
        if !inserted && line.starts_with("jobs:") {
            out.push_str(&format!("permissions:{nl}  contents: read{nl}{nl}"));
            inserted = true;
        }
        out.push_str(line);
    }
    inserted.then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const RISKY: &str = r#"name: risky
on:
  pull_request_target:
    types: [opened]
permissions: write-all
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - uses: some-org/deploy-action@main
      - uses: some-org/pinned@0123456789abcdef0123456789abcdef01234567
      - run: echo "${{ github.event.pull_request.title }}"
      - run: echo '${{ toJSON(secrets) }}' > all.txt
"#;

    fn ids(f: &[Finding]) -> Vec<&str> {
        f.iter().map(|f| f.rule_id.as_str()).collect()
    }

    #[test]
    fn detects_risky_workflow_patterns() {
        let f = analyze_workflow(".github/workflows/risky.yml", RISKY, &Target::default());
        let ids = ids(&f);
        for expected in [
            "GS-WF-UNPINNED-FIRST-PARTY",
            "GS-WF-UNPINNED-ACTION",
            "GS-WF-WRITE-ALL",
            "GS-WF-PRT-CHECKOUT",
            "GS-WF-SCRIPT-INJECTION",
            "GS-WF-SECRETS-DUMP",
        ] {
            assert!(ids.contains(&expected), "missing {expected}: {ids:?}");
        }
        // The SHA-pinned action is not reported.
        assert!(!f.iter().any(|x| x.title.contains("some-org/pinned")));
        let inj = f
            .iter()
            .find(|x| x.rule_id == "GS-WF-SCRIPT-INJECTION")
            .unwrap();
        assert_eq!(inj.resource.line, Some(15));
    }

    #[test]
    fn safe_workflow_has_no_findings() {
        let safe = "on: [push, pull_request]\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@0123456789abcdef0123456789abcdef01234567\n      - run: cargo test\n";
        let f = analyze_workflow(".github/workflows/ci.yml", safe, &Target::default());
        assert!(f.is_empty(), "{:?}", ids(&f));
    }

    #[test]
    fn missing_permissions_and_self_hosted() {
        let wf = "on: pull_request\njobs:\n  t:\n    runs-on: [self-hosted, linux]\n    steps:\n      - run: make\n";
        let f = analyze_workflow("w.yml", wf, &Target::default());
        let ids = ids(&f);
        assert!(ids.contains(&"GS-WF-NO-PERMISSIONS"));
        assert!(ids.contains(&"GS-WF-SELF-HOSTED-PR"));
    }

    #[test]
    fn invalid_yaml_is_reported() {
        let f = analyze_workflow("w.yml", "on: [push\njobs: {", &Target::default());
        assert_eq!(f[0].rule_id, "GS-WF-PARSE");
    }

    #[test]
    fn parse_uses_variants() {
        let a = parse_uses("actions/checkout@v4").unwrap();
        assert!(a.first_party && !a.pinned);
        let b = parse_uses("org/repo/sub/dir@abc").unwrap();
        assert_eq!(b.path.as_deref(), Some("sub/dir"));
        assert_eq!(b.owner_repo, "org/repo");
        assert!(parse_uses("./local-action").is_none());
        assert!(parse_uses("docker://alpine:3").is_none());
        assert!(parse_uses("noref").is_none());
        let sha256 = "a".repeat(64);
        assert!(parse_uses(&format!("o/r@{sha256}")).unwrap().pinned);
    }

    #[test]
    fn pinning_rewrites_only_resolvable_refs() {
        let text = "steps:\n  - uses: actions/checkout@v4\n  - uses: \"org/tool/sub@v1\"   # keep\n  - uses: org/unknown@v2\n  - uses: ./local\n";
        let sha = "0123456789abcdef0123456789abcdef01234567".to_string();
        let (out, changes) = pin_actions(text, &mut |a: &ActionRef| {
            (a.owner_repo != "org/unknown").then(|| sha.clone())
        });
        assert_eq!(changes.len(), 2);
        assert!(out.contains(&format!("uses: actions/checkout@{sha} # v4")));
        assert!(out.contains(&format!("uses: \"org/tool/sub@{sha}\"")));
        assert!(out.contains("org/unknown@v2"));
        assert!(out.contains("./local"));
    }

    #[test]
    fn pinning_rejects_bad_resolver_output() {
        let (out, changes) = pin_actions("- uses: a/b@v1\n", &mut |_| {
            Some("not-a-sha; rm -rf /".into())
        });
        assert!(changes.is_empty());
        assert_eq!(out, "- uses: a/b@v1\n");
    }

    #[test]
    fn permissions_insertion() {
        let wf = "on: push\njobs:\n  a:\n    runs-on: x\n";
        let out = add_read_only_permissions(wf).unwrap();
        assert!(out.contains("permissions:\n  contents: read\n\njobs:"));
        assert!(add_read_only_permissions(&out).is_none());
        assert!(add_read_only_permissions("on: push\n").is_none());
    }
}
