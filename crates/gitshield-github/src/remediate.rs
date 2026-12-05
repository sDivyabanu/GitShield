//! Repository remediation through reviewable pull requests.
//!
//! Safety properties:
//! * Changes are committed to a **new** branch created from the scanned
//!   commit; existing refs are never updated, nothing is force-pushed and no
//!   history is rewritten.
//! * Only deterministic, reviewable edits are made: pinning actions to the
//!   commit their tag currently resolves to, adding read-only `permissions`,
//!   and removing secret values from the latest version of a file.
//! * Previews never contain secret values.
//! * Removing a secret from a file does not revoke it; the pull request body
//!   and report say so explicitly.

use crate::client::{encode_path, encode_segment, GhError, GitHub};
use crate::repo::RemoteScan;
use base64::Engine as _;
use gitshield_core::{
    ActionOutcome, ActionRecord, Category, CleanupAction, Finding, ScanKind, ScanReport,
};
use gitshield_engine::secrets::find_secrets;
use gitshield_engine::workflow::{add_read_only_permissions, pin_actions, ActionRef};
use gitshield_engine::Engine;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};

/// Replacement written where a secret value was.
pub const SECRET_PLACEHOLDER: &str = "REMOVED-BY-GITSHIELD-rotate-and-load-from-secret-store";

/// Largest file GitShield edits through the API.
const MAX_EDIT_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone)]
pub struct FileChange {
    pub path: String,
    pub original: String,
    pub updated: String,
    /// `(finding id, what was changed)`.
    pub reasons: Vec<(String, String)>,
    /// True when the change removes secret values (preview is redacted).
    pub sensitive: bool,
}

#[derive(Debug, Clone, Default)]
pub struct RemediationPlan {
    pub repository: String,
    pub base_branch: String,
    pub base_commit: String,
    pub changes: Vec<FileChange>,
    /// Findings that cannot be fixed by a pull request, with the reason.
    pub manual: Vec<(String, String)>,
    pub credentials_to_rotate: Vec<String>,
}

impl RemediationPlan {
    pub fn is_empty(&self) -> bool {
        self.changes.is_empty()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum RemediationError {
    #[error(transparent)]
    GitHub(#[from] GhError),
    #[error("{0}")]
    Refused(String),
}

fn decode_content(v: &Value) -> Result<String, RemediationError> {
    if v["type"].as_str() != Some("file") {
        return Err(RemediationError::Refused("not a regular file".into()));
    }
    let raw: String = v["content"]
        .as_str()
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(raw)
        .map_err(|e| RemediationError::Refused(format!("invalid file encoding: {e}")))?;
    if bytes.len() > MAX_EDIT_BYTES {
        return Err(RemediationError::Refused("file too large to edit".into()));
    }
    String::from_utf8(bytes).map_err(|_| RemediationError::Refused("not UTF-8 text".into()))
}

/// Read a file at an exact commit.
pub fn read_file(
    gh: &GitHub,
    full: &str,
    path: &str,
    commit: &str,
) -> Result<String, RemediationError> {
    let v = gh.get(&format!(
        "/repos/{full}/contents/{}?ref={}",
        encode_path(path),
        encode_segment(commit)
    ))?;
    decode_content(&v)
}

/// Replace every secret value in `text`. Returns the new text and the number
/// of values replaced.
pub fn remove_secrets(engine: &Engine, text: &str) -> (String, usize) {
    let matches = find_secrets(&engine.rules.secrets, text);
    if matches.is_empty() {
        return (text.to_string(), 0);
    }
    let mut by_line: HashMap<u32, Vec<(usize, usize)>> = HashMap::new();
    for m in &matches {
        by_line.entry(m.line).or_default().push((m.start, m.end));
    }
    let mut out = String::with_capacity(text.len());
    let mut count = 0;
    for (i, line) in text.split_inclusive('\n').enumerate() {
        let Some(spans) = by_line.get_mut(&((i + 1) as u32)) else {
            out.push_str(line);
            continue;
        };
        spans.sort();
        let mut pos = 0;
        for &(s, e) in spans.iter() {
            if s < pos || e > line.len() {
                continue;
            }
            out.push_str(&line[pos..s]);
            out.push_str(SECRET_PLACEHOLDER);
            pos = e;
            count += 1;
        }
        out.push_str(&line[pos..]);
    }
    (out, count)
}

/// Build the remediation plan for a scanned repository.
pub fn plan_remediation(
    gh: &GitHub,
    engine: &Engine,
    scan: &RemoteScan,
    progress: &mut dyn FnMut(&str),
) -> RemediationPlan {
    let full = scan.repository["full_name"]
        .as_str()
        .unwrap_or("")
        .to_string();
    let mut plan = RemediationPlan {
        repository: full.clone(),
        base_branch: scan.branch.clone(),
        base_commit: scan.commit.clone(),
        ..Default::default()
    };
    // Group patchable findings that live in the scanned commit by file.
    let mut by_file: BTreeMap<String, Vec<&Finding>> = BTreeMap::new();
    for f in &scan.report.findings {
        if f.rotate_credential {
            plan.credentials_to_rotate
                .push(format!("{} ({})", f.title, f.resource.display()));
        }
        let in_head = f.resource.commit.as_deref() == Some(scan.commit.as_str());
        if f.cleanup.action == CleanupAction::RemediationPatch && in_head {
            by_file
                .entry(f.resource.location.clone())
                .or_default()
                .push(f);
        } else if f.cleanup.action != CleanupAction::None {
            plan.manual.push((f.id.clone(), f.cleanup.reason.clone()));
        }
    }
    let mut resolved: HashMap<String, Option<String>> = HashMap::new();
    for (path, findings) in by_file {
        progress(&format!("Preparing fix for {path}"));
        let original = match read_file(gh, &full, &path, &scan.commit) {
            Ok(t) => t,
            Err(e) => {
                for f in findings {
                    plan.manual
                        .push((f.id.clone(), format!("could not read {path}: {e}")));
                }
                continue;
            }
        };
        let mut text = original.clone();
        let mut reasons = Vec::new();
        let mut sensitive = false;
        let workflow_ids: Vec<&Finding> = findings
            .iter()
            .copied()
            .filter(|f| f.category == Category::Workflow)
            .collect();
        if workflow_ids
            .iter()
            .any(|f| f.rule_id.starts_with("GS-WF-UNPINNED"))
        {
            let mut resolver = |a: &ActionRef| -> Option<String> {
                let key = format!("{}@{}", a.owner_repo, a.reference);
                resolved
                    .entry(key)
                    .or_insert_with(|| {
                        crate::repo::resolve_commit(gh, &a.owner_repo, &a.reference).ok()
                    })
                    .clone()
            };
            let (pinned, changes) = pin_actions(&text, &mut resolver);
            if !changes.is_empty() {
                text = pinned;
                for f in workflow_ids
                    .iter()
                    .filter(|f| f.rule_id.starts_with("GS-WF-UNPINNED"))
                {
                    reasons.push((
                        f.id.clone(),
                        "pinned actions to the commit their tag currently points to".to_string(),
                    ));
                }
            }
        }
        if workflow_ids
            .iter()
            .any(|f| f.rule_id == "GS-WF-NO-PERMISSIONS")
        {
            if let Some(t) = add_read_only_permissions(&text) {
                text = t;
                for f in workflow_ids
                    .iter()
                    .filter(|f| f.rule_id == "GS-WF-NO-PERMISSIONS")
                {
                    reasons.push((
                        f.id.clone(),
                        "added a read-only top-level permissions block".to_string(),
                    ));
                }
            }
        }
        let secret_findings: Vec<&&Finding> = findings
            .iter()
            .filter(|f| f.category == Category::Secret)
            .collect();
        if !secret_findings.is_empty() {
            let (t, n) = remove_secrets(engine, &text);
            if n > 0 {
                text = t;
                sensitive = true;
                for f in &secret_findings {
                    reasons.push((
                        f.id.clone(),
                        "removed the secret value from the latest version".to_string(),
                    ));
                }
            }
        }
        // Findings that the automated edit could not resolve need manual work.
        for f in &findings {
            if !reasons.iter().any(|(id, _)| id == &f.id) {
                plan.manual.push((
                    f.id.clone(),
                    "no safe automatic edit is available for this finding".into(),
                ));
            }
        }
        if text != original {
            plan.changes.push(FileChange {
                path,
                original,
                updated: text,
                reasons,
                sensitive,
            });
        }
    }
    plan.credentials_to_rotate.sort();
    plan.credentials_to_rotate.dedup();
    plan
}

/// Unified diff of the plan. Lines of sensitive files are redacted.
pub fn preview(engine: &Engine, plan: &RemediationPlan) -> String {
    let mut out = String::new();
    for c in &plan.changes {
        let diff = similar::TextDiff::from_lines(&c.original, &c.updated);
        let text = diff
            .unified_diff()
            .context_radius(2)
            .header(&format!("a/{}", c.path), &format!("b/{}", c.path))
            .to_string();
        for line in text.lines() {
            if c.sensitive {
                out.push_str(&engine.redact(line));
            } else {
                out.push_str(line);
            }
            out.push('\n');
        }
    }
    out
}

fn pr_body(plan: &RemediationPlan) -> String {
    let mut b = String::from(
        "## GitShield remediation\n\nThis pull request was prepared by `gitshield defend repository` \
         from the scan of commit `",
    );
    b.push_str(&plan.base_commit);
    b.push_str("`. Review every change before merging.\n\n### Changes\n\n");
    for c in &plan.changes {
        b.push_str(&format!("- `{}`\n", c.path));
        for (id, why) in &c.reasons {
            b.push_str(&format!("  - {why} ({id})\n"));
        }
    }
    if !plan.credentials_to_rotate.is_empty() {
        b.push_str(
            "\n### Credentials must be rotated\n\nRemoving a secret from a file does **not** revoke \
             it, and earlier commits still contain it. Revoke and replace these credentials now:\n\n",
        );
        for c in &plan.credentials_to_rotate {
            b.push_str(&format!("- {c}\n"));
        }
    }
    if !plan.manual.is_empty() {
        b.push_str(&format!(
            "\n### Not changed automatically\n\n{} finding(s) need manual follow-up; see the GitShield report.\n",
            plan.manual.len()
        ));
    }
    b.push_str(
        "\n### Safety\n\n- Created on a new branch from the scanned commit; no existing branch was \
         modified.\n- No history was rewritten and nothing was force-pushed.\n- Pinned SHAs are \
         the commits the referenced tags pointed to at remediation time; verify them before \
         merging.\n",
    );
    b
}

fn file_mode(tree: &Value, path: &str) -> String {
    tree["tree"]
        .as_array()
        .and_then(|entries| {
            entries
                .iter()
                .find(|e| e["path"].as_str() == Some(path))
                .and_then(|e| e["mode"].as_str())
        })
        .filter(|m| *m == "100644" || *m == "100755")
        .unwrap_or("100644")
        .to_string()
}

#[derive(Debug, Clone)]
pub struct AppliedRemediation {
    pub branch: String,
    pub commit: String,
    pub pull_request: String,
}

/// Create the remediation branch, commit and pull request.
pub fn apply_remediation(
    gh: &GitHub,
    plan: &RemediationPlan,
    branch_name: &str,
    progress: &mut dyn FnMut(&str),
) -> Result<AppliedRemediation, RemediationError> {
    if plan.changes.is_empty() {
        return Err(RemediationError::Refused("nothing to change".into()));
    }
    if !branch_name.starts_with("gitshield/")
        || branch_name.contains("..")
        || branch_name
            .chars()
            .any(|c| c.is_whitespace() || "~^:?*[\\".contains(c))
    {
        return Err(RemediationError::Refused(format!(
            "invalid remediation branch name '{branch_name}'"
        )));
    }
    let full = &plan.repository;
    let api = format!("/repos/{full}");
    // The branch must not exist: GitShield never updates an existing ref.
    if gh
        .get_optional(&format!("{api}/git/ref/heads/{}", encode_path(branch_name)))?
        .is_some()
    {
        return Err(RemediationError::Refused(format!(
            "branch '{branch_name}' already exists; GitShield never overwrites branches"
        )));
    }
    progress("Reading the base commit");
    let base = gh.get(&format!("{api}/git/commits/{}", plan.base_commit))?;
    let base_tree = base["tree"]["sha"]
        .as_str()
        .ok_or_else(|| GhError::Decode("commit without tree".into()))?
        .to_string();
    let tree_listing = gh
        .get(&format!("{api}/git/trees/{base_tree}?recursive=1"))
        .unwrap_or(Value::Null);
    let mut entries = Vec::new();
    for c in &plan.changes {
        progress(&format!("Uploading {}", c.path));
        let blob = gh.post(
            &format!("{api}/git/blobs"),
            &json!({"content": c.updated, "encoding": "utf-8"}),
        )?;
        entries.push(json!({
            "path": c.path,
            "mode": file_mode(&tree_listing, &c.path),
            "type": "blob",
            "sha": blob["sha"],
        }));
    }
    let tree = gh.post(
        &format!("{api}/git/trees"),
        &json!({"base_tree": base_tree, "tree": entries}),
    )?;
    let fixed: usize = plan.changes.iter().map(|c| c.reasons.len()).sum();
    let commit = gh.post(
        &format!("{api}/git/commits"),
        &json!({
            "message": format!(
                "Fix {fixed} GitShield finding(s) in {} file(s)\n\nPrepared by gitshield defend repository from {}.",
                plan.changes.len(),
                plan.base_commit
            ),
            "tree": tree["sha"],
            "parents": [plan.base_commit],
        }),
    )?;
    let commit_sha = commit["sha"]
        .as_str()
        .ok_or_else(|| GhError::Decode("commit without sha".into()))?
        .to_string();
    progress(&format!("Creating branch {branch_name}"));
    gh.post(
        &format!("{api}/git/refs"),
        &json!({"ref": format!("refs/heads/{branch_name}"), "sha": commit_sha}),
    )?;
    progress("Opening the pull request");
    let pr = gh.post(
        &format!("{api}/pulls"),
        &json!({
            "title": format!("Security fixes from GitShield ({fixed} finding(s))"),
            "head": branch_name,
            "base": plan.base_branch,
            "body": pr_body(plan),
            "maintainer_can_modify": true,
        }),
    )?;
    Ok(AppliedRemediation {
        branch: branch_name.to_string(),
        commit: commit_sha,
        pull_request: pr["html_url"].as_str().unwrap_or("").to_string(),
    })
}

/// Record the plan (and, if applied, its outcome) as a remediation report.
pub fn remediation_report(
    scan: &RemoteScan,
    plan: &RemediationPlan,
    applied: Option<&Result<AppliedRemediation, RemediationError>>,
    rules_version: &str,
) -> ScanReport {
    let mut r = ScanReport::new(ScanKind::Remediation, rules_version);
    r.scope.push(plan.repository.clone());
    r.context = scan.report.context.clone();
    r.findings = scan.report.findings.clone();
    r.coverage = scan.report.coverage.clone();
    let (outcome, detail, recovery) = match applied {
        None => (
            ActionOutcome::DryRun,
            "dry run: no branch or pull request was created".to_string(),
            None,
        ),
        Some(Ok(a)) => (
            ActionOutcome::Succeeded,
            format!(
                "committed {} on branch {} — {}",
                a.commit, a.branch, a.pull_request
            ),
            Some(format!(
                "close the pull request and delete branch {} to discard",
                a.branch
            )),
        ),
        Some(Err(e)) => (ActionOutcome::Failed, e.to_string(), None),
    };
    for c in &plan.changes {
        for (id, why) in &c.reasons {
            let mut rec = ActionRecord::new(
                "remediation patch",
                format!("{}:{}", plan.repository, c.path),
                outcome,
                format!("{why}; {detail}"),
            )
            .for_finding(id.clone());
            if let Some(rv) = &recovery {
                rec = rec.with_recovery(rv.clone());
            }
            r.actions.push(rec);
        }
    }
    for (id, why) in &plan.manual {
        r.actions.push(
            ActionRecord::new(
                "manual follow-up",
                &plan.repository,
                ActionOutcome::Skipped,
                why.clone(),
            )
            .for_finding(id.clone()),
        );
    }
    if !plan.credentials_to_rotate.is_empty() {
        r.notes.push(format!(
            "{} credential(s) must be revoked and rotated; removing them from files does not invalidate them.",
            plan.credentials_to_rotate.len()
        ));
    }
    r.finalize();
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::tests::client;
    use crate::repo::tests::{mock_repo, SHA};
    use crate::repo::{scan_remote_repository, RemoteScanOptions};

    fn token() -> String {
        format!("ghp_{}", "Zz9Yy8Xx7Ww6Vv5Uu4Tt3Ss2Rr1Qq0Pp9Oo8")
    }

    fn b64(s: &str) -> String {
        base64::engine::general_purpose::STANDARD.encode(s)
    }

    #[test]
    fn secrets_are_replaced_without_touching_other_text() {
        let e = Engine::builtin().unwrap();
        let t = format!("a = 1\nTOKEN = \"{}\"\nb = 2\n", token());
        let (out, n) = remove_secrets(&e, &t);
        assert_eq!(n, 1);
        assert!(!out.contains(&token()));
        assert!(out.contains(SECRET_PLACEHOLDER));
        assert!(out.starts_with("a = 1\n") && out.ends_with("b = 2\n"));
        assert_eq!(
            remove_secrets(&e, "nothing here\n"),
            ("nothing here\n".into(), 0)
        );
    }

    fn scanned(s: &mut mockito::Server) -> (GitHub, Engine, RemoteScan) {
        let wf = "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: some/action@v1\n";
        let env = format!("API_TOKEN={}\n", token());
        mock_repo(s, &[(".github/workflows/ci.yml", wf), ("deploy.env", &env)]);
        s.mock(
            "GET",
            format!("/repos/octo/app/contents/.github/workflows/ci.yml?ref={SHA}").as_str(),
        )
        .with_body(json!({"type":"file","content": b64(wf)}).to_string())
        .create();
        s.mock(
            "GET",
            format!("/repos/octo/app/contents/deploy.env?ref={SHA}").as_str(),
        )
        .with_body(json!({"type":"file","content": b64(&env)}).to_string())
        .create();
        s.mock("GET", "/repos/some/action/commits/v1")
            .with_body(r#"{"sha":"abcdefabcdefabcdefabcdefabcdefabcdefabcd"}"#)
            .create();
        let gh = client(s);
        let e = Engine::builtin().unwrap();
        let scan = scan_remote_repository(
            &gh,
            &e,
            "octo/app",
            &RemoteScanOptions {
                history_commits: 0,
                external_tools: false,
                ..Default::default()
            },
            &mut |_| {},
        )
        .unwrap();
        (gh, e, scan)
    }

    #[test]
    fn plan_and_redacted_preview() {
        let mut s = mockito::Server::new();
        let (gh, e, scan) = scanned(&mut s);
        let plan = plan_remediation(&gh, &e, &scan, &mut |_| {});
        assert_eq!(plan.changes.len(), 2, "{:?}", plan.manual);
        let wf = plan
            .changes
            .iter()
            .find(|c| c.path.ends_with("ci.yml"))
            .unwrap();
        assert!(wf
            .updated
            .contains("some/action@abcdefabcdefabcdefabcdefabcdefabcdefabcd # v1"));
        assert!(wf.updated.contains("permissions:\n  contents: read"));
        let env = plan
            .changes
            .iter()
            .find(|c| c.path == "deploy.env")
            .unwrap();
        assert!(env.sensitive);
        assert_eq!(plan.credentials_to_rotate.len(), 1);
        let p = preview(&e, &plan);
        assert!(p.contains("+      - uses: some/action@abcdef"));
        assert!(!p.contains(&token()), "preview leaked the secret:\n{p}");
        assert!(p.contains("a/deploy.env"));
        let dry = remediation_report(&scan, &plan, None, "t");
        assert!(dry
            .actions
            .iter()
            .all(|a| a.outcome != ActionOutcome::Succeeded));
        assert!(!serde_json::to_string(&dry).unwrap().contains(&token()));
    }

    #[test]
    fn apply_creates_new_branch_commit_and_pr_only() {
        let mut s = mockito::Server::new();
        let (gh, e, scan) = scanned(&mut s);
        let plan = plan_remediation(&gh, &e, &scan, &mut |_| {});
        s.mock("GET", "/repos/octo/app/git/ref/heads/gitshield/fix-1")
            .with_status(404)
            .create();
        s.mock("GET", format!("/repos/octo/app/git/commits/{SHA}").as_str())
            .with_body(r#"{"tree":{"sha":"tree0"}}"#)
            .create();
        s.mock("GET", "/repos/octo/app/git/trees/tree0?recursive=1")
            .with_body(r#"{"tree":[{"path":"deploy.env","mode":"100755"}]}"#)
            .create();
        let blobs = s
            .mock("POST", "/repos/octo/app/git/blobs")
            .with_status(201)
            .with_body(r#"{"sha":"blob1"}"#)
            .expect(2)
            .create();
        let tree = s
            .mock("POST", "/repos/octo/app/git/trees")
            .match_body(mockito::Matcher::PartialJson(json!({"base_tree":"tree0"})))
            .match_body(mockito::Matcher::Regex("100755".into()))
            .with_status(201)
            .with_body(r#"{"sha":"tree1"}"#)
            .create();
        let commit = s
            .mock("POST", "/repos/octo/app/git/commits")
            .match_body(mockito::Matcher::PartialJson(
                json!({"parents":[SHA],"tree":"tree1"}),
            ))
            .with_status(201)
            .with_body(r#"{"sha":"newcommit"}"#)
            .create();
        let refm = s
            .mock("POST", "/repos/octo/app/git/refs")
            .match_body(mockito::Matcher::PartialJson(
                json!({"ref":"refs/heads/gitshield/fix-1","sha":"newcommit"}),
            ))
            .with_status(201)
            .with_body("{}")
            .create();
        let pr = s
            .mock("POST", "/repos/octo/app/pulls")
            .match_body(mockito::Matcher::PartialJson(
                json!({"head":"gitshield/fix-1","base":"main"}),
            ))
            .with_status(201)
            .with_body(r#"{"html_url":"https://github.com/octo/app/pull/7"}"#)
            .create();
        // Any attempt to update an existing ref would hit PATCH and fail the test.
        let no_patch = s.mock("PATCH", mockito::Matcher::Any).expect(0).create();
        let applied = apply_remediation(&gh, &plan, "gitshield/fix-1", &mut |_| {}).unwrap();
        assert_eq!(applied.pull_request, "https://github.com/octo/app/pull/7");
        for m in [blobs, tree, commit, refm, pr, no_patch] {
            m.assert();
        }
        let rep = remediation_report(&scan, &plan, Some(&Ok(applied)), "t");
        assert!(rep
            .actions
            .iter()
            .any(|a| a.outcome == ActionOutcome::Succeeded));
    }

    #[test]
    fn existing_branch_and_bad_names_are_refused() {
        let mut s = mockito::Server::new();
        let (gh, e, scan) = scanned(&mut s);
        let plan = plan_remediation(&gh, &e, &scan, &mut |_| {});
        s.mock("GET", "/repos/octo/app/git/ref/heads/gitshield/taken")
            .with_body(r#"{"ref":"refs/heads/gitshield/taken"}"#)
            .create();
        assert!(matches!(
            apply_remediation(&gh, &plan, "gitshield/taken", &mut |_| {}),
            Err(RemediationError::Refused(_))
        ));
        for bad in [
            "main",
            "gitshield/../main",
            "gitshield/a b",
            "gitshield/x:y",
        ] {
            assert!(matches!(
                apply_remediation(&gh, &plan, bad, &mut |_| {}),
                Err(RemediationError::Refused(_))
            ));
        }
    }
}
