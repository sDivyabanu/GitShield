//! Automatic protection setup.
//!
//! * Installs the GitShield caller workflow into repositories through a pull
//!   request on a new branch (never a direct push to the default branch).
//! * Creates a private central `gitshield-security` repository with the
//!   scheduled account auditor, also through a pull request.
//!
//! GitShield never reads, stores or uploads the audit token: the user adds it
//! as an encrypted Actions secret with `gh secret set`, which prompts for it.

use crate::client::{encode_path, encode_segment, parse_repo_slug, GhError, GitHub};
use base64::Engine as _;
use gitshield_core::{ActionOutcome, ActionRecord, ScanKind, ScanReport};
use serde_json::{json, Value};

pub const DEFAULT_GITSHIELD_REPO: &str = "sDivyabanu/GitShield";
pub const CALLER_PATH: &str = ".github/workflows/gitshield.yml";
pub const AUDITOR_PATH: &str = ".github/workflows/gitshield-audit.yml";
pub const CENTRAL_REPO_NAME: &str = "gitshield-security";
pub const SETUP_BRANCH: &str = "gitshield/protect";

const CALLER_TEMPLATE: &str = include_str!("../../../templates/gitshield.yml");
const AUDITOR_TEMPLATE: &str = include_str!("../../../templates/gitshield-auditor.yml");

/// The GitShield version workflows will run: an exact commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitShieldPin {
    pub repository: String,
    pub sha: String,
    /// Human label (tag or branch) recorded as a comment next to the SHA.
    pub label: String,
}

fn safe_branch_name(b: &str) -> bool {
    !b.is_empty()
        && b.len() <= 200
        && !b.contains("..")
        && b.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/'))
}

fn safe_label(l: &str) -> String {
    l.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/'))
        .take(64)
        .collect()
}

/// Resolve the GitShield reference workflows will be pinned to.
pub fn resolve_pin(gh: &GitHub, repository: &str, reference: &str) -> Result<GitShieldPin, String> {
    let (o, r) = parse_repo_slug(repository)?;
    let repository = format!("{o}/{r}");
    let sha = crate::repo::resolve_commit(gh, &repository, reference)
        .map_err(|e| format!("could not resolve {repository}@{reference}: {e}"))?;
    Ok(GitShieldPin {
        repository,
        sha,
        label: safe_label(reference),
    })
}

fn validate_pin(pin: &GitShieldPin) -> Result<(), String> {
    parse_repo_slug(&pin.repository)?;
    if !gitshield_engine::workflow::is_full_sha(&pin.sha)
        || pin.sha.chars().any(|c| c.is_ascii_uppercase())
    {
        return Err(format!("'{}' is not a full lowercase commit SHA", pin.sha));
    }
    Ok(())
}

/// Render the per-repository caller workflow.
pub fn render_caller(pin: &GitShieldPin, default_branch: &str) -> Result<String, String> {
    validate_pin(pin)?;
    if !safe_branch_name(default_branch) {
        return Err(format!(
            "unsupported default branch name '{default_branch}'"
        ));
    }
    Ok(CALLER_TEMPLATE
        .replace("__GITSHIELD_REPO__", &pin.repository)
        .replace("__GITSHIELD_SHA__", &pin.sha)
        .replace("__GITSHIELD_LABEL__", &safe_label(&pin.label))
        .replace("__DEFAULT_BRANCH__", default_branch))
}

/// Render the central auditor workflow.
pub fn render_auditor(pin: &GitShieldPin) -> Result<String, String> {
    validate_pin(pin)?;
    Ok(AUDITOR_TEMPLATE
        .replace("__GITSHIELD_REPO__", &pin.repository)
        .replace("__GITSHIELD_SHA__", &pin.sha)
        .replace("__GITSHIELD_LABEL__", &safe_label(&pin.label)))
}

/// What `protect install` will do for one repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlannedStep {
    /// Open a pull request adding the workflow.
    Install {
        repository: String,
        default_branch: String,
    },
    /// Already protected (workflow present); nothing to do.
    AlreadyInstalled { repository: String },
    /// Cannot be done (archived, no permission, ...).
    Skip { repository: String, reason: String },
}

impl PlannedStep {
    pub fn describe(&self) -> String {
        match self {
            PlannedStep::Install {
                repository,
                default_branch,
            } => format!(
                "{repository}: open a pull request adding {CALLER_PATH} (base: {default_branch})"
            ),
            PlannedStep::AlreadyInstalled { repository } => {
                format!("{repository}: already has {CALLER_PATH}; unchanged")
            }
            PlannedStep::Skip { repository, reason } => format!("{repository}: skipped — {reason}"),
        }
    }
}

/// Decide what to do for each repository.
pub fn plan_install(gh: &GitHub, repos: &[Value]) -> Vec<PlannedStep> {
    repos
        .iter()
        .map(|r| {
            let full = r["full_name"].as_str().unwrap_or("").to_string();
            let branch = r["default_branch"].as_str().unwrap_or("main").to_string();
            if r["archived"].as_bool() == Some(true) {
                return PlannedStep::Skip {
                    repository: full,
                    reason: "archived (read-only)".into(),
                };
            }
            let can_push = r["permissions"]["push"].as_bool().unwrap_or(false)
                || r["permissions"]["admin"].as_bool().unwrap_or(false);
            if !can_push {
                return PlannedStep::Skip {
                    repository: full,
                    reason: "no write access".into(),
                };
            }
            if !safe_branch_name(&branch) {
                return PlannedStep::Skip {
                    repository: full,
                    reason: format!("unsupported default branch name '{branch}'"),
                };
            }
            match gh.get_optional(&format!(
                "/repos/{full}/contents/{}?ref={}",
                encode_path(CALLER_PATH),
                encode_segment(&branch)
            )) {
                Ok(Some(_)) => PlannedStep::AlreadyInstalled { repository: full },
                Ok(None) => PlannedStep::Install {
                    repository: full,
                    default_branch: branch,
                },
                Err(e) => PlannedStep::Skip {
                    repository: full,
                    reason: e.to_string(),
                },
            }
        })
        .collect()
}

/// One file proposed through a pull request.
pub struct FileProposal<'a> {
    pub path: &'a str,
    pub content: &'a str,
    pub title: &'a str,
    pub body: &'a str,
}

/// Create `branch` from the head of `base`, add one file and open a pull request.
/// Never touches an existing branch.
pub fn add_file_via_pull_request(
    gh: &GitHub,
    full: &str,
    base: &str,
    branch: &str,
    file: &FileProposal,
) -> Result<String, GhError> {
    let api = format!("/repos/{full}");
    if gh
        .get_optional(&format!("{api}/git/ref/heads/{}", encode_path(branch)))?
        .is_some()
    {
        return Err(GhError::Api {
            status: 409,
            path: format!("{full}@{branch}"),
            message: format!(
                "branch {branch} already exists (a previous setup pull request may be open); GitShield never overwrites branches"
            ),
        });
    }
    let head = gh.get(&format!("{api}/git/ref/heads/{}", encode_path(base)))?;
    let sha = head["object"]["sha"]
        .as_str()
        .ok_or_else(|| GhError::Decode("ref without sha".into()))?;
    gh.post(
        &format!("{api}/git/refs"),
        &json!({"ref": format!("refs/heads/{branch}"), "sha": sha}),
    )?;
    gh.put(
        &format!("{api}/contents/{}", encode_path(file.path)),
        &json!({
            "message": file.title,
            "content": base64::engine::general_purpose::STANDARD.encode(file.content),
            "branch": branch,
        }),
    )?;
    let pr = gh.post(
        &format!("{api}/pulls"),
        &json!({"title": file.title, "head": branch, "base": base, "body": file.body}),
    )?;
    Ok(pr["html_url"].as_str().unwrap_or("").to_string())
}

fn install_body(pin: &GitShieldPin) -> String {
    format!(
        "## Enable GitShield repository protection\n\n\
         Adds `{CALLER_PATH}`, which runs the GitShield scan on pushes to the default branch, \
         on every pull request, weekly, and on demand.\n\n\
         - GitShield version: `{}@{}` ({})\n\
         - Permissions: `contents: read` only; no secrets are used.\n\
         - Pull requests from forks are scanned with GitHub's read-only token.\n\
         - Reports are uploaded as workflow artifacts.\n\n\
         After merging, make the **GitShield** check required in a branch ruleset \
         (see docs/branch-protection.md in the GitShield repository).\n",
        pin.repository, pin.sha, pin.label
    )
}

/// Execute the planned installs. Returns one action record per repository.
pub fn execute_install(
    gh: &GitHub,
    pin: &GitShieldPin,
    plan: &[PlannedStep],
    progress: &mut dyn FnMut(&str),
) -> Vec<ActionRecord> {
    let mut out = Vec::new();
    for step in plan {
        match step {
            PlannedStep::Install {
                repository,
                default_branch,
            } => {
                progress(&format!("Opening setup pull request in {repository}"));
                let result = render_caller(pin, default_branch)
                    .map_err(GhError::Decode)
                    .and_then(|wf| {
                        add_file_via_pull_request(
                            gh,
                            repository,
                            default_branch,
                            SETUP_BRANCH,
                            &FileProposal {
                                path: CALLER_PATH,
                                content: &wf,
                                title: "Enable GitShield repository protection",
                                body: &install_body(pin),
                            },
                        )
                    });
                out.push(match result {
                    Ok(url) => ActionRecord::new(
                        "install protection workflow",
                        repository,
                        ActionOutcome::Succeeded,
                        format!("pull request opened: {url}"),
                    )
                    .with_recovery(format!(
                        "close the pull request and delete branch {SETUP_BRANCH}"
                    )),
                    Err(e) => ActionRecord::new(
                        "install protection workflow",
                        repository,
                        ActionOutcome::Failed,
                        workflow_permission_hint(&e),
                    ),
                });
            }
            PlannedStep::AlreadyInstalled { repository } => out.push(ActionRecord::new(
                "install protection workflow",
                repository,
                ActionOutcome::Skipped,
                "workflow already present",
            )),
            PlannedStep::Skip { repository, reason } => out.push(ActionRecord::new(
                "install protection workflow",
                repository,
                ActionOutcome::Skipped,
                reason.clone(),
            )),
        }
    }
    out
}

fn workflow_permission_hint(e: &GhError) -> String {
    let base = e.to_string();
    if e.is_access_problem() || base.contains("workflow") {
        format!(
            "{base}. Creating workflow files needs the `workflow` scope (`gh auth refresh -s workflow`) \
             or, for fine-grained tokens, Contents, Pull requests and Workflows write access."
        )
    } else {
        base
    }
}

/// Create (if needed) the private central repository and propose the auditor workflow.
pub fn setup_central_repository(
    gh: &GitHub,
    owner: &str,
    pin: &GitShieldPin,
    progress: &mut dyn FnMut(&str),
) -> Vec<ActionRecord> {
    let full = format!("{owner}/{CENTRAL_REPO_NAME}");
    let mut out = Vec::new();
    let repo = match gh.get_optional(&format!("/repos/{full}")) {
        Ok(Some(r)) => {
            if r["private"].as_bool() != Some(true) {
                out.push(ActionRecord::new(
                    "central auditor",
                    &full,
                    ActionOutcome::Failed,
                    "the repository exists but is public; audit reports would be visible to anyone. Make it private and run setup again",
                ));
                return out;
            }
            r
        }
        Ok(None) => {
            progress(&format!("Creating private repository {full}"));
            match gh.post(
                "/user/repos",
                &json!({
                    "name": CENTRAL_REPO_NAME,
                    "private": true,
                    "auto_init": true,
                    "description": "GitShield scheduled account security audit",
                    "has_issues": false,
                    "has_wiki": false,
                    "has_projects": false,
                }),
            ) {
                Ok(r) => {
                    out.push(
                        ActionRecord::new(
                            "create central repository",
                            &full,
                            ActionOutcome::Succeeded,
                            "private repository created",
                        )
                        .with_recovery(format!(
                            "delete {full} in its settings if no longer needed"
                        )),
                    );
                    r
                }
                Err(e) => {
                    out.push(ActionRecord::new(
                        "create central repository",
                        &full,
                        ActionOutcome::Failed,
                        e.to_string(),
                    ));
                    return out;
                }
            }
        }
        Err(e) => {
            out.push(ActionRecord::new(
                "central auditor",
                &full,
                ActionOutcome::Failed,
                e.to_string(),
            ));
            return out;
        }
    };
    let branch = repo["default_branch"]
        .as_str()
        .unwrap_or("main")
        .to_string();
    match gh.get_optional(&format!(
        "/repos/{full}/contents/{}?ref={}",
        encode_path(AUDITOR_PATH),
        encode_segment(&branch)
    )) {
        Ok(Some(_)) => {
            out.push(ActionRecord::new(
                "install auditor workflow",
                &full,
                ActionOutcome::Skipped,
                "auditor workflow already present",
            ));
        }
        Ok(None) => {
            progress("Proposing the auditor workflow");
            let body = format!(
                "## Enable the GitShield account auditor\n\n\
                 Runs `gitshield inspect account --scan-repositories` daily and uploads the report \
                 as an artifact of this private repository.\n\n\
                 Before merging, add the encrypted secret:\n\n\
                 ```\ngh secret set GITSHIELD_AUDIT_TOKEN --repo {full}\n```\n\n\
                 Use a fine-grained token with read-only access (Administration, Contents, Metadata, \
                 Webhooks, Actions: read) to all repositories. GitShield never sees this token.\n"
            );
            let result = render_auditor(pin).map_err(GhError::Decode).and_then(|wf| {
                add_file_via_pull_request(
                    gh,
                    &full,
                    &branch,
                    SETUP_BRANCH,
                    &FileProposal {
                        path: AUDITOR_PATH,
                        content: &wf,
                        title: "Enable the GitShield account auditor",
                        body: &body,
                    },
                )
            });
            out.push(match result {
                Ok(url) => ActionRecord::new(
                    "install auditor workflow",
                    &full,
                    ActionOutcome::Succeeded,
                    format!("pull request opened: {url}"),
                ),
                Err(e) => ActionRecord::new(
                    "install auditor workflow",
                    &full,
                    ActionOutcome::Failed,
                    workflow_permission_hint(&e),
                ),
            });
        }
        Err(e) => out.push(ActionRecord::new(
            "install auditor workflow",
            &full,
            ActionOutcome::Failed,
            e.to_string(),
        )),
    }
    let secret_set = gh
        .get_optional(&format!(
            "/repos/{full}/actions/secrets/GITSHIELD_AUDIT_TOKEN"
        ))
        .ok()
        .flatten()
        .is_some();
    out.push(ActionRecord::new(
        "audit token secret",
        &full,
        if secret_set {
            ActionOutcome::Succeeded
        } else {
            ActionOutcome::Skipped
        },
        if secret_set {
            "GITSHIELD_AUDIT_TOKEN is configured".to_string()
        } else {
            format!("not configured yet: run `gh secret set GITSHIELD_AUDIT_TOKEN --repo {full}`")
        },
    ));
    out
}

/// Build the protection setup report.
pub fn setup_report(
    actions: Vec<ActionRecord>,
    pin: &GitShieldPin,
    rules_version: &str,
) -> ScanReport {
    let mut r = ScanReport::new(ScanKind::ProtectionSetup, rules_version);
    r.scope = actions.iter().map(|a| a.target.clone()).collect();
    r.scope.dedup();
    r.notes.push(format!(
        "Workflows are pinned to {}@{} ({}).",
        pin.repository, pin.sha, pin.label
    ));
    r.actions = actions;
    r.finalize();
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::tests::client;
    use gitshield_engine::workflow::analyze_workflow;
    use gitshield_engine::Target;

    fn pin() -> GitShieldPin {
        GitShieldPin {
            repository: "sDivyabanu/GitShield".into(),
            sha: "a".repeat(64),
            label: "main".into(),
        }
    }

    #[test]
    fn rendered_workflows_are_pinned_least_privilege_and_pass_our_own_analysis() {
        let caller = render_caller(&pin(), "main").unwrap();
        assert!(!caller.contains("__"));
        assert!(caller.contains(&format!("gitshield-scan.yml@{} # main", "a".repeat(64))));
        assert!(caller.contains("permissions:\n  contents: read"));
        assert!(!caller.contains("pull_request_target"));
        let auditor = render_auditor(&pin()).unwrap();
        assert!(!auditor.contains("__"));
        for (name, text) in [("caller", &caller), ("auditor", &auditor)] {
            let f = analyze_workflow(".github/workflows/x.yml", text, &Target::local());
            assert!(
                f.is_empty(),
                "{name} workflow has findings: {:?}",
                f.iter().map(|x| &x.rule_id).collect::<Vec<_>>()
            );
        }
        // The reusable workflow in this repository passes as well.
        let reusable = include_str!("../../../.github/workflows/gitshield-scan.yml");
        let f = analyze_workflow(
            ".github/workflows/gitshield-scan.yml",
            reusable,
            &Target::local(),
        );
        assert!(
            f.is_empty(),
            "{:?}",
            f.iter().map(|x| &x.rule_id).collect::<Vec<_>>()
        );
    }

    #[test]
    fn rendering_rejects_injection() {
        assert!(render_caller(&pin(), "main\"\n  evil: x").is_err());
        let mut bad = pin();
        bad.sha = "v1".into();
        assert!(render_caller(&bad, "main").is_err());
        bad = pin();
        bad.repository = "a/b\nrun: x".into();
        assert!(render_auditor(&bad).is_err());
        bad = pin();
        bad.label = "v1\n  run: evil".into();
        assert!(!render_caller(&bad, "main").unwrap().contains("evil:"));
    }

    #[test]
    fn plan_and_execute_install() {
        let mut s = mockito::Server::new();
        s.mock(
            "GET",
            "/repos/o/new/contents/.github/workflows/gitshield.yml?ref=main",
        )
        .with_status(404)
        .create();
        s.mock(
            "GET",
            "/repos/o/done/contents/.github/workflows/gitshield.yml?ref=main",
        )
        .with_body(r#"{"type":"file"}"#)
        .create();
        let gh = client(&s);
        let repos = serde_json::json!([
            {"full_name":"o/new","default_branch":"main","permissions":{"push":true}},
            {"full_name":"o/done","default_branch":"main","permissions":{"admin":true}},
            {"full_name":"o/old","default_branch":"main","archived":true,"permissions":{"admin":true}},
            {"full_name":"o/ro","default_branch":"main","permissions":{"pull":true}}
        ]);
        let plan = plan_install(&gh, repos.as_array().unwrap());
        assert!(
            matches!(&plan[0], PlannedStep::Install { repository, .. } if repository == "o/new")
        );
        assert!(matches!(&plan[1], PlannedStep::AlreadyInstalled { .. }));
        assert!(matches!(&plan[2], PlannedStep::Skip { .. }));
        assert!(matches!(&plan[3], PlannedStep::Skip { .. }));

        s.mock("GET", "/repos/o/new/git/ref/heads/gitshield/protect")
            .with_status(404)
            .create();
        s.mock("GET", "/repos/o/new/git/ref/heads/main")
            .with_body(r#"{"object":{"sha":"base1"}}"#)
            .create();
        let refm = s
            .mock("POST", "/repos/o/new/git/refs")
            .match_body(mockito::Matcher::PartialJson(
                serde_json::json!({"ref":"refs/heads/gitshield/protect","sha":"base1"}),
            ))
            .with_status(201)
            .with_body("{}")
            .create();
        let put = s
            .mock(
                "PUT",
                "/repos/o/new/contents/.github/workflows/gitshield.yml",
            )
            .match_body(mockito::Matcher::PartialJson(
                serde_json::json!({"branch":"gitshield/protect"}),
            ))
            .with_status(201)
            .with_body("{}")
            .create();
        s.mock("POST", "/repos/o/new/pulls")
            .with_status(201)
            .with_body(r#"{"html_url":"https://github.com/o/new/pull/1"}"#)
            .create();
        let actions = execute_install(&gh, &pin(), &plan, &mut |_| {});
        refm.assert();
        put.assert();
        assert_eq!(actions[0].outcome, ActionOutcome::Succeeded);
        assert!(actions[0].detail.contains("pull/1"));
        assert!(actions[1..]
            .iter()
            .all(|a| a.outcome == ActionOutcome::Skipped));
        let report = setup_report(actions, &pin(), "t");
        assert_eq!(report.kind, ScanKind::ProtectionSetup);
    }

    #[test]
    fn central_repository_must_stay_private() {
        let mut s = mockito::Server::new();
        s.mock("GET", "/repos/o/gitshield-security")
            .with_body(r#"{"private":false,"default_branch":"main"}"#)
            .create();
        let gh = client(&s);
        let a = setup_central_repository(&gh, "o", &pin(), &mut |_| {});
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].outcome, ActionOutcome::Failed);
    }

    #[test]
    fn central_repository_is_created_private() {
        let mut s = mockito::Server::new();
        s.mock("GET", "/repos/o/gitshield-security")
            .with_status(404)
            .create();
        let create = s
            .mock("POST", "/user/repos")
            .match_body(mockito::Matcher::PartialJson(
                serde_json::json!({"name":"gitshield-security","private":true}),
            ))
            .with_status(201)
            .with_body(r#"{"private":true,"default_branch":"main"}"#)
            .create();
        s.mock(
            "GET",
            "/repos/o/gitshield-security/contents/.github/workflows/gitshield-audit.yml?ref=main",
        )
        .with_status(404)
        .create();
        s.mock(
            "GET",
            "/repos/o/gitshield-security/git/ref/heads/gitshield/protect",
        )
        .with_status(404)
        .create();
        s.mock("GET", "/repos/o/gitshield-security/git/ref/heads/main")
            .with_body(r#"{"object":{"sha":"b"}}"#)
            .create();
        s.mock("POST", "/repos/o/gitshield-security/git/refs")
            .with_status(201)
            .with_body("{}")
            .create();
        s.mock(
            "PUT",
            "/repos/o/gitshield-security/contents/.github/workflows/gitshield-audit.yml",
        )
        .with_status(201)
        .with_body("{}")
        .create();
        s.mock("POST", "/repos/o/gitshield-security/pulls")
            .with_status(201)
            .with_body(r#"{"html_url":"https://github.com/o/gitshield-security/pull/1"}"#)
            .create();
        s.mock(
            "GET",
            "/repos/o/gitshield-security/actions/secrets/GITSHIELD_AUDIT_TOKEN",
        )
        .with_status(404)
        .create();
        let gh = client(&s);
        let a = setup_central_repository(&gh, "o", &pin(), &mut |_| {});
        create.assert();
        let outcomes: Vec<_> = a.iter().map(|x| (x.action.as_str(), x.outcome)).collect();
        assert_eq!(
            outcomes,
            vec![
                ("create central repository", ActionOutcome::Succeeded),
                ("install auditor workflow", ActionOutcome::Succeeded),
                ("audit token secret", ActionOutcome::Skipped),
            ]
        );
        assert!(a[2].detail.contains("gh secret set GITSHIELD_AUDIT_TOKEN"));
    }
}
