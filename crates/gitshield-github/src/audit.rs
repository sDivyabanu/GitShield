//! GitHub account security audit (read-only).
//!
//! Every check is a GET request. Checks the token is not allowed to perform
//! are recorded as partial coverage, never silently skipped and never
//! reported as "no problems".

use crate::client::{encode_segment, GhError, GitHub, WhoAmI};
use chrono::{DateTime, Utc};
use gitshield_core::finding::FindingBuilder;
use gitshield_core::{
    Category, Cleanup, Confidence, CoverageItem, CoverageStatus, DetectionMethod, Finding,
    Resource, ResourceKind, ScanKind, ScanReport, Severity,
};
use serde_json::Value;

/// Classic token scopes that grant far more than a security audit needs.
const BROAD_SCOPES: &[&str] = &[
    "delete_repo",
    "admin:org",
    "admin:enterprise",
    "admin:public_key",
    "admin:repo_hook",
    "admin:org_hook",
    "admin:gpg_key",
    "write:packages",
    "delete:packages",
    "site_admin",
];

/// SSH keys older than this are flagged for review.
const KEY_REVIEW_DAYS: i64 = 365;

#[derive(Debug, Clone)]
pub struct AuditOptions {
    pub max_repos: usize,
    pub include_forks: bool,
    pub include_archived: bool,
    /// Restrict repository checks to these `owner/repo` names.
    pub only: Vec<String>,
}

impl Default for AuditOptions {
    fn default() -> Self {
        AuditOptions {
            max_repos: 300,
            include_forks: false,
            include_archived: false,
            only: Vec::new(),
        }
    }
}

pub(crate) fn account_finding(
    rule: &str,
    title: impl Into<String>,
    severity: Severity,
    confidence: Confidence,
    resource: Resource,
) -> FindingBuilder {
    Finding::builder(rule, title)
        .severity(severity)
        .confidence(confidence)
        .category(Category::AccountSecurity)
        .method(DetectionMethod::AccountAudit)
        .resource(resource)
}

fn repo_resource(full: &str, location: &str) -> Resource {
    Resource::new(ResourceKind::Repository, location).with_repository(full)
}

pub(crate) fn coverage_from_error(check: &str, target: &str, e: &GhError) -> CoverageItem {
    let access = e.is_access_problem();
    let status = if access {
        CoverageStatus::Partial
    } else {
        CoverageStatus::Failed
    };
    let hint = if access {
        " (the token may lack permission for this check)"
    } else {
        ""
    };
    CoverageItem::new(check, target, status, format!("{e}{hint}"))
}

fn days_since(ts: &str) -> Option<i64> {
    let t: DateTime<Utc> = ts.parse().ok()?;
    Some((Utc::now() - t).num_days())
}

/// Checks on the authenticated user and token.
pub fn audit_identity(who: &WhoAmI, report: &mut ScanReport) {
    let account = Resource::new(ResourceKind::Account, format!("github.com/{}", who.login));
    match who.two_factor {
        Some(false) => report.add_findings([account_finding(
            "GS-GH-NO-2FA",
            "Two-factor authentication is disabled",
            Severity::Critical,
            Confidence::Confirmed,
            account.clone(),
        )
        .explanation(
            "Without 2FA, a single leaked or phished password gives full control of the account \
             and every repository it can write to.",
        )
        .evidence("two_factor_authentication: false")
        .recommendation(
            "Enable 2FA with a passkey, security key or authenticator app: \
             Settings → Password and authentication.",
        )
        .cleanup(Cleanup::manual(
            "Enable two-factor authentication in your GitHub settings.",
        ))
        .build()]),
        Some(true) => {}
        None => report.add_coverage(CoverageItem::new(
            "two-factor authentication",
            &who.login,
            CoverageStatus::Partial,
            "GitHub did not report the 2FA state to this token",
        )),
    }
    if who.two_factor.is_some() {
        report.add_coverage(CoverageItem::new(
            "two-factor authentication",
            &who.login,
            CoverageStatus::Completed,
            "2FA state read from the account profile",
        ));
    }
    match &who.scopes {
        Some(scopes) => {
            let broad: Vec<&str> = scopes
                .iter()
                .map(String::as_str)
                .filter(|s| BROAD_SCOPES.contains(s))
                .collect();
            if !broad.is_empty() {
                report.add_findings([account_finding(
                    "GS-GH-TOKEN-BROAD-SCOPES",
                    "The token in use has administrative or destructive scopes",
                    Severity::Medium,
                    Confidence::Confirmed,
                    account.clone(),
                )
                .explanation(
                    "If this token leaks, these scopes allow deleting repositories, changing keys \
                     or administering organizations. Tokens should carry only the permissions a \
                     task needs.",
                )
                .evidence(format!("scopes: {}", broad.join(", ")))
                .recommendation(
                    "Use a fine-grained token with read-only permissions for audits, or \
                     `gh auth refresh` with fewer scopes. Revoke unused tokens at Settings → \
                     Developer settings.",
                )
                .cleanup(Cleanup::manual("Replace the token with a narrower one."))
                .build()]);
            }
            report.add_coverage(CoverageItem::new(
                "token privileges",
                &who.login,
                CoverageStatus::Completed,
                format!("classic token with {} scope(s)", scopes.len()),
            ));
        }
        None => report.add_coverage(CoverageItem::new(
            "token privileges",
            &who.login,
            CoverageStatus::Completed,
            "fine-grained or app token (permissions are bounded by its configuration)",
        )),
    }
}

/// SSH authentication keys on the account.
pub fn audit_ssh_keys(gh: &GitHub, login: &str, report: &mut ScanReport) {
    match gh.paginate("/user/keys", 500) {
        Ok((keys, _)) => {
            for k in &keys {
                let title = k["title"].as_str().unwrap_or("(untitled)");
                let id = k["id"].as_u64().unwrap_or(0);
                let created = k["created_at"].as_str().unwrap_or("");
                let Some(days) = days_since(created).filter(|d| *d > KEY_REVIEW_DAYS) else {
                    continue;
                };
                report.add_findings([account_finding(
                    "GS-GH-OLD-SSH-KEY",
                    format!("SSH key '{title}' is {days} days old"),
                    Severity::Low,
                    Confidence::Medium,
                    Resource::new(
                        ResourceKind::Account,
                        format!("github.com/{login}/ssh-keys/{id}"),
                    ),
                )
                .explanation(
                    "Long-lived SSH keys accumulate on old laptops and backups. Any copy of the \
                     private key can push to your repositories.",
                )
                .evidence(format!("key '{title}' added {created}"))
                .recommendation(
                    "Delete keys you no longer recognize or use (Settings → SSH and GPG keys); \
                     prefer one key per device.",
                )
                .cleanup(Cleanup::manual("Review and delete unused SSH keys."))
                .discriminator(id.to_string())
                .build()]);
            }
            report.add_coverage(
                CoverageItem::new(
                    "SSH keys",
                    login,
                    CoverageStatus::Completed,
                    format!("{} key(s) reviewed", keys.len()),
                )
                .with_count(keys.len() as u64),
            );
        }
        Err(e) => report.add_coverage(coverage_from_error("SSH keys", login, &e)),
    }
}

fn audit_branch_protection(
    gh: &GitHub,
    full: &str,
    branch: &str,
    is_public: bool,
    report: &mut ScanReport,
) {
    let api = format!("/repos/{full}");
    let seg = encode_segment(branch);
    let protection = gh.get_optional(&format!("{api}/branches/{seg}/protection"));
    let ruleset_types: Vec<String> = match gh.get(&format!("{api}/rules/branches/{seg}")) {
        Ok(Value::Array(a)) => a
            .iter()
            .filter_map(|r| r["type"].as_str().map(str::to_string))
            .collect(),
        _ => Vec::new(),
    };
    let res = || repo_resource(full, &format!("{full}@{branch}")).with_branch(branch);
    let p = match protection {
        Ok(p) => p,
        Err(e) => {
            report.add_coverage(coverage_from_error("branch protection", full, &e));
            return;
        }
    };
    let has_rule = |t: &str| ruleset_types.iter().any(|x| x == t);
    match &p {
        None if ruleset_types.is_empty() => report.add_findings([account_finding(
            "GS-GH-BRANCH-UNPROTECTED",
            format!("Default branch '{branch}' has no protection"),
            if is_public {
                Severity::Medium
            } else {
                Severity::Low
            },
            Confidence::Confirmed,
            res(),
        )
        .explanation(
            "Anyone with write access, or a leaked token, can push directly or force-push over \
             history without review or status checks.",
        )
        .evidence("no branch protection rule and no active ruleset")
        .recommendation(
            "Add a ruleset that requires pull requests and the GitShield status check, and \
             blocks force pushes and deletions. See docs/branch-protection.md.",
        )
        .cleanup(Cleanup::manual(
            "Configure branch protection in the repository settings.",
        ))
        .build()]),
        Some(p) => {
            if p["allow_force_pushes"]["enabled"].as_bool() == Some(true)
                && !has_rule("non_fast_forward")
            {
                report.add_findings([account_finding(
                    "GS-GH-FORCE-PUSH-ALLOWED",
                    format!("Force pushes are allowed on '{branch}'"),
                    Severity::High,
                    Confidence::Confirmed,
                    res(),
                )
                .explanation(
                    "Force pushes can silently replace reviewed history with different content.",
                )
                .evidence("allow_force_pushes: true")
                .recommendation("Disable 'Allow force pushes' in the branch protection rule.")
                .cleanup(Cleanup::manual(
                    "Disable force pushes in branch protection.",
                ))
                .build()]);
            }
            if p["required_pull_request_reviews"].is_null() && !has_rule("pull_request") {
                report.add_findings([account_finding(
                    "GS-GH-NO-REQUIRED-REVIEW",
                    format!("'{branch}' does not require pull requests"),
                    Severity::Low,
                    Confidence::Confirmed,
                    res(),
                )
                .explanation(
                    "Changes can reach the default branch without a pull request, so pull \
                     request checks can be bypassed.",
                )
                .evidence("required_pull_request_reviews: not configured")
                .recommendation("Require a pull request before merging.")
                .cleanup(Cleanup::manual(
                    "Require pull requests in branch protection.",
                ))
                .build()]);
            }
        }
        None => {}
    }
    report.add_coverage(CoverageItem::new(
        "branch protection",
        full,
        CoverageStatus::Completed,
        format!(
            "classic protection: {}, active ruleset rules: {}",
            if p.is_some() { "yes" } else { "no" },
            ruleset_types.len()
        ),
    ));
}

fn audit_deploy_keys(gh: &GitHub, full: &str, report: &mut ScanReport) {
    match gh.paginate(&format!("/repos/{full}/keys"), 200) {
        Ok((keys, _)) => {
            for k in keys
                .iter()
                .filter(|k| k["read_only"].as_bool() == Some(false))
            {
                let title = k["title"].as_str().unwrap_or("(untitled)");
                report.add_findings([account_finding(
                    "GS-GH-WRITE-DEPLOY-KEY",
                    format!("Deploy key '{title}' has write access"),
                    Severity::Medium,
                    Confidence::Confirmed,
                    repo_resource(full, &format!("{full}/settings/keys")),
                )
                .explanation(
                    "A write deploy key can push to every branch, bypassing user-level 2FA. If \
                     the server holding it is compromised, so is the repository.",
                )
                .evidence(format!("deploy key '{title}', read_only: false"))
                .recommendation(
                    "Make the key read-only unless the system truly needs to push; delete keys \
                     that are no longer used.",
                )
                .cleanup(Cleanup::manual("Recreate the deploy key as read-only."))
                .discriminator(k["id"].to_string())
                .build()]);
            }
            report.add_coverage(CoverageItem::new(
                "deploy keys",
                full,
                CoverageStatus::Completed,
                format!("{} deploy key(s)", keys.len()),
            ));
        }
        Err(e) => report.add_coverage(coverage_from_error("deploy keys", full, &e)),
    }
}

fn audit_webhooks(gh: &GitHub, full: &str, report: &mut ScanReport) {
    let hooks = match gh.paginate(&format!("/repos/{full}/hooks"), 200) {
        Ok((h, _)) => h,
        Err(e) => {
            report.add_coverage(coverage_from_error("webhooks", full, &e));
            return;
        }
    };
    for h in &hooks {
        let url = h["config"]["url"].as_str().unwrap_or("");
        let shown = gitshield_core::redact::scrub_text(url);
        let host = url
            .split("://")
            .nth(1)
            .and_then(|r| r.split(['/', '?']).next())
            .unwrap_or("");
        let id = h["id"].to_string();
        let res = repo_resource(full, &format!("{full}/settings/hooks/{id}"));
        let insecure = h["config"]["insecure_ssl"].as_str() == Some("1")
            || h["config"]["insecure_ssl"].as_u64() == Some(1);
        if insecure {
            report.add_findings([account_finding(
                "GS-GH-HOOK-INSECURE-SSL",
                format!("Webhook to {host} skips TLS certificate verification"),
                Severity::High,
                Confidence::Confirmed,
                res.clone(),
            )
            .explanation(
                "Webhook payloads (repository content and metadata) can be intercepted and \
                 modified in transit.",
            )
            .evidence(shown.clone())
            .recommendation("Enable SSL verification on the webhook, or remove it if unused.")
            .cleanup(Cleanup::manual("Enable SSL verification for the webhook."))
            .discriminator(id.clone())
            .build()]);
        } else if url.starts_with("http://") {
            report.add_findings([account_finding(
                "GS-GH-HOOK-HTTP",
                format!("Webhook to {host} uses plain HTTP"),
                Severity::Medium,
                Confidence::Confirmed,
                res.clone(),
            )
            .explanation("Payloads are sent unencrypted.")
            .evidence(shown.clone())
            .recommendation("Use an HTTPS endpoint.")
            .cleanup(Cleanup::manual("Change the webhook URL to HTTPS."))
            .discriminator(id.clone())
            .build()]);
        }
        if h["config"]["secret"].is_null() && h["name"].as_str() == Some("web") {
            report.add_findings([account_finding(
                "GS-GH-HOOK-NO-SECRET",
                format!("Webhook to {host} has no secret"),
                Severity::Low,
                Confidence::High,
                res,
            )
            .explanation(
                "Without a secret the receiver cannot verify that deliveries come from GitHub.",
            )
            .evidence(shown)
            .recommendation(
                "Configure a webhook secret and verify the X-Hub-Signature-256 header on the \
                 receiver.",
            )
            .cleanup(Cleanup::manual("Add a webhook secret."))
            .discriminator(id)
            .build()]);
        }
    }
    report.add_coverage(CoverageItem::new(
        "webhooks",
        full,
        CoverageStatus::Completed,
        format!("{} webhook(s)", hooks.len()),
    ));
}

fn audit_collaborators(gh: &GitHub, full: &str, owner: &str, report: &mut ScanReport) {
    match gh.paginate(
        &format!("/repos/{full}/collaborators?affiliation=direct"),
        500,
    ) {
        Ok((people, _)) => {
            for p in people
                .iter()
                .filter(|p| p["permissions"]["admin"].as_bool() == Some(true))
            {
                let login = p["login"].as_str().unwrap_or("");
                if login.eq_ignore_ascii_case(owner) {
                    continue;
                }
                report.add_findings([account_finding(
                    "GS-GH-ADMIN-COLLABORATOR",
                    format!("Collaborator '{login}' has admin access"),
                    Severity::Low,
                    Confidence::Confirmed,
                    repo_resource(full, &format!("{full}/settings/access")),
                )
                .explanation(
                    "Admins can change settings, disable protections, add deploy keys and delete \
                     the repository. Admin access should be rare.",
                )
                .evidence(format!("{login}: admin"))
                .recommendation(
                    "Reduce the collaborator to write or maintain unless admin is required; \
                     remove collaborators who no longer need access.",
                )
                .cleanup(Cleanup::manual("Review collaborator permissions."))
                .discriminator(login.to_string())
                .build()]);
            }
            report.add_coverage(CoverageItem::new(
                "collaborators",
                full,
                CoverageStatus::Completed,
                format!("{} direct collaborator(s)", people.len()),
            ));
        }
        Err(e) => report.add_coverage(coverage_from_error("collaborators", full, &e)),
    }
}

fn audit_actions_settings(gh: &GitHub, full: &str, is_public: bool, report: &mut ScanReport) {
    let res = || repo_resource(full, &format!("{full}/settings/actions"));
    match gh.get(&format!("/repos/{full}/actions/permissions/workflow")) {
        Ok(v) => {
            if v["default_workflow_permissions"].as_str() == Some("write") {
                report.add_findings([account_finding(
                    "GS-GH-ACTIONS-DEFAULT-WRITE",
                    "Workflows get a read/write GITHUB_TOKEN by default",
                    Severity::Medium,
                    Confidence::Confirmed,
                    res(),
                )
                .category(Category::Workflow)
                .explanation(
                    "Every workflow that does not declare `permissions:` can push code, create \
                     releases and modify issues. A compromised action or dependency inherits \
                     that power.",
                )
                .evidence("default_workflow_permissions: write")
                .recommendation(
                    "Set Settings → Actions → General → Workflow permissions to 'Read repository \
                     contents'. Grant write per job where needed.",
                )
                .cleanup(Cleanup::manual(
                    "Change the default workflow permissions to read-only.",
                ))
                .build()]);
            }
            if v["can_approve_pull_request_reviews"].as_bool() == Some(true) {
                report.add_findings([account_finding(
                    "GS-GH-ACTIONS-CAN-APPROVE",
                    "GitHub Actions may approve pull requests",
                    Severity::Medium,
                    Confidence::Confirmed,
                    res(),
                )
                .category(Category::Workflow)
                .explanation(
                    "A workflow (or a compromised dependency inside one) can approve pull \
                     requests and satisfy required reviews.",
                )
                .evidence("can_approve_pull_request_reviews: true")
                .recommendation(
                    "Disable 'Allow GitHub Actions to create and approve pull requests'.",
                )
                .cleanup(Cleanup::manual("Disable Actions pull request approval."))
                .build()]);
            }
            report.add_coverage(CoverageItem::new(
                "actions permissions",
                full,
                CoverageStatus::Completed,
                "default token permissions read",
            ));
        }
        Err(e) => report.add_coverage(coverage_from_error("actions permissions", full, &e)),
    }
    if let Ok(v) = gh.get(&format!("/repos/{full}/actions/permissions")) {
        if is_public
            && v["enabled"].as_bool() == Some(true)
            && v["allowed_actions"].as_str() == Some("all")
        {
            report.add_findings([account_finding(
                "GS-GH-ACTIONS-ALL-ALLOWED",
                "Any third-party action may run in this repository",
                Severity::Low,
                Confidence::Confirmed,
                res(),
            )
            .category(Category::Workflow)
            .explanation(
                "Workflows may use actions from any author. Restricting to verified creators or \
                 an allow-list limits supply-chain exposure.",
            )
            .evidence("allowed_actions: all")
            .recommendation(
                "Allow only actions from GitHub, verified creators and a reviewed allow-list, \
                 and require full-SHA pinning.",
            )
            .cleanup(Cleanup::manual(
                "Restrict allowed actions in repository settings.",
            ))
            .build()]);
        }
    }
}

fn audit_security_features(repo: &Value, full: &str, is_public: bool, report: &mut ScanReport) {
    let sa = &repo["security_and_analysis"];
    if !is_public || !sa.is_object() {
        return;
    }
    for (key, label) in [
        ("secret_scanning", "Secret scanning"),
        ("secret_scanning_push_protection", "Push protection"),
    ] {
        if sa[key]["status"].as_str() == Some("disabled") {
            report.add_findings([account_finding(
                "GS-GH-SECRET-SCANNING-OFF",
                format!("{label} is disabled"),
                Severity::Low,
                Confidence::Confirmed,
                repo_resource(full, &format!("{full}/settings/security_analysis")),
            )
            .explanation(
                "GitHub's own secret scanning alerts on or blocks many credential types at push \
                 time, complementing GitShield.",
            )
            .evidence(format!("{key}: disabled"))
            .recommendation(format!("Enable {label} in Settings → Code security."))
            .cleanup(Cleanup::manual(
                "Enable the feature in repository settings.",
            ))
            .discriminator(key.to_string())
            .build()]);
        }
    }
}

/// Settings checks for one repository. Shared with remote repository scans.
pub fn audit_repository_settings(gh: &GitHub, repo: &Value, report: &mut ScanReport) {
    let full = repo["full_name"].as_str().unwrap_or("").to_string();
    if full.is_empty() {
        return;
    }
    let is_public = !repo["private"].as_bool().unwrap_or(true);
    if !repo["permissions"]["admin"].as_bool().unwrap_or(false) {
        report.add_coverage(CoverageItem::new(
            "repository settings",
            &full,
            CoverageStatus::Skipped,
            "no admin access: settings, hooks and deploy keys are not visible",
        ));
        return;
    }
    let branch = repo["default_branch"].as_str().unwrap_or("main");
    let owner = repo["owner"]["login"].as_str().unwrap_or("");
    audit_branch_protection(gh, &full, branch, is_public, report);
    audit_deploy_keys(gh, &full, report);
    audit_webhooks(gh, &full, report);
    audit_collaborators(gh, &full, owner, report);
    audit_actions_settings(gh, &full, is_public, report);
    audit_security_features(repo, &full, is_public, report);
}

/// Recent public activity that changes the account's exposure.
pub fn audit_events(gh: &GitHub, login: &str, report: &mut ScanReport) {
    let events = match gh.paginate(&format!("/users/{}/events", encode_segment(login)), 300) {
        Ok((e, _)) => e,
        Err(e) => {
            report.add_coverage(coverage_from_error("recent account activity", login, &e));
            return;
        }
    };
    for e in &events {
        let repo = e["repo"]["name"].as_str().unwrap_or("");
        let when = e["created_at"].as_str().unwrap_or("");
        let actor = e["actor"]["login"].as_str().unwrap_or("");
        match e["type"].as_str() {
            Some("PublicEvent") => report.add_findings([account_finding(
                "GS-GH-REPO-MADE-PUBLIC",
                format!("Repository {repo} was made public"),
                Severity::Info,
                Confidence::Confirmed,
                repo_resource(repo, repo),
            )
            .explanation(
                "Changing visibility exposes the full history, including any secrets committed \
                 while it was private.",
            )
            .evidence(format!("{when} by {actor}"))
            .recommendation(
                "Confirm this was intended and scan the history for secrets: \
                 `gitshield inspect repository <owner/repo>`.",
            )
            .discriminator(when.to_string())
            .build()]),
            Some("MemberEvent") => {
                let member = e["payload"]["member"]["login"].as_str().unwrap_or("?");
                report.add_findings([account_finding(
                    "GS-GH-COLLABORATOR-ADDED",
                    format!("Collaborator {member} added to {repo}"),
                    Severity::Info,
                    Confidence::Confirmed,
                    repo_resource(repo, repo),
                )
                .explanation("New collaborators gain access to code and possibly secrets.")
                .evidence(format!("{when} by {actor}"))
                .recommendation("Confirm you recognize this collaborator.")
                .discriminator(format!("{member}{when}"))
                .build()]);
            }
            _ => {}
        }
    }
    report.add_coverage(
        CoverageItem::new(
            "recent account activity",
            login,
            CoverageStatus::Completed,
            format!(
                "{} recent public events (GitHub keeps at most 90 days / 300 events)",
                events.len()
            ),
        )
        .with_count(events.len() as u64),
    );
}

/// Repositories owned by the authenticated user, filtered by options.
pub fn list_owned_repositories(
    gh: &GitHub,
    opts: &AuditOptions,
) -> Result<(Vec<Value>, bool), GhError> {
    let (repos, truncated) = gh.paginate(
        "/user/repos?affiliation=owner&sort=full_name",
        opts.max_repos.max(1) * 2,
    )?;
    let only: Vec<String> = opts.only.iter().map(|s| s.to_ascii_lowercase()).collect();
    let mut out: Vec<Value> = repos
        .into_iter()
        .filter(|r| opts.include_forks || !r["fork"].as_bool().unwrap_or(false))
        .filter(|r| opts.include_archived || !r["archived"].as_bool().unwrap_or(false))
        .filter(|r| {
            only.is_empty()
                || only.contains(&r["full_name"].as_str().unwrap_or("").to_ascii_lowercase())
        })
        .collect();
    let cut = out.len() > opts.max_repos;
    out.truncate(opts.max_repos);
    Ok((out, truncated || cut))
}

/// Run the full account audit.
pub fn audit_account(
    gh: &GitHub,
    rules_version: &str,
    opts: &AuditOptions,
    progress: &mut dyn FnMut(&str),
) -> Result<ScanReport, GhError> {
    let mut report = ScanReport::new(ScanKind::Account, rules_version);
    progress("Identifying the authenticated account");
    let who = gh.whoami()?;
    report.context.github_account = Some(who.login.clone());
    report.context.auth_method = Some(gh.credentials_source().to_string());
    report.scope.push(format!("github.com/{}", who.login));

    audit_identity(&who, &mut report);
    progress("Reviewing SSH keys");
    audit_ssh_keys(gh, &who.login, &mut report);
    progress("Reviewing recent account activity");
    audit_events(gh, &who.login, &mut report);

    progress("Listing repositories");
    match list_owned_repositories(gh, opts) {
        Ok((repos, truncated)) => {
            if truncated {
                report.notes.push(format!(
                    "Only the first {} repositories were audited (raise --max-repos to audit more).",
                    opts.max_repos
                ));
            }
            for (i, r) in repos.iter().enumerate() {
                let name = r["full_name"].as_str().unwrap_or("");
                progress(&format!("[{}/{}] Auditing {name}", i + 1, repos.len()));
                report.context.repositories.push(name.to_string());
                audit_repository_settings(gh, r, &mut report);
            }
            report.add_coverage(
                CoverageItem::new(
                    "repository discovery",
                    &who.login,
                    if truncated {
                        CoverageStatus::Partial
                    } else {
                        CoverageStatus::Completed
                    },
                    format!("{} owned repositories audited", repos.len()),
                )
                .with_count(repos.len() as u64),
            );
        }
        Err(e) => report.add_coverage(coverage_from_error("repository discovery", &who.login, &e)),
    }
    report.add_coverage(CoverageItem::new(
        "authorized OAuth apps and personal access tokens",
        &who.login,
        CoverageStatus::Unsupported,
        "GitHub does not expose these through the API; review them at Settings → Applications \
         and Developer settings → Personal access tokens",
    ));
    report.finalize();
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::tests::client;
    use serde_json::json;

    fn mock_account(s: &mut mockito::Server) {
        s.mock("GET", "/user")
            .with_header("x-oauth-scopes", "repo, delete_repo")
            .with_body(r#"{"login":"octo","type":"User","two_factor_authentication":false}"#)
            .create();
        s.mock("GET", "/user/keys?per_page=100")
            .with_body(
                r#"[{"id":1,"title":"old laptop","created_at":"2019-01-01T00:00:00Z"},
                    {"id":2,"title":"new","created_at":"2999-01-01T00:00:00Z"}]"#,
            )
            .create();
        s.mock("GET", "/users/octo/events?per_page=100")
            .with_body(
                r#"[{"type":"PublicEvent","repo":{"name":"octo/app"},"actor":{"login":"octo"},"created_at":"2026-11-01T00:00:00Z"},
                    {"type":"PushEvent","repo":{"name":"octo/app"}}]"#,
            )
            .create();
        let repos = json!([
            {"full_name":"octo/app","private":false,"fork":false,"archived":false,"default_branch":"main",
             "owner":{"login":"octo"},"permissions":{"admin":true},
             "security_and_analysis":{"secret_scanning":{"status":"disabled"},
                                      "secret_scanning_push_protection":{"status":"enabled"}}},
            {"full_name":"octo/forked","private":false,"fork":true,"archived":false,
             "default_branch":"main","owner":{"login":"octo"},"permissions":{"admin":true}}
        ]);
        s.mock(
            "GET",
            "/user/repos?affiliation=owner&sort=full_name&per_page=100",
        )
        .with_body(repos.to_string())
        .create();
        s.mock("GET", "/repos/octo/app/branches/main/protection")
            .with_status(404)
            .create();
        s.mock("GET", "/repos/octo/app/rules/branches/main")
            .with_body("[]")
            .create();
        s.mock("GET", "/repos/octo/app/keys?per_page=100")
            .with_body(
                r#"[{"id":5,"title":"ci","read_only":false},{"id":6,"title":"ro","read_only":true}]"#,
            )
            .create();
        s.mock("GET", "/repos/octo/app/hooks?per_page=100")
            .with_body(
                r#"[{"id":9,"name":"web","config":{"url":"http://hooks.example/x","insecure_ssl":"0"}}]"#,
            )
            .create();
        s.mock(
            "GET",
            "/repos/octo/app/collaborators?affiliation=direct&per_page=100",
        )
        .with_status(403)
        .with_body(r#"{"message":"Must have push access"}"#)
        .create();
        s.mock("GET", "/repos/octo/app/actions/permissions/workflow")
            .with_body(
                r#"{"default_workflow_permissions":"write","can_approve_pull_request_reviews":true}"#,
            )
            .create();
        s.mock("GET", "/repos/octo/app/actions/permissions")
            .with_body(r#"{"enabled":true,"allowed_actions":"all"}"#)
            .create();
    }

    #[test]
    fn full_account_audit_against_mock_api() {
        let mut s = mockito::Server::new();
        mock_account(&mut s);
        let gh = client(&s);
        let mut steps = Vec::new();
        let r = audit_account(&gh, "test", &AuditOptions::default(), &mut |m| {
            steps.push(m.to_string())
        })
        .unwrap();
        let ids: Vec<&str> = r.findings.iter().map(|f| f.rule_id.as_str()).collect();
        for expected in [
            "GS-GH-NO-2FA",
            "GS-GH-TOKEN-BROAD-SCOPES",
            "GS-GH-OLD-SSH-KEY",
            "GS-GH-REPO-MADE-PUBLIC",
            "GS-GH-BRANCH-UNPROTECTED",
            "GS-GH-WRITE-DEPLOY-KEY",
            "GS-GH-HOOK-HTTP",
            "GS-GH-HOOK-NO-SECRET",
            "GS-GH-ACTIONS-DEFAULT-WRITE",
            "GS-GH-ACTIONS-CAN-APPROVE",
            "GS-GH-ACTIONS-ALL-ALLOWED",
            "GS-GH-SECRET-SCANNING-OFF",
        ] {
            assert!(ids.contains(&expected), "missing {expected}: {ids:?}");
        }
        assert_eq!(ids.iter().filter(|i| **i == "GS-GH-OLD-SSH-KEY").count(), 1);
        assert_eq!(
            ids.iter()
                .filter(|i| **i == "GS-GH-WRITE-DEPLOY-KEY")
                .count(),
            1
        );
        assert_eq!(r.context.repositories, vec!["octo/app"]);
        // A denied check is partial coverage and makes the scan incomplete.
        assert!(r
            .coverage
            .iter()
            .any(|c| c.check == "collaborators" && c.status == CoverageStatus::Partial));
        assert_eq!(r.status, gitshield_core::ScanStatus::Incomplete);
        assert_eq!(r.context.github_account.as_deref(), Some("octo"));
        assert!(steps.iter().any(|s| s.contains("Auditing octo/app")));
        let json = serde_json::to_string(&r).unwrap();
        assert!(!json.contains("test-token-value"));
    }

    #[test]
    fn non_admin_repositories_are_skipped_explicitly() {
        let s = mockito::Server::new();
        let gh = client(&s);
        let mut r = ScanReport::new(ScanKind::Account, "t");
        audit_repository_settings(
            &gh,
            &json!({"full_name":"a/b","permissions":{"admin":false}}),
            &mut r,
        );
        assert_eq!(r.coverage[0].status, CoverageStatus::Skipped);
        assert!(r.findings.is_empty());
    }

    #[test]
    fn protected_branch_with_force_push() {
        let mut s = mockito::Server::new();
        s.mock("GET", "/repos/a/b/branches/main/protection")
            .with_body(
                r#"{"allow_force_pushes":{"enabled":true},
                    "required_pull_request_reviews":{"required_approving_review_count":1}}"#,
            )
            .create();
        s.mock("GET", "/repos/a/b/rules/branches/main")
            .with_body("[]")
            .create();
        s.mock("GET", mockito::Matcher::Any)
            .with_body("[]")
            .create();
        let gh = client(&s);
        let mut r = ScanReport::new(ScanKind::Account, "t");
        audit_repository_settings(
            &gh,
            &json!({"full_name":"a/b","private":true,"default_branch":"main",
                    "owner":{"login":"a"},"permissions":{"admin":true}}),
            &mut r,
        );
        let ids: Vec<&str> = r.findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(ids.contains(&"GS-GH-FORCE-PUSH-ALLOWED"), "{ids:?}");
        assert!(!ids.contains(&"GS-GH-BRANCH-UNPROTECTED"));
        assert!(!ids.contains(&"GS-GH-NO-REQUIRED-REVIEW"));
    }
}
