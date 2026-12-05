//! The finding model shared by every GitShield component.
//!
//! A [`Finding`] is the single unit of output of every detector: the local
//! machine inspector, the repository scanner, the GitHub account auditor and the
//! CI integration all produce the same structure, so reporting, scoring,
//! remediation and policy evaluation never need component-specific logic.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;

/// How bad the issue would be if the finding is real.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub const ALL: [Severity; 5] = [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
        Severity::Info,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }

    pub fn parse(value: &str) -> Option<Severity> {
        match value.trim().to_ascii_lowercase().as_str() {
            "info" | "informational" => Some(Severity::Info),
            "low" => Some(Severity::Low),
            "medium" | "moderate" => Some(Severity::Medium),
            "high" => Some(Severity::High),
            "critical" => Some(Severity::Critical),
            _ => None,
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How certain GitShield is that the finding is what it claims to be.
///
/// `Confirmed` is reserved for exact, verifiable evidence such as a known
/// malicious hash or a published malicious-package advisory. Heuristics never
/// produce `Confirmed`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    Low,
    Medium,
    High,
    Confirmed,
}

impl Confidence {
    pub fn as_str(self) -> &'static str {
        match self {
            Confidence::Low => "low",
            Confidence::Medium => "medium",
            Confidence::High => "high",
            Confidence::Confirmed => "confirmed",
        }
    }

    pub fn parse(value: &str) -> Option<Confidence> {
        match value.trim().to_ascii_lowercase().as_str() {
            "low" => Some(Confidence::Low),
            "medium" => Some(Confidence::Medium),
            "high" => Some(Confidence::High),
            "confirmed" => Some(Confidence::Confirmed),
            _ => None,
        }
    }
}

impl fmt::Display for Confidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What kind of problem a finding describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Category {
    /// Known malicious content (signature or advisory match).
    Malware,
    /// Code that behaves like malware but is not a known sample.
    SuspiciousCode,
    /// An exposed credential.
    Secret,
    /// A known vulnerability in a dependency.
    Vulnerability,
    /// Risky dependency configuration (install hooks, foreign registries, lockfile drift).
    Dependency,
    /// GitHub Actions workflow risk.
    Workflow,
    /// Suspicious Git history or commit activity.
    GitHistory,
    /// Dangerous Git configuration or hooks.
    GitConfig,
    /// Operating-system persistence (startup entries, scheduled tasks).
    Persistence,
    /// Risky tool or editor configuration.
    Configuration,
    /// GitHub account or repository security posture.
    AccountSecurity,
    /// Network indicator.
    Network,
}

impl Category {
    pub fn as_str(self) -> &'static str {
        match self {
            Category::Malware => "malware",
            Category::SuspiciousCode => "suspicious-code",
            Category::Secret => "secret",
            Category::Vulnerability => "vulnerability",
            Category::Dependency => "dependency",
            Category::Workflow => "workflow",
            Category::GitHistory => "git-history",
            Category::GitConfig => "git-config",
            Category::Persistence => "persistence",
            Category::Configuration => "configuration",
            Category::AccountSecurity => "account-security",
            Category::Network => "network",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Category::Malware => "Malware",
            Category::SuspiciousCode => "Suspicious code",
            Category::Secret => "Exposed secret",
            Category::Vulnerability => "Vulnerable dependency",
            Category::Dependency => "Dependency risk",
            Category::Workflow => "Workflow risk",
            Category::GitHistory => "Git history",
            Category::GitConfig => "Git configuration",
            Category::Persistence => "Persistence",
            Category::Configuration => "Configuration",
            Category::AccountSecurity => "Account security",
            Category::Network => "Network",
        }
    }
}

/// The detection technique that produced a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DetectionMethod {
    HashSignature,
    ContentSignature,
    StaticRule,
    SecretRule,
    GitAnalysis,
    DependencyAnalysis,
    WorkflowAnalysis,
    VulnerabilityDatabase,
    PlatformInspection,
    AccountAudit,
    ExternalTool,
}

impl DetectionMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            DetectionMethod::HashSignature => "hash-signature",
            DetectionMethod::ContentSignature => "content-signature",
            DetectionMethod::StaticRule => "static-rule",
            DetectionMethod::SecretRule => "secret-rule",
            DetectionMethod::GitAnalysis => "git-analysis",
            DetectionMethod::DependencyAnalysis => "dependency-analysis",
            DetectionMethod::WorkflowAnalysis => "workflow-analysis",
            DetectionMethod::VulnerabilityDatabase => "vulnerability-database",
            DetectionMethod::PlatformInspection => "platform-inspection",
            DetectionMethod::AccountAudit => "account-audit",
            DetectionMethod::ExternalTool => "external-tool",
        }
    }
}

/// The kind of object a finding is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ResourceKind {
    File,
    Process,
    RegistryValue,
    ScheduledTask,
    StartupItem,
    Repository,
    Workflow,
    Commit,
    Account,
    Configuration,
    Dependency,
    NetworkConnection,
}

/// Where a finding was observed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Resource {
    pub kind: ResourceKind,
    /// Path, registry location, task name, `owner/repo`, etc.
    pub location: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
}

impl Resource {
    pub fn new(kind: ResourceKind, location: impl Into<String>) -> Self {
        Resource {
            kind,
            location: location.into(),
            line: None,
            repository: None,
            branch: None,
            commit: None,
        }
    }

    pub fn file(path: impl Into<String>) -> Self {
        Resource::new(ResourceKind::File, path)
    }

    pub fn with_line(mut self, line: u32) -> Self {
        self.line = Some(line);
        self
    }

    pub fn with_repository(mut self, repo: impl Into<String>) -> Self {
        self.repository = Some(repo.into());
        self
    }

    pub fn with_branch(mut self, branch: impl Into<String>) -> Self {
        self.branch = Some(branch.into());
        self
    }

    pub fn with_commit(mut self, commit: impl Into<String>) -> Self {
        self.commit = Some(commit.into());
        self
    }

    /// Human readable `location:line` form.
    pub fn display(&self) -> String {
        let mut out = String::new();
        if let Some(repo) = &self.repository {
            out.push_str(repo);
            out.push_str(": ");
        }
        out.push_str(&self.location);
        if let Some(line) = self.line {
            out.push(':');
            out.push_str(&line.to_string());
        }
        out
    }
}

/// The type of cleanup GitShield can perform for a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CleanupAction {
    /// Nothing to clean up (informational or posture finding).
    None,
    /// Move the file into the GitShield quarantine vault.
    Quarantine,
    /// Propose a focused change on a remediation branch / pull request.
    RemediationPatch,
    /// Requires a human (credential rotation, permission review, ...).
    Manual,
}

/// Progress of the cleanup for a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CleanupStatus {
    NotApplicable,
    Pending,
    Completed,
    Restored,
    Failed,
    Skipped,
}

impl CleanupStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            CleanupStatus::NotApplicable => "not applicable",
            CleanupStatus::Pending => "pending",
            CleanupStatus::Completed => "completed",
            CleanupStatus::Restored => "restored",
            CleanupStatus::Failed => "failed",
            CleanupStatus::Skipped => "skipped",
        }
    }
}

/// Cleanup availability and state for a finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cleanup {
    pub action: CleanupAction,
    pub available: bool,
    /// Why cleanup is (or is not) available.
    pub reason: String,
    pub status: CleanupStatus,
}

impl Cleanup {
    pub fn none() -> Self {
        Cleanup {
            action: CleanupAction::None,
            available: false,
            reason: "No automated cleanup is needed for this finding.".into(),
            status: CleanupStatus::NotApplicable,
        }
    }

    pub fn manual(reason: impl Into<String>) -> Self {
        Cleanup {
            action: CleanupAction::Manual,
            available: false,
            reason: reason.into(),
            status: CleanupStatus::Pending,
        }
    }

    pub fn quarantine(reason: impl Into<String>) -> Self {
        Cleanup {
            action: CleanupAction::Quarantine,
            available: true,
            reason: reason.into(),
            status: CleanupStatus::Pending,
        }
    }

    pub fn patch(reason: impl Into<String>) -> Self {
        Cleanup {
            action: CleanupAction::RemediationPatch,
            available: true,
            reason: reason.into(),
            status: CleanupStatus::Pending,
        }
    }
}

/// A single detection result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    /// Stable identifier (`GS-` + 12 hex characters).
    pub id: String,
    /// Identifier of the rule or check that produced the finding.
    pub rule_id: String,
    pub title: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub category: Category,
    pub method: DetectionMethod,
    /// Name of the detector (e.g. `gitshield`, `gitleaks`, `osv.dev`).
    pub detector: String,
    pub resource: Resource,
    /// Why this was flagged.
    pub explanation: String,
    /// Redacted evidence. Never contains a raw secret value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
    pub recommendation: String,
    pub cleanup: Cleanup,
    /// The credential involved must be revoked and rotated.
    #[serde(default)]
    pub rotate_credential: bool,
    /// SHA-256 of the affected file, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub references: Vec<String>,
}

impl Finding {
    /// Start building a finding. The identifier is derived when [`FindingBuilder::build`] runs.
    pub fn builder(rule_id: impl Into<String>, title: impl Into<String>) -> FindingBuilder {
        FindingBuilder {
            rule_id: rule_id.into(),
            title: title.into(),
            severity: Severity::Info,
            confidence: Confidence::Medium,
            category: Category::Configuration,
            method: DetectionMethod::StaticRule,
            detector: "gitshield".into(),
            resource: Resource::new(ResourceKind::File, ""),
            explanation: String::new(),
            evidence: None,
            recommendation: String::new(),
            cleanup: Cleanup::none(),
            rotate_credential: false,
            sha256: None,
            references: Vec::new(),
            discriminator: None,
        }
    }

    /// Identifies the exposed credential behind a finding, so the same secret
    /// found in the current file, in Git history and by an external tool is
    /// counted once. Built from the repository, the file and the redacted
    /// evidence; findings without evidence are never merged.
    pub fn credential_key(&self) -> String {
        match &self.evidence {
            Some(ev) => format!(
                "{}\u{0}{}\u{0}{}",
                self.resource.repository.as_deref().unwrap_or(""),
                self.resource.location,
                ev
            ),
            None => self.id.clone(),
        }
    }

    /// True for findings backed by exact evidence of malicious content.
    pub fn is_confirmed_malicious(&self) -> bool {
        self.category == Category::Malware && self.confidence == Confidence::Confirmed
    }

    /// Short classification used in terminal output and reports.
    pub fn classification(&self) -> &'static str {
        if self.is_confirmed_malicious() {
            "Confirmed malicious"
        } else if self.category == Category::Secret {
            "Exposed credential"
        } else if self.category == Category::Vulnerability {
            "Known vulnerability"
        } else if matches!(self.severity, Severity::High | Severity::Critical)
            && matches!(self.confidence, Confidence::High | Confidence::Confirmed)
        {
            "High-confidence threat"
        } else if self.severity == Severity::Info {
            "Informational"
        } else {
            "Suspicious"
        }
    }
}

/// Builder for [`Finding`].
#[derive(Debug, Clone)]
pub struct FindingBuilder {
    rule_id: String,
    title: String,
    severity: Severity,
    confidence: Confidence,
    category: Category,
    method: DetectionMethod,
    detector: String,
    resource: Resource,
    explanation: String,
    evidence: Option<String>,
    recommendation: String,
    cleanup: Cleanup,
    rotate_credential: bool,
    sha256: Option<String>,
    references: Vec<String>,
    discriminator: Option<String>,
}

impl FindingBuilder {
    pub fn severity(mut self, s: Severity) -> Self {
        self.severity = s;
        self
    }
    pub fn confidence(mut self, c: Confidence) -> Self {
        self.confidence = c;
        self
    }
    pub fn category(mut self, c: Category) -> Self {
        self.category = c;
        self
    }
    pub fn method(mut self, m: DetectionMethod) -> Self {
        self.method = m;
        self
    }
    pub fn detector(mut self, d: impl Into<String>) -> Self {
        self.detector = d.into();
        self
    }
    pub fn resource(mut self, r: Resource) -> Self {
        self.resource = r;
        self
    }
    pub fn explanation(mut self, e: impl Into<String>) -> Self {
        self.explanation = e.into();
        self
    }
    /// Evidence must already be redacted by the caller; it is additionally
    /// truncated and stripped of control characters here.
    pub fn evidence(mut self, e: impl Into<String>) -> Self {
        let e = crate::redact::sanitize_evidence(&e.into());
        self.evidence = if e.is_empty() { None } else { Some(e) };
        self
    }
    pub fn recommendation(mut self, r: impl Into<String>) -> Self {
        self.recommendation = r.into();
        self
    }
    pub fn cleanup(mut self, c: Cleanup) -> Self {
        self.cleanup = c;
        self
    }
    pub fn rotate_credential(mut self, rotate: bool) -> Self {
        self.rotate_credential = rotate;
        self
    }
    pub fn sha256(mut self, hash: impl Into<String>) -> Self {
        self.sha256 = Some(hash.into());
        self
    }
    pub fn reference(mut self, r: impl Into<String>) -> Self {
        self.references.push(r.into());
        self
    }
    /// Extra data mixed into the identifier to keep distinct findings on the
    /// same line apart (for example two different secrets).
    pub fn discriminator(mut self, d: impl Into<String>) -> Self {
        self.discriminator = Some(d.into());
        self
    }

    pub fn build(self) -> Finding {
        let id = finding_id(
            &self.rule_id,
            &self.resource,
            self.discriminator.as_deref().unwrap_or(""),
        );
        Finding {
            id,
            rule_id: self.rule_id,
            title: self.title,
            severity: self.severity,
            confidence: self.confidence,
            category: self.category,
            method: self.method,
            detector: self.detector,
            resource: self.resource,
            explanation: self.explanation,
            evidence: self.evidence,
            recommendation: self.recommendation,
            cleanup: self.cleanup,
            rotate_credential: self.rotate_credential,
            sha256: self.sha256,
            references: self.references,
        }
    }
}

/// Deterministic finding identifier: the same issue at the same place always
/// gets the same id across scans, which lets `defend` and `quarantine restore`
/// refer to findings from an earlier scan.
pub fn finding_id(rule_id: &str, resource: &Resource, discriminator: &str) -> String {
    let mut hasher = Sha256::new();
    for part in [
        rule_id,
        resource.location.as_str(),
        &resource.line.map(|l| l.to_string()).unwrap_or_default(),
        resource.repository.as_deref().unwrap_or(""),
        resource.commit.as_deref().unwrap_or(""),
        discriminator,
    ] {
        hasher.update(part.as_bytes());
        hasher.update([0u8]);
    }
    let digest = hex::encode(hasher.finalize());
    format!("GS-{}", digest[..12].to_ascii_uppercase())
}

/// Validate a user supplied finding id (`GS-` followed by 12 hex characters).
pub fn is_valid_finding_id(id: &str) -> bool {
    let Some(rest) = id.strip_prefix("GS-") else {
        return false;
    };
    rest.len() == 12 && rest.chars().all(|c| c.is_ascii_hexdigit())
}

/// One finding per exposed credential, among findings that require rotation.
/// When the same credential appears several times, the occurrence with a line
/// number (the current file) is preferred over history or tool duplicates.
pub fn distinct_credentials(findings: &[Finding]) -> Vec<&Finding> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    let with_line = findings
        .iter()
        .filter(|f| f.rotate_credential && f.resource.line.is_some());
    let without_line = findings
        .iter()
        .filter(|f| f.rotate_credential && f.resource.line.is_none());
    for f in with_line.chain(without_line) {
        if seen.insert(f.credential_key()) {
            out.push(f);
        }
    }
    out
}

/// Sort findings most severe first, then by confidence, then by location.
pub fn sort_findings(findings: &mut [Finding]) {
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then(b.confidence.cmp(&a.confidence))
            .then(a.resource.display().cmp(&b.resource.display()))
            .then(a.id.cmp(&b.id))
    });
}

/// Remove duplicate findings (same id), keeping the first occurrence.
pub fn dedup_findings(findings: &mut Vec<Finding>) {
    let mut seen = std::collections::HashSet::new();
    findings.retain(|f| seen.insert(f.id.clone()));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret(rule: &str, path: &str, line: Option<u32>, evidence: &str) -> Finding {
        let mut res = Resource::file(path).with_repository("owner/lab");
        if let Some(l) = line {
            res = res.with_line(l);
        }
        Finding::builder(rule, "secret")
            .severity(Severity::Critical)
            .confidence(Confidence::High)
            .category(Category::Secret)
            .resource(res)
            .evidence(evidence)
            .rotate_credential(true)
            .build()
    }

    #[test]
    fn one_credential_found_three_ways_is_rotated_once() {
        let ev = r#"GITHUB_TOKEN = "ghp_…[REDACTED 40 chars]""#;
        let current = secret("GS-SEC-GITHUB-PAT", "config/settings.py", Some(7), ev);
        let history = secret("GS-SEC-GITHUB-PAT", "config/settings.py", None, ev);
        let gitleaks = secret("GS-GITLEAKS-GITHUB-PAT", "config/settings.py", Some(7), ev);
        let all = vec![history, gitleaks, current];
        let distinct = distinct_credentials(&all);
        assert_eq!(distinct.len(), 1);
        // The current-file occurrence (with a line) is preferred.
        assert_eq!(distinct[0].resource.line, Some(7));
        assert_eq!(crate::scoring::risk_summary(&all).credentials_to_rotate, 1);
    }

    #[test]
    fn different_credentials_are_not_merged() {
        let a = secret(
            "GS-SEC-GITHUB-PAT",
            "a.py",
            Some(1),
            "t = ghp_…[REDACTED 40 chars]",
        );
        let b = secret(
            "GS-SEC-GITHUB-PAT",
            "b.py",
            Some(1),
            "t = ghp_…[REDACTED 40 chars]",
        );
        let c = secret(
            "GS-SEC-NPM-TOKEN",
            "a.py",
            Some(2),
            "n = npm_…[REDACTED 40 chars]",
        );
        let mut no_evidence = secret("GS-SEC-JWT", "a.py", Some(3), "x");
        no_evidence.evidence = None;
        let mut no_evidence_2 = no_evidence.clone();
        no_evidence_2.id = "GS-000000000001".into();
        let not_rotating = Finding::builder("GS-SC-PIPE-SHELL", "pipe").build();
        let all = vec![a, b, c, no_evidence, no_evidence_2, not_rotating];
        assert_eq!(distinct_credentials(&all).len(), 5);
    }

    fn sample(rule: &str, line: u32) -> Finding {
        Finding::builder(rule, "Sample")
            .severity(Severity::High)
            .confidence(Confidence::High)
            .category(Category::SuspiciousCode)
            .resource(Resource::file("src/a.js").with_line(line))
            .build()
    }

    #[test]
    fn ids_are_deterministic_and_well_formed() {
        let a = sample("GS-STATIC-001", 3);
        let b = sample("GS-STATIC-001", 3);
        assert_eq!(a.id, b.id);
        assert!(is_valid_finding_id(&a.id), "{}", a.id);
        assert_ne!(a.id, sample("GS-STATIC-001", 4).id);
        assert_ne!(a.id, sample("GS-STATIC-002", 3).id);
    }

    #[test]
    fn discriminator_separates_ids() {
        let base = Finding::builder("r", "t").resource(Resource::file("x"));
        let a = base.clone().discriminator("one").build();
        let b = base.discriminator("two").build();
        assert_ne!(a.id, b.id);
    }

    #[test]
    fn finding_id_validation_rejects_garbage() {
        assert!(!is_valid_finding_id("GS-123"));
        assert!(!is_valid_finding_id("XX-0123456789AB"));
        assert!(!is_valid_finding_id("GS-0123456789AZ"));
        assert!(!is_valid_finding_id("GS-../../etc/pw"));
        assert!(is_valid_finding_id("GS-0123456789AB"));
    }

    #[test]
    fn severity_ordering_and_parsing() {
        assert!(Severity::Critical > Severity::High);
        assert!(Severity::Low > Severity::Info);
        assert_eq!(Severity::parse("MODERATE"), Some(Severity::Medium));
        assert_eq!(Severity::parse("nope"), None);
        assert_eq!(Confidence::parse("confirmed"), Some(Confidence::Confirmed));
        assert!(Confidence::Confirmed > Confidence::High);
    }

    #[test]
    fn classification_does_not_overstate() {
        let suspicious = Finding::builder("r", "t")
            .severity(Severity::High)
            .confidence(Confidence::Medium)
            .category(Category::SuspiciousCode)
            .build();
        assert_eq!(suspicious.classification(), "Suspicious");
        assert!(!suspicious.is_confirmed_malicious());
        let confirmed = Finding::builder("r", "t")
            .severity(Severity::Critical)
            .confidence(Confidence::Confirmed)
            .category(Category::Malware)
            .build();
        assert!(confirmed.is_confirmed_malicious());
        assert_eq!(confirmed.classification(), "Confirmed malicious");
    }

    #[test]
    fn sorting_puts_most_severe_first() {
        let mut v = vec![
            Finding::builder("a", "a").severity(Severity::Low).build(),
            Finding::builder("b", "b")
                .severity(Severity::Critical)
                .build(),
            Finding::builder("c", "c")
                .severity(Severity::Medium)
                .build(),
        ];
        sort_findings(&mut v);
        let order: Vec<_> = v.iter().map(|f| f.severity).collect();
        assert_eq!(
            order,
            vec![Severity::Critical, Severity::Medium, Severity::Low]
        );
    }

    #[test]
    fn dedup_removes_repeated_ids() {
        let mut v = vec![sample("r", 1), sample("r", 1), sample("r", 2)];
        dedup_findings(&mut v);
        assert_eq!(v.len(), 2);
    }

    #[test]
    fn serializes_with_stable_names() {
        let f = sample("r", 1);
        let json = serde_json::to_string(&f).unwrap();
        assert!(json.contains("\"severity\":\"high\""));
        assert!(json.contains("\"category\":\"suspicious-code\""));
        let back: Finding = serde_json::from_str(&json).unwrap();
        assert_eq!(back, f);
    }
}
