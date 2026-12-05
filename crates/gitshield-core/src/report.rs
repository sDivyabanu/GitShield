//! The scan report: the persisted, serializable result of every GitShield
//! operation (scans, remediation and protection setup). The JSON report format
//! is exactly the serde representation of [`ScanReport`]; see
//! `docs/report-schema.md`.

use crate::finding::{distinct_credentials, sort_findings, Finding, Severity};
use crate::scoring::{risk_summary, RiskSummary};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Version of the JSON report schema. Bump on breaking changes.
pub const REPORT_SCHEMA_VERSION: &str = "1.0";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ScanKind {
    Machine,
    Directory,
    Repository,
    Account,
    Everything,
    Remediation,
    ProtectionSetup,
}

impl ScanKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ScanKind::Machine => "machine-scan",
            ScanKind::Directory => "directory-scan",
            ScanKind::Repository => "repository-scan",
            ScanKind::Account => "account-scan",
            ScanKind::Everything => "full-scan",
            ScanKind::Remediation => "remediation",
            ScanKind::ProtectionSetup => "protection-setup",
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            ScanKind::Machine => "Machine security inspection",
            ScanKind::Directory => "Directory security inspection",
            ScanKind::Repository => "Repository security inspection",
            ScanKind::Account => "GitHub account security audit",
            ScanKind::Everything => "Full security inspection",
            ScanKind::Remediation => "Remediation report",
            ScanKind::ProtectionSetup => "Automatic protection setup",
        }
    }

    pub fn parse(s: &str) -> Option<ScanKind> {
        Some(match s {
            "machine" | "machine-scan" => ScanKind::Machine,
            "directory" | "directory-scan" => ScanKind::Directory,
            "repository" | "repository-scan" => ScanKind::Repository,
            "account" | "account-scan" => ScanKind::Account,
            "everything" | "full-scan" => ScanKind::Everything,
            "remediation" => ScanKind::Remediation,
            "protection-setup" | "protect" => ScanKind::ProtectionSetup,
            _ => return None,
        })
    }
}

/// Outcome of a single check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CoverageStatus {
    Completed,
    /// Ran, but some items could not be inspected (permissions, limits).
    Partial,
    Failed,
    /// Deliberately not run (disabled, tool not installed, offline mode).
    Skipped,
    /// Not available on this platform or with this authentication method.
    Unsupported,
}

impl CoverageStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            CoverageStatus::Completed => "completed",
            CoverageStatus::Partial => "partial",
            CoverageStatus::Failed => "failed",
            CoverageStatus::Skipped => "skipped",
            CoverageStatus::Unsupported => "unsupported",
        }
    }
}

/// Coverage record for one check against one target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageItem {
    pub check: String,
    pub target: String,
    pub status: CoverageStatus,
    pub detail: String,
    #[serde(default)]
    pub items_inspected: u64,
}

impl CoverageItem {
    pub fn new(
        check: impl Into<String>,
        target: impl Into<String>,
        status: CoverageStatus,
        detail: impl Into<String>,
    ) -> Self {
        CoverageItem {
            check: check.into(),
            target: target.into(),
            status,
            detail: crate::redact::scrub_text(&detail.into()),
            items_inspected: 0,
        }
    }

    pub fn with_count(mut self, n: u64) -> Self {
        self.items_inspected = n;
        self
    }
}

/// Environment the scan ran in.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanContext {
    pub os: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub github_account: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_method: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub repositories: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ci_event: Option<String>,
}

/// Outcome of a remediation, quarantine or setup operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ActionOutcome {
    Succeeded,
    Failed,
    Skipped,
    DryRun,
}

impl ActionOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            ActionOutcome::Succeeded => "succeeded",
            ActionOutcome::Failed => "failed",
            ActionOutcome::Skipped => "skipped",
            ActionOutcome::DryRun => "dry run",
        }
    }
}

/// One recorded operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionRecord {
    pub action: String,
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finding_id: Option<String>,
    pub outcome: ActionOutcome,
    pub detail: String,
    pub timestamp: DateTime<Utc>,
    /// Recovery information (quarantine id, base commit, backup path).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery: Option<String>,
}

impl ActionRecord {
    pub fn new(
        action: impl Into<String>,
        target: impl Into<String>,
        outcome: ActionOutcome,
        detail: impl Into<String>,
    ) -> Self {
        ActionRecord {
            action: action.into(),
            target: target.into(),
            finding_id: None,
            outcome,
            detail: crate::redact::scrub_text(&detail.into()),
            timestamp: Utc::now(),
            recovery: None,
        }
    }

    pub fn for_finding(mut self, id: impl Into<String>) -> Self {
        self.finding_id = Some(id.into());
        self
    }

    pub fn with_recovery(mut self, r: impl Into<String>) -> Self {
        self.recovery = Some(r.into());
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolInfo {
    pub name: String,
    pub version: String,
    pub rules_version: String,
}

/// Overall completeness of a scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ScanStatus {
    /// Every check completed (individual checks may still have been skipped by choice).
    Complete,
    /// At least one check failed or was only partially completed.
    Incomplete,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanReport {
    pub schema_version: String,
    pub tool: ToolInfo,
    pub kind: ScanKind,
    pub id: String,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub scope: Vec<String>,
    pub context: ScanContext,
    pub status: ScanStatus,
    pub risk: RiskSummary,
    pub coverage: Vec<CoverageItem>,
    pub findings: Vec<Finding>,
    #[serde(default)]
    pub actions: Vec<ActionRecord>,
    #[serde(default)]
    pub notes: Vec<String>,
}

impl ScanReport {
    pub fn new(kind: ScanKind, rules_version: &str) -> Self {
        let now = Utc::now();
        ScanReport {
            schema_version: REPORT_SCHEMA_VERSION.into(),
            tool: ToolInfo {
                name: "gitshield".into(),
                version: env!("CARGO_PKG_VERSION").into(),
                rules_version: rules_version.into(),
            },
            kind,
            id: format!("{}-{}", kind.as_str(), now.format("%Y%m%dT%H%M%SZ")),
            started_at: now,
            finished_at: now,
            scope: Vec::new(),
            context: ScanContext {
                os: std::env::consts::OS.into(),
                ..ScanContext::default()
            },
            status: ScanStatus::Complete,
            risk: RiskSummary::default(),
            coverage: Vec::new(),
            findings: Vec::new(),
            actions: Vec::new(),
            notes: Vec::new(),
        }
    }

    pub fn add_coverage(&mut self, item: CoverageItem) {
        self.coverage.push(item);
    }

    pub fn add_findings(&mut self, findings: impl IntoIterator<Item = Finding>) {
        self.findings.extend(findings);
    }

    /// Recompute derived fields: sort and de-duplicate findings, compute the
    /// risk summary and determine completeness. Call before rendering.
    pub fn finalize(&mut self) {
        crate::finding::dedup_findings(&mut self.findings);
        sort_findings(&mut self.findings);
        self.finished_at = Utc::now();
        self.risk = risk_summary(&self.findings);
        self.status = if self
            .coverage
            .iter()
            .any(|c| matches!(c.status, CoverageStatus::Failed | CoverageStatus::Partial))
        {
            ScanStatus::Incomplete
        } else {
            ScanStatus::Complete
        };
    }

    pub fn count(&self, severity: Severity) -> usize {
        self.findings
            .iter()
            .filter(|f| f.severity == severity)
            .count()
    }

    pub fn incomplete_checks(&self) -> impl Iterator<Item = &CoverageItem> {
        self.coverage
            .iter()
            .filter(|c| matches!(c.status, CoverageStatus::Failed | CoverageStatus::Partial))
    }

    /// Each exposed credential once, even when it was found in several places
    /// (current file, Git history, external tools).
    pub fn credentials_to_rotate(&self) -> impl Iterator<Item = &Finding> {
        distinct_credentials(&self.findings).into_iter()
    }

    /// File-name stem: `<kind>-<timestamp>`.
    pub fn file_stem(&self) -> String {
        format!(
            "{}-{}",
            self.kind.as_str(),
            self.started_at.format("%Y%m%d-%H%M%S")
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::{Category, Confidence, Finding};

    #[test]
    fn finalize_marks_incomplete_scans() {
        let mut r = ScanReport::new(ScanKind::Machine, "test");
        r.add_coverage(CoverageItem::new("a", "x", CoverageStatus::Completed, "ok"));
        r.add_coverage(CoverageItem::new("b", "y", CoverageStatus::Skipped, "off"));
        r.finalize();
        assert_eq!(r.status, ScanStatus::Complete);
        r.add_coverage(CoverageItem::new("c", "z", CoverageStatus::Failed, "boom"));
        r.finalize();
        assert_eq!(r.status, ScanStatus::Incomplete);
        assert_eq!(r.incomplete_checks().count(), 1);
    }

    #[test]
    fn finalize_sorts_dedups_and_scores() {
        let mut r = ScanReport::new(ScanKind::Directory, "test");
        let f = Finding::builder("x", "x")
            .severity(Severity::High)
            .confidence(Confidence::High)
            .category(Category::SuspiciousCode)
            .build();
        r.add_findings(vec![f.clone(), f]);
        r.add_findings(vec![Finding::builder("y", "y")
            .severity(Severity::Low)
            .build()]);
        r.finalize();
        assert_eq!(r.findings.len(), 2);
        assert_eq!(r.findings[0].severity, Severity::High);
        assert!(r.risk.score > 0);
        assert_eq!(r.count(Severity::Low), 1);
    }

    #[test]
    fn coverage_details_are_scrubbed() {
        let token = format!("{}{}", "ghp_", "Z".repeat(36));
        let c = CoverageItem::new("a", "b", CoverageStatus::Failed, format!("error {token}"));
        assert!(!c.detail.contains(&token));
    }

    #[test]
    fn report_round_trips_json() {
        let mut r = ScanReport::new(ScanKind::Account, "test");
        r.actions
            .push(ActionRecord::new("x", "y", ActionOutcome::DryRun, "z"));
        r.finalize();
        let s = serde_json::to_string(&r).unwrap();
        assert!(s.contains("\"kind\":\"account\""));
        let back: ScanReport = serde_json::from_str(&s).unwrap();
        assert_eq!(back.kind, ScanKind::Account);
        assert!(r.file_stem().starts_with("account-scan-"));
    }

    #[test]
    fn scan_kind_parsing() {
        assert_eq!(ScanKind::parse("machine"), Some(ScanKind::Machine));
        assert_eq!(ScanKind::parse("account-scan"), Some(ScanKind::Account));
        assert_eq!(ScanKind::parse("bogus"), None);
    }
}
