//! Explainable risk scoring and CI policy evaluation.
//!
//! Score = Σ severity_weight × confidence_factor over all findings, capped at
//! 100. Every contribution is recorded so reports can show *why* a score is
//! what it is. The risk level never exceeds the most severe finding (except
//! that confirmed malware is always critical). A score of 0 means "no findings
//! were observed by the checks that ran" — never "secure".

use crate::finding::{distinct_credentials, Confidence, Finding, Severity};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub fn severity_weight(s: Severity) -> f64 {
    match s {
        Severity::Critical => 40.0,
        Severity::High => 20.0,
        Severity::Medium => 8.0,
        Severity::Low => 2.0,
        Severity::Info => 0.0,
    }
}

pub fn confidence_factor(c: Confidence) -> f64 {
    match c {
        Confidence::Confirmed => 1.0,
        Confidence::High => 0.85,
        Confidence::Medium => 0.6,
        Confidence::Low => 0.3,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RiskLevel {
    /// No findings observed by the checks that ran.
    NoneObserved,
    Low,
    Moderate,
    High,
    Critical,
}

impl RiskLevel {
    pub fn label(self) -> &'static str {
        match self {
            RiskLevel::NoneObserved => "No issues observed",
            RiskLevel::Low => "Low risk",
            RiskLevel::Moderate => "Moderate risk",
            RiskLevel::High => "High risk",
            RiskLevel::Critical => "Critical risk",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RiskContribution {
    pub category: String,
    pub findings: usize,
    pub points: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RiskSummary {
    /// 0–100.
    pub score: u32,
    pub level: RiskLevel,
    pub by_severity: BTreeMap<String, usize>,
    pub contributions: Vec<RiskContribution>,
    pub confirmed_malicious: usize,
    pub credentials_to_rotate: usize,
}

impl Default for RiskSummary {
    fn default() -> Self {
        RiskSummary {
            score: 0,
            level: RiskLevel::NoneObserved,
            by_severity: BTreeMap::new(),
            contributions: Vec::new(),
            confirmed_malicious: 0,
            credentials_to_rotate: 0,
        }
    }
}

pub fn risk_summary(findings: &[Finding]) -> RiskSummary {
    let mut by_category: BTreeMap<&'static str, (usize, f64)> = BTreeMap::new();
    let mut by_severity: BTreeMap<String, usize> = BTreeMap::new();
    for s in Severity::ALL {
        by_severity.insert(s.as_str().to_string(), 0);
    }
    let mut total = 0.0;
    for f in findings {
        let pts = severity_weight(f.severity) * confidence_factor(f.confidence);
        total += pts;
        let e = by_category.entry(f.category.label()).or_insert((0, 0.0));
        e.0 += 1;
        e.1 += pts;
        *by_severity
            .entry(f.severity.as_str().to_string())
            .or_default() += 1;
    }
    let mut contributions: Vec<RiskContribution> = by_category
        .into_iter()
        .map(|(c, (n, p))| RiskContribution {
            category: c.to_string(),
            findings: n,
            points: (p * 10.0).round() / 10.0,
        })
        .collect();
    contributions.sort_by(|a, b| b.points.total_cmp(&a.points));

    let confirmed = findings
        .iter()
        .filter(|f| f.is_confirmed_malicious())
        .count();
    let score = total.round().min(100.0) as u32;
    let mut level = match score {
        0 if findings.iter().all(|f| f.severity == Severity::Info) => RiskLevel::NoneObserved,
        0..=14 => RiskLevel::Low,
        15..=39 => RiskLevel::Moderate,
        40..=69 => RiskLevel::High,
        _ => RiskLevel::Critical,
    };
    // Many minor findings add up in the score, but must not be presented as a
    // worse risk than the most severe finding itself.
    let ceiling = match findings.iter().map(|f| f.severity).max() {
        Some(Severity::Critical) => RiskLevel::Critical,
        Some(Severity::High) => RiskLevel::High,
        Some(Severity::Medium) => RiskLevel::Moderate,
        Some(Severity::Low) => RiskLevel::Low,
        Some(Severity::Info) | None => RiskLevel::NoneObserved,
    };
    level = level.min(ceiling);
    if confirmed > 0 {
        level = RiskLevel::Critical;
    }
    RiskSummary {
        score,
        level,
        by_severity,
        contributions,
        confirmed_malicious: confirmed,
        credentials_to_rotate: distinct_credentials(findings).len(),
    }
}

/// CI / exit-code policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    /// Findings at or above this severity...
    pub fail_severity: Severity,
    /// ...and at or above this confidence fail the run.
    pub fail_confidence: Confidence,
}

impl Default for Policy {
    fn default() -> Self {
        Policy {
            fail_severity: Severity::High,
            fail_confidence: Confidence::High,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Verdict {
    /// No findings at all from the checks that ran.
    Pass,
    /// Findings exist but none meet the failure policy.
    Warn,
    /// At least one finding meets the failure policy (or is confirmed malicious).
    Fail,
    /// A check failed, so absence of findings proves nothing.
    Inconclusive,
}

impl Verdict {
    pub fn label(self) -> &'static str {
        match self {
            Verdict::Pass => "PASS",
            Verdict::Warn => "WARN",
            Verdict::Fail => "FAIL",
            Verdict::Inconclusive => "INCONCLUSIVE",
        }
    }
}

impl Policy {
    pub fn is_blocking(&self, f: &Finding) -> bool {
        f.is_confirmed_malicious()
            || (f.severity >= self.fail_severity && f.confidence >= self.fail_confidence)
    }

    /// Fail wins over inconclusive: a confirmed problem is reported as such even
    /// if another check failed. An incomplete scan never yields `Pass`/`Warn`.
    pub fn evaluate(&self, findings: &[Finding], scan_complete: bool) -> Verdict {
        if findings.iter().any(|f| self.is_blocking(f)) {
            Verdict::Fail
        } else if !scan_complete {
            Verdict::Inconclusive
        } else if findings.iter().any(|f| f.severity > Severity::Info) {
            Verdict::Warn
        } else {
            Verdict::Pass
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::Category;

    fn f(sev: Severity, conf: Confidence, cat: Category) -> Finding {
        Finding::builder(format!("{sev}-{conf}"), "t")
            .severity(sev)
            .confidence(conf)
            .category(cat)
            .build()
    }

    #[test]
    fn empty_findings_score_zero_without_claiming_security() {
        let s = risk_summary(&[]);
        assert_eq!(s.score, 0);
        assert_eq!(s.level, RiskLevel::NoneObserved);
        assert_eq!(s.level.label(), "No issues observed");
    }

    #[test]
    fn score_is_weighted_and_capped() {
        let one = risk_summary(&[f(Severity::High, Confidence::High, Category::Secret)]);
        assert_eq!(one.score, 17); // 20 * 0.85
        assert_eq!(one.level, RiskLevel::Moderate);
        let many: Vec<_> = (0..10)
            .map(|i| {
                Finding::builder(format!("r{i}"), "t")
                    .severity(Severity::Critical)
                    .confidence(Confidence::High)
                    .build()
            })
            .collect();
        assert_eq!(risk_summary(&many).score, 100);
    }

    #[test]
    fn many_minor_findings_do_not_inflate_the_risk_level() {
        let lows: Vec<_> = (0..31)
            .map(|i| {
                Finding::builder(format!("low{i}"), "t")
                    .severity(Severity::Low)
                    .confidence(Confidence::Confirmed)
                    .build()
            })
            .collect();
        let s = risk_summary(&lows);
        assert_eq!(s.score, 62);
        assert_eq!(s.level, RiskLevel::Low);

        let mut mixed = lows.clone();
        mixed.push(f(
            Severity::Medium,
            Confidence::Confirmed,
            Category::Configuration,
        ));
        let s = risk_summary(&mixed);
        assert_eq!(s.score, 70);
        assert_eq!(s.level, RiskLevel::Moderate);
    }

    #[test]
    fn confirmed_malware_is_always_critical() {
        let s = risk_summary(&[f(Severity::Low, Confidence::Confirmed, Category::Malware)]);
        assert_eq!(s.level, RiskLevel::Critical);
        assert_eq!(s.confirmed_malicious, 1);
    }

    #[test]
    fn contributions_explain_score() {
        let s = risk_summary(&[
            f(Severity::Medium, Confidence::Medium, Category::Workflow),
            f(Severity::High, Confidence::High, Category::Secret),
        ]);
        assert_eq!(s.contributions[0].category, "Exposed secret");
        assert_eq!(s.by_severity["high"], 1);
        assert_eq!(s.by_severity["critical"], 0);
    }

    #[test]
    fn policy_verdicts() {
        let p = Policy::default();
        assert_eq!(p.evaluate(&[], true), Verdict::Pass);
        assert_eq!(p.evaluate(&[], false), Verdict::Inconclusive);
        let warn = f(Severity::High, Confidence::Medium, Category::SuspiciousCode);
        assert_eq!(p.evaluate(std::slice::from_ref(&warn), true), Verdict::Warn);
        assert_eq!(
            p.evaluate(std::slice::from_ref(&warn), false),
            Verdict::Inconclusive
        );
        let fail = f(Severity::High, Confidence::High, Category::SuspiciousCode);
        assert_eq!(p.evaluate(&[warn, fail.clone()], false), Verdict::Fail);
        let malware = f(Severity::Low, Confidence::Confirmed, Category::Malware);
        assert_eq!(p.evaluate(&[malware], true), Verdict::Fail);
        let info = f(Severity::Info, Confidence::High, Category::AccountSecurity);
        assert_eq!(p.evaluate(&[info], true), Verdict::Pass);
    }

    #[test]
    fn stricter_policy_fails_on_medium() {
        let p = Policy {
            fail_severity: Severity::Medium,
            fail_confidence: Confidence::Medium,
        };
        let m = f(Severity::Medium, Confidence::Medium, Category::Workflow);
        assert_eq!(p.evaluate(&[m], true), Verdict::Fail);
    }
}
