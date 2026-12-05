//! Core primitives shared by every GitShield component.
//!
//! * [`finding`] – the finding model (severity, confidence, cleanup state).
//! * [`report`] – scan reports with coverage and action records.
//! * [`scoring`] – explainable risk scoring and CI policy.
//! * [`redact`] – secret redaction and evidence sanitization.
//! * [`pathsafe`] – traversal / symlink / protected-path checks.
//! * [`config`] – configuration and GitShield's data directories.
//! * [`hashing`] – streaming SHA-256.

pub mod config;
pub mod finding;
pub mod hashing;
pub mod pathsafe;
pub mod redact;
pub mod report;
pub mod scoring;

pub use finding::{
    Category, Cleanup, CleanupAction, CleanupStatus, Confidence, DetectionMethod, Finding,
    Resource, ResourceKind, Severity,
};
pub use report::{
    ActionOutcome, ActionRecord, CoverageItem, CoverageStatus, ScanContext, ScanKind, ScanReport,
    ScanStatus,
};
pub use scoring::{Policy, Verdict};
