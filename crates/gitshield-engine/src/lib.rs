//! The GitShield detection engine.
//!
//! One engine is shared by the local CLI, repository scans, the GitHub account
//! auditor, the GitHub Actions integration and remediation, so every component
//! detects exactly the same things in exactly the same way.

pub mod archive;
pub mod content;
pub mod deps;
pub mod detect;
pub mod external;
pub mod git;
pub mod osv;
pub mod rules;
pub mod scan;
pub mod secrets;
pub mod walk;
pub mod workflow;

pub use detect::{Engine, FileInput};

use gitshield_core::Resource;

/// Where the scanned content lives. Attached to every finding's resource.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Target {
    /// `owner/repo` for GitHub repositories.
    pub repository: Option<String>,
    pub branch: Option<String>,
    pub commit: Option<String>,
    /// True when the content is a remote repository (cleanup happens through
    /// remediation pull requests rather than local quarantine).
    pub remote: bool,
}

impl Target {
    pub fn local() -> Self {
        Target::default()
    }

    pub fn apply(&self, res: &mut Resource) {
        if res.repository.is_none() {
            res.repository = self.repository.clone();
        }
        if res.branch.is_none() {
            res.branch = self.branch.clone();
        }
        if res.commit.is_none() {
            res.commit = self.commit.clone();
        }
    }
}
