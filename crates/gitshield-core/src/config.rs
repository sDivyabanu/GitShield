//! Configuration. GitShield configuration never contains credentials:
//! authentication always comes from the GitHub CLI or environment variables.
//!
//! Two sources exist:
//! * the user configuration (`<GITSHIELD_HOME>/config.toml`), created by `gitshield init`;
//! * a repository policy file (`.gitshield.toml`) at the root of a scanned repository.
//!
//! In CI, the repository policy is read from the *base* commit so that a pull
//! request cannot weaken the policy that judges it.

use crate::finding::{Confidence, Severity};
use crate::scoring::Policy;
use globset::{Glob, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const REPO_POLICY_FILE: &str = ".gitshield.toml";

/// Hard limits that protect GitShield against resource exhaustion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Limits {
    /// Files larger than this are hashed but not content-scanned.
    pub max_file_bytes: u64,
    /// Maximum number of files inspected in one tree walk.
    pub max_files: u64,
    /// Maximum directory depth for tree walks.
    pub max_depth: usize,
    /// Maximum number of commits inspected for history analysis.
    pub history_depth: u32,
    /// Maximum uncompressed size of a downloaded repository archive.
    pub max_archive_bytes: u64,
    /// Maximum number of entries in a downloaded repository archive.
    pub max_archive_entries: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_file_bytes: 8 * 1024 * 1024,
            max_files: 250_000,
            max_depth: 32,
            history_depth: 50,
            max_archive_bytes: 1024 * 1024 * 1024,
            max_archive_entries: 200_000,
        }
    }
}

/// Settings shared by the user config and the repository policy file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct PolicyConfig {
    /// `critical`, `high`, `medium`, `low` or `info`.
    pub fail_on: Option<String>,
    /// `confirmed`, `high`, `medium` or `low`.
    pub min_confidence: Option<String>,
    /// Glob patterns (relative to the scan root) excluded from content scanning.
    pub ignore_paths: Vec<String>,
    /// Rule identifiers to suppress. Suppressed findings are still counted in the report notes.
    pub disabled_rules: Vec<String>,
}

impl PolicyConfig {
    pub fn policy(&self) -> Result<Policy, ConfigError> {
        let mut p = Policy::default();
        if let Some(s) = &self.fail_on {
            p.fail_severity =
                Severity::parse(s).ok_or_else(|| ConfigError::Invalid(format!("fail_on = {s}")))?;
        }
        if let Some(c) = &self.min_confidence {
            p.fail_confidence = Confidence::parse(c)
                .ok_or_else(|| ConfigError::Invalid(format!("min_confidence = {c}")))?;
        }
        Ok(p)
    }

    pub fn ignore_set(&self) -> Result<GlobSet, ConfigError> {
        let mut b = GlobSetBuilder::new();
        for pat in &self.ignore_paths {
            let g = Glob::new(pat)
                .map_err(|e| ConfigError::Invalid(format!("ignore_paths '{pat}': {e}")))?;
            b.add(g);
        }
        b.build()
            .map_err(|e| ConfigError::Invalid(format!("ignore_paths: {e}")))
    }

    /// Repository policy overrides user configuration field by field.
    pub fn merged_with(&self, repo: &PolicyConfig) -> PolicyConfig {
        PolicyConfig {
            fail_on: repo.fail_on.clone().or_else(|| self.fail_on.clone()),
            min_confidence: repo
                .min_confidence
                .clone()
                .or_else(|| self.min_confidence.clone()),
            ignore_paths: self
                .ignore_paths
                .iter()
                .chain(repo.ignore_paths.iter())
                .cloned()
                .collect(),
            disabled_rules: self
                .disabled_rules
                .iter()
                .chain(repo.disabled_rules.iter())
                .cloned()
                .collect(),
        }
    }
}

/// User configuration file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct UserConfig {
    /// Default output directory for reports (relative to the working directory).
    pub report_dir: Option<String>,
    /// Allow dependency coordinates (name + version, never file contents) to be
    /// sent to OSV.dev during repository scans.
    pub osv_lookups: Option<bool>,
    /// Extra directories that contain local Git repositories to inspect during `inspect machine`.
    pub repository_roots: Vec<String>,
    pub policy: PolicyConfig,
    pub limits: Limits,
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("could not read configuration {path}: {source}")]
    Io {
        path: String,
        source: std::io::Error,
    },
    #[error("invalid configuration {path}: {message}")]
    Parse { path: String, message: String },
    #[error("invalid configuration value: {0}")]
    Invalid(String),
}

impl UserConfig {
    pub fn load(path: &Path) -> Result<UserConfig, ConfigError> {
        if !path.exists() {
            return Ok(UserConfig::default());
        }
        let text = read_limited(path)?;
        let cfg: UserConfig = toml::from_str(&text).map_err(|e| ConfigError::Parse {
            path: path.display().to_string(),
            message: e.to_string(),
        })?;
        cfg.policy.policy()?;
        cfg.policy.ignore_set()?;
        Ok(cfg)
    }

    pub fn to_toml(&self) -> String {
        toml::to_string_pretty(self).unwrap_or_default()
    }
}

/// Parse a repository policy file from text (used for base-commit policies in CI).
pub fn parse_repo_policy(text: &str, origin: &str) -> Result<PolicyConfig, ConfigError> {
    let cfg: PolicyConfig = toml::from_str(text).map_err(|e| ConfigError::Parse {
        path: origin.to_string(),
        message: e.to_string(),
    })?;
    cfg.policy()?;
    cfg.ignore_set()?;
    Ok(cfg)
}

fn read_limited(path: &Path) -> Result<String, ConfigError> {
    let meta = std::fs::metadata(path).map_err(|e| ConfigError::Io {
        path: path.display().to_string(),
        source: e,
    })?;
    if meta.len() > 1024 * 1024 {
        return Err(ConfigError::Invalid(format!(
            "{} is larger than 1 MiB",
            path.display()
        )));
    }
    std::fs::read_to_string(path).map_err(|e| ConfigError::Io {
        path: path.display().to_string(),
        source: e,
    })
}

/// GitShield's private data directory: `GITSHIELD_HOME` if set, otherwise the
/// platform local-data directory (`%LOCALAPPDATA%\GitShield` on Windows).
pub fn gitshield_home() -> PathBuf {
    if let Some(h) = std::env::var_os("GITSHIELD_HOME") {
        if !h.is_empty() {
            return PathBuf::from(h);
        }
    }
    dirs::data_local_dir()
        .or_else(dirs::home_dir)
        .unwrap_or_else(std::env::temp_dir)
        .join("GitShield")
}

pub fn user_config_path() -> PathBuf {
    gitshield_home().join("config.toml")
}

pub fn state_dir() -> PathBuf {
    gitshield_home().join("state")
}

pub fn quarantine_dir() -> PathBuf {
    gitshield_home().join("quarantine")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_policy_is_high_high() {
        let p = PolicyConfig::default().policy().unwrap();
        assert_eq!(p.fail_severity, Severity::High);
        assert_eq!(p.fail_confidence, Confidence::High);
    }

    #[test]
    fn parses_repo_policy_and_rejects_unknown_keys() {
        let cfg = parse_repo_policy(
            "fail_on = \"medium\"\nignore_paths = [\"docs/**\"]\ndisabled_rules = [\"GS-X\"]\n",
            "t",
        )
        .unwrap();
        assert_eq!(cfg.policy().unwrap().fail_severity, Severity::Medium);
        assert!(cfg.ignore_set().unwrap().is_match("docs/a/b.md"));
        assert!(parse_repo_policy("unknown_key = 1", "t").is_err());
        assert!(parse_repo_policy("fail_on = \"bogus\"", "t").is_err());
        assert!(parse_repo_policy("ignore_paths = [\"[\"]", "t").is_err());
    }

    #[test]
    fn repo_policy_overrides_user_policy() {
        let user = PolicyConfig {
            fail_on: Some("critical".into()),
            ignore_paths: vec!["a/**".into()],
            ..Default::default()
        };
        let repo = PolicyConfig {
            fail_on: Some("medium".into()),
            ignore_paths: vec!["b/**".into()],
            ..Default::default()
        };
        let m = user.merged_with(&repo);
        assert_eq!(m.fail_on.as_deref(), Some("medium"));
        assert_eq!(m.ignore_paths.len(), 2);
    }

    #[test]
    fn user_config_load_missing_is_default_and_round_trips() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        assert_eq!(UserConfig::load(&path).unwrap(), UserConfig::default());
        let cfg = UserConfig {
            osv_lookups: Some(false),
            ..Default::default()
        };
        std::fs::write(&path, cfg.to_toml()).unwrap();
        assert_eq!(UserConfig::load(&path).unwrap().osv_lookups, Some(false));
    }

    #[test]
    fn oversized_config_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "#".repeat(1024 * 1024 + 10)).unwrap();
        assert!(UserConfig::load(&path).is_err());
    }
}
