//! CLI errors and process exit codes.

use gitshield_github::GhError;
use std::fmt;

/// Process exit codes (documented in docs/cli-reference.md).
pub mod code {
    /// Success: the command completed and no blocking finding was observed.
    pub const OK: i32 = 0;
    /// The command failed (I/O, invalid data, unexpected API error).
    pub const ERROR: i32 = 1;
    /// Invalid usage or a required confirmation was not given.
    pub const USAGE: i32 = 2;
    /// Missing or rejected GitHub credentials.
    pub const AUTH: i32 = 3;
    /// Network failure or rate limit.
    pub const NETWORK: i32 = 4;
    /// The scan completed and found issues that fail the policy.
    pub const POLICY_FAIL: i32 = 10;
    /// Part of the scan could not run; results are inconclusive.
    pub const INCOMPLETE: i32 = 11;
}

#[derive(Debug)]
pub struct CliError {
    pub code: i32,
    pub message: String,
    pub hint: Option<String>,
}

impl CliError {
    pub fn new(code: i32, message: impl Into<String>) -> Self {
        CliError {
            code,
            message: message.into(),
            hint: None,
        }
    }
    pub fn general(message: impl Into<String>) -> Self {
        Self::new(code::ERROR, message)
    }
    pub fn usage(message: impl Into<String>) -> Self {
        Self::new(code::USAGE, message)
    }
    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl From<GhError> for CliError {
    fn from(e: GhError) -> Self {
        let code = match &e {
            GhError::Unauthorized => code::AUTH,
            GhError::Network(_) | GhError::RateLimited { .. } => code::NETWORK,
            _ => code::ERROR,
        };
        let hint = match &e {
            GhError::Unauthorized => {
                Some("Run `gh auth login`, or set GITSHIELD_GITHUB_TOKEN in your environment.")
            }
            GhError::NotFound(_) => Some(
                "Check the repository name. Private repositories need a token with access to them.",
            ),
            GhError::Forbidden { .. } => {
                Some("The token lacks a permission this command needs; see docs/permissions.md.")
            }
            _ => None,
        };
        CliError {
            code,
            message: gitshield_core::redact::scrub_text(&e.to_string()),
            hint: hint.map(str::to_string),
        }
    }
}

impl From<gitshield_github::auth::AuthError> for CliError {
    fn from(e: gitshield_github::auth::AuthError) -> Self {
        CliError::new(code::AUTH, e.to_string())
    }
}

impl From<gitshield_report::ReportError> for CliError {
    fn from(e: gitshield_report::ReportError) -> Self {
        CliError::general(e.to_string())
    }
}

impl From<gitshield_core::config::ConfigError> for CliError {
    fn from(e: gitshield_core::config::ConfigError) -> Self {
        CliError::usage(e.to_string())
    }
}

pub type CliResult<T = i32> = Result<T, CliError>;
