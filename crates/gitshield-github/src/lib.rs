//! GitHub integration for GitShield: account auditing, remote repository
//! scanning, remediation pull requests and protection setup.
//!
//! All operations are read-only unless the caller explicitly invokes a
//! remediation or setup function, and those only ever create branches and
//! pull requests. GitShield never pushes to default branches, never
//! force-pushes and never rewrites history.

pub mod audit;
pub mod auth;
pub mod client;
pub mod protect;
pub mod remediate;
pub mod repo;

pub use auth::{resolve_credentials, Credentials, Token, TokenSource};
pub use client::{GhError, GitHub};
