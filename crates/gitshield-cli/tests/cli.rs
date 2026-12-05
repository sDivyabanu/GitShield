//! End-to-end tests of the `gitshield` binary.
//!
//! Every test runs in temporary directories with its own GITSHIELD_HOME, and
//! GitHub interactions go to a local mock server. Nothing touches the real
//! machine configuration, real repositories or the network.

use assert_cmd::Command;
use predicates::prelude::*;
use std::path::Path;

const FIXTURE_SAMPLE: &str =
    "GitShield harmless test fixture: this file simulates a known-bad sample for detection tests.\n";

/// A GitHub token-shaped value built at runtime so it never appears in source.
fn fake_token() -> String {
    format!("ghp_{}{}", "Q1w2E3r4T5y6U7i8O9p0", "A1s2D3f4G5h6J7k8")
}

struct Env {
    home: tempfile::TempDir,
    empty_path: tempfile::TempDir,
}

impl Env {
    fn new() -> Env {
        Env {
            home: tempfile::tempdir().unwrap(),
            empty_path: tempfile::tempdir().unwrap(),
        }
    }

    /// A command isolated from the user's credentials and configuration.
    fn cmd(&self) -> Command {
        let mut c = Command::cargo_bin("gitshield").unwrap();
        c.env("GITSHIELD_HOME", self.home.path())
            .env_remove("GITSHIELD_GITHUB_TOKEN")
            .env_remove("GH_TOKEN")
            .env_remove("GITHUB_TOKEN")
            .env_remove("GITSHIELD_GITHUB_API_URL")
            .env_remove("GITHUB_STEP_SUMMARY");
        c
    }

    /// Same, but without any tools on PATH (so the GitHub CLI is not found).
    fn cmd_without_tools(&self) -> Command {
        let mut c = self.cmd();
        c.env("PATH", self.empty_path.path());
        c
    }

    fn reports(&self) -> Vec<std::path::PathBuf> {
        std::fs::read_dir(self.home.path().join("reports"))
            .map(|d| d.filter_map(|e| e.ok()).map(|e| e.path()).collect())
            .unwrap_or_default()
    }
}

fn git(dir: &Path, args: &[&str]) {
    let st = std::process::Command::new("git")
        .args([
            "-c",
            "commit.gpgsign=false",
            "-c",
            "core.hooksPath=.nohooks",
        ])
        .args([
            "-c",
            "user.name=GitShield Test",
            "-c",
            "user.email=test@example.invalid",
        ])
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(
        st.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&st.stderr)
    );
}

#[test]
fn version_and_help() {
    let e = Env::new();
    e.cmd()
        .arg("version")
        .assert()
        .success()
        .stdout(predicate::str::contains("gitshield ").and(predicate::str::contains("rules:")));
    e.cmd().arg("--help").assert().success().stdout(
        predicate::str::contains("inspect")
            .and(predicate::str::contains("defend"))
            .and(predicate::str::contains("protect"))
            .and(predicate::str::contains("findings"))
            .and(predicate::str::contains("quarantine")),
    );
    e.cmd()
        .args(["inspect", "--help"])
        .assert()
        .success()
        .stdout(
            predicate::str::contains("machine")
                .and(predicate::str::contains("account"))
                .and(predicate::str::contains("repository"))
                .and(predicate::str::contains("everything")),
        );
}

#[test]
fn tokens_are_never_accepted_as_arguments() {
    let e = Env::new();
    for args in [
        vec!["inspect", "account", "--token", "x"],
        vec!["inspect", "repository", "o/r", "--token", "x"],
        vec!["protect", "install", "--all", "--github-token", "x"],
    ] {
        e.cmd().args(&args).assert().code(2);
    }
}

#[test]
fn init_creates_private_layout_without_credentials() {
    let e = Env::new();
    e.cmd().args(["init", "--offline"]).assert().success();
    for d in ["state", "reports", "quarantine", "signatures"] {
        assert!(e.home.path().join(d).is_dir(), "{d}");
    }
    let cfg = std::fs::read_to_string(e.home.path().join("config.toml")).unwrap();
    assert!(cfg.contains("Credentials are never stored here"));
    // Re-running keeps the valid configuration.
    e.cmd()
        .args(["init", "--offline"])
        .assert()
        .success()
        .stdout(predicate::str::contains("existing, valid"));
    // Replacing requires confirmation.
    e.cmd()
        .args(["init", "--offline", "--force"])
        .assert()
        .code(2);
    e.cmd()
        .args(["init", "--offline", "--force", "--yes"])
        .assert()
        .success();
}

#[test]
fn invalid_configuration_is_a_usage_error() {
    let e = Env::new();
    std::fs::write(e.home.path().join("config.toml"), "unknown_key = 1\n").unwrap();
    e.cmd()
        .args(["inspect", "directory", "."])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("hint:"));
}
