# Development

## Requirements

- Rust stable, 1.80 or newer (`rustup default stable`)
- On Windows: the Visual Studio Build Tools with *Desktop development with C++*
- Optional: Gitleaks and Semgrep, to exercise the external-tool integration

## Build and test

```powershell
cargo build --workspace
cargo test --workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo build --release -p gitshield-cli   # target/release/gitshield.exe
```

On Windows, long paths can break linking. Set a short target directory if
you hit this:

```powershell
$env:CARGO_TARGET_DIR = "C:\gs-target"
```

CI runs formatting and clippy on Linux, and the tests on both Linux and
Windows.

## Layout

```
crates/
  gitshield-core/      data model, scoring, redaction, path safety, config
  gitshield-engine/    detectors and scan orchestration
  gitshield-machine/   Windows inspection, developer environment, quarantine
  gitshield-github/    GitHub client, audit, remote scans, remediation, protect
  gitshield-report/    HTML and JSON reports
  gitshield-cli/       the gitshield binary and end-to-end tests
rules/                 built-in rule packs (compiled into the binary)
templates/             workflow templates written by `protect install`
.github/workflows/     CI, the reusable scan workflow and the self-scan
docs/                  documentation
```

See [architecture](architecture.md) for how the crates fit together.

## Testing rules

- **No real malware.** Detection tests use the EICAR string, GitShield's
  harmless test samples, or strings built at runtime (for example, a fake
  token is assembled from parts so the source file does not contain a
  scannable secret).
- **No changes to the real machine or real accounts.** Machine tests use
  temporary directories and an isolated `GITSHIELD_HOME`. GitHub tests use
  `mockito` servers, selected with `GITSHIELD_GITHUB_API_URL`, which only
  accepts `http://127.0.0.1` or `http://localhost` besides `https://`.
- **Parsers are platform-neutral.** Output of Windows tools is parsed by pure
  functions in `gitshield-machine/src/parse.rs`, so the parsers are tested on
  every OS.
- Every detector needs a positive test, a negative test (no finding on
  benign input) and, for secrets, a test proving that evidence is redacted.

## Adding a rule

1. Add the rule to `rules/static.toml` or `rules/secrets.toml`, with a precise
   pattern, honest severity and confidence, an explanation and a
   recommendation.
2. Add tests in `gitshield-engine` that match a sample and that do not match
   close benign code.
3. Check the false-positive rate on a few real open-source repositories with
   `gitshield inspect directory`.
4. Signatures (`rules/signatures.toml`) need a public, verifiable source in
   `reference`. Never add unverified hashes.

## The self-scan

`.github/workflows/gitshield.yml` runs GitShield on this repository through
the reusable workflow, built from the commit under test. `.gitshield.toml`
excludes the rule packs and the test fixtures that intentionally contain
suspicious strings. Each exclusion is a single reviewed file, never a broad
pattern.

## Releasing

1. Update `version` in the workspace `Cargo.toml` and the rule pack versions
   if rules changed.
2. Merge to `main` through a pull request.
3. Tag the merge commit (`vX.Y.Z`). Users pin the commit SHA of the tag in
   their workflow.
