# Troubleshooting

Each GitShield error ends with a hint, and the exit code tells you what kind
of problem it was (see [architecture](architecture.md#error-handling-and-exit-codes)).

## Authentication (exit code 3)

**"no GitHub credentials found"**
: Run `gh auth login`, or set `GITSHIELD_GITHUB_TOKEN` in the current
  session. Do not pass a token as an argument.

  ```powershell
  # PowerShell 7: the value is not echoed and stays out of history
  $env:GITSHIELD_GITHUB_TOKEN = Read-Host -MaskInput "Token"
  ```

**"GitHub rejected the credentials"**
: The token has expired or been revoked. Run `gh auth refresh`, or create a
  new token.

**"access denied by GitHub (HTTP 403)" when creating workflow files**
: The token lacks the `workflow` scope (classic) or the *Workflows* write
  permission (fine-grained). Run `gh auth refresh -s workflow`.

**Repositories reported as "skipped" in the account audit**
: Settings checks need admin access. Use a token from the repository owner,
  or accept the partial result. Its exit code is `11`.

## Network (exit code 4)

**Timeouts or TLS errors**
: Check that `api.github.com` (and `api.osv.dev` for dependency lookups) can
  be reached from this computer. GitShield does not read proxy settings from
  the environment. To scan without network access, run
  `gitshield inspect directory . --offline`.

**"GitHub rate limit reached"**
: Wait for the reset time shown in the message. Authenticated requests have
  much higher limits than anonymous ones. For large accounts, use
  `--max-repos`.

## Results

**Exit code 10 in CI, but the finding is a false positive**
: Fix it in the repository policy `.gitshield.toml` on the default branch, in
  a reviewed pull request:

  ```toml
  ignore_paths = ["tests/fixtures/**"]
  disabled_rules = ["GS-SC-LONG-BASE64"]
  ```

  On a pull request, the policy is read from the base branch. A change to the
  policy takes effect only after it is merged.

**Exit code 11 (incomplete)**
: A check failed. The coverage table in the report says which one and why.
  The verdict is INCONCLUSIVE, because missing data cannot prove absence.

**"no machine inspection results" or "the latest machine inspection is N hours old"**
: `defend` works only on recent results. Inspect again, then defend.

**"Confirmation is required but the session is not interactive"**
: Commands that change things need an interactive `y`. In scripts, add
  `--yes` only after you have reviewed the `--dry-run` output.

## Quarantine

**"… changed since it was scanned …; rescan before cleaning"**
: GitShield moves only the exact file it examined. Inspect again.

**"cannot restore: … already exists and will not be overwritten"**
: Move or rename the existing file first. Restore never overwrites files.

**Windows Defender removed the file first**
: That is fine. `defend machine` skips files that no longer exist and says so
  in the action report.

## Building from source

**`link.exe` errors or "path too long" on Windows**
: Use a short build directory, for example
  `$env:CARGO_TARGET_DIR = "C:\gs-target"`. Install the
  *Desktop development with C++* workload of the Visual Studio Build Tools.

**`cargo build --locked` fails because Cargo.lock needs updating**
: Run `cargo build` once without `--locked` and commit the updated
  `Cargo.lock`.

## Reporting a bug

Run the failing command again and attach the JSON report. Check that it holds
nothing you consider sensitive: evidence is redacted, but paths and repository
names are included. Open an issue at
https://github.com/sDivyabanu/GitShield/issues. Report security
vulnerabilities privately, as described in [SECURITY.md](../SECURITY.md).
