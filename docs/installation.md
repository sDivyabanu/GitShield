# Installation

GitShield is a single binary, `gitshield`, built from source with Rust.
Windows 10/11 is the first supported platform. Linux and macOS builds work for
repository, account and directory inspections; machine-level system checks are
reported as *unsupported* there.

## Requirements

| Component | Required | Used for |
|---|---|---|
| Rust toolchain (stable, 1.80+) with the MSVC build tools on Windows | yes, to build | compiling GitShield |
| Git | yes | history and change analysis |
| GitHub CLI (`gh`) | recommended | signing in to GitHub without handling tokens |
| Gitleaks | optional | an additional secret detector |
| Semgrep | optional | additional static analysis with GitShield's bundled rules |

Optional tools are detected automatically. When one is missing, the report
lists the corresponding check as *skipped* — it never silently pretends the
check ran.

## Install on Windows

1. Install Rust from <https://rustup.rs> (choose the default MSVC toolchain).
2. Install Git for Windows and, optionally, the GitHub CLI:

   ```powershell
   winget install --id Git.Git -e
   winget install --id GitHub.cli -e
   ```

3. Build and install GitShield:

   ```powershell
   cargo install --locked --git https://github.com/sDivyabanu/GitShield gitshield-cli
   ```

   This places `gitshield.exe` in `%USERPROFILE%\.cargo\bin`, which rustup adds to `PATH`.

4. Initialize:

   ```powershell
   gitshield init
   ```

   `init` creates the data directory (`%LOCALAPPDATA%\GitShield`), writes a
   commented configuration file, lists which optional tools were found and checks
   whether you are signed in to GitHub.

## Install from a clone

```powershell
git clone https://github.com/sDivyabanu/GitShield
cd GitShield
cargo build --release --locked -p gitshield-cli
.\target\release\gitshield.exe version
```

## Optional tools

- **Gitleaks** — download the release archive for your platform from the
  official `gitleaks/gitleaks` GitHub releases page, verify its checksum against
  the published `checksums.txt`, and put `gitleaks` on `PATH`. GitShield runs it
  with `--redact` so secrets never reach its output.
- **Semgrep** — `pipx install semgrep`. GitShield runs it with `--metrics=off`
  and only its bundled local rules; no code is sent anywhere.

## Signing in to GitHub

GitShield never takes a token on the command line and never stores one. It
reads credentials, in order, from:

1. `GITSHIELD_GITHUB_TOKEN`
2. `GH_TOKEN`
3. `GITHUB_TOKEN`
4. the GitHub CLI login (`gh auth login`)

The GitHub CLI is the recommended option. See [permissions](permissions.md) for
the access each command needs.

## Data directory

| Path (Windows) | Contents |
|---|---|
| `%LOCALAPPDATA%\GitShield\config.toml` | configuration (no credentials) |
| `%LOCALAPPDATA%\GitShield\reports\` | HTML and JSON reports (default output) |
| `%LOCALAPPDATA%\GitShield\state\` | latest result of each scan kind |
| `%LOCALAPPDATA%\GitShield\quarantine\` | quarantine vault and journal |
| `%LOCALAPPDATA%\GitShield\signatures\` | optional extra signature packs |

Set `GITSHIELD_HOME` to use a different directory.

## Uninstall

```powershell
cargo uninstall gitshield-cli
```

Restore anything you still need from the quarantine (`gitshield quarantine
list`) **before** deleting the data directory; deleting it removes quarantined
files permanently.
