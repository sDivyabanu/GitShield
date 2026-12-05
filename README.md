# GitShield

**Protect every commit. Secure every repository.**

GitShield is a developer security platform for your workstation, your GitHub
account, your repositories, their dependencies and their GitHub Actions
pipelines. It finds malware, exposed secrets, risky workflows and supply-chain
traps, explains each finding in plain language, and helps you clean up
**safely**: files are quarantined reversibly, and repository fixes arrive as
pull requests you review.

GitShield works in two modes:

| Mode | What runs | When |
|---|---|---|
| **Manual** | the `gitshield` command on your computer | only when you run it — no background agent, daemon or service |
| **Automatic** | GitHub Actions in your repositories, plus a private `gitshield-security` repository that audits your account | on push, pull request, schedule and on demand — no always-on server |

## What it checks

- **Your computer (Windows first):** running processes, Run/RunOnce keys, Winlogon and IFEO hijacks, startup folders, scheduled tasks, established network connections, temporary folders, Git configuration and hooks, `.git-credentials`, npm/pip configuration, VS Code workspace trust and auto-run tasks, AI coding-agent configuration (MCP servers, hooks, skills), SSH keys and config, and the Git repositories on disk.
- **Repositories:** known-malicious files (hash and content signatures), suspicious code (download-and-execute, encoded PowerShell, reverse shells, credential theft, obfuscation, miners), secrets in files and recent history, dependency risks (install scripts, foreign registries, lockfile drift, missing integrity), vulnerable and malicious packages via OSV.dev, and GitHub Actions risks (unpinned actions, `pull_request_target` checkouts, script injection, secret exfiltration, over-broad permissions). Gitleaks and Semgrep are used as extra detectors when installed.
- **Your GitHub account:** 2FA, token scopes, SSH and deploy keys, branch protection and rulesets, webhooks, admin collaborators, Actions defaults, secret scanning, and recent visibility and collaborator changes.

## Quick start (Windows)

```powershell
cargo install --locked --git https://github.com/sDivyabanu/GitShield gitshield-cli
gitshield init
gitshield inspect machine
```

Then, to inspect GitHub (credentials come from the GitHub CLI or environment, **never** from a command-line argument):

```powershell
gh auth login
gitshield inspect account
gitshield inspect repository OWNER/REPO
```

To protect repositories automatically:

```powershell
gitshield protect install --all --central --dry-run   # preview
gitshield protect install --all --central             # opens pull requests after you confirm
```

## Commands

| Command | Purpose |
|---|---|
| `gitshield init` | create the data directory and configuration, check tools and sign-in |
| `gitshield inspect machine \| account \| repository OWNER/REPO \| directory PATH \| everything` | one-time inspections |
| `gitshield defend machine` | quarantine flagged files (reversible, confirmation required) |
| `gitshield defend repository OWNER/REPO` | fix findings through a new branch and pull request |
| `gitshield protect install [--all] [--central]` | install the GitHub Actions protection by pull request |
| `gitshield findings` | list findings from the latest scans |
| `gitshield report create` | regenerate HTML/JSON reports |
| `gitshield quarantine list` / `restore FINDING-ID` | manage the quarantine vault |
| `gitshield version`, `gitshield help` | information |

Exit codes: `0` success, `1` error, `2` usage or missing confirmation, `3`
credentials, `4` network, `10` policy failure, `11` incomplete scan. See
[docs/cli-reference.md](docs/cli-reference.md).

## Reports

Every inspection writes a standalone **HTML** dashboard (no JavaScript, no
external resources, strict Content-Security-Policy, printable) and a **JSON**
report with a versioned schema. Reports cover the security summary, risk score,
scope, severity breakdown, every finding with evidence (secrets redacted),
affected resources and commits, remediation actions, unresolved threats,
credentials to rotate, checks that failed or were incomplete, and prevention
steps.

## What GitShield will never do

- Execute a suspicious file, or code from a scanned repository.
- Upload your files, source code or credentials anywhere. The only optional
  outbound lookup is OSV.dev, which receives package *name, ecosystem and
  version* only (`--offline` disables it).
- Accept a token as a command-line argument, or store a token on disk.
- Delete a file without confirmation, or without keeping a restorable copy.
- Push to a default branch, force-push or rewrite Git history.
- Claim that a machine or repository is "100% secure" or "malware-free". A scan
  with no findings means *the checks that ran observed nothing*; incomplete
  checks are always listed.

## Documentation

- [Installation](docs/installation.md) · [CLI reference](docs/cli-reference.md) · [Configuration](docs/configuration.md)
- Guides: [inspect your computer](docs/guides/inspect-machine.md) · [audit your GitHub account](docs/guides/account-audit.md) · [automatic repository protection](docs/guides/github-protection.md) · [cleanup and remediation](docs/guides/remediation.md) · [branch protection](docs/branch-protection.md)
- Reference: [architecture](docs/architecture.md) · [permissions](docs/permissions.md) · [report schema](docs/report-schema.md) · [detection methodology](docs/detection-methodology.md)
- Trust: [security model](docs/security-model.md) · [limitations](docs/limitations.md) · [troubleshooting](docs/troubleshooting.md)
- Contributing: [development](docs/development.md) · [CONTRIBUTING](CONTRIBUTING.md) · [security policy](SECURITY.md)

## License

MIT — see [LICENSE](LICENSE).
