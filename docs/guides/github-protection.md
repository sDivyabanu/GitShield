# Guide: automatic repository protection with GitHub Actions

Automatic mode runs entirely on GitHub Actions. There is no GitShield server,
webhook receiver or always-on agent.

```
your repository                         sDivyabanu/GitShield
.github/workflows/gitshield.yml  ──uses──▶ .github/workflows/gitshield-scan.yml@<commit SHA>
   (push, pull_request, weekly,             builds GitShield from that exact commit,
    manual)                                  scans the checkout, uploads reports

<you>/gitshield-security (private)
.github/workflows/gitshield-audit.yml   daily: gitshield inspect account --scan-repositories
```

## 1. Preview

```powershell
gitshield protect install --all --central --dry-run
```

The plan lists, for every repository, whether a setup pull request will be
opened, whether GitShield is already installed, or why it is skipped (archived,
no write access, unusual default branch name).

## 2. Install

```powershell
gitshield protect install --all --central
```

After you confirm, GitShield:

- opens a pull request in each repository that adds
  `.github/workflows/gitshield.yml` on a new branch `gitshield/protect`;
- creates `<you>/gitshield-security` as a **private** repository if it does not
  exist (it refuses to use a public one), and opens a pull request adding the
  daily auditor workflow;
- writes a setup report listing every action and how to undo it.

Nothing is pushed to a default branch. Creating workflow files requires the
`workflow` scope: `gh auth refresh -s workflow` (or, for fine-grained tokens,
*Contents*, *Pull requests* and *Workflows* write access).

Repositories can also be named individually:
`gitshield protect install OWNER/REPO1 OWNER/REPO2`.

## 3. Add the auditor's secret

The central auditor needs a token to read your account. GitShield never sees it:

```powershell
gh secret set GITSHIELD_AUDIT_TOKEN --repo <you>/gitshield-security
```

`gh` prompts for the value. Use a **fine-grained, read-only** token with access
to all repositories: *Administration*, *Contents*, *Metadata*, *Webhooks*,
*Actions* — **Read**. The secret is stored encrypted by GitHub and is only
available to workflows in that private repository.

## 4. Review and merge the pull requests

Each pull request explains the workflow. After merging, the scan runs on the
next push or pull request. Then make the check required — see
[branch protection](../branch-protection.md).

## What the repository workflow does

- **Triggers:** pushes to the default branch, every pull request, weekly, and manual runs.
- **Permissions:** `contents: read` only. No secrets are used, so pull requests
  from forks are scanned safely with GitHub's read-only token. It never uses
  `pull_request_target`.
- **Pinning:** the reusable workflow and the GitShield source are pinned to a
  full commit SHA; all third-party actions are pinned to SHAs; Gitleaks is
  downloaded at a fixed version and verified against its SHA-256 checksum;
  Semgrep is installed at a fixed version.
- **Untrusted input:** event values (branch names, SHAs) reach scripts only
  through environment variables, never by interpolation into shell code.
- **Policy:** on pull requests `.gitshield.toml` is read from the base
  revision, so a pull request cannot switch off its own scan.
- **Results:** annotations on the affected lines, a job summary (titles and
  locations only), and the HTML and JSON reports as a workflow artifact kept
  30 days.
- **Outcome:** blocking findings fail the check; an incomplete scan is a
  warning unless the caller sets `fail-on-incomplete: true`.

### Inputs of the reusable workflow

| Input | Default | Meaning |
|---|---|---|
| `gitshield-ref` | — (required) | full commit SHA of GitShield; use the same SHA as in `uses:` |
| `gitshield-repository` | `sDivyabanu/GitShield` | where GitShield is built from |
| `history-depth` | 50 | commits scanned for secrets (0–1000) |
| `osv` | `true` | OSV.dev lookups (only ecosystem, name and version are sent) |
| `fail-on-incomplete` | `false` | fail when a check could not run |

## Updating GitShield

Run `gitshield protect install` again with `--gitshield-ref <tag or branch>` in
repositories that do not yet have the workflow, or edit the SHA in both places
(`uses:` and `gitshield-ref`) through a reviewed pull request. Dependabot can
also propose updates to the `uses:` line.

## Removing protection

Delete `.github/workflows/gitshield.yml` (and the central repository if you no
longer want the audit) through a pull request.
