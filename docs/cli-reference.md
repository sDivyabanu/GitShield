# CLI reference

```
gitshield [--quiet] [--yes] <command>
```

| Global option | Meaning |
|---|---|
| `-q, --quiet` | print only results and errors |
| `-y, --yes` | approve confirmation prompts; **required** for destructive or outward-facing actions when the session is not interactive |
| `-h, --help` / `-V, --version` | help and version |

Results go to **stdout**; progress, prompts and errors go to **stderr**.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | success; no blocking finding (the verdict may be `PASS` or `WARN`) |
| `1` | the command failed (I/O, invalid data, unexpected API error, a cleanup step failed) |
| `2` | invalid usage, invalid configuration, or a required confirmation was not given |
| `3` | GitHub credentials missing or rejected |
| `4` | network failure or GitHub rate limit |
| `10` | the scan completed and found blocking issues (policy `FAIL`) |
| `11` | part of the scan could not run and nothing blocked: results are inconclusive |

## Report output options

Every command that writes a report accepts:

| Option | Default | Meaning |
|---|---|---|
| `--format html\|json\|both` | `both` | report formats |
| `--output DIR` | `report_dir` from the configuration, else `<data dir>/reports` | where report files go |

Report files are named `<kind>-<YYYYMMDD-HHMMSS>.html/.json` and are never
overwritten (a `-1`, `-2` … suffix is added).

---

## `gitshield init`

Creates the data directory and configuration, lists optional tools, checks
GitHub sign-in.

| Option | Meaning |
|---|---|
| `--force` | replace an existing configuration with defaults (asks first) |
| `--offline` | skip the GitHub sign-in check |

## `gitshield inspect machine`

One-time inspection of this computer. Nothing found is executed, modified or
uploaded.

| Option | Meaning |
|---|---|
| `--path PATH` | additional file or directory to scan in full (repeatable) |
| `--repo-root DIR` | additional folder containing Git repositories (repeatable) |
| `--skip-system` | skip processes, autostart, scheduled tasks and network checks |
| `--skip-temp` | skip temporary folders |
| `--skip-dev` | skip developer tools, AI agents, SSH and repositories |

## `gitshield inspect account`

Read-only audit of the signed-in GitHub account and the repositories it owns.

| Option | Default | Meaning |
|---|---|---|
| `--max-repos N` | 300 | repositories to audit |
| `--include-forks`, `--include-archived` | off | include those repositories |
| `--scan-repositories` | off | also download and scan each repository's content |
| `--offline` | off | no OSV.dev lookups |
| `--ci` | off | GitHub Actions mode (annotations, job summary, no spinner) |

## `gitshield inspect repository OWNER/REPO`

Downloads the exact commit as an archive into a private temporary directory,
scans it, scans recent commit changes for secrets, and reviews repository
settings when you have admin access.

| Option | Default | Meaning |
|---|---|---|
| `--ref REF` | default branch | branch, tag or commit |
| `--history N` | 20 | recent commits whose changes are scanned for secrets |
| `--no-settings` | off | skip settings checks |
| `--no-external` | off | do not run Gitleaks/Semgrep |
| `--offline`, `--ci` | off | as above |

## `gitshield inspect directory PATH`

Scans a local directory or checkout. This is what the GitHub Actions
integration runs.

| Option | Meaning |
|---|---|
| `--base REV --head REV` | change analysis between two revisions (both required together) |
| `--history N` | recent commits scanned for secrets (default: `history_depth`) |
| `--offline`, `--no-external` | as above |
| `--ci` | read the policy from `--base`, skip local `.git` metadata (created by the checkout), publish annotations and the job summary |

Revisions are validated: values starting with `-`, containing `..` or other
characters outside `[A-Za-z0-9/_.~^-]` are rejected.

## `gitshield inspect everything`

Machine inspection + account audit + content scan of every owned repository,
in one report. Without GitHub credentials the GitHub part is recorded as
*skipped*.

| Option | Default | Meaning |
|---|---|---|
| `--skip-system` | off | skip operating-system checks |
| `--max-repos N` | 100 | repositories to scan |
| `--offline` | off | no OSV.dev lookups |

## `gitshield defend machine`

Quarantines files flagged by the **latest** machine inspection.

1. Loads the latest machine (or everything) result; refuses results older than `--max-age-hours`.
2. Re-checks eligibility: only existing regular files outside protected system
   locations; heuristic findings inside Git working trees or package folders are
   left for version control or reinstallation.
3. Re-verifies each file (same hash, or still matching the rule).
4. Shows the plan and asks for confirmation.
5. Moves each file into the vault (encoded, hash-verified), records how to restore it, and writes a remediation report.

| Option | Default | Meaning |
|---|---|---|
| `--finding ID` | all eligible | restrict to these finding ids (repeatable) |
| `--dry-run` | off | show the plan only |
| `--max-age-hours N` | 24 | maximum age of the inspection results |

## `gitshield defend repository OWNER/REPO`

Rescans the repository, prepares deterministic fixes, shows a unified diff
(secrets redacted), and after confirmation creates a **new** branch
`gitshield/remediate-<sha>-<time>` from the scanned commit and opens a pull
request. Existing branches are never modified; nothing is force-pushed.

Fixes: pin actions to the commit their tag points to, add read-only workflow
`permissions`, remove secret values from the latest version of a file.
Everything else is listed for manual follow-up. Credentials must still be
rotated; the command says so.

| Option | Meaning |
|---|---|
| `--ref BRANCH` | branch to fix (default: the default branch) |
| `--branch NAME` | name of the new branch (must start with `gitshield/`) |
| `--dry-run` | show the diff only |
| `--offline` | no OSV.dev lookups |

## `gitshield protect install [OWNER/REPO ...]`

Sets up automatic protection. See the [GitHub protection guide](guides/github-protection.md).

| Option | Default | Meaning |
|---|---|---|
| `--all` | off | every repository you own (forks and archived excluded) |
| `--central` | off | create the **private** `gitshield-security` repository with the scheduled account auditor |
| `--gitshield-ref REF` | `main` | GitShield version the workflows are pinned to (resolved to a commit SHA) |
| `--gitshield-repo OWNER/REPO` | `sDivyabanu/GitShield` | where the reusable workflow lives |
| `--max-repos N` | 300 | limit for `--all` |
| `--dry-run` | off | show the plan only |

At least one of `OWNER/REPO`, `--all` or `--central` is required.

## `gitshield findings`

| Option | Default | Meaning |
|---|---|---|
| `--kind machine\|account\|repository\|directory\|everything` | all | which latest results to show |
| `--severity LEVEL` | `info` | minimum severity |
| `--confidence LEVEL` | `low` | minimum confidence |
| `--id FINDING-ID` | — | full explanation of one finding |
| `--json` | off | JSON output |

## `gitshield report create`

Regenerates report files from `--from FILE` (a GitShield JSON report), from
`--kind KIND` (the latest result of that kind), or from the most recent result.

## `gitshield quarantine list` / `gitshield quarantine restore FINDING-ID`

`list` shows held and restored entries. `restore` verifies the stored hash,
asks for confirmation and writes the file back to its original location — it
refuses if a file already exists there.

## `gitshield version`

Prints the GitShield version, rules version, report schema version and platform.
