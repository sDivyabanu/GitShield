# Security model

GitShield reads content that may be hostile: malware samples, compromised
repositories, crafted archives and malicious pull requests. It also handles
GitHub credentials. This document lists what GitShield protects, the threats
it assumes, and the controls that address them.

## Assets

- The user's GitHub credentials.
- Secrets found during scanning.
- The integrity of the user's machine and repositories (GitShield must never
  make things worse).
- The honesty of results (a report must never overstate safety).

## Threats and controls

### Malicious content being scanned

| Threat | Control |
|---|---|
| Executing scanned code | GitShield never executes, imports, builds or installs anything it scans. Git is run only with fixed argument vectors and with `--no-ext-diff --no-textconv`; fsmonitor and the pager are disabled. Repository config, hooks and filters are parsed as text and never triggered. |
| Path traversal in archives | Every archive entry is validated. Absolute paths, `..`, drive letters, Windows device names and alternate data streams are rejected. |
| Symlink and hard-link tricks | Links in archives are never created. Directory walks never follow symlinks and report links that escape the root. |
| Decompression bombs and huge trees | Limits apply to archive size, entry count, file size, file count and depth. Truncation is reported as partial coverage. |
| Script injection through reports | The HTML report escapes all data, contains no JavaScript and declares `default-src 'none'`. Values in CI annotations and job summaries are escaped. |
| Report overwrite or tampering | Reports are written atomically to new files and never overwrite an existing one. |

### Credentials

| Threat | Control |
|---|---|
| Token disclosure through process lists or history | Tokens are never accepted as command-line arguments. |
| Token written to disk or logs | Tokens live only in memory, their `Debug` output is redacted, and reports store only the token source. |
| Token sent to the wrong host | Redirects are handled manually. API redirects are followed only on the same host, archive downloads are followed only to GitHub hosts without the token, and pagination links are followed only on the same host. |
| Over-privileged token | Commands are read-only by default. The account audit flags tokens with broad scopes. The docs recommend fine-grained read-only tokens. |
| Secrets in findings | Evidence is redacted before a finding is created. Output from Gitleaks and Semgrep is redacted again. Raw secret values never appear in reports, the terminal, CI logs or remediation previews. |

### Changes GitShield makes

| Threat | Control |
|---|---|
| Destroying user data | Quarantine is reversible. The file is encoded into the vault, its hash is verified, a manifest is written, and only then is the original deleted. Restore re-verifies the hash and never overwrites. Protected system locations are refused. |
| Acting on stale results | `defend machine` refuses results older than 24 hours and checks each file again before moving it. `defend repository` rescans before proposing changes. |
| Unreviewed repository changes | Fixes go to a new `gitshield/` branch through a pull request. GitShield never pushes to an existing branch, never force-pushes and never merges. |
| Accidental confirmation in scripts | Non-interactive runs require an explicit `--yes`. Otherwise the command stops with a usage error. |
| Weakening security controls | Account and repository settings are reported, never changed automatically. |

### CI integration

| Threat | Control |
|---|---|
| Malicious pull request disables its own scan | The policy is read from the base revision. |
| Malicious pull request reconfigures the secret scanner | Gitleaks always runs with GitShield's own configuration (Gitleaks' default rules) and an empty ignore directory, so a `.gitleaks.toml` or `.gitleaksignore` in the repository is never used. |
| Secrets exposed to fork pull requests | The scan workflow uses no secrets, has `contents: read` and uses `pull_request`, never `pull_request_target`. |
| Script injection through event data | Event values reach scripts only through environment variables. |
| Compromised third-party actions or tools | Every action is pinned to a full commit SHA. Gitleaks is verified by SHA-256. Semgrep is version-pinned and runs with `--metrics=off` against a local rule file. |
| Moving reference to GitShield itself | Callers pin the reusable workflow and the GitShield source to the same full commit SHA. The workflow refuses a `gitshield-ref` that is not a full SHA; keeping the two values equal is up to the caller (`protect install` writes them together). |
| Exposure of central audit results | The central repository must be private. GitShield refuses to set it up in a public repository. |

### Honest results

- Every check is recorded in coverage with its real status. A failed check
  makes the scan `incomplete` and the verdict `INCONCLUSIVE`, never PASS.
- Confidence labels are honest. Only verified signatures and malicious-package
  advisories are `confirmed`. Heuristics are `low` to `high`.
- Files are never classified as malware by their name alone.
- No report, message or document claims a target is "secure" or
  "malware-free".

## Out of scope

- Real-time protection. GitShield is not an antivirus and does not replace
  Microsoft Defender or an EDR product.
- Kernel-level and firmware malware, rootkits that hide from user-mode APIs,
  and memory-only implants.
- A compromised GitHub account that is already being used by an attacker
  (GitShield helps you find signs and harden the account, but cannot evict an
  active intruder).
- The security of GitHub itself and of the runner infrastructure.

See [limitations](limitations.md) for the detection boundaries.
