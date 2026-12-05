# Permissions

GitShield is read-only by default. A command asks for write access only when
it changes something, and it always shows the plan and asks for confirmation
first.

## Where the token comes from

GitShield checks these sources in order and uses the first one it finds:

1. `GITSHIELD_GITHUB_TOKEN` environment variable
2. `GH_TOKEN`
3. `GITHUB_TOKEN`
4. `gh auth token` (the GitHub CLI login)

Tokens are **never** accepted as command-line arguments, because arguments are
visible to other processes and saved in shell history. GitShield never writes
a token to disk, to logs or to reports. Debug output shows `Token(<redacted>)`.
The report records only which source was used.

## Per command

| Command | Access needed | Fine-grained token permissions |
|---|---|---|
| `inspect machine`, `inspect directory` | none (local) | — |
| `inspect account` | read | *Metadata*, *Administration*, *Webhooks*, *Actions*: Read. *Contents*: Read with `--scan-repositories` |
| `inspect repository` | read | *Metadata*, *Contents*: Read (plus *Administration* for settings checks) |
| `defend repository` | write, after confirmation | *Contents*: Read and write, *Pull requests*: Read and write |
| `protect install` | write, after confirmation | *Contents*, *Pull requests*, *Workflows*: Read and write. *Administration*: Read and write only when the central repository has to be created |
| Central auditor secret | read | the same as `inspect account` with `--scan-repositories` |

With a classic token or the `gh` login:

- `repo` and `read:org` cover reading.
- Adding workflow files requires `workflow`: `gh auth refresh -s workflow`.
- Admin scopes (`admin:*`, `delete_repo`) are never needed. The account audit
  flags tokens that carry them (`GS-GH-TOKEN-BROAD-SCOPES`).

## GitHub Actions permissions

| Workflow | `permissions:` | Secrets |
|---|---|---|
| Repository scan (`gitshield.yml` calling `gitshield-scan.yml`) | `contents: read` | none |
| Central auditor (`gitshield-audit.yml`) | `contents: read` | `GITSHIELD_AUDIT_TOKEN` (read-only) |
| GitShield's own CI | `contents: read` | none |

No workflow uses `pull_request_target`, write permissions, OIDC or
`secrets: inherit`.

## Network access

| Destination | When | What is sent |
|---|---|---|
| `api.github.com` | account, repository, defend and protect commands | authenticated API requests |
| `codeload.github.com`, `objects.githubusercontent.com` | repository archive download | nothing; the token is not forwarded to redirect targets |
| `api.osv.dev` | when lockfiles are scanned, unless `--offline` or `osv_lookups = false` | ecosystem, package name and version only |
| `github.com/gitleaks/...` | only the CI workflow, to download Gitleaks | nothing; the file is verified by SHA-256 |

`--offline` disables OSV lookups. Apart from OSV, the machine and directory inspections make
no other network requests. Scanned file contents, findings and reports are
never uploaded anywhere by GitShield.
