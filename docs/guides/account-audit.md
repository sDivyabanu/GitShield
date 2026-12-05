# Guide: audit your GitHub account

```powershell
gh auth login
gitshield inspect account
```

The audit is **read-only**: every request is a `GET`. Add
`--scan-repositories` to also download and scan the content of each repository
you own.

## What is checked

| Check | Rule ids |
|---|---|
| Two-factor authentication | `GS-GH-NO-2FA` |
| Token with administrative or destructive scopes | `GS-GH-TOKEN-BROAD-SCOPES` |
| SSH keys older than a year | `GS-GH-OLD-SSH-KEY` |
| Default branch without protection, force pushes allowed, no required pull requests | `GS-GH-BRANCH-UNPROTECTED`, `GS-GH-FORCE-PUSH-ALLOWED`, `GS-GH-NO-REQUIRED-REVIEW` |
| Deploy keys with write access | `GS-GH-WRITE-DEPLOY-KEY` |
| Webhooks without TLS verification, over HTTP, or without a secret | `GS-GH-HOOK-INSECURE-SSL`, `GS-GH-HOOK-HTTP`, `GS-GH-HOOK-NO-SECRET` |
| Collaborators with admin rights | `GS-GH-ADMIN-COLLABORATOR` |
| Actions: write token by default, Actions may approve PRs, any action allowed | `GS-GH-ACTIONS-DEFAULT-WRITE`, `GS-GH-ACTIONS-CAN-APPROVE`, `GS-GH-ACTIONS-ALL-ALLOWED` |
| Secret scanning or push protection off (public repositories) | `GS-GH-SECRET-SCANNING-OFF` |
| Recent public activity: repositories made public, collaborators added | `GS-GH-REPO-MADE-PUBLIC`, `GS-GH-COLLABORATOR-ADDED` |

Settings checks need admin access to the repository. Repositories where the
token is not an admin are listed as *skipped*; checks GitHub refuses are listed
as *partial*. A partial audit ends with exit code `11` rather than claiming a
clean result.

## What GitHub does not let GitShield see

- Authorized OAuth apps and personal access tokens — review them at
  **Settings → Applications** and **Developer settings → Personal access tokens**.
- The full security log — GitShield uses the public events API (90 days, at most 300 events).

These appear in the report as *unsupported* checks so they are never forgotten.

## Which token to use

The GitHub CLI login works out of the box. For least privilege, create a
**fine-grained** token with read-only access to all your repositories:
*Administration*, *Contents*, *Metadata*, *Webhooks* and *Actions* — all
**Read** — and provide it through the `GITSHIELD_GITHUB_TOKEN` environment
variable. See [permissions](../permissions.md).

## Running it automatically

`gitshield protect install --central` creates a private `gitshield-security`
repository whose workflow runs this audit every day and stores the report as a
workflow artifact. See the [GitHub protection guide](github-protection.md).
