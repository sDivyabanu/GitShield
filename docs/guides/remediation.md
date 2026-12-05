# Guide: cleanup and remediation

GitShield never deletes, overwrites or pushes anything without showing you the
plan first and getting your confirmation. Every action is recorded in a report
together with how to undo it.

## Local files: quarantine

```powershell
gitshield inspect machine
gitshield defend machine --dry-run
gitshield defend machine
```

| Step | Safety measure |
|---|---|
| Eligibility | only regular files that still exist; never Windows, Program Files or `.git/objects`; heuristic findings inside Git repositories or package folders are left to version control or reinstallation |
| Freshness | results older than 24 hours are refused (`--max-age-hours`) |
| Re-verification | the file must have the same SHA-256, or still match the same rule |
| Confirmation | the list is shown and you must approve (`--yes` in scripts) |
| Storage | the file is copied into `<data dir>/quarantine/<entry>/payload.gsq` in an encoded form that cannot be executed, the copy is verified against the original hash, a manifest is written, and only then is the original removed |
| Journal | every quarantine and restore is appended to `quarantine/journal.jsonl` |

Restore:

```powershell
gitshield quarantine list
gitshield quarantine restore GS-XXXXXXXXXXXX
```

Restore verifies the stored hash and refuses to overwrite a file that now exists
at the original path.

## Repositories: pull requests

```powershell
gitshield defend repository OWNER/REPO --dry-run
gitshield defend repository OWNER/REPO
```

GitShield rescans the repository at the latest commit of the branch and
prepares only deterministic, reviewable edits:

| Finding | Fix |
|---|---|
| `GS-WF-UNPINNED-ACTION`, `GS-WF-UNPINNED-FIRST-PARTY` | replace the tag with the commit SHA it currently points to, keeping the tag as a comment |
| `GS-WF-NO-PERMISSIONS` | add `permissions: contents: read` at the top level |
| Secrets in the latest version of a file | replace the value with `REMOVED-BY-GITSHIELD-rotate-and-load-from-secret-store` |

The diff is shown with secrets redacted. After confirmation GitShield creates a
**new** branch from the scanned commit using the Git Data API, commits the
changes, and opens a pull request that lists every change, the credentials to
rotate and the findings that need manual work.

GitShield will not:

- push to an existing branch (an existing branch name is refused);
- force-push or rewrite history;
- merge the pull request.

To discard the proposal, close the pull request and delete the branch.

### Secrets are not fixed by deleting them

Removing a secret from a file does **not** revoke it, and the value remains in
Git history and possibly in forks, clones and caches. Always:

1. Revoke the credential at its provider (the finding links to the provider page where known).
2. Issue a new one and store it in a secret manager or as an encrypted Actions secret.
3. Only then merge the cleanup pull request.

Rewriting history to purge a value is a coordinated operation that affects
every collaborator; GitShield deliberately does not do it.

## Settings and account issues

Account and repository settings (2FA, branch protection, webhooks, deploy keys,
Actions defaults) are reported with exact instructions but are not changed
automatically: they are security controls you should change yourself.
