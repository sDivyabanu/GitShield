# Branch protection with GitShield

The GitShield workflow reports problems; branch protection makes the report
binding. Configure it after the GitShield setup pull request has been merged
and the check has run at least once (GitHub only offers checks it has seen).

## Recommended ruleset

**Settings → Rules → Rulesets → New branch ruleset**

| Setting | Value |
|---|---|
| Enforcement status | Active |
| Target branches | Include default branch |
| Restrict deletions | on |
| Block force pushes | on |
| Require a pull request before merging | on, at least 1 approval for shared repositories; dismiss stale approvals |
| Require status checks to pass | on: add **GitShield / GitShield** (the job of the GitShield workflow) and your CI checks |
| Require branches to be up to date before merging | on |
| Require signed commits | optional, recommended |
| Bypass list | empty, or repository admins only for emergencies |

With this in place a pull request with a blocking finding cannot be merged until
the issue is fixed or the repository policy is changed through a reviewed pull
request (which itself is scanned with the *previous* policy).

## Repository settings that complement it

- **Settings → Actions → General**
  - *Workflow permissions:* **Read repository contents and packages permissions**.
  - *Allow GitHub Actions to create and approve pull requests:* **off**.
  - *Actions permissions:* allow GitHub actions, verified creators and a reviewed list, and require actions to be pinned to a full-length commit SHA.
- **Settings → Code security:** enable *Secret scanning* and *Push protection*.
- **Settings → Deploy keys:** prefer read-only keys.

`gitshield inspect account` checks all of the above and reports what is
missing (`GS-GH-BRANCH-UNPROTECTED`, `GS-GH-FORCE-PUSH-ALLOWED`,
`GS-GH-NO-REQUIRED-REVIEW`, `GS-GH-ACTIONS-*`, `GS-GH-SECRET-SCANNING-OFF`).

## Using the GitHub CLI

You can create the same ruleset from a JSON file you review first:

```powershell
gh api repos/OWNER/REPO/rulesets --method POST --input ruleset.json
```

```json
{
  "name": "Protect default branch",
  "target": "branch",
  "enforcement": "active",
  "conditions": { "ref_name": { "include": ["~DEFAULT_BRANCH"], "exclude": [] } },
  "rules": [
    { "type": "deletion" },
    { "type": "non_fast_forward" },
    { "type": "pull_request", "parameters": {
        "required_approving_review_count": 1,
        "dismiss_stale_reviews_on_push": true,
        "require_code_owner_review": false,
        "require_last_push_approval": false,
        "required_review_thread_resolution": false } },
    { "type": "required_status_checks", "parameters": {
        "strict_required_status_checks_policy": true,
        "required_status_checks": [ { "context": "GitShield / GitShield" } ] } }
  ]
}
```

For a repository where you are the only contributor, set
`required_approving_review_count` to `0` so you can still merge your own pull
requests while keeping the required status check.
