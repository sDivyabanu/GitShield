# Security policy

## Supported versions

Security fixes are made on `main` and in the latest release.

## Reporting a vulnerability

Please report vulnerabilities **privately** through GitHub's
[private vulnerability reporting](https://github.com/sDivyabanu/GitShield/security/advisories/new)
(*Security → Report a vulnerability*). Do not open public issues for
security problems.

Please include:

- the affected version or commit;
- the steps to reproduce, using harmless test data only;
- the impact you expect (for example code execution while scanning, token
  disclosure, path traversal, or a bypass of a confirmation or policy).

You can expect an acknowledgement within 7 days and an assessment within
30 days. Once a fix is released, the advisory is published with credit,
unless you prefer to stay anonymous.

## Scope

In scope:

- the GitShield CLI and its crates;
- the reusable workflow `gitshield-scan.yml`;
- the workflow templates;
- the rule packs.

Out of scope:

- detections GitShield misses or false positives (open a normal issue
  instead);
- vulnerabilities in GitHub, Gitleaks, Semgrep or OSV.dev themselves.

## Safe harbour

Good-faith research that respects the rules below will not be pursued:

- Do not access other people's data or accounts.
- Do not degrade any service.
- Use harmless test samples only.
- Give a reasonable time for a fix before you disclose.
