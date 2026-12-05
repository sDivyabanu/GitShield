# Architecture

GitShield is a single Rust workspace. One detection engine is shared by every
entry point. The local CLI, remote repository scans, the account auditor,
GitHub Actions and remediation therefore find the same issues in the same way.

```
                       ┌──────────────────────────┐
                       │      gitshield (CLI)     │  gitshield-cli
                       │ init inspect defend      │
                       │ protect findings report  │
                       │ quarantine               │
                       └──────┬─────────┬─────────┘
                              │         │
          ┌───────────────────┘         └───────────────────┐
          ▼                                                 ▼
┌───────────────────┐   ┌───────────────────┐   ┌───────────────────────┐
│ gitshield-machine │   │ gitshield-engine  │   │   gitshield-github    │
│ Windows processes │──▶│ files, secrets,   │◀──│ REST client, account  │
│ autostart, tasks, │   │ static rules,     │   │ audit, remote scans,  │
│ network, dev env, │   │ signatures, Git,  │   │ remediation PRs,      │
│ quarantine vault  │   │ deps, OSV,        │   │ protection setup      │
└─────────┬─────────┘   │ workflows,        │   └───────────┬───────────┘
          │             │ Gitleaks/Semgrep  │               │
          │             └─────────┬─────────┘               │
          ▼                       ▼                         ▼
┌──────────────────────────────────────────────────────────────────────┐
│ gitshield-core: Finding, ScanReport, coverage, scoring and policy,   │
│ redaction, safe paths, configuration, hashing                        │
└──────────────────────────────────────────────────────────────────────┘
          ▲
┌─────────┴─────────┐
│ gitshield-report  │  standalone HTML (primary) and JSON reports
└───────────────────┘
```

| Crate | Responsibility |
|---|---|
| `gitshield-core` | The data model (`Finding`, `ScanReport`, `CoverageItem`, `ActionRecord`), explainable scoring, the CI policy, secret redaction, path safety and configuration. It does no I/O apart from reading configuration. |
| `gitshield-engine` | Safe tree walking, content classification, built-in secret rules, static heuristics, hash and content signatures, Git configuration, hooks and history, dependency manifests, OSV.dev lookups, workflow analysis and patching, safe archive extraction, and optional Gitleaks and Semgrep. |
| `gitshield-machine` | One-time Windows inspection (processes, autostart, scheduled tasks, network), developer-environment checks and the quarantine vault. |
| `gitshield-github` | Authentication discovery, the hardened REST client, the account audit, remote repository scans, remediation pull requests and protection setup. |
| `gitshield-report` | Renders reports. HTML is self-contained, has no JavaScript and sets a strict CSP. JSON is written atomically. |
| `gitshield-cli` | Argument parsing, confirmation prompts, exit codes, saved state, CI annotations and summaries. |

## Data flow of a scan

1. **Collect.** A front end (machine, directory, remote repository or account)
   decides what to inspect and records every check in **coverage**:
   `completed`, `partial`, `failed`, `skipped` or `unsupported`.
2. **Detect.** Content is passed to the engine. Each detector produces
   `Finding`s with severity, confidence, method, redacted evidence, a
   recommendation and a cleanup proposal.
3. **Filter.** The repository policy (`.gitshield.toml`) removes ignored paths
   and rules. Each removal is recorded as a note, so nothing disappears
   silently.
4. **Finalize.** Findings are deduplicated by their stable id. The risk score
   and contributions are computed, and the scan status becomes `incomplete`
   if any check failed.
5. **Report.** HTML and JSON are written to a new file that never overwrites an
   old one. The latest result is saved as state for `findings`, `report create`
   and `defend`.
6. **Verdict.** The policy turns findings and completeness into PASS, WARN,
   FAIL or INCONCLUSIVE, and then into an exit code.

## Automatic mode without a server

Automation runs entirely on GitHub Actions:

- the reusable `gitshield-scan.yml` workflow builds the CLI from a pinned
  commit and runs `inspect directory` on the checkout;
- the central auditor workflow in a private repository runs
  `inspect account` on a schedule.

GitShield has no backend, database or webhook receiver to operate or secure, and
no GitShield service ever holds your data.

## Why there is no TypeScript

GitShield's components are a CLI, a Windows inspector and a CI scanner. None of
them has a browser or Node.js runtime. Rust was chosen for the whole project
because:

- **One static binary.** Users install a single executable. There is no Node.js,
  `node_modules` or package manager on the machine being inspected, and
  therefore no dependency tree of thousands of npm packages. That tree is
  exactly the kind of supply-chain surface GitShield warns about.
- **One language.** A TypeScript front end would duplicate the detection model
  and drift away from it. Rust shares one engine across all entry points.
- **Memory safety and performance.** The tool parses hostile input (archives,
  lockfiles, YAML, arbitrary binaries) and reads large trees quickly.
- **Native Windows access.** It reads the registry and processes directly.
- **The report UI needs no framework.** It is static HTML with inline CSS, so
  it can declare `script-src 'none'` and still work offline.

A web dashboard could be added later as a separate consumer of the JSON
report schema. The detection engine would not move.

## Error handling and exit codes

Every operational error carries an exit code and, where useful, a hint:

| Code | Meaning |
|---|---|
| 0 | completed, no blocking findings |
| 1 | general error |
| 2 | usage error, including a missing confirmation in non-interactive use |
| 3 | authentication or permission problem |
| 4 | network problem |
| 10 | blocking findings (policy FAIL) |
| 11 | incomplete scan |
