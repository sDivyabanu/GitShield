# Report format

Each scan writes two reports with the same content:

- an **HTML report**, the primary format. It is one self-contained file with
  no JavaScript and no remote resources, and it is safe to open from an
  untrusted source because every value is escaped.
- a **JSON report**, for tools and automation.

Reports are written to `--output`, to `report_dir` from the configuration, or
to `<GITSHIELD_HOME>/reports`. Each file
gets a new name, so existing reports are never overwritten.

## JSON schema (version `1.0`)

Field names use `snake_case`. Enumeration values use `kebab-case`, except
severity and confidence, which are lowercase. Optional fields are left out
when they are empty.

```jsonc
{
  "schema_version": "1.0",
  "tool": { "name": "gitshield", "version": "0.1.0", "rules_version": "…" },
  "kind": "machine | directory | repository | account | everything | remediation | protection-setup",
  "id": "…",                                  // unique report id
  "started_at": "2026-12-05T10:00:00Z",
  "finished_at": "2026-12-05T10:00:42Z",
  "scope": ["C:\\Users\\me", "owner/repo"],
  "context": {
    "os": "windows",
    "hostname": "…",                          // optional
    "github_account": "…",                    // optional
    "auth_method": "GitHub CLI",              // optional: source only, never the token
    "repositories": ["owner/repo"],
    "ci_event": "pull_request"                // optional
  },
  "status": "complete | incomplete",
  "risk": {
    "score": 0,                               // 0–100
    "level": "none-observed | low | moderate | high | critical",
    "by_severity": { "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0 },
    "contributions": [ { "category": "Exposed secret", "findings": 1, "points": 34.0 } ],
    "confirmed_malicious": 0,
    "credentials_to_rotate": 0              // distinct credentials, not findings
  },
  "coverage": [
    {
      "check": "Secrets",
      "target": "owner/repo",
      "status": "completed | partial | failed | skipped | unsupported",
      "detail": "…",
      "items_inspected": 120
    }
  ],
  "findings": [ /* Finding, see below */ ],
  "actions": [
    {
      "action": "quarantine",
      "target": "C:\\…\\file.exe",
      "finding_id": "GS-0123456789ab",        // optional
      "outcome": "succeeded | failed | skipped | dry-run",
      "detail": "…",
      "timestamp": "…",
      "recovery": "gitshield quarantine restore …" // optional
    }
  ],
  "notes": ["…"]
}
```

### Finding

```jsonc
{
  "id": "GS-0123456789ab",        // stable: same issue, same id across runs
  "rule_id": "GS-SEC-GITHUB-PAT",
  "title": "GitHub personal access token",
  "severity": "info | low | medium | high | critical",
  "confidence": "low | medium | high | confirmed",
  "category": "malware | suspicious-code | secret | vulnerability | dependency | workflow | git-history | git-config | persistence | configuration | account-security | network",
  "method": "hash-signature | content-signature | static-rule | secret-rule | git-analysis | dependency-analysis | workflow-analysis | vulnerability-database | platform-inspection | account-audit | external-tool",
  "detector": "gitshield | gitleaks | semgrep | osv.dev",
  "resource": {
    "kind": "file | process | registry-value | scheduled-task | startup-item | repository | workflow | commit | account | configuration | dependency | network-connection",
    "location": "src/config.js",
    "line": 12,                   // optional
    "repository": "owner/repo",   // optional
    "branch": "main",             // optional
    "commit": "…"                 // optional
  },
  "explanation": "…",
  "evidence": "token = \"ghp_****…\"", // optional, always redacted
  "recommendation": "…",
  "cleanup": {
    "action": "none | quarantine | remediation-patch | manual",
    "available": true,
    "reason": "…",
    "status": "not-applicable | pending | completed | restored | failed | skipped"
  },
  "rotate_credential": true,
  "sha256": "…",                  // optional
  "references": ["https://…"]     // optional
}
```

## Score and verdict

Each finding contributes **severity weight × confidence factor** to the score,
and the score is capped at 100.

| Severity | Weight | | Confidence | Factor |
|---|---|---|---|---|
| critical | 40 | | confirmed | 1.0 |
| high | 20 | | high | 0.85 |
| medium | 8 | | medium | 0.6 |
| low | 2 | | low | 0.3 |
| info | 0 | | | |

The score maps to a risk level:

| Score | Level |
|---|---|
| 0, with only informational findings | none observed |
| 0–14 | low |
| 15–39 | moderate |
| 40–69 | high |
| 70 or more | critical |

The level is never higher than the most severe finding: only low findings
give at most *low*, and medium findings give at most *moderate*, however many
there are. Any confirmed-malicious finding makes the level critical. `contributions`
shows how many points each category added.

The verdict uses the policy (`fail_severity`, default `high`;
`fail_confidence`, default `high`):

| Verdict | When |
|---|---|
| FAIL | any finding meets the policy, or any finding is confirmed malicious |
| INCONCLUSIVE | no blocking finding, but a check failed |
| WARN | complete scan, only non-blocking findings above info |
| PASS | complete scan with no findings above info |

A PASS means only that the checks that ran observed nothing. It does not mean
the target is secure.

## Compatibility

New fields may be added within schema version 1.x. Fields are never renamed
or removed without a major version change. Consumers should ignore fields
they do not recognize.
