# Limitations

GitShield reduces risk. It cannot prove that a computer, an account or a
repository is safe. A result with no findings means only that **the checks
that ran observed nothing**. The coverage table of every report lists the
checks that ran, the ones that ran partially, and the ones that did not run.

## Detection

- **Not an antivirus.** GitShield has no real-time protection, no behavioural
  monitoring, no memory scanning and no large malware signature database. Its
  built-in signatures are only test samples. Keep Microsoft Defender (or
  another antivirus or EDR product) enabled.
- **Heuristics miss things and flag things.** Static rules can be evaded by
  new obfuscation, and they can match legitimate code. Confidence levels show
  how much weight each finding deserves.
- **Secrets.** Only formats covered by the built-in rules, or by Gitleaks when
  it is installed, are detected. Secrets in binary files, images or encrypted
  archives are not found.
- **Dependencies.** Analysis covers npm, PyPI (`requirements*.txt`,
  `setup.py`) and Cargo. Yarn and pnpm lockfiles, Poetry, Pipenv, Go,
  RubyGems, Composer, Maven, Gradle and NuGet are not analysed yet. OSV
  results depend on what is published in OSV.dev.
- **History.** Only the most recent commits are scanned (50 by default), and
  only on the scanned branch. Other branches, tags, pull-request refs and
  forks are not scanned.
- **Size limits.** Files larger than 8 MiB are hashed but not read. Very large
  trees and archives stop at the configured limits, and the scan is then
  reported as partial.

## Windows machine inspection

- It is a one-time check. Malware that starts after the inspection is not
  seen.
- Rootkits, kernel drivers, firmware implants, WMI event subscriptions,
  services, browser extensions, COM hijacks and DLL search-order hijacks are
  not inspected.
- Without elevation, the command lines of elevated processes cannot be read
  (they are reported as partial).
- Only established TCP connections are reviewed. UDP and listening sockets
  are not.
- On macOS and Linux, system checks are reported as *unsupported*.
  Developer-environment, temporary-folder and path scanning still work.

## GitHub

- Settings checks need admin access to each repository. Without it, the
  repository is reported as skipped.
- Personal access tokens, authorized OAuth apps and the full security log are
  not available through the API. The report reminds you to review them
  manually.
- The events API covers at most 90 days and 300 events.
- Organisation-level settings (organisation rulesets, SSO, organisation
  secrets) are not audited.
- API rate limits can make large audits slow. GitShield waits at most 60
  seconds for a rate-limit reset, then reports the remaining checks as failed.

## Remediation

- Only deterministic fixes are automated: pinning actions, adding
  `permissions`, and replacing secret values in the latest file version.
  Everything else is manual.
- Removing a secret from a file does not revoke it, and does not remove it
  from history, forks or caches.
- Quarantine moves files but does not undo what they may already have done
  (persistence, stolen data, changed settings).

## GitShield's own dependencies

- GitShield uses `chrono` for timestamps. RustSec lists it as unmaintained
  (RUSTSEC-2026-0543, informational). No vulnerability is known. Migrating to
  `time` or `jiff` is planned. Until then, the self-scan reports it as a
  low-severity notice.

## CI

- The reusable workflow runs on GitHub-hosted Linux runners. Building
  GitShield from source adds a few minutes to the first run. Later runs use
  the cache.
- In CI, Gitleaks and Semgrep are always installed. A failed download or
  checksum mismatch fails the job instead of silently scanning with fewer
  tools. Locally they are optional: if they are missing, their checks are
  reported as skipped.
- A GitHub outage or a failed download of the GitShield source makes the
  check fail. It does not pass.
- Some suppression mechanisms of the external tools still apply to the
  scanned code. Gitleaks honours inline `gitleaks:allow` comments, and
  Semgrep honours a `.semgrepignore` file in the scanned directory.
  GitShield's built-in rules ignore both, so a suppressed secret or pattern
  is still reported if a built-in rule covers it.
