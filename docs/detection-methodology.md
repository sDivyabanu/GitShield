# Detection methodology

GitShield combines several kinds of detectors. Each finding records which
detector produced it (`method`, `detector`) and how certain that detector can
be (`confidence`). The confidence is never inflated.

| Confidence | Used for |
|---|---|
| **confirmed** | exact hash signatures, verified content signatures, and OSV `MAL-` advisories for malicious packages |
| **high** | precise secret formats such as `ghp_…` or `AKIA…`, unambiguous workflow flaws, and combinations of suspicious behaviour in one file |
| **medium** | single heuristics with a known attack pattern |
| **low** | weak signals that are common in legitimate software |

A file is never called malware because of its name, extension or location
alone. Location (for example an executable running from `Downloads`) only
raises the severity of a finding that has other evidence, or appears as a
low-confidence finding of its own.

## Signatures (`rules/signatures.toml`)

- **Hash signatures** compare a file's SHA-256 with published hashes.
- **Content signatures** are regular expressions for verified indicators.

Only entries backed by verifiable evidence may be added. The built-in pack
contains the EICAR test file and GitShield's harmless test samples. GitShield
does **not** pretend to have a large malware database. Extra packs can be
loaded from `<GITSHIELD_HOME>/signatures/*.toml` or with `--signatures`.

## Secrets (`rules/secrets.toml`)

There are 22 rules. They cover provider-specific token formats (GitHub,
GitLab, AWS, Slack, Stripe, Google, npm, OpenAI, Anthropic, Hugging Face,
SendGrid, Telegram, Azure Storage), private keys, database URLs with
passwords, JWTs and generic `secret = "…"` assignments. To reduce false
positives:

- obvious placeholders (`example`, `changeme`, `xxxx`, `<token>` …) are ignored;
- generic rules require a minimum Shannon entropy;
- evidence is redacted before a finding is created.

When [Gitleaks](https://github.com/gitleaks/gitleaks) is installed, it runs as
an additional detector. Its findings are parsed, redacted again and merged.

## Static heuristics (`rules/static.toml`)

There are 25 explainable line-based rules, scoped to file groups (scripts,
code, config, workflows, manifests). They cover:

- download-and-execute (`curl | sh`, PowerShell download cradles, encoded
  PowerShell);
- dynamic execution of decoded data in JavaScript and Python;
- reverse shells and known exfiltration endpoints (paste sites, webhooks,
  request bins);
- access to credential stores, environment harvesting, network sends;
- Windows persistence, Defender tampering and LOLBins;
- obfuscation (long base64, hex escapes, `fromCharCode` chains, obfuscator
  output);
- miners, VS Code tasks that run on folder open, and execution from temp
  folders.

Some rules are **signals** that are not reported on their own. A
**combination rule** fires when several signals appear in the same file. For
example, *reads credentials* + *sends network data* becomes
`GS-SC-COMBO-CRED-EXFIL` with high confidence. This keeps noise low on
ordinary code, while the patterns typical of stealers and droppers still get
reported.

When [Semgrep](https://semgrep.dev) is installed, the bundled local rule file
`rules/semgrep/gitshield.yml` runs with metrics disabled.

## Git analysis

- **Configuration:** `core.hooksPath`, `core.fsmonitor`, `core.sshCommand`,
  `core.askPass`, filter drivers, `ext::` protocol, URL rewrites, credentials
  embedded in remote URLs, `credential.helper store`, `http.sslVerify=false`.
- **Hooks:** active (non-sample) hooks are reported and their content is
  scanned.
- **History:** lines *added* in recent commits (default 50) are scanned for
  secrets. A secret that was later deleted is still reported, because it stays
  in the history.
- **Change sets:** in pull requests, GitShield highlights changes to
  workflows, Git hooks, developer-tool configuration, the GitShield policy,
  manifests changed without their lockfile, and new binary files.

Git is never asked to run anything the repository controls (see the
[security model](security-model.md)).

## Dependencies

GitShield analyses `package.json`, `package-lock.json` and
`npm-shrinkwrap.json` (npm), `requirements*.txt` and `setup.py` (PyPI), and
`Cargo.toml` and `Cargo.lock` (Cargo). Other ecosystems are not analysed yet;
see [limitations](limitations.md). The checks look for:

- install scripts, especially ones that use the network;
- dependencies from Git URLs, tarball URLs or non-registry hosts;
- `http://` sources, lockfile entries without integrity hashes;
- foreign registry hosts and drift between manifest and lockfile;
- pip `--index-url`, `--extra-index-url` and `--trusted-host`;
- `setup.py` custom command classes.

Versions locked in `package-lock.json`, `Cargo.lock` and pinned `requirements*.txt`
entries are checked against [OSV.dev](https://osv.dev). Known
vulnerabilities become `GS-OSV-VULN`, and malicious-package advisories become
`GS-OSV-MALICIOUS` (confirmed). Informational advisories, such as RustSec
"unmaintained" notices, become low-severity `GS-OSV-ADVISORY` findings. They
are not reported as vulnerabilities. Only the ecosystem, package name and version
are sent.

## GitHub Actions workflows

The workflow checks are:

- third-party and first-party actions that are not pinned to a commit SHA;
- missing `permissions:`, and `write-all` at workflow or job level;
- `pull_request_target` combined with a checkout of the pull request head;
- `${{ github.event… }}` interpolated into `run:` scripts;
- secrets sent to the network or dumped with `toJSON(secrets)`;
- self-hosted runners on pull requests;
- `ACTIONS_ALLOW_UNSECURE_COMMANDS`.

## Windows machine inspection

The machine inspection reads processes, Run and RunOnce keys, Winlogon and
Image File Execution Options values, Startup folders, scheduled tasks and
established connections. Every command line found there is analysed with
the same heuristics (encoded PowerShell, download cradles, LOLBins, execution
from scratch folders), and the files those entries point to are scanned.

## Developer environment and AI agents

GitShield inspects global Git configuration and hooks, `.npmrc`, pip
configuration, `.pypirc`, VS Code and Cursor settings, SSH configuration and
key encryption, and the configuration of AI coding agents:

- MCP servers launched through `npx` or `uvx` without a pinned version;
- agent hooks;
- skill, agent, command and plugin files, which are scanned with the static
  rules.

## GitHub account audit

The audit checks account and repository settings through the REST API. See
the [account audit guide](guides/account-audit.md) for the full list.
