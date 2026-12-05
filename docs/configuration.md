# Configuration

GitShield has two kinds of configuration:

- the **user configuration** at `<data dir>/config.toml` (created by
  `gitshield init`), which applies to every scan you run;
- the **repository policy** `.gitshield.toml` at the root of a repository,
  which applies when that repository is scanned.

Neither file may contain credentials; GitShield does not read tokens from them.

## User configuration (`config.toml`)

```toml
# Where reports are written (default: <data dir>/reports).
report_dir = "C:/Users/me/Documents/GitShield reports"

# Send dependency coordinates (ecosystem, name, version only) to OSV.dev.
# Set to false to stay fully offline. --offline overrides per run.
osv_lookups = true

# Extra folders that contain Git repositories, inspected by `inspect machine`.
repository_roots = ["D:/src", "C:/work"]

[policy]
fail_on = "high"            # info | low | medium | high | critical
min_confidence = "high"     # low | medium | high | confirmed
ignore_paths = ["vendor/**"]
disabled_rules = []         # rule ids; signature rules cannot be disabled

[limits]
max_file_bytes = 8388608        # larger files are hash-checked only
max_files = 250000
max_depth = 32
history_depth = 50              # commits inspected for secrets
max_archive_bytes = 1073741824  # downloaded repository archive limit
max_archive_entries = 200000
```

Unknown keys are rejected, so typos never silently disable something. An invalid
configuration stops GitShield with exit code `2` and a hint.

## Repository policy (`.gitshield.toml`)

```toml
fail_on = "high"
min_confidence = "high"
ignore_paths = ["tests/fixtures/**", "docs/examples/**"]
disabled_rules = ["GS-SC-LONG-BASE64"]
```

- `ignore_paths` are glob patterns relative to the repository root. They apply to
  file content, Git history and external tool results.
- `disabled_rules` suppresses rules by id. **Signature rules (confirmed
  malware) can never be disabled**; GitShield warns and keeps them active.
- The repository policy is merged on top of the user policy: scalar values from
  the repository win, lists are combined.

### Pull requests cannot weaken their own scan

In CI (`--ci` with `--base`), GitShield reads `.gitshield.toml` from the **base
revision**, not from the pull request. A pull request that adds
`ignore_paths = ["**"]` is still scanned with the policy of the branch it
targets. GitShield also reports changes to the policy file itself
(`GS-CHG-POLICY`).

## Failure policy

A finding **blocks** (verdict `FAIL`, exit code `10`) when:

- it is confirmed malware (signature or OSV `MAL-` advisory), always; or
- its severity is at least `fail_on` **and** its confidence is at least
  `min_confidence`.

The defaults are `high` / `high`. Other findings produce `WARN` (exit `0`). If
any check failed or was only partly completed and nothing blocks, the verdict is
`INCONCLUSIVE` (exit `11`).

## Signature packs

Extra hash or content signature packs can be dropped into
`<data dir>/signatures/*.toml` using the same format as
[`rules/signatures.toml`](../rules/signatures.toml). Only add signatures from
sources you trust; GitShield validates the format but cannot validate the
claims a pack makes.

## Environment variables

| Variable | Purpose |
|---|---|
| `GITSHIELD_HOME` | data directory override |
| `GITSHIELD_GITHUB_TOKEN`, `GH_TOKEN`, `GITHUB_TOKEN` | GitHub credentials (in this order) |
| `GITSHIELD_GITHUB_API_URL` | API base for GitHub Enterprise Server (HTTPS only; `http://127.0.0.1` is allowed for local testing) |
| `GITHUB_STEP_SUMMARY`, `GITHUB_*` | read in `--ci` mode inside GitHub Actions |
