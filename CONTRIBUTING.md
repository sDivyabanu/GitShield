# Contributing to GitShield

Thank you for helping. GitShield is security software, so a few rules matter
more here than in most projects.

## Ground rules

- **Never add real malware, real credentials or live tokens**, not even in
  tests or issues. Use the harmless samples described in
  [docs/development.md](docs/development.md#testing-rules).
- **Be honest about confidence.** A heuristic must not report `confirmed`.
  No output may claim that something is "secure" or "malware-free".
- **Read-only by default.** Any new action that changes something must show a
  plan, support `--dry-run`, require confirmation, be recorded in the report
  and be reversible where possible.
- **Never execute scanned content**, and never let repository configuration
  trigger programs.
- **Do not weaken pinning or permissions** in workflows.

## Workflow

1. Open an issue first for larger changes.
2. Create a branch from `main` and keep commits small and focused, with
   messages that say what changed and why.
3. Run the checks:

   ```powershell
   cargo fmt --all -- --check
   cargo clippy --workspace --all-targets --locked -- -D warnings
   cargo test --workspace
   ```

4. Open a pull request that explains:
   - the purpose;
   - the changes;
   - how it was tested;
   - security considerations;
   - known limitations.
5. CI and the GitShield self-scan must pass before merging.

## Reporting vulnerabilities

Do not open a public issue. Follow [SECURITY.md](SECURITY.md).

## Licence

By contributing, you agree that your contributions are licensed under the
[MIT License](LICENSE).
