# Guide: inspect your computer

`gitshield inspect machine` is a **one-time** inspection. It installs nothing,
starts nothing in the background and leaves no service running.

```powershell
gitshield inspect machine
```

Run it from a normal PowerShell window. Running it from an elevated window lets
GitShield read the command lines of elevated processes; without elevation those
are listed as a *partial* check in the report.

## What is inspected

| Area | Checks |
|---|---|
| Processes | executables running from Temp, Downloads or Public folders; known-bad hashes of non-system executables; suspicious command lines (encoded PowerShell, download cradles, LOLBins) |
| Autostart | `Run`/`RunOnce` keys (user and machine, 32- and 64-bit), Explorer policy Run keys, Winlogon `Shell`/`Userinit` tampering, Image File Execution Options debugger hijacks, Startup folders |
| Scheduled tasks | every task's action, analyzed like autostart commands; referenced scripts are scanned |
| Network | established TCP connections owned by processes in scratch folders; connections to ports commonly used by remote-access tools (low confidence) |
| Temporary folders | your Temp and `%SystemRoot%\Temp`, with signatures and static rules |
| Developer tools | global Git config and hooks, `.git-credentials`, `.npmrc`, pip config, `.pypirc`, VS Code / Cursor settings |
| AI coding agents | MCP servers that run unpinned packages, agent hooks, and the content of skills, agents, commands and plugins (Claude Code, Cursor, Windsurf, Gemini CLI, Codex, Continue) |
| SSH | `ssh_config` commands (`ProxyCommand`, `LocalCommand`), private keys without a passphrase (only the cipher header is read) |
| Repositories | Git repositories under your home folder and configured roots: `.git/config`, active hooks, auto-run VS Code tasks |

Use `--path` to add folders (for example a Downloads folder) and `--repo-root`
for repository folders outside your home directory.

## Reading the result

The summary shows the risk score, the verdict, the most important findings,
credentials to rotate, and every check that did not fully run. Open the HTML
report for the full explanation of each finding:

- **Classification** tells you how sure GitShield is: *confirmed malicious*
  (signature or malicious-package advisory), *high-confidence threat*,
  *suspicious*, or *informational*.
- **Evidence** shows the matching line with secrets redacted.
- **Recommendation** says what to do; **Cleanup** says whether GitShield can
  help.

No findings does **not** mean the computer is malware-free. It means the checks
that ran observed nothing.

## Cleaning up

```powershell
gitshield findings --severity medium
gitshield defend machine --dry-run
gitshield defend machine
```

`defend machine` only offers files that are safe to move: they must still exist,
be regular files, sit outside Windows and Program Files, and — for heuristic
findings — not be part of a Git repository or package folder. You see the list
and confirm before anything moves. Quarantined files are encoded so they cannot
run, hash-verified, and restorable:

```powershell
gitshield quarantine list
gitshield quarantine restore GS-XXXXXXXXXXXX
```

Registry entries and scheduled tasks are **never** changed automatically. The
report gives exact manual steps (Task Scheduler, Registry Editor or Startup
Apps).

## If something confirmed malicious is found

1. Disconnect the computer from the network if you believe it is actively compromised.
2. Quarantine the flagged files with `gitshield defend machine`.
3. Run a full Microsoft Defender scan (including an offline scan).
4. Rotate every credential the report lists, from a **different, clean** device.
5. Review your GitHub account with `gitshield inspect account`.
