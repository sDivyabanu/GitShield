# Try detection, quarantine and restore safely

GitShield ships two **harmless** test signatures. They let you see a
"confirmed malicious" detection, a quarantine and a restore from start to
finish without handling real malware.

| Signature | Matches |
|---|---|
| `GS-SIG-TEST-HASH` | a file whose SHA-256 is `f73304381ae241bd66eaa1117240d14e611c9e7705b9cecaba531d56c97e9228` |
| `GS-SIG-TEST-MARKER` | a text file containing `GITSHIELD-HARMLESS-TEST-INDICATOR-` followed by four digits |

The industry-standard EICAR test file (`GS-SIG-EICAR`) is also detected. Your
antivirus will probably remove it first, which is expected.

## Walkthrough (PowerShell)

Create a folder with the test file. The content is plain text and does
nothing:

```powershell
$dir = New-Item -ItemType Directory -Force "$env:TEMP\gitshield-demo"
[IO.File]::WriteAllText("$dir\sample.bin", "GitShield harmless test fixture: this file simulates a known-bad sample for detection tests.`n")
(Get-FileHash "$dir\sample.bin").Hash   # F73304381AE241BD…
```

Inspect only that folder:

```powershell
gitshield inspect machine --skip-system --skip-temp --skip-dev --path $dir
```

The summary shows a critical, confirmed finding *GitShield harmless test sample
(hash)*, and the exit code is `10`. Then:

```powershell
gitshield findings
gitshield defend machine --dry-run    # shows the plan, changes nothing
gitshield defend machine              # confirm with y
Test-Path "$dir\sample.bin"           # False
gitshield quarantine list
gitshield quarantine restore GS-XXXXXXXXXXXX
Test-Path "$dir\sample.bin"           # True, same hash as before
```

Clean up:

```powershell
Remove-Item -Recurse "$env:TEMP\gitshield-demo"
```

## Scanning a folder or repository

`inspect directory` runs the repository checks on a local folder: secrets,
static rules, signatures, workflows, dependencies and Git configuration.

```powershell
gitshield inspect directory C:\src\project
gitshield inspect directory C:\src\project --history 200 --offline
```

The test marker works there too. A text file containing the marker line
produces `GS-SIG-TEST-MARKER`.
