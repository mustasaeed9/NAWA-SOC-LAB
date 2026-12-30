# LAB005: Process and PowerShell Correlation

**Date:** 2026-12-29 (times are UTC+03:00)
**Status:** Completed

## 1. Objective

Correlate Sysmon process creation events with PowerShell Script Block Logging and build a timeline of one execution chain.

## 2. Test activity

A benign command that imitates a common discovery pattern (PowerShell running reconnaissance utilities):

```
powershell.exe -NoProfile -Command "Write-Output 'NAWA-LAB005-CHAIN'; whoami.exe; hostname.exe"
```

## 3. Timeline

| Time | Source | Event | PID | Parent PID |
|---|---|---|---|---|
| 16:27:12.991 | Sysmon 1 | `powershell.exe` started | 29500 | 6380 |
| 16:27:13.496 | PowerShell 4104 | Script block with the marker | 29500 | n/a |
| 16:27:13.586 | Sysmon 1 | `whoami.exe` started | 32240 | 29500 |
| 16:27:13.690 | Sysmon 1 | `hostname.exe` started | 17404 | 29500 |

```
powershell.exe (6380)
└─ powershell.exe (29500)   script block: Write-Output ...; whoami.exe; hostname.exe
   ├─ whoami.exe (32240)
   └─ hostname.exe (17404)
```

The script block text, logged before either utility started, matches the two child processes.

## 4. Queries

```
event.code : "1" and process.parent.pid : 29500

event.code : "4104" and winlog.process.pid : 29500 and "NAWA-LAB005-CHAIN"
```

**Field note:** in PowerShell events, `winlog.process.pid` is the PowerShell process. In Sysmon events it is the Sysmon service (6456 here), so `process.pid` must be used instead.

## 5. Assessment

A deliberate, benign test. The pattern itself (PowerShell spawning `whoami.exe` and `hostname.exe`) is worth reviewing in a real environment, but it is not proof of malicious activity.

**Likely false positives:** administrator troubleshooting, inventory or login scripts, and management tools.

**Context that would raise concern:** an unusual parent such as an Office application, encoded or obfuscated commands, an unexpected user or time, or network connections that follow.

## 6. Observations

- The first search returned only two of the three process events because `process.name` matching is case-sensitive and the `hostname` binary is recorded in upper case (`HOSTNAME.EXE`). Adding that value returned all three.
- PowerShell also logs internal script blocks (for example `$global:?`) under the same process. These are not user commands and should be filtered during triage.

## 7. Limitations

- One endpoint and one execution chain.
- The parent process 6380 was not investigated.
- No detection rule was created (planned for LAB006).

## 8. Evidence

- `LAB005-01-process-chain-discover.png`
- `LAB005-02-scriptblock-4104-discover.png`

Host and account names are redacted in the published screenshots.
