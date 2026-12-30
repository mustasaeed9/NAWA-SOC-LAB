# LAB007: Incident Investigation - Encoded PowerShell Discovery

**Investigation dates:** 2026-12-29 to 2026-12-30 (times are UTC+03:00)
**Type:** Simulated incident (benign, self-generated)
**Verdict:** True positive detection of benign test activity

## 1. Summary

The rule `NAWA - PowerShell Spawning Discovery Commands` raised alerts for `whoami.exe` and `HOSTNAME.EXE`. Investigation showed an encoded PowerShell command that ran host, user and local account discovery and wrote a text file to the user's Temp folder. The rule detected only part of the activity.

## 2. Alert

| Item | Value |
|---|---|
| Severity / Risk score | Low / 21 |
| Original event time | 2026-12-29 22:40:45 |
| Alert created | 2026-12-29 22:45:30 |
| Detection delay | About 4 minutes 45 seconds |
| Parent process | `powershell.exe -NoProfile -EncodedCommand ...` (PID 11304) |

## 3. Decoded command

The Base64 (UTF-16LE) string was decoded without executing it:

```
whoami.exe; hostname.exe; net.exe user; Set-Content "$env:TEMP\NAWA-LAB007.txt" "NAWA-LAB007"
```

## 4. Timeline (2026-12-29)

| Time | Source | Activity |
|---|---|---|
| 22:40:45.010 | Sysmon 1 | `powershell.exe` started (PID 11304) |
| 22:40:45.137 | Sysmon 11 | `__PSScriptPolicyTest_*.ps1` created (normal PowerShell behaviour) |
| 22:40:45.218 | PowerShell 4104 | Decoded script block logged |
| 22:40:45.222 | Sysmon 1 | `whoami.exe` |
| 22:40:45.317 | Sysmon 1 | `HOSTNAME.EXE` |
| 22:40:45.407 | Sysmon 1 | `net.exe` |
| 22:40:49 | File system | `NAWA-LAB007.txt` created (13 bytes) |
| 22:45:30 | Elastic | Alerts created |

## 5. Queries

```
event.code : ("1" or "11") and (process.pid : 11304 or process.parent.pid : 11304)

event.code : "4104" and winlog.process.pid : 11304 and "NAWA-LAB007"
```

## 6. Evidence integrity

`NAWA-LAB007.txt` SHA256:

```
B1C68C2309478541C3B7D1DF4475EE5E333C18BB246154FFEA2BC4BEE628E5FD
```

## 7. MITRE ATT&CK

| Technique | Observed as |
|---|---|
| T1059.001 PowerShell | Command execution |
| T1027.010 Command Obfuscation | `-EncodedCommand` |
| T1033 System Owner/User Discovery | `whoami.exe` |
| T1082 System Information Discovery | `hostname.exe` |
| T1087.001 Local Account Discovery | `net.exe user` |

## 8. Gaps found

| Gap | Impact | Recommendation |
|---|---|---|
| Rule does not include `net.exe` | Account discovery raised no alert | Add `net.exe` and `net1.exe`, then tune for noise |
| No rule for encoded commands | Obfuscation is not flagged by itself | Add a rule for `-EncodedCommand` and its short forms |
| No Sysmon file event seen for the `.txt` file | File write visible only in 4104 and on disk | Review the Sysmon configuration for Temp file coverage (likely cause, not verified) |
| Case-sensitive `process.name` | Variants can be missed | Evaluate `process.name.caseless` |

## 9. Recommendations for a real incident

1. Isolate the host if the activity is not expected.
2. Confirm with the account owner who ran the command.
3. Preserve logs and created files, and record hashes.
4. Check for persistence, network connections and further logons.
5. Reset credentials if compromise is confirmed.

## 10. Limitations

- Network connections, persistence and child processes of `net.exe` were not investigated.
- The recommendations and rule changes were not tested.

## 11. Evidence

- `LAB007-01-alerts.png`
- `LAB007-02-process-and-file-events.png`
- `LAB007-03-scriptblock-4104.png`

Host and account names are redacted in the published screenshots.
