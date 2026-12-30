# LAB006: SIEM Detection Engineering

**Date:** 2026-12-29 (times are UTC+03:00)
**Status:** Completed

## 1. Objective

Build, preview and live-test a custom Elastic Security detection rule for discovery commands launched by PowerShell.

## 2. Rule definition

| Setting | Value |
|---|---|
| Name | `NAWA - PowerShell Spawning Discovery Commands` |
| Type | Custom query (KQL) |
| Index pattern | `logs-windows.sysmon_operational-*` |
| Severity / Risk score | Low / 21 |
| Schedule | Every 5 minutes, 1 minute additional look-back |
| MITRE ATT&CK | Discovery (TA0007): T1033, T1082 |

```
event.code : "1" and process.parent.name : "powershell.exe" and process.name : ("whoami.exe" or "hostname.exe" or "HOSTNAME.EXE")
```

**Severity rationale:** both commands are common in normal administration, so a higher severity would create noise.

## 3. Testing

**Preview (last 24 hours):** the first version returned 2 alerts and missed `hostname`. The binary is recorded as `HOSTNAME.EXE`, and matching on `process.name` is case-sensitive. After adding that value the preview returned 3 alerts (15:03:44, 16:27:13.586, 16:27:13.690).

**Live test:**

```
powershell.exe -NoProfile -Command "Write-Output 'NAWA-LAB006-LIVE'; whoami.exe; hostname.exe"
```

**Result:** 2 open alerts, created at 22:15:33, one for `whoami.exe` and one for `HOSTNAME.EXE`, both with parent `powershell.exe`.

## 4. Triage guidance

1. Check the parent PowerShell process and its own parent.
2. Correlate with PowerShell 4104 events by process ID (see LAB005).
3. Check the user, the time and any following network activity.
4. Close as benign if it matches known administration or inventory activity.

**False positives:** administrator troubleshooting, inventory and login scripts, management tools.

## 5. Limitations

The rule is narrow and can be bypassed. It does not cover:

- PowerShell 7 (`pwsh.exe`) or other parents such as `cmd.exe`
- Other discovery commands
- Renamed binaries or other letter-case variants
- Discovery performed inside PowerShell without starting a new process

## 6. Possible improvements (not tested)

- Match on `process.pe.original_file_name` to handle renamed binaries, after confirming the field is populated.
- Add `pwsh.exe` as a parent.
- Use alert suppression by host if the volume becomes high.

## 7. Evidence

- `LAB006-01-rule-preview.png`
- `LAB006-02-rule-enabled.png`
- `LAB006-03-live-alerts.png`

Host and account names are redacted in the published screenshots.
