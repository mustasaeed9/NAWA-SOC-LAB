# NAWA SOC LAB

A hands-on SOC analyst lab built on a single Windows 11 endpoint with Sysmon, PowerShell logging and Elastic Security Serverless. It covers telemetry collection, investigation, evidence handling and detection engineering. All activity was benign and self-generated.

## Architecture

```mermaid
flowchart LR
    subgraph Host["Windows 11 endpoint"]
        S[Sysmon]
        P[PowerShell Script Block Logging]
        W[Windows Event Logs]
        A[Elastic Agent]
        S --> A
        P --> A
        W --> A
    end
    A -->|Fleet-managed| E[Elastic Security Serverless]
    E --> D[Discover]
    E --> R[Detection rule]
    R --> AL[Alerts]
```

## Labs

| Lab | Topic | Report |
|---|---|---|
| 001 | Windows process creation monitoring | [Investigation](docs/LAB001-Process-Creation-Investigation.md) |
| 002 | PowerShell Script Block Logging | [Report](docs/LAB002-Final-Investigation-Report.md), [Evidence manifest](docs/LAB002-Evidence-Manifest.md) |
| 003 | Elastic SIEM integration | [Report](docs/LAB003-Elastic-SIEM-Integration.md) |
| 004 | Authentication monitoring (4624, 4625) | [Report](docs/LAB004-Windows-Authentication-Monitoring.md) |
| 005 | Process and PowerShell correlation | [Report](docs/LAB005-Process-PowerShell-Correlation.md) |
| 006 | Detection engineering | [Report](docs/LAB006-SIEM-Detection-Engineering.md) |
| 007 | Incident investigation: encoded PowerShell | [Report](docs/LAB007-Incident-Investigation.md) |

## Highlights

- **Found a detection gap:** the first version of the rule missed `HOSTNAME.EXE` because `process.name` matching is case-sensitive. Fixed and re-tested.
- **Investigated from alert to root activity:** decoded a Base64 PowerShell command and built a timeline from Sysmon, PowerShell and file system evidence.
- **Documented what was not covered:** `net.exe user` raised no alert, and a text file write was not seen in the Sysmon results for that process.

## Skills demonstrated

Windows event analysis, Sysmon, PowerShell logging, Elastic Agent and Fleet, KQL, custom detection rules, MITRE ATT&CK mapping, incident reporting.

## Limitations

This is a single-endpoint learning lab, not a production environment. The detection rule is intentionally narrow and its limits are listed in LAB006 and LAB007.

## Privacy

Raw event XML exports are not published. Host names, account names and identifiers are redacted.
