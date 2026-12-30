# LAB003: Windows Endpoint Integration with Elastic Serverless SIEM

**Date:** 2026-12-29 (times are UTC+03:00)
**Status:** Completed

## 1. Objective

Connect an existing Windows 11 Pro endpoint to a new Elastic Security Serverless project and prove that telemetry arrives by finding real events in Discover.

## 2. Environment

| Component | Value |
|---|---|
| Endpoint | Windows 11 Pro, x64, about 8 GB RAM |
| Elastic Agent | 9.5.4 (existing installation, re-enrolled) |
| Sysmon | Sysmon64 15.22 |
| SIEM | Elastic Security Serverless, GCP `europe-west3` |
| Agent policy | `nawa-soc-windows-policy` (System and Windows integrations) |

The existing Agent was migrated to the new project. No second Agent or local Elasticsearch cluster was installed, to save resources.

## 3. Re-enrollment

1. Stopped the `Elastic Agent` service.
2. Ran `elastic-agent.exe enroll` with the new Fleet URL and an enrollment token.
3. Started the service and checked `elastic-agent.exe status`: Fleet `HEALTHY (Connected)`, Agent `HEALTHY (Running)`.
4. Confirmed in Fleet that the agent was **Healthy** on the expected policy.

## 4. Telemetry validation

| Source | Test | Result |
|---|---|---|
| Sysmon | Ran `whoami.exe` | Event ID 1 at 15:03:44, parent process `powershell.exe`, image `C:\Windows\System32\whoami.exe` |
| PowerShell Operational | `Write-Output "NAWA-LAB003-PS-TEST"` | Event ID 4104 at 15:12:17 containing the marker |
| Security, Application, System | Filtered on `event.dataset` | All three present in 76 records: security 90.8%, application 5.3%, system 3.9% |

Queries (KQL):

```
winlog.channel : "Microsoft-Windows-Sysmon/Operational" and event.code : "1" and process.name : "whoami.exe"

winlog.channel : "Microsoft-Windows-PowerShell/Operational" and event.code : "4104" and "NAWA-LAB003-PS-TEST"

event.dataset : ("system.application" or "system.security" or "system.system")
```

**Assessment:** the `whoami.exe` execution was a deliberate, benign test. It does not indicate malicious activity.

## 5. Troubleshooting

| Problem | Layer | Cause and resolution |
|---|---|---|
| `NXDOMAIN` for the old Fleet and Elasticsearch endpoints | DNS | The old project's hostnames did not resolve. Moved to a new project. |
| `invalid enrollment token` | Authentication | The new Fleet endpoint was reached but rejected the token. A newly created token was accepted. The exact cause of the rejection was not determined. |
| `could not reload agent daemon` after enrolling | Agent service | The service was stopped, so the reload failed. Starting the service resolved it. |
| Query did not filter results | Search | Discover was in ES\|QL mode while the query was KQL. Switched to Classic. |
| Wildcard search for the PowerShell marker returned nothing | Search | A phrase search found the event. The likely cause is how the `message` text field is tokenized. |

## 6. Evidence

Folder: `evidence\screenshots\LAB003`

| File | Shows |
|---|---|
| `LAB003-02-elastic-security-region.png` | Project region selection |
| `LAB003-05-integration-identity.png` | Integration name and identity |
| `LAB003-06-windows-event-channels.png` | Windows event channel selection |
| `LAB003-07-metrics-disabled.png` | Metrics collection disabled in the Windows integration |
| `LAB003-08-existing-agent-version-and-service.png` | Existing Agent version and service state |
| `LAB003-09-agent-re-enrollment-success.png` | Agent Healthy in Fleet after re-enrollment |
| `LAB003-10-sysmon-events-discover.png` | Sysmon Event ID 1 in Discover |
| `LAB003-11-powershell-events-discover.png` | PowerShell Event ID 4104 in Discover |
| `LAB003-12-system-events-discover.png` | Security, Application and System datasets |

Host and account names are redacted in the published screenshots. Enrollment tokens are not included.

## 7. Limitations

- Windows integration metrics were disabled, and System metrics ingestion was not verified.
- Validation covers one endpoint and a short test window.
- No detection rules were created or tested in this lab.

## 8. Lessons learned

- A healthy agent does not prove ingestion. Each data source needs to be checked in the SIEM.
- DNS, token, service and query failures look similar from outside but need different checks.
