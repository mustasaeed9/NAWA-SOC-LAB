# LAB002 — PowerShell Script Block Logging Investigation

**Project:** NAWA SOC LAB  
**Category:** Blue Team / Windows Security Monitoring  
**Platform:** Windows 11 Pro  
**Telemetry Source:** Microsoft-Windows-PowerShell/Operational  
**Primary Event ID:** 4104  
**Investigation Date:** December 26, 2026  
**Report Date:** December 28, 2026  
**Status:** Successfully Validated  

---

## 1. Executive Summary

This lab investigated and validated PowerShell Script Block Logging on a Windows 11 endpoint.

Initially, the PowerShell Operational log was enabled, but the Script Block Logging policy was not configured in the inspected HKLM and HKCU policy locations.

A benign PowerShell test was executed. Its unique marker was not found in the Event ID 4104 search during the baseline test.

The Script Block Logging policy was subsequently enabled through Local Group Policy.

After configuration, the same type of benign test produced Event ID 4104 records with the Verbose level.

The resulting XML evidence was collected, examined, classified, and hashed using SHA256.

**Conclusion:** Local PowerShell Script Block Logging was successfully validated for the controlled test.  

---

## 2. Objectives

- Inspect Windows PowerShell Operational logging.
- Determine the existing Script Block Logging configuration.
- Establish a pre-configuration baseline.
- Enable Script Block Logging through Local Group Policy.
- Validate Event ID 4104 generation.
- Export original event records to XML.
- Analyze XML fields and namespaces.
- Calculate SHA256 evidence hashes.
- Identify analyst-generated telemetry.
- Document findings and limitations.

---

## 3. Lab Environment

| Component | Configuration |
|---|---|
| Operating System | Windows 11 Pro |
| CPU | Intel Core i5-1135G7 |
| RAM | 8 GB |
| PowerShell Log | Microsoft-Windows-PowerShell/Operational |
| Sysmon | Version 15.22 |
| PowerShell Logging | Script Block Logging |
| SIEM Integration | Not yet validated in this lab |

---

## 4. Initial Configuration Assessment

The PowerShell Operational event log was inspected.

Observed initial values:

| Property | Result |
|---|---|
| IsEnabled | True |
| RecordCount | 670 |
| MaximumSize | 15 MiB |

The following policy locations were checked:

- HKLM ScriptBlockLogging policy
- HKCU ScriptBlockLogging policy

The EnableScriptBlockLogging value was not found in either inspected location.

Existing Event ID 4104 Warning records were identified.

These records demonstrated that some Script Block logging was already occurring, but did not establish that full policy-based Script Block Logging was enabled.

---

## 5. Baseline Test

A benign PowerShell Script Block was executed:

```powershell
& {
    $nawaMarker = 'NAWA-LAB002-BENIGN-20261226'
    Write-Output $nawaMarker
}
```

The command executed successfully.

A subsequent search for the unique marker in Event ID 4104 records returned no matching result within the tested time window.

This established the baseline observation for this specific test.

---

## 6. Configuration Change

The following Local Group Policy setting was enabled:

**Computer Configuration → Administrative Templates → Windows Components → Windows PowerShell → Turn on PowerShell Script Block Logging**

The option to log script block invocation start/stop events was left unchecked.

The corresponding registry value was verified:

```text
HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging

EnableScriptBlockLogging = 0x1
```

This confirmed that the policy was applied at the machine level.

---

## 7. Post-Configuration Validation

A new benign test was executed using the marker:

`NAWA-LAB002-POST-ENABLE-20261226`

The search returned Event ID 4104 records.

Observed results:

| Property | Result |
|---|---|
| Event ID | 4104 |
| Event Level | Verbose |
| Test Marker | Found |
| Local Event Time | 19:42:26 |
| Result | Successful |

The Script Block content included the test marker and the PowerShell statements used to print it.

This validated Script Block Logging for the controlled test.

---

## 8. Evidence Collection

Four XML event records were exported.

| File | Event Record ID | Classification |
|---|---:|---|
| LAB002-4104-01.xml | 4600 | Test-related Script Block |
| LAB002-4104-02.xml | 4601 | Related test Script Block |
| LAB002-4104-03.xml | 4603 | Analyst activity |
| LAB002-4104-04.xml | 4604 | Analyst activity |

### Evidence Classification

The first two records contained Script Blocks associated with the controlled benign test.

The third record contained the PowerShell query used to retrieve matching events.

The fourth record contained the filtering Script Block used during investigation.

Analyst-generated telemetry was retained instead of being discarded.

The separate ScriptBlock IDs do not independently prove that the test command executed twice.

---

## 9. XML Forensic Analysis

The original event files were analyzed using PowerShell XML parsing.

An important technical issue was encountered: Windows Event XML uses XML namespaces.

The initial XPath extraction did not return the expected EventData fields.

The issue was corrected using XmlNamespaceManager.

The following fields were successfully extracted:

- EventRecordID
- TimeCreated
- ScriptBlockId
- ScriptBlockText
- Path

This demonstrated the importance of understanding XML namespaces when processing Windows forensic evidence.

---

## 10. Evidence Integrity

SHA256 hashes were calculated for the four XML files.

The filenames and corresponding hashes are documented in:

`LAB002-Evidence-Manifest.md`

The original XML records were retained without modification.

The hashes should be recalculated against the original files before public release.

---

## 11. Security Relevance

Script Block Logging improves PowerShell visibility by recording script content processed by the PowerShell engine.

This can support investigations into:

- Suspicious PowerShell execution
- Encoded commands
- Unusual scripting activity
- Script-based discovery
- Potential defense evasion

The presence of a PowerShell event alone does not establish malicious activity.

Events must be evaluated in context, including the user, process ancestry, command content, timing, and related telemetry.

---

## 12. MITRE ATT&CK Context

This lab focused on defensive visibility rather than executing an adversarial technique.

No malicious activity was executed.

MITRE ATT&CK mappings will be added to individual detection scenarios when their behavior has been validated.

---

## 13. Limitations

This lab validated local Windows PowerShell Event Log generation.

The following have not yet been validated:

- Elastic Agent ingestion of PowerShell 4104 events.
- Central SIEM alert generation.
- Detection rule accuracy.
- False positive rates in a representative enterprise environment.

These will be addressed in subsequent labs.

---

## 14. Lessons Learned

Through this investigation, the following practical skills were developed:

1. Windows Event Log inspection.
2. PowerShell Script Block Logging configuration.
3. Group Policy verification.
4. Event ID 4104 investigation.
5. XML parsing and namespace handling.
6. SHA256 evidence integrity verification.
7. Evidence classification.
8. Analyst-generated telemetry identification.
9. Technical investigation documentation.

---

## 15. Final Conclusion

The NAWA SOC LAB successfully validated local PowerShell Script Block Logging using a controlled benign test.

The investigation demonstrated how to configure additional endpoint visibility, verify its effectiveness, preserve original evidence, and distinguish test activity from analyst-generated telemetry.

This lab establishes a foundation for subsequent SIEM ingestion, PowerShell detection engineering, and automated alert validation.

---

**Project:** NAWA SOC LAB  
**Author:** Blue Team Portfolio  
**Next Lab:** LAB003 — Elastic SIEM Integration

## Evidence note

The initial (not configured) registry state was observed during the lab, but its output was not preserved. A screenshot taken after enabling the policy is therefore not included as baseline evidence.

The log status screenshot shows a record count of 673, while section 4 lists 670.
