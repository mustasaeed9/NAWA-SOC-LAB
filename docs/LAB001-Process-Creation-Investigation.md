# LAB 001 — Windows Process Creation Monitoring

**Project:** NAWA SOC LAB  
**Category:** Blue Team / Endpoint Monitoring  
**Platform:** Windows 11  
**Telemetry Source:** Microsoft Sysmon  
**Event ID:** 1 — Process Create  
**Date:** December 26, 2026  
**Status:** Successfully Validated  

---

## 1. Executive Summary

This lab validates Sysmon process creation monitoring on a Windows endpoint.

A controlled execution of `whoami.exe` was initiated through Windows PowerShell.

Sysmon successfully recorded the process creation event, including process metadata, parent-child process relationship, user context, command line, integrity level, and file hashes.

The resulting event was exported in XML format and its SHA256 integrity hash was calculated.

## 2. Lab Objectives

- Validate Sysmon Event ID 1 collection.
- Identify process execution metadata.
- Understand parent-child process relationships.
- Extract process hashes.
- Export forensic evidence in XML format.
- Calculate an evidence integrity hash.

## 3. Environment

| Component | Configuration |
|---|---|
| Operating System | Windows 11 Pro |
| Monitoring Tool | Sysmon 15.22 |
| Event Log | Sysmon/Operational |
| Event ID | 1 |
| SIEM | Not connected in this test |

## 4. Test Execution

A benign Windows utility was executed:

`whoami.exe`

The process was launched from:

`powershell.exe`

The command was executed intentionally as part of a controlled telemetry validation exercise.

## 5. Observed Event

| Field | Observed Value |
|---|---|
| Event ID | 1 |
| Process | whoami.exe |
| Parent Process | powershell.exe |
| Process ID | 20804 |
| Parent Process ID | 6548 |
| User | LAB-USER (redacted) |
| Integrity Level | High |
| File Version | 10.0.22621.1 |

## 6. Process Tree Analysis

The event established the following process relationship:

`powershell.exe → whoami.exe`

This demonstrates that Sysmon captured the parent-child process relationship.

The following forensic fields were also available:

- ProcessGuid
- ParentProcessGuid
- CommandLine
- ParentCommandLine
- User
- LogonId
- Hashes

These attributes can support endpoint investigation and process execution analysis.

## 7. Hash Analysis

### Executable SHA256

`574BC2A2995FE2B1F732CCD39F2D99460ACE980AF29EFDF1EB0D3E888BE7D6F0`

### Evidence File SHA256

`98254F73994702E1B83180F974B9F2D3326A80C7308757145CD03C4FC3583E6B`

The evidence hash was calculated after exporting the Sysmon event to XML.

## 8. MITRE ATT&CK Context

**Technique:** T1033 — System Owner/User Discovery  

The `whoami.exe` utility can be associated with user discovery behavior.

However, this lab execution was benign and intentional. The observed activity alone does not establish malicious behavior or an incident.

## 9. Evidence Collection

Original evidence:

`evidence/sysmon/LAB001-whoami-event.xml`

Format: XML

Evidence integrity algorithm: SHA256

The original XML is retained locally. Identifying information has been redacted from this public report.

## 10. Investigation Conclusion

**Result: Successful telemetry validation.**

Sysmon successfully captured the controlled process creation event.

The event contained sufficient process metadata to identify the executable, its parent process, user context, and associated hashes.

This test validates local Sysmon telemetry collection only. SIEM ingestion and automated detection have not yet been tested.

## 11. Lessons Learned

- Understanding Event ID 1.
- Identifying parent and child processes.
- Interpreting process execution metadata.
- Understanding executable hashes versus evidence file hashes.
- Preserving forensic evidence.
- Documenting investigation results.

---

**Author:** NAWA SOC LAB  
**Project:** Practical Blue Team Portfolio
