**NAWA SOC LAB**



**A hands-on SOC analyst lab built on a single Windows 11 endpoint with Sysmon, PowerShell logging and Elastic Security Serverless. It covers telemetry collection, investigation, evidence handling and detection engineering. All activity was benign and self-generated.**



**Architecture**

**Windows 11 endpoint**

**Fleet-managed**

**Sysmon**

**PowerShell Script Block Logging**

**Windows Event Logs**

**Elastic Agent**

**Elastic Security Serverless**

**Discover**

**Detection rule**

**Alerts**

**Labs**

**Lab	Topic	Report**

**001	Windows process creation monitoring	Investigation**

**002	PowerShell Script Block Logging	Report, Evidence manifest**

**003	Elastic SIEM integration	Report**

**004	Authentication monitoring (4624, 4625)	Report**

**005	Process and PowerShell correlation	Report**

**006	Detection engineering	Report**

**007	Incident investigation: encoded PowerShell	Report**

**Highlights**

**Found a detection gap: the first version of the rule missed HOSTNAME.EXE because process.name matching is case-sensitive. Fixed and re-tested.**

**Investigated from alert to root activity: decoded a Base64 PowerShell command and built a timeline from Sysmon, PowerShell and file system evidence.**

**Documented what was not covered: net.exe user raised no alert, and a text file write was not seen in the Sysmon results for that process.**

**Skills demonstrated**



**Windows event analysis, Sysmon, PowerShell logging, Elastic Agent and Fleet, KQL, custom detection rules, MITRE ATT\&CK mapping, incident reporting.**



**Limitations**



**This is a single-endpoint learning lab, not a production environment. The detection rule is intentionally narrow and its limits are listed in LAB006 and LAB007.**



**Privacy**



**Raw event XML exports are not published. Host names, account names and identifiers are redacted.**

