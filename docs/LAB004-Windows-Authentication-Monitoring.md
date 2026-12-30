# LAB004: Windows Authentication Monitoring

**Date:** 2026-12-29 (times are UTC+03:00)
**Status:** Completed

## 1. Objective

Generate benign successful and failed logons on a Windows 11 endpoint, find them in Elastic Security, and interpret their fields.

## 2. Audit configuration

`auditpol` showed the **Logon** subcategory set to `Success and Failure`. No change was needed.

```
auditpol /get /subcategory:"{0CCE9215-69AE-11D9-BED3-505054503030}"
```

## 3. Failed logon (Event ID 4625)

**Test:** a connection to the local machine with a nonexistent user and a made-up password.

```
net use \\127.0.0.1\IPC$ /user:nawa-test WrongPass123
```

**Result:** `System error 1326`. The event was recorded locally and found in Discover at 16:15:49.

```
event.code : "4625" and winlog.event_data.TargetUserName : "nawa-test"
```

| Field | Value | Meaning |
|---|---|---|
| `LogonType` | `3` | Network logon |
| `SubStatus` | `0xc0000064` | User name does not exist |
| `source.ip` | `127.0.0.1` | Originated on the same host |
| `source.port` | `55416` | Client source port |
| `AuthenticationPackageName` | `NTLM` | Authentication protocol |

## 4. Successful logon (Event ID 4624)

**Test:** locked the screen (Win + L) and signed in again.

```
event.code : "4624" and winlog.event_data.LogonType : ("2" or "7" or "11")
```

**Result:** two events at 16:21:33, both `LogonType 2` (interactive).

| Field | Event A | Event B |
|---|---|---|
| `ElevatedToken` | No | Yes |
| `TargetLogonId` | `0xd6ff73be` | `0xd6ff6bf2` |
| `TargetLinkedLogonId` | `0xd6ff6bf2` | `0xd6ff73be` |

**Analysis:** each event points to the other's logon ID. This is one sign-in that produced two linked sessions (standard and elevated), which is how UAC handles an administrator account. It should not be counted as two logons.

## 5. Assessment

Both activities were deliberate tests and are benign. The failed attempt targeted a nonexistent account and is unrelated to the successful sign-in.

The following would justify investigation in a real environment:

- Repeated 4625 events against one account or many accounts in a short period.
- Failed attempts from an unexpected or external source address.
- A successful logon following a series of failures for the same account.

## 6. Troubleshooting

| Problem | Resolution |
|---|---|
| `runas` returned `Unable to acquire user password`, so no 4625 was created | Checked the local Security log first, then used `net use` |
| `Get-Credential` returned no credential | Same as above |

## 7. Evidence

- `LAB004-01-failed-logon-4625.png`
- `LAB004-02-successful-logon-4624.png`

Host and account names are redacted in the published screenshots.

## 8. Limitations

- One endpoint and a single attempt of each type.
- No brute-force simulation and no detection rule in this lab.
