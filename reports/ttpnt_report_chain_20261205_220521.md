# TTPnt Security Validation Report

**Execution Timestamp:** `2026-12-05T22:05:21.373015`
**Execution Mode:** `NATIVE`
**Overall Coverage:** `58.3%` (7/12 Commands/Tests Detected)

---

## Technique Coverage Matrix
| Technique | Name / Test | Status | Evidence / Channel |
| :--- | :--- | :---: | :--- |
| `T1016` | **System Network Configuration Discovery**<br>_System Network Configuration Discovery on Windows_ | DETECTED | `Microsoft-Windows-Sysmon/Operational` (Event ID 1) |
| `T1016` | **System Network Configuration Discovery**<br>_System Network Configuration Discovery on Windows_ | DETECTED | `Microsoft-Windows-Sysmon/Operational` (Event ID 1) |
| `T1016` | **System Network Configuration Discovery**<br>_System Network Configuration Discovery on Windows_ | DETECTED | `Microsoft-Windows-Sysmon/Operational` (Event ID 1) |
| `T1016` | **System Network Configuration Discovery**<br>_System Network Configuration Discovery on Windows_ | DETECTED | `Microsoft-Windows-Sysmon/Operational` (Event ID 1) |
| `T1016` | **System Network Configuration Discovery**<br>_System Network Configuration Discovery on Windows_ | MISSED | `Microsoft-Windows-Sysmon/Operational` (Event ID 1) |
| `T1016` | **System Network Configuration Discovery**<br>_List Windows Firewall Rules_ | MISSED | `Microsoft-Windows-Sysmon/Operational` (Event ID 1) |
| `T1016` | **System Network Configuration Discovery**<br>_System Network Configuration Discovery (TrickBot Style)_ | DETECTED | `Microsoft-Windows-Sysmon/Operational` (Event ID 1) |
| `T1016` | **System Network Configuration Discovery**<br>_System Network Configuration Discovery (TrickBot Style)_ | MISSED | `Microsoft-Windows-Sysmon/Operational` (Event ID 1) |
| `T1016` | **System Network Configuration Discovery**<br>_System Network Configuration Discovery (TrickBot Style)_ | DETECTED | `Microsoft-Windows-Sysmon/Operational` (Event ID 1) |
| `T1016` | **System Network Configuration Discovery**<br>_System Network Configuration Discovery (TrickBot Style)_ | MISSED | `Microsoft-Windows-Sysmon/Operational` (Event ID 1) |
| `T1016` | **System Network Configuration Discovery**<br>_List Open Egress Ports_ | DETECTED | `Microsoft-Windows-PowerShell/Operational` (Event ID 4104) |
| `T1016` | **System Network Configuration Discovery**<br>_Adfind - Enumerate Active Directory Subnet Objects_ | MISSED | `Microsoft-Windows-Sysmon/Operational` (Event ID 1) |

---

## Identified Detection Gaps

The following commands/tests failed to trigger required Sigma rule matches:

- **`T1016`** (System Network Configuration Discovery — _System Network Configuration Discovery on Windows_) (`net config`) — Missing rule match in `Microsoft-Windows-Sysmon/Operational` [rec 27743]
- **`T1016`** (System Network Configuration Discovery — _List Windows Firewall Rules_) (`netsh advfirewall firewall show rule name=all`) — Missing rule match in `Microsoft-Windows-Sysmon/Operational` [rec 27746]
- **`T1016`** (System Network Configuration Discovery — _System Network Configuration Discovery (TrickBot Style)_) (`net config workstation`) — Missing rule match in `Microsoft-Windows-Sysmon/Operational` [rec 27753]
- **`T1016`** (System Network Configuration Discovery — _System Network Configuration Discovery (TrickBot Style)_) (`nltest /domain_trusts`) — Missing rule match in `Microsoft-Windows-Sysmon/Operational` [rec 27759]
- **`T1016`** (System Network Configuration Discovery — _Adfind - Enumerate Active Directory Subnet Objects_) (`"PathToAtomicsFolder\..\ExternalPayloads\AdFind.exe" -f (objectcategory=subnet) `) — Missing rule match in `Microsoft-Windows-Sysmon/Operational` [rec 27768]