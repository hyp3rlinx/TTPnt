# TTPnt Security Validation Report

**Execution Timestamp:** `2026-12-12T18:01:33.324585`
**Execution Mode:** `NATIVE`
**Overall Coverage:** `100.0%` (3/3 Commands/Tests Detected)

---

## Technique Coverage Matrix
| Technique | Name / Test | Status | Evidence / Channel |
| :--- | :--- | :---: | :--- |
| `T1059.001` | **Command and Scripting Interpreter: PowerShell**<br>_Mimikatz_ | DETECTED | `Microsoft-Windows-PowerShell/Operational` (Event ID 4104) |
| `T1546.013` | **Event Triggered Execution: PowerShell Profile**<br>_Turla Malicious Powershell Profile for Persistence_ | DETECTED | `Microsoft-Windows-PowerShell/Operational` (Event ID 4104) |
| `T1558.001` | **Steal or Forge Kerberos Tickets: Golden Ticket**<br>_Crafting Active Directory golden tickets with mimikatz_ | DETECTED | `Microsoft-Windows-PowerShell/Operational` (Event ID 4104) |

---

## Identified Detection Gaps

> **Zero gaps detected.** All tested techniques successfully triggered matching Sigma rules.