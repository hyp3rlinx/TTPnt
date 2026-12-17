# TTPnt Security Validation Report

**Execution Timestamp:** `2026-12-08T21:32:58.998955`
**Execution Mode:** `NATIVE`
**Overall Coverage:** `100.0%` (3/3 Commands/Tests Detected)

---

## Technique Coverage Matrix
| Technique | Name / Test | Status | Evidence / Channel |
| :--- | :--- | :---: | :--- |
| `T1082` | **System Information Discovery**<br>_System Information Discovery_ | DETECTED | `Microsoft-Windows-Sysmon/Operational` (Event ID 1) |
| `T1082` | **System Information Discovery**<br>_System Information Discovery_ | DETECTED | `Microsoft-Windows-Sysmon/Operational` (Event ID 1) |
| `T1059` | **Command and Scripting Interpreter**<br>_AutoIt Script Execution_ | DETECTED | `Microsoft-Windows-Sysmon/Operational` (Event ID 1) |

---

## Identified Detection Gaps

> **Zero gaps detected.** All tested techniques successfully triggered matching Sigma rules.