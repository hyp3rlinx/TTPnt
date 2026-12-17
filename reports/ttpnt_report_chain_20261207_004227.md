# TTPnt Security Validation Report

**Execution Timestamp:** `2026-12-07T00:42:27.983719`
**Execution Mode:** `NATIVE`
**Overall Coverage:** `66.7%` (2/3 Commands/Tests Detected)

---

## Technique Coverage Matrix
| Technique | Name / Test | Status | Evidence / Channel |
| :--- | :--- | :---: | :--- |
| `T1053.005` | **Scheduled Task/Job: Scheduled Task**<br>_Scheduled Task Startup Script_ | DETECTED | `Microsoft-Windows-Sysmon/Operational` (Event ID 1) |
| `T1053.005` | **Scheduled Task/Job: Scheduled Task**<br>_Scheduled Task Startup Script_ | DETECTED | `Microsoft-Windows-Sysmon/Operational` (Event ID 1) |
| `T1547.001` | **Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder**<br>_Reg Key Run_ | MISSED | `Security` (Event ID 4688) |

---

## Identified Detection Gaps

The following commands/tests failed to trigger required Sigma rule matches:

- **`T1547.001`** (Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder — _Reg Key Run_) (`REG ADD "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" /V "Atomic Red Team`) — Missing rule match in `Security` [rec 429993]