# TTPnt Security Validation Report

**Execution Timestamp:** `2026-12-10T23:40:58.980307`
**Execution Mode:** `NATIVE`
**Overall Coverage:** `50.0%` (1/2 Commands/Tests Detected)

---

## Technique Coverage Matrix
| Technique | Name / Test | Status | Evidence / Channel |
| :--- | :--- | :---: | :--- |
| `T1566.001` | **Phishing: Spearphishing Attachment**<br>_Download Macro-Enabled Phishing Attachment_ | MISSED | `Microsoft-Windows-PowerShell/Operational` (Event ID 4104) |
| `T1059.001` | **Command and Scripting Interpreter: PowerShell**<br>_Mimikatz_ | DETECTED | `Microsoft-Windows-PowerShell/Operational` (Event ID 4104) |

---

## Identified Detection Gaps

The following commands/tests failed to trigger required Sigma rule matches:

- **`T1566.001`** (Phishing: Spearphishing Attachment — _Download Macro-Enabled Phishing Attachment_) (`$url = 'http://127.0.0.1:59999/ttpnt_safe_offline' [Net.ServicePointManager]::Se`) — Missing rule match in `Microsoft-Windows-PowerShell/Operational` [rec 64418]