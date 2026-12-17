# TTPnt Security Validation Report

**Execution Timestamp:** `2026-12-07T00:45:32.858812`
**Execution Mode:** `NATIVE`
**Overall Coverage:** `100.0%` (1/1 Commands/Tests Detected)

---

## Technique Coverage Matrix
| Technique | Name / Test | Status | Evidence / Channel |
| :--- | :--- | :---: | :--- |
| `T1001.002` | **Data Obfuscation via Steganography**<br>_Embedded Script in Image Execution via Extract-Invoke-PSImage_ | DETECTED | `Microsoft-Windows-PowerShell/Operational` (Event ID 4104) |

---

## Identified Detection Gaps

> **Zero gaps detected.** All tested techniques successfully triggered matching Sigma rules.