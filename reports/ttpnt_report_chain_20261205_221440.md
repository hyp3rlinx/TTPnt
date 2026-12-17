# TTPnt Security Validation Report

**Execution Timestamp:** `2026-12-05T22:14:40.029404`
**Execution Mode:** `SYNTHETIC`
**Overall Coverage:** `50.0%` (1/2 Commands/Tests Detected)

---

## Technique Coverage Matrix
| Technique | Name / Test | Status | Evidence / Channel |
| :--- | :--- | :---: | :--- |
| `T1218.011` | **Signed Binary Proxy Execution: Rundll32**<br>_Rundll32 execute JavaScript Remote Payload With GetObject_ | DETECTED | `Microsoft-Windows-Sysmon/Operational` (Event ID 1) |
| `T1218.010` | **Signed Binary Proxy Execution: Regsvr32**<br>_Regsvr32 local COM scriptlet execution_ | MISSED | `Application` (Event ID 4688) |

---

## Identified Detection Gaps

The following commands/tests failed to trigger required Sigma rule matches:

- **`T1218.010`** (Signed Binary Proxy Execution: Regsvr32 — _Regsvr32 local COM scriptlet execution_) (`C:\Windows\system32\regsvr32.exe /s /u /i:"PathToAtomicsFolder\T1218.010\src\Reg`) — Missing rule match in `Application` [rec 83804]