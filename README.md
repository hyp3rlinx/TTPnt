# TTPnt Windows Adversary Behavior, Detection & Evasion Framework

Created by **John Page (aka hyp3rlinx) (c) 2026** ([Site](https://hyp3rlinx.altervista.org) | [X / Twitter](https://x.com/hyp3rlinx))

Live Dashboard:
https://hyp3rlinx.github.io/TTPnt/dashboard/index.html

> Lightweight, non-destructive closed-loop framework for emulating adversary behaviors on Windows NT systems, verifying telemetry, Sigma rule coverage, and testing detection evasion safely without downloading external payloads, relying on dangerous commands, or staging live malware/exploits.
>
<sub>Demo: https://www.youtube.com/watch?v=BV-R3l9XCAE</sub>
---

## Overview & Execution Modes

`ttpnt` is a lean transparent Windows-based TTP emulation and closed-loop detection validation CLI. It runs TTPs (Tactics, Techniques, and Procedures), chains, profiles, or scenarios, captures telemetry (or synthetic audit records), and validates coverage against Sigma rules without tampering with rules to force passes.

### Native vs. Synthetic Mode

- **Native Mode (default):** Executes commands locally on the target Windows host, applies safe offline/local handling where defined, runs cleanup when `--cleanup` is set provided a cleanup step is defined in the test, and correlates real host telemetry e.g. (`record_id`, `Image`, `CommandLine`, `ScriptBlockText`).
- **Synthetic Mode (`--mode synthetic`):** Generates synthetic audit records for closed-loop testing, isolated VMs, or CI/CD pipelines where mock telemetry is sufficient. Synthetic matches are explicitly marked in audit output so they are never confused with live host telemetry.

### Why It's Built This Way

- **True gaps over inflated coverage scores:** Unmatched commands are reported as genuine detection gaps rather than hidden by tuning or relaxing rules.
- **Environment constraints are visible:** Non-zero exit codes from missing local files, offline network rewrites, or unprivileged calls are surfaced clearly instead of faking success.
- **Lean and self-contained:** Built for detection engineers, purple teamers, and lab/on-prem workflows that want fast, repeatable command-to-rule verification without heavy fleet orchestration.

---

## Capabilities

**TTPnt** executes controlled Windows-based adversary behaviors using native utilities/Living-off-the-Land Binaries (LOLBins) or a synthetic command-line option, evaluates resulting telemetry against Sigma rules, and tracks coverage over time via audit history and the web dashboard (`config/dashboard_history.json`).

---

### Administrator Privileges & Security Log Access

* **Run as Administrator:** Reading the Windows `Security` event log (for example, Event ID `4688`) requires an elevated Administrator terminal or shell. Running without elevation can cause `Security` event queries to return zero records and report false `[STRICT TELEMETRY GAP]` results even when process creation occurs.
* **Audit Policy:** Ensure Process Creation auditing is enabled on the host so `4688` events are recorded when processes launch.

### Running as Admin & Command Duration

* **Command timing:** Some native Windows commands—especially Volume Shadow Copy (`VSS`), WMI, or system information queries—can take noticeably longer to finish when running with elevated privileges or querying storage providers; brief pauses are normal and do not require a timeout unless a command stalls indefinitely in automated runs.

**Elevated `--chain` performance:** Running as Administrator with `--chain` across multiple TTPs may cause temporary CPU spikes and log-query activity as commands, system/event queries, and audit checks run across each step; test smaller TTP sets first before running large chains.

---

## Prerequisites & Windows Defender Exclusion

TTPnt converts and uses an  `internal_ttps` library (informed by industry execution syntaxes, including Red Canary's Atomic Red Team™ project) with dangerous artifacts removed and replaced by native Windows commands for closed-loop telemetry capture and Sigma rule auditing. While the repository ships with **zero pre-compiled `.exe`, `.dll`, or `.ps1` binaries**, Windows Defender static and AMSI scanning may still flag or quarantine `.yaml/.json` TTP files on disk as soon as the repository is cloned or extracted.

### Environment & Dependencies

- **OS & Isolation:** Windows VM (e.g., VMware Workstation with host-only RFC1918 networking)
- **Python:** Python 3.6.8 or higher (`pip install -r requirements.txt` for `PyYAML==6.0.1`)
- **Telemetry:** Sysmon installed (`sysmon64.exe -accepteula -i sysmonconfig-export.xml`) and Windows event auditing enabled via the included `ps-scripts\ttpnt_setup_auditing.ps1`
- **Version Control / CI Gate (Optional):** Git for Windows (e.g., `Git-2.56.1-64-bit.exe`)

### Windows Defender Exclusion (Before Cloning or Extracting)

1. **Create your target directory and add a Windows Defender exclusion first** (from an elevated PowerShell prompt):
   ```powershell
   New-Item -ItemType Directory -Path "C:\ttpnt" -Force
   Add-MpPreference -ExclusionPath "C:\ttpnt"
   ```
   *(If **Tamper Protection** is enabled, add the exclusion manually under **Windows Security > Virus & threat protection > Manage settings > Exclusions**.)*

2. **Clone or extract TTPnt into `C:\ttpnt`**, or run the included helper script using `-ExecutionPolicy Bypass`:
   ```powershell
   # Add exclusion for the current TTPnt directory (run from an elevated PowerShell prompt)
   powershell -ExecutionPolicy Bypass -File .\ttpnt_defender_exclusion.ps1

   # Or target a specific directory before extracting
   powershell -ExecutionPolicy Bypass -File .\ttpnt_defender_exclusion.ps1 -Path "C:\ttpnt"

   # Remove the exclusion after testing is complete
   powershell -ExecutionPolicy Bypass -File .\ttpnt_defender_exclusion.ps1 -Remove
   ```

> **Detection Testing Note:** Excluding `C:\ttpnt` prevents Defender from quarantining framework files on disk. Runtime telemetry (Sysmon, Windows Security Event Logs, and Sigma rules) still observes child processes spawned during test execution. However, avoid dropping test artifacts inside `C:\ttpnt` itself if you are evaluating on-disk file-creation detections.

---

## Windows Auditing Setup & Verification

To ensure reliable detection telemetry for TTPnt executions and Sigma rule audits, Windows auditing and PowerShell logging must be enabled before running tests.

The included `ttpnt_setup_auditing.ps1` helper script configures the required baseline and includes a built-in telemetry verification check:

- **Process Creation Auditing (Event 4688):** Enables success and failure auditing for the `Process Creation` subcategory via `auditpol`.
- **Command-Line Logging:** Sets `ProcessCreationIncludeCmdLine_Enabled` so Event 4688 records full process command-line arguments.
- **PowerShell Script Block Logging (Event 4104):** Enables script block logging under `HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging`.
- **PowerShell Module Logging (Event 4103):** Enables module logging for all modules (`*`) under `HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging`.

### Usage

Run from an **elevated PowerShell prompt (Run as Administrator)** using `-ExecutionPolicy Bypass`:

```powershell
# 1. Configure the Windows auditing and PowerShell logging baseline
powershell -ExecutionPolicy Bypass -File .\ttpnt_setup_auditing.ps1

# 2. Verify live Event 4104 and Event 4688 telemetry
powershell -ExecutionPolicy Bypass -File .\ttpnt_setup_auditing.ps1 -Verify
```

*(Adjust the path if running from a subdirectory, e.g., `C:\ttpnt\src\ps-scripts\ttpnt_setup_auditing.ps1`.)*

> **Note:** On standalone systems, registry and `auditpol` changes typically take effect immediately for new processes. If logs do not appear right away, refresh Group Policy (`gpupdate /force`) or restart the system.

---

## Sysmon Setup

Install Sysmon using the `sysmonconfig-export.xml` configuration (based on `SwiftOnSecurity/sysmon-config`, version 74) from an **elevated Command Prompt or PowerShell (Run as Administrator)**:

```powershell
# Install Sysmon with your configuration file
.\Sysmon64.exe -accepteula -i .\sysmonconfig-export.xml

# Update an existing Sysmon installation with a new configuration
.\Sysmon64.exe -c .\sysmonconfig-export.xml
```

### Verify Sysmon Service & Telemetry

Confirm the `Sysmon64` service is running and writing events to the operational log:

```powershell
Get-Service -Name "Sysmon64"
Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 3 | Select-Object TimeCreated, Id, Message
```

---

### Baseline Requirements

- **OS & Privileges:** English Windows NT host or VM with Administrator rights (`win32` platform enforced at startup; uses `ctypes` on Windows to warn if not running elevated, and warns if `Sysmon64` or `Sysmon` service is not running).
- **Runtime & Dependencies:** Python 3.6+ with `PyYAML==6.0.1` (`pip install -r requirements.txt`) and standard-library `ctypes` (used for the Windows elevation check).
- **Telemetry & Tooling:** Sysmon (`sysmon64.exe` + `sysmonconfig-export.xml` from `SwiftOnSecurity/sysmon-config`, version 74), Windows auditing enabled, and `Git-2.56.1-64-bit.exe` available on the host/runner as needed.

---

## Key Capabilities

- **Safe, Controlled Emulation:** Executes TTPs, profiles, chains, scenarios, and evasion commands (`ttpnt_replay.py --evasion-cmd`) without external payload downloads or live exploit/malware staging.
- **Command & Flag Variation Testing:** Validates command-line arguments, shorthand flags, and obfuscation patterns against Sigma detection rules.
- **Coverage & Gap Tracking:** Computes coverage percentages, surfaces unmatched TTPs/gaps, and purges old audit reports via `ttpnt.py --purge-audits --keep 20 --dry-run`.
- **Local Dashboard & Inspector:** Serves a zero-dependency dark-mode web UI backed by JSON reports with search filtering and an inline record inspector.

---

## Architecture & Scope

TTPnt operates a closed validation loop:
`Emulate Behavior -> Capture Telemetry -> Evaluate Against Unmodified Rules -> Record Coverage & Gaps`

- **Rule Integrity:** Evaluates telemetry against unmodified detection rules rather than tuning rules to force green results.
- **Process Lineage Boundary:** Multi-tier parent/child process ancestry (such as `winword.exe` spawning a shell) is generated in real time by the OS kernel and telemetry drivers (Sysmon). Offline or synthetic execution may report gaps on lineage-dependent rules; pair TTPnt with a live, instrumented test environment when full multi-tier process ancestry is required.

### Testing With vs. Without Active EDR / AV

- **Baseline Rule Validation (EDR Disabled or Monitor-Only):** Run baseline Sigma rule and Sysmon telemetry checks on an isolated test VM with active EDR/AV prevention disabled (or in audit/monitor mode). Active prevention agents can block commands mid-execution, quarantine artifacts before `--cleanup` runs, or alter process/telemetry behavior—making an agent block look like a rule gap or command error.
- **Evasion & Resilience Testing (EDR Enabled):** Enable EDR/AV in a dedicated snapshot when testing obfuscated commands (`ttpnt_replay.py --evasion-cmd`) or validating real-world endpoint prevention. Expect non-zero exit codes, blocked child processes, or partial cleanup when prevention triggers, and revert the VM snapshot after testing.

### Telemetry Resolution

`ttpnt.py` dynamically resolves the target Windows Event Log channel and Event ID for each TTP execution using `resolve_event_telemetry_dynamically()`, evaluating sources in priority order without hardcoded per-command mappings:

1. **Local Sigma Rules (`config/sigma_rules/*.yml`):** Matches technique tags (`attack.tXXXX`) to extract explicit `EventID` and `logsource` metadata (defaulting `process_creation` rules to Sysmon Event ID `1`).
2. **Loaded Rule Definitions (`rules.json`):** Evaluates loaded Sigma rule collections for matching technique tags and event definitions.
3. **Telemetry Configuration (`telemetry_config.yaml`):** Acts as a technique-level fallback mapping (`TXXXX` / `TXXXX.XXX` -> `events`), prioritizing specific telemetry events over generic process creation (`1` or `4688`) when defined.
4. **Dynamic Command Patterns (`dynamic_cmd_patterns`):** Matches regex patterns against the executed command string when rule and config lookups do not match.
5. **Fallback Map (`fallback_ttp_map`):** Defaults to technique-prefix mappings or `Security` Event ID `4688` (`Application` in `--mode synthetic` when targeting restricted channels).

---

## Offline Execution & Command Stubs

### Loopback Rewriting, Expected `Exit Code 1` & Sigma Matching

- During local host-only testing, external download URLs (such as `raw.githubusercontent.com`) are rewritten and sinkholed to `http://127.0.0.1:59999/ttpnt_safe_offline` without starting a background listener or external server.
- Because the URL is rewritten to `localhost` (`127.0.0.1`), audit logs and script block telemetry record `http://127.0.0.1:59999/ttpnt_safe_offline` instead of the original external URL, so a Sigma rule looking for `raw.githubusercontent.com` or other remote domains may fail to match.
- Commands invoking `DownloadString` against the loopback endpoint may return `Exit Code 1` when no payload is served.
- Telemetry verification, PowerShell script block logging, and audit chaining still record the invocation normally, flagged with:
  > `[*] Note: Captured expected environment/syntax constraint (Exit Code 1); telemetry invocation logged successfully.`

### Command Stubs (`config/stubs.json`)

- `load_stubs_config()` and `inject_dynamic_stubs_generically()` scan hydrated commands during native execution for lowercase keys defined in `config/stubs.json`.
- When a key matches (and the function is not already defined in the command), TTPnt prepends a lightweight PowerShell stub returning the configured output instead of invoking an external tool or unavailable cmdlet.
- Add entries mapping lowercase tool or cmdlet names (for example, `"invoke-mimikatz"`) to mock output strings when testing TTPs whose target functions are unavailable or undesirable to run natively.

---

### Single TTPs, Test Selection, Cleanup & Chains

- Use `--chain` for multi-technique test scenarios, and `--ttp` with test numbers (`24,28`, `24-28`, up to 5 tests, or `q` to quit) for granular test selection.
- **Interactive TTP browser (`ttpnt_browser.py`):**
  ```powershell
  python src/ttpnt.py --browse-ttp
  ```
- **Single TTP (with cleanup and auto-audit):**
  ```powershell
  python src/ttpnt.py --ttp T1566.001 --cleanup --auto-audit
  python src/ttpnt.py --ttp T1082 --mode synthetic --auto-audit
  python src/ttpnt.py --ttp T1001.002 --cleanup --auto-audit
  ```
- **Cleanup only (skip attack execution):**
  ```powershell
  python src/ttpnt.py --ttp T1566.001 --cleanup-only
  ```
- **Chains:**
  ```powershell
  python src/ttpnt.py --chain T1566.001,T1059.001 --cleanup --auto-audit
  python src/ttpnt.py --chain T1033,T1082,T1087.001 --cleanup --auto-audit
  python src/ttpnt.py --chain T1053.005,T1547.001 --cleanup
  python src/ttpnt.py --chain T1218.011,T1218.010 --cleanup --auto-audit
  python src/ttpnt.py --chain T1053.005,T1059 --mode synthetic --auto-audit
  ```
---

#### Audit Log Naming

`build_audit_filename()` names output files under `audit_logs/` using the active run target and a timestamp (`audit_<tag>_<YYYYMMDD_HHMMSS>.json`), deriving `<tag>` from the profile ID (`--run-profile`), scenario ID (`--scenario`), `chain` (for multi-item `--chain`/`--ttp` or single TTP tag), or `session`.

---

#### Interactive Test Drill-Down Example (`T1082`)

Run:
`python src/ttpnt.py --ttp T1082 --cleanup --auto-audit --mode synthetic`

At the selection prompt:
`[+]  Select Test Number(s) (e.g. 1, 2-5, max 5, or 'q' to go back): 22`

Enter single indices, comma-separated lists, or ranges (such as `24,28` or `24-28`, up to 5 tests). When you enter `q` to exit the menu, `--auto-audit` runs against the captured records, updates the dashboard history, and writes a Markdown coverage report under `reports/`.

- `--sanity-check` (`ttpnt_auditor.py`): Prints a 3-way lineage check to the console for each record comparing the raw TTPnt command, executed payload, and matched Sigma rule/conditions (use with `--auto-audit` or directly on `ttpnt_auditor.py`):
  `python src/ttpnt_auditor.py --audit C:/ttpnt/audit_logs/audit_T1218_011_20261205_222401.json --rules config/sigma_rules --sanity-check`
  
---

### Scenarios (`ttpnt_scenario.py` & `--scenario`)

- Generate scenario JSON files under `scenarios/` with `ttpnt_scenario.py` (supports auto-incrementing `scenario-###` IDs, custom `--id` / `--name` / `--desc`, `--delay`, and `TTP:TestSubstring` filters):
  `python src/ttpnt_scenario.py --steps "T1059.001,T1546.013:Profile,T1558.001"`
  `python src/ttpnt_scenario.py --steps "T1059.001:PowerShell Empire,T1546.013:Profile,T1558.001"`
- Run saved scenarios by ID (`--auto-audit` writes dedicated scenario audit logs named `audit_<scenario_id>_<timestamp>.json`):
  `python src/ttpnt.py --scenario scenario-004 --cleanup --auto-audit`
- Example builder output:
  `[+] Wrote 'scenario-005' (Chain: T1059.001, T1546.013, T1558.001) -> scenarios/scenario-005.json`
  `    Run with: python src/ttpnt.py --scenario scenario-005 --cleanup --auto-audit`
  
---

### Profiles (`ttpnt_profiles.py`)

Predefined or custom profiles group targeted TTP steps and execution parameters for repeatable testing by ID or attack phase.

- `ttpnt_profiles.py` loads profiles on demand, and `ttpnt.py` executes them through `dispatch_execution`:
  `python src/ttpnt.py --profiles`
  `python src/ttpnt.py --profiles --phase discovery`
  `python src/ttpnt.py --run-profile profile_t1555_004 --auto-audit --cleanup`
  
---

### Evasion Replay & A/B Comparison

Adversary TTP replay lets you test how resilient your Sigma detection rules are against obfuscation and alternative living-off-the-land syntax without re-executing live payloads on an endpoint or dropping new test artifacts on disk. `ttpnt_replay.py` clones a recorded audit entry, swaps in an alternate command string (`--evasion-cmd`), and runs `ttpnt_auditor.py` against a synthetic record (synthetic mode by default for evasion replays) to measure whether existing detections still trigger or leave a blind spot.

> **Note:** Replay results depend on which record `--index` points to in the target `--audit-file`—run with `--show` first to confirm the baseline test and command. Omitting `--audit-file` selects the latest `audit_*.json`, which can chain off a prior `*_replay_*.json` file if you run back-to-back replays without specifying the source log.

`ttpnt_replay.py` automatically searches the current working directory, project root, and `audit_logs\` for the latest `audit_*.json` file when `--audit-file` is omitted, or you can target a specific log explicitly.

Inspect a recorded command without writing a replay entry:

```
python src\ttpnt_replay.py --index 0 --show
python src\ttpnt_replay.py --audit-file "C:\dump\ttpnt\audit_logs\audit_20261124_210003.json" --index 0 --show
```

Replay a recorded audit entry with an alternative command via `ttpnt_replay.py --evasion-cmd` (omitting `--audit-file` automatically picks the latest `audit_*.json`):

```
python src\ttpnt_replay.py --index 0 --evasion-cmd "cmd.exe /c vssadmin.exe list s^h^a^d^o^w^s"
python src\ttpnt_replay.py --index 0 --evasion-cmd "powershell.exe -c Get-CimInstance -ClassName Win32_ShadowCopy"
```

Or specify `--audit-file` explicitly:

```
python src\ttpnt_replay.py --audit-file "audit_logs\audit_20261124_210003.json" --index 0 --evasion-cmd "cmd.exe /c vssadmin.exe list s^h^a^d^o^w^s"

python src\ttpnt_replay.py --audit-file "audit_logs\audit_20261124_210003.json" --index 0 --evasion-cmd "powershell.exe -c Get-CimInstance -ClassName Win32_ShadowCopy"
```

A baseline run matching a rule (e.g., `vssadmin.exe list shadows` at `100.0%` coverage) can be compared directly against a replayed evasion command that bypasses matching rules (`0.0%` coverage, `Evasions: 1`), generating a new replay audit log, dashboard update, and Markdown report.

---

## Command-Line Usage & Workflows

### Standalone Auditing & Report Cleanup

- **Audit an existing log against Sigma rules:**
  ```powershell
  python src/ttpnt_auditor.py --audit audit_logs/chain_20261020_215940.json --rules config/sigma_rules --sanity-check
  ```
- **Purge old audit reports (dry run):**
  ```powershell
  python src/ttpnt.py --purge-audits --keep 2 --dry-run
  python src/ttpnt.py --purge-audits --keep 20 --dry-run
  ```
  *(Defaults to keeping the 30 most recent runs when `--keep` is omitted.)*

---

### Web Dashboard

The coverage and gap analysis dashboard lives at `http://localhost/dashboard/index.html` and reads audit history from `config/dashboard_history.json`.

#### Running Locally

Because `dashboard/index.html` fetches `../config/dashboard_history.json`, start the HTTP server from the repository root rather than inside `dashboard/`:

`python -m http.server`

---

### CI/CD & Git Workflow (On-Prem / Local Lab)

Currently designed for **on-prem lab or local host-to-host workflows**.

### Path Note

Use `/c/ttpnt` as the repository root.

If extracting a `.zip` archive creates nested folders (such as `/c/ttpnt/ttpnt/ttpnt`), move or `cd` into the directory containing `src/` and `config/` before running these commands.

**Runner / pipeline checks (if wired into CI):**
   - Provision Windows runner/VM prerequisites (`win32`, Python 3.6+, `PyYAML`, Sysmon running, and required host tools).

---

### 1. Navigate to Repository, Initialize Git, and Push to Bare Remote

**Shell: Bash**

```bash
cd /c/ttpnt

git config --global user.name "hyp3rlinx"
git config --global user.email "gg@malvuln.com"

mkdir -p /c/git-remotes/ttpnt.git
git init --bare /c/git-remotes/ttpnt.git

cat << 'EOF' > .gitignore
__pycache__/
*.pyc
EOF

git init -b main
git remote add origin /c/git-remotes/ttpnt.git
git add .
git commit -m "Initial commit"
git push -u origin main
```

**Verification:**

- `pwd` prints `/c/ttpnt`.
- `git log -n 1` shows the initial commit on `main`.
- `git status` reports:

```
Your branch is up to date with 'origin/main'.
```

---

### 2. Enable the Pre-Push Hook and Verify Python

Create or edit `.git/hooks/pre-push`:

**Shell: Bash**

```bash
cat << 'EOF' > .git/hooks/pre-push
#!/bin/sh
echo "================================================================="
echo " [PRIVATE CI] Intercepted git push -- Running Delta Gate..."
echo "================================================================="

export PYTHONIOENCODING=utf-8

python -u src/ttpnt_cicd_gate.py --hook --mode native --min-coverage 50.0
exit_code=$?

if [ $exit_code -eq 0 ]; then
    echo "[+] [PRIVATE CI] Gate PASSED. Push authorized."
    exit 0
else
    echo "[-] [PRIVATE CI] Gate FAILED: Coverage threshold not met or error encountered. Push blocked."
    exit 1
fi
```

Make the hook executable and verify Python:

**Shell: Bash**

```bash
cd /c/ttpnt

chmod +x .git/hooks/pre-push
ls -la .git/hooks/pre-push
which python
```

**Verification:**

- `ls -la .git/hooks/pre-push` shows `-rwxr-xr-x`.
- `which python` outputs the active Python binary path.

The hook intercepts `git push`, runs the Delta Gate, and only authorizes the push if the gate exits successfully.

---

### 3. Troubleshoot Manual `--hook` Runs (`sys.stdin.read()` Hang)

Running `ttpnt_cicd_gate.py --hook` directly in a terminal without piped stdin can block on `sys.stdin.read()` while waiting for EOF.

Press **Ctrl+D** to send EOF, or use the following approach to prevent the script from waiting for terminal input.

#### Troubleshooting Commands

**Shell: Bash**

```bash
cd /c/ttpnt

# 1. Check for any lingering Python or Git processes after pressing Ctrl+C
ps aux | grep -iE "python|git"

# 2. Check repository diff and inspect get_pushed_rules()
git diff
grep -n -A 45 "def get_pushed_rules" src/ttpnt_cicd_gate.py

# 3. Test --hook with closed stdin so it does not wait for EOF
PYTHONIOENCODING=utf-8 python -u src/ttpnt_cicd_gate.py --hook --mode native --min-coverage 50.0 < /dev/null

echo "Exit code: $?"
```

**Verification:**

- `ps aux` shows no stuck processes.
- `grep` prints the `get_pushed_rules()` function.
- Running with `< /dev/null` returns immediately when there are no new or modified Sigma rules or fixtures.

**Expected output:**

```
[*] No new or modified Sigma rules detected. Passing gate instantly.
Exit code: 0
```

This confirms that the gate handles an empty delta without hanging on stdin.

---

### 4. Trigger the Pre-Push Delta Gate on a Push

The default test rule configuration:

`config/ci_fixtures/cicd_sigma_rule_t1059_test.yml`

Ships inside `config/ci_fixtures/` to validate the T1059 pre-push gate.

#### Default T1059 Test Fixture

**File:** `config/ci_fixtures/cicd_sigma_rule_t1059_test.yml`

**Format: YAML**

```yaml
title: Test Rule for T1059 Delta Gate
id: 12345678-1234-1234-1234-123456781234
status: test
description: Temporary test rule for validating local CI pre-push gate.
author: Local Engineer
references:
  - internal testing
logsource:
  product: windows
  service: powershell
detection:
  selection:
    CommandLine|contains: 'cmd.exe'
  condition: selection
falsepositives:
  - Unknown
level: low
```

#### No-Op Push vs. Fixture-Triggered Push

**No-op push**

Pushing when no tracked changes exist, or when no new or modified Sigma rules or fixtures are detected, runs the gate and produces:

```
[*] No new or modified Sigma rules detected. Passing gate instantly.
[+] [PRIVATE CI] Gate PASSED. Push authorized.
Everything up-to-date.
```

**Fixture-triggered push**

Editing a `.yml` rule or fixture under `config/ci_fixtures/`, such as `cicd_sigma_rule_t1059_test.yml`, committing it, and pushing triggers the full pipeline.

#### Trigger the Test

**Shell: Bash**

```bash
cd /c/ttpnt

git add config/ci_fixtures/
git commit -m "Test CI gate fixture"
git push origin main
git status
```

#### Verification and Expected Pipeline Behavior

1. **Git pre-push interception**

   Git executes `.git/hooks/pre-push` and detects the modified `.yml` file under `config/ci_fixtures/`.

2. **Profile mapping**

   The changed fixture is mapped to its corresponding target profile, such as `profile_t1059`.

3. **Audit validation**

   Audit validation runs against the profile rules, updates dashboard history, and generates a Markdown report under `reports/`.

4. **Native profile execution**

   Native profile execution runs and writes an audit JSON log.

5. **Automatic audit**

   The pipeline triggers `--auto-audit` and prints:

   ```
   [+] [CI-GATE PASSED] All rule profiles met standards. Exit Code 0.
   ```

6. **Push authorization**

   The pre-push hook prints:

   ```
   [+] [PRIVATE CI] Gate PASSED. Push authorized.
   ```

7. **Remote push**

   The commit is pushed to:

   ```
   /c/git-remotes/ttpnt.git
   ```

   Expected branch update:

   ```
   main -> main
   ```

8. **Post-push status check**

   Run:

   ```bash
   git status
   ```

   This confirms that the working tree remains clean and that generated artifacts in `reports/` and `audit_logs/` remain ignored by `.gitignore`.
   
---

### 5. Final Repository Structure

The expected relevant repository structure is:

```text
/c/ttpnt/
│
├── .git/
│   └── hooks/
│       └── pre-push
│
├── .gitignore
│
├── src/
│   └── ttpnt_cicd_gate.py
│
├── config/
│   ├── dashboard_history.json         # Generated (gitignored)
│   └── ci_fixtures/
│       └── cicd_sigma_rule_t1059_test.yml
│
├── audit_logs/                        # Generated audit JSON logs (gitignored)
├── dashboard/                         # Web dashboard assets (gitignored)
└── reports/                           # Generated Markdown reports (gitignored)
```

The bare remote is maintained separately:

```text
/c/git-remotes/ttpnt.git/
```

A local Git repository with a bare remote and an executable pre-push hook intercepts pushes, detects changed Sigma rules and CI fixtures, executes the Delta Gate, and blocks pushes when validation fails.

---

## Credits & Acknowledgements
- Built on the MITRE ATT&CK® framework taxonomy.
- Thanks to the broader security community and open threat catalog maintainers (including Red Canary's Atomic Red Team™ project) for aggregating execution syntaxes from across the industry.

---

## Disclaimer

This software and any associated scripts, rules, sample commands, or reports are provided for authorized security testing, detection engineering, defensive validation, purple teaming, security research, and educational purposes only.

You are solely responsible for obtaining explicit, lawful authorization from the system or network owner before running any commands or testing in any environment. The author and contributors assume no liability for misuse, unauthorized access, service disruption, data loss, legal violations, or direct, indirect, incidental, or consequential damages arising from the use or inability to use this software.

Provided "AS IS" without warranty of any kind, express or implied, including merchantability, fitness for a particular purpose, or non-infringement. Coverage results, rule matches, and evasion test outputs reflect point-in-time test conditions in a given test environment, which can change over time, and do not guarantee detection or prevention in production.

By continuing to use TTPnt, you accept full responsibility. The author is not liable for misuse, damage, or legal violations whatsoever.

### CLI Usage & Options (`ttpnt.py -h`)
Command-line reference showing available flags for TTP emulation, Sysmon telemetry verification, Sigma validation, and reporting.
<br><br>
<img width="783" height="792" alt="TTPnt_2" src="https://github.com/user-attachments/assets/f3881109-3a6f-4019-b76c-16a584b88ca1" /> 
<br><br>
### Single Technique Execution (`--ttp`)
Execute a specific MITRE ATT&CK technique by ID and validate generated Sysmon telemetry against mapped Sigma detection rules.
<br><br>
<img width="776" height="330" alt="TTPnt_1" src="https://github.com/user-attachments/assets/42352843-d2c4-4bd5-ad78-a3ab8c7ba6ea" />
<br><br>
### Web Dashboard & Detection Coverage UI
Interactive dashboard for tracking TTPnt detection coverage across MITRE ATT&CK techniques, Sigma rule validation, and historical audit runs.
<br><br>
<img width="1430" height="715" alt="TTPNT_3" src="https://github.com/user-attachments/assets/e3ccc840-a0cd-485b-bd74-dfe5e2844bea" />
<br><br>
### Local CI/CD Detection Gate Pipeline
Automated `git push` gate that detects modified Sigma rules, replays the mapped technique profile, verifies Sysmon telemetry, and enforces minimum detection coverage thresholds before authorizing commits.
<br>
<img width="840" height="856" alt="TTPnt_4" src="https://github.com/user-attachments/assets/f3c10782-da6d-4170-8a69-11b3f6ecf784" />
<img width="845" height="195" alt="TTPnt_4 1" src="https://github.com/user-attachments/assets/a380b938-ec10-4338-b056-78d91635db4d" />
<br><br>
### Interactive TTP Browser
Browse and filter Windows MITRE ATT&CK techniques.
<br><br>
<img width="954" height="513" alt="TTPnt_5" src="https://github.com/user-attachments/assets/093bcde2-31f1-4aad-b7fa-be4dec35dbcd" />
<br><br>
### Available Emulation Profiles (`--profiles`)
List pre-built emulation profiles that group related MITRE ATT&CK techniques for multi-step testing and detection coverage validation.
<br><br>
<img width="1173" height="678" alt="TTPnt_6" src="https://github.com/user-attachments/assets/bb2e92e9-7c58-4177-b1e7-25fc2a4eb97b" />
<br><br>
### Evasion CMD Rule Bypass Testing (`ttpnt_replay.py`) (`--evasion-cmd`)
Verifies whether command-line obfuscation or evasion variants bypass existing rule conditions and highlights detection blind spots.
<br><br>
<img width="1232" height="700" alt="TTPnt_7" src="https://github.com/user-attachments/assets/13e25d3d-5ed5-485d-a9a8-7aa83c5efa27" />
<br><br>
### 3-Way Sanity Check (`ttpnt_auditor.py`) --sanity-check flag
Prints a per-record 3-way lineage check comparing raw TTPnt command, executed payload, and matched Sigma rule/conditions.
<br><br>
<img width="1206" height="615" alt="TTPnt_8" src="https://github.com/user-attachments/assets/36981248-3c1f-465e-a142-1c79e46667a1" />

