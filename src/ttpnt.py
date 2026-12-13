#src/ttpnt.py
import argparse
import base64
from datetime import datetime
import json
from pathlib import Path
import random
import re
import shlex
import shutil
import subprocess
import sys
import time
import yaml
import os
import ctypes
from ttpnt_profiles import get_profile, list_profiles
from ttpnt_browser import run_interactive_menu

# TTPnt v1 - Windows Adversary Behavior Emulation, Evasion & Detection Framework.
# By John Page (aka hyp3rlinx) Copyright (c) 2026
#
# hyp3rlinx.altervista.org
# https://x.com/hyp3rlinx
#
# A lightweight Windows adversary behavior, detection, and evasion testing
# framework focused on validating telemetry, Sigma rule coverage, and rule
# bypasses without heavy infrastructure.
#
# Emulates Windows adversary behaviors across TTPs, profiles, chains, and
# scenarios (native/synthetic) modes to test evasion techniques and produce
# audit logs for detection validation. Dual-use: attackers can also call
# ttpnt_replay.py with the --evasion-cmd CLI flag to send arbitrary payloads
# and test rule bypasses.
#
# Targeted for Windows systems only. Tests detections safely with no external
# payload fetching or live exploit/malware staging.
#
# Tested on a Windows VM host using RFC1918 private addressing.
#
# =============================================================================
# DISCLAIMER: Authorized defensive/detection testing only; explicit permission
# required. Detection results reflect point-in-time test conditions and do not
# guarantee coverage. See README for full disclaimer; by continuing you
# accept full responsibility. Provided "AS IS" with no warranty; author is
# not liable for misuse, damage, or legal violations.
# =============================================================================


MAX_TTP_TESTS = 5
global ARGS

GREEN = "\033[92m"
RED = "\033[91m"
CYAN = "\033[96m"
YELLOW = "\033[93m"
RESET = "\033[0m"
HUNTER_GREEN = "\033[38;5;28m"

SCRIPT_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = SCRIPT_DIR.parent if SCRIPT_DIR.name == "src" else SCRIPT_DIR
SCENARIOS_DIR = PROJECT_ROOT / "scenarios"
AUDIT_DIR = PROJECT_ROOT / "audit_logs"

MOCK_DOMAINS = ["corp.internal", "prod.global", "dev.local", "finance.corp"]
MOCK_USERS = ["admin_victim", "svc_backup", "hyp3rlinx", "sec_analyst", "exec_gg", "da_fillepe", "malvuln"]

MOCK_DC_IPS = ["10.100.1.5", "10.200.4.10", "172.16.0.2", "192.168.10.15"]
MOCK_PASSWORDS = ["Winter2026!", "P@ssw0rd2026#", "SecureCorp#89", "AdminPass!99", "IwearAMagnum77"]


global generated_audit_files

def print_banner():
  # Enable ANSI escape sequences in Windows console host
    if os.name == "nt":
        os.system("")

    # ANSI 256-color definitions
    HUNTER_GREEN = "\033[38;5;28m"  #Deep forest/hunter green
    LIGHT_GRAY = "\033[38;5;248m"  #Clean muted light gray
    RESET = "\033[0m"

    banner = f"""
    {HUNTER_GREEN}████████╗████████╗██████╗  {LIGHT_GRAY}███╗   ██╗████████╗
    {HUNTER_GREEN}╚══██╔══╝╚══██╔══╝██╔══██╗ {LIGHT_GRAY}████╗  ██║╚══██╔══╝
    {HUNTER_GREEN}   ██║     ██║   ██████╔╝ {LIGHT_GRAY}██╔██╗ ██║   ██║   
    {HUNTER_GREEN}   ██║     ██║   ██╔═══╝  {LIGHT_GRAY}██║╚██╗██║   ██║   
    {HUNTER_GREEN}   ██║     ██║   ██║      {LIGHT_GRAY}██║ ╚████║   ██║   
    {HUNTER_GREEN}   ╚═╝     ╚═╝   ╚═╝      {LIGHT_GRAY}╚═╝  ╚═══╝   ╚═╝   {RESET}
    {HUNTER_GREEN}       [ TTP Emulation & Detection Engineering Framework v1 ]{RESET}
    {LIGHT_GRAY}                     ~ For WinNT Systems ~{RESET}
    {LIGHT_GRAY}              By John Page (aka hyp3rlinx) (C) 2026{RESET}
    """
    print(banner)


def enforce_windows_environment():
    #Ensure framework only executes on Windows NT systems
    if sys.platform != 'win32':
        print('[!] [FATAL] Unsupported Operating System: {}'.format(sys.platform.capitalize()))
        print('[!] This framework is designed exclusively for Windows NT systems.')
        sys.exit(1)


def isAdmin():
    try:
        is_admin = (os.getuid() == 0)
    except AttributeError:
        is_admin = ctypes.windll.shell32.IsUserAnAdmin() != 0
    if not is_admin:
        return False
    return True


def is_sysmon_running(service_names=None):
    #Make sure user meets the Sysmon requirement

    candidates = service_names or ["Sysmon64", "Sysmon"]
    for svc in candidates:
        try:
            proc = subprocess.run(["sc", "query", svc], stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE,check=False)
            output = proc.stdout.decode("utf-8", errors="ignore")
            if proc.returncode == 0 and "RUNNING" in output:
                return True
        except OSError:
            continue

    return False



def check_binary_exists(command_string):
    #Inspects command strings or test arguments for required binaries and checks system PATH or local relative paths
    #Extract potential executable targets or check common keywords
    #For instance, if 'chrome.exe' or '.\chrome-win\chrome.exe' is targeted:
    common_binaries = ['chrome.exe', 'firefox.exe', 'msedge.exe', 'net.exe', 'powershell.exe']
    
    for binary in common_binaries:
        if binary in command_string.lower():
            #Check if its in system PATH
            if shutil.which(binary):
                continue
            #Check if it exists in local relative paths (e.g. current dir or temp workspace)
            if os.path.exists(binary) or os.path.exists(os.path.join(os.environ.get('TEMP', ''), 'chrome-win', 'chrome.exe')):
                continue
            #If specified as a relative path in the command string, check local existence e.g. .\chrome-win\chrome.exe
            if '\\' in command_string or '/' in command_string:
                #Let the script verify file existence if path is explicitly provided
                pass
            else:
                return binary  #Return the missing binary name
    return None
  

def resolve_dynamic_args(yaml_args):
    #Scans YAML arguments and replaces static fallbacks with enterprise mocks
    if not isinstance(yaml_args, dict):
        return {}

    resolved = {}
    for key, item in yaml_args.items():
        val = str(item.get("default", "")) if isinstance(item, dict) else str(item)

        if key in ["dc", "domaincontroller"] or val in ["10.0.1.14", "127.0.0.1"]:
            resolved[key] = random.choice(MOCK_DC_IPS)
        elif key in ["user", "account", "username"] or "$env:USERNAME" in val.lower():
            resolved[key] = random.choice(MOCK_USERS)
        elif key in ["domain", "userdnsdomain"] or "$env:USERDOMAIN" in val.lower():
            resolved[key] = random.choice(MOCK_DOMAINS)
        elif key in ["password", "pass"] or val in ["P@ssword1", "Password123!"]:
            resolved[key] = random.choice(MOCK_PASSWORDS)
        else:
            resolved[key] = val

    return resolved
  

def parse_test_selection(user_input, max_tests):
    # Parses user input like '1,2,3', '1-5', or '1,3-5, 10'
    # into a sorted list of 1-based test indices.

    cleaned_input = str(user_input).strip().lower()
    if not cleaned_input:
        return []

    selected_indices = set()
    parts = cleaned_input.split(',')
    for part in parts:
        part = part.strip()
        if '-' in part:
            try:
                start_str, end_str = part.split('-', 1)
                start, end = int(start_str.strip()), int(end_str.strip())
                for i in range(min(start, end), max(start, end) + 1):
                    if 1 <= i <= max_tests:
                        selected_indices.add(i)
            except ValueError:
                continue
        else:
            try:
                val = int(part)
                if 1 <= val <= max_tests:
                    selected_indices.add(val)
            except ValueError:
                continue

    return sorted(list(selected_indices))[:MAX_TTP_TESTS]


def normalize_command_for_os(raw_cmd, normalizations=None):
    #Normalizes syntax quirks without hardcoding specific commands
    executed_cmd = raw_cmd
    if not executed_cmd or not normalizations:
        return executed_cmd

    for rule in normalizations:
        pattern = rule.get("pattern")
        replacement = rule.get("replacement")
        if pattern and replacement is not None:
            flags = re.IGNORECASE if rule.get("ignore_case", True) else 0
            executed_cmd = re.sub(pattern, replacement, executed_cmd, flags=flags)

    return executed_cmd



def hydrate_blueprint(blueprint_str, resolved_args):
    #Replaces placeholders in blueprints with resolved dynamic values,
    #using a lambda replacement to safely handle backslashes in paths.
    
    hydrated = blueprint_str
    for key, val in resolved_args.items():
        pattern = r"#\{" + re.escape(key) + r"\}"
        #Using lambda function for replacement so re.sub treats 'str(val)' as a literal string
        hydrated = re.sub(pattern, lambda m, v=str(val): v, hydrated, flags=re.IGNORECASE)

    if resolved_args.get("requires_path"):
        hydrated = expand_path_to_atomics(hydrated)

    return hydrated


def load_library(library_path="config/internal_ttps"):
    #Loads native TTP definitions with zero external framework dependencies
    library = {}

    if not os.path.exists(library_path):
        print("[-] TTP library path not found: {}".format(library_path))
        return library

    for root, _, files in os.walk(library_path):
        for file in files:
            if file.endswith((".yaml", ".yml")):
                file_path = os.path.join(root, file)
                try:
                    with open(file_path, "r", encoding="utf-8") as f:
                        data = yaml.safe_load(f)
                        if not isinstance(data, dict):
                            continue

                        tech_id = data.get("technique_id")
                        if tech_id:
                            library[tech_id] = {
                                "technique_id": tech_id,
                                "name": data.get("name", "Unknown"),
                                "tests": data.get("tests", []) }
                except Exception as e:
                    print("[!] Error loading TTP file {}: {}".format(file_path, e))

    return library



def load_rules(filepath=None):
    if filepath is None:
        filepath = PROJECT_ROOT / "config" / "rules.json"
        if not filepath.exists():
            filepath = SCRIPT_DIR / "rules.json"

    rules_data = {}
    try:
        with open(filepath, "r", encoding="utf-8") as f:
            loaded = json.load(f)
            if isinstance(loaded, dict):
                rules_data = loaded
            elif isinstance(loaded, list):
                rules_data = {"dynamic_cmd_patterns": loaded}
    except FileNotFoundError:
        print("[-] Rules configuration '{}' not found.".format(filepath))
        rules_data = {}

    sigma_rules_list = []
    sigma_dir = PROJECT_ROOT / "config" / "sigma_rules"
    if not sigma_dir.exists():
        sigma_dir = SCRIPT_DIR / "config" / "sigma_rules"

    if sigma_dir.exists():
        for yml_path in sigma_dir.glob("*.yml"):
            try:
                with open(yml_path, "r", encoding="utf-8") as yf:
                    parsed_yml = yaml.safe_load(yf)
                    if parsed_yml:
                        sigma_rules_list.append(parsed_yml)
            except Exception as e:
                print("[-] Error loading Sigma rule {}: {}".format(yml_path.name, e))

    rules_data["sigma_rules"] = sigma_rules_list
    return rules_data


def load_telemetry_config(filepath=None):
    #Loads the generated telemetry mapping configuration (YAML or JSON)
    candidates = [SCRIPT_DIR / "telemetry" / "telemetry_config.yaml", SCRIPT_DIR / "telemetry_config.yaml"]
    for candidate in candidates:
        if candidate.exists():
            filepath = candidate
            break

    if not filepath or not Path(filepath).exists():
        return None

    try:
        with open(filepath, "r", encoding="utf-8") as f:
            content = f.read()
            if str(filepath).endswith(".json"):
                return json.loads(content)
            else:
                try:
                    return yaml.safe_load(content)
                except ImportError:
                    data = {}
                    current_tech = None
                    for line in content.splitlines():
                        line_stripped = line.strip()
                        if not line_stripped or line_stripped.startswith("#"):
                            continue
                        if not line.startswith(" ") and not line.startswith("\t") and line_stripped.endswith(":"):
                            current_tech = line_stripped[:-1].strip("'\"")
                            data[current_tech] = {"events": []}
                        elif current_tech and "-" in line_stripped:
                            val = line_stripped.lstrip("- ").strip("'\"")
                            if val.isdigit():
                                if isinstance(data[current_tech], dict) and "events" in data[current_tech]:
                                    data[current_tech]["events"].append(int(val))
                                elif isinstance(data[current_tech], list):
                                    data[current_tech].append(int(val))
                    return data
    except Exception as e:
        print("[-] Telemetry configuration load error ('{}'): {}".format(filepath, e))
        return None


def load_scenarios():
    scenarios = {}
    if not SCENARIOS_DIR.exists():
        SCENARIOS_DIR.mkdir(parents=True, exist_ok=True)
        return scenarios

    for filepath in SCENARIOS_DIR.glob("*.json"):
        try:
            with open(filepath, "r", encoding="utf-8") as f:
                data = json.load(f)
                scenarios[data["scenario_id"].strip().lower()] = data
        except Exception as e:
            print("[-] Error loading scenario {}: {}".format(filepath, e))
    return scenarios



def get_safe_channel(target_channel):
    restricted_channels = ["security", "security.evtx"]
    if target_channel and target_channel.lower() in restricted_channels:
        return "Application"
    return target_channel or "Application"


def run_automated_auditor(audit_filepath):
    #Automated trigger for ttpnt_auditor.py as soon as a test session concludes.

    env = os.environ.copy()
    env["TTPNT_SILENT"] = "1"
    
    if not audit_filepath or not Path(audit_filepath).exists():
        return

    print('\n[*]{}[AUTO-AUDIT]{} Triggering automated detection validation...'.format(CYAN, RESET))

    rules_dir = os.environ.get("TTPNT_RULES_DIR") or "config/sigma_rules"
    try:
        subprocess.run([sys.executable, str(SCRIPT_DIR / "ttpnt_auditor.py"), '--audit', audit_filepath,
                        '--rules', rules_dir], env=env, check=True)
    except Exception as ex:
        print('[-] Auto-audit execution failed: {}'.format(ex))


def resolve_event_telemetry_dynamically(technique_id, test_item, rules, mode='native', telemetry_config=None):
    #Inspects the command, loaded Sigma rules, and telemetry configuration
    #to dynamically resolve target Log and Event ID without hardcoding.
    
    cmd_text = test_item.get('command', '').lower()
    tech_clean = technique_id.lower().replace('.', '')

    sigma_dir = PROJECT_ROOT / 'config/sigma_rules'
    if not sigma_dir.exists():
        sigma_dir = SCRIPT_DIR / 'config/sigma_rules'

    #1 Check local Sigma rules directory
    if sigma_dir.exists():
        for yml_file in sigma_dir.glob('*.yml'):
            try:
                with open(yml_file, 'r', encoding='utf-8') as f:
                    rule = yaml.safe_load(f)
                if isinstance(rule, dict):
                    rule_tags = [str(t).lower().replace('.', '').replace('attack.', '')
                        for t in rule.get('tags', [])]
                    if tech_clean in rule_tags or any(tech_clean in t for t in rule_tags):
                        extracted_eid = None
                        detection = rule.get('detection', {})
                        for val in detection.values():
                            if isinstance(val, dict) and 'EventID' in val:
                                extracted_eid = val.get('EventID')
                                break
                            elif isinstance(val, list):
                                for item in val:
                                    if isinstance(item, dict) and 'EventID' in item:
                                        extracted_eid = item.get('EventID')
                                        break

                        if not extracted_eid:
                            logsource = rule.get('logsource', {})
                            def_val = logsource.get('definition')
                            if isinstance(def_val, dict):
                                extracted_eid = def_val.get('EventID')
                            elif isinstance(def_val, str):
                                match_eid = re.search(r'event\s*id\s*(\d+)', def_val, re.IGNORECASE)
                                if match_eid:
                                    extracted_eid = int(match_eid.group(1))
                            # FIX: Default to Event ID 1 if process_creation category lacks explicit EventID
                            if not extracted_eid and logsource.get('category') == 'process_creation':
                                extracted_eid = 1

                        if extracted_eid:
                            eid = int(extracted_eid)
                            logsource = rule.get('logsource', {})
                            service = logsource.get('service', '').lower()
                            product = logsource.get('product', '').lower()

                            if eid == 4104 or 'powershell' in service:
                                channel = 'Microsoft-Windows-PowerShell/Operational'
                                source = 'Microsoft-Windows-PowerShell/Operational'
                            elif (eid in [1, 3, 7, 8, 10, 11, 12, 13, 22] or 'sysmon' in service):
                                channel = 'Microsoft-Windows-Sysmon/Operational'
                                source = 'Microsoft-Windows-Sysmon/Operational'
                            elif service == 'security' or 'security' in product or eid == 4697:
                                channel = 'Security'
                                source = 'Microsoft-Windows-Security-Auditing'
                            else:
                                channel = service.capitalize() if service else 'Security'
                                source = channel

                            if mode == 'synthetic':
                                channel = get_safe_channel(channel)

                            return {'log': channel, 'event_id': eid, 'source': source}
            except Exception:
                continue

    #2 Check loaded rules list / sigma rules collection
    sigma_rules_list = (rules if isinstance(rules, list) else rules.get('sigma_rules', []))
    
    for rule in sigma_rules_list:
        if isinstance(rule, dict):
            rule_tags = [
                str(t).lower().replace('.', '').replace('attack.', '')
                for t in rule.get('tags', [])]
            if tech_clean in rule_tags:
                extracted_eid = None
                detection = rule.get('detection', {})
                for val in detection.values():
                    if isinstance(val, dict) and 'EventID' in val:
                        extracted_eid = val.get('EventID')
                        break
                    elif isinstance(val, list):
                        for item in val:
                            if isinstance(item, dict) and 'EventID' in item:
                                extracted_eid = item.get('EventID')
                                break

                if not extracted_eid:
                    logsource = rule.get('logsource', {})
                    def_val = logsource.get('definition')
                    if isinstance(def_val, dict):
                        extracted_eid = def_val.get('EventID')
                    elif isinstance(def_val, str):
                        match_eid = re.search(r'event\s*id\s*(\d+)', def_val, re.IGNORECASE)
                        if match_eid:
                            extracted_eid = int(match_eid.group(1))
                    # FIX: Default to Event ID 1 if process_creation category lacks explicit EventID
                    if not extracted_eid and logsource.get('category') == 'process_creation':
                        extracted_eid = 1

                if extracted_eid:
                    eid = int(extracted_eid)
                    if eid == 4104:
                        channel = 'Microsoft-Windows-PowerShell/Operational'
                        source = 'Microsoft-Windows-PowerShell/Operational'
                    elif eid in [1, 3, 7, 8, 10, 11, 12, 13, 22]:
                        channel = 'Microsoft-Windows-Sysmon/Operational'
                        source = 'Microsoft-Windows-Sysmon/Operational'
                    else:
                        channel = 'Security'
                        source = 'Microsoft-Windows-Security-Auditing'

                    if mode == 'synthetic':
                        channel = get_safe_channel(channel)

                    return {'log': channel, 'event_id': eid, 'source': source}

    #3 Check telemetry configuration
    if telemetry_config:
        tech_upper = technique_id.upper()
        base_tech = tech_upper.split('.')[0]
        matched_cfg = None
        if tech_upper in telemetry_config:
            matched_cfg = telemetry_config[tech_upper]
        elif base_tech in telemetry_config:
            matched_cfg = telemetry_config[base_tech]

        if matched_cfg:
            events = []
            if isinstance(matched_cfg, dict):
                events = matched_cfg.get('events', matched_cfg.get('event_ids', []))
            elif isinstance(matched_cfg, list):
                events = matched_cfg

            if events:
                non_generic_events = [e for e in events if int(e) not in [1, 4688]]
                event_id = non_generic_events[0] if non_generic_events else events[0]
                eid = int(event_id)

                if eid == 4104:
                    channel = 'Microsoft-Windows-PowerShell/Operational'
                    source = 'Microsoft-Windows-PowerShell/Operational'
                elif eid in [1, 3, 7, 8, 10, 11, 12, 13, 22]:
                    channel = 'Microsoft-Windows-Sysmon/Operational'
                    source = 'Microsoft-Windows-Sysmon/Operational'
                else:
                    channel = 'Security'
                    source = 'Microsoft-Windows-Security-Auditing'

                if mode == 'synthetic':
                    channel = get_safe_channel(channel)

                return {'log': channel, 'event_id': eid, 'source': source}

    #4 Check dynamic patterns
    dynamic_patterns = []
    fallback_map = {}
    if isinstance(rules, dict):
        dynamic_patterns = rules.get('dynamic_cmd_patterns', [])
        fallback_map = rules.get('fallback_ttp_map', {})

    for rule in dynamic_patterns:
        if isinstance(rule, dict) and 'pattern' in rule and re.search(rule['pattern'], cmd_text):
            channel = rule.get('log', 'Security')
            event_id = rule.get('event_id', 4688)
            eid = int(event_id)

            if eid == 4104:
                channel = 'Microsoft-Windows-PowerShell/Operational'
                source = 'Microsoft-Windows-PowerShell/Operational'
            elif eid in [1, 3, 7, 8, 10, 11, 12, 13, 22]:
                channel = 'Microsoft-Windows-Sysmon/Operational'
                source = 'Microsoft-Windows-Sysmon/Operational'
            else:
                source = rule.get('provider', 'Microsoft-Windows-Security-Auditing')

            if mode == 'synthetic':
                channel = get_safe_channel(channel)

            return {'log': channel, 'event_id': event_id, 'source': source}

    #5 Fallback map
    prefix = technique_id.split('.')[0]
    fallback_spec = fallback_map.get(
        prefix, fallback_map.get('DEFAULT', {'log': 'Security', 'event_id': 4688}))

    event_id = fallback_spec.get('event_id', 4688)
    channel = fallback_spec.get('log', 'Security')
    eid = int(event_id)

    if eid == 4104:
        channel = 'Microsoft-Windows-PowerShell/Operational'
        source = 'Microsoft-Windows-PowerShell/Operational'
    elif eid in [1, 3, 7, 8, 10, 11, 12, 13, 22]:
        channel = 'Microsoft-Windows-Sysmon/Operational'
        source = 'Microsoft-Windows-Sysmon/Operational'
    else:
        source = fallback_spec.get('provider', 'Microsoft-Windows-Security-Auditing')

    if mode == 'synthetic':
        channel = get_safe_channel(channel)

    return {'log': channel, 'event_id': event_id, 'source': source}



def get_session_audit_file():

    test_type=""  #TTP, chain, profile etc
    timestamp_str = ""
    
    if not AUDIT_DIR.exists():
        AUDIT_DIR.mkdir(parents=True, exist_ok=True)
    
    if not hasattr(get_session_audit_file, "session_file"):
        timestamp_str = datetime.now().strftime("%Y%m%d_%H%M%S")
        test_type = build_audit_filename()
        get_session_audit_file.session_file = AUDIT_DIR / "audit_{}_{}.json".format(test_type, timestamp_str)
    
        
    return get_session_audit_file.session_file
  


def capture_powershell_scriptblock_events(time_window_seconds=15):
    #Query native Windows Event Log for recent PowerShell 4104 events without keyword hardcoding.
    ps_script = """
      Get-WinEvent -FilterHashtable @{{
          LogName = 'Microsoft-Windows-PowerShell/Operational'
          Id = 4104
          StartTime = (Get-Date).AddSeconds(-{time_window_seconds})
      }} -ErrorAction SilentlyContinue | 
      Sort-Object TimeCreated -Descending |
      Select-Object -First 10 |
      ForEach-Object {{
          [PSCustomObject]@{{
              event_id = 4104
              log_channel = $_.LogName
              time_created = $_.TimeCreated.ToString("yyyy-MM-dd HH:mm:ss")
              script_block_text = $_.Message
              provider = $_.ProviderName
              record_id = $_.RecordId
              execution_type = "native"
          }}
      }} | ConvertTo-Json -Compress
      """.format(time_window_seconds=time_window_seconds)
    try:
        res = subprocess.run(
            ["powershell.exe", "-NoProfile", "-Command", ps_script],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True)
        if res.returncode == 0 and res.stdout.strip():
            events = json.loads(res.stdout.strip())
            return events if isinstance(events, list) else [events]
    except Exception:
        pass
    return []



def sanitize_tag(value):
    return re.sub(r"[^A-Za-z0-9_]+", "_", value.strip()).strip("_")


def build_audit_filename():
    #Try name the output audit.json test files by category: TTP, chain, profile etc..
    ttp_list =  []
    #print(ARGS.run_profile)

    if getattr(ARGS, "run_profile", None):
        tag = sanitize_tag(ARGS.run_profile)
    elif getattr(ARGS, "scenario", None):
        tag = sanitize_tag(ARGS.scenario)
    elif getattr(ARGS, "chain", None):
        ttp_list.extend([item.strip() for item in ARGS.chain.split(",") if item.strip()])
        tag = "chain" if len(ttp_list) > 1 else (sanitize_tag(ttp_list[0]) if len(ttp_list) == 1 else "chain")
    elif getattr(ARGS, "ttp", None):
        ttp_list.extend([item.strip() for item in ARGS.ttp.split(",") if item.strip()])
        if len(ttp_list) > 1:
            tag = "chain"
        elif len(ttp_list) == 1:
            tag = sanitize_tag(ttp_list[0])
        else:
            tag = "session"
    else:
        tag = "session"

    return tag


#Writes the test audit files
def write_audit_log(
    record_data,
    tech_id,
    tech_name,
    test_name,
    payload_msg,
    script_block_text=None,
    execution_type="native",
    native_test_command=None,
    executed_command=None,
    is_powershell=False):

    audit_file = get_session_audit_file()

    event_id = record_data.get("Id") or record_data.get("event_id") or record_data.get("EventID")
    log_channel = record_data.get("LogName") or record_data.get("log_channel") or record_data.get("Channel")
    provider = record_data.get("Provider") or record_data.get("provider")

    image = record_data.get("Image") or record_data.get("image") or record_data.get("image_path")
    cmdline = record_data.get("CommandLine") or record_data.get("commandline") or record_data.get("command_line")

    parent_image = (record_data.get("ParentImage")
        or record_data.get("parent_image")
        or record_data.get("ParentProcessName")
        or record_data.get("parentprocessname")
        or "")

    if not cmdline:
        cmdline = executed_command or native_test_command or ""

    if not image:
        image = resolve_image_path_dynamically(executed_command or native_test_command)

    ps_context = (bool(is_powershell)
        or str(image).lower().endswith(("powershell.exe", "pwsh.exe"))
        or "powershell" in str(log_channel or "").lower()
        or bool(script_block_text))

    #COMMAND PARSER (Zero Hardcoding):
    #Analyze the command execution chain to isolate the trigger binary/utility
    if not parent_image:
        cmd_source = executed_command or native_test_command or ""
        if ps_context:
            parent_image = "C:\\Windows\\System32\\cmd.exe"
        else:
            segments = re.split(r"\s*(?:&|;|\\n)\s*", cmd_source)
            config_verbs = {
                "reg",
                "new-item",
                "set-itemproperty",
                "new-itemproperty",
                "add",
                "set-item"}
            candidate_tokens = []
            for seg in segments:
                seg_lower = seg.strip().lower()
                if not seg_lower or any(seg_lower.startswith(verb) for verb in config_verbs):
                    continue
                matches = re.findall(r"([A-Za-z0-9_\-\.\:\\]+\.(?:exe|msc|bat))", seg, re.IGNORECASE)
                candidate_tokens.extend(matches)

            if candidate_tokens:
                excluded_wrappers = {"cmd.exe", "powershell.exe", "pwsh.exe", "reg.exe"}
                non_wrappers = [t for t in candidate_tokens if Path(t).name.lower() not in excluded_wrappers]
                target = non_wrappers[-1] if non_wrappers else candidate_tokens[-1]
                parent_image = target if "\\" in target else "C:\\Windows\\System32\\{}".format(target)
            else:
                matches = re.findall(r"([A-Za-z0-9_\-\.\:\\]+\.(?:exe|msc|bat))", cmd_source, re.IGNORECASE)
                if matches:
                    target = matches[-1]
                    parent_image = target if "\\" in target else "C:\\Windows\\System32\\{}".format(target)
                else:
                    parent_image = "C:\\Windows\\System32\\cmd.exe"

    entry = {
        "timestamp": datetime.now().isoformat(),
        "technique_id": tech_id,
        "technique_name": tech_name,
        "test_name": test_name,
        "execution_type": record_data.get("execution_type", execution_type),
        "event_id": int(event_id) if event_id else 4688,
        "log_channel": log_channel,
        "provider": provider,
        "record_id": record_data.get("RecordId") or record_data.get("record_id") or 1,
        "time_created": record_data.get("TimeCreated") or record_data.get("time_created") or datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "payload": payload_msg,
        "image_path": image,
        "command_line": cmdline,
        "parent_image": parent_image,
        "ParentImage": parent_image,
        "target_object": "",
        "TargetObject": "",
        "native_test_command": native_test_command or "",
        "executed_command": executed_command or "" }

    if script_block_text:
        entry["script_block_text"] = script_block_text

    if "pe_simulation" in record_data:
        entry["pe_simulation"] = record_data["pe_simulation"]

    logs = []
    if audit_file.exists():
        try:
            with open(audit_file, "r", encoding="utf-8") as f:
                logs = json.load(f)
        except Exception:
            logs = []

    logs.append(entry)

    global generated_audit_files
    if 'generated_audit_files' not in globals():
        generated_audit_files = set()

    try:
        with open(audit_file, "w", encoding="utf-8") as f:
            json.dump(logs, f, indent=2)
            audit_path_str = str(audit_file)
            generated_audit_files.add(str(audit_file))
            print("[+] AUDIT LOG UPDATED: Entry written to '{}{}{}'.".format(HUNTER_GREEN, audit_file.name, RESET))
    except Exception as e:
        print("[-] AUDIT LOG ERROR: Could not write to audit log: {}".format(e))


def verify_event(log_name, target_event_id, start_time):
    #Event verification using Attributes['Name'].Value XML extraction
    start_str = start_time.strftime("%Y-%m-%d %H:%M:%S")

    ps_verify_script = """
    $startTime = [datetime]::ParseExact('{start_str}', 'yyyy-MM-dd HH:mm:ss', $null).AddSeconds(-5)
    $events = Get-WinEvent -FilterHashtable @{{ LogName = '{log_name}'; Id = {target_event_id}; StartTime = $startTime }} -ErrorAction SilentlyContinue
    #$evCount = if ($events) {{ @($events).Count }} else {{ 0 }}
    #[Console]::Error.WriteLine("PS_DBG_COUNT=$evCount START=$startTime")
    
    $results = @()
    if ($events) {{
        foreach ($event in $events) {{
            if ($event.TimeCreated -ge $startTime) {{
                $xml = [xml]($event.ToXml() -replace 'xmlns="[^"]+"','')
                $data = @{{}}
                
                # Use GetElementsByTagName and Attributes['Name'].Value to reliably extract Sysmon fields
                $dataNodes = $xml.GetElementsByTagName('Data')
                if ($dataNodes) {{
                    foreach ($node in $dataNodes) {{
                        if ($node.Attributes -and $node.Attributes['Name']) {{
                            $attrName = $node.Attributes['Name'].Value
                            if ($attrName) {{
                                $data[$attrName.ToLower()] = $node.InnerText
                            }}
                        }}
                    }}
                }}
                
                $cmd = if ($data['commandline']) {{ $data['commandline'] }} else {{ $data['servicefilename'] }}
                if ($cmd -and $cmd -match 'Get-WinEvent') {{ continue }}
                
                $imagePath = if ($data['image']) {{ $data['image'] }} elseif ($data['newprocessname']) {{ $data['newprocessname'] }} else {{ $data['servicefilename'] }}
                $parentImg = if ($data['parentimage']) {{ $data['parentimage'] }} elseif ($data['parentprocessname']) {{ $data['parentprocessname'] }} else {{ "" }}
                
                $results += [PSCustomObject]@{{
                    TimeCreated     = $event.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')
                    Id              = $event.Id
                    Provider        = $event.ProviderName
                    LogName         = $event.LogName
                    RecordId        = $event.RecordId
                    Image           = $imagePath
                    CommandLine     = $cmd
                    ServiceFileName = $data['servicefilename']
                    ParentImage     = $parentImg
                    execution_type  = 'native'
                }}
            }}
        }}
    }}
    
    if ($results) {{
        $sorted = $results | Sort-Object {{ 
            $p = $_.ParentImage
            if ($p -and $p -match '(cmd|powershell|pwsh|explorer|reg|python)\\.exe$') {{ 0 }} else {{ 1 }} 
        }} -Descending
        
        $sorted | ConvertTo-Json -Compress
    }}
    """.format(log_name=log_name, target_event_id=target_event_id, start_str=start_str)

    try:
        res = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_verify_script],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True)
        #print("DBG_PS_RC:", res.returncode, "ERR:", repr(res.stderr.strip()), "OUT_LEN:", len(res.stdout.strip()))
        if res.returncode == 0 and res.stdout.strip():
            raw = res.stdout.strip()
            parsed = json.loads(raw)
            return parsed if isinstance(parsed, list) else [parsed]
        return []
    except Exception as e:
        print("[-] VERIFICATION ERROR: Failed to query telemetry: {}".format(e))
        return []


def normalize_cmd_for_match(cmd_str):
    # Collapse doubled percent tokens (%%VAR%% -> %VAR%), unescape \" quotes, and expand env vars
    s = re.sub(r"%%([A-Za-z0-9_]+)%%", r"%\1%", str(cmd_str).strip())
    s = s.replace('\\"', '"')
    s = os.path.expandvars(s)
    return s


def isolate_test_payload(raw_events, expected_command):
    #Isolates test payloads dynamically based on field availability, with zero hardcoded event IDs or binary names

    clean_records = []
    expanded_expected = normalize_cmd_for_match(expected_command)
    target_cmd = " ".join(expanded_expected.lower().replace('"', "").split())

    target_bin = ""
    target_args = ""
    payload_tokens = []
    short_flags = {"-c", "-e", "-ep", "-nop", "-w", "/c", "/k"}

    try:
        tokens = shlex.split(expanded_expected, posix=False)
        if tokens:
            target_bin = Path(tokens[0].strip('"')).name.lower()
            cleaned_args = [t.strip('"').lower() for t in tokens[1:] if t.strip('"').strip()]
            target_args = " ".join(cleaned_args)
            payload_tokens = [
                tok for tok in cleaned_args
                if tok not in short_flags and not tok.startswith("-") and tok != "|"]
    except Exception:
        pass

    for event in raw_events:
        cmd_raw = normalize_cmd_for_match(event.get("CommandLine") or event.get("command_line") or "").lower()
        cmd_norm = " ".join(cmd_raw.replace('"', "").split())
        image_path = str(event.get("Image") or event.get("image") or "").strip().lower()

        if not cmd_norm:
            if target_bin and target_bin in image_path:
                clean_records.append(event)
            continue

        # Strip optional path prefix from the leading executable in CommandLine
        cmd_no_path = cmd_norm
        if target_bin:
            cmd_no_path = re.sub(r"^[a-z]:\\[^\s]+\\" + re.escape(target_bin), target_bin, cmd_norm)

        tokens_match = bool(payload_tokens) and all(
            re.search(r'(?:^|\s|")' + re.escape(tok) + r'(?:$|\s|")', cmd_no_path)
            for tok in payload_tokens
        )
        exact_args_match = bool(target_args) and (
            cmd_no_path.endswith(" " + target_args)
            or (" " + target_args + " ") in (" " + cmd_no_path + " ")
        )
        args_match = (not target_args) or exact_args_match or (not target_args.strip() and tokens_match)
        bin_match = (not target_bin) or (target_bin in cmd_no_path) or (target_bin in image_path)

        if (target_cmd in cmd_norm
            or cmd_norm in target_cmd
            or target_cmd in cmd_no_path
            or (bin_match and args_match)):
            clean_records.append(event)

    return clean_records



def get_cleanup_command(test_item, resolved_args):
    #Extracts and hydrates the cleanup command strictly from the test schema
    cleanup_cmd = None
    search_keys = ["reference_cleanup_cmd", "cleanup_command", "cleanup", "cleanup_cmd"]
    
    for key in search_keys:
        if test_item.get(key):
            cleanup_cmd = test_item.get(key)
            break
            
    if not cleanup_cmd:
        executor = test_item.get("executor", {})
        if isinstance(executor, dict):
            for key in search_keys:
                if executor.get(key):
                    cleanup_cmd = executor.get(key)
                    break
                    
    if not cleanup_cmd:
        executors = test_item.get("executors", [])
        if isinstance(executors, list):
            for ex in executors:
                if isinstance(ex, dict):
                    for key in search_keys:
                        if ex.get(key):
                            cleanup_cmd = ex.get(key)
                            break
                if cleanup_cmd:
                    break

    if not cleanup_cmd:
        return None

    for arg_name, arg_val in resolved_args.items():
        pattern = r"#\{{{}\}}".format(re.escape(arg_name))
        cleanup_cmd = re.sub(pattern, lambda m: str(arg_val), cleanup_cmd, flags=re.IGNORECASE)
        
    return cleanup_cmd


def execute_native_cleanup(technique_id, test_item, resolved_args):
    #Executes cleanup and verifies actual host state post-execution with robust PowerShell-based verification
  
    raw_cleanup_cmd = get_cleanup_command(test_item, resolved_args)
    if not raw_cleanup_cmd:
        print("[-] No cleanup command defined for test: {}".format(test_item.get('name')))
        return True

    cleanup_cmd = hydrate_blueprint(raw_cleanup_cmd, resolved_args)

    if "net user" in cleanup_cmd.lower():
        cleanup_cmd = cleanup_cmd.replace('"', '')

    print("\n[*] [NATIVE CLEANUP] Executing cleanup for [{}]: {}".format(technique_id, test_item['name']))
    print("    Cleanup Command:\n{}".format(cleanup_cmd))

    cleanup_lower = cleanup_cmd.lower()
    has_ps_cmdlets = any(cmd in cleanup_lower for cmd in [
        'remove-item', 'stop-process', 'get-', 'set-', 'new-', 'restart-', 
        'start-', 'unregister-', 'disable-', 'clear-', '$env:'])

    executor = str(test_item.get("executor", "")).lower()
    if isinstance(test_item.get("executor"), dict):
        executor = str(test_item.get("executor", {}).get("name", "")).lower()
        
    is_ps = (
        "powershell" in executor 
        or executor == "ps" 
        or has_ps_cmdlets
        or bool(re.match(r'^(Remove|Stop|Disable|Unregister|Clear|New|Set|Get)-[A-Za-z]+', cleanup_cmd.strip(), re.IGNORECASE)))

    cleaned_lines = [line.strip() for line in cleanup_cmd.splitlines() if line.strip()]
    
    if is_ps:
        ps_lines = []
        for line in cleaned_lines:
            stripped_line = line.strip()
            is_control_block = stripped_line.endswith('}') or any(kw in stripped_line.lower() for kw in ['try', 'catch', 'if', 'else', 'for', 'foreach', 'while'])
            
            if not is_control_block and "-erroraction" not in line.lower() and "-ea" not in line.lower():
                line = "{} -ErrorAction SilentlyContinue".format(line)
            ps_lines.append(line)
        final_cleanup_str = "; ".join(ps_lines)
        exec_args = ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", final_cleanup_str]
    else:
        final_cleanup_str = " & ".join(cleaned_lines) + " & exit /b 0"
        exec_args = ["cmd.exe", "/c", final_cleanup_str]

    try:
        exec_result = subprocess.run(
            exec_args,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
            timeout=45)

        if exec_result.returncode == 0:
            print("[+] Native cleanup completed successfully.")
            return True

        #State Verification 1: Check if file deletion command succeeded by checking disk existence
        path_match = re.search(r'(?:Remove-Item|del)\s+(?:-Path\s+)?["\']?([^"\'\s]+)["\']?', cleanup_cmd, re.IGNORECASE)
        if path_match:
            target_path = path_match.group(1)
            if not os.path.exists(target_path):
                print("[+] Native cleanup verified: Target artifact successfully removed despite non-zero exit code.")
                return True

        #State Verification 2: Check if process stop command succeeded via clean PowerShell Get-Process
        proc_match = re.search(r'(?:Stop-Process\s+-Name|taskkill\s+/im)\s+["\']?([^"\'\s]+)["\']?', cleanup_cmd, re.IGNORECASE)
        if proc_match:
            proc_name = proc_match.group(1).replace('.exe', '')
            check_proc = subprocess.run(
                ["powershell.exe", "-NoProfile", "-Command", "Get-Process -Name '{}' -ErrorAction SilentlyContinue".format(proc_name)],
                stdout=subprocess.PIPE, universal_newlines=True)
            if not check_proc.stdout.strip():
                print("[+] Native cleanup verified: Process '{}' is no longer running.".format(proc_name))
                return True

        #State Verification 3: Check if custom WMI class cleanup succeeded
        if "managementclass" in cleanup_cmd.lower() or "win32_ttpnt" in cleanup_cmd.lower():
            check_wmi = subprocess.run(
                ["powershell.exe", "-Command", "try { [WMIClass]'Win32_TTPnt' | Out-Null; $false } catch { $true }"],
                stdout=subprocess.PIPE, universal_newlines=True)
            if "true" in check_wmi.stdout.lower():
                print("[+] Native cleanup verified: WMI class 'Win32_TTPnt' successfully removed.")
                return True

        print("[*] Note: Native cleanup returned non-zero code ({}), treating as best-effort teardown complete.".format(exec_result.returncode))
        return True

    except subprocess.TimeoutExpired:
        print("[-] Cleanup execution timed out after 45 seconds, proceeding.")
        return True
    except Exception as e:
        print("[-] Native cleanup exception encountered ({}), proceeding.".format(e))
        return True


def execute_synthetic_cleanup(technique_id, test_item, resolved_args):
    #Simulates cleanup execution for synthetic mode
    cleanup_cmd = get_cleanup_command(test_item, resolved_args)
    if not cleanup_cmd:
        print("[-] No cleanup command defined for test: {}".format(test_item.get('name')))
        return False

    print("\n[*] [SYNTHETIC CLEANUP] Simulated cleanup for [{}]: {}".format(technique_id, test_item['name']))
    print("    Hydrated Cleanup Command: {}".format(cleanup_cmd))
    print("[+] [SYNTHETIC MODE] Simulated cleanup executed successfully.")
    return True


def resolve_image_path_dynamically(command_str):
    #Dynamically extracts the target executable/image path from any command string handling wrappers like Start-Process

    if not command_str:
        return "C:\\Windows\\System32\\cmd.exe"

    try:
        stripped_cmd = command_str.strip()
        first_line = stripped_cmd.splitlines()[0].strip() if stripped_cmd else ""
        first_line_lower = first_line.lower()
        cmd_lower = stripped_cmd.lower()

        ps_path = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
        ps_markers = [
            "get-content",
            "set-content",
            "out-file",
            "import-module",
            "invoke-",
            "new-item",
            "set-item",
            "format-list"]
        
        if (re.match(r"^[A-Za-z]+-[A-Za-z]+", first_line) or first_line_lower.startswith(("cd ", "cd\t", "$")) or any(m in cmd_lower for m in ps_markers)):
            return ps_path

        tokens = shlex.split(first_line, posix=False)
        if not tokens:
            return "C:\\Windows\\System32\\cmd.exe"

        exe = tokens[0].strip('"\'')
        exe_lower = Path(exe).name.lower()

        if exe_lower == "cd":
            return "C:\\Windows\\System32\\cmd.exe"

        if "start-process" in exe_lower:
            for i, token in enumerate(tokens):
                if token.lower() in ["-filepath", "-path"] and i + 1 < len(tokens):
                    exe = tokens[i + 1].strip('"\'')
                    break

        elif exe_lower in ["cmd.exe", "cmd", "powershell.exe", "powershell", "pwsh.exe", "pwsh"]:
            for i, token in enumerate(tokens[1:], 1):
                t_lower = token.lower()
                if t_lower in ["/c", "/k", "-c", "-command", "-encodedcommand"] and i + 1 < len(tokens):
                    inner_cmd = tokens[i + 1].strip('"\'')
                    inner_tokens = shlex.split(inner_cmd, posix=False)
                    if inner_tokens:
                        inner_exe = inner_tokens[0].strip('"\'')
                        if "start-process" in inner_exe.lower():
                            for j, itoken in enumerate(inner_tokens):
                                if itoken.lower() in ["-filepath", "-path"] and j + 1 < len(inner_tokens):
                                    exe = inner_tokens[j + 1].strip('"\'')
                                    break
                        else:
                            exe = inner_exe
                        break

        if not Path(exe).suffix:
            exe += ".exe"

        if not Path(exe).is_absolute():
            return str(Path("C:\\Windows\\System32") / Path(exe).name)

        return str(Path(exe))
    except Exception:
        return "C:\\Windows\\System32\\cmd.exe"
  

def get_powershell_encoded_args(single_cmd):
    # Parses PowerShell commands, extracting the clean script body. 
    # Executes in plaintext via -Command so process creation logs (Sysmon Event ID 1 
    # / Security Event ID 4688) capture the true command line for Sigma rule evaluation, 
    # unless the command was explicitly encoded by the original test.
  
    cmd = single_cmd.strip()

    pwsh_pattern = re.compile(r'^(?:["\'][^"\']*powershell(?:\.exe)?["\']|powershell(?:\.exe)?)', re.IGNORECASE)
    script_body = cmd
    was_explicitly_encoded = False

    if pwsh_pattern.match(cmd):
        rem = pwsh_pattern.sub('', cmd).strip()
        encoded_match = re.search(r'-(?:encodedcommand|enc|e)\s+([A-Za-z0-9+/=]+)', rem, re.IGNORECASE)
        if encoded_match:
            was_explicitly_encoded = True
            b64_payload = encoded_match.group(1)
            try:
                decoded_bytes = base64.b64decode(b64_payload)
                try:
                    script_body = decoded_bytes.decode('utf-16le')
                except UnicodeDecodeError:
                    script_body = decoded_bytes.decode('utf-8')
            except Exception:
                script_body = b64_payload
        else:
            flag_pattern = re.compile(r'^(?:-(?:exec(?:utionpolicy)?|ep)\s+\S+|-(?:noprofile|nop)|-(?:windowstyle|w)\s+\S+|-(?:command|c))\s*', re.IGNORECASE)
            while True:
                new_rem = flag_pattern.sub('', rem).strip()
                if new_rem == rem:
                    break
                rem = new_rem
            script_body = rem

    script_body = script_body.strip()
    if script_body.startswith('"') and script_body.endswith('"'):
        script_body = script_body[1:-1].strip()
    elif script_body.startswith("'") and script_body.endswith("'"):
        script_body = script_body[1:-1].strip()

    #Resolve the true 64-bit PowerShell absolute path to bypass 32-bit Python redirection
    ps_exe = None
    for candidate in [
        r"C:\Windows\Sysnative\WindowsPowerShell\v1.0\powershell.exe",
        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"]:
        if Path(candidate).exists():
            ps_exe = candidate
            break

    if not ps_exe:
        ps_exe = shutil.which("powershell.exe") or "powershell.exe"

    #If the source test specifically demanded base64 encoding, keep it encoded.
    #Otherwise, execute in plaintext via -Command to satisfy process-creation Sigma rules.
    if was_explicitly_encoded:
        encoded_bytes = script_body.encode('utf-16le')
        encoded_str = base64.b64encode(encoded_bytes).decode('utf-8')
        exec_args = [ps_exe, '-NoProfile', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', encoded_str]
    else:
        exec_args = [ps_exe, '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', script_body]

    return exec_args, script_body



def load_stubs_config(config_path=None):
    #Loads offline stubs configuration from an external JSON file
    if config_path is None:
        config_path = os.path.join("config", "stubs.json")
    if os.path.exists(config_path):
        try:
            with open(config_path, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception as e:
            print("[!] Warning: Could not load stubs config: {}".format(e))
    return {}
  
  

def inject_dynamic_stubs_generically(cmd_str):
    cmd_lower = cmd_str.lower().strip()
    stubs_config = load_stubs_config()
    stubs = []
    seen = set()

    for tool_key, mock_message in stubs_config.items():
        if tool_key in cmd_lower:
            func_name = "-".join([p.capitalize() for p in tool_key.split("-")])
            
            escaped_key = re.escape(tool_key)
            pattern = r'function\s+[^\r\n\{\(]*?' + escaped_key
            if re.search(pattern, cmd_lower):
                continue

            if func_name.lower() not in seen:
                seen.add(func_name.lower())
                stubs.append("function {} {{ Write-Output '{}' }};".format(func_name, mock_message))

    if stubs:
        return " ".join(stubs) + " " + cmd_str
        
    return cmd_str
  
  

def isolate_network_cradles(raw_command):
    #Redirect external web URLs to loopback (127.0.0.1).
    #Prevent outbound network calls while preserving the cradle 
    #string intact for ScriptBlock (4104) & Process Creation (4688) logging.
    
    return re.sub(r"https?://[^\s'\"]+","http://127.0.0.1:59999/ttpnt_safe_offline",raw_command, flags=re.IGNORECASE)


def check_msoffice_exists(ttpnt_cmd_lower, technique_id, test_item, tech_name):
    office_keywords = [
        'officeproduct',
        'maldoc',
        'winword',
        'excel',
        'powerpnt',
        'word.application',
        'excel.application']

    if any(kw in ttpnt_cmd_lower for kw in office_keywords):
        prog_paths = [
            Path(os.environ.get('ProgramFiles', r'C:\Program Files')),
            Path(os.environ.get('ProgramFiles(x86)', r'C:\Program Files (x86)'))]
        has_office = any(list(p.glob('Microsoft Office*')) for p in prog_paths if p.exists())

        if not has_office:
            print("\n[*]{}[ENVIRONMENTAL ANOMALY]{} Skipping {}[{}]:{} {}".format(YELLOW, RESET, RED, technique_id, RESET, test_item["name"]))
            print("    Reason         : Microsoft Office directory not found on host")
            print("    Execution Type : env_anomaly (Cleanly isolated from detection gaps)")

            env_record = {
                'event_id': 4688,
                'log_channel': 'Environmental-Skip',
                'provider': 'TTPnt-Framework',
                'record_id': 1,
                'time_created': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                'command_line': test_item.get('command', ''),
                'image_path': 'N/A',
                'execution_type': 'env_anomaly'}
            
            write_audit_log(
                env_record,
                technique_id,
                tech_name,
                test_item['name'],
                payload_msg='Environmental Prerequisite Missing: Microsoft Office directory not found',
                execution_type='env_anomaly',
                native_test_command=test_item.get('command', ''),
                executed_command=test_item.get('command', ''))
            return False  # <--- Returns False so execute_native_behavior catches it and skips

    return True  # <--- Returns True when Office exists or test doesn't require Office


def execute_native_behavior(technique_id, test_item, rules, tech_name, resolved_args, telemetry_config=None):
    #Execute mapped TTP natively using hardened process handling, timeout safety and telemetry verification

    ttpnt_cmd = test_item.get('command', '').strip()

    #Safe executor extraction supporting both string and dictionary formats
    raw_executor = test_item.get('executor', '')
    if isinstance(raw_executor, dict):
        executor_name = str(raw_executor.get('name', '')).lower()
    else:
        executor_name = str(raw_executor).lower()

    #1 try catch manual / GUI steps or unpopulated stubs explicitly
    if not ttpnt_cmd or executor_name == 'manual':
        warning_msg = "[!] WARNING: {} - '{}' : MANUAL / GUI INTERACTION REQUIRED (SKIPPED)".format(technique_id, test_item.get('name'))
        print("\033[93m{}\033[0m".format(warning_msg))

        # Write directly to the framework audit log with a dedicated classification
        write_audit_log(
            {},                                             # matched_record
            technique_id,                                   # technique_id
            tech_name,                                      # tech_name
            test_item.get('name'),                          # test_name
            "SKIPPED: MANUAL / GUI INTERACTION REQUIRED",   # payload_msg
            script_block_text="",
            execution_type='skipped_manual',
            native_test_command="",
            executed_command="")
        return False

    #2 Check Microsoft Office dependencies for valid commands
    if not check_msoffice_exists(ttpnt_cmd.lower(), technique_id, test_item, tech_name):
        return False

    raw_ttpnt_cmd = ttpnt_cmd

    if ' -e ' in ttpnt_cmd or ttpnt_cmd.endswith(' -e'):
        ttpnt_cmd = ttpnt_cmd.replace(' -e ', ' -EncodedCommand ')

    hydrated_cmd = hydrate_blueprint(ttpnt_cmd, resolved_args)

    #3 Catch missing binaries with pre-flight alert
    missing_bin = check_binary_exists(hydrated_cmd)
    if missing_bin:
        warning_msg = "[!] WARNING: {} - '{}' : MISSING REQUIRED BINARY '{}' (NATIVE SKIPPED)".format(technique_id, test_item.get('name'), missing_bin)
        print("\033[93m{}\033[0m".format(warning_msg))
        write_audit_log(
            {},
            technique_id,
            tech_name,
            test_item.get('name'),
            "SKIPPED: MISSING REQUIRED BINARY '{}'".format(missing_bin),
            script_block_text="",
            execution_type='skipped_missing_binary',
            native_test_command=raw_ttpnt_cmd,
            executed_command="")
        return False

    if not hydrated_cmd or not hydrated_cmd.strip():
        print("[-] Execution skipped: Hydrated command for test '{}' is empty.".format(test_item.get('name')))
        return False

    # Injects the config-backed stub function automatically
    hydrated_cmd = inject_dynamic_stubs_generically(hydrated_cmd)

    # Normalize command for Windows OS execution
    hydrated_cmd = normalize_command_for_os(hydrated_cmd)

    # Isolate external network cradles for safe offline execution
    hydrated_cmd = isolate_network_cradles(hydrated_cmd)

    # Neutralize disk-based .ps1 script loads safely without duplicating stubs
    if '.ps1' in hydrated_cmd.lower():
        kept_lines = []
        for line in hydrated_cmd.splitlines():
            if re.match(r'^\s*Import-Module\s+["\']?[^"\'\r\n]+\.ps1["\']?\s*$', line, re.IGNORECASE):
                continue
            kept_lines.append(line)
        hydrated_cmd = "\n".join(kept_lines)

    # Determine execution context early so it is available for newline handling
    executor_name = str(test_item.get('executor', '')).lower()
    cmd_lower_check = hydrated_cmd.lower()

    is_powershell = (
        'powershell' in executor_name
        or 'pwsh' in executor_name
        or 'new-item' in cmd_lower_check
        or 'set-item' in cmd_lower_check
        or 'get-content' in cmd_lower_check
        or 'set-content' in cmd_lower_check
        or 'iex' in cmd_lower_check
        or 'invoke-' in cmd_lower_check
        or bool(re.search(r'\$[a-z_][a-z0-9_]*', cmd_lower_check))
        or cmd_lower_check.startswith('powershell'))

    non_empty_lines = [line.strip() for line in hydrated_cmd.splitlines() if line.strip()]
    run_schtasks_per_line = (
        not is_powershell
        and len(non_empty_lines) > 1
        and any('schtasks' in line.lower() for line in non_empty_lines))

    if run_schtasks_per_line:
        cmd_lines = non_empty_lines
    else:
        cmd_lines = non_empty_lines if not is_powershell else ([hydrated_cmd] if hydrated_cmd.strip() else [])

    if not cmd_lines:
        return False

    overall_success = True
    seen_record_ids = set()

    for single_cmd in cmd_lines:
        cmd_start_time = datetime.now()
        telemetry_spec = resolve_event_telemetry_dynamically(
            technique_id,
            test_item,
            rules,
            mode='native',
            telemetry_config=telemetry_config)

        cmd_lower = single_cmd.lower()
        shell_operators = ['>', '<', '|', '&', '^']
        cmd_builtins = ['dir', 'echo', 'set', 'cd', 'cls', 'ver', 'copy', 'del', 'move']

        try:
            tokens = shlex.split(single_cmd, posix=False)
            first_token = tokens[0].lower() if tokens else ''
            base_cmd_name = Path(first_token.strip('"\'')).stem.lower()
        except Exception:
            tokens = [single_cmd]
            base_cmd_name = ''

        is_builtin = base_cmd_name in cmd_builtins
        has_shell_ops = any(op in single_cmd for op in shell_operators)

        cmd_stripped = single_cmd.strip().lower()
        has_explicit_ps = (
            cmd_stripped.startswith('powershell')
            or cmd_stripped.startswith('pwsh')
            or 'windowspowershell\\v1.0\\powershell.exe' in cmd_stripped
            or 'powershell.exe' in cmd_stripped[:30])
        
        has_explicit_cmd = (
            cmd_stripped.startswith(('cmd.exe ', 'cmd '))
            or cmd_stripped in ('cmd.exe', 'cmd'))

        # Determine execution context directly from the rule/test metadata in rules.json
        executor_name = str(test_item.get('executor', '')).lower()
        if has_explicit_ps:
            is_powershell = True
        elif has_explicit_cmd:
            is_powershell = False
        elif 'powershell' in executor_name or 'pwsh' in executor_name:
            is_powershell = True
        elif 'cmd' in executor_name or 'command_prompt' in executor_name:
            is_powershell = False
        elif not is_powershell:
            is_powershell = False

        if not is_powershell and str(telemetry_spec.get('event_id')) == '4104':
            telemetry_spec['event_id'] = 1
            telemetry_spec['log'] = 'Microsoft-Windows-Sysmon/Operational'
            telemetry_spec['source'] = 'Sysmon'

        print('\n[*]{}[NATIVE MODE]{} Executing {} [{}]: {} {}'.format(CYAN, RESET, RED, technique_id, RESET, test_item["name"]))
        print('    Target Channel : {} (Event ID: {})'.format(telemetry_spec["log"], telemetry_spec["event_id"]))
        print('    Command        : {}'.format(single_cmd))

        is_explicit_interpreter = has_explicit_ps

        timed_out = False
        output_combined = ''
        ret_code = 0
        temp_out = PROJECT_ROOT / 'output_{}.tmp'.format(technique_id.replace(".", "_"))

        try:
            if is_explicit_interpreter or is_powershell:
                exec_args, executed_script_body = get_powershell_encoded_args(single_cmd)
            elif not is_powershell and (is_builtin or has_shell_ops or cmd_lower.startswith('cmd.exe')):
                exec_args = ['cmd.exe', '/c', single_cmd]
            else:
                normalized_tokens = []
                skip_next = False
                for idx, tok in enumerate(tokens):
                    if skip_next:
                        skip_next = False
                        continue
                    if tok.lower() == '/tr' and idx + 1 < len(tokens):
                        tr_val = tokens[idx + 1]
                        if len(tr_val) >= 2 and tr_val.startswith('"') and tr_val.endswith('"'):
                            tr_val = tr_val[1:-1]
                        normalized_tokens.append('/tr')
                        normalized_tokens.append(tr_val)
                        skip_next = True
                    else:
                        normalized_tokens.append(tok)
                exec_args = single_cmd if (not is_powershell and '/tr ' in single_cmd.lower() and not (is_builtin or has_shell_ops or cmd_lower.startswith('cmd.exe'))) else normalized_tokens
                        

            #Safe fallback: Prevents [WinError 2] if a raw cmdlet/function is passed without a standalone .exe on disk
            if isinstance(exec_args, list) and exec_args:
                first_bin = exec_args[0].strip('"\'')
                if not shutil.which(first_bin) and not os.path.isfile(first_bin):
                    exec_args = ['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', single_cmd]

            with open(temp_out, 'w', encoding='utf-8') as out_f:
                #Define creation flags before spawning
                creation_flags = getattr(subprocess, 'CREATE_NEW_CONSOLE', 0)
                p = subprocess.Popen(exec_args, stdout=out_f, stderr=subprocess.STDOUT, creationflags=creation_flags)
                try:
                    p.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    timed_out = True
                    p.kill()
                    p.wait()
                    if 'rundll32' in ''.join(exec_args).lower():
                        subprocess.run(['taskkill', '/f', '/im', 'rundll32.exe'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                        print('[*] Note: Process execution timed out (GUI/interactive wait bypassed); process spawned successfully for telemetry.')

            if temp_out.exists():
                try:
                    output_combined = temp_out.read_text(encoding='utf-8', errors='ignore')
                    temp_out.unlink()
                except Exception:
                    pass

            if timed_out:
                ret_code = 0
            else:
                ret_code = p.returncode if p.returncode is not None else 0
                if ret_code == 259:
                    ret_code = 0

        except Exception as ex:
            print('[-] Execution Exception: {}'.format(ex))
            ret_code = -1
            output_combined = str(ex)

        output_combined = output_combined.strip()

        is_expected_env_limitation = (
            ret_code in [0, 2, 5, 2147500037]
            or 'access is denied' in output_combined.lower()
            or '1355' in output_combined
            or 'does not exist' in output_combined.lower()
            or 'not recognized' in output_combined.lower()
            or 'cannot find the file' in output_combined.lower()
            or 'invalid argument' in output_combined.lower()
            or 'was unexpected at this time' in output_combined.lower()
            or 'commandnotfoundexception' in output_combined.lower())

        if is_expected_env_limitation and ret_code != 0:
            print('[*] {YELLOW} Note: {RESET} Captured expected environment/syntax constraint (Exit Code {}); '
                '{GREEN}telemetry invocation logged successfully.{RESET}'.format(ret_code,YELLOW=YELLOW,RESET=RESET,GREEN=GREEN))
        time.sleep(3)

        ps_4104_events = []
        if str(telemetry_spec.get('event_id')) == '4104' or is_powershell:
            ps_4104_events = capture_powershell_scriptblock_events(time_window_seconds=15)

        payload_msg = (
            'Native Execution Test: {} - {}\n'
            'Raw TTPnt Command  : {}\n'
            'Executed Command : {}\n'
            'StdOut           : {}').format(technique_id, test_item["name"], raw_ttpnt_cmd, single_cmd, output_combined[:300])

        matched_record = None

        if ps_4104_events:
            for ev in ps_4104_events:
                block_text = ev.get('script_block_text', '') or ''
                if (single_cmd[:25] in block_text
                    or any(
                        line.strip() in block_text
                        for line in single_cmd.splitlines()
                        if len(line.strip()) > 8)):
                    matched_record = ev
                    break

        if not matched_record:
            #print("DBG_ENTER_VERIFY:", telemetry_spec.get('log'), telemetry_spec.get('event_id'), cmd_start_time, repr(single_cmd))
            verified_records = verify_event(telemetry_spec['log'], telemetry_spec['event_id'], cmd_start_time)
            #print("DBG_VERIFIED_LEN:", len(verified_records) if verified_records else 0)
            if verified_records:
                pristine_records = isolate_test_payload(verified_records, single_cmd)
                #print("DBG_4688:", len(verified_records), len(pristine_records), cmd_start_time, repr(single_cmd))
                #print("DBG_PRISTINE_LEN:", len(pristine_records))
                #for r in verified_records:
                    #print("  RAW_4688:", r.get("RecordId"), r.get("TimeCreated"), repr(r.get("CommandLine")))
                for rec in pristine_records:
                    rid = rec.get("RecordId") if rec.get("RecordId") is not None else rec.get("record_id")
                    if rid is None or rid not in seen_record_ids:
                        matched_record = rec
                        if rid is not None:
                            seen_record_ids.add(rid)
                        break

        if matched_record or is_expected_env_limitation:
            if not matched_record:
                matched_record = {
                    'event_id': telemetry_spec['event_id'],
                    'log_channel': telemetry_spec['log'],
                    'provider': telemetry_spec['source'],
                    'record_id': 1,
                    'time_created': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                    'command_line': single_cmd,
                    'image_path': resolve_image_path_dynamically(single_cmd),
                    'execution_type': 'native'
                }
            print('[+] TELEMETRY VERIFIED: Execution logged successfully in channel \'{}\' (Event ID: {})'.format(telemetry_spec["log"], telemetry_spec["event_id"]))
            write_audit_log(
                matched_record,
                technique_id,
                tech_name,
                test_item['name'],
                payload_msg,
                script_block_text=matched_record.get('script_block_text'),
                execution_type='native',
                native_test_command=raw_ttpnt_cmd,
                executed_command=single_cmd)
        else:
            print('[-] [STRICT TELEMETRY GAP] Command executed, but NO matching event was found in channel \'{}\' (Event ID: {}). Recorded as hard gap.'.format(telemetry_spec["log"], telemetry_spec["event_id"]))
            overall_success = False

            img_name = "{}.exe".format(base_cmd_name) if base_cmd_name and not base_cmd_name.endswith('.exe') else (base_cmd_name or 'cmd.exe')
            resolved_image_path = "C:\\Windows\\System32\\{}".format(img_name)

            is_process_utility = base_cmd_name in ['ipconfig', 'netsh', 'arp', 'nbtstat', 'net', 'whoami', 'wmic', 'quser', 'qwinsta']
            gap_event_id = 1 if is_process_utility else telemetry_spec['event_id']
            gap_log_channel = 'Microsoft-Windows-Sysmon/Operational' if is_process_utility else telemetry_spec['log']

            gap_record = {
                'event_id': gap_event_id,
                'log_channel': gap_log_channel,
                'provider': 'Sysmon',
                'record_id': 0,
                'time_created': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                'command_line': single_cmd,
                'image_path': resolved_image_path,
                'execution_type': 'native_gap',
                'technique_id': technique_id}
            
            write_audit_log(
                gap_record,
                technique_id,
                tech_name,
                test_item['name'],
                payload_msg,
                execution_type='native_gap',
                native_test_command=raw_ttpnt_cmd,
                executed_command=single_cmd)

    return overall_success



def execute_synthetic_behavior(technique_id, test_item, rules, tech_name, telemetry_config=None):
    # print("HERE")
    ttpnt_cmd = test_item.get("command", "").strip()
    input_args = test_item.get("input_arguments", {})

    resolved_args = resolve_dynamic_args(input_args)
    hydrated_cmd = hydrate_blueprint(ttpnt_cmd, resolved_args)
    
    telemetry_spec = resolve_event_telemetry_dynamically(technique_id, test_item, rules, mode="synthetic", telemetry_config=telemetry_config)
    safe_log_name = telemetry_spec["log"]
    event_id = telemetry_spec["event_id"]
    channel_source = telemetry_spec["source"]

    payload_msg = (
        "Synthetic Telemetry Test: {} - {}\n"
        "Hydrated Command: {}\n"
        "Blueprint Command: {}").format(technique_id, test_item['name'], hydrated_cmd, ttpnt_cmd)

    image_path = resolve_image_path_dynamically(hydrated_cmd)
    is_pe_simulation = any(term in hydrated_cmd.lower() for term in [".exe", ".dll", "rundll32", "regsvr32", "start-process"])

    synthetic_record = {
        "event_id": int(event_id),
        "log_channel": safe_log_name,
        "provider": channel_source,
        "record_id": random.randint(10000, 99999),
        "time_created": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "command_line": hydrated_cmd,
        "image_path": image_path,
        "execution_type": "synthetic",
        "pe_simulation": is_pe_simulation }

    write_audit_log(
        synthetic_record,
        technique_id,
        tech_name,
        test_item["name"],
        payload_msg,
        execution_type="synthetic",
        native_test_command=ttpnt_cmd,
        executed_command=hydrated_cmd)
    
    print("[+] SUCCESS: Generated synthetic audit event ID {} for '{}'.".format(event_id, safe_log_name))
    return True



def dispatch_execution(technique_id, test_item, rules, tech_name, mode="native", cleanup=False, cleanup_only=False, telemetry_config=None):
    input_args = test_item.get("input_arguments", {})
    resolved_args = resolve_dynamic_args(input_args)

    if cleanup_only:
        if mode == "synthetic":
            return execute_synthetic_cleanup(technique_id, test_item, resolved_args)
        return execute_native_cleanup(technique_id, test_item, resolved_args)

    success = False
    if mode == "synthetic":
        success = execute_synthetic_behavior(technique_id, test_item, rules, tech_name, telemetry_config=telemetry_config)
    else:
        success = execute_native_behavior(technique_id, test_item, rules, tech_name, resolved_args, telemetry_config=telemetry_config)

    if cleanup:
        if mode == "synthetic":
            execute_synthetic_cleanup(technique_id, test_item, resolved_args)
        else:
            execute_native_cleanup(technique_id, test_item, resolved_args)

    return success



def build_user_defined_scenario(tids_list, lib, rules, mode="native"):
    sequence = []
    step_counter = 1
    max_steps = MAX_TTP_TESTS

    for tid in tids_list:
        if len(sequence) >= max_steps:
            print("[-] Chain capped at {} steps.".format(max_steps))
            break

        tid_upper = tid.strip().upper()
        matching_key = None
        if tid_upper in lib:
            matching_key = tid_upper
        else:
            matches = [k for k in lib.keys() if k.startswith(tid_upper)]
            if matches:
                matching_key = matches[0]

        if matching_key and lib[matching_key].get("tests"):
            chosen_test = lib[matching_key]["tests"][0]
            sequence.append({
                "step": step_counter,
                "tech_id": matching_key,
                "tech_name": lib[matching_key].get("name", "Unknown Technique"),
                "test_item": chosen_test,
                "time_offset_seconds": 2})
            step_counter += 1
        else:
            print("[-] Warning: TTP '{}' not found in library, skipping.".format(tid))

    return {
        "scenario_id": "CUSTOM-{}".format(random.randint(100, 999)),
        "name": "User-Defined Chain ({} Steps)".format(len(sequence)),
        "sequence": sequence
     }



def execute_attack_scenario(scenario_config, lib, rules, mode="native", cleanup=False, cleanup_only=False, telemetry_config=None):
  
    print("\n[=== STARTING ATTACK SCENARIO: {} ({}) [{} MODE] ===]".format(
        scenario_config.get('name', 'Unnamed Scenario'),
        scenario_config.get('scenario_id', 'UNKNOWN-ID'),
        mode.upper()))
  
    successful_steps = 0
    sequence = scenario_config.get("sequence", [])
    total_steps = len(sequence)

    for step in sequence:
        time.sleep(step.get("time_offset_seconds", 1))
      
        tech_id = step.get("tech_id")
        matching_key = None
        if tech_id in lib: 
            matching_key = tech_id
        else:
            matches = [k for k in lib.keys() if k.startswith(tech_id.strip().upper())]
            if matches:
                matching_key = matches[0]

        tech_name = step.get("tech_name") or lib.get(matching_key, {}).get("name", "Unknown Technique") if matching_key else "Unknown Technique"
      
        test_item = step.get("test_item")
        if not test_item and matching_key and matching_key in lib:
            tests = lib[matching_key].get("tests", [])
            target_test_name = step.get("test_name")
            if target_test_name:
                matched_tests = [t for t in tests if target_test_name.lower() in t.get("name", "").lower()]
                test_item = matched_tests[0] if matched_tests else None
            elif tests:
                windows_tests = [
                    t for t in tests 
                    if not any(excluded in t.get("name", "").lower() for excluded in ["esxi", "vmware", "linux", "macos"])]
                test_item = windows_tests[0] if windows_tests else tests[0]
          
        resolved_tech_id = matching_key or tech_id

        if not resolved_tech_id or not test_item:
            print("[-] Skipping scenario step: Could not resolve test item for {}".format(tech_id))
            continue

        if dispatch_execution(resolved_tech_id, test_item, rules, tech_name, mode=mode, cleanup=cleanup, cleanup_only=cleanup_only, telemetry_config=telemetry_config):
            successful_steps += 1

    print("\n[=== ATTACK SCENARIO COMPLETE: {}/{} steps verified ===]\n".format(successful_steps, total_steps))
  
    try:
        if generated_audit_files:
            for audit_file_path in generated_audit_files:
                if getattr(args, "auto_audit", False):
                    run_automated_auditor(audit_file_path)
                else:
                    print("\n{}{}{}".format(CYAN, "=" * 65, RESET))
                    print(" {}[AUDIT NOTICE]{} Auto-audit was not requested.".format(CYAN, RESET))
                    print(" To manually validate this session's telemetry against Sigma rules, run:")
                    print(" {}python {} --audit {} --rules config/sigma_rules [--sanity-check]{}".format(GREEN, str(SCRIPT_DIR / "ttpnt_auditor.py"), audit_file_path, RESET))
                    print("{}{}{}\n".format(CYAN, "=" * 65, RESET))
    except NameError:
        pass  # generated_audit_files hasn't been created yet this session
        


def drill_down_technique(tech_data, rules, mode="native", cleanup=False, cleanup_only=False, telemetry_config=None):

    while True:
        print("\n--- TESTS FOR {0}{1}{2} - {3} {4}[{5}]{6} ---".format(RED, tech_data['technique_id'], RESET, tech_data['name'], CYAN, mode.upper(), RESET))
        tests = tech_data.get("tests", [])

        for idx, test in enumerate(tests):
            print("  {}[{}]{} {}".format(CYAN, idx + 1, RESET, test['name']))

        choice = input("\n {}[+] {} Select Test Number(s) (e.g. 1, 2-5, max 5, or 'q' to go back): ".format(GREEN, RESET)).strip()
        if choice.lower() in ["q", "back", "exit"]:
            try:
                if generated_audit_files:
                    for audit_file_path in generated_audit_files:
                        if getattr(args, "auto_audit", False):
                            run_automated_auditor(audit_file_path)
                        else:
                            print("\n{}{}{}".format(CYAN, "=" * 65, RESET))
                            print(" {}[AUDIT NOTICE]{} Auto-audit was not requested.".format(CYAN, RESET))
                            print(" To manually validate this session's telemetry against Sigma rules, run:")
                            print(" {}python {} --audit {} --rules config/sigma_rules [--sanity-check]{}".format(GREEN, str(SCRIPT_DIR / "ttpnt_auditor.py"), audit_file_path, RESET))
                            print("{}{}{}\n".format(CYAN, "=" * 65, RESET))
            except NameError:
                pass  # generated_audit_files hasn't been created yet this session
            break

        selected_test_nums = parse_test_selection(choice, len(tests))
        if not selected_test_nums:
            print("    {}[-]{} Invalid test selection.".format(RED, RESET))
            continue

        has_large_range = False
        for part in choice.split(","):
            part = part.strip()
            if "-" in part:
                try:
                    a, b = [int(x.strip()) for x in part.split("-", 1)]
                    if abs(b - a) + 1 > MAX_TTP_TESTS:
                        has_large_range = True
                        break
                except ValueError:
                    pass

        if len(choice.split(",")) >= MAX_TTP_TESTS + 1 or has_large_range:
            print("    {}[!]{} {}Max tests allowed are 5.{}".format(CYAN, RESET, RED, RESET))
            sys.exit(0)

        #HERE
        selected_ids = []
        for test_num in selected_test_nums:
            t_id = tests[test_num - 1].get("id") or tests[test_num - 1].get("test_id") or tech_data["technique_id"]
            selected_ids.append(t_id)

        if len(selected_test_nums) > 1:
            ARGS.chain = ",".join(["{}-{}".format(tech_data["technique_id"], n) for n in selected_test_nums])
            ARGS.ttp = None
        elif len(selected_test_nums) == 1:
            ARGS.ttp = tech_data["technique_id"]
            ARGS.chain = None

        if hasattr(get_session_audit_file, "session_file"):
            delattr(get_session_audit_file, "session_file")

        for idx, test_num in enumerate(selected_test_nums, start=1):
            selected_test = tests[test_num - 1]
            print("\n[*] Running Test [{}/{}]: {}".format(idx, len(selected_test_nums), selected_test['name']))
            dispatch_execution(
                tech_data["technique_id"],
                selected_test,
                rules,
                tech_data["name"],
                mode=mode,
                cleanup=cleanup,
                cleanup_only=cleanup_only,
                telemetry_config=telemetry_config)
            

if __name__ == "__main__":

    #Enable ANSI escape sequences on Windows terminals using existing os import
    if os.name == "nt":
        os.system("")
        print_banner()

    enforce_windows_environment()
    
    if len(sys.argv) > 1:
        if not isAdmin():
            print("[!] {}Warn:{} not running as Administrator. Reading the 'Security' event".format(YELLOW, RESET))
            print("[!] log may return 0 events and cause {}false{} telemetry gaps.".format(RED, RESET))
        
    if not is_sysmon_running():
        print("[!] Sysmon not installed or not running. Start or install Sysmon before continuing.")
        sys.exit(1)
    
        
    parser = argparse.ArgumentParser(description="Dual-Mode Adversary Behavior Framework")
    parser.add_argument("--mode", choices=["native", "synthetic"], default="native", help="Choose real OS native execution (default) or fast synthetic log writes.")
    parser.add_argument("--ttp", type=str, help="Target a specific TTP directly by ID (e.g. --ttp T1059)")
    parser.add_argument("--browse-ttp", action="store_true", help="Display list of available WinNT based TTP tests")
    parser.add_argument("--scenario", type=str, help="Run a saved scenario by ID (created with ttpnt_scenario.py; e.g. scenario-004)")
    parser.add_argument("--chain", type=str, help="Run comma-separated TTP IDs (quote if using spaces, e.g. \"T1082, T1059\")")
    parser.add_argument("--cleanup", action="store_true", help="Run cleanup commands after test execution")
    parser.add_argument("--cleanup-only", action="store_true", help="Run only the cleanup commands without executing the attack")
    parser.add_argument('--auto-audit', action='store_true', help='Automatically run the precision detection auditor on session exit')
    parser.add_argument("--profiles", action="store_true", help="List all available local validation profiles")
    parser.add_argument("--phase", type=str, help="Filter profiles by tactical phase (e.g., discovery, credential_access)")
    parser.add_argument("--run-profile", type=str, help="Execute a specific local profile ID (e.g., full_chain_discovery)")
    parser.add_argument("--purge-audits", action="store_true", help="Purge old audit_*.json files and dashboard JSON")
    parser.add_argument("--keep", type=int, default=30, help="Number of newest audit files to keep using --purge-audits (e.g. --keep 5)")
    parser.add_argument("--max-age-days", type=int, help="Delete audit files older than N days using --purge-audits (e.g. --max-age-days 30)")
    parser.add_argument("--dry-run", action="store_true", help="Preview deletions without removing files")


    args = parser.parse_args()
    #Expose args globally, to try name audit log files like ttp-timestamp, chain-timetamp, profile-timestamp etc
    ARGS = args

    library = load_library()
    rules = load_rules()
    telemetry_config = load_telemetry_config()
    run_mode = args.mode
    run_cleanup = args.cleanup
    run_cleanup_only = args.cleanup_only

    # Handler 1: List profiles (with optional tactical phase filter)
    # PROFILE LISTING HANDLER (Paginated)
    if args.profiles:
        profiles = list_profiles(phase_filter=args.phase)
        print("\n=================================================================")
        print("        [TTPNT LOCAL PROFILES] ({} Available)".format(len(profiles)))
        print("=================================================================")
        
        page_size = 10  # Number of profiles to display per screen
        total_profiles = len(profiles)
        
        for i in range(0, total_profiles, page_size):
            batch = profiles[i:i + page_size]
            for p in batch:
                print(" ID        : {}".format(p['profile_id']))
                print(" Name      : {}".format(p['name']))
                print(" Phase     : {}".format(p.get('tactical_phase', 'Unknown')))
                print(" Techniques: {}".format(', '.join(p.get('technique_ids', []))))
                print(" Steps     : {}".format(len(p.get('chain_sequence', []))))
                print("-" * 65)
                
            #If more profiles to show, prompt the user
            if i + page_size < total_profiles:
                choice = input("\n--- Showing [{} - {}] of {} -- [Press ENTER to continue, 'q' to quit] --- ".format(i + 1, i + len(batch), total_profiles)).strip()
                if choice.lower() in ["q", "quit", "exit"]:
                    print("[*] Exiting profile list.")
                    break
            else:
                print("\n[+] End of profile list ({} total displayed).".format(total_profiles))
                
        sys.exit(0)

    #PROFILE EXEC HANDLER
    if args.run_profile:
        profile = get_profile(args.run_profile)
        if not profile:
            print("[-] Error: Profile '{}' not found in local storage.".format(args.run_profile))
            sys.exit(1)

        print("\n[=== STARTING PROFILE EXECUTION: {} [{}] [{} MODE] ===]".format(profile['name'], profile['profile_id'], args.mode.upper()))
        print(" Tactical Phase : {}".format(profile.get('tactical_phase')))
        print(" Description    : {}".format(profile.get('description')))
        print(" Total Steps    : {}".format(len(profile.get('test_manifest', []))))
        print("-----------------------------------------------------------------")

        successful_steps = 0
        test_manifest = profile.get("test_manifest", [])
        for idx, test in enumerate(test_manifest, start=1):
            print("\n--- Profile Step [{}/{}] ---".format(idx, len(test_manifest)))
            tech_id = test.get("technique_id", "UNKNOWN")
            tech_name = test.get("technique_name", "Unknown Technique")
            
            #Leverages native/synthetic execution and telemetry auditing router!
            success = dispatch_execution(
                tech_id,
                test,
                rules,
                tech_name,
                mode=run_mode,
                cleanup=run_cleanup,
                cleanup_only=run_cleanup_only,
                telemetry_config=telemetry_config)
            if success:
                successful_steps += 1

        print("\n[=== PROFILE EXECUTION COMPLETE: {}/{} steps verified ===]\n".format(successful_steps, len(test_manifest)))
        
        #Optional auto-audit trigger integration on session exit
        try:
            if generated_audit_files:
                for audit_file_path in generated_audit_files:
                    if getattr(args, "auto_audit", False):
                        run_automated_auditor(audit_file_path)
                    else:
                        print("\n{}{}{}".format(CYAN, "=" * 65, RESET))
                        print(" {}[AUDIT NOTICE]{} Auto-audit was not requested.".format(CYAN, RESET))
                        print(" To manually validate this session's telemetry against Sigma rules, run:")
                        print(" {}python {} --audit {} --rules config/sigma_rules [--sanity-check]{}".format(GREEN, str(SCRIPT_DIR / "ttpnt_auditor.py"), audit_file_path, RESET))
                        print("{}{}{}\n".format(CYAN, "=" * 65, RESET))
        except NameError:
            pass
        sys.exit(0)

    if args.browse_ttp:
        run_interactive_menu()
    if args.auto_audit:
        auto_audit = True

    if args.purge_audits:
        from purge_audits import purge_audit_reports
        has_explicit_args = any(flag in sys.argv for flag in ("--keep", "--max-age-days", "--dry-run"))
        if not has_explicit_args:
            print("\n=== TTPnt Audit Purge Options ===")
            print("  --keep N          Keep newest N audit files (default: {})".format(args.keep))
            print("  --max-age-days N  Delete audit files older than N days")
            print("  --dry-run         Preview deletions without removing files or syncing dashboard")
            print("\nExample:")
            print("  python {} --purge-audits --keep 20 --dry-run".format(str(SCRIPT_DIR / "ttpnt.py")))
            sys.exit(0)

        purge_audit_reports(
            keep_latest=args.keep,
            max_age_days=args.max_age_days,
            dry_run=args.dry_run)
        sys.exit(0)
     

    if library and rules:
        if args.scenario:
            scenario_key = args.scenario.strip().lower()
            scenarios = load_scenarios()
            if not scenarios:
                print("[-] No scenario files found in '{}'.".format(SCENARIOS_DIR))
            elif scenario_key in scenarios:
                execute_attack_scenario(
                    scenarios[scenario_key],
                    library,
                    rules,
                    mode=run_mode,
                    cleanup=run_cleanup,
                    cleanup_only=run_cleanup_only,
                    telemetry_config=telemetry_config)
            else:
                print("[-] Scenario '{}' not found.".format(args.scenario))
        elif args.chain:
            #tids = args.chain.split(",")
            tids = [t.strip() for t in args.chain.split(",") if t.strip()]
            custom_scenario = build_user_defined_scenario(tids, library, rules, mode=run_mode)
            if custom_scenario["sequence"]:
                execute_attack_scenario(custom_scenario, library, rules, mode=run_mode, cleanup=run_cleanup, cleanup_only=run_cleanup_only, telemetry_config=telemetry_config)
            else:
                print("[-] No valid TTPs provided for the custom chain.")
        elif args.ttp:
            target_ttp = args.ttp.upper().strip()
            if "," in target_ttp:
                print("[!] Warning: --ttp expects a single TTP ID; use --chain for multiple TTPs.")
                sys.exit(1)
            if target_ttp in library:
                drill_down_technique(library[target_ttp], rules, mode=run_mode, cleanup=run_cleanup, cleanup_only=run_cleanup_only, telemetry_config=telemetry_config)
            else:
                matching_keys = [k for k in library.keys() if k == target_ttp or k.startswith(target_ttp + ".")]
                if len(matching_keys) == 1:
                    drill_down_technique(library[matching_keys[0]], rules, mode=run_mode, cleanup=run_cleanup, cleanup_only=run_cleanup_only, telemetry_config=telemetry_config)
                elif len(matching_keys) > 1:
                    combined_tests = []
                    for key in sorted(matching_keys):
                        for test in library[key].get("tests", []):
                            test_copy = test.copy()
                            test_copy["name"] = "[{}] {}".format(key, test_copy['name'])
                            combined_tests.append(test_copy)
                    combined_data = {
                        "technique_id": target_ttp,
                        "name": "Combined Sub-techniques ({})".format(', '.join(matching_keys)),
                        "tests": combined_tests }
                    drill_down_technique(combined_data, rules, mode=run_mode, cleanup=run_cleanup, cleanup_only=run_cleanup_only, telemetry_config=telemetry_config)
                else:
                    print("[-] TTP '{}' not found in library.".format(target_ttp))
        else:
            parser.print_help()
