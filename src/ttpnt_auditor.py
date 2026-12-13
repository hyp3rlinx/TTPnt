#src/ttpnt_auditor.py
import argparse
import json
from pathlib import Path
import re
import yaml
import os
from datetime import datetime

# Part of TTPnt v1 - Sigma rule audit and detection coverage runner.
# By John Page (aka hyp3rlinx) Copyright (c) 2026
#
# hyp3rlinx.altervista.org
# https://x.com/hyp3rlinx
#
# Audits TTPnt logs against Sigma rules to identify detection coverage
# matches, gaps, and evasion test outcomes.
#
# =============================================================================
# DISCLAIMER: Authorized defensive/detection testing only; explicit permission
# required. Detection results reflect point-in-time test conditions and do not
# guarantee coverage. See README for full disclaimer; by continuing you
# accept full responsibility. Provided "AS IS" with no warranty; author is
# not liable for misuse, damage, or legal violations.
# =============================================================================

SCRIPT_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = SCRIPT_DIR.parent if SCRIPT_DIR.name == "src" else SCRIPT_DIR

# ANSI Color Codes (Zero external dependencies)
GREEN = "\033[92m"
RED = "\033[91m"
CYAN = "\033[96m"
YELLOW = "\033[93m"
RESET = "\033[0m"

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


def load_rules(path_input):
    #Loads all YAML/YML Sigma rules from file or directory
    rules_list = []
    path = Path(path_input)

    if path.is_dir():
        rule_files = list(path.glob("*.yml")) + list(path.glob("*.yaml"))
    else:
        rule_files = [path]

    for rf in rule_files:
        try:
            with open(rf, "r", encoding="utf-8") as f:
                data = yaml.safe_load(f)
                if data:
                    rules_list.append(data)
        except Exception as e:
            print("[-] Error loading rule file {}: {}".format(rf.name, e))

    return rules_list



def build_report_slug(audit_source_path, audit_records):
    if audit_records:
        tids = {r.get("technique_id") or r.get("technique") for r in audit_records if (r.get("technique_id") or r.get("technique"))}
        if len(tids) == 1:
            tid = next(iter(tids))
            return re.sub(r'[^A-Za-z0-9._-]+', '_', str(tid)).strip('._-')
    if audit_source_path:
        stem = Path(audit_source_path).stem
        slug = re.sub(r'^audit_', '', stem, flags=re.IGNORECASE)
        slug = re.sub(r'_\d{8}_\d{6}(?:_\d+)?$', '', slug)
        slug = re.sub(r'[^A-Za-z0-9._-]+', '_', slug).strip('._-')
        if slug:
            return slug
    if audit_records:
        tid = audit_records[0].get("technique_id") or audit_records[0].get("technique")
        if tid:
            return re.sub(r'[^A-Za-z0-9._-]+', '_', str(tid)).strip('._-')
    return "session"


def generate_markdown_report(audit_records, technique_stats, total_evaluated, matched_records, coverage_percentage, report_filename=None, audit_source_path=None):
    # Compiles audit and rule-matching results into time stamped markdown report
    REPORTS_DIR = PROJECT_ROOT / "reports"
    if not REPORTS_DIR.exists():
        REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    timestamp_str = datetime.now().strftime("%Y%m%d_%H%M%S")
    if not report_filename:
        slug = build_report_slug(audit_source_path, audit_records)
        report_filename = REPORTS_DIR / "ttpnt_report_{}_{}.md".format(slug, timestamp_str)

    timestamp = datetime.now().isoformat()
    execution_mode = "NATIVE" if any(r.get("execution_type") == "native" for r in audit_records) else "SYNTHETIC"

    md = []
    
    #1 Summary Header
    md.append("# TTPnt Security Validation Report")
    md.append("\n**Execution Timestamp:** `{}`".format(timestamp))
    md.append("**Execution Mode:** `{}`".format(execution_mode))
    md.append("**Overall Coverage:** `{:.1f}%` ({}/{} Commands/Tests Detected)\n".format(coverage_percentage, matched_records, total_evaluated))
    md.append("---")
    
    #2 Coverage Breakdown Matrix
    md.append("\n## Technique Coverage Matrix")
    md.append("| Technique | Name / Test | Status | Evidence / Channel |")
    md.append("| :--- | :--- | :---: | :--- |")
    
    evaluated_records = []
    for record in audit_records:
        exec_type = record.get('execution_type', 'native')
        if exec_type == 'env_anomaly' or exec_type.startswith('skipped_'):
            continue
            
        tech_id = record.get("technique_id", "TXXXX")
        tech_name = record.get("technique_name", "Unknown Technique")
        test_name = record.get("test_name", "")
        cmd = record.get("command_line") or record.get("CommandLine") or record.get("payload", "")
        
        #Match specific test command against technique stats details
        details = technique_stats.get(tech_id, {}).get("details", [])
        matched = any(d["command"] == cmd and d["status"] == "MATCH" for d in details)
        
        record["_matched"] = matched
        evaluated_records.append(record)
        
        status_badge = "DETECTED" if matched else "MISSED"
        
        channel = record.get("log_channel") or record.get("Channel", "N/A")
        event_id = record.get("event_id") or record.get("EventID", "")
        evidence_str = "`{}` (Event ID {})".format(channel, event_id) if event_id else "`{}`".format(channel)
        
        md.append("| `{}` | **{}**<br>_{}_ | {} | {} |".format(tech_id, tech_name, test_name, status_badge, evidence_str))

    #3 Detection Gaps Section
    gaps = [r for r in evaluated_records if not r.get("_matched", False)]
    
    md.append("\n---")
    md.append("\n## Identified Detection Gaps")
    
    if not gaps:
        md.append("\n> **Zero gaps detected.** All tested techniques successfully triggered matching Sigma rules.")
    else:
        md.append("\nThe following commands/tests failed to trigger required Sigma rule matches:\n")
        for g in gaps:
            g_id = g.get("technique_id", "TXXXX")
            g_name = g.get("technique_name", "Unknown Technique")
            g_test = g.get("test_name", "Unknown Test")
            g_channel = g.get("log_channel", g.get("Channel", "Unknown"))
            g_cmd = normalize_cmd(g.get("executed_command") or g.get("command_line") or g.get("CommandLine") or "").strip()
            g_rec = g.get("record_id")
            cmd_suffix = " (`{}`)".format(g_cmd[:80]) if g_cmd else ""
            rec_suffix = " [rec {}]".format(g_rec) if g_rec is not None else ""
            md.append("- **`{}`** ({} — _{}_){} — Missing rule match in `{}`{}".format(g_id, g_name, g_test, cmd_suffix, g_channel, rec_suffix))
            

    #Write report to disk
    report_content = "\n".join(md)
    with open(report_filename, "w", encoding="utf-8") as f:
        f.write(report_content)

    print("{}[+] {}Final Markdown report generated: {}{}{}".format(CYAN, RESET, GREEN, report_filename, RESET))
    return report_filename


def normalize_cmd(text: str) -> str:
    #Collapses spaces into a single space for SIEM parity
    if not text:
        return ""
    return re.sub(r'\s+', ' ', str(text))


def extract_target_object_from_cmd(cmd_str):
    if not cmd_str:
        return ""
    reg_match = re.search(r'reg(?:\.exe)?\s+(?:add|delete)\s+(?:["\']([^"\']+)["\']|([^\s]+))', cmd_str, re.IGNORECASE)
    if reg_match:
        return (reg_match.group(1) or reg_match.group(2)).strip()
    
    ps_match = re.search(r'(?:New-Item|Set-ItemProperty|New-ItemProperty|Remove-Item|Get-Item)\s+(?:-Path\s+)?(?:["\']([^"\']+)["\']|([^\s]+))', cmd_str, re.IGNORECASE)
    if ps_match:
        return (ps_match.group(1) or ps_match.group(2)).strip()
    return ""


def extract_event_fields(audit_record):
    #Recursively flatten and indexes every key and value in file audit records,
    #prioritizing executed_command to ensure registry paths and TTPs are captured.
    
    normalized = {}
    all_text_parts = []
    
    def flatten_and_collect(d):
        if isinstance(d, dict):
            for k, v in d.items():
                normalized[str(k).lower()] = v
                normalized[str(k)] = v
                if isinstance(v, (str, int, float, bool)):
                    all_text_parts.append(str(v))
                elif isinstance(v, (dict, list)):
                    flatten_and_collect(v)
        elif isinstance(d, list):
            for item in d:
                if isinstance(item, (str, int, float, bool)):
                    all_text_parts.append(str(item))
                elif isinstance(item, (dict, list)):
                    flatten_and_collect(item)

    if isinstance(audit_record, dict):
        flatten_and_collect(audit_record)

    full_corpus = " ".join(all_text_parts)
    normalized["_FullCorpus"] = full_corpus

    # CRITICAL FIX: Prioritize executed_command over the truncated Sysmon child command_line
    command_line = (
        audit_record.get("executed_command") or 
        audit_record.get("raw_ttpnt_command") or 
        audit_record.get("command_line") or 
        audit_record.get("CommandLine") or 
        full_corpus)
    
    service_file_name = (
        audit_record.get("ServiceFileName") or 
        audit_record.get("service_file_name") or 
        normalized.get("servicefilename") or 
        command_line)

    #Extract TargetObject directly from the full executed command string
    target_obj = (
        audit_record.get("TargetObject") or 
        audit_record.get("target_object") or 
        extract_target_object_from_cmd(command_line) or
        extract_target_object_from_cmd(audit_record.get("executed_command")))

    normalized["CommandLine"] = command_line
    normalized["ServiceFileName"] = service_file_name
    normalized["Image"] = audit_record.get("image_path") or audit_record.get("Image") or full_corpus
    normalized["ParentImage"] = audit_record.get("ParentImage") or audit_record.get("parent_image") or full_corpus
    normalized["TargetObject"] = target_obj
    normalized["EventID"] = str(audit_record.get("event_id", audit_record.get("EventID", "")))
    normalized["Channel"] = audit_record.get("log_channel", "") or audit_record.get("LogName", "")
    normalized["ExecutionType"] = audit_record.get("execution_type", "native")
    normalized["PESimulation"] = audit_record.get("pe_simulation", False)

    return normalized


def match_field_condition(modifiers, expected, actual, normalized_fields=None):
    #Matches values using standard Sigma modifiers, checking both specific fields
    
    actual_str = normalize_cmd(str(actual)).lower()
    corpus_str = normalize_cmd(str(normalized_fields.get("_FullCorpus", ""))).lower() if normalized_fields else ""
    mod_str = "|".join(modifiers).lower()

    def check_match(val, target_str, full_corpus):
        val_clean = normalize_cmd(str(val)).lower()
        if "endswith" in mod_str:
            return target_str.endswith(val_clean) or full_corpus.endswith(val_clean)
        if "startswith" in mod_str:
            return target_str.startswith(val_clean) or full_corpus.startswith(val_clean)
        if "contains" in mod_str:
            return val_clean in target_str or val_clean in full_corpus
        return val_clean == target_str or val_clean in full_corpus

    if isinstance(expected, list):
        if "all" in modifiers:
            return all(check_match(e, actual_str, corpus_str) for e in expected)
        else:
            return any(check_match(e, actual_str, corpus_str) for e in expected)

    return check_match(expected, actual_str, corpus_str)


def evaluate_selection_block(sel_block, normalized_fields):
    #Evaluates a selection block against normalized fields and the event corpus
    if isinstance(sel_block, list):
        return any(evaluate_selection_block(sub_block, normalized_fields) for sub_block in sel_block)

    if not isinstance(sel_block, dict):
        return False

    for field_expr, expected_val in sel_block.items():
        if field_expr in ["EventID", "condition"]:
            continue

        parts = field_expr.split("|")
        field_name = parts[0]
        modifiers = parts[1:]

        actual_val = normalized_fields.get(field_name, normalized_fields.get("_FullCorpus", ""))

        if not match_field_condition(modifiers, expected_val, actual_val, normalized_fields):
            return False

    return True


def evaluate_payload(rule, event_record):
    #Evaluates event records against Sigma rules, dynamically parsing and
    #enforcing the rule's actual condition (including wildcards and exclusions)
    #rather than short-circuit on first matching block
    rule_title = rule.get("title", "Unnamed Rule")
    record_tid = event_record.get("technique_id", "").lower().strip()
    record_tid_clean = record_tid.replace(".", "")
    
    rule_tags = [str(t).lower().replace(".", "").replace("attack.", "") for t in rule.get("tags", [])]
    if rule_tags:
        matched_tag = any(record_tid_clean in tag or tag in record_tid_clean for tag in rule_tags)
        if not matched_tag:
            return False, "Technique tag mismatch (Record: {}, Tags: {})".format(record_tid_clean, rule_tags)

    detection = rule.get("detection", {})
    if not detection:
        return False, "No detection section"

    normalized_fields = extract_event_fields(event_record)
    is_synthetic = normalized_fields["ExecutionType"] == "synthetic"

    logsource = rule.get("logsource", {})
    
    rule_event_id = None
    selection_val = detection.get("selection")
    if isinstance(selection_val, dict):
        rule_event_id = selection_val.get("EventID")
    elif isinstance(selection_val, list):
        for item in selection_val:
            if isinstance(item, dict) and "EventID" in item:
                rule_event_id = item.get("EventID")
                break

    if not rule_event_id:
        def_val = logsource.get("definition")
        def_event_id = def_val.get("EventID") if isinstance(def_val, dict) else None
        rule_event_id = def_event_id or logsource.get("event_id")

    eid_matched = True
    if rule_event_id and not is_synthetic:
        if str(rule_event_id) != str(normalized_fields["EventID"]):
            eid_matched = False

    selection_keys = [k for k in detection.keys() if k != "condition"]
    if not selection_keys:
        return False, "No selection blocks found"

    #1 Evaluate every selection block independently
    selection_results = {}
    for sel_key in selection_keys:
        sel_block = detection.get(sel_key)
        selection_results[sel_key] = evaluate_selection_block(sel_block, normalized_fields)

    #2 Parse and enforce rules condition block accurately with full wildcard support
    condition_str = str(detection.get("condition", "")).lower().strip()
    condition_passed = False

    if not condition_str:
        #Default Sigma behavior: all selection blocks must evaluate to True
        condition_passed = all(selection_results.values())
    else:
        try:
            safe_cond = condition_str

            #Handle Sigma wildcard quantifiers (e.g., "1 of filter_main_*", "not 1 of filter_optional_*", "all of selection_*")
            def evaluate_wildcard(match):
                negation = bool(match.group(1))
                quantifier = match.group(2).lower()
                prefix = match.group(3).lower()
                
                matching_keys = [k for k in selection_results.keys() if k.lower().startswith(prefix)]
                if not matching_keys:
                    res = False
                else:
                    if "all" in quantifier:
                        res = all(selection_results[k] for k in matching_keys)
                    else: # "1", "any"
                        res = any(selection_results[k] for k in matching_keys)
                    
                return str(not res if negation else res)

            #Regex pattern to catch expressions like: [not] [1|all|any] of prefix_*
            safe_cond_processed = re.sub(r'(not\s+)?(1|all|any)\s+of\s+([a-z0-9_]+)\*', evaluate_wildcard, safe_cond)

            #Replace exact block names with their boolean results (longest keys first to avoid partial substring bugs)
            sorted_keys = sorted(selection_results.keys(), key=len, reverse=True)
            for k in sorted_keys:
                safe_cond_processed = re.sub(r'\b' + re.escape(k.lower()) + r'\b', str(selection_results[k]), safe_cond_processed)

            #Normalize python logic operators for safe eval
            safe_cond_processed = safe_cond_processed.replace("and", " and ").replace("or", " or ").replace("not", " not ")
            
            condition_passed = bool(eval(safe_cond_processed, {"__builtins__": {}}, {}))
        except Exception as e:
            print("   [DEBUG] Condition evaluation error for rule '{}': {}".format(rule_title, e))
            condition_passed = all(selection_results.values())

    if condition_passed:
        return True, "SIGMA RULE MATCHED SUCCESSFUL!"

    if not eid_matched:
        return False, "Event ID mismatch (Rule EID: {}, Record EID: {})".format(rule_event_id, normalized_fields['EventID'])

    return False, "Condition failed for rule '{}'".format(rule_title)

def perform_three_way_sanity_check(audit_record, matched_rule):
    # Compares Raw TTPnt -> Executed Payload -> Sigma Rule Selection criteria
    raw_cmd_val = audit_record.get('native_test_command') if isinstance(audit_record.get('native_test_command'), str) else audit_record.get('raw_ttpnt_command')
    raw_cmd_display = raw_cmd_val if isinstance(raw_cmd_val, str) and raw_cmd_val else 'N/A'
    exec_payload = audit_record.get('executed_command', audit_record.get('command_line', 'N/A'))

    print('\n[--- 3-WAY SANITY CHECK ---]')
    print("  {}1. Raw TTPnt Command   :{} {}".format(CYAN, RESET, raw_cmd_display))
    print("  {}2. Executed Payload  :{} {}".format(CYAN, RESET, exec_payload))

    if matched_rule:
        rule_title = matched_rule.get('title', 'Unknown Rule')
        selections = matched_rule.get('detection', {})
        print("  {}3. Matched Sigma Rule:{} {}".format(CYAN, RESET, rule_title))
        print('     {}Rule Conditions   :{} {}'.format(CYAN, RESET, selections.get("condition", "N/A")))
    else:
        print('  {}3. Matched Sigma Rule:{} {}NONE (Telemetry Gap){}'.format(CYAN, RESET, RED, RESET))
    print('----------------------------\n')




def update_historical_dashboard(audit_path, total_evaluated, matched_records, coverage_percentage, ttps_matched, ttps_gapped, audit_records=None):
    dashboard_dir = "config"
    dashboard_file = os.path.join(dashboard_dir, "dashboard_history.json")
    os.makedirs(dashboard_dir, exist_ok=True)

    if audit_records is None:
        with open(audit_path, "r", encoding="utf-8") as f:
            loaded = json.load(f)
        audit_records = loaded if isinstance(loaded, list) else []

    unmatched_gaps = total_evaluated - matched_records
    coverage_pct = round(coverage_percentage, 1)
    execution_mode = "NATIVE" if any(r.get("execution_type") == "native" for r in audit_records) else "SYNTHETIC"

    evasions = []
    for r in audit_records:
        if r.get("replayed"):
            cmd = r.get("command_line") or r.get("executed_command") or r.get("command") or r.get("payload") or ""
            evasions.append({
                "technique_id": r.get("technique_id") or r.get("technique") or "UNKNOWN",
                "command": cmd,
                "outcome": r.get("_evasion_outcome", "EVADED")})

    run_entry = {
        "timestamp": datetime.now().isoformat(),
        "mode": execution_mode,
        "ttps_matched": list(set(ttps_matched)),
        "ttps_gapped": list(set(ttps_gapped)),
        "evasions": evasions,
        "total_evaluated": total_evaluated,
        "successful_matches": matched_records,
        "unmatched_gaps": unmatched_gaps,
        "coverage_percentage": coverage_pct,
        "audit_source": os.path.basename(audit_path)}

    history = []
    if os.path.exists(dashboard_file):
        with open(dashboard_file, "r", encoding="utf-8") as f:
            try:
                history = json.load(f)
            except json.JSONDecodeError:
                history = []

    history.append(run_entry)

    with open(dashboard_file, "w", encoding="utf-8") as f:
        json.dump(history, f, indent=4)

    print("[+] Historical Dashboard Updated | Matched: {} | Gapped: {} | Evasions: {} ({}% coverage)".format(
        ttps_matched, ttps_gapped, len(evasions), coverage_pct))


def validate_audit_file(audit_file_path, rules_path):
    #Batch validates audit logs against Sigma rules with strict command-level tracking and PE-simulation metadata
    try:
        with open(audit_file_path, "r", encoding="utf-8") as f:
            audit_records = json.load(f)
    except Exception as e:
        print("[-] Error loading audit log '{}': {}".format(audit_file_path, e))
        return

    rules_list = load_rules(rules_path)
    if not rules_list:
        print("[-] No valid Sigma rules found.")
        return

    print("\n[=== VALIDATING {} AUDIT RECORDS AGAINST {} RULES ===]".format(len(audit_records), len(rules_list)))

    total_evaluated = len(audit_records)
    matched_records = 0
    unmatched_records = 0
    technique_stats = {}
    ttps_matched = []
    ttps_gapped = []

    for record in audit_records:
        exec_type = record.get('execution_type', 'native')
        
        # EXCLUDE ENVIRONMENTAL ANOMALIES & FRAMEWORK SKIPS FROM GAPS
        if exec_type == 'env_anomaly' or exec_type.startswith('skipped_'):
            payload_msg = (record.get('payload_msg') or record.get('payload') or 'Prerequisite Missing or Framework Skipped')
            print("    [*]{}[EXCLUDED]{} [{}] '{}' -> Framework Exclusion ({})".format(YELLOW, RESET, record.get('technique_id'), record.get('test_name'), exec_type))
            print('        [!]{}Reason {}: {}{}{}'.format(RED, RESET, YELLOW, payload_msg, RESET))
            continue
        
        tech_id = record.get("technique_id") or record.get("technique", "UNKNOWN")
        test_name = record.get("test_name", "Unknown Test")
        command_line = (record.get("command_line") or record.get("CommandLine") or record.get("payload", ""))
        is_synth = record.get("execution_type") == "synthetic"
        is_pe_sim = record.get("pe_simulation", False)

        if tech_id not in technique_stats:
            technique_stats[tech_id] = {"total": 0, "matched": 0, "details": []}
        
        technique_stats[tech_id]["total"] += 1

        matched_any = False
        matched_rule_obj = None

        for rule in rules_list:
            success, fail_reason = evaluate_payload(rule, record)
            rule_title = rule.get("title", "Unnamed Rule")
            if success:
                if is_synth:
                    mode_label = "{}[SYNTHETIC (PE-LESS)]{}".format(YELLOW, RESET) if is_pe_sim else "{}[SYNTHETIC MATCH]{}".format(GREEN, RESET)
                else:
                    mode_label = "{}[MATCH]{}".format(GREEN, RESET)
                print("    {}[+]{} {} [{}] {} -> MATCHED Rule: '{}'".format(GREEN, RESET, mode_label, tech_id, test_name, rule_title))
                matched_any = True
                matched_rule_obj = rule
                break
            else:
                pass

        #Trigger 3-way sanity check if enabled via CLI flag
        if getattr(args, "sanity_check", False):
            perform_three_way_sanity_check(record, matched_rule_obj)

        record["_evasion_outcome"] = "DETECTED" if matched_any else "EVADED"

        #Track matches vs gaps accurately after evaluation
        if matched_any:
            matched_records += 1
            technique_stats[tech_id]["matched"] += 1
            technique_stats[tech_id]["details"].append({"command": command_line, "status": "MATCH", "pe_sim": is_pe_sim})
            if tech_id not in ttps_matched:
                ttps_matched.append(tech_id)
        else:
            unmatched_records += 1
            print("    {}[-]{} [{}] {} -> {}NO MATCHING RULES{}".format(RED, RESET, tech_id, test_name, RED, RESET))
            technique_stats[tech_id]["details"].append({"command": command_line, "status": "GAP", "pe_sim": is_pe_sim})
            if tech_id not in ttps_gapped:
                ttps_gapped.append(tech_id)

    #Render Coverage Summary Report
    coverage_percentage = (matched_records / total_evaluated * 100) if total_evaluated > 0 else 0

    update_historical_dashboard(
    audit_path=args.audit,
    total_evaluated=total_evaluated,
    matched_records=matched_records,
    coverage_percentage=coverage_percentage,
    ttps_matched=ttps_matched,
    ttps_gapped=ttps_gapped,
    audit_records=audit_records)

    print("\n" + CYAN + "=" * 65 + RESET)
    print(CYAN + "         [DETECTION COVERAGE REPORT]             " + RESET)
    print(CYAN + "=" * 65 + RESET)
    print(" Technique-Level Breakdown:")
    
    for tech, stats in reversed(list(technique_stats.items())):
        tech_total = stats["total"]
        tech_matched = stats["matched"]
        tech_pct = (tech_matched / tech_total * 100) if tech_total > 0 else 0
        status_icon = "{}[+]{}".format(GREEN, RESET) if tech_pct == 100 else "{}[-]{}".format(RED, RESET)
        
        print("\n    {status_icon} Technique: {cyan}{tech}{reset} — {matched}/{total} matched ({pct:.1f}%)".format(
             status_icon=status_icon, cyan=CYAN, tech=tech, reset=RESET, matched=tech_matched, total=tech_total, pct=tech_pct))
      
    print("-" * 65)
    print(" * Total Commands Evaluated      : {}".format(total_evaluated))
    print(" * Successful Command Matches    : {}{}{}".format(GREEN, matched_records, RESET))
    print(" * Unmatched Commands (Gaps)     : {}{}{}".format(RED, unmatched_records, RESET))
    print(" * Overall Execution Coverage    : {}{:.1f}%{}".format(CYAN, coverage_percentage, RESET))
    print(CYAN + "=" * 65 + "\n" + RESET)

    #Generate Markdown Report directly from definitive auditor results
    #generate_markdown_report(audit_records, technique_stats, total_evaluated, matched_records, coverage_percentage)

    generate_markdown_report(
        audit_records,
        technique_stats,
        total_evaluated,
        matched_records,
        coverage_percentage,
        audit_source_path=audit_file_path)

if __name__ == "__main__":

    # Enable ANSI escape sequences on Windows terminals using existing os import
    if os.name == "nt":
        os.system("")
        
    # Only show the banner if not triggered automatically by ttpnt.py
    if not os.environ.get("TTPNT_SILENT"):
        print_banner()
    print("[*] Starting Log Audit & Detection Validation...")
        
    parser = argparse.ArgumentParser(description="Sigma Rule Engine Validator")
    parser.add_argument("--audit", type=str, required=True, help="Path to audit JSON file")
    parser.add_argument("--rules", type=str, default="config/sigma_rules", help="Path to Sigma rule directory")
    parser.add_argument("--sanity-check", action="store_true", help="Enable 3-way sanity check lineage tracking")

    args = parser.parse_args()
    validate_audit_file(args.audit, args.rules)
