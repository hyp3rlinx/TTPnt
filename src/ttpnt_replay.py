#src/ttpnt_replay.py
import argparse
import datetime
import glob
import json
import os
import subprocess
import sys

# Part of TTPnt v1 - Replay and evasion command runner for Windows.
# By John Page (aka hyp3rlinx) Copyright (c) 2026
#
# hyp3rlinx.altervista.org
# https://x.com/hyp3rlinx
#
# Replays TTPnt audit logs with modified or obfuscated commands to isolate
# and test detection evasion techniques. Dual-use tooling for red teams and
# attackers testing evasion.
#
# =============================================================================
# DISCLAIMER: Authorized defensive/detection testing only; explicit permission
# required. Detection results reflect point-in-time test conditions and do not
# guarantee coverage. See README for full disclaimer; by continuing you
# accept full responsibility. Provided "AS IS" with no warranty; author is
# not liable for misuse, damage, or legal violations.
# =============================================================================

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DEFAULT_RULES_DIR = os.path.join(PROJECT_ROOT, "config", "sigma_rules")

# Deliberately locked to synthetic mode for safety during replay testing.
# A developer must explicitly edit this constant to allow native execution.
AUDITOR_SCRIPT = os.path.join(PROJECT_ROOT, "src", "ttpnt_auditor.py")
REPLAY_MODE = "synthetic"

GREEN = "\033[92m"
RED = "\033[91m"
CYAN = "\033[96m"
RESET = "\033[0m"


def find_latest_audit_file(search_dir):
    pattern = os.path.join(search_dir, "audit_*.json")
    matches = glob.glob(pattern)
    if not matches:
        return None
    matches.sort(key=lambda p: os.path.getmtime(p))
    return matches[-1]


def resolve_target_test_label(entry):
    for key in ("test_name", "name", "atomic_name"):
        if entry.get(key):
            return str(entry.get(key))
    return ""


def resolve_audit_path(audit_arg):
    if audit_arg:
        expanded = os.path.abspath(os.path.expanduser(audit_arg))
        if os.path.isdir(expanded):
            return find_latest_audit_file(expanded)
        return expanded

    search_dirs = [os.path.abspath(os.getcwd()), PROJECT_ROOT, os.path.join(PROJECT_ROOT, "audit_logs")]
    for folder in search_dirs:
        if os.path.isdir(folder):
            found = find_latest_audit_file(folder)
            if found:
                return found
    return None


def load_audit_entries(audit_path):
    with open(audit_path, "r", encoding="utf-8") as fh:
        data = json.load(fh)

    if isinstance(data, list):
        return data, None, data
    if isinstance(data, dict):
        for key in ("records", "entries", "audits", "events"):
            if isinstance(data.get(key), list):
                return data[key], key, data
    return [], None, data



def pick_base_entry(entries, index):
    if not entries:
        return None
    if index < -len(entries) or index >= len(entries):
        raise IndexError("Audit record index {} out of range (total: {}).".format(index, len(entries)))
    return entries[index]


def extract_command_text(entry):
    for key in ("command", "cmd", "command_line", "cmdline", "executed_command"):
        val = entry.get(key)
        if val:
            return str(val), key
    return "", None


def print_base_entry(audit_path, entries, index, entry):
    resolved_idx = index if index >= 0 else len(entries) + index
    ttp_id = entry.get("technique_id") or entry.get("ttp") or entry.get("attack_technique") or "N/A"
    test_name = entry.get("test_name") or entry.get("name") or "N/A"
    cmd_str, cmd_key = extract_command_text(entry)
    tokens = cmd_str.split() if cmd_str else []

    print("[*] Audit File : {}".format(audit_path))
    print("[*] Record     : {} (of {})".format(resolved_idx, len(entries)))
    print("[*] Technique  : {}".format(ttp_id))
    print("[*] Test Name  : {}".format(test_name))
    print("[*] Tweak Cmd  : {}".format(cmd_str if cmd_str else "<empty in record>"))
    if cmd_str:
        print("    Source Key : {}".format(cmd_key))
        print("    Binary     : {}".format(tokens[0]))
        print("    Args       : {}".format(" ".join(tokens[1:]) if len(tokens) > 1 else "<none>"))
        print("[*] Hints      : casing, quotes/spaces, full/env path, cmd.exe /c or ^ caret, or alt tool")
    if len(entries) > 1:
        print("[*] Tip        : Use --index 0..{} to pick another record.".format(len(entries) - 1))
    print("[*] Next Step  : python src\\ttpnt_replay.py --audit-file \"{}\" --index {} --evasion-cmd \"{}\"".format(
        audit_path, resolved_idx, cmd_str))


def build_replayed_entry(base_entry, evasion_cmd, replay_mode="synthetic"):
    replayed = dict(base_entry)

    base_cmd = (
        base_entry.get("command_line")
        or base_entry.get("command")
        or base_entry.get("executed_command")
        or "")

    replayed["command"] = evasion_cmd
    replayed["command_line"] = evasion_cmd
    replayed["executed_command"] = evasion_cmd
    replayed["native_test_command"] = evasion_cmd

    if base_cmd and isinstance(replayed.get("payload"), str):
        replayed["payload"] = replayed["payload"].replace(base_cmd, evasion_cmd)

    replayed.pop("original_command", None)

    replayed["timestamp"] = datetime.datetime.now().isoformat()
    replayed["replay_mode"] = replay_mode
    replayed["replayed"] = True
    return replayed


def write_replay_file(source_audit_path, replayed_entry, output_file=None):
    if output_file:
        out_path = os.path.abspath(output_file)
    else:
        base_dir = os.path.dirname(os.path.abspath(source_audit_path))
        stem, ext = os.path.splitext(os.path.basename(source_audit_path))
        ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        out_path = os.path.join(base_dir, "{}_replay_{}{}".format(stem, ts, ext or ".json"))

    with open(out_path, "w", encoding="utf-8") as f:
        json.dump([replayed_entry], f, indent=2)

    return out_path


def run_auto_audit(replay_audit_path, rules_dir):
    cmd = [sys.executable, AUDITOR_SCRIPT, "--audit", replay_audit_path, "--rules", rules_dir]
    print("[*] Running auto-audit via: {}".format(" ".join(cmd)))
    res = subprocess.run(cmd, check=False)
    return res.returncode


def build_parser():
    parser = argparse.ArgumentParser(
        description="Adversary command replay helper for evasion testing and synthetic Sigma detection validation")
    parser.add_argument(
        "--audit-file",
        default=None,
        help="Path to audit_*.json file or directory containing audit_*.json")
    parser.add_argument(
        "--index",
        type=int,
        default=-1,
        help="Record index in the audit file to use as base (default: -1, latest entry)")
    parser.add_argument(
        "--evasion-cmd",
        default=None,
        help="Modified command string to evaluate in synthetic replay mode")
    parser.add_argument(
        "--show",
        action="store_true",
        help="Display the selected prior command without appending a replay entry")
    parser.add_argument(
        "--no-audit",
        action="store_true",
        help="Write the replayed audit entry without running automated detection validation")
    return parser


def main():
    if os.name == "nt":
        os.system("")

    parser = build_parser()
    if len(sys.argv) == 1:
        parser.print_help()
        return 0

    try:
        args = parser.parse_args()
    except SystemExit as exc:
        if exc.code not in (0, None) and len(sys.argv) > 1:
            print("[-] Argument parse error. On Windows cmd.exe, escape inner quotes with \\\" or wrap the full --evasion-cmd in double quotes.")
        raise

    audit_path = resolve_audit_path(args.audit_file)
    if not audit_path or not os.path.exists(audit_path):
        if args.audit_file:
            checked = os.path.abspath(os.path.expanduser(args.audit_file))
        else:
            checked = os.path.abspath(os.getcwd())
        print("[-] Audit file or matching audit_*.json not found at: {}".format(checked))
        return 1

    entries, wrapper_key, raw_data = load_audit_entries(audit_path)
    if not entries:
        print("[-] No audit records found in '{}'.".format(audit_path))
        return 1

    try:
        base_entry = pick_base_entry(entries, args.index)
    except IndexError as exc:
        print("[-] {}".format(exc))
        return 1

    if args.show or not args.evasion_cmd:
        print_base_entry(audit_path, entries, args.index, base_entry)
        if not args.evasion_cmd:
            print("[*] Pass --evasion-cmd \"...\" to create a replay audit file.")
        return 0

    base_cmd_disp=(
        base_entry.get("command_line")
        or base_entry.get("command")
        or base_entry.get("executed_command")
        or "")
    
    replayed = build_replayed_entry(base_entry, args.evasion_cmd, REPLAY_MODE)
    replay_path = write_replay_file(audit_path, replayed)

    ttp_id = replayed.get("technique_id") or replayed.get("ttp") or replayed.get("attack_technique")
    rules_dir = os.environ.get("TTPNT_RULES_DIR") or DEFAULT_RULES_DIR

    print("[+] Wrote replay record to '{}'".format(replay_path))
    print("    Technique  : {}".format(ttp_id or "N/A"))
    print("    Mode       : {}".format(REPLAY_MODE))
    print("    Base Cmd   : {}".format(base_cmd_disp))
    print("    Replay Cmd : {}".format(replayed.get("command", "")))
    print("    Rules Dir  : {}".format(rules_dir))

    if args.no_audit:
        return 0

    target_test = resolve_target_test_label(replayed)
    test_num = replayed.get("test_number") or replayed.get("test_index")
    if target_test and test_num is not None and str(test_num).strip() != "":
        print("[*] Target Test : [{}] {}".format(test_num, target_test))
    elif target_test:
        print("[*] Target Test : {}".format(target_test))

    evasion_cmd = replayed.get("command") or args.evasion_cmd
    if evasion_cmd:
        print("[*] Replay Evasion Cmd : {}{}{}".format(RED, evasion_cmd, RESET))

    rc = run_auto_audit(replay_path, rules_dir)
    if evasion_cmd:
        print("{}[*]{} Replayed Evasion Cmd : {}{}{}".format(CYAN, RESET, RED, evasion_cmd, RESET))
    return rc


if __name__ == "__main__":
    sys.exit(main())
