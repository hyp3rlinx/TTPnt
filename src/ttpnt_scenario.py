#src/ttpnt_scenario.py
import argparse
import json
from pathlib import Path
import re
import sys

# Part of TTPnt v1 - Scenario Builder Helper for adversary behavior emulation,
# Evasion & Detection Framework.
# By John Page (aka hyp3rlinx) Copyright (c) 2026
#
# hyp3rlinx.altervista.org
# https://x.com/hyp3rlinx
#
# Generates scenario JSON definitions from the TTPnt technique library for
# repeatable multi-step emulation runs and audit validation.
#
# DISCLAIMER: Authorized defensive/detection testing only; explicit permission
# required. Detection results reflect point-in-time test conditions and do not
# guarantee coverage. See README for full disclaimer; by continuing you
# accept full responsibility. Provided "AS IS" with no warranty; author is
# not liable for misuse, damage, or legal violations.
# =============================================================================

SCRIPT_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = SCRIPT_DIR.parent if SCRIPT_DIR.name == "src" else SCRIPT_DIR
SCENARIOS_DIR = PROJECT_ROOT / "scenarios"

if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from ttpnt import load_library


def next_scenario_id(scenarios_dir):
    max_num = 0
    if scenarios_dir.exists():
        for path in scenarios_dir.glob("scenario-*.json"):
            match = re.match(r"^scenario-(\d+)$", path.stem, re.IGNORECASE)
            if match:
                max_num = max(max_num, int(match.group(1)))
    return "scenario-{:03d}".format(max_num + 1)


def resolve_step(lib, tid_query, test_query=None, delay=2):
    tid_upper = tid_query.strip().upper()
    tech_key = tid_upper if tid_upper in lib else next((k for k in lib.keys() if k.startswith(tid_upper)), None )
    if not tech_key:
        raise ValueError("Technique '{}' not found in library.".format(tid_query))

    tests = lib[tech_key].get("tests", [])
    if not tests:
        raise ValueError("No tests found for technique '{}'.".format(tech_key))

    if test_query:
        matched = next((t for t in tests if test_query.lower() in t.get("name", "").lower()), None)
        if not matched:
            raise ValueError("No test matching '{}' under {}.".format(test_query, tech_key))
        chosen = matched
    else:
        chosen = next((t for t in tests if not any(ex in t.get("name", "").lower()
                    for ex in ["esxi", "vmware", "linux", "macos"])), tests[0] )

    return {"tech_id": tech_key, "test_name": chosen["name"], "time_offset_seconds": delay }


def main():
    parser = argparse.ArgumentParser(description="Generate TTPnt scenario JSON files.")
    parser.add_argument("--id", default=None, help="Optional Scenario ID (auto-assigned if omitted)")
    parser.add_argument("--name", default=None, help="Optional Scenario title (auto-generated if omitted)")
    parser.add_argument("--desc", default="", help="Optional scenario description")
    parser.add_argument("--steps",required=True, help="Comma-separated TTPs or TTP:TestSubstring, e.g. T1082 or T1059.001,T1546.013:Profile")
    parser.add_argument("--delay", type=int, default=2, help="Seconds between steps")
    args = parser.parse_args()

    lib = load_library()
    sequence = []

    for idx, raw_step in enumerate(args.steps.split(","), start=1):
        item = raw_step.strip()
        if not item:
            continue
        if ":" in item:
            tid_part, test_part = item.split(":", 1)
        else:
            tid_part, test_part = item, None

        resolved = resolve_step(lib, tid_part.strip(),test_part.strip() if test_part else None, args.delay)
        sequence.append({
            "step": idx,
            "tech_id": resolved["tech_id"],
            "test_name": resolved["test_name"],
            "time_offset_seconds": resolved["time_offset_seconds"]})
        
    if not sequence:
        raise ValueError("No valid steps found in --steps.")
    
    SCENARIOS_DIR.mkdir(parents=True, exist_ok=True)
    scenario_id = args.id.strip() if args.id else next_scenario_id(SCENARIOS_DIR)
    scenario_name = (args.name.strip() if args.name else "Chain: {}".format(", ".join(s["tech_id"] for s in sequence)))

    out_path = SCENARIOS_DIR / "{}.json".format(scenario_id)
    payload = {
        "scenario_id": scenario_id,
        "name": scenario_name,
        "description": args.desc.strip(),
        "sequence": sequence }

    with open(out_path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2)

    print("[+] Wrote '{}' ({}) -> {}".format(scenario_id, scenario_name, out_path))
    print("    Run with: python src\\ttpnt.py --scenario {} --cleanup --auto-audit".format(scenario_id))


if __name__ == "__main__":
    main()
