# src/ttpnt_cicd_gate.py
import sys
import os
import subprocess
import argparse
import re
import time
from pathlib import Path

# Part of TTPnt v1 - CI/CD gate runner for Windows.
# By John Page (aka hyp3rlinx) Copyright (c) 2026
#
# hyp3rlinx.altervista.org
# https://x.com/hyp3rlinx
#
# Runs a local, offline pre-push detection gate against modified Sigma
# rules, corresponding TTP profiles, and Sysmon telemetry to enforce
# precision coverage thresholds before allowing a git push.
#
# =============================================================================
# DISCLAIMER: Authorized defensive/detection testing only; explicit permission
# required. Detection results reflect point-in-time test conditions and do not
# guarantee coverage. See README for full disclaimer; by continuing you
# accept full responsibility. Provided "AS IS" with no warranty; author is
# not liable for misuse, damage, or legal violations.
# ============================================================================

try:
    PROJECT_ROOT = Path(__file__).resolve().parent.parent
    sys.path.insert(0, str(PROJECT_ROOT / "src"))

    from ttpnt_profiles import get_profile

    def get_pushed_rules(is_hook):
        # Inspect git diff safely. Falls back to HEAD~1 for local/file-path pushes
        try:
            files = []

            if is_hook:
                stdin_data = sys.stdin.read().strip()
                diff_range = "HEAD~1"  # Safe default fallback for local file remotes

                if stdin_data:
                    for line in stdin_data.splitlines():
                        parts = line.split()
                        if len(parts) >= 4:
                            local_sha, remote_sha = parts[1], parts[3]
                            zero_sha = "0000000000000000000000000000000000000000"
                            if remote_sha != zero_sha:
                                diff_range = "{}..{}".format(remote_sha, local_sha)
                            break

                cmd = ["git", "--no-pager", "diff", "--name-only"] + diff_range.split()
                res = subprocess.run(
                    cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL,
                    cwd=str(PROJECT_ROOT), encoding='utf-8', errors='replace', timeout=3)
                files.extend(res.stdout.splitlines())
            else:
                # Manual CLI execution: check uncommitted working changes (HEAD) + staged changes (--cached) ONLY
                res_head = subprocess.run(
                    ["git", "--no-pager", "diff", "--name-only", "HEAD"],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL,
                    cwd=str(PROJECT_ROOT), encoding='utf-8', errors='replace', timeout=3)
                files.extend(res_head.stdout.splitlines())

                res_cached = subprocess.run(
                    ["git", "--no-pager", "diff", "--cached", "--name-only"],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL,
                    cwd=str(PROJECT_ROOT), encoding='utf-8', errors='replace', timeout=3)
                files.extend(res_cached.stdout.splitlines())

            pushed_rules = [
                f for f in files
                if ("sigma_rules" in f or "ci_fixtures" in f) and f.endswith(".yml")]
            return list(set(pushed_rules))
        except Exception as e:
            print("[-] [CI-GATE WARNING] Git diff check bypassed due to timeout/error: {}".format(e))
            return []

    def profiles_from_rule_files(rule_files):
        profiles = set()
        for file_path in rule_files:
            filename = os.path.basename(file_path)
            # Find any token starting with T followed by numbers (e.g. T1059, T1059.001)
            matches = re.findall(r'(T\d+(?:\.\d+)?)', filename, re.IGNORECASE)
            for m in matches:
                clean = m.lower().replace(".", "_")
                profiles.add("profile_{}".format(clean))
        return list(profiles)

    def run_evaluation(profile_id, min_coverage, mode):
        profile = get_profile(profile_id)
        if not profile:
            print("[-] [CI-GATE] Profile '{}' not found for pushed rule.".format(profile_id))
            return False

        print("\n[=== LOCAL HOST-ONLY CI GATE: {} [{} MODE] ===]".format(profile.get('name', profile_id), mode.upper()))
        print(" Target Threshold : {}% minimum coverage required\n".format(min_coverage))

        cmd = [
            sys.executable,
            str(PROJECT_ROOT / "src" / "ttpnt.py"),
            "--run-profile", profile_id,
            "--mode", mode,
            "--auto-audit",
            "--cleanup"
        ]

        ci_env = os.environ.copy()
        ci_env["TTPNT_RULES_DIR"] = str(PROJECT_ROOT / "config" / "ci_fixtures")
        ci_env["PYTHONIOENCODING"] = "utf-8"

        eval_start_time = time.time() - 1.0  # small buffer for filesystem timestamp resolution

        result = subprocess.run(
            cmd,
            env=ci_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            stdin=subprocess.DEVNULL,
            universal_newlines=True,
            encoding='utf-8',
            errors='replace'
        )

        print(result.stdout)
        if result.stderr:
            print(result.stderr, file=sys.stderr)

        if result.returncode != 0:
            print("[-] [CI-GATE FATAL] Profile execution failed for {}.".format(profile_id))
            return False

        reports_dir = PROJECT_ROOT / "reports"
        report_files = sorted(
            [f for f in reports_dir.glob("ttpnt_report_*.md") if os.path.getmtime(f) >= eval_start_time],
            key=os.path.getmtime,
            reverse=True,
        )

        #reports_dir = PROJECT_ROOT / "reports"
        #report_files = sorted(reports_dir.glob("ttpnt_report_*.md"), key=os.path.getmtime, reverse=True)

        actual_coverage = 0.0
        if report_files:
            latest_report = report_files[0]
            report_content = latest_report.read_text(encoding="utf-8", errors="ignore")
            cov_match = re.search(r'Overall Coverage.*?([\d\.]+)%|Overall Execution Coverage\s*:\s*([\d\.]+)%', report_content, re.IGNORECASE)
            if cov_match:
                actual_coverage = float(cov_match.group(1) or cov_match.group(2))

        print("-----------------------------------------------------------------")
        print(" Pipeline Gate Evaluation Results [{}]:".format(profile_id))
        print("    Required Threshold : {}%".format(min_coverage))
        print("    Achieved Coverage  : {}%".format(actual_coverage))
        print("-----------------------------------------------------------------")

        return actual_coverage >= min_coverage

    def main():
        parser = argparse.ArgumentParser(description="TTPnt Standalone CI/CD Detection Gate")
        parser.add_argument("--profile", type=str, help="Manually force a specific profile ID")
        parser.add_argument("--min-coverage", type=float, default=50.0, help="Minimum Sigma coverage percentage required")
        parser.add_argument("--mode", choices=["native", "synthetic"], default="native", help="Execution mode")
        parser.add_argument("--hook", action="store_true", help="Run in pre-push hook mode")
        args = parser.parse_args()

        mode = os.environ.get("TTPNT_CI_MODE") or args.mode

        if args.profile:
            profiles = [args.profile]
        else:
            print("[*] Inspecting commit diff for newly dropped or modified Sigma rules...")
            rule_files = get_pushed_rules(args.hook)
            if not rule_files:
                print("[*] No new or modified Sigma rules detected. Passing gate instantly.")
                sys.exit(0)

            print("[*] Detected modified rules: {}".format(rule_files))
            profiles = profiles_from_rule_files(rule_files)

        if not profiles:
            print("[*] No mappable execution profiles found for the pushed rules. Passing gate.")
            sys.exit(0)

        print("[*] Mapped profiles to evaluate: {}".format(profiles))

        all_passed = True
        for prof in profiles:
            passed = run_evaluation(prof, args.min_coverage, mode)
            if not passed:
                all_passed = False

        if all_passed:
            print("\n[+] [CI-GATE PASSED] All rule profiles met standards. Exit Code 0.\n")
            sys.exit(0)
        else:
            print("\n[-] [CI-GATE FAILED] Rule profiles failed coverage threshold. Push blocked. Exit Code 1.\n")
            sys.exit(1)

    if __name__ == "__main__":
        main()

except Exception as fatal_err:
    print("\n[-] [CI-GATE CRITICAL EXCEPTION]: {}".format(fatal_err), file=sys.stderr)
    sys.exit(1)
