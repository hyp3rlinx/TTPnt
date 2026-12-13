import argparse
import glob
import json
import os
import shutil
import sys
import time


DEFAULT_AUDIT_DIR = "audit_logs"
DEFAULT_DASHBOARD_JSON = "config/dashboard_history.json"

# Part of TTPnt v1 - Audit log cleanup and history updater for Windows.
# By John Page (aka hyp3rlinx) Copyright (c) 2026
#
# hyp3rlinx.altervista.org
# https://x.com/hyp3rlinx
#
# Purges old TTPnt audit logs and reports, and updates dashboard history.
#
# =============================================================================
# DISCLAIMER: Authorized defensive/detection testing only; explicit permission
# required. Detection results reflect point-in-time test conditions and do not
# guarantee coverage. See README for full disclaimer; by continuing you
# accept full responsibility. Provided "AS IS" with no warranty; author is
# not liable for misuse, damage, or legal violations.
# =============================================================================

def print_purge_options(default_keep=30):
    print("\n=== TTPnt Audit Purge Options ===")
    print("  --keep N          Keep newest N audit files (default: {})".format(default_keep))
    print("  --max-age-days N  Delete audit files older than N days")
    print("  --dry-run         Preview deletions without removing files or syncing dashboard")
    print("\nExample:")
    print("  python src/ttpnt.py --purge-audits --keep 20 --dry-run")


def purge_audit_reports(audit_dir=DEFAULT_AUDIT_DIR, keep_latest=30, max_age_days=None,
                       dashboard_file=DEFAULT_DASHBOARD_JSON, dry_run=False, show_options=False):
    
    if show_options:
        print_purge_options(default_keep=keep_latest)
        return

    files = glob.glob(os.path.join(audit_dir, "audit_*.json"))
    files.sort(key=lambda p: os.path.getmtime(p), reverse=True)

    now = time.time()
    max_age_sec = (max_age_days * 86400) if max_age_days is not None else None
    removed_count = 0

    for idx, path in enumerate(files):
        over_count = keep_latest is not None and idx >= keep_latest
        over_age = max_age_sec is not None and (now - os.path.getmtime(path)) > max_age_sec
        if over_count or over_age:
            if dry_run:
                print("[*] [DRY-RUN] Would remove: {}".format(path))
            else:
                try:
                    os.remove(path)
                    removed_count += 1
                    print("[+] Removed old audit: {}".format(path))
                except OSError as exc:
                    print("[!] Failed to remove {}: {}".format(path, exc))

    if removed_count == 0:
        print("[*] No audit files removed; skipping dashboard JSON sync.")
        return

    if dashboard_file and not dry_run and os.path.isfile(dashboard_file):
        try:
            with open(dashboard_file, "r", encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, json.JSONDecodeError) as exc:
            print("[!] Failed to read dashboard JSON {}: {}".format(dashboard_file, exc))
            return

        shutil.copy2(dashboard_file, dashboard_file + ".bak")
        remaining = set(os.path.basename(p) for p in glob.glob(os.path.join(audit_dir, "audit_*.json")))

        if isinstance(data, list):
            before = len(data)
            filtered = []
            for row in data:
                if not isinstance(row, dict):
                    filtered.append(row)
                    continue
                src_val = row.get("audit_source") or row.get("file")
                if not src_val:
                    filtered.append(row)
                    continue
                if os.path.basename(str(src_val)) in remaining:
                    filtered.append(row)
            data = filtered
            
            with open(dashboard_file, "w", encoding="utf-8") as fh:
                json.dump(data, fh, indent=2)
            print("[+] Pruned dashboard entries: {} -> {} (backup: {}.bak)".format(before, len(data), dashboard_file))


def main():
    parser = argparse.ArgumentParser(description="Purge old TTPnt audit JSON files and sync dashboard JSON.")
    parser.add_argument("--keep", type=int, default=30, help="Number of newest audit files to keep")
    parser.add_argument("--max-age-days", type=float, default=None, help="Delete audit files older than N days")
    parser.add_argument("--dry-run", action="store_true", help="Preview deletions without removing files")

    if len(sys.argv) == 1:
        print_purge_options()
        return 0    

    args = parser.parse_args()
    if args.keep < 0:
        print("[!] --keep must be non-negative.")
        return 1
    if args.max_age_days is not None and args.max_age_days < 0:
        print("[!] --max-age-days must be non-negative.")
        return 1

    has_explicit_args = any(flag in sys.argv for flag in ("--keep", "--max-age-days", "--dry-run"))

    purge_audit_reports(
        audit_dir=DEFAULT_AUDIT_DIR,
        keep_latest=args.keep,
        max_age_days=args.max_age_days,
        dashboard_file=DEFAULT_DASHBOARD_JSON,
        dry_run=args.dry_run,
        show_options=not has_explicit_args)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
