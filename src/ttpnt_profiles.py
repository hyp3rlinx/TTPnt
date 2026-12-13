# src/ttpnt_profiles.py
import json
from pathlib import Path
from typing import Dict, List, Optional

# Part of TTPnt v1 - Adversary profile manager for Windows.
# By John Page (aka hyp3rlinx) Copyright (c) 2026
#
# hyp3rlinx.altervista.org
# https://x.com/hyp3rlinx
#
# Defines, lists, and manages TTPnt adversary profiles grouping related
# Windows TTPs for structured testing.
#
# DISCLAIMER: Authorized defensive/detection testing only; explicit permission
# required. Detection results reflect point-in-time test conditions and do not
# guarantee coverage. See README for full disclaimer; by continuing you
# accept full responsibility. Provided "AS IS" with no warranty; author is
# not liable for misuse, damage, or legal violations.
# =============================================================================

#Runtime Profile Loader for TTPnt
#Dynamically indexes and queries local JSON profiles from config/profiles/

def _get_profiles_dir(profiles_dir: Optional[Path] = None) -> Path:
    #Resolves the local profiles directory
    if profiles_dir:
        return Path(profiles_dir)
    script_dir = Path(__file__).resolve().parent
    project_root = script_dir.parent if script_dir.name == "src" else script_dir
    return project_root / "config" / "profiles"

def list_profiles(phase_filter: Optional[str] = None, profiles_dir: Optional[Path] = None) -> List[dict]:
    #scans all tactical subdirectories under config/profiles/ and returns a 
    #summary list of available profiles, with an optional phase filter.
    
    target_dir = _get_profiles_dir(profiles_dir)
    profiles_summary = []

    if not target_dir.exists():
        return profiles_summary

    #traverse tactical phase directories (e.g., discovery, credential_access)
    for tactic_dir in target_dir.iterdir():
        if not tactic_dir.is_dir():
            continue

        tactic_key = tactic_dir.name.lower()

        #apply phase filter if specified
        if phase_filter and phase_filter.lower().strip() != tactic_key:
            continue

        #read all JSON files within this tactical directory
        for profile_file in tactic_dir.glob("*.json"):
            try:
                with open(profile_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    
                    profiles_summary.append({
                        "profile_id": data.get("profile_id"),
                        "name": data.get("name"),
                        "tactical_phase": data.get("tactical_phase"),
                        "description": data.get("description"),
                        "technique_ids": data.get("technique_ids", []),
                        "chain_sequence": data.get("chain_sequence", []),
                        "file_path": str(profile_file.resolve())})
            except Exception:
                continue

    return profiles_summary

def get_profile(profile_id: str, profiles_dir: Optional[Path] = None) -> Optional[dict]:
    #Locates and loads the full profile dictionary including the complete test manifest
    #by matching its profile_id across all tactical directories.
    
    target_dir = _get_profiles_dir(profiles_dir)
    target_id = profile_id.lower().strip()

    if not target_dir.exists():
        return None

    #Search recursively through all tactical folders for profile
    for tactic_dir in target_dir.iterdir():
        if not tactic_dir.is_dir():
            continue

        for profile_file in tactic_dir.glob("*.json"):
            try:
                with open(profile_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    if data.get("profile_id", "").lower().strip() == target_id:
                        return data
            except Exception:
                continue

    return None
