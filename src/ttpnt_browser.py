#src/ttpnt_browser.py
import os

# Part of TTPnt v1 - Interactive TTP and profile browser for Windows.
# By John Page (aka hyp3rlinx) Copyright (c) 2026
#
# hyp3rlinx.altervista.org
# https://x.com/hyp3rlinx
#
# Interactively browses and searches TTPnt Windows TTPs, profiles, and
# execution options before running or auditing techniques.
#
# DISCLAIMER: Authorized defensive/detection testing only; explicit permission
# required. Detection results reflect point-in-time test conditions and do not
# guarantee coverage. See README for full disclaimer; by continuing you
# accept full responsibility. Provided "AS IS" with no warranty; author is
# not liable for misuse, damage, or legal violations.
# =============================================================================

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


def run_interactive_menu(library=None):
    
    from ttpnt import load_library
    #Interactive paginated console menu to browse Windows TTPs
    
    if library is None:
        library = load_library()
        
    print("[=== LOADING WINDOWS TTP CATALOG ===]")
    
    #Extract and filter Windows TTPs
    windows_ttps = []
    items = library.items() if isinstance(library, dict) else enumerate(library)
    
    for key, tech_data in items:
        if not isinstance(tech_data, dict):
            continue
        tech_id = tech_data.get("technique_id") or key
        tech_name = tech_data.get("name", "Unknown")
        tests = tech_data.get("tests", []) or tech_data.get("atomic_tests", [])

        # Strict Windows filter: Exclude non-Windows platform tests
        filtered_tests = [
            t for t in tests 
            if not any(excluded in t.get("name", "").lower() for excluded in ["esxi", "vmware", "linux", "macos"])]

        if filtered_tests:
            windows_ttps.append({"technique_id": tech_id, "name": tech_name, "tests": filtered_tests})

    if not windows_ttps:
        print("[-] No Windows TTPs found in library.")
        return

    page_size = 12
    total_items = len(windows_ttps)
    total_pages = (total_items + page_size - 1) // page_size
    current_page = 0

    while True:
        os.system('cls' if os.name == 'nt' else 'clear')
        
        print("=" * 80)
        print_banner()
        print("[*] {}{}TTPnt WINDOWS BASED TTP EMULATION BROWSER{} (Page {} of {} | Total Techniques: {}{}{})".format(RESET, CYAN, RESET, current_page + 1, total_pages, RED, total_items, RESET))
        print("=" * 80)
        print("{:<4} | {:<12} | {:<42} | {:<6}".format('#', 'Technique ID', 'Technique Name', 'Tests'))
        print("-" * 80)

        start_idx = current_page * page_size
        end_idx = min(start_idx + page_size, total_items)

        for idx in range(start_idx, end_idx):
            ttp = windows_ttps[idx]
            display_num = idx + 1
            t_id = ttp["technique_id"]
            t_name = ttp["name"]
            if len(t_name) > 40:
                t_name = t_name[:37] + "..."
            t_count = len(ttp["tests"])
            print("{:<4} | {:<12} | {:<42} | {:<6}".format(display_num, t_id, t_name, t_count))

        print("-" * 80)
        print("[N]ext Page | [P]rev Page | [G]oto Page # | [Q]uit Menu")
        print("=" * 80)
        
        choice = input("[+] Select action or option > ").strip().lower()

        if choice == 'n':
            if current_page < total_pages - 1:
                current_page += 1
            else:
                input("[+] You are on the last page. Press Enter to continue...")
        elif choice == 'p':
            if current_page > 0:
                current_page -= 1
            else:
                input("[+] You are on the first page. Press Enter to continue...")
        elif choice.startswith('g'):
            try:
                page_num = int(input("[+] Enter page number (1-{}): ".format(total_pages))) - 1
                if 0 <= page_num < total_pages:
                    current_page = page_num
                else:
                    input("[!] Invalid page number. Press Enter to continue...")
            except ValueError:
                input("[!] Invalid input. Press Enter to continue...")
        elif choice == 'q':
            print("[!] Exiting TTPnt browser. Goodbye!")
            break
        else:
            try:
                row_num = int(choice) - 1
                if start_idx <= row_num < end_idx:
                    selected_ttp = windows_ttps[row_num]
                    os.system('cls' if os.name == 'nt' else 'clear')
                    print("=== {}TECHNIQUE DETAILS:{} {}{}{} - {} ===".format(CYAN, RESET, RED, selected_ttp['technique_id'], RESET, selected_ttp['name']))
                    for ti, test in enumerate(selected_ttp['tests'], 1):
                        print("\n  [{}] Test Name: {}".format(ti, test.get('name', 'Unnamed Test')))
                        executor = test.get('executor')
                        cmd = test.get('command', '') or (executor.get('command', '') if isinstance(executor, dict) else '') or 'No command found'
                        print("      Command Snippet: {}...".format(cmd[:100]))
                    input("\n[+] Press Enter to return to menu...")
            except ValueError:
                pass

if __name__ == "__main__":
    if os.name == "nt":
        os.system("")
    run_interactive_menu()
