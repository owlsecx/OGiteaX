from __future__ import annotations

import sys
import time

from . import palette
from .constants import __website__
from .palette import C, clear, color, pause, terminal_width
from .uiprim import banner, err, warn
from .interactive import (
    module_about,
    module_audit_dir,
    module_audit_file,
    module_audit_root,
    module_demo,
    module_explain,
    module_hardening_template,
    module_rules,
    module_scan_local,
    module_settings,
)

# ═══════════════════════════════════════════════════════════════
# MENU
# ═══════════════════════════════════════════════════════════════

_MENU_ITEMS = [("1",  C.GREEN,   "Audit File",           "app.ini / unit / compose / act_runner / nginx"),
    ("2",  C.GREEN,   "Audit Directory",      "custom dir / compose project / extracted gitea dump"),
    ("3",  C.GREEN,   "Audit Offline Root",   "discover & audit a mounted tree"),
    ("4",  C.GREEN,   "Scan This Host",       "find configs locally (read-only)"),
    ("5",  C.MAGENTA, "Hardened Templates",   "app.ini / systemd unit / act_runner / nginx"),
    ("R",  C.MAGENTA, "Rule Catalogue",       "IDs, severity, CWE, ATT&CK"),
    ("E",  C.MAGENTA, "Explain Rule",         "details & remediation for one rule"),
    ("D",  C.BLUE,    "Self-Test Demo",       "weak vs hardened sets"),
    ("S",  C.YELLOW,  "Settings",             "thresholds, filters, masking ..."),
    ("A",  C.YELLOW,  "About",                "version & scoring model"), ("X",  C.RED,     "Exit",                 ""),]

_DISPATCH = {"1": module_audit_file, "2": module_audit_dir, "3": module_audit_root, "4": module_scan_local,
    "5": module_hardening_template, "R": module_rules, "E": module_explain, "D": module_demo,
    "S": module_settings, "A": module_about,}

def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if palette._NO_COLOR else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            try:
                pause()
            except EOFError:
                print()
                sys.exit(0)
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)

