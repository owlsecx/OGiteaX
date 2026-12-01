from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Dict, List, Optional

from .constants import __author__, __version__, __website__
from .palette import C, color
from .uiprim import (
    ask,
    confirm,
    err,
    hint,
    info,
    menu_choice,
    ok,
    print_header,
    progress_bar,
    section,
    spinner_run,
    table,
    warn,
)
from .config import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .findingmodel import SEVERITIES, _SEV_PENALTY, sev_label
from .rules import RULES
from .pathhelpers import Ctx
from .discovery import classify_path, discover, expand_dir
from .scoring import audit_targets, filter_min
from .rendering import render_result, top_actions
from .save import _safe_name, offer_export, offer_save
from .templates import HARDENED_TEMPLATES, explain_rule
from .demo import run_demo

# ═══════════════════════════════════════════════════════════════
# INTERACTIVE MODULES
# ═══════════════════════════════════════════════════════════════

_LAST: Dict[str, Any] = {}

def _ask_path(prompt: str, must_dir: bool = False, allow_dir: bool = False) -> Optional[Path]:
    raw = ask(prompt).strip().strip("'\"")
    if not raw:
        err("No path entered.")
        return None
    p = Path(raw).expanduser()
    if must_dir and not p.is_dir():
        err("Not a directory: " + str(p))
        return None
    if not must_dir and not (p.is_file() or (allow_dir and p.is_dir())):
        err("Not found: " + str(p))
        return None
    return p

def _run_and_show(targets: Dict[str, List[Path]], ctx: Ctx, label: str = "") -> None:
    allp = [p for v in targets.values() for p in v]
    if not allp:
        warn("Nothing to audit.")
        return
    for i, p in enumerate(allp, 1):
        print(progress_bar(i, len(allp), label=ctx.display(p)[-40:]), end="\r")
    print()
    res = spinner_run(lambda: audit_targets(targets, ctx), "auditing")
    _show_result(res, label)

def _show_result(res: Dict[str, Any], label: str) -> None:
    res = filter_min(res, CONFIG.get("min_severity", "info"))
    _LAST["result"] = res
    render_result(res, verbose=True)
    acts = top_actions(res)
    if acts:
        section("Top priority fixes")
        for i, f in enumerate(acts, 1):
            print("  │ " + str(i) + ". " + sev_label(f["severity"]) + " " + f["title"])
    offer_export(res, label)

def _siblings(p: Path, targets: Dict[str, List[Path]], quiet: bool = False) -> None:
    """Pick up the service unit / compose / runner / nginx that usually live beside an app.ini."""
    cands: List[Path] = []
    for up in (p.parent, p.parent.parent, p.parent.parent.parent):
        for n in ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml", "config.yaml",
                  "gitea.service", "forgejo.service", "VERSION", "version.txt"):
            q = up / n
            if q.is_file():
                cands.append(q)
    for q in cands:
        k = classify_path(q)
        if k and q not in targets.get(k, []):
            targets.setdefault(k, []).append(q)
            if not quiet:
                info(k.ljust(8) + " found beside app.ini: " + str(q))

def module_audit_file() -> None:
    print_header("Audit a configuration file (type auto-detected)")
    hint("app.ini · gitea/forgejo .service · docker-compose.yml · act_runner config.yaml · NGINX site · gitea-dump-*")
    p = _ask_path("Path to file")
    if not p:
        return
    kind = classify_path(p) or ("ini" if p.suffix.lower() == ".ini" else None)
    if kind is None:
        err("Cannot determine the file type of " + str(p))
        return
    info("Detected type: " + kind)
    targets: Dict[str, List[Path]] = {kind: [p]}
    if kind == "ini":
        _siblings(p, targets)
    _run_and_show(targets, Ctx(None), _safe_name(str(p)))

def _discover_and_run(base: Path, ctx: Ctx, label: str) -> None:
    info("Discovering Gitea / Forgejo configuration under " + str(base) + " ...")
    found = spinner_run(lambda: discover(base), "discovering")
    n = sum(len(v) for v in found.values())
    if not n:
        warn("No Gitea / Forgejo configuration found under " + str(base))
        return
    for k, v in found.items():
        for f in v:
            ok(k.ljust(9) + " " + ctx.display(f))
    _run_and_show(found, ctx, label)

def module_audit_root() -> None:
    print_header("Audit an offline filesystem tree (--root)")
    hint("e.g. a mounted VM image, a docker volume (/srv/gitea) or a restored backup — absolute paths resolve inside it.")
    p = _ask_path("Root directory", must_dir=True)
    if not p:
        return
    ctx = Ctx(str(p))
    _discover_and_run(ctx.root or p, ctx, _safe_name(str(p)))

def module_audit_dir() -> None:
    print_header("Audit a directory (dump layout / custom dir)")
    hint("Any directory: an extracted `gitea dump`, a GITEA_CUSTOM dir, a compose project …")
    p = _ask_path("Directory", must_dir=True)
    if not p:
        return
    _run_and_show(expand_dir(p), Ctx(None), _safe_name(str(p)))

def module_scan_local() -> None:
    print_header("Scan this host")
    hint("Reads /etc/gitea, /var/lib/gitea, /etc/forgejo, systemd units, /etc/nginx, act_runner … Read-only, no network.")
    if os.name != "nt" and hasattr(os, "geteuid") and os.geteuid() != 0:
        warn("Not running as root — app.ini is usually 0640 root:git and may be unreadable.")
    _discover_and_run(Path("/"), Ctx(None), "localhost")

def module_rules() -> None:
    print_header("Rule catalogue")
    rows = []
    for rid, r in sorted(RULES.items()):
        rows.append([rid, sev_label(r["severity"]), r["category"], r["title"], r["cwe"], r["mitre"]])
    table(["ID", "Severity", "Category", "Title", "CWE", "ATT&CK"], rows, max_col=56)
    print()
    info(str(len(RULES)) + " rules.")

def module_explain() -> None:
    print_header("Explain a rule")
    rid = ask("Rule ID (e.g. OGT-044 or 44)")
    txt = explain_rule(rid) if rid else None
    if not txt:
        err("Unknown rule: " + rid)
        return
    print(color(txt, C.WHITE))

def module_demo() -> None:
    print_header("Self-test demo")
    rc = run_demo(verbose=confirm("Show the full demo reports?", False))
    if rc == 0:
        ok("Demo exit code 0")
    else:
        err("Demo exit code " + str(rc))

_TEMPLATE_MENU = {"1": ("ini", "app.ini (Gitea / Forgejo)"), "2": ("unit", "systemd gitea.service"),
                  "3": ("runner", "act_runner config.yaml"), "4": ("nginx", "NGINX reverse proxy")}

def module_hardening_template() -> None:
    print_header("Hardened configuration templates")
    ch = menu_choice({k: v[1] for k, v in _TEMPLATE_MENU.items()}, "Template")
    if not ch:
        return
    fname, text = HARDENED_TEMPLATES[_TEMPLATE_MENU[ch][0]]
    print(color(text, C.GREEN))
    offer_save(text, fname)

def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<18} {color(str(CONFIG[k])[:60], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
            if k == "show_secrets" and CONFIG[k]:
                warn("Secrets will be printed in clear text in reports.")
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if isinstance(cur, int):
                    nv: Any = int(v)
                    if not 1 <= nv <= 1000000:
                        raise ValueError("value must be 1–1000000")
                elif k == "min_severity":
                    if v not in SEVERITIES:
                        raise ValueError("one of " + ", ".join(SEVERITIES))
                    nv = v
                elif k == "fail_on":
                    if v not in SEVERITIES + ["none"]:
                        raise ValueError("one of none, " + ", ".join(SEVERITIES[:5]))
                    nv = v
                else:
                    nv = v
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")

def module_about() -> None:
    print_header("About OGiteaX")
    print()
    info(f"Version : {__version__} — Professional Edition")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"Config  : {_CONFIG_FILE}")
    info(f"Rules   : {len(RULES)}")
    print()
    section("Scoring model")
    for s in SEVERITIES[:4]:
        print(f"  │ {sev_label(s)} penalty {_SEV_PENALTY[s]}")
    print()
    hint("Offline by design: files are only read — never modified, no network connections, no gitea CLI calls.")
    hint("Scope: Gitea / Forgejo application config (app.ini, GITEA__ env overrides, systemd / compose, act_runner,")
    hint("fronting NGINX, dump permissions). git-daemon/cgit/gitolite, GitLab, repo secret scanning and generic")
    hint("CI pipelines are covered by OGitSrv, OGitlabX, OGitSec and OCiPipe respectively.")
    hint("Audit only systems you own or are authorised to assess.")

