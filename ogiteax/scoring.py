from __future__ import annotations

import time
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple

from .constants import __version__
from .palette import C
from .uiprim import stamp
from .findingmodel import SEVERITIES, _SEV_PENALTY, _SEV_RANK, sev_at_least
from .rules import finding
from .pathhelpers import Ctx
from .installmodel import Install
from .checks import _CHECKS, install_summary
from .discovery import expand_dir

# ═══════════════════════════════════════════════════════════════
# SCORING & AUDIT PIPELINE
# ═══════════════════════════════════════════════════════════════


def _letter(score: int) -> str:
    for th, g in ((95, "A+"), (85, "A"), (75, "B"), (60, "C"), (45, "D"), (30, "E")):
        if score >= th:
            return g
    return "F"

_GRADE_COLOR = {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.GREEN, "C": C.YELLOW,
                "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}

def grade_color(g: str) -> str:
    return _GRADE_COLOR.get(g, C.WHITE)

def compute_score(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    pen = 0
    per_rule: Dict[str, int] = {}
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        p = _SEV_PENALTY.get(f["severity"], 0)
        # diminishing returns for repeats of the same rule
        n = per_rule.get(f["rule"], 0)
        per_rule[f["rule"]] = n + 1
        pen += int(p / (1 + n))
    score = max(0, 100 - pen)
    g = _letter(score)
    if counts["critical"] and g not in ("E", "F"):
        g = "E"
    elif counts["high"] >= 3 and g in ("A+", "A", "B", "C"):
        g = "D"
    return {"score": score, "grade": g, "counts": counts}

def dedupe(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen: Set[Tuple[str, str, str, int]] = set()
    out = []
    for f in findings:
        k = (f["rule"], f["evidence"], f["file"], f["line"])
        if k in seen:
            continue
        seen.add(k)
        out.append(f)
    return out

def sort_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(findings, key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f["rule"], f["file"], f["line"]))

def _safe_run(ff: List[Dict[str, Any]], fn: Any, display: str) -> None:
    try:
        ff.extend(fn())
    except Exception as e:  # never let one check kill the audit
        ff.append(finding("OGT-099", title="Internal check error", file=display, severity="info",
                          evidence=type(e).__name__ + ": " + str(e)))

def audit_install(I: Install) -> Dict[str, Any]:
    t0 = time.time()
    if not I.texts and not I.read_errors:
        I.load()
    ff: List[Dict[str, Any]] = []
    for disp, e in I.read_errors:
        ff.append(finding("OGT-100", file=disp, evidence=e))
    for name, fn in _CHECKS:
        _safe_run(ff, lambda fn=fn: fn(I), I.display)
    summary: Dict[str, Any] = {}
    try:
        summary = install_summary(I)
    except Exception as e:
        ff.append(finding("OGT-099", file=I.display, evidence=type(e).__name__ + ": " + str(e)))
    ff.append(finding("OGT-101", file=I.display, evidence=str(len(I.settings)) + " settings, " +
                      str(sum(len(v) for v in I.files.values())) + " file(s)"))
    ff = sort_findings(dedupe(ff))
    return {"target": I.display, "path": I.display, "kind": "gitea",
        "role": summary.get("role", "Gitea instance"), "summary": summary, "findings": ff,
        "score": compute_score(ff), "elapsed": round(time.time() - t0, 3), "timestamp": stamp(utc=True) + "Z",}

def build_install(targets: Dict[str, List[Path]], ctx: Ctx, display: str = "") -> Install:
    I = Install(ctx, display or "Gitea")
    for kind, paths in targets.items():
        for p in paths:
            if p.is_dir():
                for k2, ps in expand_dir(p).items():
                    for q in ps:
                        I.add(k2, q)
            elif kind in I.files:
                I.add(kind, p)
    if not display:
        first = next((ps[0] for k in ("ini", "compose", "unit", "runner", "nginx", "dump", "version")
                      for ps in [I.files[k]] if ps), None)
        I.display = (str(ctx.root) if ctx.root else (ctx.display(first) if first else "Gitea"))
    return I.load()

def audit_targets(targets: Dict[str, List[Path]], ctx: Ctx, display: str = "") -> Dict[str, Any]:
    """targets: kind → list of files / directories; all are merged into one Gitea / Forgejo instance view."""
    reports: List[Dict[str, Any]] = []
    if any(targets.values()):
        reports.append(audit_install(build_install(targets, ctx, display)))
    allf = [f for r in reports for f in r["findings"]]
    return {"tool": "OGiteaX", "version": __version__, "generated": stamp(utc=True) + "Z",
            "root": str(ctx.root) if ctx.root else None, "reports": reports, "overall": compute_score(allf)}

def merge_results(results: List[Dict[str, Any]]) -> Dict[str, Any]:
    reports = [r for res in results for r in res["reports"]]
    allf = [f for r in reports for f in r["findings"]]
    return {"tool": "OGiteaX", "version": __version__, "generated": stamp(utc=True) + "Z",
            "root": results[0].get("root") if results else None, "reports": reports, "overall": compute_score(allf)}

def filter_min(result: Dict[str, Any], min_sev: str) -> Dict[str, Any]:
    if min_sev in ("info", "pass", ""):
        return result
    out = dict(result)
    out["reports"] = []
    for r in result["reports"]:
        r2 = dict(r)
        r2["findings"] = [f for f in r["findings"] if sev_at_least(f["severity"], min_sev)]
        out["reports"].append(r2)
    return out

def worst_severity(result: Dict[str, Any]) -> str:
    best = "pass"
    for r in result["reports"]:
        for f in r["findings"]:
            if _SEV_RANK.get(f["severity"], 0) > _SEV_RANK.get(best, 0):
                best = f["severity"]
    return best

