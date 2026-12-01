from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Dict, List, Optional, Set

from .config import CONFIG
from .pathhelpers import Ctx

# ═══════════════════════════════════════════════════════════════
# DISCOVERY
# ═══════════════════════════════════════════════════════════════

_DISCOVER_FIXED = [("ini", "/etc/gitea/app.ini"), ("ini", "/etc/forgejo/app.ini"),
    ("ini", "/var/lib/gitea/custom/conf/app.ini"), ("ini", "/var/lib/forgejo/custom/conf/app.ini"),
    ("ini", "/usr/local/etc/gitea/conf/app.ini"), ("ini", "/data/gitea/conf/app.ini"),
    ("unit", "/etc/systemd/system/gitea.service"), ("unit", "/etc/systemd/system/forgejo.service"),
    ("unit", "/lib/systemd/system/gitea.service"), ("unit", "/usr/lib/systemd/system/gitea.service"),
    ("unit", "/usr/lib/systemd/system/forgejo.service"),
    ("runner", "/etc/act_runner/config.yaml"), ("runner", "/etc/forgejo-runner/config.yml")]
_DISCOVER_DIRS = ["/etc/gitea", "/etc/forgejo", "/var/lib/gitea", "/var/lib/forgejo", "/opt/gitea", "/opt/forgejo",
                  "/srv", "/home/git", "/data", "/etc/nginx", "/etc/act_runner", "/opt/act_runner",
                  "/var/backups", "/etc/systemd/system", "/usr/local/etc/gitea"]
_SKIP_DIRS = {"repositories", "gitea-repositories", "lfs", "attachments", "avatars", "repo-avatars", "indexers",
              "queues", "sessions", "tmp", "node_modules", ".git", "packages", "repo-archive", "actions_artifacts",
              "actions_log", "proc", "sys", "dev"}

def _sniff(p: Path, n: int = 8192) -> str:
    try:
        with open(p, "r", encoding="utf-8", errors="replace") as f:
            return f.read(n)
    except OSError:
        return ""

def classify_path(p: Path) -> Optional[str]:
    n = p.name.lower()
    par = str(p.parent).lower()
    if n == "app.ini" or (n.endswith(".ini") and ("gitea" in n or "forgejo" in n)):
        return "ini"
    if re.fullmatch(r"(gitea|forgejo)(@[\w-]*)?\.service", n):
        return "unit"
    if re.match(r"(gitea|forgejo)-dump-.*\.(zip|tar|tar\.gz|tgz|tar\.zst|tar\.xz|tar\.bz2)$", n) or \
            n in ("gitea-db.sql", "forgejo-db.sql"):
        return "dump"
    if n in ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml") or \
            (n.startswith("docker-compose") and n.endswith((".yml", ".yaml"))):
        head = _sniff(p).lower()
        return "compose" if ("gitea" in head or "forgejo" in head) else None
    if n in ("config.yaml", "config.yml", "act_runner.yaml", "runner-config.yaml", "runner.yaml"):
        head = _sniff(p)
        if re.search(r"^runner:\s*$", head, re.M) and re.search(r"^container:\s*$", head, re.M):
            return "runner"
        return None
    if n == ".runner":
        return "runnerreg"
    if n in ("version", "version.txt", "gitea.version", "forgejo.version"):
        head = _sniff(p, 512).strip()
        return "version" if re.search(r"(?i)(gitea|forgejo)[^\n]*version", head) else None
    if n.endswith(".conf") or "sites-" in par:
        if "nginx" not in par and "nginx" not in n:
            return None
        head = _sniff(p, 65536)
        if "proxy_pass" in head and re.search(r"(?i)(gitea|forgejo|:3000\b)", head):
            return "nginx"
    return None

def discover(root: Path, limit: Optional[int] = None) -> Dict[str, List[Path]]:
    """Find Gitea / Forgejo configuration under an offline root (or /)."""
    ctx = Ctx(str(root)) if str(root) != "/" else Ctx(None)
    found: Dict[str, List[Path]] = {}
    lim = limit or int(CONFIG.get("max_files", 400))
    count = 0
    seen: Set[str] = set()

    def add(kind: str, p: Path) -> None:
        nonlocal count
        if count >= lim:
            return
        try:
            key = str(p.resolve())
        except OSError:
            key = str(p)
        if key in seen:
            return
        seen.add(key)
        found.setdefault(kind, []).append(p)
        count += 1

    for kind, sp in _DISCOVER_FIXED:
        p = ctx.real(sp)
        if p.is_file():
            add(kind, p)
    for d in _DISCOVER_DIRS:
        base = ctx.real(d)
        if not base.is_dir():
            continue
        for dp, dn, fn in os.walk(base):
            depth = len(Path(dp).relative_to(base).parts)
            if depth >= int(CONFIG.get("max_depth", 6)):
                dn[:] = []
            dn[:] = [x for x in dn if x not in _SKIP_DIRS]
            for name in sorted(fn):
                if name.endswith((".bak", ".orig", "~", ".sample", ".example")):
                    continue
                p = Path(dp) / name
                kind = classify_path(p)
                if kind:
                    add(kind, p)
    return found

def expand_dir(p: Path) -> Dict[str, List[Path]]:
    out: Dict[str, List[Path]] = {}
    for dp, dn, fn in os.walk(p):
        if len(Path(dp).relative_to(p).parts) >= int(CONFIG.get("max_depth", 6)):
            dn[:] = []
        dn[:] = [x for x in dn if x not in _SKIP_DIRS]
        for name in sorted(fn):
            q = Path(dp) / name
            k = classify_path(q)
            if k:
                out.setdefault(k, []).append(q)
    return out

