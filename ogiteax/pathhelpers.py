from __future__ import annotations

import json
import re
import stat
from pathlib import Path
from typing import Any, List, Optional, Tuple
from urllib.parse import urlsplit

from .config import CONFIG
from .knowledge import _KNOWN_DEFAULT_SECRETS, _LOCAL_HOSTS

# ═══════════════════════════════════════════════════════════════
# PATH & VALUE HELPERS (--root aware)
# ═══════════════════════════════════════════════════════════════

class Ctx:
    """Audit context: an optional filesystem root for offline image / tree audits."""

    def __init__(self, root: Optional[str] = None) -> None:
        self.root: Optional[Path] = Path(root).expanduser().resolve() if root else None

    def real(self, p: str, base: Optional[Path] = None) -> Path:
        """Map a path as seen by the server to a path on this machine."""
        p = (p or "").strip()
        if not p:
            return Path("")
        pp = Path(p)
        if pp.is_absolute():
            if self.root:
                return self.root / str(pp).lstrip("/")
            return pp
        if base is not None:
            return base / pp
        return Path.cwd() / pp

    def display(self, real_path: Path) -> str:
        """Present a real path in the target's own namespace."""
        if self.root:
            try:
                return "/" + str(real_path.resolve().relative_to(self.root))
            except (ValueError, OSError):
                return str(real_path)
        return str(real_path)

def file_mode(p: Path) -> Optional[int]:
    try:
        return stat.S_IMODE(p.stat().st_mode)
    except OSError:
        return None

def is_world_readable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IROTH)

def is_group_readable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IRGRP)

def is_world_writable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IWOTH)

def is_group_writable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IWGRP)

def mode_str(p: Path) -> str:
    m = file_mode(p)
    return "?" if m is None else oct(m)[2:].zfill(4)

def mask_secret(s: Any) -> str:
    s = "" if s is None else str(s)
    if CONFIG.get("show_secrets"):
        return s
    if not s:
        return "''"
    if "\n" in s or "BEGIN" in s:
        return "<" + str(len(s)) + " bytes, masked>"
    if len(s) <= 6:
        return "*" * len(s)
    return s[:2] + "*" * min(10, max(4, len(s) - 4)) + s[-2:]

def is_placeholder(v: Any) -> bool:
    s = str(v or "").strip()
    return bool(re.fullmatch(r"<[^>]*>|\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|\{\{[^}]*\}\}|\*+|x+|", s, re.I))

def is_literal_secret(v: Any) -> bool:
    if not isinstance(v, str):
        return False
    s = v.strip()
    if not s or s.lower() in ("nil", "none", "null"):
        return False
    return not is_placeholder(s)

def tb(v: Any) -> Optional[bool]:
    """go-ini / YAML truthiness → bool or None when unknown."""
    if isinstance(v, bool):
        return v
    if v is None:
        return None
    if isinstance(v, (int, float)):
        return v != 0
    s = str(v).strip().strip("'\"`").lower()
    if s in ("true", "yes", "on", "1", "enabled", "t", "y"):
        return True
    if s in ("false", "no", "off", "0", "disabled", "f", "n", ""):
        return False
    return None

def to_int(v: Any) -> Optional[int]:
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v
    try:
        s = str(v).strip().strip("'\"`")
        return int(float(s))
    except (TypeError, ValueError):
        return None

def as_list(v: Any) -> List[str]:
    if v is None:
        return []
    if isinstance(v, (list, tuple)):
        return [str(x) for x in v]
    return [x.strip() for x in re.split(r"[,\s]+", str(v)) if x.strip()]

def url_scheme(u: Any) -> str:
    try:
        return urlsplit(str(u).strip().strip("'\"")).scheme.lower()
    except ValueError:
        return ""

def url_host(u: Any) -> str:
    try:
        return (urlsplit(str(u).strip().strip("'\"")).hostname or "").lower()
    except ValueError:
        return ""

def is_local_host(h: str) -> bool:
    h = (h or "").strip().lower()
    if h.startswith("/") or h.endswith(".sock"):
        return True
    if h.startswith("["):
        h = h[1:].split("]")[0]
    elif h.count(":") == 1:
        h = h.split(":")[0]
    return h in _LOCAL_HOSTS or h.startswith("127.")

def is_any_addr(h: Any) -> bool:
    s = str(h or "").strip().strip("'\"").lower()
    return s in ("", "0.0.0.0", "::", "[::]", "*")

def short(v: Any, n: int = 60) -> str:
    s = json.dumps(v, default=str) if isinstance(v, (list, dict)) else str(v)
    return s if len(s) <= n else s[:n - 1] + "…"

def secret_strength(v: str) -> str:
    """'empty' | 'default' | 'short' | 'ok'."""
    s = (v or "").strip()
    if not s:
        return "empty"
    if s.lower() in _KNOWN_DEFAULT_SECRETS or re.fullmatch(r"(.)\1{5,}", s):
        return "default"
    if len(s) < 32 or len(set(s)) < 10:
        return "short"
    return "ok"

def version_tuple(v: str) -> Optional[Tuple[int, ...]]:
    m = re.search(r"(\d+)(?:\.(\d+))?(?:\.(\d+))?", v or "")
    if not m:
        return None
    return tuple(int(x) for x in m.groups() if x is not None)

