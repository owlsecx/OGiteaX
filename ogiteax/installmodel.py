from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .config import CONFIG
from .pathhelpers import (
    Ctx,
    is_literal_secret,
    is_world_readable,
    mask_secret,
    short,
    tb,
    url_scheme,
)
from .parsers import (
    parse_env_override,
    parse_ini,
    parse_systemd,
    split_env_assignments,
    yaml_scalar,
)

# ═══════════════════════════════════════════════════════════════
# INSTALL MODEL
# ═══════════════════════════════════════════════════════════════

@dataclass
class Setting:
    """One effective key: value + where it came from (app.ini line or GITEA__ env override)."""
    value: str
    file: str
    line: int
    source: str
    is_file_ref: bool = False

FILE_KINDS = ("ini", "unit", "compose", "runner", "runnerreg", "nginx", "dump", "version")

class Install:
    """One Gitea / Forgejo node: app.ini + env overrides + service + proxy + runner files."""

    def __init__(self, ctx: Ctx, display: str) -> None:
        self.ctx = ctx
        self.display = display
        self.files: Dict[str, List[Path]] = {k: [] for k in FILE_KINDS}
        self.texts: Dict[str, str] = {}
        self.read_errors: List[Tuple[str, str]] = []
        self.settings: Dict[str, Setting] = {}
        self.ini_dups: List[Tuple[str, str, int]] = []
        self.ini_bad: List[Tuple[str, int, str]] = []
        self.ini_entries: List[Tuple[str, str, str, str, int]] = []
        self.env_literal_secrets: List[Tuple[str, str, str, int]] = []
        self.flavor = "gitea"
        self.version = ""
        self.version_src = ""

    def add(self, kind: str, p: Path) -> None:
        lst = self.files.setdefault(kind, [])
        if p not in lst:
            lst.append(p)

    def disp(self, p: Path) -> str:
        return self.ctx.display(p)

    def read(self, p: Path) -> Optional[str]:
        k = str(p)
        if k in self.texts:
            return self.texts[k]
        try:
            with open(p, "r", encoding="utf-8", errors="replace") as f:
                t = f.read(4 * 1024 * 1024)
            self.texts[k] = t
            return t
        except OSError as e:
            self.read_errors.append((self.disp(p), type(e).__name__ + ": " + (e.strerror or str(e))))
            return None

    # ── loading ───────────────────────────────────────────────
    def load(self) -> "Install":
        for p in self.files["ini"]:
            t = self.read(p)
            if t is None:
                continue
            entries, bad, dups = parse_ini(t)
            d = self.disp(p)
            for sec, key, val, no in entries:
                self.settings[sec + "." + key] = Setting(val, d, no, "ini")
                self.ini_entries.append((sec, key, val, d, no))
                if key == "APP_NAME" and "forgejo" in val.lower():
                    self.flavor = "forgejo"
            lines = t.splitlines()
            for no in bad:
                self.ini_bad.append((d, no, lines[no - 1].strip()[:60]))
            for fq, no in dups:
                self.ini_dups.append((fq, d, no))
            if "forgejo" in d.lower():
                self.flavor = "forgejo"
        for p in self.files["unit"]:
            t = self.read(p)
            if t is None:
                continue
            d = self.disp(p)
            if "forgejo" in t.lower():
                self.flavor = "forgejo"
            for v, no in parse_systemd(t).get("Service.Environment", []):
                for name, val in split_env_assignments(v):
                    self._env(name, val, d, no)
        for p in self.files["compose"]:
            t = self.read(p)
            if t is None:
                continue
            d = self.disp(p)
            for svc in compose_services(t):
                if not svc["is_forge"]:
                    continue
                if svc["flavor"] == "forgejo":
                    self.flavor = "forgejo"
                if svc["tag"] and not self.version:
                    self.version, self.version_src = svc["tag"], d + ":" + str(svc["image_line"])
                for name, val, no in svc["env"]:
                    self._env(name, val, d, no)
        for p in self.files["version"]:
            t = self.read(p) or ""
            m = re.search(r"(gitea|forgejo)[^\n]*?version\s+v?(\d+\.\d+(?:\.\d+)?)", t, re.I) or \
                re.search(r"^()v?(\d+\.\d+(?:\.\d+)?)", t.strip())
            if m:
                if m.group(1).lower() == "forgejo":
                    self.flavor = "forgejo"
                self.version, self.version_src = m.group(2), self.disp(p)
        return self

    def _env(self, name: str, val: str, d: str, no: int) -> None:
        ov = parse_env_override(name, val)
        if ov:
            sec, key, value, is_file = ov
            if name.upper().startswith("FORGEJO__"):
                self.flavor = "forgejo"
            self.settings[sec + "." + key] = Setting(value, d, no, "env", is_file)
            secretish = bool(re.search(r"(SECRET|TOKEN|PASSWD|PASSWORD|SECRET_ACCESS_KEY)$", key))
            if secretish and not is_file and is_literal_secret(value):
                self.env_literal_secrets.append((name, value, d, no))
        elif name == "USER_UID" and val.strip() == "0":
            self.settings["!env.USER_UID"] = Setting("0", d, no, "env")
        elif name == "I_AM_BEING_UNSAFE_RUNNING_AS_ROOT" and tb(val):
            self.settings["!env.UNSAFE_ROOT"] = Setting(val, d, no, "env")

    # ── lookups ───────────────────────────────────────────────
    def has_ini(self) -> bool:
        return bool(self.files["ini"]) or any(s.source == "env" for s in self.settings.values())

    def g(self, sec: str, key: str) -> Optional[Setting]:
        return self.settings.get(sec + "." + key.upper())

    def v(self, sec: str, key: str, default: str = "") -> str:
        s = self.g(sec, key)
        return default if s is None else s.value

    def b(self, sec: str, key: str, default: bool) -> bool:
        s = self.g(sec, key)
        if s is None:
            return default
        r = tb(s.value)
        return default if r is None else r

    def loc(self, sec: str, key: str) -> Tuple[str, int]:
        s = self.g(sec, key)
        if s is None:
            return (self.main_ini(), 0)
        return (s.file, s.line)

    def main_ini(self) -> str:
        return self.disp(self.files["ini"][0]) if self.files["ini"] else self.display

    def ev(self, sec: str, key: str, default: str = "", secret: bool = False) -> str:
        s = self.g(sec, key)
        name = ("[" + sec + "] " if sec else "") + key
        if s is None:
            return name + " not set (default " + (default or "''") + ")"
        val = mask_secret(s.value) if secret else short(s.value, 70)
        via = " (env)" if s.source == "env" else ""
        return name + " = " + val + via

    def root_url(self) -> str:
        ru = self.v("server", "ROOT_URL")
        if ru:
            return ru
        proto = self.v("server", "PROTOCOL", "http")
        dom = self.v("server", "DOMAIN", "localhost")
        port = self.v("server", "HTTP_PORT", "3000")
        return ("https" if proto == "https" else "http") + "://" + dom + ":" + port + "/"

    def https(self) -> bool:
        return url_scheme(self.root_url()) == "https"

    def ini_world_readable(self) -> bool:
        if not CONFIG.get("check_perms", True):
            return False
        return any(is_world_readable(p) for p in self.files["ini"])

    def reverse_proxy_auth(self) -> bool:
        return self.b("service", "ENABLE_REVERSE_PROXY_AUTHENTICATION", False) or \
            self.b("service", "ENABLE_REVERSE_PROXY_AUTHENTICATION_API", False)

    def nginx_texts(self) -> List[Tuple[str, str]]:
        out = []
        for p in self.files["nginx"]:
            t = self.read(p)
            if t is not None:
                out.append((self.disp(p), t))
        return out

def _new_service(name: str, no: int) -> Dict[str, Any]:
    return {"name": name, "line": no, "image": "", "image_line": 0, "tag": "", "flavor": "",
            "is_forge": False, "is_runner": False, "env": [], "volumes": [], "ports": [],
            "privileged": None, "user": None, "network_mode": ""}

def compose_services(text: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    in_services = False
    svc_ind = -1
    key_ind = -1
    cur: Optional[Dict[str, Any]] = None
    sub = ""
    for no, ln in enumerate(text.splitlines(), 1):
        if not ln.strip() or ln.lstrip().startswith("#"):
            continue
        ind = len(ln) - len(ln.lstrip(" "))
        s = ln.strip()
        if ind == 0:
            in_services = s.startswith("services:")
            cur = None
            continue
        if not in_services:
            continue
        if svc_ind < 0:
            svc_ind = ind
        if ind == svc_ind:
            if s.endswith(":"):
                cur = _new_service(s[:-1].strip().strip("'\""), no)
                out.append(cur)
            sub, key_ind = "", -1
            continue
        if cur is None:
            continue
        if key_ind < 0:
            key_ind = ind
        if ind == key_ind and not s.startswith("- "):
            sub = ""
            m = re.match(r"^([A-Za-z_][\w-]*)\s*:\s*(.*)$", s)
            if not m:
                continue
            k, v = m.group(1), yaml_scalar(m.group(2))
            if k == "image":
                cur["image"], cur["image_line"] = v, no
                low = v.lower()
                last = low.split("/")[-1]
                cur["is_runner"] = "runner" in last
                cur["is_forge"] = ("gitea" in low or "forgejo" in low) and not cur["is_runner"]
                cur["flavor"] = "forgejo" if "forgejo" in low else "gitea"
                tm = re.search(r":([\w.\-]+)$", v)
                cur["tag"] = tm.group(1) if tm else ""
            elif k == "privileged":
                cur["privileged"] = (bool(tb(v)), no)
            elif k == "user":
                cur["user"] = (v, no)
            elif k == "network_mode":
                cur["network_mode"] = v
            elif k in ("environment", "volumes", "ports") and not v:
                sub = k
            elif k in ("volumes", "ports") and v.startswith("["):
                for it in [x.strip().strip("'\"") for x in v.strip("[]").split(",") if x.strip()]:
                    cur[k].append((it, no))
            continue
        if ind <= key_ind and s.startswith("- ") and sub == "":
            continue
        if sub == "environment":
            item = yaml_scalar(s[2:].strip()) if s.startswith("- ") else s
            if s.startswith("- ") and "=" in item:
                a, b = item.split("=", 1)
                cur["env"].append((a.strip(), b.strip(), no))
            elif not s.startswith("- ") and ":" in item:
                a, b = item.split(":", 1)
                cur["env"].append((a.strip().strip("'\""), yaml_scalar(b), no))
        elif sub in ("volumes", "ports") and s.startswith("- "):
            cur[sub].append((yaml_scalar(s[2:].strip()), no))
    return out


