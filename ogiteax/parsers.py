from __future__ import annotations

import re
import shlex
from typing import Dict, List, Optional, Set, Tuple

# ═══════════════════════════════════════════════════════════════
# PARSERS — go-ini (app.ini), env overrides, YAML-lite, systemd
# ═══════════════════════════════════════════════════════════════

_INI_SEC_RE = re.compile(r"^\s*\[\s*([^\]]*?)\s*\]\s*$")
_INI_KV_RE = re.compile(r"^\s*([A-Za-z0-9_.\-]+)\s*[=:]\s*(.*?)\s*$")
_INI_KEYONLY_RE = re.compile(r"^\s*([A-Za-z0-9_.\-]+)\s*$")

def ini_unquote(raw: str) -> str:
    v = raw.strip()
    for q in ("`", '"', "'"):
        if len(v) >= 2 and v.startswith(q) and v.endswith(q):
            return v[1:-1]
        if v.startswith(q) and v.count(q) >= 2:
            return v[1:v.index(q, 1)]
    m = re.search(r"\s[#;]", v)
    if m:
        v = v[:m.start()].rstrip()
    return v

def parse_ini(text: str) -> Tuple[List[Tuple[str, str, str, int]], List[int], List[Tuple[str, int]]]:
    """Return (entries [(section, KEY, value, line)], bad_lines, duplicates [(sec.KEY, line)])."""
    entries: List[Tuple[str, str, str, int]] = []
    bad: List[int] = []
    dups: List[Tuple[str, int]] = []
    sec = ""
    seen: Set[str] = set()
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        ln = lines[i]
        no = i + 1
        i += 1
        s = ln.strip()
        if not s or s[0] in "#;":
            continue
        m = _INI_SEC_RE.match(ln)
        if m:
            sec = m.group(1).strip().lower()
            if sec == "default":
                sec = ""
            continue
        m = _INI_KV_RE.match(ln)
        if m:
            key, raw = m.group(1).upper(), m.group(2)
            if raw.startswith('"""') and raw.count('"""') == 1:
                buf = [raw[3:]]
                while i < len(lines) and '"""' not in lines[i]:
                    buf.append(lines[i])
                    i += 1
                if i < len(lines):
                    buf.append(lines[i].split('"""')[0])
                    i += 1
                val = "\n".join(buf)
            elif raw.startswith('"""'):
                val = raw.strip('"')
            else:
                val = ini_unquote(raw)
            fq = sec + "." + key
            if fq in seen:
                dups.append((fq, no))
            seen.add(fq)
            entries.append((sec, key, val, no))
            continue
        if _INI_KEYONLY_RE.match(ln):
            entries.append((sec, ln.strip().upper(), "true", no))
            continue
        bad.append(no)
    return entries, bad, dups

_ENV_KEY_RE = re.compile(r"^(GITEA|FORGEJO)__([A-Za-z0-9_.\-]*?)__([A-Za-z0-9_]+?)(__FILE)?$")

def decode_env_section(s: str) -> str:
    s = re.sub(r"_0[xX]2[eE]_", ".", s)
    s = re.sub(r"_0[xX]2[dD]_", "-", s)
    s = s.lower()
    return "" if s == "default" else s

def parse_env_override(name: str, value: str) -> Optional[Tuple[str, str, str, bool]]:
    """GITEA__security__INSTALL_LOCK=true → ('security', 'INSTALL_LOCK', 'true', is_file)."""
    m = _ENV_KEY_RE.match(name.strip())
    if not m:
        return None
    return decode_env_section(m.group(2)), m.group(3).upper(), value, bool(m.group(4))

def yaml_scalar(v: str) -> str:
    v = v.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
        return v[1:-1]
    m = re.search(r"\s#", v)
    if m:
        v = v[:m.start()].rstrip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
        return v[1:-1]
    return v

def yaml_paths(text: str) -> List[Tuple[str, str, int]]:
    """Flatten simple block-YAML into (dotted.path, scalar, line); list items get the suffix '[]'."""
    out: List[Tuple[str, str, int]] = []
    stack: List[Tuple[int, str]] = []
    for no, ln in enumerate(text.splitlines(), 1):
        if not ln.strip() or ln.lstrip().startswith("#") or ln.strip() in ("---", "..."):
            continue
        ind = len(ln) - len(ln.lstrip(" "))
        s = ln.strip()
        if s.startswith("- ") or s == "-":
            while stack and stack[-1][0] > ind:
                stack.pop()
            base = ".".join(k for _, k in stack)
            item = s[1:].strip()
            m = re.match(r"^([A-Za-z_][\w.\-]*)\s*:\s+(.*)$", item)
            if m:
                out.append((base + "[]." + m.group(1), yaml_scalar(m.group(2)), no))
            else:
                out.append((base + "[]", yaml_scalar(item), no))
            continue
        m = re.match(r"^([A-Za-z0-9_.\-\"' ]+?)\s*:(\s+(.*))?$", s)
        if not m:
            continue
        key = m.group(1).strip().strip("'\"")
        val = (m.group(3) or "").strip()
        while stack and stack[-1][0] >= ind:
            stack.pop()
        path = ".".join([k for _, k in stack] + [key])
        if val and val not in ("|", ">", "|-", ">-"):
            if val.startswith("[") and val.endswith("]"):
                for it in [x.strip() for x in val[1:-1].split(",") if x.strip()]:
                    out.append((path + "[]", yaml_scalar(it), no))
            else:
                out.append((path, yaml_scalar(val), no))
        else:
            stack.append((ind, key))
            out.append((path, "", no))
    return out

def yget(paths: List[Tuple[str, str, int]], key: str) -> Optional[Tuple[str, int]]:
    for k, v, n in paths:
        if k == key:
            return v, n
    return None

def yall(paths: List[Tuple[str, str, int]], key: str) -> List[Tuple[str, int]]:
    return [(v, n) for k, v, n in paths if k == key]

def parse_systemd(text: str) -> Dict[str, List[Tuple[str, int]]]:
    out: Dict[str, List[Tuple[str, int]]] = {}
    sec = ""
    for no, ln in enumerate(text.splitlines(), 1):
        s = ln.strip()
        if not s or s[0] in "#;":
            continue
        m = re.match(r"^\[(.+)\]$", s)
        if m:
            sec = m.group(1)
            continue
        if "=" in s:
            k, v = s.split("=", 1)
            out.setdefault(sec + "." + k.strip(), []).append((v.strip(), no))
    return out

def split_env_assignments(v: str) -> List[Tuple[str, str]]:
    """systemd Environment= may hold several (quoted) assignments."""
    res: List[Tuple[str, str]] = []
    try:
        parts = shlex.split(v)
    except ValueError:
        parts = v.split()
    for p in parts:
        if "=" in p:
            a, b = p.split("=", 1)
            res.append((a, b))
    return res

def nginx_blocks(text: str, directive: str) -> List[Tuple[int, str]]:
    """Return (line, header + body) of every `directive … { … }` block (brace matched)."""
    out: List[Tuple[int, str]] = []
    clean = re.sub(r"#[^\n]*", "", text)
    for m in re.finditer(r"(?<![\w.-])" + directive + r"\b([^{;]*)\{", clean):
        start = m.end()
        depth = 1
        j = start
        while j < len(clean) and depth:
            if clean[j] == "{":
                depth += 1
            elif clean[j] == "}":
                depth -= 1
            j += 1
        line = clean.count("\n", 0, m.start()) + 1
        out.append((line, m.group(1).strip() + "\n" + clean[start:j - 1]))
    return out


