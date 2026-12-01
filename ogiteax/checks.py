from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from .config import CONFIG
from .rules import finding
from .knowledge import (
    _FORGEJO_MIN_SUPPORTED,
    _GITEA_MIN_SUPPORTED,
    _LEGACY_PROTO_RE,
    _PRIVATE_HOST_RE,
    _SECRETISH_URL_RE,
    _SECRET_KEYS,
    _SSH_WEAK_CIPHERS,
    _SSH_WEAK_KEX,
    _SSH_WEAK_MAC,
    _SUPERUSER_DB,
    _WEAK_CIPHER_RE,
)
from .pathhelpers import (
    as_list,
    is_any_addr,
    is_group_readable,
    is_group_writable,
    is_literal_secret,
    is_local_host,
    is_world_readable,
    is_world_writable,
    mask_secret,
    mode_str,
    secret_strength,
    tb,
    to_int,
    url_host,
    url_scheme,
    version_tuple,
)
from .parsers import nginx_blocks, parse_systemd, yall, yaml_paths, yget
from .installmodel import Install, compose_services

# ═══════════════════════════════════════════════════════════════
# CHECKS
# ═══════════════════════════════════════════════════════════════

FL = List[Dict[str, Any]]

def _needs_ini(fn: Any) -> Any:
    """Decorator: app.ini-level checks are skipped when no app.ini / GITEA__ override was found."""
    def wrapper(I: "Install") -> FL:
        return fn(I) if I.has_ini() else []
    wrapper.__name__ = fn.__name__
    return wrapper

def at(I: "Install", rid: str, sec: str, key: str, evidence: str, **kw: Any) -> Dict[str, Any]:
    """Finding located at the (effective) definition of [sec] KEY."""
    f, ln = I.loc(sec, key)
    return finding(rid, evidence=evidence, file=f, line=ln, **kw)

@_needs_ini
def check_install(I: Install) -> FL:
    ff: FL = []
    s = I.g("security", "INSTALL_LOCK")
    if s is None:
        ff.append(finding("OGT-002", evidence="[security] INSTALL_LOCK not set", file=I.main_ini()))
    elif tb(s.value) is True:
        ff.append(finding("OGT-003", evidence=I.ev("security", "INSTALL_LOCK"), file=s.file, line=s.line))
    else:
        ff.append(finding("OGT-001", evidence=I.ev("security", "INSTALL_LOCK"), file=s.file, line=s.line))
    return ff

@_needs_ini
def check_secrets(I: Install) -> FL:
    ff: FL = []
    uri_used: List[str] = []
    for fq, (rid, uri_key) in _SECRET_KEYS.items():
        sec, key = fq.split(".", 1)
        if fq == "server.LFS_JWT_SECRET" and not I.b("server", "LFS_START_SERVER", False):
            continue
        if fq == "oauth2.JWT_SECRET" and not I.b("oauth2", "ENABLE", True):
            continue
        uri = I.g(sec, uri_key)
        s = I.g(sec, key)
        if (uri is not None and uri.value.strip()) or (s is not None and s.is_file_ref):
            uri_used.append(key)
            continue
        val = s.value if s is not None else ""
        strength = secret_strength(val)
        f, ln = (s.file, s.line) if s is not None else (I.main_ini(), 0)
        ev = I.ev(sec, key, secret=True)
        if fq == "security.SECRET_KEY":
            if strength == "empty":
                ff.append(finding("OGT-004", evidence=ev, file=f, line=ln))
            elif strength == "default":
                ff.append(finding("OGT-005", evidence=ev, file=f, line=ln))
            elif strength == "short":
                ff.append(finding("OGT-006", evidence=ev + " (" + str(len(val)) + " chars)", file=f, line=ln))
        elif strength != "ok":
            if fq == "oauth2.JWT_SECRET" and s is None:
                # Gitea writes an auto-generated JWT_SECRET into app.ini on first start when it can.
                ff.append(finding(rid, evidence=ev + " — relies on auto-generation", file=f, line=ln, severity="low"))
                continue
            ff.append(finding(rid, evidence=ev + " [" + strength + "]", file=f, line=ln))
    if uri_used:
        ff.append(finding("OGT-010", evidence=", ".join(uri_used) + " via *_URI / __FILE", file=I.main_ini()))
    for name, value, d, no in I.env_literal_secrets:
        ff.append(finding("OGT-011", evidence=name + "=" + mask_secret(value), file=d, line=no))
    # embedded credentials in connection strings / storage keys
    for sec, key, val, d, no in I.ini_entries:
        if sec in ("security", "oauth2", "database", "mailer"):
            continue
        if key.endswith("SECRET_ACCESS_KEY") or key in ("MINIO_SECRET_ACCESS_KEY", "AZURE_BLOB_ACCOUNT_KEY"):
            if is_literal_secret(val):
                ff.append(finding("OGT-103", evidence="[" + sec + "] " + key + " = " + mask_secret(val), file=d, line=no))
            continue
        if key in ("HOST", "CONN_STR", "PROVIDER_CONFIG", "CONNECTION_STRING", "QUEUE_CONN_STR"):
            m = _SECRETISH_URL_RE.search(val)
            if m:
                pw = m.group(1) or m.group(2) or ""
                if is_literal_secret(pw):
                    ff.append(finding("OGT-103", evidence="[" + sec + "] " + key + " = " +
                                      val.replace(pw, mask_secret(pw)), file=d, line=no))
    return ff

@_needs_ini
def check_server(I: Install) -> FL:
    ff: FL = []
    ru = I.root_url()
    host = url_host(ru)
    proto = I.v("server", "PROTOCOL", "http").lower()
    f, ln = I.loc("server", "ROOT_URL")
    if I.g("server", "ROOT_URL") is None:
        ff.append(finding("OGT-017", evidence="derived ROOT_URL " + ru, file=f))
    if url_scheme(ru) == "http" and not is_local_host(host):
        ff.append(finding("OGT-012", evidence="ROOT_URL = " + ru + ", PROTOCOL = " + proto, file=f, line=ln))
    addr = I.v("server", "HTTP_ADDR", "0.0.0.0")
    if url_scheme(ru) == "https" and proto in ("http", "fcgi") and is_any_addr(addr):
        f2, l2 = I.loc("server", "HTTP_ADDR")
        ff.append(finding("OGT-013", evidence="ROOT_URL https, PROTOCOL = " + proto + ", HTTP_ADDR = " +
                          (addr or "0.0.0.0") + ":" + I.v("server", "HTTP_PORT", "3000"), file=f2, line=l2))
    if proto == "https":
        mv = I.v("server", "SSL_MIN_VERSION", "TLSv1.2")
        if re.fullmatch(r"(?i)(tlsv?1(\.0)?|tlsv?1\.1|ssl.*)", mv.strip()):
            ff.append(at(I, "OGT-014", "server", "SSL_MIN_VERSION", "SSL_MIN_VERSION = " + mv))
        if not I.b("server", "REDIRECT_OTHER_PORT", False) and not I.files["nginx"]:
            ff.append(at(I, "OGT-018", "server", "REDIRECT_OTHER_PORT", I.ev("server", "REDIRECT_OTHER_PORT", "false")))
    if I.b("server", "ENABLE_PPROF", False):
        ff.append(at(I, "OGT-015", "server", "ENABLE_PPROF", I.ev("server", "ENABLE_PPROF")))
    off = I.g("server", "OFFLINE_MODE")
    if off is not None and tb(off.value) is False:
        ff.append(finding("OGT-016", evidence=I.ev("server", "OFFLINE_MODE"), file=off.file, line=off.line))
    for sec, key, val, d, no in I.ini_entries:
        if sec.startswith("markup.") and key == "RENDER_CONTENT_MODE" and val.strip().lower() == "no-sanitizer":
            ff.append(finding("OGT-105", evidence="[" + sec + "] RENDER_CONTENT_MODE = no-sanitizer", file=d, line=no))
    return ff

@_needs_ini
def check_auth(I: Install) -> FL:
    ff: FL = []
    reg_open = not I.b("service", "DISABLE_REGISTRATION", False)
    ext_only = I.b("service", "ALLOW_ONLY_EXTERNAL_REGISTRATION", False)
    f, ln = I.loc("service", "DISABLE_REGISTRATION")
    if reg_open and not ext_only:
        captcha = I.b("service", "ENABLE_CAPTCHA", False)
        confirm_ = I.b("service", "REGISTER_EMAIL_CONFIRM", False)
        manual = I.b("service", "REGISTER_MANUAL_CONFIRM", False)
        allow = I.v("service", "EMAIL_DOMAIN_ALLOWLIST") or I.v("service", "EMAIL_DOMAIN_WHITELIST")
        ev = I.ev("service", "DISABLE_REGISTRATION", "false") + "; ENABLE_CAPTCHA=" + str(captcha).lower() + \
            ", REGISTER_EMAIL_CONFIRM=" + str(confirm_).lower()
        if not (captcha or confirm_ or manual or allow):
            ff.append(finding("OGT-019", evidence=ev, file=f, line=ln))
        else:
            ff.append(finding("OGT-020", evidence=ev + (", allowlist=" + allow if allow else ""), file=f, line=ln))
        if I.b("service", "DEFAULT_ALLOW_CREATE_ORGANIZATION", True):
            f2, l2 = I.loc("service", "DEFAULT_ALLOW_CREATE_ORGANIZATION")
            ff.append(finding("OGT-025", evidence=I.ev("service", "DEFAULT_ALLOW_CREATE_ORGANIZATION", "true"),
                              file=f2, line=l2))
    else:
        ff.append(finding("OGT-027", evidence=I.ev("service", "DISABLE_REGISTRATION", "false") +
                          (" / external-only" if ext_only and reg_open else ""), file=f, line=ln))
    if not I.b("service", "REQUIRE_SIGNIN_VIEW", False):
        ff.append(at(I, "OGT-021", "service", "REQUIRE_SIGNIN_VIEW", I.ev("service", "REQUIRE_SIGNIN_VIEW", "false")))
    if I.b("openid", "ENABLE_OPENID_SIGNIN", False):
        wl = I.v("openid", "WHITELISTED_URIS").strip()
        f2, l2 = I.loc("openid", "ENABLE_OPENID_SIGNIN")
        if not wl:
            ff.append(finding("OGT-022", evidence="ENABLE_OPENID_SIGNIN = true, WHITELISTED_URIS empty", file=f2, line=l2))
        if I.b("openid", "ENABLE_OPENID_SIGNUP", reg_open):
            f3, l3 = I.loc("openid", "ENABLE_OPENID_SIGNUP")
            ff.append(finding("OGT-023", evidence=I.ev("openid", "ENABLE_OPENID_SIGNUP", "!DISABLE_REGISTRATION"),
                              file=f3, line=l3))
    if not I.b("service", "DEFAULT_KEEP_EMAIL_PRIVATE", False):
        ff.append(at(I, "OGT-024", "service", "DEFAULT_KEEP_EMAIL_PRIVATE", I.ev("service", "DEFAULT_KEEP_EMAIL_PRIVATE", "false")))
    tfa = I.v("security", "TWO_FACTOR_AUTH").strip().lower()
    if tfa != "enforced":
        ff.append(at(I, "OGT-026", "security", "TWO_FACTOR_AUTH", I.ev("security", "TWO_FACTOR_AUTH", "optional")))
    if I.b("service", "ENABLE_BASIC_AUTHENTICATION", True):
        ff.append(at(I, "OGT-028", "service", "ENABLE_BASIC_AUTHENTICATION", I.ev("service", "ENABLE_BASIC_AUTHENTICATION", "true")))
    return ff

@_needs_ini
def check_security(I: Install) -> FL:
    ff: FL = []
    mpl = to_int(I.v("security", "MIN_PASSWORD_LENGTH", "8"))
    if mpl is not None and mpl < 8:
        ff.append(at(I, "OGT-029", "security", "MIN_PASSWORD_LENGTH", I.ev("security", "MIN_PASSWORD_LENGTH", "8")))
    pc = I.v("security", "PASSWORD_COMPLEXITY", "off").strip().lower()
    if pc in ("", "off", "none"):
        ff.append(at(I, "OGT-030", "security", "PASSWORD_COMPLEXITY", I.ev("security", "PASSWORD_COMPLEXITY", "off")))
    algo = I.v("security", "PASSWORD_HASH_ALGO", "pbkdf2").strip().lower()
    f, ln = I.loc("security", "PASSWORD_HASH_ALGO")
    base = algo.split("$")[0]
    if base in ("md5", "sha1", "sha256", "sha512", "plain", "pbkdf2_v1", "crypt") or "md5" in base or "sha1" in base:
        ff.append(finding("OGT-031", evidence="PASSWORD_HASH_ALGO = " + algo, file=f, line=ln))
    elif base.startswith("pbkdf2") and "$" in algo:
        it = to_int(algo.split("$")[1])
        if it is not None and it < 100000:
            ff.append(finding("OGT-032", evidence="PASSWORD_HASH_ALGO = " + algo + " (" + str(it) + " iterations)",
                              file=f, line=ln))
    elif base == "bcrypt" and "$" in algo:
        cost = to_int(algo.split("$")[1])
        if cost is not None and cost < 10:
            ff.append(finding("OGT-032", evidence="bcrypt cost " + str(cost) + " < 10", file=f, line=ln,
                              title="bcrypt cost factor too low"))
    lrd = to_int(I.v("security", "LOGIN_REMEMBER_DAYS", "31"))
    if lrd is not None and lrd > 31:
        f, ln = I.loc("security", "LOGIN_REMEMBER_DAYS")
        ff.append(finding("OGT-033", evidence=I.ev("security", "LOGIN_REMEMBER_DAYS", "31") + " days",
                          file=f, line=ln, severity="medium" if lrd > 365 else None))
    cs = I.g("session", "COOKIE_SECURE")
    secure = tb(cs.value) if cs is not None else I.https()
    if I.https() and secure is False:
        ff.append(at(I, "OGT-034", "session", "COOKIE_SECURE", I.ev("session", "COOKIE_SECURE", "false")))
    if I.v("session", "SAME_SITE", "lax").strip().lower() == "none":
        ff.append(at(I, "OGT-035", "session", "SAME_SITE", "SAME_SITE = none"))
    slt = to_int(I.v("session", "SESSION_LIFE_TIME", "86400"))
    if slt is not None and slt > 7 * 86400:
        f, ln = I.loc("session", "SESSION_LIFE_TIME")
        ff.append(finding("OGT-036", evidence="SESSION_LIFE_TIME = " + str(slt) + "s (" + str(slt // 86400) + " days)",
                          file=f, line=ln))
    if not I.b("security", "CSRF_COOKIE_HTTP_ONLY", True):
        ff.append(at(I, "OGT-037", "security", "CSRF_COOKIE_HTTP_ONLY", "CSRF_COOKIE_HTTP_ONLY = false"))
    if not I.b("security", "DISABLE_QUERY_AUTH_TOKEN", False):
        ff.append(at(I, "OGT-038", "security", "DISABLE_QUERY_AUTH_TOKEN", I.ev("security", "DISABLE_QUERY_AUTH_TOKEN", "false")))
    return ff

def _proxy_any(v: str) -> bool:
    return any(x in ("*", "0.0.0.0/0", "::/0", "0/0") for x in as_list(v))

@_needs_ini
def check_proxy(I: Install) -> FL:
    ff: FL = []
    tp = I.v("security", "REVERSE_PROXY_TRUSTED_PROXIES", "127.0.0.0/8,::1/128")
    f, ln = I.loc("security", "REVERSE_PROXY_TRUSTED_PROXIES")
    if I.reverse_proxy_auth():
        hdr = I.v("security", "REVERSE_PROXY_AUTHENTICATION_USER", "X-WEBAUTH-USER")
        f0, l0 = I.loc("service", "ENABLE_REVERSE_PROXY_AUTHENTICATION")
        if _proxy_any(tp):
            ff.append(finding("OGT-039", evidence="header " + hdr + ", REVERSE_PROXY_TRUSTED_PROXIES = " + tp,
                              file=f, line=ln))
        else:
            ff.append(finding("OGT-043", evidence="header " + hdr + " trusted from " + tp, file=f0, line=l0))
        if I.b("service", "ENABLE_REVERSE_PROXY_AUTO_REGISTRATION", False):
            ff.append(at(I, "OGT-040", "service", "ENABLE_REVERSE_PROXY_AUTO_REGISTRATION", "ENABLE_REVERSE_PROXY_AUTO_REGISTRATION = true"))
        for d, t in I.nginx_texts():
            if "proxy_pass" not in t:
                continue
            if not re.search(r"proxy_set_header\s+" + re.escape(hdr) + r"\s", t, re.I):
                ff.append(finding("OGT-042", evidence="no proxy_set_header " + hdr + " in " + Path(d).name, file=d))
    elif _proxy_any(tp):
        ff.append(finding("OGT-041", evidence="REVERSE_PROXY_TRUSTED_PROXIES = " + tp, file=f, line=ln))
    return ff

@_needs_ini
@_needs_ini
def check_git(I: Install) -> FL:
    ff: FL = []
    if not I.b("security", "DISABLE_GIT_HOOKS", True):
        ff.append(at(I, "OGT-044", "security", "DISABLE_GIT_HOOKS", "DISABLE_GIT_HOOKS = false"))
    if not I.b("security", "ONLY_ALLOW_PUSH_IF_GITEA_ENVIRONMENT_SET", True):
        ff.append(at(I, "OGT-045", "security", "ONLY_ALLOW_PUSH_IF_GITEA_ENVIRONMENT_SET",
                     "ONLY_ALLOW_PUSH_IF_GITEA_ENVIRONMENT_SET = false"))
    if I.b("security", "IMPORT_LOCAL_PATHS", False):
        ff.append(at(I, "OGT-046", "security", "IMPORT_LOCAL_PATHS", "IMPORT_LOCAL_PATHS = true"))
    for sec in ("repository.upload", "attachment"):
        up = I.g(sec, "ALLOWED_TYPES")
        if up is not None and up.value.strip() in ("*/*", "*"):
            ff.append(finding("OGT-104", evidence="[" + sec + "] ALLOWED_TYPES = " + up.value, file=up.file, line=up.line))
    return ff

@_needs_ini
def check_ssrf(I: Install) -> FL:
    ff: FL = []
    ahl = I.v("webhook", "ALLOWED_HOST_LIST", "external")
    if [h for h in as_list(ahl) if _PRIVATE_HOST_RE.match(h)]:
        ff.append(at(I, "OGT-047", "webhook", "ALLOWED_HOST_LIST", "ALLOWED_HOST_LIST = " + ahl))
    if I.b("webhook", "SKIP_TLS_VERIFY", False):
        ff.append(at(I, "OGT-048", "webhook", "SKIP_TLS_VERIFY", "[webhook] SKIP_TLS_VERIFY = true"))
    if I.b("migrations", "ALLOW_LOCALNETWORKS", False):
        ff.append(at(I, "OGT-049", "migrations", "ALLOW_LOCALNETWORKS", "ALLOW_LOCALNETWORKS = true"))
    if I.b("migrations", "SKIP_TLS_VERIFY", False):
        ff.append(at(I, "OGT-050", "migrations", "SKIP_TLS_VERIFY", "[migrations] SKIP_TLS_VERIFY = true"))
    return ff

@_needs_ini
def check_database(I: Install) -> FL:
    ff: FL = []
    dbt = I.v("database", "DB_TYPE", "sqlite3").lower()
    pw = I.g("database", "PASSWD")
    if pw is not None and not pw.is_file_ref and is_literal_secret(pw.value) and pw.source == "ini":
        if I.ini_world_readable():
            ff.append(finding("OGT-051", evidence="PASSWD = " + mask_secret(pw.value) + " in app.ini mode " +
                              mode_str(I.files["ini"][0]), file=pw.file, line=pw.line))
        else:
            ff.append(finding("OGT-052", evidence="PASSWD = " + mask_secret(pw.value), file=pw.file, line=pw.line))
    if dbt in ("postgres", "mysql", "mssql"):
        host = I.v("database", "HOST", "127.0.0.1:5432" if dbt == "postgres" else "127.0.0.1:3306")
        remote = not is_local_host(host.split(",")[0])
        ssl = I.v("database", "SSL_MODE", "disable" if dbt == "postgres" else "false").strip().lower()
        f, ln = I.loc("database", "SSL_MODE")
        if remote:
            if (dbt == "postgres" and ssl in ("disable", "allow", "prefer")) or \
                    (dbt == "mysql" and ssl in ("false", "")) or (dbt == "mssql" and ssl in ("disable", "false")):
                ff.append(finding("OGT-053", evidence=dbt + " HOST = " + host + ", SSL_MODE = " + ssl, file=f, line=ln))
            elif ssl in ("require", "skip-verify"):
                ff.append(finding("OGT-054", evidence=dbt + " SSL_MODE = " + ssl, file=f, line=ln))
        user = I.v("database", "USER", "").strip().lower()
        if user in _SUPERUSER_DB:
            ff.append(at(I, "OGT-055", "database", "USER", "[database] USER = " + user))
    if I.b("database", "LOG_SQL", False):
        ff.append(at(I, "OGT-056", "database", "LOG_SQL", "LOG_SQL = true"))
    return ff

def check_mailer(I: Install) -> FL:
    ff: FL = []
    if not I.has_ini() or not I.b("mailer", "ENABLED", False):
        return ff
    pw = I.g("mailer", "PASSWD")
    has_pw = pw is not None and not pw.is_file_ref and is_literal_secret(pw.value)
    if has_pw and pw is not None and pw.source == "ini":
        rid = "OGT-057" if I.ini_world_readable() else "OGT-058"
        ff.append(finding(rid, evidence="[mailer] PASSWD = " + mask_secret(pw.value), file=pw.file, line=pw.line))
    if I.b("mailer", "SKIP_VERIFY", False):
        ff.append(at(I, "OGT-059", "mailer", "SKIP_VERIFY", "[mailer] SKIP_VERIFY = true"))
    proto = I.v("mailer", "PROTOCOL", "").strip().lower()
    host = I.v("mailer", "SMTP_ADDR") or I.v("mailer", "HOST")
    port = I.v("mailer", "SMTP_PORT")
    if proto == "smtp" and has_pw and host and not is_local_host(host) and port != "465":
        f, ln = I.loc("mailer", "PROTOCOL")
        ff.append(finding("OGT-060", evidence="PROTOCOL = smtp, SMTP_ADDR = " + host + (":" + port if port else ""),
                          file=f, line=ln))
    return ff

@_needs_ini
def check_ssh(I: Install) -> FL:
    ff: FL = []
    if I.b("server", "START_SSH_SERVER", False) and not I.b("server", "DISABLE_SSH", False):
        for key, rx, rid in (("SSH_SERVER_CIPHERS", _SSH_WEAK_CIPHERS, "OGT-061"),
                             ("SSH_SERVER_KEY_EXCHANGES", _SSH_WEAK_KEX, "OGT-062"),
                             ("SSH_SERVER_MACS", _SSH_WEAK_MAC, "OGT-063")):
            s = I.g("server", key)
            if s is None:
                continue
            weak = [x for x in as_list(s.value) if rx.search(x)]
            if weak:
                ff.append(finding(rid, evidence=key + " ⊃ " + ", ".join(weak[:4]), file=s.file, line=s.line))
        if I.b("server", "SSH_SERVER_USE_PROXY_PROTOCOL", False):
            ff.append(at(I, "OGT-066", "server", "SSH_SERVER_USE_PROXY_PROTOCOL", "SSH_SERVER_USE_PROXY_PROTOCOL = true"))
    if not I.b("server", "DISABLE_SSH", False):
        if not I.b("server", "MINIMUM_KEY_SIZE_CHECK", True):
            ff.append(at(I, "OGT-064", "server", "MINIMUM_KEY_SIZE_CHECK", "MINIMUM_KEY_SIZE_CHECK = false"))
        rsa = I.g("ssh.minimum_key_sizes", "RSA")
        dsa = I.g("ssh.minimum_key_sizes", "DSA")
        rv = to_int(rsa.value) if rsa is not None else None
        if rsa is not None and rv is not None and 0 <= rv < 2048:
            ff.append(finding("OGT-065", evidence="RSA = " + rsa.value, file=rsa.file, line=rsa.line))
        dv = to_int(dsa.value) if dsa is not None else None
        if dsa is not None and dv is not None and dv != -1:
            ff.append(finding("OGT-065", evidence="DSA = " + dsa.value + " (DSA keys accepted)", file=dsa.file, line=dsa.line))
    return ff

@_needs_ini
def check_logging(I: Install) -> FL:
    ff: FL = []
    hit = False
    for sec, key, val, d, no in I.ini_entries:
        if (sec == "log" or sec.startswith("log.")) and key == "LEVEL" and val.strip().lower() in ("debug", "trace"):
            ff.append(finding("OGT-067", evidence="[" + sec + "] LEVEL = " + val, file=d, line=no))
            hit = True
    s = I.g("log", "LEVEL")
    if not hit and s is not None and s.value.strip().lower() in ("debug", "trace"):
        ff.append(finding("OGT-067", evidence="[log] LEVEL = " + s.value + " (" + s.source + ")", file=s.file, line=s.line))
    if not I.b("log", "ENABLE_ACCESS_LOG", False):
        ff.append(at(I, "OGT-068", "log", "ENABLE_ACCESS_LOG", I.ev("log", "ENABLE_ACCESS_LOG", "false")))
    return ff

@_needs_ini
def check_api(I: Install) -> FL:
    ff: FL = []
    if I.b("metrics", "ENABLED", False) and not I.v("metrics", "TOKEN").strip():
        ff.append(at(I, "OGT-069", "metrics", "ENABLED", "[metrics] ENABLED = true, TOKEN empty"))
    if I.b("api", "ENABLE_SWAGGER", True):
        ff.append(at(I, "OGT-070", "api", "ENABLE_SWAGGER", I.ev("api", "ENABLE_SWAGGER", "true")))
    if I.b("cors", "ENABLED", False):
        dom = I.v("cors", "ALLOW_DOMAIN", "*")
        if "*" in as_list(dom):
            f, ln = I.loc("cors", "ALLOW_DOMAIN")
            if I.b("cors", "ALLOW_CREDENTIALS", False):
                ff.append(finding("OGT-072", evidence="ALLOW_DOMAIN = " + dom + ", ALLOW_CREDENTIALS = true", file=f, line=ln))
            else:
                ff.append(finding("OGT-071", evidence="ALLOW_DOMAIN = " + dom, file=f, line=ln))
    return ff


def check_actions(I: Install) -> FL:
    ff: FL = []
    if I.has_ini() and I.b("actions", "ENABLED", True):
        dau = I.v("actions", "DEFAULT_ACTIONS_URL", "github").strip().lower()
        if dau == "github" or "github.com" in dau:
            ff.append(at(I, "OGT-073", "actions", "DEFAULT_ACTIONS_URL", I.ev("actions", "DEFAULT_ACTIONS_URL", "github")))
    for p in I.files["runner"]:
        t = I.read(p)
        if t is None:
            continue
        d = I.disp(p)
        ys = yaml_paths(t)
        pv = yget(ys, "container.privileged")
        opts = yget(ys, "container.options")
        opt_s = opts[0] if opts else ""
        if pv and tb(pv[0]):
            ff.append(finding("OGT-074", evidence="container.privileged: " + pv[0], file=d, line=pv[1]))
        elif "--privileged" in opt_s and opts:
            ff.append(finding("OGT-074", evidence="container.options: " + opt_s, file=d, line=opts[1]))
        dh = yget(ys, "container.docker_host")
        sock_vol = [v for v in yall(ys, "container.valid_volumes[]") if "docker.sock" in v[0]]
        if sock_vol:
            ff.append(finding("OGT-075", evidence="valid_volumes ⊃ " + sock_vol[0][0], file=d, line=sock_vol[0][1]))
        elif "docker.sock" in opt_s and opts:
            ff.append(finding("OGT-075", evidence="container.options: " + opt_s, file=d, line=opts[1]))
        elif dh is None or dh[0].strip() == "" or "docker.sock" in dh[0]:
            ff.append(finding("OGT-075", evidence="container.docker_host " + ("'" + dh[0] + "'" if dh and dh[0] else
                              ("empty" if dh else "not set")) + " → host docker socket mounted into jobs",
                              file=d, line=dh[1] if dh else 0))
        for lab, ln in yall(ys, "runner.labels[]"):
            if lab.strip().endswith(":host") or lab.strip() == "host":
                ff.append(finding("OGT-077", evidence="label " + lab, file=d, line=ln))
        net = yget(ys, "container.network")
        if net and net[0].strip() == "host":
            ff.append(finding("OGT-078", evidence="container.network: host", file=d, line=net[1]))
        ins = yget(ys, "runner.insecure")
        if ins and tb(ins[0]):
            ff.append(finding("OGT-079", evidence="runner.insecure: true", file=d, line=ins[1]))
        rf = yget(ys, "runner.file")
        reg = p.parent / ((rf[0] if rf and rf[0] else "") or ".runner")
        if reg.is_file() and reg not in I.files["runnerreg"]:
            I.files["runnerreg"].append(reg)
    if CONFIG.get("check_perms", True):
        for reg in I.files["runnerreg"]:
            if is_world_readable(reg) or is_group_readable(reg):
                ff.append(finding("OGT-076", evidence=reg.name + " mode " + mode_str(reg), file=I.disp(reg)))
    return ff

def check_service(I: Install) -> FL:
    ff: FL = []
    ru = I.g("", "RUN_USER")
    if ru is not None and ru.value.strip().lower() in ("root", "0"):
        ff.append(finding("OGT-080", evidence="RUN_USER = " + ru.value, file=ru.file, line=ru.line))
    uid = I.settings.get("!env.USER_UID")
    if uid is not None:
        ff.append(finding("OGT-080", evidence="USER_UID=0 (container runs Gitea as root)", file=uid.file, line=uid.line))
    ur = I.settings.get("!env.UNSAFE_ROOT")
    if ur is not None:
        ff.append(finding("OGT-085", evidence="I_AM_BEING_UNSAFE_RUNNING_AS_ROOT=" + ur.value, file=ur.file, line=ur.line))
    for p in I.files["unit"]:
        t = I.read(p)
        if t is None:
            continue
        d = I.disp(p)
        u = parse_systemd(t)
        users = u.get("Service.User", [])
        if not users or users[-1][0].strip() in ("root", "0"):
            ff.append(finding("OGT-081", evidence=("User=" + users[-1][0]) if users else "no User= in [Service]",
                              file=d, line=users[-1][1] if users else 0))
        missing = []
        for k in ("NoNewPrivileges", "ProtectSystem", "PrivateTmp"):
            vals = u.get("Service." + k, [])
            if not vals or vals[-1][0].strip().lower() in ("no", "false", "0", "off"):
                missing.append(k)
        if missing:
            ff.append(finding("OGT-082", evidence="missing " + ", ".join(missing), file=d))
    for p in I.files["compose"]:
        t = I.read(p)
        if t is None:
            continue
        d = I.disp(p)
        for svc in compose_services(t):
            if not svc["is_forge"]:
                continue
            if svc["privileged"] and svc["privileged"][0]:
                ff.append(finding("OGT-083", evidence="service " + svc["name"] + ": privileged: true", file=d,
                                  line=svc["privileged"][1]))
            for vol, no in svc["volumes"]:
                if "docker.sock" in vol:
                    ff.append(finding("OGT-083", evidence="service " + svc["name"] + " mounts " + vol, file=d, line=no))
            if svc["user"] and svc["user"][0].split(":")[0].strip() in ("root", "0"):
                ff.append(finding("OGT-080", evidence="service " + svc["name"] + " user: " + svc["user"][0],
                                  file=d, line=svc["user"][1]))
            if I.files["nginx"]:
                web = {"3000", I.v("server", "HTTP_PORT", "3000")}
                for port, no in svc["ports"]:
                    parts = port.split(":")
                    if len(parts) == 2 and parts[1].split("/")[0] in web:
                        ff.append(finding("OGT-084", evidence="service " + svc["name"] + ' ports: "' + port + '"',
                                          file=d, line=no))
    return ff

def _data_dirs(I: Install) -> List[Tuple[str, str]]:
    out: List[Tuple[str, str]] = []
    work = I.v("", "WORK_PATH")
    for sec, key in (("server", "APP_DATA_PATH"), ("repository", "ROOT"), ("server", "LFS_CONTENT_PATH"),
                     ("lfs", "PATH"), ("log", "ROOT_PATH"), ("attachment", "PATH"), ("", "WORK_PATH")):
        v = I.v(sec, key)
        if not v:
            continue
        if not v.startswith("/") and work.startswith("/"):
            v = work.rstrip("/") + "/" + v
        if v.startswith("/"):
            out.append((("[" + sec + "] " if sec else "") + key, v))
    return out

def check_perms(I: Install) -> FL:
    ff: FL = []
    if not CONFIG.get("check_perms", True):
        return ff
    for p in I.files["ini"]:
        d = I.disp(p)
        if is_world_writable(p) or is_group_writable(p):
            ff.append(finding("OGT-087", evidence="app.ini mode " + mode_str(p), file=d))
        if is_world_readable(p):
            has_secret = any(is_literal_secret(I.v(*k.split(".", 1))) for k in _SECRET_KEYS) or \
                is_literal_secret(I.v("database", "PASSWD")) or is_literal_secret(I.v("mailer", "PASSWD"))
            ff.append(finding("OGT-086", evidence="app.ini mode " + mode_str(p) +
                              (" (contains secrets)" if has_secret else ""), file=d,
                              severity=None if has_secret else "medium"))
        if not (is_world_writable(p) or is_group_writable(p) or is_world_readable(p)):
            ff.append(finding("OGT-090", evidence="app.ini mode " + mode_str(p), file=d))
    seen: Set[str] = set()
    for label, v in _data_dirs(I):
        rp = I.ctx.real(v)
        if str(rp) in seen or not rp.is_dir():
            continue
        seen.add(str(rp))
        if is_world_writable(rp):
            ff.append(finding("OGT-088", evidence=label + " " + v + " mode " + mode_str(rp), file=I.disp(rp)))
    for p in I.files["dump"]:
        if is_world_readable(p):
            ff.append(finding("OGT-089", evidence=p.name + " mode " + mode_str(p), file=I.disp(p)))
    return ff

def check_nginx(I: Install) -> FL:
    ff: FL = []
    for d, t in I.nginx_texts():
        has_hsts = bool(re.search(r"Strict-Transport-Security", t, re.I))
        for ln, body in nginx_blocks(t, "server"):
            if "proxy_pass" not in body:
                continue
            tls = bool(re.search(r"listen\s+[^;]*\b(ssl|443)\b", body)) or "ssl_certificate" in body
            if not tls:
                if not re.search(r"return\s+30[178]\s+https", body):
                    ff.append(finding("OGT-091", evidence="server proxies to Gitea without TLS / https redirect",
                                      file=d, line=ln))
                continue
            pm = re.search(r"ssl_protocols\s+([^;]+);", body) or re.search(r"ssl_protocols\s+([^;]+);", t)
            if pm and _LEGACY_PROTO_RE.search(pm.group(1)):
                ff.append(finding("OGT-092", evidence="ssl_protocols " + pm.group(1).strip(), file=d, line=ln))
            cm = re.search(r"ssl_ciphers\s+['\"]?([^;'\"]+)", body) or re.search(r"ssl_ciphers\s+['\"]?([^;'\"]+)", t)
            if cm:
                bad = [c for c in cm.group(1).split(":") if c and not c.startswith("!") and _WEAK_CIPHER_RE.search(":" + c)]
                if bad:
                    ff.append(finding("OGT-095", evidence="ssl_ciphers ⊃ " + ", ".join(bad[:3]), file=d, line=ln))
            if not has_hsts:
                ff.append(finding("OGT-093", evidence="no Strict-Transport-Security header", file=d, line=ln))
            for lline, lbody in nginx_blocks(body, "location"):
                head = lbody.split("\n", 1)[0]
                if re.search(r"/(metrics|debug/pprof)", head) and "proxy_pass" in lbody and \
                        not re.search(r"\b(deny|auth_basic|auth_request)\b", lbody):
                    ff.append(finding("OGT-094", evidence="location " + head.strip(), file=d, line=ln + lline - 1))
    return ff

def version_supported(flavor: str, v: str) -> Optional[bool]:
    t = version_tuple(v)
    if not t:
        return None
    if flavor == "forgejo":
        return t[0] >= _FORGEJO_MIN_SUPPORTED
    return (t[0], t[1] if len(t) > 1 else 0) >= _GITEA_MIN_SUPPORTED

def check_lifecycle(I: Install) -> FL:
    ff: FL = []
    if not (I.has_ini() or I.files["compose"] or I.files["version"]):
        return ff
    if not I.version or I.version.lower() in ("latest", "rootless", "nightly", "dev", "main"):
        ff.append(finding("OGT-097", evidence="flavor " + I.flavor + (", tag " + I.version if I.version else ""),
                          file=I.version_src or I.display))
        return ff
    sup = version_supported(I.flavor, I.version)
    if sup is False:
        base = ("Forgejo ≥ " + str(_FORGEJO_MIN_SUPPORTED)) if I.flavor == "forgejo" else \
            ("Gitea ≥ " + ".".join(map(str, _GITEA_MIN_SUPPORTED)))
        ff.append(finding("OGT-096", evidence=I.flavor + " " + I.version + " (supported: " + base + ")",
                          file=I.version_src))
    elif sup is None:
        ff.append(finding("OGT-097", evidence="unparsed version " + I.version, file=I.version_src))
    return ff

def check_hygiene(I: Install) -> FL:
    ff: FL = []
    for fq, d, no in I.ini_dups:
        sec, key = fq.split(".", 1)
        ff.append(finding("OGT-098", evidence="[" + (sec or "DEFAULT") + "] " + key, file=d, line=no))
    for d, no, txt in I.ini_bad[:20]:
        ff.append(finding("OGT-102", evidence="<masked line>" if re.search(r"(?i)pass|secret|token|key", txt) else txt,
                          file=d, line=no))
    return ff

_CHECKS = [("install", check_install), ("secrets", check_secrets), ("server", check_server), ("auth", check_auth),
           ("security", check_security), ("proxy", check_proxy), ("git", check_git), ("ssrf", check_ssrf),
           ("database", check_database), ("mailer", check_mailer), ("ssh", check_ssh), ("logging", check_logging),
           ("api", check_api), ("actions", check_actions), ("service", check_service), ("perms", check_perms),
           ("nginx", check_nginx), ("lifecycle", check_lifecycle), ("hygiene", check_hygiene)]

def install_summary(I: Install) -> Dict[str, Any]:
    s: Dict[str, Any] = {"role": ("Forgejo" if I.flavor == "forgejo" else "Gitea") + " instance"}
    if I.has_ini():
        s["root_url"] = I.root_url()
        s["listen"] = I.v("server", "PROTOCOL", "http") + " @ " + (I.v("server", "HTTP_ADDR", "0.0.0.0") or "0.0.0.0") + \
            ":" + I.v("server", "HTTP_PORT", "3000")
        s["install_lock"] = I.v("security", "INSTALL_LOCK", "false (default)")
        s["registration"] = "disabled" if I.b("service", "DISABLE_REGISTRATION", False) else "open"
        s["database"] = I.v("database", "DB_TYPE", "sqlite3") + \
            ((" @ " + I.v("database", "HOST")) if I.v("database", "HOST") else "")
        s["run_user"] = I.v("", "RUN_USER", "git (default)")
        if I.b("server", "DISABLE_SSH", False):
            s["ssh"] = "disabled"
        elif I.b("server", "START_SSH_SERVER", False):
            s["ssh"] = "built-in :" + I.v("server", "SSH_LISTEN_PORT", I.v("server", "SSH_PORT", "22"))
        else:
            s["ssh"] = "OpenSSH (authorized_keys)"
        s["actions"] = "enabled" if I.b("actions", "ENABLED", True) else "disabled"
        s["git_hooks"] = "allowed" if not I.b("security", "DISABLE_GIT_HOOKS", True) else "disabled"
        sec_state = []
        for k, (_rid, uri) in _SECRET_KEYS.items():
            sec, key = k.split(".", 1)
            if I.g(sec, uri) is not None:
                sec_state.append(key + "=uri")
            elif I.g(sec, key) is not None:
                sec_state.append(key + "=" + secret_strength(I.v(sec, key)))
        s["secrets"] = ", ".join(sec_state) or "none set"
        if I.files["ini"]:
            s["app_ini_mode"] = mode_str(I.files["ini"][0])
    if I.version:
        s["version"] = I.flavor + " " + I.version
    n_env = sum(1 for x in I.settings.values() if x.source == "env")
    if n_env:
        s["env_overrides"] = str(n_env)
    s["files"] = " ".join(k + "×" + str(len(v)) for k, v in I.files.items() if v)
    return s

