from __future__ import annotations

import json
import os
import shutil
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional

from .uiprim import err, info, ok, print_header, section
from .config import CONFIG
from .rules import RULES
from .knowledge import _GITEA_LATEST
from .pathhelpers import Ctx, mask_secret
from .discovery import discover
from .scoring import audit_targets, merge_results
from .rendering import render_result
from .exports import EXPORTERS
from .templates import HARDENED_TEMPLATES

# ═══════════════════════════════════════════════════════════════
# DEMO / SELF-TEST
# ═══════════════════════════════════════════════════════════════

_DEMO_SECRETS: List[str] = ["DbPassw0rd-demo-456", "SmtpPassw0rd-demo-123", "InternalTok-demo1",
    "CachePassw0rd-demo-11", "MysqlPassw0rd-demo-77", "SmtpsPassw0rd-demo-88", "shortkey12345",
    "!#@FDEWREWR&*(", "WeakInternalTok-77", "MinioS3cretKey-demo-0099"]

_DEMO_INI_WEAK = """; OGiteaX demo — deliberately insecure /etc/gitea/app.ini
RUN_USER = root
WORK_PATH = /var/lib/gitea
[server]
PROTOCOL = http
DOMAIN = git.demo.local
ROOT_URL = http://git.demo.local:3000/
HTTP_ADDR = 0.0.0.0
HTTP_PORT = 3000
APP_DATA_PATH = /var/lib/gitea/data
START_SSH_SERVER = true
SSH_SERVER_CIPHERS = aes128-ctr, aes256-cbc, 3des-cbc, arcfour
SSH_SERVER_KEY_EXCHANGES = curve25519-sha256, diffie-hellman-group1-sha1, diffie-hellman-group14-sha1
SSH_SERVER_MACS = hmac-sha2-256, hmac-sha1, hmac-md5
MINIMUM_KEY_SIZE_CHECK = false
LFS_START_SERVER = true
LFS_JWT_SECRET = lfs123
ENABLE_PPROF = true
ENABLE_PPROF = true
OFFLINE_MODE = false
[database]
DB_TYPE = postgres
HOST = db.demo.internal:5432
USER = postgres
PASSWD = `DbPassw0rd-demo-456`
SSL_MODE = disable
LOG_SQL = true
[security]
INSTALL_LOCK = false
SECRET_KEY = !#@FDEWREWR&*(
INTERNAL_TOKEN = InternalTok-demo1
MIN_PASSWORD_LENGTH = 6
PASSWORD_HASH_ALGO = pbkdf2$10000$50
LOGIN_REMEMBER_DAYS = 3650
REVERSE_PROXY_TRUSTED_PROXIES = *
REVERSE_PROXY_AUTHENTICATION_USER = X-WEBAUTH-USER
DISABLE_GIT_HOOKS = false
ONLY_ALLOW_PUSH_IF_GITEA_ENVIRONMENT_SET = false
IMPORT_LOCAL_PATHS = true
CSRF_COOKIE_HTTP_ONLY = false
DISABLE_QUERY_AUTH_TOKEN = false
[oauth2]
JWT_SECRET = jwt
[service]
DISABLE_REGISTRATION = false
ENABLE_REVERSE_PROXY_AUTHENTICATION = true
ENABLE_REVERSE_PROXY_AUTO_REGISTRATION = true
[openid]
ENABLE_OPENID_SIGNIN = true
ENABLE_OPENID_SIGNUP = true
[session]
COOKIE_SECURE = false
SAME_SITE = none
SESSION_LIFE_TIME = 31536000
[webhook]
ALLOWED_HOST_LIST = *
SKIP_TLS_VERIFY = true
[migrations]
ALLOW_LOCALNETWORKS = true
SKIP_TLS_VERIFY = true
[mailer]
ENABLED = true
PROTOCOL = smtp
SMTP_ADDR = smtp.demo-mail.example
SMTP_PORT = 587
PASSWD = SmtpPassw0rd-demo-123
SKIP_VERIFY = true
[log]
LEVEL = Debug
ENABLE_ACCESS_LOG = false
[metrics]
ENABLED = true
[cors]
ENABLED = true
ALLOW_DOMAIN = *
ALLOW_CREDENTIALS = true
[actions]
ENABLED = true
DEFAULT_ACTIONS_URL = github
[ssh.minimum_key_sizes]
RSA = 1024
DSA = 1024
[repository.upload]
ALLOWED_TYPES = */*
[markup.asciidoc]
ENABLED = true
RENDER_COMMAND = asciidoctor -s -a showtitle --out-file=- -
RENDER_CONTENT_MODE = no-sanitizer
[cache]
HOST = redis://:CachePassw0rd-demo-11@redis.demo.internal:6379/0
[storage]
STORAGE_TYPE = minio
MINIO_SECRET_ACCESS_KEY = MinioS3cretKey-demo-0099
this line is not valid ini syntax
"""

_DEMO_INI_HTTPS = """; OGiteaX demo — HTTPS node with weak auth / TLS posture (strict 0600 file)
RUN_USER = git
[server]
PROTOCOL = https
DOMAIN = git.demo.example
HTTP_PORT = 443
SSL_MIN_VERSION = TLSv1.0
REDIRECT_OTHER_PORT = false
START_SSH_SERVER = true
SSH_SERVER_USE_PROXY_PROTOCOL = true
[database]
DB_TYPE = mysql
HOST = db.demo.example:3306
USER = gitea
PASSWD = MysqlPassw0rd-demo-77
SSL_MODE = skip-verify
[security]
SECRET_KEY =
INTERNAL_TOKEN_URI = file:/etc/gitea/internal_token
PASSWORD_HASH_ALGO = md5
REVERSE_PROXY_TRUSTED_PROXIES = 0.0.0.0/0
[oauth2]
JWT_SECRET_URI = file:/etc/gitea/jwt_secret
[service]
DISABLE_REGISTRATION = false
ENABLE_CAPTCHA = true
[session]
COOKIE_SECURE = false
[mailer]
ENABLED = true
PROTOCOL = smtps
SMTP_ADDR = smtp.demo.example
SMTP_PORT = 465
PASSWD = SmtpsPassw0rd-demo-88
[cors]
ENABLED = true
ALLOW_DOMAIN = *
"""

_DEMO_INI_BACKEND = """; OGiteaX demo — plain-HTTP backend behind an HTTPS proxy, header auth
RUN_USER = git
[server]
PROTOCOL = http
ROOT_URL = https://git.demo.example/
HTTP_ADDR = 0.0.0.0
HTTP_PORT = 3000
[security]
INSTALL_LOCK = true
SECRET_KEY = shortkey12345
INTERNAL_TOKEN_URI = file:/etc/gitea/internal_token
REVERSE_PROXY_TRUSTED_PROXIES = 127.0.0.0/8,::1/128
[service]
DISABLE_REGISTRATION = true
ENABLE_REVERSE_PROXY_AUTHENTICATION = true
"""

_DEMO_UNIT_WEAK = """[Unit]
Description=Gitea (demo, insecure)
After=network.target
[Service]
Type=simple
WorkingDirectory=/var/lib/gitea/
ExecStart=/usr/local/bin/gitea web --config /etc/gitea/app.ini
Environment=GITEA__security__INTERNAL_TOKEN=WeakInternalTok-77 I_AM_BEING_UNSAFE_RUNNING_AS_ROOT=true
Restart=always
[Install]
WantedBy=multi-user.target
"""

_DEMO_COMPOSE_WEAK = """# OGiteaX demo — insecure docker-compose.yml
services:
  server:
    image: gitea/gitea:1.21.11
    container_name: gitea
    privileged: true
    environment:
      - USER_UID=0
      - USER_GID=0
      - GITEA__database__LOG_SQL=true
    volumes:
      - ./gitea:/data
      - /var/run/docker.sock:/var/run/docker.sock
    ports:
      - "3000:3000"
      - "2222:22"
  db:
    image: postgres:16
    environment:
      POSTGRES_USER: gitea
"""

_DEMO_RUNNER_WEAK = """# OGiteaX demo — insecure act_runner config.yaml
log:
  level: debug
runner:
  file: .runner
  capacity: 4
  insecure: true
  labels:
    - "ubuntu-latest:docker://node:20-bookworm"
    - "self-hosted:host"
container:
  network: host
  privileged: true
  options: -v /var/run/docker.sock:/var/run/docker.sock
  valid_volumes:
    - /var/run/docker.sock
"""

_DEMO_NGINX_WEAK = """# OGiteaX demo — weak NGINX front-end for Gitea
server {
    listen 80;
    server_name git.demo.local;
    location / {
        proxy_pass http://127.0.0.1:3000;
    }
}
server {
    listen 443 ssl;
    server_name git.demo.local;
    ssl_certificate /etc/ssl/demo.crt;
    ssl_certificate_key /etc/ssl/demo.key;
    ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
    ssl_ciphers RC4-SHA:DES-CBC3-SHA:ECDHE-RSA-AES128-GCM-SHA256;
    location /metrics {
        proxy_pass http://127.0.0.1:3000;
    }
    location / {
        proxy_pass http://127.0.0.1:3000;
        proxy_set_header Host $host;
    }
}
"""

# Expected detections per weak demo target (rule numbers; the rule title is printed as the reason).
_DEMO_EXPECT: Dict[str, List[str]] = {
    "root": """
        001 005 007 008 009 011 012 015 016 019 021 022 023 024 025 026 028 029 030 032
        033 035 036 037 038 039 040 042 044 045 046 047 048 049 050 051 053 055 056 057
        059 060 061 062 063 064 065 067 068 069 070 072 073 074 075 076 077 078 079 080
        081 082 083 084 085 086 087 088 089 091 092 093 094 095 096 098 102 103 104 105
        """.split(),
    "https": """
        002 004 014 017 018 020 031 034 041 052 054 058 066 071 090
        """.split(),
    "backend": """
        003 006 010 013 027 043
        """.split(),
}
_DEMO_EXPECT_PASS: List[str] = ["OGT-003", "OGT-010", "OGT-027", "OGT-090"]

def _demo_write(p: Path, text: str, mode: int) -> Path:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    os.chmod(p, mode)
    return p

def _demo_check(rep: Optional[Dict[str, Any]], expect: List[str], missed: List[str]) -> None:
    if rep is None:
        err("report missing"); missed.append("report")
        return
    got = {f["rule"] for f in rep["findings"]}
    for num in expect:
        rid = "OGT-" + num
        why = RULES[rid]["title"]
        if rid in got:
            ok(rid + "  detected — " + why)
        else:
            err(rid + "  MISSED   — " + why)
            missed.append(rid)

def _demo_tree(base: Path, weak: bool) -> None:
    if weak:
        _demo_write(base / "etc/gitea/app.ini", _DEMO_INI_WEAK, 0o666)
        _demo_write(base / "etc/systemd/system/gitea.service", _DEMO_UNIT_WEAK, 0o644)
        _demo_write(base / "srv/gitea/docker-compose.yml", _DEMO_COMPOSE_WEAK, 0o644)
        _demo_write(base / "etc/act_runner/config.yaml", _DEMO_RUNNER_WEAK, 0o644)
        _demo_write(base / "etc/act_runner/.runner", '{"id": 1, "uuid": "demo", "token": "<demo>"}\n', 0o644)
        _demo_write(base / "etc/nginx/sites-enabled/gitea.conf", _DEMO_NGINX_WEAK, 0o644)
        _demo_write(base / "var/backups/gitea-dump-1760000000.zip", "placeholder (text) — not a real archive\n", 0o644)
        (base / "var/lib/gitea/data").mkdir(parents=True, exist_ok=True)
        os.chmod(base / "var/lib/gitea/data", 0o777)
    else:
        _demo_write(base / "etc/gitea/app.ini", HARDENED_TEMPLATES["ini"][1], 0o640)
        _demo_write(base / "etc/gitea/VERSION", "Gitea version " + ".".join(map(str, _GITEA_LATEST)) + ".1\n", 0o644)
        _demo_write(base / "etc/systemd/system/gitea.service", HARDENED_TEMPLATES["unit"][1], 0o644)
        _demo_write(base / "etc/act_runner/config.yaml", HARDENED_TEMPLATES["runner"][1], 0o600)
        _demo_write(base / "etc/act_runner/.runner", '{"id": 1, "uuid": "demo", "token": "<demo>"}\n', 0o600)
        _demo_write(base / "etc/nginx/sites-available/gitea.conf", HARDENED_TEMPLATES["nginx"][1], 0o644)
        (base / "var/lib/gitea/data").mkdir(parents=True, exist_ok=True)
        os.chmod(base / "var/lib/gitea/data", 0o750)
    for d in ("etc/gitea", "etc/act_runner"):
        os.chmod(base / d, 0o750)

def run_demo(verbose: bool = True) -> int:
    tmp = Path(tempfile.mkdtemp(prefix="ogiteax-demo-"))
    rc = 0
    try:
        os.chmod(tmp, 0o700)
        weak_root, hard_root = tmp / "weak-root", tmp / "hard-root"
        _demo_tree(weak_root, True)
        _demo_tree(hard_root, False)
        extra = tmp / "files"
        https_ini = _demo_write(extra / "https" / "app.ini", _DEMO_INI_HTTPS, 0o600)
        back_ini = _demo_write(extra / "backend" / "app.ini", _DEMO_INI_BACKEND, 0o600)
        cw, ch = Ctx(str(weak_root)), Ctx(str(hard_root))
        res: Dict[str, Dict[str, Any]] = {"root": audit_targets(discover(cw.root or weak_root), cw),
            "https": audit_targets({"ini": [https_ini]}, Ctx(None), "demo:https-node"),
            "backend": audit_targets({"ini": [back_ini]}, Ctx(None), "demo:http-backend"),}
        res_h = audit_targets(discover(ch.root or hard_root), ch)
        res_w = merge_results(list(res.values()))
        if verbose:
            render_result(res_w, verbose=False)
            render_result(res_h, verbose=False)
        print_header("Self-test verdict")
        missed: List[str] = []
        for key, exp in _DEMO_EXPECT.items():
            section("weak " + key)
            rep = res[key]["reports"][0] if res[key]["reports"] else None
            _demo_check(rep, exp, missed)
            if key == "root" and rep and rep["score"]["grade"] not in ("E", "F"):
                err("weak root graded " + rep["score"]["grade"] + " (expected E/F)")
                missed.append("grade-root")
        section("hardened tree (app.ini + unit + act_runner + nginx)")
        for r in res_h["reports"]:
            bad = [f for f in r["findings"] if f["severity"] in ("critical", "high", "medium")]
            if bad:
                for f in bad:
                    err("hardened false positive: " + f["rule"] + " " + f["title"] + " [" + f["evidence"] + "]")
                missed.append("hardened-fp")
            else:
                ok("hardened tree: no medium/high/critical findings (grade " + r["score"]["grade"] + ")")
            got = {f["rule"] for f in r["findings"]}
            for rid in _DEMO_EXPECT_PASS:
                if rid in got:
                    ok(rid + "  recognised — " + RULES[rid]["title"])
                else:
                    err(rid + "  not recognised — " + RULES[rid]["title"]); missed.append(rid + "-pass")
        if not res_h["reports"]:
            err("hardened tree produced no report"); missed.append("hardened-report")
        section("exports & secret masking")
        for fmt, (fn, _ext) in EXPORTERS.items():
            for label, rr in (("weak", res_w), ("hard", res_h)):
                try:
                    txt = fn(rr)
                    if fmt in ("json", "sarif"):
                        json.loads(txt)
                    if not CONFIG.get("show_secrets"):
                        leaked = [s for s in _DEMO_SECRETS if s in txt]
                        if leaked:
                            raise ValueError("secret leaked into export: " + mask_secret(leaked[0]))
                except Exception as e:
                    err("export " + fmt + "/" + label + " failed: " + str(e))
                    missed.append("export-" + fmt + "-" + label)
                    break
            else:
                ok("export " + fmt.upper().ljust(5) + " valid, no secret leakage")
        print()
        if missed:
            err("Self-test FAILED: " + ", ".join(missed))
            rc = 3
        else:
            total = sum(len(v) for v in _DEMO_EXPECT.values())
            ok("Self-test passed — " + str(total) + " expected detections present, hardened tree clean.")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        info("Temporary demo files removed: " + str(tmp))
    return rc


