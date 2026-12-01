from __future__ import annotations

import re
import textwrap
from typing import Dict, Optional, Tuple

from .findingmodel import CATEGORIES
from .rules import RULES
from .knowledge import (
    _FORGEJO_LATEST,
    _FORGEJO_MIN_SUPPORTED,
    _GITEA_LATEST,
    _GITEA_MIN_SUPPORTED,
)

# ═══════════════════════════════════════════════════════════════
# HARDENED TEMPLATES
# ═══════════════════════════════════════════════════════════════

HARDENED_TEMPLATES: Dict[str, Tuple[str, str]] = {
    "ini": ("app-hardened.ini", """; ── OGiteaX hardened baseline — /etc/gitea/app.ini (Gitea 1.24+/1.25+, Forgejo 15+) ──
; chown root:git /etc/gitea/app.ini && chmod 0640 /etc/gitea/app.ini
; secrets:  gitea generate secret SECRET_KEY  > /etc/gitea/secret_key     (0640 root:git)
;           gitea generate secret INTERNAL_TOKEN > /etc/gitea/internal_token
;           gitea generate secret JWT_SECRET > /etc/gitea/jwt_secret ; same for lfs_jwt_secret
APP_NAME = Example Forge
RUN_USER = git
RUN_MODE = prod
WORK_PATH = /var/lib/gitea
[server]
PROTOCOL = http
DOMAIN = git.example.com
ROOT_URL = https://git.example.com/
HTTP_ADDR = 127.0.0.1
HTTP_PORT = 3000
APP_DATA_PATH = /var/lib/gitea/data
DISABLE_SSH = false
START_SSH_SERVER = false
SSH_DOMAIN = git.example.com
MINIMUM_KEY_SIZE_CHECK = true
LFS_START_SERVER = true
LFS_JWT_SECRET_URI = file:/etc/gitea/lfs_jwt_secret
OFFLINE_MODE = true
ENABLE_PPROF = false
[database]
DB_TYPE = postgres
HOST = /run/postgresql
NAME = gitea
USER = gitea
SSL_MODE = disable
LOG_SQL = false
[security]
INSTALL_LOCK = true
SECRET_KEY_URI = file:/etc/gitea/secret_key
INTERNAL_TOKEN_URI = file:/etc/gitea/internal_token
MIN_PASSWORD_LENGTH = 12
PASSWORD_COMPLEXITY = lower,upper,digit
PASSWORD_HASH_ALGO = argon2
LOGIN_REMEMBER_DAYS = 14
TWO_FACTOR_AUTH = enforced
REVERSE_PROXY_TRUSTED_PROXIES = 127.0.0.0/8,::1/128
DISABLE_GIT_HOOKS = true
ONLY_ALLOW_PUSH_IF_GITEA_ENVIRONMENT_SET = true
IMPORT_LOCAL_PATHS = false
CSRF_COOKIE_HTTP_ONLY = true
DISABLE_QUERY_AUTH_TOKEN = true
[oauth2]
ENABLE = true
JWT_SECRET_URI = file:/etc/gitea/jwt_secret
[service]
DISABLE_REGISTRATION = true
REGISTER_EMAIL_CONFIRM = true
REQUIRE_SIGNIN_VIEW = true
DEFAULT_KEEP_EMAIL_PRIVATE = true
DEFAULT_ALLOW_CREATE_ORGANIZATION = false
ENABLE_BASIC_AUTHENTICATION = false
ENABLE_NOTIFY_MAIL = true
NO_REPLY_ADDRESS = noreply.example.com
[openid]
ENABLE_OPENID_SIGNIN = false
ENABLE_OPENID_SIGNUP = false
[session]
PROVIDER = db
COOKIE_SECURE = true
SAME_SITE = lax
SESSION_LIFE_TIME = 86400
[repository]
ROOT = /var/lib/gitea/data/gitea-repositories
DEFAULT_PRIVATE = private
[webhook]
ALLOWED_HOST_LIST = external
SKIP_TLS_VERIFY = false
[migrations]
ALLOW_LOCALNETWORKS = false
SKIP_TLS_VERIFY = false
[mailer]
ENABLED = true
PROTOCOL = smtps
SMTP_ADDR = smtp.example.com
SMTP_PORT = 465
FROM = "Example Forge" <forge@example.com>
USER = forge@example.com
; PASSWD comes from GITEA__mailer__PASSWD__FILE (systemd unit / docker secret)
SKIP_VERIFY = false
[log]
MODE = console,file
LEVEL = Info
ROOT_PATH = /var/log/gitea
ENABLE_ACCESS_LOG = true
[metrics]
ENABLED = false
[api]
ENABLE_SWAGGER = false
[cors]
ENABLED = false
[actions]
ENABLED = true
DEFAULT_ACTIONS_URL = self
[picture]
DISABLE_GRAVATAR = true
[ssh.minimum_key_sizes]
ED25519 = 256
ECDSA = 256
RSA = 3072
DSA = -1
"""),
    "unit": ("gitea-hardened.service", """# ── OGiteaX hardened baseline — /etc/systemd/system/gitea.service ──
[Unit]
Description=Gitea (Git with a cup of tea)
After=network.target postgresql.service
[Service]
Type=simple
User=git
Group=git
WorkingDirectory=/var/lib/gitea/
RuntimeDirectory=gitea
ExecStart=/usr/local/bin/gitea web --config /etc/gitea/app.ini
Restart=always
Environment=USER=git HOME=/home/git GITEA_WORK_DIR=/var/lib/gitea
Environment=GITEA__mailer__PASSWD__FILE=/etc/gitea/smtp_password
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/var/lib/gitea /var/log/gitea
ProtectHome=read-only
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
LockPersonality=true
CapabilityBoundingSet=
AmbientCapabilities=
SystemCallArchitectures=native
[Install]
WantedBy=multi-user.target
"""),
    "runner": ("act_runner-hardened.yaml", """# ── OGiteaX hardened baseline — act_runner config.yaml ──
# chmod 0600 config.yaml .runner ; run act_runner as an unprivileged user with rootless docker
log:
  level: info
runner:
  file: .runner
  capacity: 1
  timeout: 3h
  insecure: false
  fetch_timeout: 5s
  fetch_interval: 2s
  labels:
    - "ubuntu-latest:docker://node:20-bookworm"
cache:
  enabled: true
container:
  network: ""
  privileged: false
  options:
  workdir_parent:
  valid_volumes: []
  docker_host: "-"
  force_pull: true
"""),
    "nginx": ("gitea-hardened.conf", """# ── OGiteaX hardened baseline — /etc/nginx/sites-available/gitea.conf ──
server {
    listen 80;
    listen [::]:80;
    server_name git.example.com;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl;
    listen [::]:443 ssl;
    http2 on;
    server_name git.example.com;
    ssl_certificate     /etc/letsencrypt/live/git.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/git.example.com/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_prefer_server_ciphers off;
    add_header Strict-Transport-Security "max-age=63072000" always;
    add_header X-Content-Type-Options nosniff always;
    client_max_body_size 512m;
    location /metrics { deny all; }
    location /debug/ { deny all; }

    location / {
        proxy_pass http://127.0.0.1:3000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-WEBAUTH-USER "";
    }
}
"""),
}

_TEMPLATE_ORDER = ["ini", "unit", "runner", "nginx"]

def template_text(which: str) -> str:
    if which in HARDENED_TEMPLATES:
        return HARDENED_TEMPLATES[which][1]
    return "\n".join(HARDENED_TEMPLATES[k][1] for k in _TEMPLATE_ORDER)

def explain_rule(rid: str) -> Optional[str]:
    rid = rid.strip().upper()
    if re.fullmatch(r"\d+", rid):
        rid = "OGT-" + rid.zfill(3)
    r = RULES.get(rid)
    if not r:
        return None
    L = [r["id"] + " — " + r["title"], "  severity    : " + r["severity"],
         "  category    : " + CATEGORIES.get(r["category"], r["category"]), "  CWE         : " + (r["cwe"] or "-"),
         "  ATT&CK      : " + (r["mitre"] or "-"), ""]
    L += ["  " + x for x in textwrap.wrap("Why: " + r["description"], 90)]
    L.append("")
    L += ["  " + x for x in textwrap.wrap("Fix: " + r["remediation"], 90)]
    if rid == "OGT-096":
        L.append("")
        L.append("  Baseline: Gitea latest " + ".".join(map(str, _GITEA_LATEST)) + " (supported ≥ " +
                 ".".join(map(str, _GITEA_MIN_SUPPORTED)) + "); Forgejo latest " + str(_FORGEJO_LATEST) +
                 " (supported ≥ " + str(_FORGEJO_MIN_SUPPORTED) + ").")
    return "\n".join(L)

