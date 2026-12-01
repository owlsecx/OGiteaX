from __future__ import annotations

import re
from typing import Dict, Set, Tuple

# ═══════════════════════════════════════════════════════════════
# KNOWLEDGE BASE
# ═══════════════════════════════════════════════════════════════

# Values that appeared in upstream sample configs / tutorials and must never be used.
_KNOWN_DEFAULT_SECRETS: Set[str] = {
    "!#@fdewrewr&*(", "changeme", "change_me", "secret", "secretkey", "secret_key", "gitea", "forgejo",
    "password", "123456", "your_secret_key", "internal_token", "jwt_secret", "lfs_jwt_secret", "test",}
_SECRET_KEYS: Dict[str, Tuple[str, str]] = {
    # section.KEY → (rule, URI key)
    "security.SECRET_KEY":     ("OGT-004", "SECRET_KEY_URI"),
    "security.INTERNAL_TOKEN": ("OGT-007", "INTERNAL_TOKEN_URI"),
    "oauth2.JWT_SECRET":       ("OGT-008", "JWT_SECRET_URI"),
    "server.LFS_JWT_SECRET":   ("OGT-009", "LFS_JWT_SECRET_URI"),}
_WEAK_CIPHER_RE = re.compile(r"(^|[:\s!+-])(NULL|EXPORT|EXP-|aNULL|eNULL|ADH|AECDH|RC4|DES-CBC|3DES|"
                             r"DES-CBC3|MD5|IDEA|SEED|PSK)", re.I)
_LEGACY_PROTO_RE = re.compile(r"\b(SSLv2|SSLv3|TLSv1(?!\.[23])(\.[01])?)\b")
_SSH_WEAK_CIPHERS = re.compile(r"(cbc|arcfour|3des|blowfish|cast128)", re.I)
_SSH_WEAK_KEX = re.compile(r"(diffie-hellman-group1-sha1|diffie-hellman-group14-sha1|"
                           r"diffie-hellman-group-exchange-sha1)", re.I)
_SSH_WEAK_MAC = re.compile(r"(hmac-md5|^hmac-sha1$|hmac-sha1-96|hmac-sha1-etm|-96$|umac-64)", re.I)
_SECRETISH_URL_RE = re.compile(r"://[^/\s:@]*:([^@\s/]+)@|password=([^&;\s,]+)", re.I)
_PRIVATE_HOST_RE = re.compile(r"^(\*|loopback|private|0\.0\.0\.0/0|::/0|127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|"
                              r"169\.254\.|localhost|\*\.\*)", re.I)
_SUPERUSER_DB = {"root", "postgres", "sa", "admin", "mysql", "rdsadmin", "azure_superuser"}
_LOCAL_HOSTS = ("", "localhost", "127.0.0.1", "::1", "[::1]")

# Lifecycle heuristics for this build (Oct 2026). Gitea maintains only the newest minor (short
# overlap with the previous one); Forgejo maintains the latest stable + the current LTS line.
_GITEA_MIN_SUPPORTED: Tuple[int, int] = (1, 24)
_GITEA_LATEST: Tuple[int, int] = (1, 25)
_FORGEJO_MIN_SUPPORTED: int = 15
_FORGEJO_LATEST: int = 17

