# ============================================================
#      OGiteaX — Gitea / Forgejo Configuration Auditor
#   app.ini | GITEA__ env | systemd | docker-compose | SSH
#   act_runner | NGINX front-end | dump perms | Grade
#
#   Author  : khaled.s.haddad
#   Website : owlsec.org
#   Version : 1.0.0  — Professional Edition
#   License : MIT
#   Python  : 3.8+
#
#   Changelog v1.0.0
#   ─────────────────────────────────────────────────────────
#   [NEW]  go-ini app.ini parser + GITEA__/FORGEJO__ env overrides
#          (docker-compose, systemd Environment=, __FILE secrets)
#   [NEW]  Installer lock, secret strength (masked), registration,
#          OpenID, 2FA, passwords, cookies, reverse-proxy auth
#   [NEW]  Git hooks RCE, webhook / migration SSRF, DB / SMTP,
#          built-in SSH crypto, logging, metrics, Swagger, CORS
#   [NEW]  Actions + act_runner, systemd / compose, permissions,
#          gitea dump, NGINX front-end, version lifecycle
#   [NEW]  CWE + MITRE ATT&CK, TXT / MD / JSON / CSV / SARIF,
#          --demo self-test, --fail-on / --min-severity CI gates
# ============================================================

