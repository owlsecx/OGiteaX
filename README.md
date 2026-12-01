<h1 align="center">🦉 OGiteaX</h1>

<p align="center"><b>Gitea / Forgejo Configuration Auditor</b><br/>
app.ini · GITEA__/FORGEJO__ env · systemd & docker-compose · act_runner · built-in SSH · fronting NGINX</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OWeb-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OGiteaX/releases/tag/v1.0.0"><b>⬇️ Download v1.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED TESTING ONLY** — Use OGiteaX only against systems you own or
> have explicit written permission to audit. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OGiteaX is fully open source.** The complete source code is published in
> this repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OGiteaX is a configuration security auditor for self-hosted
[Gitea](https://gitea.io) and [Forgejo](https://forgejo.org) git forges. It
parses an `app.ini` (go-ini syntax) together with `GITEA__`/`FORGEJO__`
environment overrides from docker-compose, systemd `Environment=` lines and
`__FILE` secrets, then runs **105 rules** across installer lock, cryptographic
secrets, transport exposure, registration and sign-in, passwords and sessions,
reverse-proxy auth, git hooks, webhook/migration SSRF, database and mailer,
built-in SSH crypto, logging, metrics/API/CORS, Gitea Actions and `act_runner`,
service units, file permissions, a fronting NGINX and version lifecycle. Every
finding carries a severity, CWE and MITRE ATT&CK mapping, and the run is scored
into a 0–100 grade. Reports export to TXT, MD, JSON, CSV or SARIF.

---

## 💭 Why I built this

A hardened Gitea or Forgejo instance lives and dies by its `app.ini` — and that
config is scattered across a file, environment overrides, a compose file, a
systemd unit, maybe a `__FILE` secret and an NGINX vhost in front. Checking all
of it by hand, against the current defaults, for every install, is slow and easy
to get wrong. I wanted one tool that reads the whole picture the way the server
does, flags the weak settings with a CWE and a fix, and gives me a grade and a
SARIF file I can gate CI on. That is OGiteaX.

— Khaled.s.Haddad

---

## ✨ Features

- **Full go-ini `app.ini` parser** with `GITEA__`/`FORGEJO__` environment
  overrides, docker-compose, systemd `Environment=` and `__FILE` secrets
- **105 rules** (`OGT-###`) across 19 categories — installer lock, secrets,
  transport, auth/OpenID/2FA, passwords & cookies, reverse-proxy auth, git
  hooks, webhook/migration SSRF, DB & mailer, built-in SSH, logging, metrics &
  CORS, Actions & `act_runner`, service units, permissions, NGINX, lifecycle
- **CWE + MITRE ATT&CK** mapping on every finding
- **0–100 score with letter grade** and a severity breakdown
- **Six severities** — critical, high, medium, low, info, pass
- **Audit a file, a directory, a compose project or an extracted `gitea dump`**
- **Offline-root mode** — discover and audit a mounted tree
- **Local host scan** — find configs on this host (read-only)
- **File & directory permission checks** (skippable with `--no-perms`)
- **Secret strength** checks with masked output (`--show-secrets` to reveal)
- **Hardened templates** — `app.ini`, systemd unit, `act_runner`, NGINX
- **Rule catalogue** and per-rule **explain** with remediation
- **`--demo` self-test** — weak vs hardened reference sets
- **CI gates** — `--min-severity` and `--fail-on`
- **Five report formats** — TXT, MD, JSON, CSV, SARIF
- Pure Python standard library — no third-party dependencies

---

## ⚙️ Requirements

- **Linux**
- From source: Python 3.8+ (standard library only — no third-party packages)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OGiteaX` from the
[v1.0.0 release](https://github.com/owlsecx/OGiteaX/releases/tag/v1.0.0):

```bash
chmod +x OGiteaX
./OGiteaX
```

**From source:**

```bash
git clone https://github.com/owlsecx/OGiteaX.git
cd OGiteaX
pip install .          # installs the `OGiteaX` command
# or run it without installing:
python3 -m ogiteax
```

---

## 🚀 Usage

Launch `OGiteaX` with no arguments for the interactive menu:

```
[1]  Audit File          app.ini / unit / compose / act_runner / nginx
[2]  Audit Directory     custom dir / compose project / extracted gitea dump
[3]  Audit Offline Root  discover & audit a mounted tree
[4]  Scan This Host      find configs locally (read-only)
[5]  Hardened Templates  app.ini / systemd unit / act_runner / nginx
[R]  Rule Catalogue      IDs, severity, CWE, ATT&CK
[E]  Explain Rule        details & remediation for one rule
[D]  Self-Test Demo      weak vs hardened sets
[S]  Settings            thresholds, filters, masking ...
[A]  About               version & scoring model
[X]  Exit
```

Or drive it from the command line / CI:

```bash
# audit an app.ini and print the report
OGiteaX /etc/gitea/app.ini

# audit a compose project or extracted dump directory
OGiteaX ./gitea-deploy

# discover and audit a mounted tree
OGiteaX --scan --root /mnt/server

# SARIF report, fail the build on any high finding
OGiteaX /etc/gitea/app.ini --sarif -o gitea.sarif --fail-on high

# other formats: --json  --md  --csv   filters: --min-severity  --no-perms  --show-secrets
# rules: --list-rules   one rule: --explain OGT-044   templates: --template all
```

---

## 🗂️ Project layout

```
ogiteax/
  cli.py          command-line entry point
  climode.py      CLI argument handling & run
  menu.py         interactive main menu
  interactive.py  interactive audit modules
  checks.py       rule check engine
  rules.py        rule catalogue (OGT-###)
  knowledge.py    CWE / ATT&CK knowledge base
  scoring.py      0–100 score & grade
  discovery.py    config discovery / host scan
  parsers.py      go-ini / env / compose / unit parsers
  installmodel.py install & deployment model
  pathhelpers.py  path & filesystem helpers
  config.py       audit context & options
  findingmodel.py finding data model
  rendering.py    report rendering
  exports.py      TXT / MD / JSON / CSV / SARIF exporters
  save.py         report output / saving
  templates.py    hardened config templates
  demo.py         --demo self-test
  uiprim.py       terminal UI primitives
  palette.py      terminal colours & helpers
  constants.py    version & tool constants
```

---

## 🔍 Transparency

OGiteaX is fully open source: the complete code is in this repository, so you
can read exactly what it does. **No telemetry, no analytics, no licence
check-in.** It only reads the files you point it at — it never contacts the
network. Verify it yourself — read `checks.py` and `parsers.py`.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback

Found a bug or have an idea? Open an
[issue](https://github.com/owlsecx/OGiteaX/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

OGiteaX is part of the **OwlSec Toolkit**: 275+ original security and privacy
tools, shipped in [Owl OS](https://github.com/owlsecx/owl-os).

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0](LICENSE).
