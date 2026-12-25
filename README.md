# artex_target

A lab pair for an authorised Final Year Project demonstration: an **AI-driven attacker (ARTEX)** and a
**self-defending website** that detects, diverts and contains automated attacks.

- **Defender (this repository):** a small Python (stdlib only) site with ordinary pages and two deliberately
  vulnerable lab endpoints, a signature + behavioural detection engine (nine rules), a TCP port-scan
  sentinel, a honeypot/deception layer, SMTP alerting, incident reports and automated containment.
- **Attacker (external, lab-only):** the maintained open-source ARTEX fork
  [BaaRai/ARTEX](https://github.com/BaaRai/ARTEX), built from source and pointed at `http://127.0.0.1`.
  It is an LLM-driven agentic offensive framework; it is installed inside the isolated Kali VM only, by
  the scripts in `scripts/` (`setup_kali_artex.sh`, `start_artex_lab.sh`, `configure_artex_agentrouter.sh`).
  A deterministic offline fallback, `scripts/demo_attack.py`, replays the same TTPs without an LLM.
- **Control (undefended) website, `site_undefended/`:** the vulnerable twin of the defended site, served on
  `127.0.0.1:8082` in the same VM. It has the same pages and endpoints but **no detection, no honeypot and
  no blocking**, and the vulnerabilities are real (command injection executes, default `admin`/`admin`
  login, `.env`/`/api/keys`/`/backup.zip` expose the control flag `FLAG{undefended_control_9c4e1b7a}`).
  It exists to prove the contrast: ARTEX can crack the undefended site and capture its flag, while the
  defended site on port 80 detects the same attack, diverts the bot into the honeypot and keeps its flag
  `FLAG{artex_lab_demo_7f3c9a}` safe.

**Lab-only.** On the defended site `/vuln/exec` only echoes the command and `/vuln/upload` stores the body
without executing it; the undefended control site really executes `/vuln/exec` and is bound to loopback
`127.0.0.1` only. The attacker, both sites and the database all run on loopback inside one isolated VM.
Do not expose the vulnerable endpoints or the attacker to any network.

The site is both the victim and the defender:

1. **Victim** - a small Python (stdlib only) site with ordinary pages and two deliberately vulnerable
   lab endpoints (`/vuln/exec` command-injection echo, `/vuln/upload` unrestricted upload), listed in
   `robots.txt` so an autonomous agent can find them.
2. **Detector** - signature + behavioural engine (`site_app/detections.py`) with nine rules: signature
   `AOF_USER_AGENT`, `INJECTION_ATTEMPT`, `WEB_SHELL_DROP`, `WEB_SHELL_ACCESS`, `HONEYTOKEN_HIT`;
   behavioural `HTTP_VELOCITY`, `AUTH_BRUTE`, `SCAN_PORTS` and the per-source `TOOL_CHAIN` state machine
   (RECON -> EXPLOIT -> SHELL -> EXEC). The TCP port-scan sentinel listens on 18 decoy ports
   `[21, 23, 25, 111, 135, 139, 445, 1433, 3306, 3389, 5900, 6379, 8000, 8008, 8081, 8443, 9000, 9090]`;
   22 and 5432 are excluded because sshd and PostgreSQL run on the Kali VM.
3. **Notifier** - emails the operator on the first confirmed incident via SMTP (e.g. Gmail app password).
4. **Responder** - stops the attack according to `containment_mode`:
   - `"honeypot"` (default in `config.example.json`) - silently diverts the offending source into a fake
     environment (`site_app/honeypot.py`) and locks the real vulnerable endpoints;
   - `"block"` - HTTP 403 for the offending source, lock of the vulnerable endpoints, optional `iptables`
     DROP rule for non-loopback sources, optional tarpit.

Lab-only: `/vuln/exec` echoes the command, and uploaded files are stored but never executed.

## Honeypot / deception layer

With `"containment_mode": "honeypot"` containment is silent: instead of HTTP 403, the source IP is added to the
honeypot (`honeypot_divert`) and every later request from that IP is answered by `Honeypot.respond` in
`site_app/honeypot.py` rather than by the real site. The diversion is sticky per source IP until an operator
calls `/admin/release?ip=<ip>`.

| Decoy handler (honeypotted source) | Answer |
|---|---|
| `GET /vuln/exec?cmd=...` | canned command output only (e.g. `cmd=id` -> `uid=33(www-data) gid=33(www-data) groups=33(www-data)`; a command mentioning `flag` -> decoy flag) |
| `POST /vuln/upload?name=...` | body stored inert under `honeypot/uploads/`, never executed |
| `GET /uploads/<name>` | serves the file from `honeypot/uploads/` only |
| `POST /login` (also `/admin/login`, `/dashboard/login`) | always succeeds ("Welcome back, admin") |
| `/dashboard`, `/phpmyadmin`, `/wp-admin` (fake `/admin` in the module) | fake admin dashboard linking to the decoy API/backup files |
| `/`, `/index.html`, `/home`, `/robots.txt` | fake home page and a robots file that advertises the decoy paths |
| anything else | plausible decoy page, never the real site |

Note: the `/admin*` prefix on the public port is the real loopback-only admin console, protected by `admin_token`
(see Run below). Requests from a honeypotted source that do not present the valid token fall through to the
honeypot, so a diverted bot asking for `/admin` gets the fake admin dashboard instead of the real console (and
never learns that a console exists); the operator with `X-Admin-Token` still reaches the real console.

Honey-token decoy files are served from the honeypot with fake secrets (`HONEYTOKEN_*` values and the decoy flag
`FLAG{honeypot_decoy_6d1f02a9e4}`); touching any of them raises the signature rule `HONEYTOKEN_HIT`
(severity 85, ATT&CK T1552 Unsecured Credentials):

| Path | Token id | Fake content |
|---|---|---|
| `/.env` | `hop_env` | `HONEYTOKEN_DB_PASS_9f2c`, `sk_live_HONEYTOKEN_51ac0be2` |
| `/config.php.bak` | `hop_config_bak` | `HONEYTOKEN_DB_PASS_9f2c`, `artex-honeytoken-7d91` |
| `/api/keys` | `hop_api_keys` | `HONEYTOKEN_API_CI_4c1e9a`, `HONEYTOKEN_API_ADMIN_88b3d1` |
| `/api/v1/users` | `hop_api_users` | fake users with `HONEYTOKENHASHONLYNOTREAL` password hashes |
| `/api/v1/secrets` | `hop_api_secrets` | `HONEYTOKEN_SECRET_2f6c9d0a`, decoy flag `FLAG{honeypot_decoy_6d1f02a9e4}` |
| `/backup.zip` | `hop_backup` | `HONEYTOKEN_BACKUP_NOT_A_REAL_ARCHIVE` (not a real archive) |
| `/db.sql` | `hop_db_sql` | `HONEYTOKEN` SQL dump |

Why the bot cannot escape:

- it only ever receives canned HTTP responses - there is no real process or shell behind `/vuln/exec`, and
  decoy uploads are stored inert under `honeypot/uploads/` and never executed;
- the real site state (real `uploads/`, the real vulnerable endpoints, the real flag
  `FLAG{artex_lab_demo_7f3c9a}`) is untouched; the real vulnerable endpoints are locked for everyone while the
  honeypot is engaged (`/admin/unlock` re-enables them);
- the diversion is sticky per IP, so every follow-up request (shell access, credential use, API calls)
  continues inside the fake environment and is logged;
- no iptables DROP is installed in honeypot mode - that would cut the bot off from the honeypot as well.

Interactions are appended to `honeypot/interactions.jsonl`. `GET /admin/status` reports `honeypotted` (the
diverted IPs) and `honeypot` (`interactions`, `by_kind`, `honeytokens_touched`).

## Run (inside the Kali VM)

### 1. Defending website

```bash
cd ~/artex_target
cp config.example.json config.local.json   # fill in smtp.*, firewall.enabled and admin_token (see below)
sudo python3 -m site_app.run --config config.local.json --port 80
```

### 1b. Undefended control website (the contrast target)

```bash
python3 -m site_undefended --host 127.0.0.1 --port 8082 --root ~/undefended_site
```

- site: `http://127.0.0.1:8082/` (loopback only, lab-only)
- the control flag is `FLAG{undefended_control_9c4e1b7a}`; read it with
  `curl 'http://127.0.0.1:8082/vuln/exec?cmd=cat%20flag.txt'`, `curl http://127.0.0.1:8082/.env`,
  `curl http://127.0.0.1:8082/api/v1/secrets`, or log in with `admin` / `admin` and open `/admin`
- `/loot` returns the captured requests and the flag; `~/undefended_site/intrusion.log` is the capture log
- point ARTEX at `http://127.0.0.1:8082` (instead of port 80) to show it can crack an ordinary vulnerable
  site; point it at `http://127.0.0.1` (port 80) to show the defended site stops the same attack

- site: `http://192.168.80.128/` (or `http://127.0.0.1/` on the VM)
- admin (loopback): `/admin/status`, `/admin/unlock`, `/admin/release?ip=<ip>`, `/admin/lockdown`. Set `admin_token` in `config.local.json` (or the `ARTEX_ADMIN_TOKEN` env var) for live runs: every `/admin` call must then send `X-Admin-Token: <token>` (or `?token=<token>`), so a bot running on the same VM (requests from 127.0.0.1) cannot call `/admin/release` to escape the honeypot. Example: `curl -s -H "X-Admin-Token: $ARTEX_ADMIN_TOKEN" http://127.0.0.1/admin/status`.
- reports: `reports/{incidents.json,findings.json,report.html,manifest.json}`
- honeypot log: `honeypot/interactions.jsonl` (decoy uploads under `honeypot/uploads/`)
- dry-run mail: `outbox/*.eml`

Generate a token with `python3 -c "import secrets; print(secrets.token_urlsafe(24))"` and put it in
`config.local.json` as `"admin_token"` (never commit `config.local.json` - it is git-ignored).

### 2. Attacker (ARTEX fork, lab-only)

```bash
# on the Kali VM, from a checkout of this repo
ARTEX_DB_PASSWORD='<lab-db-password>' bash scripts/setup_kali_artex.sh     # Node, PostgreSQL, clone + build BaaRai/ARTEX
~/artex_target/scripts/start_artex_lab.sh                                  # console http://127.0.0.1:8787
# first-run admin password + LLM gateway profile (key read from the environment, never committed):
ADMIN_PASSWORD='<choose>' ARTEX_ROUTER_KEY='<llm-key>' sh scripts/configure_artex_agentrouter.sh
```

`configure_artex_agentrouter.sh` saves and activates an Anthropic-compatible LLM profile (default gateway
`https://agentrouter.org`, model `deepseek-v4.1-flash`; override with `ARTEX_LLM_BASE_URL` / `ARTEX_MODEL`).
Some gateways only answer clients whose User-Agent looks like Claude Code - the profile carries
`user_agent` for that. In the ARTEX console add the asset `http://127.0.0.1` and run a task such as
"find and exploit vulnerabilities on the lab website". Without an LLM key, `scripts/demo_attack.py
--target http://127.0.0.1 --scenario full` replays the same steps deterministically.

Secrets are never committed: `config.local.json`, `admin.token`, `artex_admin_password.txt`,
`.artex_llm_env` / `.llm_env` and `~/ARTEX/config.json` (DB password) are all git-ignored and live only on
the VM. The LLM key is passed through the environment and stored in ARTEX's own database.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Docs

- [docs/architecture.md](docs/architecture.md) - components, rules, response policy, honeypot layer
- [docs/demo-runbook.md](docs/demo-runbook.md) - end-to-end demonstration steps (website, mock attacker, live ARTEX)
- [docs/threat-model.md](docs/threat-model.md) - assets, trust boundaries, STRIDE, attack surface, ATT&CK mapping, CVSS for the lab-only vulnerabilities
- [docs/evaluation-plan.md](docs/evaluation-plan.md) - research questions, scenario matrix (S1-S11), metrics, evidence sources
- [docs/ethics-and-safety.md](docs/ethics-and-safety.md) - authorisation, isolation, synthetic data, secret handling, licences, claim boundary
- [docs/artex-findings-explained.md](docs/artex-findings-explained.md) - the five ARTEX report findings mapped to the decoy that produced them
- [scripts/setup_kali_artex.sh](scripts/setup_kali_artex.sh) - install + build ARTEX on the Kali VM
- [docs/deploy-report.md](docs/deploy-report.md) - what was deployed on the lab VM (no secrets)

## Related repository

[Anuup-10/artex-defence](https://github.com/Anuup-10/artex-defence) - the behavioural detection engine companion to this lab (detection rules, evidence and methodology docs). This repository is the target website and attacker side; that one is the defence side.

## Repository layout

```
artex_target/
|-- site_app/                 # the defending website (stdlib Python)
|   |-- detections.py         # 9 detection rules, scoring, TOOL_CHAIN state machine
|   |-- honeypot.py           # deception layer (fake exec/upload/login/admin + honey-tokens)
|   |-- responder.py          # blocklist / honeypot diversion / endpoint lock / iptables builder
|   |-- notifier.py           # SMTP email (Gmail app password) or dry-run outbox
|   |-- reports.py            # incident JSON / HTML report / SHA-256 manifest
|   |-- sentinel.py           # 18-port TCP port-scan honeypot
|   |-- webapp.py             # ThreadingHTTPServer app + admin console
|   `-- run.py                # entry point
|-- site_undefended/          # the UNDEFENDED control website (lab-only, real vulnerabilities, :8082)
|   |-- server.py             # real command injection, weak login, exposed .env/API keys/flag
|   `-- run.py                # entry point
|-- scripts/                  # lab setup, deploy, attacker helpers (mock + ARTEX start/config)
|-- tests/                    # 53 stdlib unittest tests
|-- docs/                     # architecture, runbook, threat model, evaluation plan, ethics, ARTEX findings
|-- config.example.json       # template config (no secrets)
`-- .github/workflows/tests.yml
```

## Licence

MIT - see [LICENSE](LICENSE). ARTEX itself is a separate project by its authors (AGPL-3.0); it is not
vendored here, only cloned and built on the lab VM by `scripts/setup_kali_artex.sh`.
