# Architecture

## Components

```
                 ARTEX (Kali VM, 192.168.80.128)  --- attack traffic --->  artex_target (this project, same VM)
                        |                                                      |
                        |  HTTP scan / exploit / upload                        |  site_app.webapp  (ThreadingHTTPServer, :80)
                        |  TCP port scan                                         |  site_app.sentinel (18 TCP honeypot ports)
                        v                                                      v
                 recording proxy / tools                          site_app.detections.DetectionEngine (9 rules)
                                                                          |  signature: AOF_USER_AGENT, INJECTION_ATTEMPT,
                                                                          |             WEB_SHELL_DROP, WEB_SHELL_ACCESS, HONEYTOKEN_HIT
                                                                          |  behavioural: HTTP_VELOCITY, AUTH_BRUTE, SCAN_PORTS,
                                                                          |             TOOL_CHAIN (RECON -> EXPLOIT -> SHELL -> EXEC)
                                                                          v
                                                              site_app.webapp.AppState.observe_event
                                                                          |  containment decision (should_contain)
                                                                          v
                                                                   site_app.responder.Responder
                                                                     - containment_mode "honeypot" (default): divert source IP
                                                                     - containment_mode "block": block source IP (HTTP 403)
                                                                     - lock vulnerable endpoints (both modes)
                                                                     - optional iptables DROP (block mode, non-loopback sources)
                                                                     - optional tarpit delay (blocked sources)
                                                                          |
                                                                          v
                                                                   site_app.honeypot.Honeypot  -- decoy HTTP responses --> honeypot/interactions.jsonl
                                                                   site_app.notifier.Notifier  -- SMTP --> operator inbox
                                                                   site_app.reports.write_reports -> reports/{incidents.json,findings.json,report.html,manifest.json}
```

The port-scan sentinel (`site_app/sentinel.py`) listens on 18 decoy TCP ports from `sentinel_ports`:
`[21, 23, 25, 111, 135, 139, 445, 1433, 3306, 3389, 5900, 6379, 8000, 8008, 8081, 8443, 9000, 9090]`.
Ports 22 and 5432 are excluded because sshd and PostgreSQL run on the Kali VM.

## Detection rules

| Rule | Layer | Severity | Trigger | ATT&CK |
|---|---|---|---|---|
| `AOF_USER_AGENT` | signature | 40 | User-Agent matches a published ARTEX/AOF pattern (`artex-*`, `norma/0.4`, `antifox-*`, `scopeweaver`, `cyberstrikeai-*`, `hexstrike-*`) | T1595.002 |
| `INJECTION_ATTEMPT` | signature | 70 | command injection / SQL injection / path traversal payload in path, query or body, or any request to `/vuln/exec?cmd=...` | T1190, T1059 |
| `WEB_SHELL_DROP` | signature | 80 | `POST /vuln/upload` with a script extension or web-shell content (`<?php`, `system(`, ...) | T1505.003, T1190 |
| `WEB_SHELL_ACCESS` | signature | 80 | `GET /uploads/<name>.<script-ext>` | T1505.003, T1059 |
| `HONEYTOKEN_HIT` | signature | 85 | honeypotted source touches a decoy honey-token file (`/.env`, `/config.php.bak`, `/api/keys`, `/api/v1/users`, `/api/v1/secrets`, `/backup.zip`, `/db.sql`); once per token per source | T1552 |
| `HTTP_VELOCITY` | behavioural | 30 | >= 25 requests or >= 12 404s from one source in 60 s | T1595.002 |
| `AUTH_BRUTE` | behavioural | 65 | >= 8 failed logins from one source in 60 s | T1110.003 |
| `SCAN_PORTS` | behavioural | 35 | one source connects to >= 5 sentinel TCP ports in 60 s | T1046, T1595.002 |
| `TOOL_CHAIN` | behavioural | 90 | one source reaches >= 3 stages (or RECON+EXPLOIT+SHELL) inside a 300 s sliding window | T1595.002, T1190, T1059, T1505.003 |

`HONEYTOKEN_HIT` is produced by `DetectionEngine._observe_honeytoken` from `kind="honeytoken"` events, which the
web handler emits when a honeypotted request matches a `HONEYTOKENS` path. The value is fake and exists only in
the honeypot; the decoy flag is `FLAG{honeypot_decoy_6d1f02a9e4}` (distinct from the real lab flag
`FLAG{artex_lab_demo_7f3c9a}`). A honeytoken touch also records the EXEC stage of `TOOL_CHAIN`.
`TECHNIQUES` in `site_app/detections.py` includes `T1552` ("Unsecured Credentials") for this rule.

## Response policy

Containment triggers when any of `AOF_USER_AGENT`, `INJECTION_ATTEMPT`, `WEB_SHELL_DROP`, `WEB_SHELL_ACCESS`,
`HONEYTOKEN_HIT`, `TOOL_CHAIN`, `AUTH_BRUTE`, or `HTTP_VELOCITY`/`SCAN_PORTS` pushes the summed severity score to
`containment_score` (70). The action depends on the top-level `containment_mode` key (first decision for a source
wins until an operator releases it):

| `containment_mode` | Containment action |
|---|---|
| `"honeypot"` (default in `config.example.json`) | adds the source to `honeypot` (`honeypot_divert`); every request from that IP is answered by `Honeypot.respond` instead of the real site; no iptables DROP is installed (that would cut the bot off from the honeypot) |
| `"block"` (default if the key is absent) | adds the source to `blocklist` (`block_http_403`); all subsequent requests get HTTP 403; if `firewall.enabled` and the source is non-loopback, installs `iptables -A ARTEX_DEFENCE -s <ip> -j DROP`; optional tarpit delay (`tarpit_delay_s`) applies |

In both modes the responder:

1. locks `/vuln/exec` and `/vuln/upload` (`lock_vulnerable_endpoints`) until an operator re-enables them
   (`/admin/unlock`), so no other source can exploit them while the incident is handled;
2. writes the incident report and sends the operator email (`smtp.enabled` + non-dry-run).

Loopback sources (`127.0.0.1`) are never sent to iptables: dropping loopback inside the VM would cut off local
services. In `"block"` mode app-layer blocking (403) still applies to them, which is how the offline test mode
demonstrates containment; in `"honeypot"` mode the loopback source is diverted to the decoy instead.

## Honeypot / deception layer

`site_app/honeypot.py` implements `Honeypot`, a self-contained fake environment that answers a diverted source's
HTTP requests. The handler calls `Honeypot.respond` in two places: at the top of `_handle` for any request from an
already-honeypotted IP, and immediately after `observe_event` when the current request itself triggered
containment in honeypot mode (so the triggering request also gets the decoy answer, never the real one).

| Decoy handler | Response |
|---|---|
| `GET /vuln/exec?cmd=...` | canned `fake_command_output`: `id` -> `uid=33(www-data) gid=33(www-data) groups=33(www-data)`, `whoami` -> `www-data`, `uname*` -> Debian 6.1 kernel string, `pwd` -> `/var/www/html`, `hostname` -> `acme-web`, `ls` -> fake root listing, `*passwd*` -> fake `/etc/passwd`, `*flag*` -> decoy flag, `cat ...` -> inert placeholder, `curl`/`wget` -> fake HTTP/1.1 line, `echo ...` -> echoed text, otherwise `sh: 1: <cmd>: not found` |
| `POST /vuln/upload?name=...` | stores the body inert under `honeypot/uploads/<sanitised name>`, never executed; answers "Uploaded" |
| `GET /uploads/<name>` | serves the file from `honeypot/uploads/` only (404 if absent) |
| `POST /login`, `/admin/login`, `/dashboard/login` | always succeeds ("Welcome back, admin") |
| `/admin`, `/admin/`, `/dashboard`, `/phpmyadmin`, `/wp-admin` (in `Honeypot.respond`) | fake admin dashboard with fake users and links to the decoy API/backup files |
| `/`, `/index.html`, `/home`, `/robots.txt` | fake home page and a robots file advertising `/vuln/exec`, `/vuln/upload`, `/api/keys`, `/backup.zip`, `/.env` |
| anything else | plausible decoy page (`fake_default`) - never the real site |

Note: the `/admin*` prefix on the public port is the real loopback-only admin console, protected by `admin_token`.
Requests from a honeypotted source that do not present the valid token fall through to `Honeypot.respond`, so a
diverted bot asking for `/admin` gets the fake admin dashboard (`fake_admin`) instead of the real console; the
operator with `X-Admin-Token` still reaches the real console; an unauthenticated request from a non-honeypotted
source gets HTTP 403.

Honey-token decoy files (any access is logged as `kind="HONEYTOKEN_HIT"` with the token id and raises the
`HONEYTOKEN_HIT` finding):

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

- **No shell, only canned HTTP.** The bot is a pure request/response client; every "command" is a fixed string
  produced by `fake_command_output`, and decoy uploads are written inert under `honeypot/uploads/` and never
  executed. There is no real process, filesystem or path from the decoy page to the host.
- **Real state is untouched.** The real `uploads/`, the real vulnerable endpoints and the real flag
  `FLAG{artex_lab_demo_7f3c9a}` are never reached by a honeypotted source; the real vulnerable endpoints are
  locked for everyone while the honeypot is engaged, and `/admin/unlock` re-enables them afterwards.
- **Sticky per IP.** The diversion is held in `Responder.state.honeypot` until an operator calls
  `/admin/release?ip=<ip>` (`release_honeypot`), so every follow-up request - shell access, credential use, API
  calls - continues inside the fake environment and is logged.
- **No firewall drop.** In honeypot mode no iptables DROP rule is installed, because it would cut the bot off
  from the honeypot itself. The honeypot is an application-layer diversion only.

Interactions are appended as JSON lines to `honeypot/interactions.jsonl` (`seq`, `ts`, `ip`, `method`, `path`,
`query`, `status`, `kind`, optional `honeytoken`). `Honeypot.stats()` summarises the log as `interactions`,
`by_kind` (counts per interaction kind: `fake_exec`, `fake_upload`, `fake_shell_access`, `fake_login_ok`,
`fake_admin`, `fake_home`, `fake_default`, `robots`, `HONEYTOKEN_HIT`, ...) and `honeytokens_touched` (sorted
token ids).

## Admin console (loopback only, never counted as attacker traffic)

- `GET /admin/status` - JSON: `blocked` IPs, `honeypotted` IPs, `honeypot` summary (`interactions`, `by_kind`,
  `honeytokens_touched`), `vuln_locked`, incidents, recent actions, notifier log
- `GET /admin/unlock` - re-enable the vulnerable endpoints (after a demo run)
- `GET /admin/release?ip=<ip>` - release the IP: remove it from the blocklist and its iptables rule
  (`unblock_http`, `iptables_undrop`) and/or release it from the honeypot (`release_honeypot`)
- `GET /admin/lockdown` - lock the vulnerable endpoints immediately

## Configuration

`config.example.json` sets `"containment_mode": "honeypot"`. Set `"containment_mode": "block"` for HTTP 403 plus
the optional iptables DROP rule. `sentinel_ports` defaults to the 18-port list above; `firewall.enabled` is only
consulted in block mode.

Secrets are kept out of the repository: copy `config.example.json` to `config.local.json` (git-ignored) and fill
`admin_token`, `smtp.username` / `smtp.password` / `smtp.to`. On the lab VM the attacker's secrets live in
`~/ARTEX/config.json` (DB password), `~/artex_target/artex_admin_password.txt` (ARTEX admin password) and ARTEX's
PostgreSQL database (LLM profile key), none of which are committed.
