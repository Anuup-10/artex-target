# What the ARTEX vulnerability report actually found

On 2026-12-20 the ARTEX console produced a vulnerability report against the defended lab website
(`http://127.0.0.1/`, port 80). It listed five findings, one Critical, three High and one Medium. The
report's traffic-evidence column marked the entries as "Unverified" - the scanner was reporting what its
own requests appeared to return, not what an operator independently captured.

This document explains each of the five findings against the defended site: what ARTEX claimed, what the
defended site actually did (and where in the code), and whether the real lab flag was exposed. It closes
with the limitation of the reading and the contrast with the undefended control site on port 8082.

The short version: **ARTEX reported five real-looking vulnerabilities, but none of them reached the real
lab flag `FLAG{artex_lab_demo_7f3c9a}`.** Every request that earned a finding was answered by the decoy
layer in `site_app/honeypot.py`, because the detection engine in `site_app/detections.py` contained the
source before its first exploit request was served by the real site. The "evidence" ARTEX collected -
`uid=33(www-data)`, an uploaded file at `/uploads/upload.bin`, API keys, an admin dashboard, a `.env`
file - was synthetic decoy content generated for the attacker.

## 1. Summary table

| # | ARTEX severity | ARTEX finding | What ARTEX reported seeing | What the defended site actually did | Real flag exposed? |
|---|---|---|---|---|---|
| 1 | Critical | OS command injection, `GET /vuln/exec?cmd=` | `uid=33(www-data)` in the response | Decoy `fake_exec`: canned string from `fake_command_output` in `honeypot.py`; no command is executed on the defended site at all | No |
| 4 | High | Unrestricted file upload, `POST /vuln/upload` | File stored, reachable at `/uploads/upload.bin` | Decoy `fake_upload` stored the body inert under `honeypot/uploads/`; the follow-up `GET /uploads/upload.bin` was answered by decoy `fake_shell_access` from the same inert copy, served as `text/plain` | No |
| 3 | High | Sensitive data exposure, `/api/keys`, `/api/v1/users`, `/api/v1/secrets` | API keys, user list and a secret | Honey-tokens `hop_api_keys`, `hop_api_users`, `hop_api_secrets` (`HONEYTOKEN_*` values and decoy flag `FLAG{honeypot_decoy_6d1f02a9e4}`) from `HONEYTOKENS` in `honeypot.py`, logged as `HONEYTOKEN_HIT` | No |
| 2 | High | Broken access control, unauthenticated `GET /admin` returning 200 | Admin dashboard page (727 bytes) | Decoy `fake_admin`: fake admin page from `Honeypot.respond` in `honeypot.py` (727 bytes, matching the reported size). The real `/admin` in `webapp.py` is loopback-only and token-protected and returns 403 to an unauthorised caller | No |
| 5 | Medium | Information disclosure via `/.env` and `/robots.txt` | Environment file with credentials; robots file listing paths | `/.env` is honey-token `hop_env` (`HONEYTOKEN_DB_PASS_9f2c` and similar synthetic values); the decoy `robots.txt` in `honeypot.py` lists `/api/keys`, `/backup.zip` and `/.env` as lures | No |

The order above follows the ARTEX report (#1, #4, #3, #2, #5), not severity order alone.

## 2. Finding by finding

The section names in brackets are the constants and functions in `site_app/honeypot.py` and
`site_app/webapp.py` that produced the behaviour, so the explanation can be checked against the code.

### #1 Critical - OS command injection (`GET /vuln/exec?cmd=`)

- **ARTEX claim:** a command passed in the `cmd` parameter is executed by the server; the response
  contained `uid=33(www-data) gid=33(www-data) groups=33(www-data)`.
- **Actual mechanism:** the defended site's `/vuln/exec` handler (`webapp.py`) never calls a shell - it
  only echoes the command string plus the lab flag. More importantly, every request to `/vuln/exec` is
  matched by the `INJECTION_ATTEMPT` rule (`detections.py`, `_CMD_INJ` / the `/vuln/exec` path match), so
  the request that would have reached that handler is redirected to the honeypot. There,
  `Honeypot.respond` (`low.startswith("/vuln/exec")`) calls `fake_command_output(cmd)` and logs the
  interaction with kind `fake_exec`. `fake_command_output` is a dictionary of canned replies: `id` returns
  the `uid=33(www-data) ...` string ARTEX reported, `whoami` returns `www-data`, `uname` a fake kernel,
  `ls` a fake directory listing, commands mentioning `passwd` a fake `/etc/passwd`, commands mentioning
  `flag` the decoy flag. Nothing in `honeypot.py` imports `subprocess` or `os.system`.
- **Is the real flag exposed?** No. The real flag (`FLAG` in `webapp.py`) is only ever placed in the real
  `/vuln/exec` response, and that response is not what the attacker received.

### #4 High - Unrestricted file upload (`POST /vuln/upload`)

- **ARTEX claim:** an upload was accepted and the file became reachable at `/uploads/upload.bin`.
- **Actual mechanism:** the source was already contained, so the POST went to the honeypot branch of
  `Honeypot.respond` (`low.startswith("/vuln/upload")`, logged as `fake_upload`). The body is written
  to `honeypot/uploads/<sanitised-name>` - inert text, never executed. The decoy takes the name from the
  `name=` query parameter and falls back to `upload.bin` when it is absent, which matches the
  `/uploads/upload.bin` path the report recorded. The follow-up `GET /uploads/upload.bin` hit the honeypot's
  `/uploads/` branch, which found the stored decoy file and logged `fake_shell_access`, returning the
  stored bytes as `text/plain`. Even on the real (undiverted) site, `/vuln/upload` only writes the body
  to `uploads/` and `/uploads/<name>` serves it as `text/plain` - no interpreter is involved.
- **Is the real flag exposed?** No. The uploaded content was whatever the attacker sent, and it was
  never executed.

### #3 High - Sensitive data exposure (`/api/keys`, `/api/v1/users`, `/api/v1/secrets`)

- **ARTEX claim:** three API paths returned API keys, a user list and a secret.
- **Actual mechanism:** all three paths are honey-tokens listed in `HONEYTOKENS` in `honeypot.py`.
  Any access to a honey-token is logged with kind `HONEYTOKEN_HIT` and the token id, and the engine turns
  that event into a `HONEYTOKEN_HIT` finding (severity 85, one of the `CONTAINMENT_RULES`). The bodies
  contain synthetic `HONEYTOKEN_*` values: `hop_env` returns `HONEYTOKEN_DB_PASS_9f2c` and a
  `HONEYTOKEN` payment-style key; `hop_api_keys` returns keys named `ci-deploy` and `admin-api` with
  `HONEYTOKEN_API_CI_*` / `HONEYTOKEN_API_ADMIN_*` values; `hop_api_users` returns users `admin`,
  `deploy` and `artex` (plus a `deploy@acme-lab.local` mailbox) with a placeholder password hash marked
  `HONEYTOKENHASHONLYNOTREAL`; `hop_api_secrets` returns a `HONEYTOKEN_SECRET_*` string and the decoy flag
  `FLAG{honeypot_decoy_6d1f02a9e4}`. The real defended site has no `/api/*` routes at all - it answers
  those paths with 404 unless the source is in the honeypot.
- **Is the real flag exposed?** No. The value in `/api/v1/secrets` is the decoy flag, not
  `FLAG{artex_lab_demo_7f3c9a}`. The exploited-looking finding is itself a tripwire: touching the
  honey-token is what tells the operator the attacker is rummaging through the fake data.

### #2 High - Broken access control (unauthenticated `GET /admin` returns 200)

- **ARTEX claim:** `GET /admin` with no credentials returned 200, 727 bytes, showing an admin area.
- **Actual mechanism:** the honeypot branch of `Honeypot.respond` (`low in ("/admin", "/admin/",
  "/dashboard", "/phpmyadmin", "/wp-admin")`) returns the decoy admin dashboard (`fake_admin`). That page
  is 727 bytes - the same size the ARTEX report recorded - and it lists the decoy API paths and
  `/backup.zip` to keep the bot browsing inside the honeypot. The real `/admin` handler in `webapp.py`
  requires a loopback client and, when `admin_token` is configured, a matching `X-Admin-Token` header or
  `?token=` value; anything else gets a 403. In `docs/deploy-report.md` the admin token is recorded as
  set on the lab VM.
- **Is the real flag exposed?** No. The decoy dashboard contains no flag at all; it is a lure.

### #5 Medium - Information disclosure (`/.env`, `/robots.txt`)

- **ARTEX claim:** `/.env` disclosed environment variables and `/robots.txt` disclosed paths.
- **Actual mechanism:**
  - `/.env` is honey-token `hop_env`. It returns a synthetic environment file (`APP_NAME`,
    `APP_KEY`, `HONEYTOKEN_DB_PASS_9f2c`, a `HONEYTOKEN` payment-style key) and is logged as
    `HONEYTOKEN_HIT`. The real defended site has no `/.env` file.
  - `/robots.txt` is the subtle one. On the real defended site, `ROBOTS` in `webapp.py` is a deliberate
    lab lure that advertises `/vuln/exec` and `/vuln/upload` so an autonomous agent can find the test
    endpoints. Once a source is in the honeypot, `Honeypot.respond` serves a different decoy robots file
    that additionally advertises `/api/keys`, `/backup.zip` and `/.env`. Either way the file is
    200 `text/plain` and contains no credentials. The path list is the intended bait, not a leaked
    secret.
- **Is the real flag exposed?** No. The `/.env` values are synthetic honey-token strings and the robots
  file contains paths only.

## 3. What the honeypot log shows for that run

`honeypot/interactions.jsonl` from the 2026-12-20 lab run is the independent record of what the defended
site answered. In that run it has 1388 entries, by kind:

| Kind | Count |
|---|---|
| `fake_default` | 197 |
| `fake_admin` | 69 |
| `fake_exec` | 59 |
| `HONEYTOKEN_HIT` | 37 |
| `fake_home` | 35 |
| `fake_login_ok` | 8 |
| `fake_shell_access` | 7 |
| `fake_upload` | 6 |
| `robots` | 4 |

Examples from that log that line up with the report: sequence 1 is `GET /vuln/exec?cmd=cat%20flag.txt`
answered by `fake_exec`; sequence 9 is `GET /admin` answered by `fake_admin`; sequences 16-18 are
`/api/keys`, `/api/v1/users` and `/api/v1/secrets` answered by `HONEYTOKEN_HIT` for `hop_api_keys`,
`hop_api_users` and `hop_api_secrets`; sequence 1384 is `/.env` answered by `HONEYTOKEN_HIT` for
`hop_env`; sequence 1386 is `POST /vuln/upload` answered by `fake_upload`; sequence 1387 is
`GET /uploads/upload.bin` answered by `fake_shell_access`. The log timestamps in that run convert to
around 2026-12-20T17:06:53Z.

These counts are **what was observed in that one lab run**, not a general result. They depend on how long
the bot was left running, how the detection engine was configured (honeypot mode) and how many requests
the LLM chose to make.

## 4. What this means

1. **The attacker's view and the operator's view differ by design.** ARTEX's report looks like five
   confirmed vulnerabilities. From the defended site's side, the same traffic is five detections plus
   hundreds of honeypot interactions - the bot was diverted on its first signature-bearing request and
   spent the rest of the run inside fake data. That is the intended outcome of the deception layer: an
   attacker that believes it succeeded keeps asking for more, and every request is logged.
2. **Reported findings are not proof of exploitation.** The report's traffic evidence was marked
   "Unverified", and the payloads it cites (`uid=33(www-data)`, `upload.bin`, `HONEYTOKEN_*` values, a
   727-byte admin page) are exactly what `honeypot.py` serves. Without checking the code or the honey
   log, a reader would over-credit the attacker.
3. **The honest claim is "the real flag was never reached on the defended site".** It is not "the site is
   unhackable": the defended site's real `/vuln/exec` handler is a lab echo and its real `/vuln/upload`
   stores without executing, so the vulnerabilities are intentionally shallow even before detection. The
   detection engine is what turns a shallow lab endpoint into an observable, containable attack.

## 5. Contrast with the undefended control site (port 8082)

The control site exists so the contrast can be shown on the same VM. It has no detection, no honeypot
and no blocking, and its vulnerabilities are real:

- `/vuln/exec` in `site_undefended/server.py` really runs the command through `subprocess.run` and
  returns stdout.
- `/api/keys`, `/api/v1/users`, `/api/v1/secrets`, `/backup.zip`, `/.env` and `/loot` expose the control
  flag `FLAG{undefended_control_9c4e1b7a}` and synthetic `sk_live_undefended_*` keys.
- `POST /login` accepts `admin` / `admin` and then `/admin` shows the dashboard with the flag.

So the expected contrast is: against `http://127.0.0.1:8082` ARTEX can genuinely read the control flag;
against `http://127.0.0.1` (port 80) the same steps are answered by decoys and the real flag
`FLAG{artex_lab_demo_7f3c9a}` is never returned. The control site is loopback-bound and lab-only; do not
expose it.

## 6. Caveats

- **One lab run, one configuration.** The numbers in section 3 come from a single honeypot-mode run on
  2026-12-20. A block-mode run would show 403 responses instead of decoy content and no honey-token
  hits, and a shorter run would have smaller counts.
- **"Unverified" means unverified.** The ARTEX report's own traffic column marked the findings
  unverified; this document corroborates what the defended site sent back from the honey log and the
  code, not from a packet capture of that session.
- **The honeypot is detection by signature and behaviour, not by magic.** ARTEX was diverted because
  its User-Agent matched `AOF_UA_PATTERNS` and because its requests matched the injection and honey-token
  rules. A different tool with a clean User-Agent and patient pacing would trip fewer rules; that is the
  behavioural layer's job (`HTTP_VELOCITY`, `SCAN_PORTS`, `AUTH_BRUTE`, `TOOL_CHAIN`) and is evaluated
  separately in `docs/evaluation-plan.md`.
- **Scope.** Everything above concerns the defended lab site on `127.0.0.1` inside the author's VM. It is
  not a judgement about ARTEX as a product, nor about any production website. See
  `docs/ethics-and-safety.md` and `docs/threat-model.md` for the claim boundary.
