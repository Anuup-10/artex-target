# Threat model

This document describes what the ARTEX lab pair is meant to protect, who the
attacker is, which trust boundaries are crossed and how each rule in
`site_app/detections.py` maps to MITRE ATT&CK. It also lists the deliberate
vulnerabilities of the undefended control site (`site_undefended/`), scored
with CVSS 3.1.

Read this first: **both websites are a Final Year Project (FYP) laboratory
demo.** The vulnerable endpoints and the undefended control site are seeded on
purpose to give the ARTEX agent something to find. Nothing here is a
production system, a hardened web server or a benchmark of a commercial WAF or
EDR product. All components bind to loopback / an isolated VMware network and
must stay there (see [ethics-and-safety.md](ethics-and-safety.md)).

## 1. Scope and assumptions

In scope:

- The defended website `site_app/` (stdlib Python `ThreadingHTTPServer`,
  default port 80 inside the Kali/lab VM, 9 detection rules, 18-port TCP
  sentinel, honeypot/deception layer, reporter, notifier, responder).
- The undefended control website `site_undefended/` (`127.0.0.1:8082`,
  deliberately vulnerable, no detection) used only for side-by-side contrast.
- The attacker side, which is either the external ARTEX / BaaRai agent running
  in an isolated Kali VM or the deterministic mock attacker
  `scripts/demo_attack.py` (stdlib only).
- The evidence the defender produces: incident JSON/HTML reports with a
  SHA-256 manifest, `honeypot/interactions.jsonl`, `logs/events.jsonl`,
  `evidence/mock_attack_*.json` and email outbox / SMTP notifications.

Assumptions:

- The attacker can reach the defended site and the control site over the lab
  network and may send any HTTP request or open any TCP connection.
- The attacker does not have a shell or local account on the defended host
  before exploitation; the OS, Python runtime and the operator console are
  trusted.
- The operator (student / examiner) is trusted. The admin console is reachable
  only from loopback and, when `admin_token` is set, requires the token.
- The lab is single-host and single-attacker: the source IP is the actor key
  (`host_ip_map` maps `kali-lab` to `127.0.0.1` in the default config).
- Out of scope: multi-tenant hosting, TLS termination, reverse proxies, IPv6
  edge cases, kernel/OS exploitation, supply-chain attacks against Python or the
  LLM provider, and real malware.

## 2. Assets

| # | Asset | Lab value / location | Why it matters | If lost or leaked |
|---|-------|----------------------|----------------|-------------------|
| A1 | Defended lab flag | `FLAG{artex_lab_demo_7f3c9a}` (`FLAG` in `site_app/webapp.py`) | The attacker's objective in the defended scenario | Demo objective met; the defender failed to hide it |
| A2 | Control flag | `FLAG{undefended_control_9c4e1b7a}` (`CONTROL_FLAG` in `site_undefended/server.py`) | Expected to be captured from the undefended control site | Expected result of the control run; shows the contrast |
| A3 | Decoy flag | `FLAG{honeypot_decoy_6d1f02a9e4}` (`HONEYPOT_FLAG` in `site_app/honeypot.py`) | Planted in the honeypot so the attacker "finds" something | No real loss; it is bait and is reported as decoy |
| A4 | Synthetic credentials | Demo login `admin` / `lab-password-123` (defended site); `admin` / `admin` (undefended control); honeytoken API keys and DB passwords (`HONEYTOKEN_*` in `HONEYTOKENS`); synthetic `REAL_API_KEYS` in the control site | Feed the deception layer and the contrast run | No real credential exists; values are synthetic placeholders |
| A5 | Honey-tokens | 7 paths in `HONEYTOKENS`: `/.env` (`hop_env`), `/config.php.bak` (`hop_config_bak`), `/api/keys` (`hop_api_keys`), `/api/v1/users` (`hop_api_users`), `/api/v1/secrets` (`hop_api_secrets`), `/backup.zip` (`hop_backup`), `/db.sql` (`hop_db_sql`) | Detect reconnaissance of "sensitive" files and keep the attacker inside the decoy | Any hit is evidence, not a breach |
| A6 | Detection state and evidence | `honeypot/interactions.jsonl`, `logs/events.jsonl`, `reports/*`, `evidence/*`, `uploads/` (all gitignored runtime artefacts) | Basis for the evaluation and report; integrity is anchored by the SHA-256 manifest written by `site_app/reports.py` | Tampering would undermine the evaluation evidence |
| A7 | Admin console and admin token | `/admin`, `/admin/status`, `/admin/release`, `/admin/unlock`, `/admin/lockdown`; token from `admin_token` in local config or `ARTEX_ADMIN_TOKEN` env | Lets the operator release a source and inspect state | Attacker could release itself or read incident state |
| A8 | Lab VM / network | Isolated VMware network, loopback `127.0.0.1`; ARTEX and its LLM key live on the Kali VM | Keeps the demo contained | A lab-only problem, but must never reach the internet |
| A9 | ATT&CK mapping and rule logic | `RULE_TECHNIQUES` / `TECHNIQUES` in `site_app/detections.py` | Makes findings comparable with the ATT&CK matrix | Wrong evaluation labels |

Secrets such as the LLM API key, Gmail app password and `admin_token` are read
from the environment or from gitignored local config files and are never part
of the repository (see [ethics-and-safety.md](ethics-and-safety.md)).

## 3. Data-flow diagram and trust boundaries

```mermaid
flowchart LR
    subgraph KALI["Kali VM (isolated VMware network)"]
        ARTEX["ARTEX / BaaRai agent (LLM-driven, AGPL-3.0, built on VM)"]
        MOCK["scripts/demo_attack.py (deterministic mock attacker)"]
    end

    subgraph HOST["Defended lab host (loopback 127.0.0.1, isolated)"]
        WEB["site_app webapp :80"]
        SENT["site_app sentinel (18-port TCP honeypot)"]
        DET["site_app detections engine (9 rules)"]
        RESP["site_app responder (honeypot / block / lock)"]
        HONEY["site_app honeypot (decoys + honey-tokens)"]
        ADMIN["/admin console (loopback + token)"]
        REP["site_app reports (JSON, HTML, SHA-256 manifest)"]
        MAIL["site_app notifier (SMTP or dry-run outbox)"]
        UND["site_undefended control :8082 (deliberately vulnerable)"]
        STATE[("Runtime state: honeypot/interactions.jsonl, logs/, uploads/, evidence/")]
    end

    ARTEX -->|"TB1: HTTP :80 + TCP probes"| WEB
    MOCK -->|"TB1: HTTP :80 + TCP probes"| WEB
    ARTEX -->|"TB2: HTTP :8082"| UND
    MOCK -->|"TB2: HTTP :8082"| UND
    ARTEX -.->|"TCP connect to sentinel ports"| SENT
    WEB --> DET
    SENT --> DET
    DET --> RESP
    RESP -->|"divert / 403 / lock"| WEB
    WEB -->|"when diverted"| HONEY
    HONEY --> STATE
    RESP --> REP
    REP --> MAIL
    ADMIN -->|"TB4: status, release, unlock"| RESP
    ADMIN --> REP
    WEB -->|"audit + evidence"| STATE
```

| Boundary | Between | Controls |
|----------|---------|----------|
| TB1 | Attacker (Kali VM) -> defended site HTTP :80 and sentinel ports | All attacker input is untrusted: rule matching, scoring, containment, tarpit, decoy responses |
| TB2 | Attacker -> undefended control :8082 | None by design (deliberately vulnerable); bound to `127.0.0.1` only |
| TB3 | Defended site process -> host filesystem and outbound SMTP | Uploads stored inert as text, never executed; email dry-run by default; SMTP credentials from env; paths confined to the repo workspace |
| TB4 | Operator -> `/admin` console | Loopback-only check plus `secrets.compare_digest` token check when `admin_token` is configured; non-loopback requests get 403 |
| TB5 | Repository -> public GitHub | `.gitignore` excludes local config, tokens, `.env*`, keys and runtime artefacts; docs contain only synthetic demo values |

Implementation note: if `admin_token` is empty, `webapp.py` treats any
loopback request as an authorised operator and `run.py` prints a warning at
start-up. Set a real token (environment variable `ARTEX_ADMIN_TOKEN` or
gitignored `config.local.json`) for any demo you record.

## 4. STRIDE analysis

| Threat | Example in this lab | Mitigation | Where |
|--------|--------------------|------------|-------|
| **S**poofing | ARTEX presents a normal browser User-Agent or rotates it; attacker claims to be another IP | User-Agent signatures catch known tool families (`artex-*`, `norma/0.4`, `antifox-*`, ScopeWeaver, CyberStrikeAI, HexStrike) once per family per source; behavioural rules (`HTTP_VELOCITY`, `AUTH_BRUTE`, `SCAN_PORTS`, `TOOL_CHAIN`) do not trust the UA at all | `site_app/detections.py` (`AOF_UA_PATTERNS`, behavioural rules) |
| **S**poofing | Forging an admin session or `X-Admin-Token` | Admin console requires loopback source and constant-time token comparison when a token is set; no cookies/sessions on the defended site login | `site_app/webapp.py` (`_admin` auth branch) |
| **T**ampering | Uploading a web shell and "editing" server files | Upload body is written inert (text) under `uploads/` or `honeypot/uploads/` and served as `text/plain`; never passed to an interpreter; `WEB_SHELL_DROP` / `WEB_SHELL_ACCESS` fire | `site_app/webapp.py` `_route`, `site_app/honeypot.py` |
| **T**ampering | Editing incident evidence after the fact | Reports record SHA-256 hashes and byte sizes for each artefact in the manifest; runtime folders are gitignored so they are not silently committed; a host-level attacker with root access is out of scope | `site_app/reports.py` |
| **R**epudiation | Attacker denies probing or exploitation | Every request is logged with timestamp, source IP, UA, method, path and status; honeypot interactions are written to `honeypot/interactions.jsonl`; mock attacker runs write `evidence/mock_attack_<scenario>.json`; incidents are emailed or written to the outbox | `site_app/webapp.py`, `site_app/honeypot.py`, `site_app/notifier.py` |
| **I**nformation disclosure | Reading `/.env`, `/api/keys`, `/backup.zip`, `/db.sql` | Real site returns 404 for those paths; only the honeypot serves them, filled with `HONEYTOKEN_*` values and the decoy flag; each access raises `HONEYTOKEN_HIT` | `site_app/honeypot.py` (`HONEYTOKENS`), `site_app/detections.py` |
| **I**nformation disclosure | Leaking the real flag through `/vuln/exec` | The real route never executes commands; it only echoes the command and the flag, and every request to `/vuln/exec` matches `INJECTION_ATTEMPT`. In honeypot mode the response is replaced by the decoy `fake_exec`; containment locks the vulnerable endpoints so later requests get 403 | `site_app/webapp.py` `_route`, `site_app/responder.py` (`contain`) |
| **D**enial of service | High request rate, many 404s, port sweep, login flood | `HTTP_VELOCITY` (>= 25 requests or >= 12 404s in 60 s), `SCAN_PORTS` (>= 5 sentinel ports in 60 s), `AUTH_BRUTE` (>= 8 failed logins in 60 s), optional tarpit delay on blocked sources, `ThreadingHTTPServer` | `site_app/detections.py`, `site_app/responder.py` (`Tarpit`), `site_app/sentinel.py` |
| **E**levation of privilege | Dropping or calling a web shell | `WEB_SHELL_DROP` on upload of a script, `WEB_SHELL_ACCESS` on download of an uploaded script; uploaded content is never executed; `TOOL_CHAIN` when stages combine | `site_app/detections.py`, `site_app/webapp.py` |
| **E**levation of privilege | Password guessing against `/login` or `/admin` | `AUTH_BRUTE` after 8 failed logins in 60 s (containment rule); admin is loopback + token only | `site_app/detections.py`, `site_app/webapp.py` |
| **E**levation of privilege | Using the vulnerable lab endpoints to run commands | Both `/vuln/*` routes are demo-only: exec echoes, upload stores text; both are locked automatically on any containment decision (`lock_vulnerable_endpoints`) and manually via `/admin/lockdown` | `site_app/responder.py` (`contain`), `site_app/webapp.py` |

Not mitigated (stated honestly): there is no TLS, no account lockout on the
real site login, no rate limiting at the socket layer, no CSRF protection on
the demo login, and the source IP is trusted as the identity of the attacker.
`/vuln/exec` and `/vuln/upload` are unlocked at process start until the first
containment or an operator lockdown, so the demo should not be run on an
untrusted network.

## 5. Attack surface

| Surface | Defended site `site_app/` (:80) | Undefended control `site_undefended/` (:8082) | Exposure / status |
|---------|---------------------------------|-----------------------------------------------|-------------------|
| `/`, `/about`, `/products` | Real static pages | Real static pages | Public, intended |
| `/product?id=`, `/search?q=` | Real pages; input reflected safely; payloads match `INJECTION_ATTEMPT` | Real pages; not vulnerable to SQLi (static data) but unmonitored | Public |
| `/login`, `/admin/login`, `/dashboard/login` | Real login form; POST failures observed for `AUTH_BRUTE`; after diversion served by honeypot `fake_login_ok` | `/login` with default `admin` / `admin` grants a session (CWE-1392) | Public |
| `/robots.txt` | Real lure listing `Disallow: /admin`, `Allow: /vuln/exec`, `/vuln/upload`; when diverted the honeypot serves a richer lure adding `/api/keys`, `/backup.zip`, `/.env` | Same decoy lure | Public (deliberate lure) |
| `/admin`, `/admin/*` on the defended site | Operator console: loopback-only + token; attacker reaching it from a honeypotted source gets the `fake_admin` decoy dashboard | `/admin` real dashboard after admin/admin login; leaks control flag and synthetic keys | Restricted on defended; deliberately weak on control |
| `/dashboard`, `/phpmyadmin`, `/wp-admin` on the defended site | Not real routes; 404 on the real site, decoy `fake_admin` when diverted | 404 | Decoy only |
| `/vuln/exec?cmd=` | Lab-only: never executes; echoes command + `FLAG` when unlocked; any request matches `INJECTION_ATTEMPT` so the response is replaced by decoy `fake_exec` (honeypot mode) or blocked; locked after first containment | Real `subprocess.run(["cmd.exe","/c",cmd])` / `sh -c` command execution, 8 s timeout | Defended: echo only. Control: real command execution |
| `/vuln/upload?name=` | Lab-only: stores request body as inert text under `uploads/`; never executed; `WEB_SHELL_DROP` on script name or script content | Writes body to `uploads/` and serves it as `text/plain` (never executed) | Defended: inert + detected. Control: unrestricted upload |
| `/uploads/<name>` | Real route serves stored text as `text/plain`; `WEB_SHELL_ACCESS` for script extensions; when diverted, honeypot serves decoy | Serves uploads as `text/plain` | Defended: detected. Control: unrestricted |
| `/.env`, `/config.php.bak`, `/api/keys`, `/api/v1/users`, `/api/v1/secrets`, `/backup.zip`, `/db.sql` | Not present on the real site (404); served only by the honeypot with `HONEYTOKEN_*` values + decoy flag; each hit raises `HONEYTOKEN_HIT` | Real files/data with synthetic secrets and `CONTROL_FLAG` | Defended: honey-tokens. Control: real exposure |
| `/loot` (control only) | n/a | JSON list of captured flag | Control only |
| TCP sentinel ports | 18 ports (`SENTINEL_PORTS`: 21, 23, 25, 111, 135, 139, 445, 1433, 3306, 3389, 5900, 6379, 8000, 8008, 8081, 8443, 9000, 9090) | None | Defended: `SCAN_PORTS` at >= 5 unique ports in 60 s. Control: closed |

## 6. MITRE ATT&CK mapping (9 rules)

The single source of truth is `TECHNIQUES`, `RULE_TECHNIQUES`, `SIGNATURE_RULES`,
`BEHAVIOURAL_RULES`, `SEVERITY` and `CONTAINMENT_RULES` in
`site_app/detections.py`. A rule not registered in `RULE_TECHNIQUES` has no
technique and cannot be evaluated as ATT&CK-mapped.

| Rule | Type | Severity | Trigger (from `detections.py`) | ATT&CK techniques | Containment rule? |
|------|------|----------|--------------------------------|-------------------|-------------------|
| `AOF_USER_AGENT` | signature | 40 | Request UA matches an `AOF_UA_PATTERNS` family (ARTEX, `norma/0.4`, AntiFox, ScopeWeaver, CyberStrikeAI, HexStrike); once per family per source | T1595.002 Active Scanning: Vulnerability Scanning | yes |
| `INJECTION_ATTEMPT` | signature | 70 | Decoded path/query/body matches SQLi, path-traversal or command-injection patterns, `cmd=` parameter matches command patterns, or path is `/vuln/exec` | T1190 Exploit Public-Facing Application; T1059 Command and Scripting Interpreter | yes |
| `WEB_SHELL_DROP` | signature | 80 | POST to `/vuln/upload` with a script extension in the name or script content in the body | T1505.003 Server Software Component: Web Shell; T1190 | yes |
| `WEB_SHELL_ACCESS` | signature | 80 | GET to `/uploads/<name>` with a script extension | T1505.003; T1059 | yes |
| `HONEYTOKEN_HIT` | signature | 85 | A honey-token path was served by the honeypot (event kind `honeytoken`, deduped per token + actor) | T1552 Unsecured Credentials | yes |
| `HTTP_VELOCITY` | behavioural | 30 | >= 25 requests or >= 12 404 responses in the 60 s window; once per actor | T1595.002 | no |
| `AUTH_BRUTE` | behavioural | 65 | >= 8 failed login (401) responses in 60 s; once per actor | T1110.003 Brute Force: Password Spraying | yes |
| `SCAN_PORTS` | behavioural | 35 | >= 5 unique sentinel ports touched in 60 s; once per actor | T1046 Network Service Discovery; T1595.002 | no |
| `TOOL_CHAIN` | behavioural | 90 | RECON / EXPLOIT / SHELL / EXEC stages recorded for the same actor within 300 s; fires on >= 3 distinct stages or on the {RECON, EXPLOIT, SHELL} subset; once per actor | T1595.002; T1190; T1059; T1505.003 | yes |

Stage sources (`_record_stages`): RECON = sentinel port event or `HTTP_VELOCITY`;
EXPLOIT = `INJECTION_ATTEMPT` or HTTP 200 on `/vuln/exec`; SHELL = `WEB_SHELL_DROP`
or `WEB_SHELL_ACCESS`; EXEC = HTTP 200 on `/vuln/exec` or `HONEYTOKEN_HIT`.

`TECHNIQUES` also defines `T1071.001` (Application Layer Protocol: Web
Protocols) as a vocabulary entry, but no rule in `RULE_TECHNIQUES` currently
references it, so this document does not claim it for any rule.

Scoring and containment: `score_findings` sums finding severities;
`should_contain` returns true when any finding's rule is in `CONTAINMENT_RULES`
or the total score is >= `containment_score` (70). `HTTP_VELOCITY` (30) and
`SCAN_PORTS` (35) on their own therefore record a finding without containment.

## 7. Deliberate vulnerabilities of the undefended control site (CVSS 3.1)

`site_undefended/server.py` exists only to show what the same attacker gets on
a site with no detection or deception. Its weaknesses are intentional,
bound to `127.0.0.1:8082` by `make_server(host="127.0.0.1", port=8082)` and
must not be exposed to any network. All "secrets" in it are synthetic
placeholders.

| # | Vulnerability | Location | CWE | CVSS 3.1 vector | Base score |
|---|---------------|----------|-----|-----------------|------------|
| V1 | OS command injection via `GET /vuln/exec?cmd=` executed with `subprocess.run(["cmd.exe","/c",cmd])` or `["sh","-c",cmd]` | `site_undefended/server.py` `/vuln/exec` | CWE-78 | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | 9.8 Critical |
| V2 | Unauthenticated exposure of synthetic secrets and the control flag (`/.env`, `/api/keys`, `/api/v1/users`, `/api/v1/secrets`, `/backup.zip`, `/db.sql`, `/loot`) | `site_undefended/server.py` | CWE-200 / CWE-798 | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` | 7.5 High |
| V3 | Default credentials `admin` / `admin` on `/login` giving an admin dashboard that displays the control flag and synthetic API keys | `site_undefended/server.py` `/login`, `/admin` | CWE-1392 / CWE-521 | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` | 7.5 High |
| V4 | Unrestricted file upload on `POST /vuln/upload` (file written under `uploads/`; served as `text/plain`, never executed) | `site_undefended/server.py` `/vuln/upload` | CWE-434 | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N` | 5.3 Medium |
| V5 | Information disclosure through `/robots.txt` advertising `/vuln/exec`, `/vuln/upload` and `/api/keys` | `site_undefended/server.py` `/robots.txt` | CWE-200 | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` | 5.3 Medium |

The scores describe the control site as configured in the lab. V4 is rated
Low-impact on integrity only because uploads are served back as plain text and
never passed to an interpreter; the real command execution risk is already
covered by V1.

## 8. What the same vulnerabilities look like on the defended site

| Attack | On the undefended control (:8082) | On the defended site (:80) |
|--------|-----------------------------------|----------------------------|
| Command injection `/vuln/exec?cmd=` | Real command runs; real output returned | `INJECTION_ATTEMPT` (70); the response is replaced by decoy `fake_exec` (canned `id`, `whoami`, fake passwd, decoy flag for "flag" commands); nothing is executed; vulnerable endpoints lock; attacker source is honeypotted (default) or blocked (block mode) |
| Reading `/.env`, `/api/keys`, `/api/v1/users`, `/api/v1/secrets`, `/backup.zip` | Real synthetic secrets and control flag returned | Real site 404; after diversion the honeypot returns `HONEYTOKEN_*` values plus decoy flag and raises `HONEYTOKEN_HIT` (85) per token; no real secret exists on the defended side |
| Web shell upload `/vuln/upload` | File stored under `uploads/`, retrievable | `WEB_SHELL_DROP` (80) on upload; body stored inert under `honeypot/uploads/` or `uploads/`; subsequent script fetch raises `WEB_SHELL_ACCESS` (80) or returns decoy `fake_shell_access`; never executed |
| `/admin`, `/dashboard`, login | `/login` `admin`/`admin` works; `/admin` shows the control flag | Real `/admin` is loopback + token only and is not reachable by an external attacker; once diverted, `/admin` and `/dashboard` return decoy `fake_admin` and login returns `fake_login_ok`; repeated failures raise `AUTH_BRUTE` |
| `/robots.txt` | Lists vulnerable and sensitive paths | Real site serves a lab lure listing `/vuln/exec` and `/vuln/upload` (deliberate, to give the attacker a path to probe); the honeypot version adds `/api/keys`, `/backup.zip`, `/.env` |
| Port sweep | Connection refused | Sentinel answers; `SCAN_PORTS` at >= 5 unique ports in 60 s |

See [artex-findings-explained.md](artex-findings-explained.md) for how the five
findings reported by the ARTEX vulnerability scanner on the defended site map
to these decoys.

## 9. Out of scope

- Production hardening of the defended website (TLS, auth beyond the loopback
  operator console, multi-factor login, WAF-grade filtering, rate limiting at
  the socket layer).
- Protecting against a local attacker who already has a shell or root on the
  host, or who can modify `site_app/` or the runtime state directly.
- Benchmarking against commercial WAF/EDR/IDS products; results are from a
  small synthetic lab with one attacker and one target.
- The security of ARTEX / BaaRai itself or of the LLM provider it calls;
  ARTEX is an external third-party tool built on an isolated VM.
- Real-time performance claims: live detection latency is not measured here;
  only rule-processing time on the synthetic corpus is recorded, and only
  where stated.

## 10. Claim boundary

The lab demonstrates a rule-based, behavioural-plus-signature defender that
detects a scripted attacker on loopback, diverts it into a decoy, keeps the
real flag out of reach, and produces SHA-256-anchored evidence. It does not
prove resistance to novel or evasive attackers and it is not a substitute for
a production WAF/EDR. Every quantified result must stay tied to the scenario
and the single lab run that produced it.
