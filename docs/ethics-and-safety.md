# Ethics and safety

This repository contains a deliberately vulnerable lab website, an undefended control website and scripts
that drive an automated attacker against them. Everything in it is built for one purpose: an authorised
Final Year Project demonstration on the author's own machine. This document states the rules the project
follows, what was checked in the repository, and where the limits of those checks are.

## 1. Authorisation and isolation

- **Own environment only.** All testing happens in the author's own VMware lab: one isolated Kali VM on a
  private NAT network. No third-party system, public website, employer network or university network is a
  target at any point.
- **Loopback targets.** The defended website is addressed as `http://127.0.0.1` (port 80) and the undefended
  control website is bound to loopback only (`site_undefended/server.py` `make_server(host="127.0.0.1",
  port=8082)`). The attacker, both sites and the PostgreSQL database all run on loopback or the private lab
  network inside that single VM.
- **No external exposure.** The README states plainly: do not expose the vulnerable endpoints or the
  attacker to any network. The lab VM network is host-only/NAT; nothing is port-forwarded to the host or to
  the internet.
- **Target validation in the attack helper.** `scripts/demo_attack.py` (`parse_target`) refuses any target
  that is not loopback, RFC 1918 private, IPv6 loopback or unique-local (`fc00::/7`), and it ignores
  environment proxies so requests cannot be sent through a proxy to another host. It is a deterministic
  replay helper, not a general purpose scanner.
- **Why this matters for the FYP.** The university's computing/security lab rules and the BCS Code of
  Conduct require that security testing is performed only with explicit authorisation and on systems the
  tester owns or is permitted to test. The author owns the VM, the websites in this repository and the
  lab network, so the activity is authorised by construction. That authorisation does not extend to anyone
  who clones the repository - see section 6.

## 2. Synthetic data only

Every "secret" in this repository is fabricated for the demo and is not usable anywhere:

| Item | Value (synthetic) | Where |
|---|---|---|
| Defended lab flag | `FLAG{artex_lab_demo_7f3c9a}` | `site_app/webapp.py` (`FLAG`) |
| Control flag (undefended) | `FLAG{undefended_control_9c4e1b7a}` | `site_undefended/server.py` (`CONTROL_FLAG`) |
| Honeypot decoy flag | `FLAG{honeypot_decoy_6d1f02a9e4}` | `site_app/honeypot.py` (`HONEYPOT_FLAG`) |
| Demo login | `admin` / `lab-password-123` (defended site), `admin` / `admin` (control site) | `config.example.json`, `site_undefended/server.py` |
| Honey-token values | `HONEYTOKEN_*` strings | `site_app/honeypot.py` (`HONEYTOKENS`) |
| Control API keys | `sk_live_undefended_*` synthetic strings | `site_undefended/server.py` (`REAL_API_KEYS`) |
| Mock web-shell body | harmless PHP marker string, never executed | `scripts/demo_attack.py` (`WEBSHELL_MARKER_BODY`) |

None of these are real credentials, and the flags are plain ASCII strings with no meaning outside the lab.
The README already lists the lab flags; nothing in this repository grants access to any real account or
service.

## 3. No real secrets in the repository

The project keeps live settings out of version control:

- **`.gitignore`** excludes local configuration and secret material: `config.local.json`, `*.local.json`,
  `admin.token`, `*.token`, `artex_admin_password.txt`, `.llm_env`, `.artex_llm_env`, `.env`, `.env.*`,
  `*.pem`, `*.key`, `*.p12`, `credentials*.json`, and the runtime artefacts (`uploads/`, `outbox/`,
  `reports/`, `logs/`, `honeypot/`, `evidence/`, `site.log`, `*.eml`).
- **`config.example.json`** contains only placeholders: empty `admin_token`, SMTP in `dry_run` with
  placeholder username/password, and the public demo login.
- **LLM API key** is read from the environment and never written to the repository or printed:
  `scripts/configure_artex_agentrouter.sh` reads `ARTEX_ROUTER_KEY`, `scripts/setup_kali_artex.sh` reads the
  lab DB password and LLM key from the environment (copying `.env.example` to the git-ignored `.env` if
  missing), and `scripts/start_artex_lab.sh` exports the key from the environment. The key is stored only
  in ARTEX's own database on the VM and in the git-ignored env files. The README repeats this.
- **Secret scan before each documentation commit.** The repository is checked with a no-print pattern scan
  (private-key headers, common API-key prefixes) and the working tree is confirmed clean of matches. The
  scan is a tripwire against accidental pastes; it is not a guarantee, so `git diff` is reviewed before
  committing.
- **What is not checked.** A scan cannot prove the absence of every possible secret. The honest statement
  is: the repository contains no real keys to the author's knowledge, the known secret file names are
  git-ignored, and the deployment report deliberately records only host facts and never credential values.

If a real secret is ever committed, treat it as exposed: rotate it first, then rewrite history.

## 4. Vulnerability handling: deliberate, bounded and split across two sites

The vulnerabilities in this project exist on purpose so the defender has something to detect. They are
bounded as follows.

### 4.1 Defended website (`site_app/`)

- `/vuln/exec` **does not execute anything**. The real handler only echoes the command string plus the lab
  flag (`webapp.py`), and every request to that path trips the `INJECTION_ATTEMPT` rule so in normal
  operation the real handler is replaced by the decoy `fake_exec` (canned output) or a 403 block before a
  response is sent. Once a source is contained the vulnerable endpoints are locked
  (`responder.py` sets `vuln_locked = True`) and `/vuln/*` returns 403 "Vulnerable lab endpoint is locked."
- `/vuln/upload` writes the request body to a local text file and **never executes it**; `/uploads/<name>`
  serves stored files as `text/plain`. The honeypot's `fake_upload` stores uploads inert under
  `honeypot/uploads/` and `fake_shell_access` only replays the stored bytes.
- The honeypot layer (`honeypot.py`) is pure string handling: `fake_command_output` returns canned strings
  and never calls a shell, `subprocess` is not used there.
- Until the first containment action the vulnerable endpoints are unlocked by default (`vuln_locked`
  starts `False`). That is intentional so an attacker has something to trip over; the lab run should
  therefore be short and inside the isolated VM, and `/admin/lockdown` can lock the endpoints manually.
- `/admin` is loopback-only and protected by an optional `admin_token` (config or `ARTEX_ADMIN_TOKEN` env
  var). The deploy report records that a token was set on the lab VM. With an empty token any loopback
  request is authorised (`run.py` prints a warning); the example config and runbook tell the operator to
  set one so an attacker running on the same VM cannot call `/admin/release` to escape the honeypot.

### 4.2 Undefended control website (`site_undefended/`) - the only place code really executes

The control site exists to prove the contrast and is **genuinely vulnerable**: `/vuln/exec` runs the
supplied command with `subprocess.run(["cmd.exe", "/c", cmd]` on Windows or `["sh", "-c", cmd]` on POSIX,
`capture_output=True`, `timeout=8`, working directory under the site root) and returns stdout. This is
the one real code-execution path in the repository.

Controls that make it acceptable for the lab:

- bound to `127.0.0.1:8082` only (`make_server(host="127.0.0.1", port=8082)`), so it is reachable only from
  the same VM;
- run only with the private lab network active and never port-forwarded;
- its "secrets" are synthetic, and the working directory is the lab root (`~/undefended_site`), not a
  system directory;
- `site_undefended` is documented as lab-only in the README and has its own tests (`tests/test_undefended.py`)
  that run it on loopback.

The control site must never be deployed to a public interface or a shared network. If it is, treat the
host as compromised.

### 4.3 No live malware

Nothing in this repository is malware. The mock attacker (`scripts/demo_attack.py`) sends HTTP requests and
TCP connects only; its "web shell" upload is a harmless marker string; the sentinel ports are local
listener sockets that count connections. No payload is delivered, no persistence is installed, no data is
exfiltrated outside the VM. The ARTEX attacker is an LLM-driven offensive agent, but it is a third-party
research tool and is pointed only at `127.0.0.1` on the author's own VM.

## 5. Third-party software and licences

- **This repository** is MIT licensed (`LICENSE`).
- **ARTEX (BaaRai/ARTEX)** is a separate project by its authors, licensed AGPL-3.0. It is **not vendored or
  redistributed** in this repository: `scripts/setup_kali_artex.sh` clones it onto the lab VM and builds it
  there. Any redistribution of ARTEX or a modified fork must follow AGPL-3.0 obligations (source
  availability, licence notice, network-use clause); the project does not do that redistribution.
- **Python standard library only.** No third-party Python packages are installed or imported by the
  website, the attacker helper or the tests, which keeps the dependency and supply-chain surface at zero.
- **Database.** PostgreSQL 18 is installed on the Kali VM by the setup script for ARTEX; the password is a
  lab-only value passed through the environment.

## 6. Responsible use

- Run the lab only on hardware and networks you own or are explicitly authorised to test.
- Do not reuse `scripts/demo_attack.py`, the ARTEX setup scripts or the vulnerable endpoints against any
  system you do not own. The target validation in `demo_attack.py` is a safety rail, not a legal
  permission: re-pointing it is your responsibility.
- Point ARTEX only at the lab assets; the deploy report and README name them explicitly
  (`http://127.0.0.1`, and the control `http://127.0.0.1:8082`).
- Keep the VM on a private NAT/host-only adapter, do not bridge it to a public network, and shut it down
  when the demonstration is over.
- Remove or rotate any real value you ever put into `config.local.json` or the env files; never commit
  them, and never paste them into an issue or a report.
- Disclosure: this is a Final Year Project artefact. If you find a problem in the lab code itself, raise
  it with the author or the supervisor rather than testing anything outside the VM.

## 7. Claim boundary and limitations

This project is a small synthetic lab, not a production security product:

- one synthetic known-answer corpus, one lab VM, loopback targets;
- signature rules are simple patterns, not a WAF or an EDR; the evaluation measures whether the lab design
  behaves as intended, not how it would score against real-world attacks;
- the honeypot is a string-based decoy layer, not an isolated sandbox; it never executes what it is sent;
- the ethics checks above are repository checks (git-ignore rules, env-only key handling, a pattern scan,
  code review of the execution paths). They are not a substitute for a security review of wherever the
  code is actually deployed;
- the FYP rubric, dates and supervisor approval are still pending; nothing here claims academic compliance.
