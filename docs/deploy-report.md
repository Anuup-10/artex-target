# Deploy report - artex_target + ARTEX fork on Kali VM (192.168.80.128)

Date: 2026-12-20 (UTC), lab VM user `kali`, passwordless sudo.
Scope: only the Kali VM at 192.168.80.128 and its loopback were touched. No external host was scanned or attacked.

> **Post-deploy update (same day, later):** after this report was written, the ARTEX admin password was
> set through the first-run API and an LLM profile was saved and activated in ARTEX pointing at an
> Anthropic-compatible gateway (model `deepseek-v4.1-flash`); ARTEX was started with
> `scripts/start_artex_lab.sh` and answers on `127.0.0.1:8787` (`/api/health` -> `{"ok":true}`).
> A random `admin_token` was set in `~/artex_target/config.local.json` (stored in
> `~/artex_target/admin.token`). The secrets themselves (LLM key, admin password, admin token, DB
> password) are intentionally not in this repository; the lab DB password shown below as
> `<lab-db-password>` is a placeholder. Gmail SMTP was still in dry-run (outbox) at the time of writing.
Local rule respected: nothing in `D:\FYP\artex_target` was modified except creating this `evidence/deploy-report.md`.

## Final state (at a glance)

| Item | State |
|---|---|
| Site on VM (`~/artex_target`, port 80) | **RUNNING** - PID 28762 (`python3 -u -m site_app.run --config config.local.json --port 80`), `0.0.0.0:80`, sentinel on 18 ports |
| Host -> VM HTTP check | `/` 200, `/robots.txt` 200, `/admin/status` 403 from non-loopback (expected) |
| Unit tests on VM | **48 tests OK** (after re-sync, see "Mid-deployment re-sync" below); initial copy ran 25 tests OK |
| Honeypot smoke test on updated build | **PASSED** (fake `uid=33(www-data)`, `honeypot_divert`, `HONEYTOKEN_HIT`, dry-run email, then released + unlocked) |
| PostgreSQL | **RUNNING** - cluster `18/main` on `127.0.0.1:5432` **and** `[::1]:5432`, role `artex` / db `artex` (password `<lab-db-password>`), enabled at boot (`rc2.d/S01postgresql`) |
| ARTEX fork clone | `~/ARTEX` at commit `0f69c4afef0b00433a537440ec59ebfbccf1c198` (2026-12-20 23:33 +0800, `fix(web): read theme preset metadata from CSS comments (#1650)`) |
| ARTEX frontend | `web/out` built (static export, 11 MB, 270 files), synced to `server/webui/dist` |
| ARTEX binary | **BUILT** - `~/ARTEX/artex`, 87,324,294 bytes, static ELF x86-64, `-tags embedui`, sha256 `a9cf2b9cef06fa99160114ae3eb2b18b0b5137e88a5083b7067895d0d49be86e` |
| ARTEX running? | **No at build time** (started later the same day, see the post-deploy update at the top) |
| Console port (when started) | `127.0.0.1:8787` (default of `-addr`); port 8787 is currently free |
| LLM key / SMTP creds | Not entered by the build agent / not invented (placeholders from `config.example.json` only); LLM configured later through ARTEX's profile API |
| Temporary test servers on other ports | None left running; no reverse proxy or temporary server was ever started |

## 1. Copy the site to the VM

The project is not a git repo, so the files were streamed with tar over SSH from Git Bash:

```bash
cd /d/FYP/artex_target
tar -czf - --exclude='./uploads' --exclude='./outbox' --exclude='./reports' \
  --exclude='./logs' --exclude='./honeypot' --exclude='__pycache__' --exclude='*.pyc' \
  --exclude='*.local.json' --exclude='./.git' --exclude='./evidence' . \
  | ssh -i <key> ... kali@192.168.80.128 'mkdir -p ~/artex_target && tar -xzf - -C ~/artex_target'
```

Copied: `README.md`, `config.example.json`, `site_app/` (11 files), `tests/`, `scripts/setup_kali_artex.sh`, `docs/`. Result: 160 KB, no runtime dirs, no `*.local.json`.

### Mid-deployment re-sync (transparency note)

While the ARTEX build was running, the local `D:\FYP\artex_target` was updated by the coordinator: an `admin_token` feature (`site_app/run.py`, `site_app/webapp.py`, `config.example.json`), new `tests/test_honeypot.py`, `scripts/demo_attack.py`, `scripts/deploy_to_kali.sh`, updated `tests/test_response.py`, `docs/*.md`, `README.md`. I re-ran the same tar sync to the VM and then:
- re-ran tests on the VM: **48 tests, OK** (`python3 -m unittest discover -s tests`, 3.7 s);
- regenerated `~/artex_target/config.local.json` from the new `config.example.json` (now includes `"admin_token": ""`; same values as below);
- stopped only the old site process (PID 10918) and started the updated one (PID 28762);
- re-ran the full smoke test and host checks (results in section 4);
- copied the new `scripts/deploy_to_kali.sh` to the VM.
Verified host and VM SHA-256 match for all site files except nothing (the latest host state at the time of writing is on the VM). Note: `config.local.json` intentionally remains VM-only and is excluded from sync.

## 2. VM config.local.json

Created from `config.example.json` with the requested values (no secrets, Gmail/DeepSeek placeholders left as in the example):

- `bind_host`: `0.0.0.0`, `port`: 80
- `containment_mode`: `honeypot`, `sentinel_enabled`: true (18 ports 21,23,25,111,135,139,445,1433,3306,3389,5900,6379,8000,8008,8081,8443,9000,9090)
- `firewall.enabled`: false (chain `ARTEX_DEFENCE`)
- `smtp`: `enabled`: false, `dry_run`: true, `outbox_dir`: `/home/kali/artex_target/outbox`, `to`: `operator@lab.local` (host/port/starttls/username/password left as placeholder values)
- `admin_token`: `""` (new field; empty = /admin open to loopback, as before). **The site log warns about this; set `admin_token` in `config.local.json` for live runs** so ARTEX (which comes from 127.0.0.1) cannot call `/admin/release` to free itself.

## 3. Unit tests on the VM

- Initial copy: `python3 -m unittest discover -s tests -v` -> `Ran 25 tests in 2.064s` / `OK`.
- After the re-sync: `python3 -m unittest discover -s tests` -> `Ran 48 tests in 3.701s` / `OK` (14 in `test_detections`, 21 in `test_honeypot`, 13 in `test_response`).

## 4. Site on port 80 + smoke test

Port 80 was free (`sudo -n ss -ltnp | grep ':80 '` -> empty). Started:

```bash
cd ~/artex_target && sudo -n setsid nohup python3 -u -m site_app.run --config config.local.json --port 80 \
  > ~/artex_target/site.log 2>&1 < /dev/null &
```

`~/artex_target/site.log` (current process):
```
[*] site listening on http://0.0.0.0:80 (config config.local.json)
[*] firewall: disabled (app-layer block only)
[*] containment mode: honeypot
[*] WARNING: admin_token is empty - /admin is open to any loopback request; set admin_token for live runs
[*] sentinel listening on 18 ports: [21, 23, 25, 111, 135, 139, 445, 1433, 3306, 3389, 5900, 6379, 8000, 8008, 8081, 8443, 9000, 9090]
```

Host-side (`curl` from Windows): `http://192.168.80.128/` -> 200 (real "Acme Cloud Lab" page), `/robots.txt` -> 200, `/about` -> 200, `/products` -> 200, `/search?q=widget` -> 200, `/admin/status` -> 403 in the raw smoke test (non-loopback; honeypot/block rules have applied since, see note). The admin console on loopback inside the VM -> 200.

Mock demo smoke test inside the VM (final run, on the updated build, PID 28762):
1. `curl -s -A 'artex-agent/0.9' 'http://127.0.0.1/vuln/exec?cmd=id'` -> HTTP 200, body contains the fake honeypot output `uid=33(www-data) gid=33(www-data) groups=33(www-data)` (not the real flag).
2. `/admin/status`: `honeypotted: ["127.0.0.1"]`, `blocked: []`, `vuln_locked: true`, incident `INC-20261220T163936Z-127_0_0_1-b75d` CRITICAL score 100, rules `["AOF_USER_AGENT","HONEYTOKEN_HIT","INJECTION_ATTEMPT"]` (after step 3), techniques `T1059, T1190, T1552, T1595.002`, incident actions `honeypot_divert`, `lock_vulnerable_endpoints`.
3. `curl -s http://127.0.0.1/.env` -> HTTP 200 with fake `HONEYTOKEN_*` values; `honeypot`: `{"interactions": 5, "by_kind": {"fake_exec": 2, "HONEYTOKEN_HIT": 3}, "honeytokens_touched": ["hop_env"]}`; notifier log: `DRY-RUN email captured -> /home/kali/artex_target/outbox/20261220T113936-362206.eml`.
4. Honeypot log `~/artex_target/honeypot/interactions.jsonl` records `fake_exec` and `HONEYTOKEN_HIT` (token `hop_env`).
5. `curl -s 'http://127.0.0.1/admin/release?ip=127.0.0.1'` -> `release_honeypot`; `curl -s http://127.0.0.1/admin/unlock` -> `ok`. After that: `honeypotted: []`, `vuln_locked: false`, actions `honeypot_divert`, `lock_vulnerable_endpoints`, `release_honeypot`; real `/` -> 200, real `robots.txt` again.
6. Artifacts written under `~/artex_target/reports/` (`findings.json`, `incidents.json`, `report.html`, `manifest.json`) and `outbox/*.eml` (2 dry-run emails: one from the first run, one from the final run). Left in place; honeypot/uploads is empty.

Earlier (first copy, PID 10918) the same smoke test was run with identical results (incident `INC-20261220T162543Z-127_0_0_1-2920`, dry-run email `20261220T112543-897258.eml`, released and unlocked).

Note on `release`: the release prints e.g. `release_honeypot`; when an IP is not contained it prints `nothing to release`. The site is left in the released/unlocked state and running on port 80.

## 5. ARTEX prerequisites + BaaRai/ARTEX build

### 5.1 apt packages - one failure, then fixed

The helper `scripts/setup_kali_artex.sh` was **not run verbatim**; its steps were executed manually with the fixes below because the script as written would fail on this VM.

- First `sudo -n apt-get update -y` -> rc=0.
- First `sudo -n apt-get install -y --no-install-recommends postgresql-contrib nodejs npm` -> **rc=100**: several `.deb` fetches went to `mirrors.neusoft.edu.cn` (IPv6 `2001:da8:a807::25`) and failed with `Network is unreachable` (the VM has no global IPv6 route; `http.kali.org` redirects to a mirror with AAAA records).
- Fix: retried with `-o Acquire::ForceIPv4=true` for both update and install -> **rc=0**.
- Installed now: `nodejs 24.22.2+dfsg+~cs24.19.2-1` (`v24.22.2`), `npm 12.2.2+ds1-1`, `postgresql-contrib`; already present: `postgresql 18+286` (psql 18.3), `openssl 3.6.5`, `jq 1.8.2`, `build-essential`, `git`, `curl`, `rsync`. Docker was **not** installed.

### 5.2 PostgreSQL

- `postgresql` package was already installed but the cluster was **down** (`pg_lsclusters`: `18 main 5432 down`). Started with `sudo -n pg_ctlcluster 18 main start`; enabled at boot (`systemctl enable postgresql`, link created; cluster `postgresql@18-main` is `active`, `enabled-runtime`).
- Created role and database:
  - `CREATE ROLE artex LOGIN PASSWORD '<lab-db-password>'` (idempotent DO block; also `ALTER ROLE` if it existed), and `createdb -O artex artex`.
- **Issue found**: the Debian default `listen_addresses = 'localhost'` resolved only to `[::1]:5432`, so `127.0.0.1:5432` gave `Connection refused`. Fixed by setting `listen_addresses = '127.0.0.1,::1'` in `/etc/postgresql/18/main/postgresql.conf` (backup at `postgresql.conf.bak-artex`) and restarting; now listens on both `127.0.0.1:5432` and `[::1]:5432`. Verified `PGPASSWORD=<lab-db-password> psql -h 127.0.0.1 -p 5432 -U artex -d artex` -> `artex|artex`.
- The database is empty (0 public tables) - ARTEX has never been started, so no migrations ran yet.
- Port note: the fork's `config.example.json` ships `database.port: 5433` and an empty password; the actual cluster is on **5432**, so `config.json` uses `port: 5432` with the password.

### 5.3 Clone + config files

- `git clone --depth 1 https://github.com/BaaRai/ARTEX.git ~/ARTEX` -> ok, commit `0f69c4afef0b00433a537440ec59ebfbccf1c198` (2026-12-20 23:33:05 +0800, `fix(web): read theme preset metadata from CSS comments (#1650)`), origin `https://github.com/BaaRai/ARTEX.git`. Working tree clean except the untracked build artifacts.
- `~/ARTEX/config.json` (from `config.example.json`): `database`: host `127.0.0.1`, port `5432`, user `artex`, password `<lab-db-password>`, dbname `artex`, sslmode `disable`; `skill_dir`: `/home/kali/ARTEX/skills`; comments/task_user_agents preserved.
- `~/ARTEX/.env` (from `.env.example`): `POSTGRES_USER=artex`, `POSTGRES_PASSWORD=<lab-db-password>`, `POSTGRES_DB=artex`, `ARTEX_BIND_ADDR=127.0.0.1`; LLM lines left empty. **Note:** the `.env` file is only read by Docker Compose; the Go binary (`start.sh` -> `./artex`) does not load `.env` and `start.sh` does not source it. For a source run the variables must be exported in the shell (or set in the systemd unit / env file).

### 5.4 Frontend build

- `cd ~/ARTEX/web && npm ci --ignore-scripts --no-audit --no-fund` -> `added 610 packages in 1m` (rc=0). `--ignore-scripts` matches `build.sh` and avoids the `prepare` husky hook (no `.git` hooks configured).
- `NEXT_TELEMETRY_DISABLED=1 npm run build:static` -> **rc=0**, Next.js 16.4.6 (Turbopack), `Compiled successfully in 5.5min`, static export of all routes (`/login`, `/setup`, `/dashboard`, `/function/*`, `/system/*`, ...), 7m18s total wall time. Output `web/out` = 11 MB.
- `rsync -a --delete web/out/ server/webui/dist/` -> 270 files, 11 MB.

### 5.5 Go build

- `go mod download` (pre-warm of the module cache) -> rc=0, 651 MB in `~/go/pkg/mod`.
- Diagnostic Go-only build without embedded UI (`CGO_ENABLED=0 go build -o /tmp/artex-noui ./cmd/artex`) -> rc=0, 77 MB, 8m07s (ran in parallel with the Next.js build, which was slow under the VM's 3.9 GB RAM / ~953 MB swap; both completed without OOM; the `/tmp/artex-noui` binary was removed).
- Final build: `GOFLAGS=-p=2 CGO_ENABLED=0 go build -tags embedui -o artex ./cmd/artex` -> **rc=0** in 14.9 s.
- Result: `/home/kali/ARTEX/artex`, 87,324,294 bytes, `ELF 64-bit LSB executable, x86-64, statically linked`, sha256 `a9cf2b9cef06fa99160114ae3eb2b18b0b5137e88a5083b7067895d0d49be86e`. `ldd`: not a dynamic executable. `./artex -h` shows `-addr` default `127.0.0.1:8787`, `-proxy` default `127.0.0.1:8788`, `-data` default `/home/kali/ARTEX/data`, `-exec-uid`/`-exec-gid` 10001. Embedded UI present (strings contain `server/webui/dist` references).
- `~/ARTEX/keys` and `~/ARTEX/data` do not exist yet (created on first start). ARTEX was **not started** and port 8787 is free.

### 5.6 Resource note (coordinator heads-up)

- There was already a 953 MB swap file (`/swapfile`, `swapon --show` -> `953.7M`, ~340 MB used at the peak) - no new swap file was added because swap existed.
- The Go-only diagnostic build and the Next.js build did overlap in time; the Go-only build finished (rc=0) before the heads-up arrived, so there was no duplicate build left to kill. `npm run build:static` completed rc=0 a few minutes later with no OOM (load average peaked ~58, `free -m` later showed ~2.5 GB free).
- `NODE_OPTIONS=--max-old-space-size=1536` was not needed / not applied to the already-running npm build; `GOFLAGS=-p=2` was used for the final embedui build.

### 5.7 What was NOT done / remains for the user (as of the time this report was written)

> The items below were the state *when the build agent finished*. They were completed later the same day
> (see the post-deploy update at the top): ARTEX was started, the admin password was set, an LLM profile
> pointing at an Anthropic-compatible gateway was saved and activated (model `deepseek-v4.1-flash`), and a
> random `admin_token` was set on the site. Gmail SMTP remains in dry-run (later phase).

1. **LLM key**: not entered by the build agent. Configure it through ARTEX's profile API/UI (the key is
   read from the environment and never committed): `scripts/configure_artex_agentrouter.sh`. For a direct
   OpenAI-compatible provider the equivalent env vars are `OPENAI_API_KEY`, `ARTEX_LLM_PROVIDER=openai`,
   `ARTEX_LLM_BASE_URL`, `ARTEX_LLM_MODEL` (environment variables only - the `.env` file is not read by `start.sh`).
2. **Start ARTEX**: `~/artex_target/scripts/start_artex_lab.sh` (console `http://127.0.0.1:8787`; from the
   Windows host use an SSH tunnel `ssh -L 8787:127.0.0.1:8787 ...`). The one-time setup token for `/setup`
   is printed on the server console (stderr) on first start: `[auth] no admin password is set. Setup token
   for the /setup page: <token>`; `artex.log` captures it when started with `nohup ... > artex.log 2>&1 &`.
3. **Sandbox note**: `ARTEX_SANDBOX` defaults to `required` (needs Docker `artex-runner`/`artex-worker`,
   which this VM does not have). Without Docker, tasks will be refused until you set `ARTEX_SANDBOX=off`
   (logs a loud degraded warning) - only do that in this isolated lab. The lab start script sets it.
4. **Site live-run hardening**: set a random `"admin_token"` in `~/artex_target/config.local.json` (or
   `ARTEX_ADMIN_TOKEN` env) and restart the site, because ARTEX runs on the same VM and would otherwise
   reach `/admin` from 127.0.0.1. Fill `smtp.username`/`smtp.password`/`smtp.to` (Gmail app password) and
   set `smtp.enabled: true`, `smtp.dry_run: false` when real email alerts are wanted.
5. **Target**: add `http://127.0.0.1` (or `http://127.0.0.1:80`) as the asset in the ARTEX console for the
   lab demo.
6. **setup_kali_artex.sh** was stale when the build was done manually (IPv6 mirror, `database.port` 5433 vs
   5432, `listen_addresses` only `::1`, `npm ci` husky prepare hook, no password written into `config.json`).
   It has since been updated to include those fixes and is the validated procedure.

## 6. Commands / evidence index (on the VM)

- Site logs: `/home/kali/artex_target/site.log`, `/home/kali/artex_target/logs/events.jsonl`, `/home/kali/artex_target/honeypot/interactions.jsonl`
- Site reports: `/home/kali/artex_target/reports/{incidents.json,findings.json,report.html,manifest.json}`
- Dry-run mail: `/home/kali/artex_target/outbox/*.eml`
- ARTEX: `/home/kali/ARTEX/{artex,start.sh,config.json,.env,web/out,server/webui/dist}`, builds logs in `/tmp/{apt_update.log,apt_install.log,apt_update2.log,apt_install2.log,go_mod_download.log,npm_ci.log,npm_build_static.log,go_build_noui.log,go_build_embedui.log}`
- PostgreSQL backup: `/etc/postgresql/18/main/postgresql.conf.bak-artex`

## 7. Failures / deviations recorded

- `apt-get install` first attempt failed (rc=100, unreachable IPv6 mirror) -> fixed with `-o Acquire::ForceIPv4=true`.
- PostgreSQL initially listened only on `[::1]:5432` -> fixed `listen_addresses = '127.0.0.1,::1'` + restart.
- Two SSH connections hit `Connection timed out during banner exchange` while the VM was at load ~58 during the concurrent Go/Next builds -> retried OK; builds completed rc=0.
- Local project files were updated mid-deployment (`admin_token`, new tests/scripts/docs) -> re-synced to the VM, tests re-run (48 OK), config regenerated, site restarted (old PID 10918 stopped, new PID 28762), smoke test re-run OK.
- `scripts/setup_kali_artex.sh` was reviewed and not run as-is; no changes were made to the host file at
  build time (it has since been updated to include the fixes recorded in section 5).
