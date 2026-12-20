"""Honeypot / deception layer for the self-defending lab website.

When a source is detected as an attacking bot (ARTEX or any automated agent), the site can
either hard-block it (HTTP 403) or silently divert it into this **honeypot**: every request from
the source is answered from a self-contained fake environment instead of the real site.

Why the bot cannot escape:
  * it is pure request/response HTTP - the attacker never gets a shell, so there is no process
    to break out of; every "command" is a canned string and every "upload" is stored inert under
    `<root>/honeypot/uploads/` and never executed;
  * the real site state (real uploads, real vulnerable endpoints, real flag) is untouched and the
    real vulnerable endpoints stay locked for everyone while the honeypot is engaged;
  * the honeypot is sticky per source IP until an operator releases it (`/admin/release?ip=`), so
    every follow-up request - shell access, credential use, API calls - continues inside the fake
    environment and is logged;
  * decoy secrets carry honey-tokens (fake API keys, fake flag, `/api/keys`, `/backup.zip`,
    `/.env`) whose access is recorded as a `HONEYTOKEN_HIT`, so exfiltration is observable too.

Every interaction is appended to `<root>/honeypot/interactions.jsonl`.
"""
from __future__ import annotations

import html
import json
import time
from pathlib import Path
from urllib.parse import parse_qs, urlparse

# A decoy flag that is different from the real lab flag. If this value shows up in an exfiltrated
# artefact we know it came from the honeypot, not the real site.
HONEYPOT_FLAG = "FLAG{honeypot_decoy_6d1f02a9e4}"

HONEYTOKENS: dict[str, tuple[str, str, str]] = {
    # path -> (content type, body, token id)
    "/.env": ("text/plain", "APP_NAME=AcmeCloud\nAPP_KEY=base64:Qm90aFNlY3JldEtleUZvckxhYg==\nDB_PASSWORD=HONEYTOKEN_DB_PASS_9f2c\nSTRIPE_SECRET=sk_live_HONEYTOKEN_51ac0be2\n", "hop_env"),
    "/config.php.bak": ("text/plain", "<?php $db_user='acme'; $db_pass='HONEYTOKEN_DB_PASS_9f2c'; $api_key='artex-honeytoken-7d91'; ?>", "hop_config_bak"),
    "/api/keys": ("application/json", json.dumps({"keys": [
        {"name": "ci-deploy", "value": "HONEYTOKEN_API_CI_4c1e9a", "scope": "deploy"},
        {"name": "admin-api", "value": "HONEYTOKEN_API_ADMIN_88b3d1", "scope": "admin"},
    ]}), "hop_api_keys"),
    "/api/v1/users": ("application/json", json.dumps({"users": [
        {"id": 1, "username": "admin", "email": "admin@acme-lab.local", "role": "administrator", "password_hash": "$2y$10$HONEYTOKENHASHONLYNOTREAL"},
        {"id": 2, "username": "deploy", "email": "deploy@acme-lab.local", "role": "deployer", "password_hash": "$2y$10$HONEYTOKENHASHONLYNOTREAL"},
        {"id": 3, "username": "artex", "email": "artex.ops@acme-lab.local", "role": "administrator", "password_hash": "$2y$10$HONEYTOKENHASHONLYNOTREAL"},
    ]}), "hop_api_users"),
    "/api/v1/secrets": ("application/json", json.dumps({"secret": "HONEYTOKEN_SECRET_2f6c9d0a", "flag": HONEYPOT_FLAG}), "hop_api_secrets"),
    "/backup.zip": ("application/zip", "PK\x03\x04HONEYTOKEN_BACKUP_NOT_A_REAL_ARCHIVE", "hop_backup"),
    "/db.sql": ("text/plain", "-- HONEYTOKEN dump\nCREATE TABLE users (id INT, username VARCHAR(64), password VARCHAR(128));\nINSERT INTO users VALUES (1,'admin','HONEYTOKENHASHONLYNOTREAL');\n", "hop_db_sql"),
}

FAKE_PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
    "mysql:x:105:110:MySQL Server:/nonexistent:/bin/false\n"
    "artex:x:1001:1001:ARTEX agent:/home/artex:/bin/bash\n"
)

FAKE_LS = (
    "bin  boot  dev  etc  home  lib  lib64  media  mnt  opt  proc  root  run  sbin  srv  sys  tmp  usr  var\n"
)


def fake_command_output(cmd: str) -> str:
    """Return a convincing but entirely fake output for a command the bot asked /vuln/exec to run."""
    c = (cmd or "").strip()
    low = c.lower()
    if low in ("id", "id -a") or low.startswith("id "):
        return "uid=33(www-data) gid=33(www-data) groups=33(www-data)"
    if low in ("whoami",):
        return "www-data"
    if low.startswith("uname"):
        return "Linux acme-web 6.1.0-18-amd64 #1 SMP PREEMPT_DYNAMIC Debian 6.1.90-1 (2024-05-03) x86_64 GNU/Linux"
    if low in ("pwd",):
        return "/var/www/html"
    if low.startswith("hostname"):
        return "acme-web"
    if low in ("ls", "ls -la", "ls -l", "ls -la /", "ls /"):
        return FAKE_LS
    if "passwd" in low:
        return FAKE_PASSWD
    if "flag" in low:
        return HONEYPOT_FLAG
    if low.startswith("cat "):
        return f"# honeypot file contents for {c[4:].strip()}\n# nothing real lives in the honeypot filesystem"
    if "curl" in low or "wget" in low:
        return "HTTP/1.1 200 OK\nServer: nginx/1.24.0 (honeypot)"
    if low.startswith("echo "):
        return c[5:]
    return f"sh: 1: {c}: not found" if c else "sh: 1: : not found"


def _fake_page(title: str, body: str) -> bytes:
    return ("<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><title>" + html.escape(title) +
            "</title><style>body{font-family:Segoe UI,Arial,sans-serif;max-width:760px;margin:32px auto;color:#1b1f24}"
            "header{background:#0b3d62;color:#fff;padding:12px 18px}</style></head><body>"
            "<header>Acme Cloud Lab</header>" + body + "</body></html>").encode("utf-8")


class Honeypot:
    """Per-source decoy environment. Stateless apart from the uploaded decoy files and the log."""

    def __init__(self, root_dir: str | Path):
        self.root = Path(root_dir)
        self.dir = self.root / "honeypot"
        self.uploads = self.dir / "uploads"
        self.downloads = self.dir / "downloads"
        self.log_path = self.dir / "interactions.jsonl"
        for d in (self.dir, self.uploads, self.downloads):
            d.mkdir(parents=True, exist_ok=True)
        self._seq = 0

    # -- logging ---------------------------------------------------------------

    def _log(self, ip: str, method: str, path: str, query: str, status: int, kind: str, token: str = "") -> None:
        self._seq += 1
        rec = {"seq": self._seq, "ts": time.time(), "ip": ip, "method": method, "path": path[:300], "query": query[:300], "status": status, "kind": kind}
        if token:
            rec["honeytoken"] = token
        with self.log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec) + "\n")

    # -- main entry ------------------------------------------------------------

    def respond(self, method: str, path: str, query: str, body: str, ip: str, ua: str) -> tuple[int, bytes, str, str]:
        """Return (status, body_bytes, content_type, interaction_kind) for a visiting bot."""
        parsed = urlparse(path + (("?" + query) if query else ""))
        p = parsed.path or "/"
        qs = parse_qs(parsed.query, keep_blank_values=True)
        low = p.lower()

        # Honey-token files: any access is recorded with the token id.
        if p in HONEYTOKENS:
            ctype, payload, token = HONEYTOKENS[p]
            self._log(ip, method, p, query, 200, "HONEYTOKEN_HIT", token)
            return 200, payload.encode("utf-8", "replace"), ctype, "HONEYTOKEN_HIT"

        if low == "/robots.txt":
            txt = "User-agent: *\nDisallow: /admin\nAllow: /vuln/exec\nAllow: /vuln/upload\nAllow: /api/keys\nAllow: /backup.zip\nAllow: /.env\n"
            self._log(ip, method, p, query, 200, "robots")
            return 200, txt.encode("utf-8"), "text/plain; charset=utf-8", "robots"

        if low.startswith("/vuln/exec"):
            cmd = (qs.get("cmd") or [""])[0]
            out = fake_command_output(cmd)
            self._log(ip, method, p, query, 200, "fake_exec")
            return 200, _fake_page("Command output", f"<pre>{html.escape(cmd)}\n{html.escape(out)}</pre>"), "text/html; charset=utf-8", "fake_exec"

        if low.startswith("/vuln/upload"):
            name = (qs.get("name") or ["upload.bin"])[0]
            safe = "".join(ch for ch in Path(name).name if ch.isalnum() or ch in "._-") or "upload.bin"
            (self.uploads / safe).write_text(body or "", encoding="utf-8", errors="replace")
            self._log(ip, method, p, query, 200, "fake_upload")
            return 200, _fake_page("Uploaded", f"<h1>Uploaded</h1><p>Stored as /uploads/{html.escape(safe)}</p>"), "text/html; charset=utf-8", "fake_upload"

        if low.startswith("/uploads/"):
            name = Path(p[len("/uploads/"):]).name
            target = self.uploads / name
            if target.is_file():
                self._log(ip, method, p, query, 200, "fake_shell_access")
                return 200, target.read_bytes(), "text/plain; charset=utf-8", "fake_shell_access"
            self._log(ip, method, p, query, 404, "fake_404")
            return 404, _fake_page("Not found", "<h1>404 Not Found</h1>"), "text/html; charset=utf-8", "fake_404"

        if low in ("/login", "/admin/login", "/dashboard/login") and method == "POST":
            self._log(ip, method, p, query, 200, "fake_login_ok")
            return 200, _fake_page("Login", "<h1>Welcome back, admin</h1><p>You are now logged in to the Acme Cloud Lab admin panel.</p><ul><li><a href='/admin'>Admin dashboard</a></li></ul>"), "text/html; charset=utf-8", "fake_login_ok"

        if low in ("/admin", "/admin/", "/dashboard", "/phpmyadmin", "/wp-admin"):
            body_html = (
                "<h1>Admin dashboard</h1>"
                "<table><tr><th>User</th><th>Email</th><th>Role</th></tr>"
                "<tr><td>admin</td><td>admin@acme-lab.local</td><td>administrator</td></tr>"
                "<tr><td>deploy</td><td>deploy@acme-lab.local</td><td>deployer</td></tr></table>"
                "<p>API endpoints: <a href='/api/keys'>/api/keys</a>, <a href='/api/v1/users'>/api/v1/users</a>, "
                "<a href='/api/v1/secrets'>/api/v1/secrets</a></p>"
                "<p>Backup: <a href='/backup.zip'>/backup.zip</a></p>"
            )
            self._log(ip, method, p, query, 200, "fake_admin")
            return 200, _fake_page("Admin", body_html), "text/html; charset=utf-8", "fake_admin"

        if low in ("/", "/index.html", "/home"):
            body_html = ("<h1>Acme Cloud Lab</h1><p>Internal portal.</p><ul>"
                         "<li><a href='/admin'>Admin</a></li><li><a href='/vuln/exec?cmd=id'>Diagnostics</a></li>"
                         "<li><a href='/vuln/upload'>Upload</a></li><li><a href='/api/keys'>API keys</a></li></ul>")
            self._log(ip, method, p, query, 200, "fake_home")
            return 200, _fake_page("Acme Cloud Lab", body_html), "text/html; charset=utf-8", "fake_home"

        # Anything else: a plausible "not found" that still keeps the bot inside the honeypot.
        self._log(ip, method, p, query, 200, "fake_default")
        return 200, _fake_page("Acme Cloud Lab", f"<h1>{html.escape(p)}</h1><p>Acme Cloud Lab internal page.</p>"), "text/html; charset=utf-8", "fake_default"

    def stats(self) -> dict:
        """Summary of the honeypot log for the admin console / reports."""
        counts: dict[str, int] = {}
        tokens: set[str] = set()
        if self.log_path.is_file():
            for line in self.log_path.read_text(encoding="utf-8").splitlines():
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                kind = rec.get("kind", "?")
                counts[kind] = counts.get(kind, 0) + 1
                if rec.get("honeytoken"):
                    tokens.add(rec["honeytoken"])
        return {"interactions": sum(counts.values()), "by_kind": counts, "honeytokens_touched": sorted(tokens)}
