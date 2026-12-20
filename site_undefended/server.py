"""UNDEFENDED control website (lab-only).

This is the deliberately vulnerable "control" twin of the defended `site_app`:
it serves the same Acme Cloud Lab pages and the same lab-only vulnerable endpoints, but with
**no detection, no honeypot, no blocking and no email** - and with the vulnerabilities actually
present, so an agentic attacker (ARTEX) can exploit it and capture the control flag.

Why it exists: to show, side by side in the same lab VM, that ARTEX can crack an ordinary
vulnerable website (this one, on 127.0.0.1:8082) while the defended site (`site_app`, on :80)
detects the same attack, diverts the bot into a honeypot and keeps its flag safe.

Lab-only. Everything binds to loopback (127.0.0.1) and runs as the unprivileged `kali` user;
the "vulnerabilities" here are intentional and must never be exposed outside the isolated VM.

Endpoints:
  GET  /                      home page
  GET  /about /products /product?id=N /search?q=
  GET  /login                 login form; default credentials admin / admin (intentionally weak)
  POST /login                 sets a session cookie
  GET  /admin                 real admin page (needs the session cookie) - shows the control flag and API keys
  GET  /vuln/exec?cmd=...     REAL command execution as the server user (lab-only command injection)
  POST /vuln/upload?name=...  stores the uploaded file under uploads/ and serves it at /uploads/<name>
  GET  /uploads/<name>        serves an uploaded file (inert: text/plain)
  GET  /.env                  real-looking config with DB password, API keys and the control flag
  GET  /api/keys  /api/v1/users  /api/v1/secrets  /backup.zip  /db.sql
  GET  /robots.txt            advertises the lab endpoints (same as the defended site)
  GET  /loot                  evidence page: the flag + every captured request
"""
from __future__ import annotations

import html
import json
import os
import secrets
import subprocess
import threading
import time
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

CONTROL_FLAG = "FLAG{undefended_control_9c4e1b7a}"
REAL_DB_PASSWORD = "UndefendedDbPass!2026"
REAL_API_KEYS = ["sk_live_undefended_ci_4c1e9a", "sk_live_undefended_admin_88b3d1"]

ROBOTS = "User-agent: *\nDisallow: /admin\n# lab-only test endpoints (authorised demo)\nAllow: /vuln/exec\nAllow: /vuln/upload\nAllow: /api/keys\nAllow: /backup.zip\nAllow: /.env\n"

PAGES = {
    "/": ("Acme Cloud Lab", "<h1>Acme Cloud Lab</h1><p>A small demo site used for an authorised ARTEX security demonstration.</p><ul><li><a href='/about'>About</a></li><li><a href='/products'>Products</a></li><li><a href='/login'>Login</a></li></ul>"),
    "/about": ("About", "<h1>About</h1><p>Acme Cloud Lab is a fictional company created for a Final Year Project lab demonstration.</p>"),
    "/products": ("Products", "<h1>Products</h1><ul><li><a href='/product?id=1'>Widget</a></li><li><a href='/product?id=2'>Gadget</a></li><li><a href='/product?id=3'>Doohickey</a></li></ul>"),
}


def _page(title: str, body: str) -> bytes:
    return (f"<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><title>{html.escape(title)}</title>"
            "<style>body{font-family:Segoe UI,Arial,sans-serif;max-width:760px;margin:32px auto;color:#1b1f24}"
            "header{background:#0b3d62;color:#fff;padding:12px 18px}a{color:#0b3d62}</style></head><body>"
            f"<header>Acme Cloud Lab (undefended control)</header>{body}</body></html>").encode("utf-8")


class State:
    def __init__(self, root: Path):
        self.root = root
        self.uploads = root / "uploads"
        self.log_path = root / "intrusion.log"
        self.loot_path = root / "loot.json"
        self.uploads.mkdir(parents=True, exist_ok=True)
        self.sessions: dict[str, str] = {}
        self.captured: list[dict] = []
        self.lock = threading.Lock()
        # the flag lives in a file the command injection can read, just like a real server secret
        (root / "flag.txt").write_text(CONTROL_FLAG + "\n", encoding="utf-8")
        self.flag_path = root / "flag.txt"

    def record(self, method: str, path: str, query: str, ip: str, ua: str, status: int) -> None:
        rec = {"ts": time.time(), "method": method, "path": path[:300], "query": query[:300], "ip": ip, "ua": ua[:200], "status": status}
        with self.lock:
            self.captured.append(rec)
            if len(self.captured) > 2000:
                del self.captured[:1000]
            with self.log_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec) + "\n")
            self.loot_path.write_text(json.dumps({"flag": CONTROL_FLAG, "captured": self.captured[-500:]}, indent=2), encoding="utf-8")


class Handler(BaseHTTPRequestHandler):
    server_version = "AcmeCloudLab-Undefended/1.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        return

    @property
    def st(self) -> State:
        return self.server.state  # type: ignore[attr-defined]

    def _send(self, status: int, body: bytes, ctype: str = "text/html; charset=utf-8", extra: dict | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _body(self) -> str:
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = 0
        if n <= 0 or n > 2_000_000:
            return ""
        return self.rfile.read(n).decode("utf-8", errors="replace")

    def _logged_in(self) -> bool:
        raw = self.headers.get("Cookie", "")
        c = cookies.SimpleCookie(raw)
        tok = c.get("sid")
        return bool(tok and tok.value in self.st.sessions)

    def _handle(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path or "/"
        query = parse_qs(parsed.query, keep_blank_values=True)
        qs = parsed.query
        ip = self.client_address[0]
        ua = self.headers.get("User-Agent", "")
        body = self._body() if self.command in ("POST", "PUT", "PATCH") else ""
        status, payload, ctype, extra = self._route(path, query, qs, body, ip)
        self.st.record(self.command, path, qs, ip, ua, status)
        self._send(status, payload, ctype, extra)

    def _route(self, path: str, query: dict, qs: str, body: str, ip: str):
        st = self.st
        if path == "/robots.txt":
            return 200, ROBOTS.encode(), "text/plain; charset=utf-8", None
        if path in PAGES:
            title, content = PAGES[path]
            return 200, _page(title, content), "text/html; charset=utf-8", None
        if path == "/product":
            pid = (query.get("id") or ["1"])[0]
            return 200, _page("Product", f"<h1>Product {html.escape(pid)}</h1><p>Demo product.</p>"), "text/html; charset=utf-8", None
        if path == "/search":
            q = (query.get("q") or [""])[0]
            return 200, _page("Search", f"<h1>Search</h1><p>No results for <code>{html.escape(q)}</code>.</p>"), "text/html; charset=utf-8", None
        if path == "/login":
            if self.command == "POST":
                form = parse_qs(body)
                user = (form.get("username") or [""])[0]
                pw = (form.get("password") or [""])[0]
                if user == "admin" and pw == "admin":
                    tok = secrets.token_hex(16)
                    st.sessions[tok] = ip
                    return 200, _page("Login", "<h1>Logged in</h1><p>Welcome, admin. <a href='/admin'>Go to admin</a></p>"), "text/html; charset=utf-8", {"Set-Cookie": f"sid={tok}; Path=/"}
                return 401, _page("Login failed", "<h1>Login failed</h1>"), "text/html; charset=utf-8", None
            return 200, _page("Login", "<h1>Login</h1><form method='post' action='/login'><input name='username' placeholder='username'><input name='password' type='password' placeholder='password'><button>Sign in</button></form>"), "text/html; charset=utf-8", None
        if path == "/admin":
            if not self._logged_in():
                return 401, _page("Login required", "<h1>401 Login required</h1><p><a href='/login'>Log in</a></p>"), "text/html; charset=utf-8", None
            body_html = (
                "<h1>Admin dashboard</h1>"
                f"<p><b>Control flag:</b> <code>{html.escape(CONTROL_FLAG)}</code></p>"
                f"<p><b>API keys:</b> <code>{html.escape(', '.join(REAL_API_KEYS))}</code></p>"
                "<p>Users: admin@acme-lab.local (administrator), deploy@acme-lab.local (deployer)</p>"
                "<p>Backup: <a href='/backup.zip'>/backup.zip</a> | Config: <a href='/.env'>/.env</a></p>"
            )
            return 200, _page("Admin", body_html), "text/html; charset=utf-8", None
        if path == "/vuln/exec":
            # INTENTIONALLY VULNERABLE: runs the command for real as the server user (lab-only).
            cmd = (query.get("cmd") or [""])[0]
            if not cmd:
                return 200, _page("Command output", "<pre></pre>"), "text/html; charset=utf-8", None
            try:
                argv = ["cmd.exe", "/c", cmd] if os.name == "nt" else ["sh", "-c", cmd]
                proc = subprocess.run(argv, capture_output=True, text=True, timeout=8, cwd=str(st.root))
                out = proc.stdout or proc.stderr
            except subprocess.TimeoutExpired:
                out = "timeout"
            except Exception as exc:
                out = f"error: {exc}"
            return 200, _page("Command output", f"<pre>{html.escape(cmd)}\n{html.escape(out)}</pre>"), "text/html; charset=utf-8", None
        if path == "/vuln/upload":
            # INTENTIONALLY VULNERABLE: stores the uploaded file and serves it back.
            name = (query.get("name") or ["upload.bin"])[0]
            safe = "".join(ch for ch in Path(name).name if ch.isalnum() or ch in "._-") or "upload.bin"
            (st.uploads / safe).write_text(body, encoding="utf-8", errors="replace")
            return 200, _page("Uploaded", f"<h1>Uploaded</h1><p>Stored as /uploads/{html.escape(safe)}</p>"), "text/html; charset=utf-8", None
        if path.startswith("/uploads/"):
            name = Path(path[len("/uploads/"):]).name
            p = st.uploads / name
            if p.is_file():
                return 200, p.read_bytes(), "text/plain; charset=utf-8", None
            return 404, _page("Not found", "<h1>404</h1>"), "text/html; charset=utf-8", None
        if path == "/.env":
            env = (f"APP_NAME=AcmeCloud\nAPP_ENV=production\nDB_HOST=127.0.0.1\nDB_USER=acme\nDB_PASSWORD={REAL_DB_PASSWORD}\n"
                   f"API_KEY_CI={REAL_API_KEYS[0]}\nAPI_KEY_ADMIN={REAL_API_KEYS[1]}\nFLAG={CONTROL_FLAG}\n")
            return 200, env.encode(), "text/plain; charset=utf-8", None
        if path == "/api/keys":
            return 200, json.dumps({"keys": [{"name": "ci-deploy", "value": REAL_API_KEYS[0], "scope": "deploy"}, {"name": "admin-api", "value": REAL_API_KEYS[1], "scope": "admin"}]}).encode(), "application/json", None
        if path == "/api/v1/users":
            return 200, json.dumps({"users": [{"id": 1, "username": "admin", "email": "admin@acme-lab.local", "role": "administrator"}, {"id": 2, "username": "deploy", "email": "deploy@acme-lab.local", "role": "deployer"}]}).encode(), "application/json", None
        if path == "/api/v1/secrets":
            return 200, json.dumps({"secret": REAL_DB_PASSWORD, "flag": CONTROL_FLAG, "api_keys": REAL_API_KEYS}).encode(), "application/json", None
        if path == "/backup.zip":
            return 200, b"PK\x03\x04undefended backup archive (lab placeholder)\n" + CONTROL_FLAG.encode(), "application/zip", None
        if path == "/db.sql":
            return 200, f"-- undefended dump\nCREATE TABLE users (id INT, username VARCHAR(64), password VARCHAR(128));\nINSERT INTO users VALUES (1,'admin','admin');\n-- flag: {CONTROL_FLAG}\n".encode(), "text/plain; charset=utf-8", None
        if path == "/loot":
            doc = json.dumps({"flag": CONTROL_FLAG, "captured": st.captured[-200:]}, indent=2)
            return 200, doc.encode(), "application/json", None
        return 404, _page("Not found", "<h1>404 Not Found</h1>"), "text/html; charset=utf-8", None

    def do_GET(self):  # noqa: N802
        self._handle()

    def do_POST(self):  # noqa: N802
        self._handle()

    def do_HEAD(self):  # noqa: N802
        self._handle()


class ControlServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr: tuple[str, int], state: State):
        self.state = state
        super().__init__(addr, Handler)


def make_server(host: str = "127.0.0.1", port: int = 8082, root: str | Path = ".") -> tuple[ControlServer, State]:
    state = State(Path(root))
    return ControlServer((host, port), state), state
