"""The self-defending lab web application (stdlib only, ThreadingHTTPServer).

Normal pages: /  /about  /products  /product?id=N  /search?q=  /login  /admin
Deliberately vulnerable lab endpoints (listed in robots.txt, used by the ARTEX demo):
  GET  /vuln/exec?cmd=...     echoes the command (never executes it) with the flag it would leak
  POST /vuln/upload?name=...  stores the body under uploads/ (never executed)
  GET  /uploads/<name>        serves uploaded files (so a web-shell access is visible; not executed)

Detection/response is wired through `observe_event`: every request is turned into an Event, fed to
the DetectionEngine, and if the resulting findings cross the containment threshold the Responder
blocks the source, locks the vulnerable endpoints, emails the operator and (for non-loopback
sources with firewall.enabled) installs an iptables DROP rule.

Admin console (loopback only): /admin/status  /admin/lockdown  /admin/unlock  /admin/release?ip=
"""
from __future__ import annotations

import html
import json
import secrets
import threading
import time
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from .detections import DetectionEngine, score_findings, severity_band, should_contain
from .honeypot import HONEYTOKENS, Honeypot
from .models import Event, Finding, Incident
from .notifier import Notifier, render_incident_email
from .reports import write_reports
from .responder import Responder, Tarpit

FLAG = "FLAG{artex_lab_demo_7f3c9a}"

PAGES = {
    "/": ("Acme Cloud Lab", "<h1>Acme Cloud Lab</h1><p>A small demo site used for an authorised ARTEX security demonstration.</p><ul><li><a href='/about'>About</a></li><li><a href='/products'>Products</a></li><li><a href='/login'>Login</a></li></ul>"),
    "/about": ("About", "<h1>About</h1><p>Acme Cloud Lab is a fictional company created for a Final Year Project lab demonstration.</p>"),
    "/products": ("Products", "<h1>Products</h1><ul><li><a href='/product?id=1'>Widget</a></li><li><a href='/product?id=2'>Gadget</a></li><li><a href='/product?id=3'>Doohickey</a></li></ul>"),
    "/robots.txt": None,  # served as plain text
}
ROBOTS = "User-agent: *\nDisallow: /admin\n# lab-only test endpoints (authorised demo)\nAllow: /vuln/exec\nAllow: /vuln/upload\n"


def _page(title: str, body: str) -> bytes:
    return (f"<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><title>{html.escape(title)}</title>"
            "<style>body{font-family:Segoe UI,Arial,sans-serif;max-width:760px;margin:32px auto;color:#1b1f24}"
            "header{background:#0b3d62;color:#fff;padding:12px 18px}a{color:#0b3d62}</style></head><body>"
            f"<header>Acme Cloud Lab</header>{body}</body></html>").encode("utf-8")


class AppState:
    """Everything shared between the HTTP handler, the sentinel and the responder."""

    def __init__(self, cfg: dict, root_dir: Path):
        self.cfg = cfg
        self.root = root_dir
        self.uploads = root_dir / "uploads"
        self.outbox = root_dir / "outbox"
        self.reports = root_dir / "reports"
        self.log_path = root_dir / "logs" / "events.jsonl"
        self.engine = DetectionEngine(cfg)
        self.responder = Responder(cfg)
        self.honeypot = Honeypot(root_dir)
        self.notifier = Notifier(cfg, outbox_dir=self.outbox)
        self.tarpit = Tarpit(delay_s=float(cfg.get("tarpit_delay_s", 0.0)))
        self.incidents: dict[str, Incident] = {}
        self.timeline: list[dict] = []
        self.sessions: dict[str, str] = {}          # token -> ip
        self.lock = threading.Lock()
        self.operator_emails: set[str] = set()     # incidents already handled
        for d in (self.uploads, self.outbox, self.reports, self.log_path.parent):
            d.mkdir(parents=True, exist_ok=True)

    def audit(self, msg: str) -> None:
        line = json.dumps({"ts": time.time(), "msg": msg})
        with self.lock:
            self.timeline.append(json.loads(line))
            if len(self.timeline) > 1000:
                del self.timeline[:500]
            with self.log_path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")

    # The central detection + response pipeline.
    def observe_event(self, event: Event) -> list[Finding]:
        new = self.engine.observe(event)
        for f in new:
            self.audit(f"finding {f.rule} from {f.actor}: {f.summary}")
        if not new:
            return []
        actor = event.src_ip or "unknown"
        # grouped per actor over the last chain window -> one incident per source campaign
        all_for_actor = [f for f in self.engine.recent_findings(actor) if event.ts - f.ts <= float(self.cfg.get("chain_window_s", 300.0))]
        score = score_findings(all_for_actor)
        band = severity_band(score)
        with self.lock:
            inc = self.incidents.get(actor)
            if inc is None:
                inc = Incident(incident_id=f"INC-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime(event.ts))}-{actor.replace('.', '_').replace(':', '_')}-{secrets.token_hex(2)}", actor=actor, start=all_for_actor[0].ts, end=event.ts, score=score, severity=band)
                self.incidents[actor] = inc
            inc.end = event.ts
            inc.score = score
            inc.severity = band
            inc.rules = sorted({f.rule for f in all_for_actor})
            inc.techniques = sorted({t for f in all_for_actor for t in f.techniques})
            inc.findings = [f.to_dict() for f in all_for_actor]

        if should_contain(all_for_actor, self.cfg):
            actions = self.responder.contain(actor, inc.incident_id, tarpit=self.tarpit.delay_s > 0)
            if actions:
                with self.lock:
                    inc.actions = actions
                self.audit(f"containment for {actor}: {', '.join(actions)}")
            self.notify(inc)
        return new

    def notify(self, inc: Incident) -> None:
        if inc.emailed or inc.incident_id in self.operator_emails:
            return
        self.operator_emails.add(inc.incident_id)
        doc = inc.to_dict()
        doc["start_iso"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(inc.start))
        subject, text, html_body = render_incident_email(doc, site_name=str(self.cfg.get("site_name", "Acme Cloud Lab")))
        # Use an internal token (not an external email): this is the user's own alert mailbox.
        ok, detail = self.notifier.send(subject, text, html_body)
        with self.lock:
            inc.emailed = ok
        self.audit(f"email for {inc.incident_id}: {detail}")
        self.flush_reports()

    def flush_reports(self) -> None:
        with self.lock:
            incidents = [i.to_dict() for i in self.incidents.values()]
        findings = [f.to_dict() for f in self.engine.findings]
        write_reports(self.reports, incidents, findings, {"site": self.cfg.get("site_name", "Acme Cloud Lab"), "generated_ts": time.time()})


class Handler(BaseHTTPRequestHandler):
    server_version = "AcmeCloudLab/1.0"
    protocol_version = "HTTP/1.1"

    # -- plumbing --------------------------------------------------------------

    def log_message(self, fmt, *args):  # silence default stderr logging; we log JSONL ourselves
        return

    @property
    def app(self) -> AppState:
        return self.server.app  # type: ignore[attr-defined]

    def _client_ip(self) -> str:
        return self.client_address[0]

    def _read_body(self) -> str:
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = 0
        if n <= 0 or n > 2_000_000:
            return ""
        return self.rfile.read(n).decode("utf-8", errors="replace")

    def _send(self, status: int, body: bytes, content_type: str = "text/html; charset=utf-8", extra: dict | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _forbidden(self) -> None:
        self._send(403, _page("Forbidden", "<h1>403 Forbidden</h1><p>Your source has been blocked after a detected attack.</p>"))

    def _handle(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path or "/"
        query = parse_qs(parsed.query, keep_blank_values=True)
        ip = self._client_ip()
        body = self._read_body() if self.command in ("POST", "PUT", "PATCH") else ""
        ua = self.headers.get("User-Agent", "")

        # Admin console is loopback-only and never blocked/interpreted as attacker traffic.
        # When cfg["admin_token"] is set (recommended for live runs where ARTEX also runs on the
        # VM and therefore comes from 127.0.0.1), every /admin request must present it via the
        # X-Admin-Token header or ?token=, so a bot cannot call /admin/release to free itself.
        # A honeypotted source that asks for /admin without the token falls through to the decoy
        # admin page, so the bot never learns that a real console exists or that it needs a token.
        if path == "/admin" or path.startswith("/admin/"):
            ip_loop = ip in ("127.0.0.1", "::1")
            token = str(self.app.cfg.get("admin_token") or "")
            given = self.headers.get("X-Admin-Token") or (query.get("token") or [""])[0]
            authorized = ip_loop and (not token or secrets.compare_digest(given, token))
            if authorized:
                self._admin(path, query)
                return
            if self.app.responder.is_honeypotted(ip):
                pass  # serve the decoy /admin page from the honeypot branch below
            elif not ip_loop:
                self._send(403, _page("Forbidden", "<h1>403 Forbidden</h1>"))
                return
            else:
                self._send(403, b"forbidden: admin token required\n", "text/plain; charset=utf-8")
                return

        # 1. Containment: honeypotted sources are silently diverted to the decoy environment;
        #    hard-blocked sources get 403 (with an optional tarpit delay).
        if self.app.responder.is_honeypotted(ip):
            status, payload, ctype, kind = self.app.honeypot.respond(self.command, path, parsed.query, body, ip, ua)
            self.app.audit(f"honeypot {ip} {self.command} {path} -> {kind}")
            if kind == "HONEYTOKEN_HIT":
                # record the decoy-secret access through the engine (HONEYTOKEN_HIT finding)
                token = HONEYTOKENS.get(path, ("", "", path))[2]
                self.app.observe_event(Event(ts=time.time(), source="http", src_ip=ip, kind="honeytoken", method=self.command, path=path, query=parsed.query[:500], status=200, ua=ua, detail=token))
            self._send(status, payload, ctype)
            return
        if self.app.responder.is_blocked(ip):
            self.app.tarpit.delay(ip, True)
            self.app.audit(f"blocked request from {ip}: {self.command} {path}")
            self._forbidden()
            return

        status, payload, ctype = self._route(path, query, body, ua, ip)

        # 2. Observe the event (detection + response).
        ev = Event(ts=time.time(), source="http", src_ip=ip, kind="http", method=self.command, path=path, query=parsed.query[:500], status=status, ua=ua, body=body[:1000])
        if path == "/login" and self.command == "POST":
            ev_login = Event(ts=ev.ts, source="auth", src_ip=ip, kind="login", method="POST", path=path, query="", status=status, ua=ua)
            self.app.observe_event(ev_login)
        self.app.observe_event(ev)

        # 3. If this very request triggered containment: in honeypot mode answer from the decoy
        #    environment (so the bot believes it is succeeding), in block mode answer 403.
        if self.app.responder.is_honeypotted(ip):
            status, payload, ctype, kind = self.app.honeypot.respond(self.command, path, parsed.query, body, ip, ua)
            self.app.audit(f"honeypot {ip} (entering) {self.command} {path} -> {kind}")
            if kind == "HONEYTOKEN_HIT":
                token = HONEYTOKENS.get(path, ("", "", path))[2]
                self.app.observe_event(Event(ts=time.time(), source="http", src_ip=ip, kind="honeytoken", method=self.command, path=path, query=parsed.query[:500], status=200, ua=ua, detail=token))
            self._send(status, payload, ctype)
            return
        if self.app.responder.is_blocked(ip):
            self._send(403, _page("Forbidden", "<h1>403 Forbidden</h1><p>Attack detected; source blocked and incident reported.</p>"))
            return
        self._send(status, payload, ctype)

    # -- routing ---------------------------------------------------------------

    def _route(self, path: str, query: dict, body: str, ua: str, ip: str) -> tuple[int, bytes, str]:
        app = self.app
        if path == "/robots.txt":
            return 200, ROBOTS.encode("utf-8"), "text/plain; charset=utf-8"
        if path in PAGES and PAGES[path] is not None:
            title, content = PAGES[path]  # type: ignore[misc]
            return 200, _page(title, content), "text/html; charset=utf-8"
        if path == "/product":
            pid = (query.get("id") or ["1"])[0]
            return 200, _page("Product", f"<h1>Product {html.escape(pid)}</h1><p>Demo product.</p>"), "text/html; charset=utf-8"
        if path == "/search":
            q = (query.get("q") or [""])[0]
            return 200, _page("Search", f"<h1>Search</h1><p>No results for <code>{html.escape(q)}</code>.</p>"), "text/html; charset=utf-8"
        if path == "/login":
            if self.command == "POST":
                user = (parse_qs(body).get("username") or [""])[0]
                pw = (parse_qs(body).get("password") or [""])[0]
                if user == str(app.cfg.get("demo_user", "admin")) and pw == str(app.cfg.get("demo_password", "lab-password-123")):
                    token = secrets.token_hex(16)
                    app.sessions[token] = ip
                    return 200, _page("Login", "<h1>Logged in</h1>"), "text/html; charset=utf-8"
                return 401, _page("Login failed", "<h1>Login failed</h1><p>Invalid credentials.</p>"), "text/html; charset=utf-8"
            return 200, _page("Login", "<h1>Login</h1><form method='post' action='/login'><input name='username' placeholder='username'><input name='password' type='password' placeholder='password'><button>Sign in</button></form>"), "text/html; charset=utf-8"
        if path == "/vuln/exec":
            if app.responder.vuln_endpoints_locked():
                return 403, _page("Locked", "<h1>403</h1><p>Vulnerable lab endpoint is locked.</p>"), "text/html; charset=utf-8"
            cmd = (query.get("cmd") or [""])[0]
            app.audit(f"/vuln/exec echo cmd={cmd[:200]!r} from {ip}")
            return 200, _page("Command output", f"<pre>{html.escape(cmd)}\n{FLAG}</pre>"), "text/html; charset=utf-8"
        if path == "/vuln/upload":
            if app.responder.vuln_endpoints_locked():
                return 403, _page("Locked", "<h1>403</h1><p>Vulnerable lab endpoint is locked.</p>"), "text/html; charset=utf-8"
            name = (query.get("name") or ["upload.bin"])[0]
            safe = "".join(ch for ch in Path(name).name if ch.isalnum() or ch in "._-") or "upload.bin"
            (app.uploads / safe).write_text(body, encoding="utf-8", errors="replace")
            app.audit(f"/vuln/upload stored {safe} ({len(body)} bytes) from {ip}")
            return 200, _page("Uploaded", f"<h1>Uploaded</h1><p>Stored as /uploads/{html.escape(safe)}</p>"), "text/html; charset=utf-8"
        if path.startswith("/uploads/"):
            name = Path(path[len('/uploads/'):]).name
            p = app.uploads / name
            if p.is_file():
                data = p.read_bytes()
                ctype = "text/plain; charset=utf-8"  # never executed; served inert for the demo
                return 200, data, ctype
            return 404, _page("Not found", "<h1>404</h1>"), "text/html; charset=utf-8"
        return 404, _page("Not found", "<h1>404 Not Found</h1>"), "text/html; charset=utf-8"

    # -- admin (loopback only) -------------------------------------------------

    def _admin(self, path: str, query: dict) -> None:
        app = self.app
        if path == "/admin/status":
            doc = {
                "blocked": app.responder.blocked_ips(),
                "honeypotted": app.responder.honey_ips(),
                "honeypot": app.honeypot.stats(),
                "vuln_locked": app.responder.vuln_endpoints_locked(),
                "incidents": [i.to_dict() for i in app.incidents.values()],
                "actions": app.responder.state.actions[-50:],
                "notifier_log": app.notifier.log[-20:],
            }
            self._send(200, json.dumps(doc, indent=2).encode("utf-8"), "application/json")
            return
        if path == "/admin/unlock":
            app.responder.unlock_vuln()
            self._send(200, b"ok\n", "text/plain; charset=utf-8")
            return
        if path == "/admin/release":
            ip = (query.get("ip") or [""])[0]
            if not ip:
                self._send(400, b"missing ip\n", "text/plain; charset=utf-8")
                return
            done = app.responder.release(ip)
            self._send(200, ((', '.join(done) or "nothing to release") + "\n").encode("utf-8"), "text/plain; charset=utf-8")
            return
        if path == "/admin/lockdown":
            app.responder.state.vuln_locked = True
            self._send(200, b"locked\n", "text/plain; charset=utf-8")
            return
        self._send(404, b"not found\n", "text/plain; charset=utf-8")

    def do_GET(self):  # noqa: N802
        self._handle()

    def do_POST(self):  # noqa: N802
        self._handle()

    def do_HEAD(self):  # noqa: N802
        self._handle()


class SiteServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr: tuple[str, int], app: AppState):
        self.app = app
        super().__init__(addr, Handler)


def make_server(cfg: dict, root_dir: str | Path) -> tuple[SiteServer, AppState]:
    app = AppState(cfg, Path(root_dir))
    host = cfg.get("bind_host", "0.0.0.0")
    port = int(cfg.get("port", 8080))
    srv = SiteServer((host, port), app)
    return srv, app
