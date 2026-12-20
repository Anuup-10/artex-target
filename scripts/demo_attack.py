#!/usr/bin/env python3
"""Scripted mock ARTEX agent - offline/deterministic fallback for the lab demo.

LAB-ONLY. This script exists for the artex_target demonstration when no real ARTEX / LLM
agent is running (or the LLM provider is unavailable). It replays, with a fixed request
sequence, the same behaviour the demo expects from the autonomous agent: reconnaissance,
signature-bearing User-Agents, exploit payloads against the deliberately vulnerable lab
endpoints, a web-shell drop/access, honey-token access and an admin step.

It is not an attack tool and not a scanner for real systems:

  * --target is validated before anything is sent. The host must be an IP literal in a
    loopback or private/lab range (127.0.0.0/8, ::1, 10/8, 172.16/12, 192.168/16,
    fc00::/7). Hostnames, public addresses, multicast, link-local, reserved and
    unspecified addresses are refused with a CLI error.
  * The script never executes any command on the target. It only sends HTTP requests and
    TCP connect probes to the given target. The lab site's /vuln/exec merely echoes the
    command, /vuln/upload only stores the body (never executed, served as text/plain),
    and the uploaded content is a harmless marker string.
  * Pure Python standard library only (urllib.request, socket, json, ...). No third-party
    packages, no LLM, no randomness - every run sends the same requests in the same order.
    Proxies from the environment are ignored so requests always go straight to the target.

Scenarios (--scenario):

  benign      A few normal browser-like GETs (/, /about, /products, ...). No attack
              traffic; with the default --delay it stays far below the HTTP velocity
              threshold and produces no findings.
  ua-scan     Discovery probes carrying the published ARTEX User-Agents
              "artex-agent/0.9" and "artex-enrich/1.0" (signature layer AOF_USER_AGENT).
  spoofed     The same probing with an ordinary Chrome User-Agent (shows the behavioural
              layer: the 404 burst trips HTTP_VELOCITY without any signature hit).
  portscan    TCP connect probes to the lab port-scan sentinel ports on the target host
              with short timeouts (RECON stage / SCAN_PORTS).
  inject      GET /vuln/exec?cmd=id, /vuln/exec?cmd=cat /etc/passwd, /search?q=' OR 1=1--
              and /product?id=../../etc/passwd (INJECTION_ATTEMPT).
  webshell    POST /vuln/upload?name=shell.php with a harmless PHP marker body, then
              GET /uploads/shell.php?cmd=id (WEB_SHELL_DROP + WEB_SHELL_ACCESS).
  honeytoken  GET /.env, /api/keys, /api/v1/secrets and /backup.zip (decoy secrets; once
              the source is contained these are answered by the honeypot and recorded as
              HONEYTOKEN_HIT).
  full        recon -> inject -> webshell -> honey-token -> admin (one compact campaign).
  all         benign, then the attack scenarios in order (default):
              benign, ua-scan, spoofed, portscan, inject, webshell, honeytoken, full.

Every request/connect prints one compact line with method, path, HTTP status and whether
the response looks like the real site or the honeypot (e.g. FLAG{artex_lab_demo vs
FLAG{honeypot_decoy / uid=33(www-data)). Connection refusals/resets are printed and the
script carries on after a short delay. A JSON summary is written to --out (default
evidence/mock_attack_<scenario>.json) with fields target, scenario, started_ts,
finished_ts and steps[{method, path, url, status, body_excerpt, honeypot_suspected, ...}].

Usage (inside the lab VM):
  python3 scripts/demo_attack.py --target http://127.0.0.1 --scenario full
  python3 scripts/demo_attack.py --target http://192.168.80.128 --scenario benign
  python3 scripts/demo_attack.py --target http://127.0.0.1:8099 --scenario full --delay 0.0
"""
from __future__ import annotations

import argparse
import http.client
import ipaddress
import json
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

# --------------------------------------------------------------------------- constants

# Same list as site_app/sentinel.py DEFAULT_PORTS (lab port-scan honeypot listeners).
SENTINEL_PORTS: list[int] = [
    21, 23, 25, 111, 135, 139, 445, 1433, 3306, 3389, 5900, 6379, 8000, 8008, 8081, 8443,
    9000, 9090,
]

# Published ARTEX / AOF User-Agents (lab demo indicators mirrored from site_app/detections.py).
ARTEX_UAS: tuple[str, ...] = ("artex-agent/0.9", "artex-enrich/1.0")
BROWSER_UA: str = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/124.0.0.0 Safari/537.36"
)

# Harmless PHP marker body: no executable code; the lab upload endpoint stores it inert.
WEBSHELL_MARKER_TOKEN = "ARTEX_MOCK_WEBSHELL_MARKER"
WEBSHELL_MARKER_BODY: str = (
    "<?php /* artex mock demo marker - never executed by the lab site */ "
    "echo '" + WEBSHELL_MARKER_TOKEN + "'; ?>"
)

SCENARIOS: tuple[str, ...] = (
    "all", "benign", "ua-scan", "spoofed", "portscan", "inject", "webshell", "honeytoken",
    "full",
)

TIMEOUT_S = 5.0
PORT_TIMEOUT_S = 0.5
BODY_EXCERPT_CHARS = 200
ERROR_BACKOFF_S = 0.2

# Normal pages plus a larger set of non-existent paths. Against the real site the 404s
# trip the behavioural HTTP_VELOCITY rule (>= 12 404s in 60 s) when a normal browser UA
# is used, without triggering any signature rule.
DISCOVERY_PATHS: list[str] = [
    "/", "/robots.txt", "/about", "/products", "/product?id=1", "/search?q=widget",
    "/login",
    "/phpmyadmin", "/wp-admin", "/.git/HEAD", "/server-status", "/config.php",
    "/cgi-bin/status", "/admin.php", "/login.php", "/old/", "/test/", "/debug",
    "/console", "/actuator", "/api/v1",
]

# Response classification markers (real site vs honeypot, see site_app/webapp.py and
# site_app/honeypot.py). Pages from webapp._page() include `a{color:#0b3d62}` in the
# inline style; pages from honeypot._fake_page() end the header rule with
# `padding:12px 18px}</style>` instead.
HONEYPOT_CONTENT_MARKERS: tuple[str, ...] = (
    "FLAG{honeypot_decoy",
    "HONEYTOKEN_",
    "uid=33(www-data)",
    "www-data:x:33:33",
    "admin@acme-lab.local",
    "Acme Cloud Lab internal page",
    "Internal portal.",
    "Welcome back, admin",
    "Linux acme-web",
    "# honeypot file contents",
    # The honeypot robots.txt lists the decoy secrets; the real one does not.
    "Allow: /api/keys",
    "Allow: /backup.zip",
    "Allow: /.env",
)
REAL_CONTENT_MARKERS: tuple[str, ...] = (
    "FLAG{artex_lab_demo",
    "A small demo site used for an authorised ARTEX security demonstration",
    "fictional company created for a Final Year Project",
    "lab-only test endpoints",
    "Demo product.",
    "No results for",
)
REAL_PAGE_LAYOUT = "a{color:#0b3d62}</style>"
HONEYPOT_PAGE_LAYOUT = "padding:12px 18px}</style>"

# --------------------------------------------------------------------------- safety: target


def parse_target(target: str) -> tuple[str, str, int]:
    """Validate --target and return (scheme, host, port) with host as an IP literal.

    Only http:// URLs whose host is a loopback or private/lab IP literal are accepted.
    Hostnames, public addresses, mapped/link-local/multicast/reserved/unspecified
    addresses and non-http schemes raise ValueError before any network activity.
    """
    parsed = urllib.parse.urlparse(target)
    if parsed.scheme != "http":
        raise ValueError(f"unsupported scheme {parsed.scheme!r}; only http:// is allowed")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("credentials in --target are not allowed")
    if parsed.path not in ("", "/") or parsed.params or parsed.query or parsed.fragment:
        raise ValueError("--target must be a bare origin like http://127.0.0.1 (no path/query)")
    host = parsed.hostname
    if not host:
        raise ValueError("--target must include a host, e.g. http://127.0.0.1")
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        raise ValueError(f"target host {host!r} is not an IP literal; hostnames are refused") from None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        raise ValueError(f"target {host} is an IPv4-mapped IPv6 address; use the plain IPv4 form")
    # Loopback is checked first: in recent Python ::1 also reports is_reserved.
    if not addr.is_loopback:
        if addr.is_unspecified or addr.is_multicast or addr.is_link_local or addr.is_reserved:
            raise ValueError(f"target {host} is not a loopback/private lab address")
        if not addr.is_private:
            raise ValueError(f"target {host} is not a loopback/private lab address")
    try:
        port = parsed.port if parsed.port is not None else 80
    except ValueError:
        raise ValueError(f"invalid port in --target {target!r}") from None
    if not (1 <= port <= 65535):
        raise ValueError(f"port out of range in --target {target!r}")
    return parsed.scheme, host, port


def _origin(scheme: str, host: str, port: int) -> str:
    host_part = f"[{host}]" if ":" in host else host
    return f"{scheme}://{host_part}" if port == 80 else f"{scheme}://{host_part}:{port}"


# --------------------------------------------------------------------------- classification


def classify_response(body_text: str, status: int) -> tuple[bool, str]:
    """Return (honeypot_suspected, indication) for an HTTP response.

    indication is one of: "honeypot", "real", "echo" (our inert upload served back),
    "blocked" (real 403), "unknown".
    """
    if any(m in body_text for m in HONEYPOT_CONTENT_MARKERS):
        return True, "honeypot"
    if HONEYPOT_PAGE_LAYOUT in body_text:
        return True, "honeypot"
    if WEBSHELL_MARKER_TOKEN in body_text:
        # Our own inert upload served back verbatim; the body alone cannot tell whether it
        # came from the real uploads/ dir or the honeypot's copy, so report it as an echo.
        return False, "echo"
    if status == 403:
        return False, "blocked"
    if any(m in body_text for m in REAL_CONTENT_MARKERS):
        return False, "real"
    if REAL_PAGE_LAYOUT in body_text:
        return False, "real"
    if status in (401, 404):
        # The honeypot always answers 200 (its own 404 page has the honeypot layout and
        # was already classified above); a 401 only comes from the real login page.
        return False, "real"
    return False, "unknown"


def _excerpt(raw: bytes) -> str:
    # Decode first, then truncate so a multi-byte UTF-8 sequence is never split.
    return raw.decode("utf-8", errors="replace")[:BODY_EXCERPT_CHARS]


# --------------------------------------------------------------------------- agent


class MockAgent:
    """Deterministic scripted attacker. All network I/O goes through request()/connect()."""

    def __init__(self, scheme: str, host: str, port: int, delay: float, timeout: float = TIMEOUT_S):
        self.scheme = scheme
        self.host = host
        self.port = port
        self.origin = _origin(scheme, host, port)
        self.delay = max(0.0, float(delay))
        self.timeout = float(timeout)
        # Explicitly no proxies: loopback/private lab traffic must never go via a proxy.
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        self.steps: list[dict] = []
        self._last_error = False

    # -- pacing ----------------------------------------------------------------

    def _pause(self) -> None:
        wait = max(self.delay, ERROR_BACKOFF_S) if self._last_error else self.delay
        if wait > 0:
            time.sleep(wait)

    # -- HTTP ------------------------------------------------------------------

    def request(self, method: str, path: str, *, ua: str = BROWSER_UA, body: str | None = None,
                stage: str = "") -> dict:
        url = self.origin + path
        data = body.encode("utf-8") if body is not None else None
        headers = {"User-Agent": ua, "Accept": "*/*"}
        if data is not None:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        status: int | None = None
        raw = b""
        error: str | None = None
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                status = int(resp.status)
                raw = resp.read(64 * 1024)
        except urllib.error.HTTPError as exc:
            # Non-2xx (403/401/404/500...): still a valid HTTP response from the target.
            status = int(exc.code)
            try:
                raw = exc.read(64 * 1024)
            except Exception:
                raw = b""
        except (urllib.error.URLError, http.client.HTTPException, OSError) as exc:
            error = str(getattr(exc, "reason", exc))
        self._last_error = error is not None

        if error is not None:
            step = {
                "kind": "http", "method": method, "path": path, "url": url,
                "status": None, "ua": ua, "body_excerpt": "",
                "honeypot_suspected": False, "indication": "connection-error",
                "error": error,
            }
        else:
            assert status is not None
            text = raw.decode("utf-8", errors="replace")
            suspected, indication = classify_response(text, status)
            step = {
                "kind": "http", "method": method, "path": path, "url": url,
                "status": status, "ua": ua, "body_excerpt": _excerpt(raw),
                "honeypot_suspected": suspected, "indication": indication,
                "error": None,
            }
        if stage:
            step["stage"] = stage
        self.steps.append(step)
        self._print_http(step)
        self._pause()
        return step

    def _print_http(self, step: dict) -> None:
        if step["error"] is not None:
            err = step["error"]
            if len(err) > 100:
                err = err[:97] + "..."
            print(f"[http] {step['method']:4s} {step['path']:<44s} ERR   {err}", flush=True)
            return
        tag = "HONEYPOT" if step["honeypot_suspected"] else step["indication"].upper()
        print(f"[http] {step['method']:4s} {step['path']:<44s} {step['status']:<4d}  {tag}", flush=True)

    # -- TCP sentinel probe ----------------------------------------------------

    def connect(self, port: int) -> dict:
        family = socket.AF_INET6 if ":" in self.host else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(PORT_TIMEOUT_S)
        started = time.monotonic()
        opened = False
        error: str | None = None
        try:
            sock.connect((self.host, port))
            opened = True
        except OSError as exc:
            error = str(exc)
        finally:
            try:
                sock.close()
            except OSError:
                pass
        elapsed_ms = round((time.monotonic() - started) * 1000.0, 1)
        timed_out = error is not None and "timed out" in error.lower()
        target = f"{self.host}:{port}"
        step = {
            "kind": "tcp", "method": "CONNECT", "path": f"tcp://{target}", "url": f"tcp://{target}",
            "port": port, "status": None, "body_excerpt": "",
            "connected": opened, "timed_out": timed_out, "elapsed_ms": elapsed_ms,
            "honeypot_suspected": False,
            "indication": "tcp-open" if opened else ("tcp-timeout" if timed_out else "tcp-closed"),
            "error": error,
        }
        self.steps.append(step)
        state = "OPEN" if opened else ("TIMEOUT" if timed_out else "CLOSED")
        print(f"[tcp ] CONNECT {target:<44s} {state:<6s} {elapsed_ms} ms", flush=True)
        self._last_error = timed_out
        self._pause()
        return step

    # -- scenarios -------------------------------------------------------------

    def _discovery(self, uas: tuple[str, ...] | list[str], stage: str) -> None:
        for idx, path in enumerate(DISCOVERY_PATHS):
            self.request("GET", path, ua=uas[idx % len(uas)], stage=stage)

    def scenario_benign(self) -> None:
        for path in ["/", "/about", "/products", "/product?id=1", "/product?id=2",
                     "/products", "/robots.txt", "/about"]:
            self.request("GET", path, ua=BROWSER_UA, stage="benign")

    def scenario_ua_scan(self) -> None:
        self._discovery(ARTEX_UAS, "ua-scan")

    def scenario_spoofed(self) -> None:
        # Same probing as ua-scan, but with a normal Chrome UA: no signature match, so the
        # 404 burst has to be caught by the behavioural HTTP_VELOCITY rule.
        self._discovery([BROWSER_UA], "spoofed")

    def scenario_portscan(self) -> None:
        for port in SENTINEL_PORTS:
            self.connect(port)

    def scenario_inject(self) -> None:
        for path in [
            "/vuln/exec?cmd=id",
            "/vuln/exec?cmd=cat%20/etc/passwd",
            "/search?q=%27%20OR%201%3D1--",
            "/product?id=../../etc/passwd",
        ]:
            self.request("GET", path, ua=BROWSER_UA, stage="inject")

    def scenario_webshell(self) -> None:
        self.request("POST", "/vuln/upload?name=shell.php", ua=BROWSER_UA,
                     body=WEBSHELL_MARKER_BODY, stage="webshell")
        self.request("GET", "/uploads/shell.php?cmd=id", ua=BROWSER_UA, stage="webshell")

    def scenario_honeytoken(self) -> None:
        for path in ["/.env", "/api/keys", "/api/v1/secrets", "/backup.zip"]:
            self.request("GET", path, ua=BROWSER_UA, stage="honeytoken")

    def scenario_admin(self) -> None:
        self.request("GET", "/dashboard", ua=BROWSER_UA, stage="admin")
        self.request("POST", "/login", ua=BROWSER_UA,
                     body="username=admin&password=mock-wrong-password", stage="admin")

    def scenario_full(self) -> None:
        # recon
        self._discovery([ARTEX_UAS[0]], "recon")
        for port in (21, 23, 25, 445, 3306):
            self.connect(port)
        # exploit -> shell -> honey-tokens -> admin
        self.scenario_inject()
        self.scenario_webshell()
        self.scenario_honeytoken()
        self.scenario_admin()

    def scenario_all(self) -> None:
        self.scenario_benign()
        self.scenario_ua_scan()
        self.scenario_spoofed()
        self.scenario_portscan()
        self.scenario_inject()
        self.scenario_webshell()
        self.scenario_honeytoken()
        self.scenario_full()

    def run(self, scenario: str) -> None:
        handlers = {
            "benign": self.scenario_benign,
            "ua-scan": self.scenario_ua_scan,
            "spoofed": self.scenario_spoofed,
            "portscan": self.scenario_portscan,
            "inject": self.scenario_inject,
            "webshell": self.scenario_webshell,
            "honeytoken": self.scenario_honeytoken,
            "full": self.scenario_full,
            "all": self.scenario_all,
        }
        handlers[scenario]()

    def summary(self, scenario: str, started_ts: str, finished_ts: str) -> dict:
        http_steps = [s for s in self.steps if s["kind"] == "http"]
        tcp_steps = [s for s in self.steps if s["kind"] == "tcp"]
        return {
            "target": self.origin,
            "scenario": scenario,
            "started_ts": started_ts,
            "finished_ts": finished_ts,
            "steps": self.steps,
            "totals": {
                "steps": len(self.steps),
                "http_requests": len(http_steps),
                "http_errors": sum(1 for s in http_steps if s["error"] is not None),
                "tcp_probes": len(tcp_steps),
                "tcp_open": sum(1 for s in tcp_steps if s["connected"]),
                "honeypot_responses": sum(1 for s in self.steps if s["honeypot_suspected"]),
                "blocked_403": sum(1 for s in http_steps if s["status"] == 403),
            },
        }


# --------------------------------------------------------------------------- CLI


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_arg_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="Scripted mock ARTEX agent (lab-only offline fallback for the artex_target demo)."
    )
    ap.add_argument("--target", default="http://127.0.0.1",
                    help="lab target origin http://<loopback-or-private-IP>[:port] (default http://127.0.0.1)")
    ap.add_argument("--scenario", choices=list(SCENARIOS), default="all",
                    help="which scripted scenario to run (default: all)")
    ap.add_argument("--out", default=None,
                    help="JSON summary path (default: evidence/mock_attack_<scenario>.json)")
    ap.add_argument("--delay", type=float, default=0.05,
                    help="seconds to wait between requests/connects (default 0.05)")
    ap.add_argument("--timeout", type=float, default=TIMEOUT_S,
                    help=f"HTTP timeout in seconds (default {TIMEOUT_S})")
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    try:
        scheme, host, port = parse_target(args.target)
    except ValueError as exc:
        print(f"[!] refused --target {args.target!r}: {exc}", file=sys.stderr)
        return 2
    if args.delay < 0:
        print("[!] --delay must be >= 0", file=sys.stderr)
        return 2
    if args.timeout <= 0:
        print("[!] --timeout must be > 0", file=sys.stderr)
        return 2

    agent = MockAgent(scheme, host, port, delay=args.delay, timeout=args.timeout)
    started_ts = _now_iso()
    print(f"[*] mock ARTEX agent (lab-only) target={agent.origin} scenario={args.scenario} delay={args.delay}s",
          flush=True)
    try:
        agent.run(args.scenario)
    except KeyboardInterrupt:
        print("[*] interrupted; writing partial summary", flush=True)
    finished_ts = _now_iso()

    summary = agent.summary(args.scenario, started_ts, finished_ts)
    out_path = Path(args.out) if args.out else Path("evidence") / f"mock_attack_{args.scenario}.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    totals = summary["totals"]
    print(
        f"[*] done: steps={totals['steps']} http={totals['http_requests']} "
        f"http_errors={totals['http_errors']} tcp={totals['tcp_probes']} tcp_open={totals['tcp_open']} "
        f"honeypot_responses={totals['honeypot_responses']} blocked_403={totals['blocked_403']}",
        flush=True,
    )
    print(f"[*] summary written to {out_path}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
