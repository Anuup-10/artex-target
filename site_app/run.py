"""Entry point: run the self-defending lab site + port-scan sentinel.

Usage:
  python3 -m site_app.run --config config.local.json
  python3 -m site_app.run --config config.local.json --port 80 --bind 0.0.0.0
"""
from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import threading
import time
from pathlib import Path

from .models import Event
from .sentinel import DEFAULT_PORTS, PortSentinel
from .webapp import make_server


def load_cfg(path: str | Path) -> dict:
    p = Path(path)
    if not p.is_file():
        p = Path(__file__).resolve().parents[1] / "config.example.json"
    return json.loads(p.read_text(encoding="utf-8"))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Self-defending lab website (ARTEX demo target)")
    ap.add_argument("--config", default=str(Path(__file__).resolve().parents[1] / "config.local.json"))
    ap.add_argument("--port", type=int, default=None, help="override site port")
    ap.add_argument("--bind", default=None, help="override bind address")
    ap.add_argument("--no-sentinel", action="store_true", help="do not open port-scan sentinel listeners")
    ap.add_argument("--root", default=str(Path(__file__).resolve().parents[1]), help="runtime dir (uploads/outbox/reports/logs)")
    a = ap.parse_args(argv)
    cfg = load_cfg(a.config)
    # Admin token: config value, else environment ARTEX_ADMIN_TOKEN. When set, every /admin call
    # must present it (X-Admin-Token header or ?token=), so a bot on the same VM cannot call
    # /admin/release to escape the honeypot.
    if not cfg.get("admin_token"):
        cfg["admin_token"] = os.environ.get("ARTEX_ADMIN_TOKEN", "")
    if a.port is not None:
        cfg["port"] = a.port
    if a.bind is not None:
        cfg["bind_host"] = a.bind
    root = Path(a.root)
    root.mkdir(parents=True, exist_ok=True)

    srv, app = make_server(cfg, root)
    site_thread = threading.Thread(target=srv.serve_forever, name="site-http", daemon=True)
    site_thread.start()
    host, port = srv.server_address[0], srv.server_address[1]
    print(f"[*] site listening on http://{host}:{port} (config {a.config})", flush=True)
    print(f"[*] firewall: {'enabled' if cfg.get('firewall', {}).get('enabled') else 'disabled (app-layer block only)'}", flush=True)
    print(f"[*] containment mode: {cfg.get('containment_mode', 'block')}", flush=True)
    if cfg.get("admin_token"):
        print("[*] admin console requires the admin_token (X-Admin-Token header or ?token=)", flush=True)
    else:
        print("[*] WARNING: admin_token is empty - /admin is open to any loopback request; set admin_token for live runs", flush=True)

    sentinel = None
    ports = cfg.get("sentinel_ports") or DEFAULT_PORTS
    if not a.no_sentinel and cfg.get("sentinel_enabled", True):
        def on_connect(ts: float, ip: str, p: int) -> None:
            # loopback probes count too (ARTEX may run on the same VM and scan 127.0.0.1);
            # nothing on the VM itself connects to these honeypot ports.
            app.observe_event(Event(ts=ts, source="port", src_ip=ip, kind="port", port=p, detail=f"connect to sentinel port {p}"))
        sentinel = PortSentinel([int(p) for p in ports], on_connect, host="0.0.0.0")
        sentinel.start()
        print(f"[*] sentinel listening on {len(sentinel.listening)} ports: {sentinel.listening}", flush=True)
        if sentinel.skipped:
            print(f"[*] sentinel ports already in use, skipped: {sentinel.skipped}", flush=True)

    # persist the incident report every few seconds as well (so partial runs are on disk)
    stop = threading.Event()

    def _stop(*_):
        stop.set()

    try:
        signal.signal(signal.SIGINT, _stop)
        signal.signal(signal.SIGTERM, _stop)
    except (ValueError, OSError):
        pass

    try:
        while not stop.is_set():
            time.sleep(0.5)
    finally:
        if sentinel:
            sentinel.stop()
        srv.shutdown()
        srv.server_close()
        app.flush_reports()
        print("[*] stopped; reports written to", app.reports, flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
