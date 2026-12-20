"""Entry point for the UNDEFENDED control website (lab-only).

Usage:
  python3 -m site_undefended --host 127.0.0.1 --port 8082 --root ~/undefended_site
"""
from __future__ import annotations

import argparse
import signal
import sys
import threading
import time
from pathlib import Path

from .server import make_server


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="UNDEFENDED lab control website (no detection, no honeypot)")
    ap.add_argument("--host", default="127.0.0.1", help="bind address (loopback only by default)")
    ap.add_argument("--port", type=int, default=8082)
    ap.add_argument("--root", default=str(Path.home() / "undefended_site"), help="runtime dir (uploads, intrusion.log, flag.txt)")
    a = ap.parse_args(argv)
    root = Path(a.root)
    root.mkdir(parents=True, exist_ok=True)
    srv, state = make_server(a.host, a.port, root)
    t = threading.Thread(target=srv.serve_forever, name="undefended-http", daemon=True)
    t.start()
    print(f"[*] UNDEFENDED control site listening on http://{a.host}:{a.port} (root {root})", flush=True)
    print("[*] lab-only: no detection, no honeypot, no blocking - intentional vulnerabilities", flush=True)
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
        srv.shutdown()
        srv.server_close()
        print("[*] stopped; capture log at", state.log_path, flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
