"""TCP port-scan honeypot listeners.

A real ARTEX agent starts with reconnaissance (nmap / port scans). The site therefore opens a
handful of extra TCP ports that do nothing but record who connected. A source that touches
`port_scan_unique_ports` sentinel ports inside the velocity window raises SCAN_PORTS, which is
the RECON stage of the TOOL_CHAIN state machine.

Each listener accepts, records the peer IP + port, closes immediately (sends nothing), and never
speaks any application protocol, so it cannot be confused with a real service.
"""
from __future__ import annotations

import socket
import threading
import time
from typing import Callable

# Ports that are normally free on the Kali lab VM (22 = sshd and 5432 = PostgreSQL are deliberately
# NOT used: binding them would break SSH or ARTEX's database). 80/8080 are avoided for the same reason.
DEFAULT_PORTS = [21, 23, 25, 111, 135, 139, 445, 1433, 3306, 3389, 5900, 6379, 8000, 8008, 8081, 8443, 9000, 9090]


class PortSentinel:
    def __init__(self, ports: list[int], on_connect: Callable[[float, str, int], None], host: str = "0.0.0.0"):
        self.ports = list(dict.fromkeys(ports))
        self.on_connect = on_connect
        self.host = host
        self._socks: list[socket.socket] = []
        self._threads: list[threading.Thread] = []
        self._stop = threading.Event()
        self.listening: list[int] = []
        self.skipped: list[int] = []

    def start(self) -> None:
        for port in self.ports:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                s.bind((self.host, port))
                s.listen(8)
                s.settimeout(0.5)
            except OSError:
                s.close()
                self.skipped.append(port)
                continue
            self._socks.append(s)
            self.listening.append(port)
            t = threading.Thread(target=self._accept_loop, args=(s, port), daemon=True)
            t.start()
            self._threads.append(t)

    def _accept_loop(self, sock: socket.socket, port: int) -> None:
        while not self._stop.is_set():
            try:
                conn, addr = sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                self.on_connect(time.time(), addr[0], port)
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

    def stop(self) -> None:
        self._stop.set()
        for s in self._socks:
            try:
                s.close()
            except OSError:
                pass
        self._socks.clear()
