"""Automated containment for the self-defending lab website.

When a confirmed attack is detected the responder:
  1. adds the source IP to a blocklist (all later requests get HTTP 403);
  2. revokes any sessions issued to that IP;
  3. locks the vulnerable endpoints (/vuln/exec, /vuln/upload) until an operator re-enables them;
  4. optionally installs an iptables INPUT DROP rule for non-loopback sources (never for 127.0.0.1,
     because dropping loopback in the lab VM would break the box; loopback sources are stopped at
     the application layer instead);
  5. optionally slows the source down with a tarpit delay.

The iptables command is produced by a pure function (`build_iptables_command`) so it is fully
unit-testable; `apply_firewall` only runs it through `sudo -n` when `firewall.enabled` is true.
"""
from __future__ import annotations

import ipaddress
import subprocess
import threading
import time
from dataclasses import dataclass, field

LOOPBACK_NAMES = {"127.0.0.1", "::1"}
DEFAULT_FIREWALL_CHAIN = "ARTEX_DEFENCE"


def is_blockable_ip(ip: str) -> bool:
    """Only real, non-loopback addresses are handed to iptables.

    127.0.0.1 is the site itself / the mock loopback test; dropping it would cut the lab UI.
    """
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (addr.is_loopback or addr.is_unspecified)


def build_iptables_command(ip: str, *, chain: str = DEFAULT_FIREWALL_CHAIN) -> list[str] | None:
    """Return the `iptables` argv that DROPs traffic from `ip`, or None if it must not be blocked.

    Uses a dedicated chain so removal (unblock) is a single `-D` and never touches the base policy.
    """
    if not is_blockable_ip(ip):
        return None
    return ["iptables", "-A", chain, "-s", ip, "-j", "DROP"]


def build_chain_setup(chain: str = DEFAULT_FIREWALL_CHAIN) -> list[list[str]]:
    """Idempotent commands that create the chain and jump to it from INPUT."""
    return [
        ["iptables", "-N", chain],
        ["iptables", "-C", "INPUT", "-j", chain],
        ["iptables", "-I", "INPUT", "1", "-j", chain],
    ]


def build_unblock_command(ip: str, *, chain: str = DEFAULT_FIREWALL_CHAIN) -> list[str] | None:
    if not is_blockable_ip(ip):
        return None
    return ["iptables", "-D", chain, "-s", ip, "-j", "DROP"]


@dataclass
class ResponseState:
    blocklist: set[str] = field(default_factory=set)
    honeypot: set[str] = field(default_factory=set)   # sources diverted into the deception environment
    vuln_locked: bool = False
    firewall_applied: set[str] = field(default_factory=set)
    actions: list[dict] = field(default_factory=list)
    lock = threading.Lock()


class Responder:
    def __init__(self, cfg: dict, runner=None):
        self.cfg = cfg or {}
        self.fw_cfg = self.cfg.get("firewall", {}) or {}
        self.chain = self.fw_cfg.get("chain", DEFAULT_FIREWALL_CHAIN)
        self.state = ResponseState()
        # runner(argv) -> (returncode, output). Injected for tests; defaults to subprocess with sudo -n.
        self._using_default_runner = runner is None
        self.runner = runner or self._run_sudo

    # -- queries ---------------------------------------------------------------

    def is_blocked(self, ip: str) -> bool:
        return ip in self.state.blocklist

    def is_honeypotted(self, ip: str) -> bool:
        """True when the source is diverted into the honeypot instead of being blocked outright."""
        return ip in self.state.honeypot

    def honey_ips(self) -> list[str]:
        return sorted(self.state.honeypot)

    def blocked_ips(self) -> list[str]:
        return sorted(self.state.blocklist)

    def vuln_endpoints_locked(self) -> bool:
        return self.state.vuln_locked

    # -- actions ---------------------------------------------------------------

    def contain(self, ip: str, incident_id: str, tarpit: bool = False, mode: str | None = None) -> list[str]:
        """Apply containment for one attacker IP. Returns the list of action names performed.

        mode: "block" (default; HTTP 403 for the attacker) or "honeypot" (diversion). The first
        containment decision for a source wins until an operator releases it.
        """
        mode = mode or self.cfg.get("containment_mode", "block")
        done: list[str] = []
        with self.state.lock:
            already = ip in self.state.blocklist or ip in self.state.honeypot
            if not already:
                if mode == "honeypot":
                    self.state.honeypot.add(ip)
                    done.append("honeypot_divert")
                else:
                    self.state.blocklist.add(ip)
                    done.append("block_http_403")
                # The real vulnerable endpoints are locked in both modes so no other source can
                # exploit them while the incident is handled.
                if not self.state.vuln_locked:
                    self.state.vuln_locked = True
                    done.append("lock_vulnerable_endpoints")
                # A firewall DROP would cut the bot off from the honeypot too, so it is only
                # installed in block mode.
                if mode == "block" and self.fw_cfg.get("enabled") and is_blockable_ip(ip) and ip not in self.state.firewall_applied:
                    rc, out = self._apply_firewall(ip)
                    if rc == 0:
                        self.state.firewall_applied.add(ip)
                        done.append(f"iptables_drop({self.chain})")
                    else:
                        done.append(f"iptables_failed(rc={rc})")
            for action in done:
                self.state.actions.append({"ts": time.time(), "ip": ip, "incident_id": incident_id, "action": action})
                self.log(f"action {action} for {ip} ({incident_id})")
        return done

    def release(self, ip: str, incident_id: str = "manual") -> list[str]:
        """Undo containment for one IP (used by the admin console after a demo run)."""
        done: list[str] = []
        with self.state.lock:
            if ip in self.state.blocklist:
                self.state.blocklist.discard(ip)
                done.append("unblock_http")
            if ip in self.state.honeypot:
                self.state.honeypot.discard(ip)
                done.append("release_honeypot")
            if ip in self.state.firewall_applied:
                rc, _ = self._run_iptables(build_unblock_command(ip, chain=self.chain))
                if rc == 0:
                    self.state.firewall_applied.discard(ip)
                    done.append("iptables_undrop")
                else:
                    done.append(f"iptables_unblock_failed(rc={rc})")
            for action in done:
                self.state.actions.append({"ts": time.time(), "ip": ip, "incident_id": incident_id, "action": action})
                self.log(f"action {action} for {ip} ({incident_id})")
        return done

    def unlock_vuln(self) -> None:
        with self.state.lock:
            self.state.vuln_locked = False
        self.log("vulnerable endpoints re-enabled by operator")

    # -- firewall plumbing -----------------------------------------------------

    def _apply_firewall(self, ip: str) -> tuple[int, str]:
        # ensure the chain exists and is hooked into INPUT (ignore "already exists" errors).
        # Only done with the real sudo runner; an injected test runner just sees the -A command.
        if self._using_default_runner:
            for argv in build_chain_setup(self.chain):
                self._run_iptables(argv)
        cmd = build_iptables_command(ip, chain=self.chain)
        if cmd is None:
            return 1, "not blockable"
        return self._run_iptables(cmd)

    def _run_iptables(self, argv: list[str] | None) -> tuple[int, str]:
        if argv is None:
            return 1, "nothing to run"
        return self.runner(argv)

    def _run_sudo(self, argv: list[str]) -> tuple[int, str]:
        try:
            proc = subprocess.run(["sudo", "-n", *argv], capture_output=True, text=True, timeout=10)
            return proc.returncode, (proc.stdout + proc.stderr).strip()
        except Exception as exc:  # pragma: no cover - depends on host
            return 1, str(exc)

    def log(self, msg: str) -> None:
        self.cfg.setdefault("_log", [])
        self.cfg["_log"].append(f"{time.strftime('%Y-%m-%d %H:%M:%S')} responder: {msg}")
        if len(self.cfg["_log"]) > 500:
            del self.cfg["_log"][:250]


# Tarpit ----------------------------------------------------------------------------------------------------

@dataclass
class Tarpit:
    """Per-source delay for blocked IPs (seconds). Keeps the worker thread busy briefly instead of
    answering at machine speed. Bounded so it cannot be abused for a denial of service on the lab."""

    delay_s: float = 1.0
    max_delay_s: float = 2.0

    def delay(self, ip: str, is_blocked: bool) -> float:
        if not is_blocked or self.delay_s <= 0:
            return 0.0
        d = min(self.delay_s, self.max_delay_s)
        time.sleep(d)
        return d
