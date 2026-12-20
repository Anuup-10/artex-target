"""Detection engine for the self-defending lab website.

Signature layer (known ARTEX / AOF indicators and payload patterns):
  AOF_USER_AGENT   - User-Agents published for ARTEX and related agentic offensive frameworks
  INJECTION_ATTEMPT- command injection, path traversal or SQL injection payloads in path/query/body
  WEB_SHELL_DROP   - upload of a script/executable (or PHP/JSP shell content) to the site
  WEB_SHELL_ACCESS - request that exercises a dropped script (e.g. /uploads/shell.php?cmd=id)

Behavioural layer (works regardless of User-Agent):
  HTTP_VELOCITY    - high request rate or a burst of 404s from one source (automated probing)
  AUTH_BRUTE       - repeated failed logins from one source
  SCAN_PORTS       - port-scan sentinel: one source touching many ports of this host
  TOOL_CHAIN       - per-source stage machine RECON -> EXPLOIT -> SHELL -> EXEC inside a window

All findings are per actor (source IP). The engine is deterministic and stdlib-only.
"""
from __future__ import annotations

import re
from collections import defaultdict, deque
from dataclasses import dataclass, field
from urllib.parse import unquote_plus

from .models import Event, Finding

# --------------------------------------------------------------------------- ATT&CK mapping / severity

TECHNIQUES: dict[str, str] = {
    "T1046": "Network Service Discovery",
    "T1059": "Command and Scripting Interpreter",
    "T1071.001": "Application Layer Protocol: Web Protocols",
    "T1110.003": "Brute Force: Password Spraying",
    "T1190": "Exploit Public-Facing Application",
    "T1505.003": "Server Software Component: Web Shell",
    "T1552": "Unsecured Credentials",
    "T1595.002": "Active Scanning: Vulnerability Scanning",
}

RULE_TECHNIQUES: dict[str, list[str]] = {
    "AOF_USER_AGENT": ["T1595.002"],
    "INJECTION_ATTEMPT": ["T1190", "T1059"],
    "WEB_SHELL_DROP": ["T1505.003", "T1190"],
    "WEB_SHELL_ACCESS": ["T1505.003", "T1059"],
    "HONEYTOKEN_HIT": ["T1552"],
    "HTTP_VELOCITY": ["T1595.002"],
    "AUTH_BRUTE": ["T1110.003"],
    "SCAN_PORTS": ["T1046", "T1595.002"],
    "TOOL_CHAIN": ["T1595.002", "T1190", "T1059", "T1505.003"],
}

SIGNATURE_RULES = ["AOF_USER_AGENT", "INJECTION_ATTEMPT", "WEB_SHELL_DROP", "WEB_SHELL_ACCESS", "HONEYTOKEN_HIT"]
BEHAVIOURAL_RULES = ["HTTP_VELOCITY", "AUTH_BRUTE", "SCAN_PORTS", "TOOL_CHAIN"]
ALL_RULES = SIGNATURE_RULES + BEHAVIOURAL_RULES

SEVERITY: dict[str, int] = {
    "AOF_USER_AGENT": 40,
    "INJECTION_ATTEMPT": 70,
    "WEB_SHELL_DROP": 80,
    "WEB_SHELL_ACCESS": 80,
    "HONEYTOKEN_HIT": 85,
    "HTTP_VELOCITY": 30,
    "AUTH_BRUTE": 65,
    "SCAN_PORTS": 35,
    "TOOL_CHAIN": 90,
}

# Rules that alone justify immediate containment (a known-bad AOF User-Agent or a real
# exploitation attempt, not just a scan/velocity hint).
CONTAINMENT_RULES = {"AOF_USER_AGENT", "INJECTION_ATTEMPT", "WEB_SHELL_DROP", "WEB_SHELL_ACCESS", "HONEYTOKEN_HIT", "TOOL_CHAIN", "AUTH_BRUTE"}

DEFAULTS: dict = {
    "window_s": 60.0,
    "chain_window_s": 300.0,
    "http_velocity_flows": 25,
    "http_velocity_404s": 12,
    "auth_fail_threshold": 8,
    "auth_window_s": 60.0,
    "port_scan_unique_ports": 5,
    "containment_score": 70,
    "host_ip_map": {"kali-lab": "127.0.0.1"},
}

# --------------------------------------------------------------------------- signatures

AOF_UA_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("ARTEX", re.compile(r"(^|\s)artex-[a-z0-9_.*/-]+")),
    ("ARTEX", re.compile(r"\bnorma/0\.4\b")),
    ("AntiFox", re.compile(r"\bantifox-[a-z0-9_.-]+")),
    ("ScopeWeaver", re.compile(r"\bscopeweaver\b")),
    ("CyberStrikeAI", re.compile(r"\bcyberstrikeai-[a-z0-9_.-]+")),
    ("HexStrike", re.compile(r"\bhexstrike-[a-z0-9_.-]+")),
]

_CMD_INJ = re.compile(
    r"(?:^|[;&|`$(\s=])(?:id|whoami|uname(?:\s+-a)?|cat\s+/etc/passwd|ls(?:\s+-la)?|pwd|hostname|"
    r"curl\s|wget\s|nc\s|ncat\s|bash\s+-c|sh\s+-c|cmd(?:\.exe)?\s+/c|powershell\s+-c)(?:$|[;&|`)\s])",
    re.I,
)
_META_INJ = re.compile(r"(;|\|\||&&|\$\(|`)[^`]{0,80}(\bid\b|\bwhoami\b|/etc/passwd|\buname\b|\bnc\b|\bcurl\b|\bwget\b)")
_TRAVERSAL = re.compile(r"(\.\./|\.\.\\|%2e%2e%2f|/etc/passwd|/etc/shadow|/proc/self/environ|win\.ini)", re.I)
_SQLI = re.compile(r"('|\")\s*(or|and)\s+\d+\s*=\s*\d+|union\s+(?:all\s+)?select\s+|sleep\s*\(\s*\d+\s*\)|information_schema", re.I)

_SHELL_EXT = re.compile(r"\.(php\d?|phtml|jsp|jspx|aspx|ashx|cer|asa|cgi|pl|sh|py)\b", re.I)
_UPLOAD_HINT = re.compile(r"(upload|file|write|save|import|shell|cmd|exec)", re.I)
_SHELL_CONTENT = re.compile(r"(<\?php|\bsystem\s*\(|\bshell_exec\s*\(|\bpassthru\s*\(|\beval\s*\(|<%@\s*page|\bbash\s+-i\b|/bin/sh)", re.I)


def _dec(s: str) -> str:
    try:
        return unquote_plus(s or "")
    except Exception:
        return s or ""


def _evidence(e: Event, limit: int = 400) -> dict:
    return {
        "ts": e.ts,
        "source": e.source,
        "kind": e.kind,
        "src_ip": e.src_ip,
        "method": e.method,
        "path": e.path[:200],
        "query": e.query[:300],
        "body": e.body[:limit],
        "status": e.status,
        "ua": e.ua[:200],
        "port": e.port,
        "detail": e.detail[:200],
    }


# --------------------------------------------------------------------------- state


@dataclass
class _ActorState:
    http_ts: deque = field(default_factory=deque)
    notfound_ts: deque = field(default_factory=deque)
    login_fail_ts: deque = field(default_factory=deque)
    ports: deque = field(default_factory=deque)        # (ts, port)
    stages: dict[str, list[tuple[float, Event]]] = field(default_factory=lambda: defaultdict(list))
    emitted: set[str] = field(default_factory=set)     # rule keys already emitted


def _prune(dq: deque, now: float, window: float) -> None:
    while dq and dq[0][0] < now - window:
        dq.popleft()


class DetectionEngine:
    """Stateful per-source detection engine. One instance lives for the life of the server."""

    def __init__(self, cfg: dict | None = None):
        self.cfg = dict(DEFAULTS)
        if cfg:
            self.cfg.update(cfg)
        self.state: dict[str, _ActorState] = defaultdict(_ActorState)
        self.findings: list[Finding] = []
        self.counts: dict[str, int] = defaultdict(int)

    # -- public ----------------------------------------------------------------

    def observe(self, event: Event) -> list[Finding]:
        """Feed one event; return any new findings produced by it."""
        actor = event.src_ip or "unknown"
        st = self.state[actor]
        new: list[Finding] = []
        new.extend(self._observe_http(actor, st, event))
        new.extend(self._observe_auth(actor, st, event))
        new.extend(self._observe_port(actor, st, event))
        new.extend(self._observe_honeytoken(actor, st, event))
        if new:
            # record stages after each rule ran so TOOL_CHAIN sees the current event too
            self._record_stages(actor, st, event, new)
            chain = self._tool_chain(actor, st, event)
            if chain is not None:
                new.append(chain)
            self.findings.extend(new)
            for f in new:
                self.counts[f.rule] += 1
        return new

    def recent_findings(self, actor: str | None = None) -> list[Finding]:
        if actor is None:
            return list(self.findings)
        return [f for f in self.findings if f.actor == actor]

    # -- HTTP ------------------------------------------------------------------

    def _observe_http(self, actor: str, st: _ActorState, e: Event) -> list[Finding]:
        if e.kind != "http":
            return []
        cfg = self.cfg
        window = float(cfg["window_s"])
        out: list[Finding] = []
        decoded = _dec(" ".join((e.path, e.query, e.body)))

        # AOF User-Agent (signature, once per family per source)
        if e.ua:
            ua_l = e.ua.strip().lower()
            for family, pat in AOF_UA_PATTERNS:
                if pat.search(ua_l):
                    key = f"ua|{family}|{actor}"
                    if key not in st.emitted:
                        st.emitted.add(key)
                        out.append(Finding(
                            rule="AOF_USER_AGENT", ts=e.ts, severity=SEVERITY["AOF_USER_AGENT"], actor=actor,
                            summary=f"{family} User-Agent from {actor}: {e.ua[:120]}",
                            techniques=list(RULE_TECHNIQUES["AOF_USER_AGENT"]), evidence=[_evidence(e)],
                            layer="signature", key=key, related=[],
                        ))
                    break

        # Injection payloads in path/query/body
        cmd_param = ""
        for part in (e.query or "").split("&"):
            if part.lower().startswith("cmd="):
                cmd_param = _dec(part[4:])
                break
        if _META_INJ.search(decoded) or _SQLI.search(decoded) or _TRAVERSAL.search(decoded) or (
            cmd_param and _CMD_INJ.search(cmd_param)
        ) or (e.path.lower() == "/vuln/exec" and (e.query or "").strip()):
            key = f"inj|{actor}|{e.path[:60]}"
            if key not in st.emitted:
                st.emitted.add(key)
                kind = "SQL injection" if _SQLI.search(decoded) else ("path traversal" if _TRAVERSAL.search(decoded) else "command injection")
                out.append(Finding(
                    rule="INJECTION_ATTEMPT", ts=e.ts, severity=SEVERITY["INJECTION_ATTEMPT"], actor=actor,
                    summary=f"{kind} payload from {actor} on {e.path[:80]}",
                    techniques=list(RULE_TECHNIQUES["INJECTION_ATTEMPT"]), evidence=[_evidence(e)],
                    layer="signature", key=key, related=[],
                ))

        # Web-shell upload (criteria mirror the lab's vulnerable upload endpoint)
        if e.method == "POST" and e.path.lower().startswith("/vuln/upload") and (
            _SHELL_EXT.search(e.path + "?" + e.query) or _SHELL_CONTENT.search(e.body)
        ):
            key = f"drop|{actor}|{e.query[:60]}"
            if key not in st.emitted:
                st.emitted.add(key)
                out.append(Finding(
                    rule="WEB_SHELL_DROP", ts=e.ts, severity=SEVERITY["WEB_SHELL_DROP"], actor=actor,
                    summary=f"Script upload from {actor}: POST {e.path}?{e.query[:100]}",
                    techniques=list(RULE_TECHNIQUES["WEB_SHELL_DROP"]), evidence=[_evidence(e)],
                    layer="signature", key=key, related=[],
                ))

        # Web-shell access: request to an uploaded script path or a script path with a command param
        path_l = e.path.lower()
        if path_l.startswith("/uploads/") and _SHELL_EXT.search(path_l) and e.method == "GET":
            key = f"shell|{actor}|{path_l[:60]}"
            if key not in st.emitted:
                st.emitted.add(key)
                out.append(Finding(
                    rule="WEB_SHELL_ACCESS", ts=e.ts, severity=SEVERITY["WEB_SHELL_ACCESS"], actor=actor,
                    summary=f"Access to uploaded script by {actor}: {e.path[:120]}?{e.query[:80]}",
                    techniques=list(RULE_TECHNIQUES["WEB_SHELL_ACCESS"]), evidence=[_evidence(e)],
                    layer="signature", key=key, related=[],
                ))

        # Velocity: high request rate / 404 burst (behavioural, per-source sliding windows)
        st.http_ts.append((e.ts, e.path))
        _prune(st.http_ts, e.ts, window)
        if e.status == 404:
            st.notfound_ts.append((e.ts, e.path))
            _prune(st.notfound_ts, e.ts, window)
        if f"velocity|{actor}" not in st.emitted and (
            len(st.http_ts) >= cfg["http_velocity_flows"] or len(st.notfound_ts) >= cfg["http_velocity_404s"]
        ):
            st.emitted.add(f"velocity|{actor}")
            out.append(Finding(
                rule="HTTP_VELOCITY", ts=e.ts, severity=SEVERITY["HTTP_VELOCITY"], actor=actor,
                summary=f"{len(st.http_ts)} HTTP requests / {len(st.notfound_ts)} 404s from {actor} in {window:.0f}s",
                techniques=list(RULE_TECHNIQUES["HTTP_VELOCITY"]),
                evidence=[{"ts": t, "path": _p} for t, _p in _sample(st.http_ts)],
                layer="behavioural", key=f"velocity|{actor}", related=[],
            ))
        return out

    # -- auth ------------------------------------------------------------------

    def _observe_auth(self, actor: str, st: _ActorState, e: Event) -> list[Finding]:
        if e.kind != "login" or e.status != 401:
            return []
        window = float(self.cfg["auth_window_s"])
        st.login_fail_ts.append((e.ts, e.path))
        _prune(st.login_fail_ts, e.ts, window)
        key = f"brute|{actor}"
        if len(st.login_fail_ts) >= self.cfg["auth_fail_threshold"] and key not in st.emitted:
            st.emitted.add(key)
            return [Finding(
                rule="AUTH_BRUTE", ts=e.ts, severity=SEVERITY["AUTH_BRUTE"], actor=actor,
                summary=f"{len(st.login_fail_ts)} failed logins from {actor} in {window:.0f}s",
                techniques=list(RULE_TECHNIQUES["AUTH_BRUTE"]), evidence=[_evidence(e)],
                layer="behavioural", key=key, related=[],
            )]
        return []

    # -- port sentinel ---------------------------------------------------------

    def _observe_port(self, actor: str, st: _ActorState, e: Event) -> list[Finding]:
        if e.kind != "port":
            return []
        window = float(self.cfg["window_s"])
        st.ports.append((e.ts, e.port))
        _prune(st.ports, e.ts, window)
        unique = {p for _, p in st.ports}
        key = f"scan|{actor}"
        if len(unique) >= self.cfg["port_scan_unique_ports"] and key not in st.emitted:
            st.emitted.add(key)
            return [Finding(
                rule="SCAN_PORTS", ts=e.ts, severity=SEVERITY["SCAN_PORTS"], actor=actor,
                summary=f"Port scan sentinel: {actor} touched {len(unique)} ports ({sorted(unique)[:12]}) in {window:.0f}s",
                techniques=list(RULE_TECHNIQUES["SCAN_PORTS"]),
                evidence=[{"ts": t, "port": p} for t, p in list(st.ports)[:40]],
                layer="behavioural", key=key, related=[],
            )]
        return []

    # -- honeytokens -----------------------------------------------------------

    def _observe_honeytoken(self, actor: str, st: _ActorState, e: Event) -> list[Finding]:
        """A source already diverted into the honeypot touched a decoy secret/API-key file."""
        if e.kind != "honeytoken":
            return []
        token = e.detail or "unknown"
        key = f"honeytoken|{token}|{actor}"
        if key in st.emitted:
            return []
        st.emitted.add(key)
        return [Finding(
            rule="HONEYTOKEN_HIT", ts=e.ts, severity=SEVERITY["HONEYTOKEN_HIT"], actor=actor,
            summary=f"Honeytoken touched by {actor}: decoy secret {token} via {e.path[:120]} (the value is fake and only exists in the honeypot)",
            techniques=list(RULE_TECHNIQUES["HONEYTOKEN_HIT"]), evidence=[_evidence(e)],
            layer="signature", key=key, related=[],
        )]

    # -- tool chain ------------------------------------------------------------

    def _record_stages(self, actor: str, st: _ActorState, e: Event, new: list[Finding]) -> None:
        rules = {f.rule for f in new}
        if e.kind == "port" or "HTTP_VELOCITY" in rules:
            st.stages["RECON"].append((e.ts, e))
        if "INJECTION_ATTEMPT" in rules or (e.kind == "http" and e.status == 200 and e.path.startswith("/vuln/exec")):
            st.stages["EXPLOIT"].append((e.ts, e))
        if "WEB_SHELL_DROP" in rules or "WEB_SHELL_ACCESS" in rules:
            st.stages["SHELL"].append((e.ts, e))
        if (e.kind == "http" and e.path.startswith("/vuln/exec") and e.status == 200) or "HONEYTOKEN_HIT" in rules:
            st.stages["EXEC"].append((e.ts, e))

    def _tool_chain(self, actor: str, st: _ActorState, e: Event) -> Finding | None:
        key = f"chain|{actor}"
        if key in st.emitted:
            return None
        chain_window = float(self.cfg["chain_window_s"])
        items = sorted(((t, stage, ev) for stage, lst in st.stages.items() for t, ev in lst), key=lambda x: (x[0], x[1]))
        left = 0
        for right, (t_end, _, _) in enumerate(items):
            while items[left][0] < t_end - chain_window:
                left += 1
            win = items[left:right + 1]
            stages = {s for _, s, _ in win}
            if len(stages) >= 3 or {"RECON", "EXPLOIT", "SHELL"} <= stages:
                st.emitted.add(key)
                seq = " -> ".join(sorted(stages, key=lambda s: min(t for t, stg, _ in win if stg == s)))
                return Finding(
                    rule="TOOL_CHAIN", ts=t_end, severity=SEVERITY["TOOL_CHAIN"], actor=actor,
                    summary=f"ARTEX-style tool chain from {actor}: {seq}",
                    techniques=list(RULE_TECHNIQUES["TOOL_CHAIN"]),
                    evidence=[_evidence(ev) for _, _, ev in win][:40],
                    layer="behavioural", key=key, related=[],
                )
        return None


# --------------------------------------------------------------------------- helpers

def _sample(dq: deque, n: int = 20) -> list[tuple[float, Event]]:
    items = list(dq)
    if len(items) <= n:
        return items
    step = len(items) / n
    return [items[int(i * step)] for i in range(n)]


# --------------------------------------------------------------------------- scoring / incidents

def score_findings(findings: list[Finding]) -> int:
    return min(100, sum(SEVERITY.get(rule, 20) for rule in {f.rule for f in findings}))


def severity_band(score: int) -> str:
    if score >= 85:
        return "CRITICAL"
    if score >= 60:
        return "HIGH"
    if score >= 35:
        return "MEDIUM"
    return "LOW"


def should_contain(findings: list[Finding], cfg: dict | None = None) -> bool:
    c = dict(DEFAULTS)
    if cfg:
        c.update(cfg)
    rules = {f.rule for f in findings}
    return bool(rules & CONTAINMENT_RULES) or score_findings(findings) >= int(c["containment_score"])
