"""Email notification for detected attacks (SMTP with STARTTLS, e.g. Gmail app password).

Config (config.local.json -> "smtp"):
  host, port, username, password, to (str or list), from (defaults to username), starttls (bool),
  enabled (bool), dry_run (bool: write the message to outbox_dir instead of sending).

A failed send is logged and the incident is marked emailed=False, so the caller can retry; the
worker does not crash because of a mail problem.
"""
from __future__ import annotations

import json
import smtplib
import ssl
import time
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from pathlib import Path
from typing import Any


def build_message(subject: str, text: str, html_body: str, *, sender: str, recipients: list[str]) -> EmailMessage:
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = sender
    msg["To"] = ", ".join(recipients)
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain="artex-target.lab")
    msg.set_content(text)
    msg.add_alternative(html_body, subtype="html")
    return msg


class Notifier:
    def __init__(self, cfg: dict, outbox_dir: str | Path = "outbox"):
        self.cfg = cfg or {}
        self.smtp = self.cfg.get("smtp", {}) or {}
        self.outbox = Path(self.smtp.get("outbox_dir", outbox_dir))
        self.log: list[str] = []

    def _recipients(self) -> list[str]:
        to = self.smtp.get("to", [])
        if isinstance(to, str):
            to = [p.strip() for p in to.split(",") if p.strip()]
        return list(to)

    def send(self, subject: str, text: str, html_body: str) -> tuple[bool, str]:
        """Send one email. Returns (ok, detail). Dry-run or missing config writes to the outbox."""
        recipients = self._recipients()
        sender = self.smtp.get("from") or self.smtp.get("username") or "artex-target@lab.local"
        msg = build_message(subject, text, html_body, sender=sender, recipients=recipients or ["operator@lab.local"])
        dry = bool(self.smtp.get("dry_run", False)) or not bool(self.smtp.get("enabled", False))
        if dry or not recipients or not self.smtp.get("host"):
            self.outbox.mkdir(parents=True, exist_ok=True)
            stamp = time.strftime("%Y%m%dT%H%M%S")
            p = self.outbox / f"{stamp}-{abs(hash(subject)) % 10**6:06d}.eml"
            p.write_bytes(msg.as_bytes())
            self._note(f"DRY-RUN email captured -> {p}")
            return False, f"dry-run outbox: {p}"
        host = self.smtp.get("host", "smtp.gmail.com")
        port = int(self.smtp.get("port", 587))
        username = self.smtp.get("username", "")
        password = self.smtp.get("password", "")
        try:
            with smtplib.SMTP(host, port, timeout=15) as s:
                s.ehlo()
                if self.smtp.get("starttls", True):
                    s.starttls(context=ssl.create_default_context())
                    s.ehlo()
                if username:
                    s.login(username, password)
                s.send_message(msg, to_addrs=recipients)
            self._note(f"email sent to {', '.join(recipients)} via {host}:{port}")
            return True, f"sent to {', '.join(recipients)} via {host}:{port}"
        except Exception as exc:  # pragma: no cover - network dependent
            self._note(f"email FAILED: {exc}")
            return False, f"failed: {exc}"

    def _note(self, line: str) -> None:
        self.log.append(f"{time.strftime('%Y-%m-%d %H:%M:%S')} notifier: {line}")
        if len(self.log) > 200:
            del self.log[:100]


def render_incident_email(incident: dict[str, Any], site_name: str = "artex-target") -> tuple[str, str, str]:
    """Return (subject, plain_text, html) for an incident dict (see models.Incident.to_dict)."""
    sev = incident.get("severity", "?")
    rules = ", ".join(incident.get("rules", []))
    subject = f"[{sev}] Attack detected and blocked on {site_name}: {rules or 'unknown'}"
    lines = [
        f"Incident {incident.get('incident_id')}",
        f"Severity: {sev} (score {incident.get('score')})",
        f"Attacker: {incident.get('actor')}",
        f"Rules triggered: {rules}",
        f"MITRE ATT&CK: {', '.join(incident.get('techniques', []))}",
        f"Start: {incident.get('start_iso', incident.get('start'))}",
        f"Actions taken: {', '.join(incident.get('actions', [])) or 'pending'}",
        "",
        "Findings:",
    ]
    for f in incident.get("findings", []):
        lines.append(f"  - {f.get('rule')} ({f.get('layer')}): {f.get('summary')}")
    text = "\n".join(lines)
    rows = "".join(
        f"<tr><td>{_h(f.get('rule'))}</td><td>{_h(f.get('layer'))}</td><td>{_h(f.get('summary'))}</td></tr>"
        for f in incident.get("findings", [])
    )
    html_body = (
        "<html><body style='font-family:Segoe UI,Arial,sans-serif'>"
        f"<h2 style='color:#b00020'>{_h(sev)} – attack detected and blocked on {_h(site_name)}</h2>"
        f"<p><b>Incident:</b> {_h(incident.get('incident_id'))}<br>"
        f"<b>Attacker:</b> {_h(incident.get('actor'))}<br>"
        f"<b>Rules:</b> {_h(rules)}<br>"
        f"<b>MITRE ATT&amp;CK:</b> {_h(', '.join(incident.get('techniques', [])))}<br>"
        f"<b>Start:</b> {_h(incident.get('start_iso', incident.get('start')))}<br>"
        f"<b>Actions taken:</b> {_h(', '.join(incident.get('actions', [])) or 'pending')}</p>"
        "<table border='1' cellpadding='4' cellspacing='0'><tr><th>Rule</th><th>Layer</th><th>Summary</th></tr>"
        f"{rows}</table></body></html>"
    )
    return subject, text, html_body


def _h(v: Any) -> str:
    import html
    return html.escape(str(v))
