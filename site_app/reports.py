"""Report writers: incident JSON + self-contained HTML + SHA-256 manifest."""
from __future__ import annotations

import html
import json
from pathlib import Path

LIMITATIONS = [
    "Results come from a controlled lab demonstration with a deliberately vulnerable test site, not from a production network or a commercial EDR/WAF benchmark.",
    "The vulnerable endpoints echo commands and store uploads; uploaded files are never executed by the server.",
    "Email and firewall containment are lab-configured; the iptables rule is skipped for loopback sources.",
]


def write_reports(out_dir: str | Path, incidents: list[dict], findings: list[dict], meta: dict | None = None) -> dict:
    from hashlib import sha256
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    meta = meta or {}
    (out / "incidents.json").write_text(json.dumps(incidents, indent=2), encoding="utf-8")
    (out / "findings.json").write_text(json.dumps(findings, indent=2), encoding="utf-8")
    (out / "report.html").write_text(_render(incidents, findings, meta), encoding="utf-8")
    artifacts = []
    for name in ("incidents.json", "findings.json", "report.html"):
        p = out / name
        artifacts.append({"file": name, "bytes": p.stat().st_size, "sha256": sha256(p.read_bytes()).hexdigest()})
    manifest = {"artifacts": artifacts, "meta": meta, "limitations": LIMITATIONS}
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest


def _render(incidents: list[dict], findings: list[dict], meta: dict) -> str:
    e = html.escape
    parts = [
        "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><title>artex_target incident report</title>"
        "<style>body{font-family:Segoe UI,Arial,sans-serif;margin:24px;color:#1b1f24}table{border-collapse:collapse;width:100%;margin:12px 0;font-size:13px}"
        "th,td{border:1px solid #c9d1d9;padding:6px 8px;text-align:left;vertical-align:top}th{background:#e8eef5}.crit{background:#ffd7d5}.high{background:#ffe9c7}</style></head><body>",
        "<h1>artex_target – self-defending lab website report</h1>",
        f"<p>Findings: {len(findings)} &middot; Incidents: {len(incidents)} &middot; Meta: {e(json.dumps(meta))}</p>",
        "<h2>Incidents</h2>",
    ]
    for inc in incidents:
        cls = "crit" if inc.get("severity") == "CRITICAL" else "high" if inc.get("severity") == "HIGH" else ""
        parts.append(f"<h3 class='{cls}' style='padding:6px'>{e(inc.get('incident_id', ''))} – {e(inc.get('actor', ''))} ({e(inc.get('severity', ''))} {inc.get('score', '')})</h3>")
        parts.append(f"<p>Rules: {e(', '.join(inc.get('rules', [])))}<br>Actions: {e(', '.join(inc.get('actions', [])))}<br>Emailed: {inc.get('emailed')}</p>")
        parts.append("<table><tr><th>Time</th><th>Rule</th><th>Layer</th><th>Severity</th><th>Summary</th></tr>")
        for f in inc.get("findings", []):
            parts.append(f"<tr><td>{e(str(f.get('ts', '')))}</td><td>{e(f.get('rule', ''))}</td><td>{e(f.get('layer', ''))}</td><td>{e(str(f.get('severity', '')))}</td><td>{e(f.get('summary', ''))}</td></tr>")
        parts.append("</table>")
    parts.append("<h2>Limitations</h2><ul>")
    for lim in LIMITATIONS:
        parts.append(f"<li>{e(lim)}</li>")
    parts.append("</ul></body></html>")
    return "".join(parts)
