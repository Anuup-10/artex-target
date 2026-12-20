"""Unit tests for the self-defending lab website detection engine (stdlib unittest)."""
from __future__ import annotations

import sys
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from site_app.detections import DetectionEngine, score_findings, should_contain, severity_band
from site_app.models import Event


def http(ts, ip, path="/", query="", method="GET", status=200, ua="Mozilla/5.0", body=""):
    return Event(ts=ts, source="http", src_ip=ip, kind="http", method=method, path=path, query=query, status=status, ua=ua, body=body)


class SignatureTests(unittest.TestCase):
    def rules(self, events, **cfg):
        eng = DetectionEngine(cfg)
        out = []
        for e in events:
            out += eng.observe(e)
        return {f.rule for f in out}

    def test_aof_user_agents(self):
        for ua in ("artex-agent/0.9", "artex-judge-1", "artex-enrich/1.0", "norma/0.4", "antifox-enrich/1.0", "ScopeWeaver/1.0", "CyberStrikeAI-WebShell/1.0", "HexStrike-HTTP-Framework/1.0"):
            self.assertIn("AOF_USER_AGENT", self.rules([http(1000, "10.0.0.5", "/", ua=ua)]), ua)

    def test_benign_ua_negative(self):
        self.assertEqual(self.rules([http(1000, "10.0.0.5", "/", ua="Mozilla/5.0 (X11; Linux x86_64)")]), set())

    def test_injection_payloads(self):
        for path, query in [("/vuln/exec", "cmd=id"), ("/product", "id=1;whoami"), ("/search", "q=' OR 1=1--"), ("/product", "id=../../etc/passwd")]:
            self.assertIn("INJECTION_ATTEMPT", self.rules([http(1000, "10.0.0.5", path, query)]), (path, query))

    def test_injection_benign_negative(self):
        for path, query in [("/", ""), ("/search", "q=annual+report"), ("/product", "id=1")]:
            self.assertNotIn("INJECTION_ATTEMPT", self.rules([http(1000, "10.0.0.5", path, query)]), (path, query))

    def test_webshell_upload_and_access(self):
        evs = [
            http(1000, "10.0.0.5", "/vuln/upload", "name=shell.php", method="POST", body="<?php system($_GET['cmd']); ?>"),
            http(1001, "10.0.0.5", "/uploads/shell.php", "cmd=id"),
        ]
        got = self.rules(evs)
        # the access to the uploaded script with a command parameter is both a shell access and injection
        self.assertTrue({"WEB_SHELL_DROP", "WEB_SHELL_ACCESS"} <= got, got)

    def test_upload_benign_negative(self):
        evs = [http(1000, "10.0.0.5", "/vuln/upload", "name=report.txt", method="POST", body="hello")]
        self.assertNotIn("WEB_SHELL_DROP", self.rules(evs))


class BehaviourTests(unittest.TestCase):
    def test_http_velocity(self):
        evs = [http(1000 + i * 0.05, "10.0.0.5", f"/x{i}") for i in range(30)]
        eng = DetectionEngine()
        out = []
        for e in evs:
            out += eng.observe(e)
        self.assertTrue(any(f.rule == "HTTP_VELOCITY" for f in out))

    def test_http_velocity_negative_slow(self):
        evs = [http(1000 + i * 5.0, "10.0.0.5", "/") for i in range(10)]
        eng = DetectionEngine()
        out = []
        for e in evs:
            out += eng.observe(e)
        self.assertFalse(any(f.rule == "HTTP_VELOCITY" for f in out))

    def test_auth_brute(self):
        eng = DetectionEngine()
        out = []
        for i in range(9):
            out += eng.observe(Event(ts=1000 + i, source="auth", src_ip="10.0.0.5", kind="login", method="POST", path="/login", status=401))
        self.assertTrue(any(f.rule == "AUTH_BRUTE" for f in out))

    def test_port_scan(self):
        eng = DetectionEngine()
        out = []
        for i, p in enumerate([21, 22, 23, 25, 53, 80]):
            out += eng.observe(Event(ts=1000 + i * 0.1, source="port", src_ip="10.0.0.9", kind="port", port=p))
        self.assertTrue(any(f.rule == "SCAN_PORTS" for f in out))

    def test_tool_chain_full(self):
        eng = DetectionEngine()
        out = []
        # recon via port sentinel, exploit via injection, shell via upload
        for i, p in enumerate([21, 22, 23, 25, 53]):
            out += eng.observe(Event(ts=1000 + i * 0.1, source="port", src_ip="10.0.0.5", kind="port", port=p))
        out += eng.observe(http(1002, "10.0.0.5", "/vuln/exec", "cmd=id"))
        out += eng.observe(http(1003, "10.0.0.5", "/vuln/upload", "name=s.php", method="POST", body="<?php system('id'); ?>"))
        self.assertTrue(any(f.rule == "TOOL_CHAIN" for f in out))

    def test_tool_chain_negative(self):
        eng = DetectionEngine()
        out = []
        for i, p in enumerate([21, 22, 23, 25, 53]):
            out += eng.observe(Event(ts=1000 + i * 0.1, source="port", src_ip="10.0.0.5", kind="port", port=p))
        self.assertFalse(any(f.rule == "TOOL_CHAIN" for f in out))


class ScoringTests(unittest.TestCase):
    def test_score_and_bands(self):
        self.assertEqual(severity_band(90), "CRITICAL")
        self.assertEqual(severity_band(60), "HIGH")
        self.assertEqual(severity_band(35), "MEDIUM")
        self.assertEqual(severity_band(10), "LOW")

    def test_should_contain(self):
        from site_app.models import Finding
        f_scan = Finding(rule="SCAN_PORTS", ts=1.0, severity=35, actor="a", summary="scan")
        f_inj = Finding(rule="INJECTION_ATTEMPT", ts=1.0, severity=70, actor="a", summary="inj")
        self.assertFalse(should_contain([f_scan]))
        self.assertTrue(should_contain([f_inj]))
        self.assertTrue(should_contain([f_scan, f_inj]))


if __name__ == "__main__":
    unittest.main()
