"""Unit tests for the responder, notifier and HTTP app (stdlib unittest)."""
from __future__ import annotations

import json
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from site_app.notifier import Notifier, render_incident_email
from site_app.responder import Responder, Tarpit, build_iptables_command, build_unblock_command, is_blockable_ip
from site_app.webapp import make_server


class ResponderTests(unittest.TestCase):
    def test_iptables_command_for_public_ip(self):
        self.assertEqual(build_iptables_command("10.0.0.5"), ["iptables", "-A", "ARTEX_DEFENCE", "-s", "10.0.0.5", "-j", "DROP"])
        self.assertEqual(build_unblock_command("10.0.0.5"), ["iptables", "-D", "ARTEX_DEFENCE", "-s", "10.0.0.5", "-j", "DROP"])

    def test_loopback_never_sent_to_iptables(self):
        for ip in ("127.0.0.1", "::1", "bad-ip", "0.0.0.0"):
            self.assertIsNone(build_iptables_command(ip), ip)
            self.assertFalse(is_blockable_ip(ip), ip)

    def test_contain_app_layer_and_firewall(self):
        calls = []

        def runner(argv):
            calls.append(argv)
            return 0, "ok"

        cfg = {"firewall": {"enabled": True, "chain": "ARTEX_DEFENCE"}}
        r = Responder(cfg, runner=runner)
        actions = r.contain("10.0.0.5", "INC-1")
        self.assertIn("block_http_403", actions)
        self.assertIn("lock_vulnerable_endpoints", actions)
        self.assertIn("iptables_drop(ARTEX_DEFENCE)", actions)
        self.assertTrue(any(c[:3] == ["iptables", "-A", "ARTEX_DEFENCE"] for c in calls))
        # second contain is a no-op
        self.assertEqual(r.contain("10.0.0.5", "INC-1"), [])
        # release removes both app block and firewall rule
        done = r.release("10.0.0.5")
        self.assertIn("unblock_http", done)
        self.assertIn("iptables_undrop", done)
        self.assertFalse(r.is_blocked("10.0.0.5"))

    def test_contain_loopback_only_app_layer(self):
        calls = []
        r = Responder({"firewall": {"enabled": True}}, runner=lambda argv: (calls.append(argv) or (0, "")))
        actions = r.contain("127.0.0.1", "INC-1")
        self.assertIn("block_http_403", actions)
        self.assertNotIn("iptables_drop(ARTEX_DEFENCE)", actions)
        self.assertEqual(calls, [])

    def test_tarpit_bounded(self):
        t = Tarpit(delay_s=0.0)
        self.assertEqual(t.delay("10.0.0.5", True), 0.0)


class NotifierTests(unittest.TestCase):
    def test_dry_run_writes_eml(self):
        with tempfile.TemporaryDirectory() as td:
            n = Notifier({"smtp": {"enabled": False, "dry_run": True, "to": "a@b.c", "outbox_dir": td}})
            ok, detail = n.send("subject", "text", "<p>html</p>")
            self.assertFalse(ok)
            self.assertIn("dry-run", detail)
            self.assertEqual(len(list(Path(td).glob("*.eml"))), 1)

    def test_incident_email_content(self):
        inc = {"incident_id": "INC-1", "actor": "10.0.0.5", "severity": "CRITICAL", "score": 100, "rules": ["TOOL_CHAIN", "WEB_SHELL_DROP"], "techniques": ["T1190"], "actions": ["block_http_403"], "findings": [{"rule": "TOOL_CHAIN", "layer": "behavioural", "summary": "<script>x</script>"}]}
        subject, text, html_body = render_incident_email(inc)
        self.assertIn("CRITICAL", subject)
        self.assertIn("TOOL_CHAIN", text)
        self.assertNotIn("<script>", html_body)


class WebAppTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        cfg = {
            "site_name": "Test Lab", "bind_host": "127.0.0.1", "port": 0,
            "sentinel_enabled": False, "firewall": {"enabled": False},
            "smtp": {"enabled": False, "dry_run": True, "to": "a@b.c", "outbox_dir": str(Path(self.td.name) / "outbox")},
            "demo_user": "admin", "demo_password": "pw",
        }
        self.srv, self.app = make_server(cfg, self.td.name)
        self.port = self.srv.server_address[1]
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.port}"

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        self.td.cleanup()

    def _get(self, path: str, method="GET", data: bytes | None = None, headers: dict | None = None):
        req = urllib.request.Request(self.base + path, method=method, data=data, headers=headers or {})
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode("utf-8", "replace")

    def test_normal_pages_and_robots(self):
        st, body = self._get("/")
        self.assertEqual(st, 200)
        self.assertIn("Acme Cloud Lab", body)
        st, body = self._get("/robots.txt")
        self.assertEqual(st, 200)
        self.assertIn("/vuln/exec", body)

    def test_404_unknown(self):
        st, _ = self._get("/does-not-exist")
        self.assertEqual(st, 404)

    def test_injection_triggers_block_and_email(self):
        # first request is an injection payload -> detected -> blocked
        st, _ = self._get("/vuln/exec?cmd=id")
        self.assertEqual(st, 403)
        self.assertTrue(self.app.responder.is_blocked("127.0.0.1"))
        self.assertTrue(self.app.responder.vuln_endpoints_locked())
        # a follow-up request from the same source stays blocked
        st2, _ = self._get("/")
        self.assertEqual(st2, 403)
        # incident recorded and email captured in the outbox
        self.assertTrue(self.app.incidents)
        inc = next(iter(self.app.incidents.values()))
        self.assertIn("INJECTION_ATTEMPT", inc.rules)
        self.assertIn("block_http_403", inc.actions)
        self.assertTrue(any((Path(self.td.name) / "outbox").glob("*.eml")))
        # report files written
        self.assertTrue((Path(self.td.name) / "reports" / "incidents.json").is_file())

    def test_admin_status_and_release(self):
        st, body = self._get("/admin/status")
        self.assertEqual(st, 200)
        doc = json.loads(body)
        self.assertIn("blocked", doc)
        st, _ = self._get("/admin/unlock")
        self.assertEqual(st, 200)
        self.assertFalse(self.app.responder.vuln_endpoints_locked())

    def test_admin_release_returns_bytes_body(self):
        # regression: /admin/release used to pass a str to _send and crash the reply
        st, body = self._get("/admin/release?ip=127.0.0.1")
        self.assertEqual(st, 200)
        self.assertIn("nothing to release", body)

    def test_admin_token_blocks_requests_without_it(self):
        # a bot on the same VM (127.0.0.1) must not be able to call /admin/release without the token
        self.app.cfg["admin_token"] = "s3cret-token"
        st, body = self._get("/admin/status")
        self.assertEqual(st, 403)
        self.assertIn("admin token", body)
        st, body = self._get("/admin/release?ip=127.0.0.1")
        self.assertEqual(st, 403)
        st, _ = self._get("/admin/status", headers={"X-Admin-Token": "s3cret-token"})
        self.assertEqual(st, 200)
        st, _ = self._get("/admin/status?token=s3cret-token")
        self.assertEqual(st, 200)
        st, _ = self._get("/admin/status", headers={"X-Admin-Token": "wrong"})
        self.assertEqual(st, 403)


if __name__ == "__main__":
    unittest.main()
