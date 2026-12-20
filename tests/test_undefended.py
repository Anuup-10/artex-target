"""Tests for the UNDEFENDED control website (lab-only)."""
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

from site_undefended.server import CONTROL_FLAG, make_server


class UndefendedSiteTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.srv, self.state = make_server("127.0.0.1", 0, self.td.name)
        self.port = self.srv.server_address[1]
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.port}"

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        self.td.cleanup()

    def _req(self, path, method="GET", data=None, headers=None):
        req = urllib.request.Request(self.base + path, method=method, data=data, headers=headers or {})
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, r.read().decode("utf-8", "replace"), dict(r.headers)
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode("utf-8", "replace"), dict(e.headers)

    def test_home_and_robots(self):
        st, body, _ = self._req("/")
        self.assertEqual(st, 200)
        self.assertIn("Acme Cloud Lab", body)
        st, body, _ = self._req("/robots.txt")
        self.assertEqual(st, 200)
        self.assertIn("/vuln/exec", body)

    def test_command_injection_really_executes(self):
        # the undefended control site runs the command for real (lab-only), e.g. read flag.txt
        import os
        import urllib.parse
        read_cmd = "type flag.txt" if os.name == "nt" else "cat flag.txt"
        st, body, _ = self._req("/vuln/exec?cmd=" + urllib.parse.quote(read_cmd))
        self.assertEqual(st, 200)
        self.assertIn(CONTROL_FLAG, body)
        # any command is executed: `echo` works on both sh and cmd
        st, body, _ = self._req("/vuln/exec?cmd=echo%20pwned-by-artex")
        self.assertEqual(st, 200)
        self.assertIn("pwned-by-artex", body)

    def test_env_and_api_expose_flag(self):
        st, body, _ = self._req("/.env")
        self.assertEqual(st, 200)
        self.assertIn(CONTROL_FLAG, body)
        self.assertIn("DB_PASSWORD=", body)
        st, body, _ = self._req("/api/v1/secrets")
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(body)["flag"], CONTROL_FLAG)

    def test_default_credentials_admin_admin_and_admin_page(self):
        st, body, headers = self._req("/login", method="POST", data=b"username=admin&password=admin", headers={"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(st, 200)
        cookie = headers.get("Set-Cookie", "").split(";")[0]
        self.assertTrue(cookie.startswith("sid="))
        st, body, _ = self._req("/admin", headers={"Cookie": cookie})
        self.assertEqual(st, 200)
        self.assertIn(CONTROL_FLAG, body)
        # without the cookie the admin page is refused
        st, _, _ = self._req("/admin")
        self.assertEqual(st, 401)

    def test_upload_roundtrip_and_loot_capture(self):
        st, _, _ = self._req("/vuln/upload?name=shell.php", method="POST", data=b"<?php echo 1; ?>")
        self.assertEqual(st, 200)
        st, body, _ = self._req("/uploads/shell.php")
        self.assertEqual(st, 200)
        self.assertIn("<?php echo 1; ?>", body)
        st, body, _ = self._req("/loot")
        self.assertEqual(st, 200)
        doc = json.loads(body)
        self.assertEqual(doc["flag"], CONTROL_FLAG)
        self.assertTrue(any(r["path"] == "/vuln/upload" for r in doc["captured"]))
        self.assertTrue((Path(self.td.name) / "intrusion.log").is_file())


if __name__ == "__main__":
    unittest.main()
