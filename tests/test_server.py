from __future__ import annotations

import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from app.server import create_server


class ServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = create_server("127.0.0.1", 0)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=3)

    def request(self, path="/", method="GET", payload=None, headers=None, raw=None):
        request_headers = dict(headers or {})
        data = raw
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            request_headers.setdefault("Content-Type", "application/json")
        request = urllib.request.Request(self.base + path, data=data, method=method, headers=request_headers)
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.status, response.headers, response.read()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.headers, exc.read()

    def test_health_and_static_ui(self):
        status, headers, body = self.request("/api/health")
        self.assertEqual(200, status)
        self.assertEqual("ok", json.loads(body)["status"])
        self.assertIn("default-src 'self'", headers["Content-Security-Policy"])
        self.assertEqual("0", headers["X-XSS-Protection"])
        self.assertEqual("interest-cohort=()", headers["Permissions-Policy"])
        status, _, body = self.request("/")
        self.assertEqual(200, status)
        self.assertIn(b"SpecSentinel", body)
        status, _, body = self.request("/app.js")
        self.assertEqual(200, status)
        self.assertIn(b"fetch(\"/api/analyze\"", body)
        status, _, body = self.request("/demo-data.json")
        self.assertEqual(200, status)
        self.assertIn("vulnerable", json.loads(body))

    def test_static_ui_uses_subpath_safe_urls(self):
        status, _, body = self.request("/")
        self.assertEqual(200, status)
        self.assertIn(b'href="./styles.css"', body)
        self.assertIn(b'src="./app.js"', body)
        self.assertIn(b'href="./"', body)
        self.assertNotIn(b'href="/styles.css"', body)
        self.assertNotIn(b'src="/app.js"', body)

    def test_pages_copy_uses_subpath_safe_urls(self):
        body = (Path(__file__).resolve().parents[1] / "docs" / "index.html").read_bytes()
        self.assertIn(b'href="./styles.css"', body)
        self.assertIn(b'src="./app.js"', body)
        self.assertIn(b'href="./"', body)
        self.assertNotIn(b'href="/styles.css"', body)
        self.assertNotIn(b'src="/app.js"', body)

    def test_analysis_endpoint(self):
        status, _, body = self.request("/api/analyze", method="POST", payload={
            "mode": "snippet", "content": "value = eval(user_input)\n", "filename": "x.py",
            "language": "auto", "run_tests": True,
        })
        self.assertEqual(200, status)
        result = json.loads(body)
        self.assertEqual("critical", result["summary"]["risk_label"])
        self.assertFalse(result["security"]["submitted_code_executed"])
        self.assertEqual("passed", result["tests"]["status"])

    def test_dns_rebinding_host_is_rejected(self):
        status, _, body = self.request("/api/health", headers={"Host": "evil.example"})
        self.assertEqual(403, status)
        self.assertIn("not allowed", json.loads(body)["error"])

    def test_wrong_host_port_is_rejected(self):
        status, _, _ = self.request("/api/health", headers={"Host": f"127.0.0.1:{self.server.server_port + 1}"})
        self.assertEqual(403, status)

    def test_empty_json_body_is_bad_request(self):
        status, _, body = self.request("/api/analyze", method="POST", raw=b"", headers={"Content-Type": "application/json"})
        self.assertEqual(400, status)
        self.assertIn("JSON object", json.loads(body)["error"])

    def test_foreign_origin_is_rejected(self):
        status, _, _ = self.request("/api/analyze", method="POST", payload={"content": "pass"}, headers={"Origin": "https://evil.example"})
        self.assertEqual(403, status)

    def test_content_type_and_unknown_fields_are_rejected(self):
        status, _, _ = self.request("/api/analyze", method="POST", raw=b"{}", headers={"Content-Type": "text/plain"})
        self.assertEqual(415, status)
        status, _, body = self.request("/api/analyze", method="POST", payload={"content": "pass", "command": "whoami"})
        self.assertEqual(400, status)
        self.assertIn("unsupported fields", json.loads(body)["error"])

    def test_unknown_test_suite_is_rejected(self):
        status, _, body = self.request("/api/analyze", method="POST", payload={"content": "pass", "run_tests": True, "test_suites": ["anything"]})
        self.assertEqual(400, status)
        self.assertIn("Unknown curated suite", json.loads(body)["error"])

    def test_submitted_code_does_not_run(self):
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / "executed.txt"
            source = f"open({str(marker)!r}, 'w').write('bad')\n"
            status, _, _ = self.request("/api/analyze", method="POST", payload={"content": source})
            self.assertEqual(200, status)
            self.assertFalse(marker.exists())

    def test_path_traversal_is_not_served(self):
        status, _, _ = self.request("/../app/server.py")
        self.assertEqual(404, status)


if __name__ == "__main__":
    unittest.main()
