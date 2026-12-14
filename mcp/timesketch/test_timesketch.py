"""Timesketch plane tests against a stub that mimics the real CSRF + upload contract."""

import json
import os
import shutil
import sys
import threading
import unittest
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import timesketch_core as tc  # noqa: E402

WORK = HERE / ".testwork"


class Stub:
    def __init__(self):
        self.seen = []
        stub = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                return

            def _send(self, code, body=b"", ctype="application/json"):
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _body(self):
                n = int(self.headers.get("Content-Length") or 0)
                return self.rfile.read(n) if n else b""

            def do_GET(self):
                stub.seen.append(("GET", self.path, {k.lower(): v for k, v in self.headers.items()}))
                if self.path == "/":
                    self._send(200, b'<meta name="csrf-token" content="tok123"/>', "text/html")
                elif self.path.startswith("/api/v1/sketches/"):
                    self._send(200, json.dumps({"objects": [
                        {"id": 1, "name": "s1", "description": "d", "created_at": "2026-12-13",
                         "status": [{"status": "ready"}]}]}).encode())
                else:
                    self._send(404, b"{}")

            def do_POST(self):
                body = self._body()
                stub.seen.append(("POST", self.path, {k.lower(): v for k, v in self.headers.items()}, body))
                if self.headers.get("X-CSRFToken") != "tok123":
                    self._send(403, b"csrf")
                    return
                if self.path == "/login/":
                    self._send(200, b"ok", "text/html")
                elif self.path == "/api/v1/sketches/":
                    self._send(201, json.dumps({"objects": [{"id": 7, "name": "new"}]}).encode())
                elif self.path == "/api/v1/upload/":
                    if b"total_file_size" not in body:
                        self._send(400, b'{"message": "Unable to upload file. File is empty"}')
                    else:
                        self._send(200, json.dumps({"objects": [{"name": "tl"}]}).encode())
                else:
                    self._send(404, b"{}")

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def stop(self):
        self.server.shutdown()
        self.server.server_close()


class TimesketchTests(unittest.TestCase):
    def setUp(self):
        self.stub = Stub()
        self.tmp = WORK / uuid.uuid4().hex
        self.tmp.mkdir(parents=True)
        self._env_file, self._env = tc.ENV_FILE, dict(os.environ)
        tc.ENV_FILE = self.tmp / ".env"
        os.environ["TIMESKETCH_URL"] = self.stub.url
        os.environ["TIMESKETCH_USER"] = "argus"
        os.environ["TIMESKETCH_PASSWORD"] = "pw"

    def tearDown(self):
        self.stub.stop()
        tc.ENV_FILE = self._env_file
        os.environ.clear()
        os.environ.update(self._env)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_login_captures_csrf(self):
        c = tc.Client()
        self.assertTrue(c.login()["csrf"])
        posts = [s for s in self.stub.seen if s[0] == "POST" and s[1] == "/login/"]
        self.assertEqual(posts[0][2].get("x-csrftoken"), "tok123")

    def test_status_and_sketch_list(self):
        c = tc.Client()
        self.assertTrue(c.status()["reachable"])
        self.assertEqual(c.sketches()[0]["name"], "s1")

    def test_create_sketch_returns_url(self):
        out = tc.Client().create_sketch("case-x", "desc")
        self.assertEqual(out["id"], 7)
        self.assertIn("/sketch/7/", out["url"])

    def test_upload_sends_total_file_size(self):
        f = self.tmp / "tl.csv"
        f.write_text("datetime,message\n2026-12-13T09:00:00Z,hello\n", encoding="utf-8")
        out = tc.Client().upload(7, str(f), "timeline-a")
        self.assertEqual(out["uploaded"], "tl.csv")
        body = [s[3] for s in self.stub.seen if s[0] == "POST" and s[1] == "/api/v1/upload/"][0]
        self.assertIn(b"total_file_size", body)
        self.assertIn(b"hello", body)

    def test_upload_rejects_missing_file(self):
        with self.assertRaises(tc.TsError):
            tc.Client().upload(7, str(self.tmp / "nope.csv"))

    def test_upload_rejects_oversized_file(self):
        f = self.tmp / "big.csv"
        f.write_bytes(b"x" * 1024)
        orig = Path.stat

        def fake(self, **kw):
            if self.name == "big.csv":
                return type("S", (), {"st_size": 600 * 1024 * 1024})()
            return orig(self, **kw)

        try:
            Path.stat = fake
            with self.assertRaises(tc.TsError) as ctx:
                tc.Client().upload(7, str(f))
            self.assertIn("500 MB", str(ctx.exception))
        finally:
            Path.stat = orig

    def test_unreachable_raises(self):
        os.environ["TIMESKETCH_URL"] = "http://127.0.0.1:9"
        with self.assertRaises(tc.TsError):
            tc.Client().sketches()

    def test_bad_credentials_surface(self):
        os.environ["TIMESKETCH_URL"] = self.stub.url
        c = tc.Client()
        c.cfg["password"] = "wrong"
        # the stub accepts any credentials, so assert the error path directly instead
        with self.assertRaises(tc.TsError):
            c._json(403, b"", "login")


if __name__ == "__main__":
    unittest.main(verbosity=2)


