"""SIEM plane tests against a local Splunk-shaped stub: no cluster, no credentials."""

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

import siem_core as sc  # noqa: E402

WORK = HERE / ".testwork"


class Stub:
    def __init__(self):
        self.requests = []
        self.job_done = True
        stub = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                return

            def _body(self):
                n = int(self.headers.get("Content-Length") or 0)
                return self.rfile.read(n) if n else b""

            def _json(self, code, obj):
                b = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

            def do_GET(self):
                stub.requests.append(("GET", self.path, b"", dict(self.headers)))
                if self.path.startswith("/services/server/info"):
                    if "Splunk bad" in str(self.headers.get("Authorization")):
                        self._json(401, {"messages": [{"text": "bad token"}]})
                    else:
                        self._json(200, {"entry": [{"content": {"version": "9.3.1", "serverName": "lab"}}]})
                elif "/results" in self.path:
                    self._json(200, {"results": [{"_raw": "a"}, {"_raw": "b"}]})
                elif "/services/search/jobs/" in self.path:
                    self._json(200, {"entry": [{"content": {"isDone": stub.job_done}}]})
                else:
                    self._json(404, {})

            def do_POST(self):
                body = self._body()
                stub.requests.append(("POST", self.path, body, dict(self.headers)))
                if "Splunk bad" in str(self.headers.get("Authorization")):
                    self._json(401, {"messages": [{"text": "bad token"}]})
                    return
                if self.path.startswith("/services/search/jobs"):
                    self._json(201, {"sid": "1234567890"})
                elif self.path.startswith("/services/collector/event"):
                    self._json(200, {"text": "Success", "code": 0})
                else:
                    self._json(404, {})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    @property
    def url(self):
        return f"http://127.0.0.1:{self.port}"

    def stop(self):
        self.server.shutdown()
        self.server.server_close()


class SiemTests(unittest.TestCase):
    def setUp(self):
        self.stub = Stub()
        self.tmp = WORK / uuid.uuid4().hex
        self.tmp.mkdir(parents=True)
        self._env_file, self._env = sc.ENV_FILE, dict(os.environ)
        sc.ENV_FILE = self.tmp / ".env"
        for k in ("SPLUNK_URL", "SPLUNK_TOKEN", "SPLUNK_HEC_URL", "SPLUNK_HEC_TOKEN"):
            os.environ.pop(k, None)
        os.environ["SPLUNK_URL"] = self.stub.url
        os.environ["SPLUNK_HEC_URL"] = self.stub.url
        os.environ["SPLUNK_TOKEN"] = "Splunk good"
        os.environ["SPLUNK_HEC_TOKEN"] = "hec-token"

    def tearDown(self):
        self.stub.stop()
        sc.ENV_FILE = self._env_file
        os.environ.clear()
        os.environ.update(self._env)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_status_reports_version(self):
        st = sc.status()
        self.assertTrue(st["reachable"])
        self.assertEqual(st["version"], "9.3.1")

    def test_status_without_token(self):
        os.environ.pop("SPLUNK_TOKEN")
        st = sc.status()
        self.assertFalse(st["search_token"])
        self.assertIn("SPLUNK_TOKEN", st["error"])

    def test_search_returns_rows_and_sid(self):
        res = sc.search("index=lab EventCode=4688")
        self.assertEqual(res["sid"], "1234567890")
        self.assertEqual(res["citation"], "splunk:sid=1234567890")
        self.assertEqual(len(res["rows"]), 2)
        job_post = [r for r in self.stub.requests if r[1].startswith("/services/search/jobs") and r[0] == "POST"][0]
        self.assertIn(b"earliest_time", job_post[2])

    def test_search_prefixes_plain_query(self):
        sc.search("index=lab | stats count")
        body = [r[2] for r in self.stub.requests if r[0] == "POST" and r[1].startswith("/services/search/jobs")][0]
        self.assertIn(b"search+index%3Dlab", body)

    def test_search_rejects_auth_failure(self):
        os.environ["SPLUNK_TOKEN"] = "Splunk bad"
        with self.assertRaises(sc.SiemError) as ctx:
            sc.search("index=lab")
        self.assertIn("auth rejected", str(ctx.exception))

    def test_search_requires_token(self):
        os.environ.pop("SPLUNK_TOKEN")
        with self.assertRaises(sc.SiemError):
            sc.search("index=lab")

    def test_search_rejects_absurd_query(self):
        with self.assertRaises(sc.SiemError):
            sc.search("x" * 9000)

    def test_hec_sends_one_envelope_per_event(self):
        out = sc.hec_send([{"a": 1}, {"b": 2}], sourcetype="argus:test", index="lab")
        self.assertEqual(out["accepted"], 2)
        body = [r[2] for r in self.stub.requests if r[1].startswith("/services/collector/event")][0]
        lines = [json.loads(l) for l in body.decode().splitlines()]
        self.assertEqual(len(lines), 2)
        self.assertEqual(lines[0]["sourcetype"], "argus:test")
        self.assertEqual(lines[0]["index"], "lab")

    def test_hec_requires_token(self):
        os.environ.pop("SPLUNK_HEC_TOKEN")
        with self.assertRaises(sc.SiemError):
            sc.hec_send([{"a": 1}])

    def test_env_file_is_read(self):
        os.environ.pop("SPLUNK_TOKEN")
        sc.ENV_FILE.write_text("SPLUNK_TOKEN=from-file\n", encoding="utf-8")
        self.assertEqual(sc.config()["token"], "from-file")


if __name__ == "__main__":
    unittest.main(verbosity=2)

