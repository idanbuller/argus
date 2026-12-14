"""Tests for the OpenSearch backend contract, using a local stub server (no cluster, no Docker)."""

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

import index_core  # noqa: E402
from backends import OpenSearchIndex  # noqa: E402

WORK = HERE / ".testwork"


class Stub:
    """Minimal OpenSearch lookalike: records requests, returns canned responses."""

    def __init__(self):
        self.requests: list[tuple[str, str, bytes]] = []
        self.index_exists = False
        self.hits: list[dict] = []
        stub = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):  # silence
                return

            def _body(self):
                n = int(self.headers.get("Content-Length") or 0)
                return self.rfile.read(n) if n else b""

            def _send(self, code, obj=None):
                payload = json.dumps(obj or {}).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def do_HEAD(self):
                self._send(200 if stub.index_exists else 404)

            def do_PUT(self):
                body = self._body()
                stub.requests.append(("PUT", self.path, body))
                stub.index_exists = True
                self._send(200, {"acknowledged": True})

            def do_POST(self):
                body = self._body()
                stub.requests.append(("POST", self.path, body))
                if "_bulk" in self.path:
                    n = len([l for l in body.split(b"\n") if l.strip()]) // 2
                    self._send(200, {"errors": False, "items": [{"index": {"status": 201}}] * n})
                elif "_count" in self.path:
                    self._send(200, {"count": 3})
                elif "_search" in self.path:
                    if b'"aggs"' in body:
                        self._send(200, {"aggregations": {
                            "top": {"buckets": [{"key": "HOST-17", "doc_count": 4},
                                                {"key": "HOST-02", "doc_count": 2}]},
                            "hosts": {"buckets": [{"key": "HOST-17", "doc_count": 4,
                                                   "first": {"value_as_string": "2026-12-12T02:00:00Z"},
                                                   "last": {"value_as_string": "2026-12-12T03:00:00Z"},
                                                   "srcs": {"value": 1}}]}}})
                    else:
                        self._send(200, {"hits": {"hits": [{"_source": h} for h in stub.hits]}})
                else:
                    self._send(200, {})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def url(self):
        return f"http://127.0.0.1:{self.port}"

    def stop(self):
        self.server.shutdown()
        self.server.server_close()


class BackendTests(unittest.TestCase):
    def setUp(self):
        self.tmp = WORK / uuid.uuid4().hex
        self.tmp.mkdir(parents=True)
        self.stub = Stub()
        self.ix = OpenSearchIndex(self.stub.url, "argus-events", self.tmp / "INC-1")
        self.csv = self.tmp / "security.csv"
        self.csv.write_text("TimeCreated,Computer,SubjectUserName,EventID\n"
                            "2026-12-12T02:14:00Z,HOST-17,alice,4688\n"
                            "2026-12-12T02:15:00Z,HOST-02,bob,4624\n", encoding="utf-8")

    def tearDown(self):
        self.stub.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _bulk_body(self) -> str:
        return next(b for m, p, b in self.stub.requests if "_bulk" in p).decode()

    def test_ingest_creates_index_and_bulk_documents(self):
        out = self.ix.ingest_file(self.csv, "E-001", source="Security.csv")
        self.assertEqual(out["rows"], 2)
        self.assertEqual(out["first_ts"], "2026-12-12T02:14:00Z")
        self.assertTrue(any(m == "PUT" for m, _, _ in self.stub.requests))
        body = self._bulk_body().splitlines()
        action = json.loads(body[0])
        doc = json.loads(body[1])
        self.assertEqual(action["index"]["_index"], "argus-events")
        self.assertIn("security.csv:2", action["index"]["_id"])   # record_ref is the citation spine
        self.assertEqual(doc["evidence_id"], "E-001")
        self.assertEqual(doc["case_id"], "INC-1")
        self.assertEqual(doc["host"], "HOST-17")
        self.assertEqual(doc["ts"], "2026-12-12T02:14:00Z")

    def test_search_builds_bool_query_and_returns_rows(self):
        self.stub.hits = [{"ts": "2026-12-12T02:14:00Z", "host": "HOST-17", "raw": "x",
                           "evidence_id": "E-001", "record_ref": "security.csv:2"}]
        rows = self.ix.search(contains="-enc", host="HOST-17", start="2026-12-12T00:00:00Z", limit=5)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["record_ref"], "security.csv:2")
        body = json.loads(next(b for m, p, b in self.stub.requests if "_search" in p))
        self.assertLessEqual(body["size"], 5)
        flat = json.dumps(body)
        self.assertIn("phrase", flat)
        self.assertIn("range", flat)
        self.assertIn("HOST-17", flat)

    def test_aggregate_parses_buckets(self):
        out = self.ix.aggregate("host")
        self.assertEqual(out[0], {"value": "HOST-17", "n": 4})
        self.assertEqual(out[1]["n"], 2)

    def test_aggregate_rejects_unknown_field(self):
        with self.assertRaises(index_core.IndexError_):
            self.ix.aggregate("raw")

    def test_hosts_and_stats(self):
        hosts = self.ix.hosts()
        self.assertEqual(hosts[0]["host"], "HOST-17")
        self.assertEqual(hosts[0]["sources"], 1)
        self.assertEqual(self.ix.stats()["events"], 3)

    def test_unreachable_cluster_raises_clear_error(self):
        bad = OpenSearchIndex("http://127.0.0.1:9", "argus-events", self.tmp / "INC-2")
        with self.assertRaises(index_core.IndexError_) as ctx:
            bad.ingest_file(self.csv, "E-001")
        self.assertIn("unreachable", str(ctx.exception))

    def test_factory_defaults_to_sqlite_and_switches_on_env(self):
        root = self.tmp / "case"
        root.mkdir()
        os.environ.pop("ARGUS_INDEX_BACKEND", None)
        self.assertIsInstance(index_core.make_index(root), index_core.Index)
        os.environ["ARGUS_INDEX_BACKEND"] = "opensearch"
        os.environ["ARGUS_OPENSEARCH_URL"] = self.stub.url
        try:
            self.assertIsInstance(index_core.make_index(root), OpenSearchIndex)
        finally:
            os.environ.pop("ARGUS_INDEX_BACKEND", None)
            os.environ.pop("ARGUS_OPENSEARCH_URL", None)

    def test_close_is_safe(self):
        self.ix.db.close()  # callers do this; must not explode


if __name__ == "__main__":
    unittest.main(verbosity=2)
