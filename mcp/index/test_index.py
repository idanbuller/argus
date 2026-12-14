"""Tests for the ARGUS index plane (stdlib unittest)."""

import json
import shutil
import sys
import unittest
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "case"))

import index_core as idx  # noqa: E402
from index_core import Index, _norm_ts  # noqa: E402
from core import ArgusError, Case  # noqa: E402

WORK = HERE / ".testwork"


class IndexTests(unittest.TestCase):
    def setUp(self):
        self.tmp = WORK / uuid.uuid4().hex
        self.tmp.mkdir(parents=True)
        (self.tmp / "cases").mkdir()
        self.case = Case.init(self.tmp / "cases", "INC-IDX-001", "index test", "idan")
        self.ix = Index(idx.index_path_for_case(self.case.root))

        self.csv_path = self.tmp / "security.csv"
        self.csv_path.write_text(
            "TimeCreated,Computer,SubjectUserName,EventID,ObjectName\n"
            "2026-12-12T02:14:00Z,WIN10-01,CORP\\alice,4624,C:\\Windows\\System32\n"
            "2026-12-12T02:15:30Z,WIN10-01,CORP\\bob,4688,C:\\Temp\\svc.exe\n"
            "2026-12-12T02:16:00Z,DC-01,CORP\\admin,4768,\n",
            encoding="utf-8",
        )
        self.jsonl_path = self.tmp / "cloudtrail.jsonl"
        rows = [
            {"eventTime": "2026-12-12T02:20:00Z", "userIdentity": {"userName": "svc-deploy"},
             "eventName": "AssumeRole", "sourceIPAddress": "203.0.113.9", "host": "aws-prod"},
            {"eventTime": "2026-12-12T02:21:00Z", "userIdentity": {"userName": "svc-deploy"},
             "eventName": "GetObject", "sourceIPAddress": "203.0.113.9", "host": "aws-prod"},
        ]
        self.jsonl_path.write_text("\n".join(json.dumps(r) for r in rows), encoding="utf-8")
        self.envelope = self.tmp / "envelope.json"
        self.envelope.write_text(json.dumps({"Records": [
            {"eventTime": "2026-12-12T02:30:00Z", "userIdentity": {"userName": "root"},
             "eventName": "CreateUser", "host": "aws-prod"}]}), encoding="utf-8")

    def tearDown(self):
        self.ix.db.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    # ---------------------------------------------------------------- timestamp
    def test_timestamp_normalisation(self):
        self.assertEqual(_norm_ts("2026-12-12T02:14:00Z"), "2026-12-12T02:14:00Z")
        self.assertEqual(_norm_ts("2026-12-12 02:14:00"), "2026-12-12T02:14:00Z")
        # +02:00 local -> UTC
        self.assertEqual(_norm_ts("2026-12-12T04:14:00+02:00"), "2026-12-12T02:14:00Z")
        self.assertEqual(_norm_ts("2026-12-12T02:14:00.123Z"), "2026-12-12T02:14:00Z")
        self.assertIsNone(_norm_ts("not a time"))
        self.assertIsNone(_norm_ts(""))

    # ------------------------------------------------------------------- ingest
    def test_ingest_csv_maps_columns(self):
        out = self.ix.ingest_file(self.csv_path, "E-001", source="Security.csv")
        self.assertEqual(out["rows"], 3, out)
        self.assertEqual(out["first_ts"], "2026-12-12T02:14:00Z")
        rows = self.ix.search(contains="svc.exe")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["host"], "WIN10-01")
        self.assertEqual(rows[0]["record_ref"], "security.csv:3")
        self.assertIn("4688", rows[0]["raw"])

    def test_ingest_jsonl_and_envelope(self):
        self.assertEqual(self.ix.ingest_file(self.jsonl_path, "E-002")["rows"], 2)
        self.assertEqual(self.ix.ingest_file(self.envelope, "E-003")["rows"], 1)
        self.assertEqual(self.ix.stats()["events"], 3)
        self.assertEqual(len(self.ix.search(contains="AssumeRole")), 1)
        self.assertEqual(len(self.ix.search(contains="CreateUser")), 1)

    def test_ingest_is_idempotent(self):
        self.ix.ingest_file(self.jsonl_path, "E-002")
        self.ix.ingest_file(self.jsonl_path, "E-002")
        self.assertEqual(self.ix.stats()["events"], 2)

    def test_text_format_keeps_lines(self):
        p = self.tmp / "auth.log"
        p.write_text("Dec 12 02:14:00 host sshd[1]: Accepted password for root\n", encoding="utf-8")
        out = self.ix.ingest_file(p, "E-004")
        self.assertEqual(out["format"], "text")
        rows = self.ix.search(contains="Accepted password")
        self.assertEqual(len(rows), 1)
        self.assertIsNone(rows[0]["ts"])  # honest: syslog format not auto-normalised yet

    # -------------------------------------------------------------------- query
    def test_search_filters_and_bounds(self):
        self.ix.ingest_file(self.csv_path, "E-001")
        self.assertEqual(len(self.ix.search(host="WIN10-01")), 2)
        self.assertEqual(len(self.ix.search(actor="CORP\\admin")), 1)
        self.assertEqual(len(self.ix.search(start="2026-12-12T02:15:00Z")), 2)
        self.assertEqual(len(self.ix.search(end="2026-12-12T02:14:59Z")), 1)
        self.assertEqual(len(self.ix.search(limit=1)), 1)

    def test_aggregate_and_hosts(self):
        self.ix.ingest_file(self.csv_path, "E-001")
        self.ix.ingest_file(self.jsonl_path, "E-002")
        hosts = {h["host"]: h["events"] for h in self.ix.hosts()}
        self.assertEqual(hosts["WIN10-01"], 2)
        self.assertEqual(hosts["aws-prod"], 2)
        top = self.ix.aggregate("action")
        self.assertTrue(top)
        self.assertIn("value", top[0])

    def test_aggregate_rejects_unknown_field(self):
        with self.assertRaises(Exception):
            self.ix.aggregate("raw")

    def test_timeline_is_ordered(self):
        self.ix.ingest_file(self.csv_path, "E-001")
        self.ix.ingest_file(self.jsonl_path, "E-002")
        ts = [r["ts"] for r in self.ix.timeline()]
        self.assertEqual(ts, sorted(ts))

    def test_stats_provenance(self):
        self.ix.ingest_file(self.csv_path, "E-001")
        st = self.ix.stats()
        self.assertEqual(st["events"], 3)
        self.assertEqual(st["ingests"][0]["evidence_id"], "E-001")


if __name__ == "__main__":
    unittest.main(verbosity=2)

