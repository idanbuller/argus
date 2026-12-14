"""
Performance guard for the SQLite index.

Not a benchmark for its own sake: if ingest or search regresses by an order of magnitude, the agent stops
being usable on a real case (10^6 events) and nobody notices until an incident. Thresholds are deliberately
loose - this catches regressions, not micro-variation. Measured baseline on this host at 1,000,000 rows:
51.7k rows/s ingest, 237 ms substring search, 90 ms host aggregation, 418 MB database.
"""

import shutil
import sys
import time
import unittest
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "mcp" / "index"))

from index_core import Index  # noqa: E402

WORK = HERE / ".testwork"
ROWS = 20_000
MIN_ROWS_PER_SEC = 5_000     # baseline ~50k/s; fail at 10x regression
MAX_SEARCH_MS = 1_500        # baseline ~10ms at this size; fail at absurd latency


class IndexPerfTests(unittest.TestCase):
    def setUp(self):
        self.tmp = WORK / uuid.uuid4().hex
        self.tmp.mkdir(parents=True)
        self.csv = self.tmp / "estate.csv"
        with self.csv.open("w", encoding="utf-8") as fh:
            fh.write("TimeCreated,Computer,SubjectUserName,EventID,Image,CommandLine\n")
            for i in range(ROWS):
                ts = f"2026-12-12T{(i // 3600) % 24:02d}:{(i // 60) % 60:02d}:{i % 60:02d}Z"
                fh.write(f"{ts},HOST-{i % 100:03d},CORP\\u{i % 50},4688,C:\\Windows\\svchost.exe,"
                         f"svchost.exe -k {i % 20}" + (" -enc AAAA" if i % 2000 == 0 else "") + "\n")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_ingest_and_search_stay_fast(self):
        ix = Index(self.tmp / "index.sqlite")
        t0 = time.time()
        out = ix.ingest_file(self.csv, "E-001", source="estate.csv")
        elapsed = time.time() - t0
        rate = out["rows"] / elapsed
        self.assertEqual(out["rows"], ROWS)
        self.assertGreater(rate, MIN_ROWS_PER_SEC, f"ingest regression: {rate:,.0f} rows/s")

        t0 = time.time()
        rows = ix.search(contains="-enc", limit=50)
        ms = (time.time() - t0) * 1000
        self.assertTrue(rows)
        self.assertLess(ms, MAX_SEARCH_MS, f"substring search regression: {ms:.0f} ms")

        hosts = ix.aggregate("host", top=10)
        self.assertEqual(len(hosts), 10)
        ix.db.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
