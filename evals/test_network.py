"""Network plane tests: Zeek parsing, summary, beacon scoring, DNS smell. No live capture."""

import shutil
import sys
import unittest
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "mcp" / "network"))

import network_core as nc  # noqa: E402

WORK = ROOT / "evals" / ".testwork"

CONN_HEADER = ("#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n#unset_field\t-\n"
               "#path\tconn\n"
               "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\t"
               "duration\torig_bytes\tresp_bytes\n")

DNS_HEADER = ("#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n#unset_field\t-\n"
              "#path\tdns\n#fields\tts\tuid\tid.orig_h\tid.resp_h\tquery\tqtype_name\trcode_name\n")


class NetworkTests(unittest.TestCase):
    def setUp(self):
        self.d = WORK / uuid.uuid4().hex
        self.d.mkdir(parents=True)

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def _conn(self, rows: str, name: str = "conn.log") -> Path:
        p = self.d / name
        p.write_text(CONN_HEADER + rows, encoding="utf-8")
        return p

    def test_summary_counts_and_ranking(self):
        self._conn(
            "1.0\tC1\t10.0.0.5\t5000\t8.8.8.8\t53\tudp\tdns\t0.1\t60\t120\n"
            "2.0\tC2\t10.0.0.5\t5001\t1.1.1.1\t443\ttcp\thttps\t0.2\t100\t900\n"
            "3.0\tC3\t10.0.0.6\t5002\t8.8.8.8\t53\tudp\tdns\t0.1\t40\t80\n")
        s = nc.summary(self.d)
        self.assertEqual(s["connections"], 3)
        self.assertEqual(s["bytes_orig"], 200)
        self.assertEqual(s["talkers"][0][0], "10.0.0.5")
        self.assertIn("8.8.8.8:53", s["destinations"][0][0])

    def test_beacon_detected_for_regular_intervals(self):
        rows = "".join(
            f"{i * 60.0}\tC{i}\t10.0.0.5\t5000\t203.0.113.9\t443\ttcp\thttps\t0.1\t100\t200\n"
            for i in range(15))
        self._conn(rows)
        b = nc.beacons(self.d, min_connections=8, max_cv=0.35)
        self.assertEqual(len(b["candidates"]), 1)
        c = b["candidates"][0]
        self.assertEqual(c["dst"], "203.0.113.9")
        self.assertEqual(c["port"], "443")
        self.assertAlmostEqual(c["mean_interval_s"], 60.0, places=1)
        self.assertLess(c["cv"], 0.05)

    def test_irregular_traffic_is_not_flagged(self):
        gaps = [3, 90, 7, 240, 11, 130, 5, 300, 17, 60, 9, 200]
        t = 0.0
        rows = ""
        for i, g in enumerate(gaps):
            t += g
            rows += (f"{t}\tC{i}\t10.0.0.5\t5000\t198.51.100.4\t8080\ttcp\thttp\t0.1\t10\t20\n")
        self._conn(rows)
        b = nc.beacons(self.d, min_connections=8, max_cv=0.35)
        self.assertEqual(b["candidates"], [])

    def test_too_few_connections_are_ignored(self):
        rows = "".join(f"{i * 60.0}\tC{i}\t10.0.0.5\t1\t203.0.113.5\t443\ttcp\thttps\t0\t1\t1\n"
                       for i in range(4))
        self._conn(rows)
        self.assertEqual(nc.beacons(self.d)["candidates"], [])

    def test_missing_log_raises(self):
        with self.assertRaises(nc.NetworkError):
            nc.summary(self.d)

    def test_dns_summary_flags_long_labels(self):
        p = self.d / "dns.log"
        p.write_text(DNS_HEADER +
                     "1.0\tD1\t10.0.0.5\t8.8.8.8\twww.corp.example.com\tA\tNOERROR\n"
                     "2.0\tD2\t10.0.0.5\t8.8.8.8\t"
                     "a8f3k2m9x7q1z5v0b4n6c8d2e9f1g3h5j7k9l2m4n6p8q0r2s4t6u8v.evil.example\tA\tNOERROR\n",
                     encoding="utf-8")
        d = nc.dns_summary(self.d)
        self.assertEqual(d["queries"], 2)
        self.assertIn("evil.example", d["long_or_random_labels"][0])
        self.assertEqual(d["rcodes"][0][0], "NOERROR")

    def test_headerless_log_is_refused(self):
        p = self.d / "conn.log"
        p.write_text("1.0\tstuff\n", encoding="utf-8")
        with self.assertRaises(nc.NetworkError):
            nc.summary(self.d)


if __name__ == "__main__":
    unittest.main(verbosity=2)
