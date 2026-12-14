"""Intel plane tests: classification, provider gating, verdict semantics, caching. No network."""

import json
import os
import shutil
import sys
import unittest
import uuid
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import intel_core as ic  # noqa: E402

WORK = HERE / ".testwork"


class IntelTests(unittest.TestCase):
    def setUp(self):
        self.tmp = WORK / uuid.uuid4().hex
        self.tmp.mkdir(parents=True)
        self._orig_cache = ic.CACHE_DB
        self._orig_env = ic.ENV_FILE
        ic.CACHE_DB = self.tmp / "cache.sqlite"
        ic.ENV_FILE = self.tmp / ".env"
        for var in ("VT_API_KEY", "URLSCAN_API_KEY", "ABUSEIPDB_API_KEY", "OTX_API_KEY", "ABUSECH_AUTH_KEY"):
            os.environ.pop(var, None)

    def tearDown(self):
        ic.CACHE_DB, ic.ENV_FILE = self._orig_cache, self._orig_env
        shutil.rmtree(self.tmp, ignore_errors=True)

    # ------------------------------------------------------------- classification
    def test_classify(self):
        self.assertEqual(ic.classify("8.8.8.8"), "ip")
        self.assertEqual(ic.classify("2001:4860:4860::8888"), "ip")
        self.assertEqual(ic.classify("a" * 64), "hash")
        self.assertEqual(ic.classify("a" * 40), "hash")
        self.assertEqual(ic.classify("example.com"), "domain")
        self.assertEqual(ic.classify("https://example.com/x"), "url")
        self.assertEqual(ic.classify("user@example.com"), "email")
        self.assertEqual(ic.classify("not an indicator"), "unknown")

    def test_unknown_indicator_raises(self):
        with self.assertRaises(ic.IntelError):
            ic.lookup("definitely not an indicator")

    # -------------------------------------------------------------- key handling
    def test_missing_key_is_unavailable_not_clean(self):
        with mock.patch.object(ic, "_get", side_effect=AssertionError("must not call network without a key")):
            res = ic.lookup("8.8.8.8", ["virustotal"])
        vt = res["providers"][0]
        self.assertEqual(vt["status"], ic.UNAVAILABLE)
        self.assertIn("VT_API_KEY", vt["summary"])
        self.assertEqual(res["verdict"], "INCONCLUSIVE")

    def test_env_file_supplies_key(self):
        ic.ENV_FILE.write_text("VT_API_KEY=abc123\n", encoding="utf-8")
        self.assertEqual(ic.key_for("virustotal"), "abc123")

    # ------------------------------------------------------------------ verdicts
    def _fake(self, status, payload):
        return mock.patch.object(ic, "_get", return_value=(status, payload))

    def test_match_verdict_from_internetdb(self):
        with self._fake(200, {"ports": [22, 443], "vulns": ["CVE-2021-1234"]}):
            res = ic.lookup("203.0.113.9", ["shodan_internetdb"], use_cache=False)
        p = res["providers"][0]
        self.assertEqual(p["status"], ic.MATCH)
        self.assertIn("2 open ports", p["summary"])
        self.assertEqual(res["verdict"], "INDICATOR_SEEN")

    def test_no_match_is_explicit(self):
        with self._fake(404, None):
            res = ic.lookup("203.0.113.9", ["shodan_internetdb"], use_cache=False)
        self.assertEqual(res["providers"][0]["status"], ic.NO_MATCH)
        self.assertEqual(res["verdict"], "NO_EVIDENCE")

    def test_http_error_is_unavailable(self):
        with self._fake(500, None):
            res = ic.lookup("203.0.113.9", ["shodan_internetdb"], use_cache=False)
        self.assertEqual(res["providers"][0]["status"], ic.UNAVAILABLE)
        self.assertEqual(res["verdict"], "INCONCLUSIVE")

    def test_virustotal_parses_engine_stats(self):
        os.environ["VT_API_KEY"] = "k"
        payload = {"data": {"attributes": {"last_analysis_stats": {"malicious": 61, "undetected": 11},
                                           "names": ["evil.exe"]}}}
        with mock.patch.object(ic, "_get", return_value=(200, payload)) as g:
            res = ic.lookup("a" * 64, ["virustotal"], use_cache=False)
        self.assertEqual(res["providers"][0]["status"], ic.MATCH)
        self.assertIn("61/72", res["providers"][0]["summary"])
        self.assertIn("/files/", g.call_args[0][0])

    def test_auth_rejection_is_unavailable(self):
        os.environ["VT_API_KEY"] = "bad"
        with mock.patch.object(ic, "_get", return_value=(403, None)):
            res = ic.lookup("a" * 64, ["virustotal"], use_cache=False)
        self.assertEqual(res["providers"][0]["status"], ic.UNAVAILABLE)
        self.assertIn("auth rejected", res["providers"][0]["summary"])

    def test_provider_that_does_not_support_kind(self):
        res = ic.lookup("a" * 64, ["abuseipdb"], use_cache=False)
        self.assertEqual(res["providers"][0]["status"], ic.UNAVAILABLE)
        self.assertIn("does not support hash", res["providers"][0]["summary"])

    # -------------------------------------------------------------------- caching
    def test_cache_roundtrip_and_hit(self):
        with self._fake(200, {"ports": [80]}):
            first = ic.lookup("198.51.100.7", ["shodan_internetdb"])
        self.assertFalse(first["providers"][0]["cached"])
        with mock.patch.object(ic, "_get", side_effect=AssertionError("cache miss")):
            second = ic.lookup("198.51.100.7", ["shodan_internetdb"])
        self.assertTrue(second["providers"][0]["cached"])
        self.assertEqual(second["providers"][0]["status"], ic.MATCH)

    def test_unavailable_is_not_cached(self):
        with self._fake(500, None):
            ic.lookup("198.51.100.8", ["shodan_internetdb"])
        db = ic._db()
        try:
            n = db.execute("SELECT COUNT(*) FROM cache").fetchone()[0]
        finally:
            db.close()
        self.assertEqual(n, 0)

    def test_provider_exception_becomes_unavailable(self):
        with mock.patch.dict(ic.PROVIDERS, {"boom": {"fn": lambda i, k: (_ for _ in ()).throw(RuntimeError("x")),
                                                     "kinds": ["ip"], "key": None}}):
            res = ic.lookup("198.51.100.9", ["boom"], use_cache=False)
        self.assertEqual(res["providers"][0]["status"], ic.UNAVAILABLE)

    def test_status_lists_missing_keys(self):
        rows = {r["provider"]: r for r in ic.provider_status()}
        self.assertTrue(rows["shodan_internetdb"]["configured"])   # no key needed
        self.assertFalse(rows["virustotal"]["configured"])          # key missing
        self.assertEqual(rows["virustotal"]["env_var"], "VT_API_KEY")


if __name__ == "__main__":
    unittest.main(verbosity=2)
