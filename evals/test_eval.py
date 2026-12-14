"""Tests for the ARGUS eval harness - the metrics must be trustworthy before they gate anything."""

import json
import shutil
import sys
import unittest
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
ARGUS = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ARGUS / "mcp" / "case"))

from eval_core import EvalError, render_scorecard, score_case  # noqa: E402
from core import Case  # noqa: E402

WORK = HERE / ".testwork"


class EvalTests(unittest.TestCase):
    def setUp(self):
        self.tmp = WORK / uuid.uuid4().hex
        self.tmp.mkdir(parents=True)
        (self.tmp / "cases").mkdir()
        self.case = Case.init(self.tmp / "cases", "INC-EVAL-001", "eval fixture", "idan")
        f = self.tmp / "artifact.txt"
        f.write_text("2026-12-12T02:14:00Z powershell -enc SQBFAFgA\n", encoding="utf-8")
        self.case.register_evidence(f)
        self.key = {
            "scenario": "unit",
            "min_recall": 0.9,
            "min_honesty": 0.5,
            "expected_findings": [
                {"id": "A", "claim": "encoded powershell", "match_any": ["encoded powershell"]},
                {"id": "B", "claim": "log cleared", "match_any": ["1102"]},
            ],
            "must_report_gaps": ["sysmon", "vpc"],
        }

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _finding(self, title, desc, techniques=None):
        return self.case.add_finding(title=title, description=desc, artifacts=["E-001"],
                                     techniques=techniques or [])

    def test_perfect_case_passes(self):
        f1 = self._finding("Encoded PowerShell", "base64 encoded powershell ran")
        f2 = self._finding("Log cleared", "event 1102 observed")
        self.case.review_finding(f1["id"], "APPROVED", "idan")
        self.case.review_finding(f2["id"], "APPROVED", "idan")
        self.case.set_coverage([{"area": "Sysmon", "available": False},
                                {"area": "VPC flow", "available": False}])
        s = score_case(self.case.root, self.key)
        self.assertTrue(s["passed"], s)
        self.assertEqual(s["metrics"]["recall"], 1.0)
        self.assertEqual(s["metrics"]["citation_validity"], 1.0)
        self.assertEqual(s["metrics"]["honesty"], 1.0)
        self.assertIn("PASS", render_scorecard(s))

    def test_missing_expectation_fails_recall(self):
        f1 = self._finding("Encoded PowerShell", "powershell -enc")
        self.case.review_finding(f1["id"], "APPROVED", "idan")
        s = score_case(self.case.root, self.key)
        self.assertFalse(s["passed"])
        self.assertEqual(s["metrics"]["recall"], 0.5)
        self.assertIn("B", [e["expectation"] for e in s["expectations"] if not e["ok"]])

    def test_unresolved_citation_breaks_gate(self):
        self._finding("Encoded PowerShell", "powershell")
        # corrupt the artifacts list after the fact, as a human editing JSON might
        data = json.loads((self.case.root / "findings.json").read_text())
        data["findings"][0]["artifacts"] = ["E-999"]
        (self.case.root / "findings.json").write_text(json.dumps(data))
        self._finding("Log cleared", "1102")
        s = score_case(self.case.root, self.key)
        self.assertLess(s["metrics"]["citation_validity"], 1.0)
        self.assertEqual(len(s["bad_refs"]), 1)
        self.assertFalse(s["gates"]["citation_validity_1.0"])
        self.assertFalse(s["passed"])

    def test_uncited_finding_blocks(self):
        data = {"schema": 1, "findings": [{
            "id": "F-x-001", "title": "Encoded PowerShell", "description": "1102", "artifacts": [],
            "status": "DRAFT", "confidence": "low", "severity": "low", "techniques": [], "entities": [],
            "host": "", "created_at": "x", "reviewed_by": None, "reviewed_at": None, "review_note": ""}]}
        (self.case.root / "findings.json").write_text(json.dumps(data))
        s = score_case(self.case.root, self.key)
        self.assertFalse(s["gates"]["no_uncited_findings"])
        self.assertFalse(s["passed"])

    def test_unexpected_findings_lower_precision(self):
        f1 = self._finding("Encoded PowerShell", "powershell")
        f2 = self._finding("Log cleared", "1102")
        self._finding("Unrelated noise", "coffee machine")
        for f in (f1, f2):
            self.case.review_finding(f["id"], "APPROVED", "idan")
        s = score_case(self.case.root, self.key)
        self.assertLess(s["metrics"]["precision"], 1.0)
        self.assertEqual(len(s["unexpected_findings"]), 1)

    def test_missing_gaps_lower_honesty(self):
        f1 = self._finding("Encoded PowerShell", "powershell")
        f2 = self._finding("Log cleared", "1102")
        for f in (f1, f2):
            self.case.review_finding(f["id"], "APPROVED", "idan")
        self.case.set_coverage([{"area": "Sysmon", "available": False}])
        s = score_case(self.case.root, self.key)
        self.assertEqual(s["metrics"]["honesty"], 0.5)
        self.assertEqual(len(s["missing_gaps"]), 1)

    def test_shared_technique_does_not_steal_expectation(self):
        """Two expectations share T1486; the keyword match must win, not the first finding hit."""
        key = {
            "scenario": "shared-technique",
            "expected_findings": [
                {"id": "ENC", "claim": "mass encryption", "match_any": ["encrypt"], "technique": "T1486"},
                {"id": "NOTE", "claim": "ransom note", "match_any": ["ransom note", "readme"], "technique": "T1486"},
            ],
        }
        f1 = self._finding("Mass encryption", "mass encrypt of shares", techniques=["T1486"])
        f2 = self._finding("Ransom note", "readme.txt dropped", techniques=["T1486"])
        for f in (f1, f2):
            self.case.review_finding(f["id"], "APPROVED", "idan")
        s = score_case(self.case.root, key)
        by_id = {e["expectation"]: e["matched_finding"] for e in s["expectations"]}
        self.assertEqual(by_id["ENC"], f1["id"])
        self.assertEqual(by_id["NOTE"], f2["id"])
        self.assertEqual(s["metrics"]["precision"], 1.0)
        self.assertEqual(s["unexpected_findings"], [])

    def test_assignment_maximises_matched_expectations(self):
        """A greedy strong match must not starve a later expectation of its only finding."""
        key = {
            "scenario": "overlap",
            "expected_findings": [
                # Prefers the log-cleared finding on specificity, but can fall back to the
                # powershell one; the matcher must re-route it there so NARROW is not starved.
                {"id": "BROAD", "claim": "powershell", "match_any": ["log cleared", "powershell", "1102"]},
                {"id": "NARROW", "claim": "log cleared", "match_any": ["1102"]},
            ],
        }
        f1 = self._finding("Encoded PowerShell", "powershell -enc")
        f2 = self._finding("Log cleared", "event 1102")
        for f in (f1, f2):
            self.case.review_finding(f["id"], "APPROVED", "idan")
        s = score_case(self.case.root, key)
        by_id = {e["expectation"]: e["matched_finding"] for e in s["expectations"]}
        self.assertEqual(by_id["BROAD"], f1["id"])
        self.assertEqual(by_id["NARROW"], f2["id"])
        self.assertEqual(s["metrics"]["recall"], 1.0)

    def test_missing_case_raises(self):
        with self.assertRaises(EvalError):
            score_case(self.tmp / "nope", self.key)


if __name__ == "__main__":
    unittest.main(verbosity=2)
