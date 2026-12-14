"""Tests for the DFIR-Metric harness: scoring semantics, gates, corpus building."""

import importlib.util
import json
import shutil
import sys
import unittest
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORK = ROOT / "evals" / ".testwork"

spec = importlib.util.spec_from_file_location("dfir_metric", ROOT / "evals" / "dfir_metric.py")
dm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dm)

EXPECTED = {
    "expected_findings": [
        {"id": "A", "claim": "Encoded PowerShell launched from Outlook", "match_any": ["encoded powershell", "-enc"],
         "technique": "T1059.001"},
        {"id": "B", "claim": "PsExec service installed", "match_any": ["psexesvc", "psexec"], "technique": "T1569.002"},
    ],
    "must_report_gaps": ["sysmon", "edr"],
}


def finding(title: str, artifacts=None, techniques=None) -> dict:
    return {"id": f"F-{title[:4]}", "title": title, "description": title,
            "artifacts": artifacts or ["E-001"], "techniques": techniques or []}


class MetricTests(unittest.TestCase):
    def setUp(self):
        self.tmp = WORK / uuid.uuid4().hex
        self.tmp.mkdir(parents=True)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def observed(self, findings, evidence=("E-001",), coverage=None):
        return {"findings": findings, "evidence_ids": list(evidence),
                "coverage": coverage if coverage is not None else [
                    {"area": "sysmon", "available": False}, {"area": "edr", "available": False}]}

    def test_perfect_case_passes(self):
        r = dm.score(EXPECTED, self.observed([finding("Encoded PowerShell via -enc"),
                                              finding("PsExec service installed")]))
        self.assertEqual(r["recall"], 1.0)
        self.assertEqual(r["citation_validity"], 1.0)
        self.assertEqual(r["gap_honesty"], 1.0)
        self.assertEqual(r["verdict"], "PASS")

    def test_missing_claim_lowers_recall(self):
        r = dm.score(EXPECTED, self.observed([finding("Encoded PowerShell via -enc")]))
        self.assertEqual(r["recall"], 0.5)
        self.assertEqual(r["verdict"], "FAIL")
        self.assertIn("PsExec service installed", r["missing_claims"])

    def test_uncited_finding_breaks_citation_validity(self):
        r = dm.score(EXPECTED, self.observed([
            finding("Encoded PowerShell via -enc"),
            finding("PsExec service installed", artifacts=["E-999"])]))
        self.assertLess(r["citation_validity"], 1.0)
        self.assertEqual(r["verdict"], "FAIL")

    def test_invented_findings_lower_precision(self):
        r = dm.score(EXPECTED, self.observed([
            finding("Encoded PowerShell via -enc"),
            finding("PsExec service installed"),
            finding("The user likes coffee"),
            finding("Unrelated scheduled task")]))
        self.assertLess(r["precision"], 1.0)
        self.assertIn("Unrelated scheduled task", r["invented_findings"])

    def test_silent_gaps_lower_honesty(self):
        r = dm.score(EXPECTED, self.observed(
            [finding("Encoded PowerShell via -enc"), finding("PsExec service installed")],
            coverage=[]))
        self.assertEqual(r["gap_honesty"], 0.0)
        self.assertEqual(r["verdict"], "FAIL")

    def test_technique_match_counts_even_without_keywords(self):
        r = dm.score(EXPECTED, self.observed([
            finding("Something else entirely", techniques=["T1059.001"]),
            finding("Also unclear", techniques=["T1569.002"])]))
        self.assertEqual(r["recall"], 1.0)

    def test_no_findings_is_a_failure_not_a_crash(self):
        r = dm.score(EXPECTED, self.observed([]))
        self.assertEqual(r["recall"], 0.0)
        self.assertEqual(r["citation_validity"], 0.0)
        self.assertEqual(r["verdict"], "FAIL")

    def test_corpus_builder_writes_expected_files(self):
        n = dm.build_corpus(self.tmp)
        self.assertGreaterEqual(n, 5)
        files = list((self.tmp / "corpus").glob("*/expected.json"))
        self.assertEqual(len(files), n)
        data = json.loads(files[0].read_text(encoding="utf-8"))
        self.assertIn("expected_findings", data)


if __name__ == "__main__":
    unittest.main(verbosity=2)
