"""Smoke + invariant tests for the ARGUS case spine. stdlib unittest only, no MCP needed."""

import json
import shutil
import sys
import unittest
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from core import ArgusError, Case  # noqa: E402

WORK = Path(__file__).resolve().parent / ".testwork"


class CaseSpineTests(unittest.TestCase):
    def setUp(self):
        # NOTE: deliberately not tempfile.TemporaryDirectory - it creates 0o700 dirs,
        # which the DSH file sandbox cannot descend into on Windows. Plain mkdir inherits.
        self.tmp = WORK / uuid.uuid4().hex
        self.tmp.mkdir(parents=True)
        self.base = self.tmp / "cases"
        self.base.mkdir()
        fixture = self.tmp / "artifact.txt"
        fixture.write_text("2026-12-12T02:14:00Z powershell -enc SQBFAFgA\n", encoding="utf-8")
        self.fixture = fixture

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _case(self, cid="INC-2026-1212-001"):
        return Case.init(self.base, cid, "Test intrusion", "idan", scope="two hosts", r_level="R0")

    # ---------------------------------------------------------------- lifecycle
    def test_init_creates_layout_and_is_idempotent_guard(self):
        c = self._case()
        for name in ("CASE.json", "evidence.json", "findings.json", "timeline.json", "coverage.json"):
            self.assertTrue((c.root / name).exists(), name)
        for sub in ("evidence", "extractions", "reports", "audit"):
            self.assertTrue((c.root / sub).is_dir(), sub)
        with self.assertRaises(ArgusError):
            self._case()  # same id twice

    def test_bad_case_id_rejected(self):
        with self.assertRaises(ArgusError):
            Case.init(self.base, "x", "n", "idan")
        with self.assertRaises(ArgusError):
            Case.init(self.base, "bad id with spaces", "n", "idan")

    def test_missing_examiner_rejected(self):
        with self.assertRaises(ArgusError):
            Case.init(self.base, "INC-1", "n", "")

    # ----------------------------------------------------------------- evidence
    def test_register_file_and_verify(self):
        c = self._case()
        ev = c.register_evidence(self.fixture, label="powershell history")
        self.assertEqual(ev["id"], "E-001")
        self.assertEqual(len(ev["sha256"]), 64)
        res = c.verify_evidence()
        self.assertTrue(res["clean"], res)

    def test_register_directory_manifest(self):
        c = self._case()
        d = self.tmp / "tree"
        (d / "sub").mkdir(parents=True)
        (d / "a.txt").write_text("a")
        (d / "sub" / "b.txt").write_text("b")
        ev = c.register_evidence(d)
        self.assertEqual(ev["kind"], "directory")
        self.assertEqual(ev["file_count"], 2)
        self.assertTrue(c.verify_evidence()["clean"])

    def test_copy_into_case_verifies(self):
        c = self._case()
        ev = c.register_evidence(self.fixture, copy_into_case=True)
        stored = Path(ev["stored_path"])
        self.assertTrue(stored.exists())
        self.assertTrue(str(stored).startswith(str(c.root)))
        self.assertTrue(c.verify_evidence()["clean"])

    def test_tamper_detected(self):
        c = self._case()
        c.register_evidence(self.fixture, copy_into_case=True)
        (c.root / "evidence" / "E-001").write_text("tampered", encoding="utf-8")
        res = c.verify_evidence()
        self.assertFalse(res["clean"])
        self.assertEqual(len(res["mismatched"]), 1)

    # ------------------------------------------------------- citation gate (key)
    def test_finding_without_artifacts_rejected(self):
        c = self._case()
        with self.assertRaisesRegex(ArgusError, "citation gate"):
            c.add_finding("Domain admin compromised", "Attacker dumped NTDS.", artifacts=[])

    def test_finding_with_unknown_artifact_rejected(self):
        c = self._case()
        with self.assertRaisesRegex(ArgusError, "does not resolve"):
            c.add_finding("Made up", "No evidence.", artifacts=["E-999"])

    def test_finding_with_valid_artifact_is_draft(self):
        c = self._case()
        c.register_evidence(self.fixture)
        f = c.add_finding(
            "Encoded PowerShell execution",
            "A base64-encoded PowerShell command was written to the console history.",
            artifacts=["E-001"],
            techniques=["T1059.001"],
            severity="high",
        )
        self.assertEqual(f["status"], "DRAFT")
        self.assertTrue(f["id"].startswith("F-idan-"))
        self.assertEqual(c.list_findings("DRAFT")[0]["id"], f["id"])

    def test_finding_ref_with_fragment_resolves(self):
        c = self._case()
        c.register_evidence(self.fixture)
        f = c.add_finding("t", "d", artifacts=["E-001#artifact.txt", "E-001:0x1f"])
        self.assertEqual(len(f["artifacts"]), 2)

    # ------------------------------------------------------------------- review
    def test_human_review_requires_named_reviewer(self):
        c = self._case()
        c.register_evidence(self.fixture)
        f = c.add_finding("t", "d", artifacts=["E-001"])
        with self.assertRaises(ArgusError):
            c.review_finding(f["id"], "APPROVED", reviewer="")
        with self.assertRaises(ArgusError):
            c.review_finding(f["id"], "APPROVED", reviewer="argus")
        ok = c.review_finding(f["id"], "APPROVED", reviewer="idan", note="checked MFT")
        self.assertEqual(ok["status"], "APPROVED")
        self.assertEqual(ok["reviewed_by"], "idan")
        log = (c.root / "approvals.jsonl").read_text(encoding="utf-8")
        self.assertIn("APPROVED", log)

    def test_review_bad_decision(self):
        c = self._case()
        c.register_evidence(self.fixture)
        f = c.add_finding("t", "d", artifacts=["E-001"])
        with self.assertRaises(ArgusError):
            c.review_finding(f["id"], "MAYBE", reviewer="idan")

    # ----------------------------------------------------------------- timeline
    def test_timeline_requires_citation_and_sorts(self):
        c = self._case()
        c.register_evidence(self.fixture)
        with self.assertRaises(ArgusError):
            c.add_timeline("2026-12-12T02:14:00Z", "evtx", "logon", artifacts=[])
        c.add_timeline("2026-12-12T02:20:00Z", "evtx", "PsExec service", artifacts=["E-001"], host="WIN10-01")
        c.add_timeline("2026-12-12T02:14:00Z", "evtx", "4624 type 3", artifacts=["E-001"], host="WIN10-01")
        rows = c.query_timeline()
        self.assertEqual([r["timestamp"] for r in rows],
                         ["2026-12-12T02:14:00Z", "2026-12-12T02:20:00Z"])
        self.assertEqual(len(c.query_timeline(start="2026-12-12T02:15:00Z")), 1)
        self.assertEqual(len(c.query_timeline(contains="psexec")), 1)

    # ----------------------------------------------------------------- coverage
    def test_coverage_gaps_appear_in_report(self):
        c = self._case()
        c.register_evidence(self.fixture)
        f = c.add_finding("t", "d", artifacts=["E-001"])
        c.review_finding(f["id"], "APPROVED", reviewer="idan")
        c.set_coverage([
            {"area": "AWS CloudTrail", "expected": "org trail, 90d", "available": False,
             "gap": "trail disabled 2026-11", "impact": "cannot scope API calls"},
            {"area": "Sysmon", "expected": "all hosts", "available": True},
        ])
        md = c.render_report("full")
        self.assertIn("Limitations and evidence gaps", md)
        self.assertIn("AWS CloudTrail", md)
        self.assertIn("cannot scope API calls", md)
        self.assertIn("F-idan-001", md)
        self.assertIn("APPROVED", md)
        exec_md = c.render_report("executive")
        self.assertIn("AWS CloudTrail", exec_md)
        tl_md = c.render_report("timeline")
        self.assertIn("## Timeline", tl_md)

    # ------------------------------------------------------------------ bundles
    def test_bundle_roundtrip_and_tamper(self):
        c = self._case()
        c.register_evidence(self.fixture, copy_into_case=True)
        c.add_finding("t", "d", artifacts=["E-001"])
        out = c.export_bundle(self.tmp / "bundle")
        v = Case.verify_bundle(out["dest"])
        self.assertTrue(v["clean"], v)

        # tamper with a finding inside the bundle
        p = Path(out["dest"]) / "findings.json"
        data = json.loads(p.read_text(encoding="utf-8"))
        data["findings"][0]["description"] = "rewritten after export"
        p.write_text(json.dumps(data), encoding="utf-8")
        v2 = Case.verify_bundle(out["dest"])
        self.assertFalse(v2["clean"])
        self.assertEqual(v2["mismatched"][0]["path"], "findings.json")

    def test_bundle_ignores_directories_inside_reports(self):
        """Regression: exporting into <case>/reports must not try to copy the bundle dir itself."""
        c = self._case()
        c.register_evidence(self.fixture)
        (c.root / "reports" / "note.md").write_text("# note\n", encoding="utf-8")
        out = c.export_bundle(c.root / "reports" / "bundle")
        v = Case.verify_bundle(out["dest"])
        self.assertTrue(v["clean"], v)
        self.assertTrue(any(f["path"] == "reports/note.md" for f in
                            json.loads((Path(out["dest"]) / "bundle.manifest.json").read_text())["files"]))
        self.assertFalse(any(f["path"] == "reports/bundle" for f in
                             json.loads((Path(out["dest"]) / "bundle.manifest.json").read_text())["files"]))

    def test_audit_trail_is_append_only_and_records_actions(self):
        c = self._case()
        c.register_evidence(self.fixture)
        c.add_finding("t", "d", artifacts=["E-001"])
        lines = (c.root / "actions.jsonl").read_text(encoding="utf-8").strip().splitlines()
        actions = [json.loads(l)["action"] for l in lines]
        self.assertEqual(actions[0], "case_init")
        self.assertIn("evidence_register", actions)
        self.assertIn("finding_add", actions)


if __name__ == "__main__":
    unittest.main(verbosity=2)
