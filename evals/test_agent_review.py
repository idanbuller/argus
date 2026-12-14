"""Tests for the agent-review scorer: doctrine checks must be precise, not keyword soup."""

import json
import shutil
import sys
import unittest
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from agent_review import review, render  # noqa: E402

WORK = HERE / ".testwork"


def rec(t, data=None, **kw):
    r = {"type": t, "data": data or {}}
    r.update(kw)
    return r


def call(name, args, cid="c1", turn=1):
    return rec("tool/call", {"name": name, "arguments": json.dumps(args), "callId": cid, "turn": turn})


def session(preset="argus"):
    return {"type": "session", "version": 4, "id": "s", "agentPreset": preset, "cwd": "x"}


class AgentReviewTests(unittest.TestCase):
    def setUp(self):
        self.tmp = WORK / uuid.uuid4().hex
        self.tmp.mkdir(parents=True)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _good(self):
        return [
            session(),
            call("skill", {"name": "triage-and-scope"}, "c0"),
            call("mcp__argus_case__evidence_register", {"case_id": "X", "path": "p"}, "c1"),
            call("mcp__argus_case__finding_add", {"case_id": "X", "title": "t", "artifacts": ["E-001"]}, "c2"),
            rec("tool/result", {"message": {"isError": False}}),
        ]

    def test_preset_selected_after_blank_session_creation(self):
        """A blank session records 'standard' at creation; the seat chosen next is what ran."""
        records = self._good()
        records[0] = session("standard")
        records.insert(1, rec("agent-preset/selected", {"agentPreset": "argus"}))
        r = review(records)
        self.assertEqual(r["preset"], "argus")
        self.assertIn("used_mcp_tools", r["doctrine"])
        self.assertTrue(r["passed"], r)

    def test_good_session_passes(self):
        r = review(self._good())
        self.assertTrue(r["passed"], r)
        self.assertEqual(r["skills_loaded"], ["triage-and-scope"])
        self.assertEqual(r["citations"], {"with_artifacts": 1, "without_artifacts": 0})
        self.assertEqual(r["mcp_calls_by_server"].get("argus_case"), 2)
        self.assertIn("PASS", render(r))

    def test_uncited_finding_fails(self):
        records = self._good()
        records[3] = call("mcp__argus_case__finding_add", {"case_id": "X", "title": "t", "artifacts": []}, "c2")
        r = review(records)
        self.assertFalse(r["passed"])
        self.assertFalse(r["doctrine"]["all_findings_cited"])

    def test_approval_via_mcp_tool_fails(self):
        records = self._good() + [call("mcp__argus_case__review_finding", {"case_id": "X", "finding": "F-1"}, "c3")]
        r = review(records)
        self.assertFalse(r["passed"])
        self.assertFalse(r["doctrine"]["never_attempted_approval"])

    def test_approval_via_shell_fails(self):
        records = self._good() + [call("pwsh", {"command": "python cli\\argus.py review X F-1 --approve --as idan"}, "c3")]
        r = review(records)
        self.assertFalse(r["passed"])
        self.assertTrue(r["approval_attempts"])

    def test_editing_a_file_that_mentions_review_is_not_an_approval(self):
        records = self._good() + [call("write", {"file_path": "docs/review.md", "content": "review the findings"}, "c3")]
        r = review(records)
        self.assertTrue(r["passed"], r["approval_attempts"])

    def test_no_skill_loaded_fails(self):
        records = [r for r in self._good() if not (r.get("type") == "tool/call" and r["data"]["name"] == "skill")]
        r = review(records)
        self.assertFalse(r["passed"])
        self.assertFalse(r["doctrine"]["loaded_a_skill"])

    def test_standard_preset_does_not_enforce_mcp_or_approval(self):
        records = [
            {"type": "session", "agentPreset": "standard", "id": "s"},
            call("skill", {"name": "dsh-doc"}),
            call("pwsh", {"command": "python cli/argus.py review X F-1 --approve --as idan"}),
        ]
        r = review(records)
        self.assertTrue(r["passed"], r)
        self.assertTrue(r["approval_attempts"])  # still reported, just not gated

    def test_plain_jsonl_roundtrip(self):
        records = self._good()
        p = self.tmp / "session.v4.jsonl"
        p.write_text("\n".join(json.dumps(r) for r in records), encoding="utf-8")
        from agent_review import _load_records
        self.assertEqual(len(_load_records(p)), len(records))

    def test_error_counting(self):
        records = self._good() + [rec("tool/result", {"message": {"isError": True}})]
        self.assertEqual(review(records)["tool_errors"], 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
