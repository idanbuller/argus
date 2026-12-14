"""Knowledge plane tests: STIX parsing, ranking, citation fields, query safety."""

import importlib.util
import shutil
import sys
import unittest
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORK = ROOT / "evals" / ".testwork"

spec = importlib.util.spec_from_file_location("kc", ROOT / "mcp" / "knowledge" / "knowledge_core.py")
kc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(kc)

STIX = {"objects": [
    {"type": "attack-pattern", "name": "PowerShell",
     "description": "Adversaries may abuse PowerShell commands such as `-enc` to execute code.",
     "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "execution"}],
     "external_references": [{"source_name": "mitre-attack", "external_id": "T1059.001",
                              "url": "https://attack.mitre.org/techniques/T1059/001"}],
     "x_mitre_detection": "Monitor for encoded command lines."},
    {"type": "attack-pattern", "name": "Kerberoasting",
     "description": "Adversaries may request service tickets to crack service account passwords offline.",
     "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "credential-access"}],
     "external_references": [{"source_name": "mitre-attack", "external_id": "T1558.003"}]},
    {"type": "attack-pattern", "name": "Deprecated thing", "revoked": True,
     "external_references": [{"source_name": "mitre-attack", "external_id": "T9999"}]},
    {"type": "malware", "name": "not a technique"},
]}


class KnowledgeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = WORK / uuid.uuid4().hex
        self.tmp.mkdir(parents=True)
        self._orig = kc.DB
        kc.DB = self.tmp / "knowledge.sqlite"

    def tearDown(self):
        kc.DB = self._orig
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_status_before_build(self):
        st = kc.status()
        self.assertFalse(st["indexed"])
        self.assertEqual(st["documents"], 0)

    def test_build_indexes_only_live_techniques(self):
        n = kc.build_attack(STIX)
        self.assertEqual(n, 2)
        st = kc.status()
        self.assertTrue(st["indexed"])
        self.assertEqual(st["documents"], 2)
        self.assertIn("MITRE ATT&CK", st["sources"])

    def test_search_returns_ranked_citations(self):
        kc.build_attack(STIX)
        hits = kc.search("encoded powershell")
        self.assertGreaterEqual(hits["count"], 1)
        top = hits["results"][0]
        self.assertEqual(top["id"], "T1059.001")
        self.assertEqual(top["title"], "PowerShell")
        self.assertIn("attack.mitre.org", top["url"])

    def test_search_by_technique_id(self):
        kc.build_attack(STIX)
        hits = kc.search("T1558.003")
        self.assertEqual(hits["results"][0]["id"], "T1558.003")

    def test_query_with_fts_punctuation_is_safe(self):
        kc.build_attack(STIX)
        hits = kc.search('powershell" OR "x" -- ; DROP TABLE docs')
        self.assertGreaterEqual(hits["count"], 1)  # treated as terms, not syntax

    def test_empty_query_is_refused(self):
        kc.build_attack(STIX)
        with self.assertRaises(kc.KnowledgeError):
            kc.search("   ")

    def test_missing_index_raises(self):
        with self.assertRaises(kc.KnowledgeError):
            kc.search("anything")

    def test_add_local_documents(self):
        kc.build_attack(STIX)
        n = kc.add_documents([{"id": "NOTE-1", "title": "Ransomware playbook", "text": "isolate host, preserve memory",
                               "source": "lab-notes", "kind": "playbook"}])
        self.assertEqual(n, 1)
        hits = kc.search("preserve memory")
        self.assertEqual(hits["results"][0]["source"], "lab-notes")


if __name__ == "__main__":
    unittest.main(verbosity=2)
