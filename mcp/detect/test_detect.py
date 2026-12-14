"""Tests for the detection plane: Sigma subset parsing, matching, SPL/KQL compilation, coverage."""

import json
import shutil
import sys
import unittest
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent.parent / ".pylibs"))

from detect_core import (DetectError, compile_kql, compile_spl, coverage, load_rule,  # noqa: E402
                         match_many, match_record)

WORK = HERE / ".testwork"

RULE_PS = {
    "title": "Encoded PowerShell command line",
    "id": "a1b2c3d4-0001",
    "tags": ["attack.t1059.001", "attack.execution"],
    "logsource": {"product": "windows", "category": "process_creation"},
    "detection": {
        "selection": {"CommandLine|contains": ["-enc", "-EncodedCommand", "FromBase64String"]},
        "filter": {"User": "svc_backup"},
        "condition": "selection and not filter",
    },
}

RULE_RDP = {
    "title": "RDP logon from unusual host",
    "id": "a1b2c3d4-0002",
    "tags": ["attack.t1021.001"],
    "detection": {
        "sel_rdp": {"EventID": 4624, "LogonType": 10},
        "sel_share": {"EventID": 5140},
        "condition": "1 of sel*",
    },
}

RULE_WILD = {
    "title": "Temp directory execution",
    "id": "a1b2c3d4-0003",
    "tags": ["attack.t1204.002"],
    "detection": {
        "selection": {"Image|contains": "\\Temp\\", "Image|startswith": "C:\\Users\\"},
        "condition": "selection",
    },
}

RECORDS = [
    {"CommandLine": "powershell.exe -nop -w hidden -enc SQBFAFgA", "User": "alice"},
    {"CommandLine": "powershell.exe -enc SQBFAFgA", "User": "svc_backup"},          # filtered
    {"CommandLine": "notepad.exe C:\\notes.txt", "User": "alice"},
    {"EventID": 4624, "LogonType": 10},
    {"EventID": 4624, "LogonType": 3},
    {"EventID": 5140, "ShareName": "IPC$"},
    {"Image": "C:\\Users\\bob\\AppData\\Local\\Temp\\x.exe"},
    {"Image": "C:\\Windows\\System32\\cmd.exe"},
]


class DetectTests(unittest.TestCase):
    def setUp(self):
        self.tmp = WORK / uuid.uuid4().hex
        self.tmp.mkdir(parents=True)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _write(self, name, obj):
        p = self.tmp / name
        if name.endswith(".json"):
            p.write_text(json.dumps(obj), encoding="utf-8")
        else:
            import yaml
            p.write_text(yaml.safe_dump(obj), encoding="utf-8")
        return p

    def test_load_json_and_yaml(self):
        self.assertEqual(load_rule(self._write("r.json", RULE_PS))["title"], RULE_PS["title"])
        self.assertEqual(load_rule(self._write("r.yml", RULE_PS))["title"], RULE_PS["title"])

    def test_load_rejects_non_rule(self):
        with self.assertRaises(DetectError):
            load_rule(self._write("bad.json", {"title": "nothing"}))

    def test_match_contains_or(self):
        self.assertTrue(match_record(RULE_PS, RECORDS[0]))
        self.assertTrue(match_record(RULE_PS, {"CommandLine": "x FromBase64String y"}))

    def test_match_respects_not_filter(self):
        self.assertFalse(match_record(RULE_PS, RECORDS[1]))
        # but the same rule fires for a different user
        self.assertTrue(match_record(RULE_PS, {"CommandLine": "powershell -enc aaa", "User": "bob"}))

    def test_one_of_them(self):
        hit = match_many(RULE_RDP, RECORDS)
        self.assertEqual(set(hit["hit_indexes"]), {3, 5})
        self.assertEqual(hit["hits"], 2)

    def test_startswith_endswith(self):
        self.assertTrue(match_record(RULE_WILD, RECORDS[6]))
        self.assertFalse(match_record(RULE_WILD, {"Image": "D:\\Temp\\x.exe"}))

    def test_spl_shape(self):
        spl = compile_spl(RULE_PS, index="winsec", sourcetype="XmlWinEventLog:Security")
        self.assertIn("index=winsec", spl)
        self.assertIn("sourcetype=", spl)
        self.assertIn('CommandLine="*-enc*"', spl)
        self.assertIn("AND NOT", spl.upper())
        self.assertIn('User="svc_backup"', spl)

    def test_kql_shape(self):
        kql = compile_kql(RULE_PS, table="DeviceProcessEvents")
        self.assertTrue(kql.startswith("DeviceProcessEvents"))
        self.assertIn("contains", kql)
        self.assertIn("not", kql.lower())

    def test_kql_and_semantics_within_selection(self):
        kql = compile_kql(RULE_RDP, table="SecurityEvent")
        self.assertIn("EventID =~ \"4624\"", kql)
        self.assertIn("LogonType =~ \"10\"", kql)
        self.assertIn(" and ", kql)
        self.assertIn(" or ", kql)

    def test_coverage(self):
        cov = coverage([RULE_PS, RULE_RDP], ["T1059.001", "T1021.001", "T1070.001", "T1530"])
        self.assertEqual(cov["covered"], 2)
        self.assertEqual(cov["total"], 4)
        self.assertEqual(cov["coverage_pct"], 50.0)
        self.assertIn("Encoded PowerShell command line", cov["techniques"]["T1059.001"])

    def test_unknown_condition_selection_errors(self):
        bad = dict(RULE_PS)
        bad["detection"] = {"selection": {"a": 1}, "condition": "selection and missing"}
        with self.assertRaises(DetectError):
            match_record(bad, {"a": 1})


if __name__ == "__main__":
    unittest.main(verbosity=2)
