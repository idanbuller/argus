"""Identity plane tests: parsing, nested group expansion, command safety. No live DC needed."""

import shutil
import sys
import unittest
import uuid
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import identity_core as ic  # noqa: E402

WORK = HERE / ".testwork"


class IdentityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = WORK / uuid.uuid4().hex
        self.tmp.mkdir(parents=True)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_users_are_sorted_and_deduplicated(self):
        with mock.patch.object(ic, "_exec", return_value="bob\nalice\nbob\n\n"):
            self.assertEqual(ic.users(), ["alice", "bob"])

    def test_group_name_injection_is_refused(self):
        with self.assertRaises(ic.IdentityError):
            ic.group_members("Domain Admins'; rm -rf /")

    def test_spn_parsing_skips_krbtgt(self):
        ldb = (
            "dn: CN=svc-sql,CN=Users,DC=corp,DC=lab\n"
            "sAMAccountName: svc-sql\n"
            "servicePrincipalName: MSSQLSvc/sql01.corp.lab:1433\n"
            "\n"
            "dn: CN=krbtgt,CN=Users,DC=corp,DC=lab\n"
            "sAMAccountName: krbtgt\n"
            "servicePrincipalName: kadmin/changepw\n"
        )
        with mock.patch.object(ic, "_exec", return_value=ldb):
            rows = ic.spns()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["account"], "svc-sql")
        self.assertIn("MSSQLSvc/sql01.corp.lab:1433", rows[0]["spns"])

    def test_no_preauth_parsing(self):
        ldb = "dn: CN=legacy-svc,CN=Users,DC=corp,DC=lab\nsAMAccountName: legacy-svc\n"
        with mock.patch.object(ic, "_exec", return_value=ldb):
            self.assertEqual(ic.no_preauth(), ["legacy-svc"])

    def test_privileged_expands_nested_groups(self):
        groups = ["Domain Admins", "Tier1-Admin", "Helpdesk"]

        def fake_exec(cmd: str, timeout: int = 60) -> str:
            # order matters: "group listmembers" contains "group list"
            if "listmembers 'Domain Admins'" in cmd:
                return "Administrator\nTier1-Admin\n"
            if "listmembers 'Tier1-Admin'" in cmd:
                return "bob\n"
            if "listmembers 'Helpdesk'" in cmd:
                return "alice\n"
            if "group list" in cmd:
                return "\n".join(groups)
            return ""

        with mock.patch.object(ic, "_exec", side_effect=fake_exec):
            out = ic.privileged()
        self.assertIn("bob", out["members_by_group"]["Domain Admins"])
        self.assertIn("Tier1-Admin", out["members_by_group"]["Domain Admins"])
        self.assertIn("Tier1-Admin", out["groups_expanded"])

    def test_status_reports_unreachable_without_docker(self):
        with mock.patch.object(shutil, "which", return_value=None):
            ok, detail = ic.status()
        self.assertFalse(ok)
        self.assertIn("docker", detail.lower())

    def test_command_failure_without_output_raises(self):
        class R:
            returncode = 1
            stdout = ""
            stderr = "boom"
        with mock.patch.object(ic.subprocess, "run", return_value=R()):
            with self.assertRaises(ic.IdentityError):
                ic.users()


if __name__ == "__main__":
    unittest.main(verbosity=2)

