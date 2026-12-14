"""Memory plane tests: plugin allowlist, missing image, Docker-unavailable honesty."""

import shutil
import sys
import unittest
import uuid
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import memory_core as mc  # noqa: E402

WORK = HERE / ".testwork"


class MemoryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = WORK / uuid.uuid4().hex
        self.tmp.mkdir(parents=True)
        self.img = self.tmp / "mem.raw"
        self.img.write_bytes(b"\x00" * 4096)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_unknown_plugin_refused(self):
        with self.assertRaises(mc.MemoryError_):
            mc.run_plugin(str(self.img), "windows.hashdump-everything")

    def test_missing_image_refused(self):
        with self.assertRaises(mc.MemoryError_):
            mc.run_plugin(str(self.tmp / "nope.raw"), "windows.pslist")

    def test_docker_unavailable_is_explicit(self):
        with mock.patch.object(mc, "_docker_ok", return_value=False):
            with self.assertRaises(mc.MemoryError_) as ctx:
                mc.run_plugin(str(self.img), "windows.info")
        self.assertIn("Docker", str(ctx.exception))

    def test_command_is_built_read_only_and_returned(self):
        class R:
            returncode = 0
            stdout = "PID  PPID  ImageFileName\n4  0  System\n"
            stderr = ""
        with mock.patch.object(mc, "_docker_ok", return_value=True), \
             mock.patch.object(mc.subprocess, "run", return_value=R()) as run:
            out = mc.run_plugin(str(self.img), "windows.pslist")
        cmd = run.call_args[0][0]
        self.assertIn("-v", cmd)
        self.assertTrue(any(":ro" in c for c in cmd))
        self.assertIn("windows.pslist", cmd)
        self.assertEqual(out["plugin"], "windows.pslist")
        self.assertIn("System", out["stdout"])
        self.assertIn("docker run", out["command"])

    def test_status_shape(self):
        with mock.patch.object(mc, "_docker_ok", return_value=True), \
             mock.patch.object(mc.subprocess, "run", return_value=type("R", (), {"returncode": 0})()):
            st = mc.status()
        self.assertTrue(st["docker"])
        self.assertIn("windows.malfind", st["plugins"])

    def test_plugin_list_has_purpose(self):
        rows = mc.list_plugins()
        self.assertTrue(all(r["purpose"] for r in rows))
        self.assertGreaterEqual(len(rows), 10)


if __name__ == "__main__":
    unittest.main(verbosity=2)
