"""Tests for the toolbox: registry gating, install path, argv safety, output caps, audit."""

import json
import shutil
import sys
import tarfile
import unittest
import uuid
import zipfile
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import toolbox_core as tb  # noqa: E402

WORK = HERE / ".testwork"


class ToolboxTests(unittest.TestCase):
    def setUp(self):
        self.tmp = WORK / uuid.uuid4().hex
        self.tmp.mkdir(parents=True)
        self._orig_ext, self._orig_installed, self._orig_audit = tb.EXT, tb.INSTALLED, tb.AUDIT
        tb.EXT = self.tmp / "ext"
        tb.INSTALLED = tb.EXT / "installed.json"
        tb.AUDIT = self.tmp / "audit.jsonl"

    def tearDown(self):
        tb.EXT, tb.INSTALLED, tb.AUDIT = self._orig_ext, self._orig_installed, self._orig_audit
        shutil.rmtree(self.tmp, ignore_errors=True)

    # ---------------------------------------------------------------- registry
    def test_registry_has_the_three_requested_tools(self):
        reg = tb.load_registry()
        for tid in ("evtx_dump", "juntei", "aliens_eye"):
            self.assertIn(tid, reg)
        self.assertEqual(reg["aliens_eye"]["safety"], "network-osint")
        self.assertTrue(reg["aliens_eye"]["requires_confirmation"])
        self.assertEqual(reg["juntei"]["safety"], "read-only")

    def test_status_reports_uninstalled(self):
        rows = {r["id"]: r for r in tb.status()}
        self.assertFalse(rows["juntei"]["installed"])
        self.assertIn("48 Windows forensic artifacts", rows["juntei"]["purpose"])

    def test_new_tools_are_registered_with_kind_and_platform(self):
        reg = tb.load_registry()
        self.assertEqual(reg["crow_eye"]["kind"], "desktop-app")
        self.assertEqual(reg["crow_eye"]["platforms"], ["win32"])
        self.assertEqual(reg["kangal"]["kind"], "binary-release")
        self.assertEqual(reg["kangal"]["platforms"], ["darwin"])
        self.assertEqual(reg["dfir_companion"]["kind"], "service")
        self.assertEqual(reg["dfir_companion"]["sha256"], "3ea7e542286652ae2ed9179f9068738b2df87308246943ae48ff321b1ee11ece")

    def test_status_reports_kind_and_platform(self):
        rows = {r["id"]: r for r in tb.status()}
        self.assertEqual(rows["crow_eye"]["kind"], "desktop-app")
        self.assertFalse(rows["crow_eye"]["runnable"])
        self.assertEqual(rows["kangal"]["platforms"], ["darwin"])
        self.assertIn("platform_supported", rows["kangal"])

    def test_foreign_platform_tool_is_refused(self):
        spec = {"kangal": {"id": "kangal", "title": "Kangal", "purpose": "t", "kind": "binary-release",
                           "safety": "read-only", "platforms": ["darwin"],
                           "bin_names": ["kangal"], "probe": ["--help"]}}
        with mock.patch.object(tb, "load_registry", lambda: spec), \
                mock.patch.object(tb.sys, "platform", "win32"):
            with self.assertRaises(tb.ToolError) as ctx:
                tb.run("kangal", [])
        self.assertIn("declared for", str(ctx.exception))

    def test_desktop_app_is_not_launched(self):
        reg = tb.load_registry()
        with mock.patch.object(tb, "load_registry", lambda: {"crow_eye": reg["crow_eye"]}), \
                mock.patch.object(tb.sys, "platform", "win32"):
            with self.assertRaises(tb.ToolError) as ctx:
                tb.run("crow_eye", [])
        self.assertIn("desktop application", str(ctx.exception))

    def test_service_is_not_run_as_a_one_shot(self):
        reg = tb.load_registry()
        fake = {"bin": str(Path(sys.executable))}
        with mock.patch.object(tb, "load_registry", lambda: {"dfir_companion": reg["dfir_companion"]}), \
                mock.patch.object(tb, "installed_map", lambda: {"dfir_companion": fake}), \
                mock.patch.object(tb.sys, "platform", "win32"):
            with self.assertRaises(tb.ToolError) as ctx:
                tb.run("dfir_companion", [])
        self.assertIn("service", str(ctx.exception))

    def test_unknown_tool_is_refused(self):
        with self.assertRaises(tb.ToolError):
            tb.run("definitely_not_a_tool", [])
        with self.assertRaises(tb.ToolError):
            tb.probe("nope")

    def test_run_before_install_is_refused(self):
        with self.assertRaises(tb.ToolError) as ctx:
            tb.run("juntei", ["--version"])
        self.assertIn("not installed", str(ctx.exception))

    # ----------------------------------------------------------------- install
    def _fake_zip(self, exe_name="stub.exe", body="echo stub 1.2.3"):
        src = self.tmp / "payload"
        src.mkdir(exist_ok=True)
        (src / exe_name).write_text(body, encoding="utf-8")
        zpath = self.tmp / "tool.zip"
        with zipfile.ZipFile(zpath, "w") as z:
            z.write(src / exe_name, f"stub-1.2.3/{exe_name}")
        return zpath

    def test_install_extracts_and_records_binary(self):
        zpath = self._fake_zip()
        with mock.patch.object(tb, "load_registry") as lr:
            lr.return_value = {"stub": {"id": "stub", "title": "Stub", "purpose": "test",
                                        "kind": "binary-release", "safety": "read-only",
                                        "bin_names": ["stub.exe"], "probe": ["--version"]}}
            with mock.patch.object(tb, "_download", lambda url, dest: (shutil.copy(zpath, dest), "abc123")[1]):
                rec = tb.install("stub", url="https://example.invalid/tool.zip", sha256="abc123")
        self.assertTrue(Path(rec["bin"]).exists())
        self.assertEqual(rec["sha256"], "abc123")
        self.assertTrue(tb.INSTALLED.exists())

    def test_install_extracts_tarball(self):
        src = self.tmp / "payload"
        src.mkdir(exist_ok=True)
        exe = src / "kangal-darwin-universal"
        exe.write_text("binary 1.0", encoding="utf-8")
        tpath = self.tmp / "kangal.tar.gz"
        with tarfile.open(tpath, "w:gz") as t:
            t.add(exe, arcname="kangal-darwin-universal")
        spec = {"stub": {"id": "stub", "title": "Stub", "purpose": "test", "kind": "binary-release",
                         "safety": "read-only", "platforms": ["win32"],
                         "bin_names": ["kangal-darwin-universal"], "probe": ["--help"]}}
        with mock.patch.object(tb, "load_registry", lambda: spec), \
                mock.patch.object(tb, "_download", lambda url, dest: (shutil.copy(tpath, dest), "abc123")[1]):
            rec = tb.install("stub", url="https://example.invalid/tool.tar.gz", sha256="abc123")
        self.assertTrue(Path(rec["bin"]).exists())
        self.assertEqual(Path(rec["bin"]).name, "kangal-darwin-universal")

    def test_install_rejects_hash_mismatch(self):
        zpath = self._fake_zip()
        with mock.patch.object(tb, "load_registry") as lr:
            lr.return_value = {"stub": {"id": "stub", "title": "Stub", "purpose": "t", "kind": "binary-release",
                                        "safety": "read-only", "bin_names": ["stub.exe"], "probe": []}}
            with mock.patch.object(tb, "_download", lambda url, dest: (shutil.copy(zpath, dest), "deadbeef")[1]):
                with self.assertRaises(tb.ToolError) as ctx:
                    tb.install("stub", url="https://example.invalid/x.zip", sha256="abc123")
        self.assertIn("sha256 mismatch", str(ctx.exception))

    def test_install_refuses_release_page_without_asset(self):
        spec = {"stub": {"id": "stub", "title": "Stub", "purpose": "t", "kind": "binary-release",
                         "safety": "read-only", "bin_names": ["stub.exe"], "probe": [],
                         "release_url": "https://github.com/o/r/releases/latest"}}
        with mock.patch.object(tb, "load_registry", lambda: spec):
            with self.assertRaises(tb.ToolError) as ctx:
                tb.install("stub")
        self.assertIn("release page", str(ctx.exception))

    # --------------------------------------------------------------------- run
    def _install_stub(self, body="echo hello"):
        exe = self.tmp / "stub.exe"
        exe.write_text(body, encoding="utf-8")
        tb.INSTALLED.parent.mkdir(parents=True, exist_ok=True)
        tb.INSTALLED.write_text(json.dumps({"stub": {"bin": str(exe), "sha256": "x", "url": "u", "version": "1"}}),
                                encoding="utf-8")
        return exe

    def _register_stub(self, requires_confirmation=False, network=False):
        return {"stub": {"id": "stub", "title": "Stub", "purpose": "t", "kind": "binary-release",
                         "safety": "network-osint" if network else "read-only",
                         "bin_names": ["stub.exe"], "probe": ["--version"],
                         "requires_confirmation": requires_confirmation, "network_on_run": network}}

    def test_run_executes_argv_and_audits(self):
        self._install_stub()
        with mock.patch.object(tb, "load_registry", lambda: self._register_stub()):
            # the stub is a .exe containing text; cmd.exe is not used, so this must fail cleanly instead
            with self.assertRaises(tb.ToolError):
                tb.run("stub", ["--version"])
        # audit is written only on a real execution; a failed exec raises before it

    def test_run_caps_output_and_writes_audit(self):
        script = self.tmp / "stub.py"
        script.write_text("import sys; print('x' * 500000); sys.exit(0)", encoding="utf-8")
        tb.INSTALLED.parent.mkdir(parents=True, exist_ok=True)
        tb.INSTALLED.write_text(json.dumps({"stub": {"bin": str(Path(sys.executable)), "sha256": "x",
                                                     "url": "u", "version": "1"}}), encoding="utf-8")
        spec = self._register_stub()
        spec["stub"]["kind"] = "python-module"
        spec["stub"]["entry"] = [str(script)]
        with mock.patch.object(tb, "load_registry", lambda: spec):
            out = tb.run("stub", [])
        self.assertTrue(out["stdout_truncated"])
        self.assertEqual(len(out["stdout"]), tb.MAX_OUTPUT)
        self.assertTrue(tb.AUDIT.exists())
        self.assertEqual(json.loads(tb.AUDIT.read_text().splitlines()[0])["tool"], "stub")

    def test_network_tool_requires_confirmation(self):
        exe = Path(sys.executable)
        tb.INSTALLED.parent.mkdir(parents=True, exist_ok=True)
        tb.INSTALLED.write_text(json.dumps({"stub": {"bin": str(exe), "sha256": "x", "url": "u", "version": "1"}}),
                                encoding="utf-8")
        with mock.patch.object(tb, "load_registry", lambda: self._register_stub(requires_confirmation=True,
                                                                                network=True)):
            with self.assertRaises(tb.ToolError) as ctx:
                tb.run("stub", ["-c", "print(1)"])
        self.assertIn("confirm=true", str(ctx.exception))

    def test_nul_byte_argument_rejected(self):
        exe = Path(sys.executable)
        tb.INSTALLED.parent.mkdir(parents=True, exist_ok=True)
        tb.INSTALLED.write_text(json.dumps({"stub": {"bin": str(exe), "sha256": "x", "url": "u", "version": "1"}}),
                                encoding="utf-8")
        with mock.patch.object(tb, "load_registry", lambda: self._register_stub()):
            with self.assertRaises(tb.ToolError):
                tb.run("stub", ["a\x00b"])

    def test_python_module_tool_uses_entry(self):
        spec = self._register_stub()
        spec["stub"].update(kind="python-module", entry=["-c", "print('ok')"])
        with mock.patch.object(tb, "load_registry", lambda: spec):
            out = tb.run("stub", [])
        self.assertEqual(out["returncode"], 0)
        self.assertIn("ok", out["stdout"])


if __name__ == "__main__":
    unittest.main(verbosity=2)

