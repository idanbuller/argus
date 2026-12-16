"""
run_all - one command that verifies the whole ARGUS build.

Runs: unit tests, skill validation, every lab scenario, and the detection gate.
Exit code 0 only if everything passes. This is the CI gate; it should stay runnable offline.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SUITES = [
    ("unit: case", [sys.executable, "-m", "unittest", "discover", "-s", str(ROOT / "mcp" / "case"), "-p", "test_*.py"]),
    ("unit: index", [sys.executable, "-m", "unittest", "discover", "-s", str(ROOT / "mcp" / "index"), "-p", "test_*.py"]),
    ("unit: cloud", [sys.executable, "-m", "unittest", "discover", "-s", str(ROOT / "mcp" / "cloud"), "-p", "test_*.py"]),
    ("unit: detect", [sys.executable, "-m", "unittest", "discover", "-s", str(ROOT / "mcp" / "detect"), "-p", "test_*.py"]),
    ("unit: evals", [sys.executable, "-m", "unittest", "discover", "-s", str(ROOT / "evals"), "-p", "test_*.py"]),
    ("unit: toolbox", [sys.executable, "-m", "unittest", "discover", "-s", str(ROOT / "mcp" / "toolbox"), "-p", "test_*.py"]),
    ("unit: intel", [sys.executable, "-m", "unittest", "discover", "-s", str(ROOT / "mcp" / "intel"), "-p", "test_*.py"]),
    ("unit: email", [sys.executable, "-m", "unittest", "discover", "-s", str(ROOT / "mcp" / "email"), "-p", "test_*.py"]),
    ("unit: siem", [sys.executable, "-m", "unittest", "discover", "-s", str(ROOT / "mcp" / "siem"), "-p", "test_*.py"]),
    ("unit: timesketch", [sys.executable, "-m", "unittest", "discover", "-s", str(ROOT / "mcp" / "timesketch"), "-p", "test_*.py"]),
    ("unit: memory", [sys.executable, "-m", "unittest", "discover", "-s", str(ROOT / "mcp" / "memory"), "-p", "test_*.py"]),
    ("unit: identity", [sys.executable, "-m", "unittest", "discover", "-s", str(ROOT / "mcp" / "identity"), "-p", "test_*.py"]),
    ("skills", [sys.executable, str(ROOT / "tools" / "check_skills.py")]),
    ("preset preflight", [sys.executable, str(ROOT / "tools" / "check_preset.py")]),
    ("tool status", [sys.executable, "-c", "import sys; sys.path.insert(0, r'include'.replace('include','mcp/toolbox')); import toolbox_core as tb; rows=tb.status(); expect=[r for r in rows if r.get('runnable') and r.get('platform_supported', True)]; missing=[r['id'] for r in expect if not r['installed']]; print('installed %d/%d runnable tools (%d registered, %d manual/other-platform)' % (len(expect)-len(missing), len(expect), len(rows), len(rows)-len(expect))); sys.exit(0 if not missing else 1)"]),
    ("S12 flight recorder", [sys.executable, str(ROOT / "lab" / "scenarios" / "S12-flight-recorder" / "run_s12.py")]),
    ("S13 detections", [sys.executable, str(ROOT / "lab" / "scenarios" / "S13-detections" / "run_detections.py")]),
    ("S14 hunt", [sys.executable, str(ROOT / "lab" / "scenarios" / "S14-hunt" / "run_hunt.py")]),
    ("S01 ransomware", [sys.executable, str(ROOT / "lab" / "run_scenario.py"),
                        str(ROOT / "lab" / "scenarios" / "S01-ransomware")]),
    ("S02 kerberoasting", [sys.executable, str(ROOT / "lab" / "run_scenario.py"),
                           str(ROOT / "lab" / "scenarios" / "S02-kerberoasting")]),
    ("S03 fileless/WMI", [sys.executable, str(ROOT / "lab" / "run_scenario.py"),
                          str(ROOT / "lab" / "scenarios" / "S03-fileless-wmi")]),
    ("S05 wiper/VSS", [sys.executable, str(ROOT / "lab" / "run_scenario.py"),
                       str(ROOT / "lab" / "scenarios" / "S05-wiper-vss")]),
]
CLOUD = ["S06-m365-bec", "S07-azure-runcommand", "S08-aws-key-exfil", "S09-k8s-escape", "S10-gcp-sa", "S11-multicloud"]

# Scenarios that produce a graded case; they exit 0 only when the eval passes.
CASES = [("CFReDS (real image)", str(ROOT / "lab" / "scenarios" / "CFReDS-hacking" / "run_case.py")),
         ("CFReDS comms (real image)", str(ROOT / "lab" / "scenarios" / "CFReDS-hacking" / "run_case_comms.py")),
         ("CFReDS recycle (real image)", str(ROOT / "lab" / "scenarios" / "CFReDS-hacking" / "run_case_recycle.py")),
         ("CFReDS shutdown (real image)", str(ROOT / "lab" / "scenarios" / "CFReDS-hacking" / "run_case_shutdown.py")),
         ("CFReDS last logon (real image)", str(ROOT / "lab" / "scenarios" / "CFReDS-hacking" / "run_case_logon.py")),
         ("S00 pipeline", str(ROOT / "lab" / "scenarios" / "S00-pipeline" / "run_acceptance.py"))]


def run(label: str, cmd: list[str]) -> tuple[bool, str]:
    env = dict(os.environ)
    env.setdefault("PYTHONPATH", f"{ROOT / '.pylibs'}{os.pathsep}{ROOT / '.pysite'}")
    env.setdefault("ARGUS_HOME", str(ROOT / "cases"))
    p = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=1800)
    tail = (p.stdout or "").strip().splitlines()[-1:] or [""]
    ok = p.returncode == 0
    return ok, tail[0][:110]


def main() -> int:
    if "--skip-heavy" in sys.argv:
        # CFReDS hashes a 4.5 GB image and takes ~40 s; skip when iterating on tooling.
        CASES.clear()
    results = []
    for label, cmd in SUITES:
        ok, note = run(label, cmd)
        results.append((label, ok, note))
        print(f"{'PASS' if ok else 'FAIL'}  {label:<22} {note}")

    for scen in CLOUD:
        ok, note = run(scen, [sys.executable, str(ROOT / "lab" / "run_scenario.py"),
                              str(ROOT / "lab" / "scenarios" / scen)])
        results.append((scen, ok, note))
        print(f"{'PASS' if ok else 'FAIL'}  {scen:<22} {note}")

    for label, script in CASES:
        ok, note = run(label, [sys.executable, script])
        results.append((label, ok, note))
        print(f"{'PASS' if ok else 'FAIL'}  {label:<22} {note}")

    failed = [r for r in results if not r[1]]
    print(f"\n{len(results) - len(failed)}/{len(results)} checks passed")
    (ROOT / "evals" / "last-run.json").write_text(
        json.dumps([{"check": c, "ok": ok, "note": n} for c, ok, n in results], indent=2) + "\n", encoding="utf-8")
    return 0 if not failed else 1


if __name__ == "__main__":
    raise SystemExit(main())








