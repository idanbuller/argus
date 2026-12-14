"""
readiness - one command that answers "can I use ARGUS right now, and what is missing?"

Checks the build (servers, skills, tools, keys) and the host (Docker, WSL, reboot), then prints a
status table plus the exact next command for anything that is not ready.

usage: python tools/readiness.py
"""

from __future__ import annotations

import importlib
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "mcp" / "toolbox"))
sys.path.insert(0, str(ROOT / "mcp" / "intel"))
sys.path.insert(0, str(ROOT / ".pylibs"))

RESULTS: list[tuple[str, str, str]] = []  # (area, state, detail)


def add(area: str, ok: bool | None, detail: str) -> None:
    state = "OK" if ok is True else "TODO" if ok is False else "INFO"
    RESULTS.append((area, state, detail))


def check_build() -> None:
    servers = 0
    total_tools = 0
    for plane in ("case", "index", "host", "cloud", "detect", "toolbox", "intel", "email", "siem", "timesketch", "memory", "identity", "knowledge", "network"):
        sys.path.insert(0, str(ROOT / "mcp" / plane))
        try:
            mod = importlib.import_module("server")
            n = len(mod.TOOLS)
            servers += 1
            total_tools += n
        except Exception as e:  # noqa: BLE001
            add(f"server {plane}", False, f"failed to load: {type(e).__name__}: {e}")
        finally:
            sys.path.pop(0)
            sys.modules.pop("server", None)
    add("MCP planes", True, f"{servers} servers, {total_tools} tools")

    skills = [p for p in (ROOT / "skills").iterdir() if p.is_dir()]
    try:
        out = subprocess.run([sys.executable, str(ROOT / "tools" / "check_skills.py")],
                             capture_output=True, text=True, timeout=120).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        out = "check failed"
    add("skills", "valid" in out, out)

    try:
        import toolbox_core as tb
        rows = tb.status()
        missing = [r["id"] for r in rows if not r["installed"]]
        add("external tools", not missing, f"{len(rows) - len(missing)}/{len(rows)} installed"
            + (f"; missing {', '.join(missing)}" if missing else ""))
    except Exception as e:  # noqa: BLE001
        add("external tools", False, str(e))

    try:
        import intel_core as ic
        st = ic.provider_status()
        ready = [x["provider"] for x in st if x["configured"]]
        need = list(dict.fromkeys(x["env_var"] for x in st if x["needs_key"] and not x["configured"]))
        add("intel providers", True, f"{len(ready)}/{len(st)} ready" + (f"; missing keys: {', '.join(need)}" if need else ""))
    except Exception as e:  # noqa: BLE001
        add("intel providers", False, str(e))

    last = ROOT / "evals" / "last-run.json"
    if last.exists():
        data = json.loads(last.read_text(encoding="utf-8"))
        passed = sum(1 for c in data if c.get("ok"))
        add("gate (last run)", passed == len(data), f"{passed}/{len(data)} checks passed")
    else:
        add("gate (last run)", None, "never run - python run_all.py")

    cases = [p for p in (ROOT / "cases").iterdir() if (p / "CASE.json").exists()] if (ROOT / "cases").exists() else []
    add("case directories", True, f"{len(cases)} cases under {ROOT / 'cases'}")


def check_host() -> None:
    docker = None
    try:
        p = subprocess.run(["docker", "version", "--format", "{{.Server.Version}}"],
                           capture_output=True, text=True, timeout=20)
        docker = p.stdout.strip() if p.returncode == 0 else None
    except (OSError, subprocess.SubprocessError):
        docker = None
    add("Docker daemon", docker is not None, f"server {docker}" if docker else "not reachable (install/start Docker Desktop)")

    reboot = any(Path(p).exists() for p in (
        r"HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending",
        r"HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired"))
    # registry paths are not files; use the provider instead
    try:
        reboot = bool(subprocess.run(
            ["reg", "query", r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending"],
            capture_output=True, timeout=15).returncode == 0)
    except (OSError, subprocess.SubprocessError):
        pass
    add("reboot pending", not reboot, "reboot required for WSL2" if reboot else "none")

    lab = Path(os.environ.get("ARGUS_LAB_ROOT", str(ROOT / "lab" / "data")))
    add("lab root", lab.exists(), str(lab))


def main() -> int:
    check_build()
    check_host()
    width = max(len(a) for a, _, _ in RESULTS) + 2
    print(f"{'area'.ljust(width)}state  detail")
    print("-" * (width + 70))
    for area, state, detail in RESULTS:
        print(f"{area.ljust(width)}{state:<6} {detail}")
    todo = [r for r in RESULTS if r[1] == "TODO"]
    print()
    if todo:
        print(f"{len(todo)} item(s) still to do - see docs/READY.md for the exact commands")
        return 1
    print("everything the build can verify is green; the remaining step is an ARGUS session (docs/AGENT-RUN.md)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())







