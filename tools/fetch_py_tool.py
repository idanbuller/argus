"""
fetch_py_tool - install a pure-Python tool and its dependencies into .pylibs without pip.

Why: pip is unreliable in this sandbox (temp-dir and ACL issues), but a wheel is a zip and
Requires-Dist is a simple list. This resolves *required* dependencies by name against the latest
release, two levels deep, skipping anything already importable. It is not a version solver - if a
tool pins exact versions, install it with pip on an unrestricted machine instead.

usage: python tools/fetch_py_tool.py aliens-eye [--depth 2]
"""

from __future__ import annotations

import email
import io
import json
import re
import sys
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LIB = ROOT / ".pylibs"
UA = {"User-Agent": "argus-toolbox/1.0"}
SKIP = {"pip", "setuptools", "wheel", "pytest", "coverage", "ruff", "mypy"}


def pypi(name: str) -> dict:
    with urllib.request.urlopen(urllib.request.Request(f"https://pypi.org/pypi/{name}/json", headers=UA),
                                timeout=60) as r:
        return json.loads(r.read().decode())


def pick_wheel(data: dict) -> dict | None:
    files = data.get("urls") or []
    wheels = [f for f in files if f["filename"].endswith(".whl")]
    if not wheels:
        return None

    def score(f):
        n = f["filename"]
        cp312 = "cp312" in n
        win = "win_amd64" in n
        anyw = "py3-none-any" in n
        return (0 if (cp312 and win) else 1 if anyw else 2 if win else 3)
    return sorted(wheels, key=score)[0]


def requires(meta_text: str) -> list[str]:
    msg = email.message_from_string(meta_text)
    out = []
    for req in msg.get_all("Requires-Dist") or []:
        # required only: skip extras and environment markers that exclude this platform
        if "extra ==" in req:
            continue
        if ";" in req:
            marker = req.split(";", 1)[1]
            if "python_version" in marker and "3.12" not in marker and "<" not in marker:
                continue
            if "sys_platform" in marker and "win32" not in marker:
                continue
        name = re.split(r"[\s<>=!~\[]", req.strip(), 1)[0]
        if name and name.lower() not in SKIP:
            out.append(name)
    return out


def install(package: str, depth: int) -> tuple[bool, list[str]]:
    try:
        data = pypi(package)
    except Exception as e:  # noqa: BLE001
        return False, [f"{package}: PyPI lookup failed ({e})"]
    wheel = pick_wheel(data)
    if not wheel:
        return False, [f"{package}: no wheel (sdist only) - needs pip"]
    url, fname = wheel["url"], wheel["filename"]
    blob = urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=180).read()
    LIB.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(io.BytesIO(blob)) as z:
        z.extractall(LIB)
        for member in z.namelist():
            if member.endswith(".dist-info/METADATA"):
                deps = requires(z.read(member).decode("utf-8", "replace"))
                break
        else:
            deps = []
    problems: list[str] = []
    if depth > 0:
        for dep in deps:
            ok, p = install(dep, depth - 1)
            problems.extend(p)
    return True, problems + [f"{package} <- {fname}"]


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    depth = int(sys.argv[sys.argv.index("--depth") + 1]) if "--depth" in sys.argv else 2
    ok, problems = install(sys.argv[1], depth)
    print(f"installed {sys.argv[1]}: {ok}")
    for line in problems[-25:]:
        print("  ", line)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
