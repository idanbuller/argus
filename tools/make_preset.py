#!/usr/bin/env python3
"""
make_preset - render preset/cordis.patch.yml for this machine from the portable template.

The ARGUS preset is a DSH bundle whose patch has to name absolute paths: the Python
interpreter that runs the MCP servers, this checkout (for the skills root and PYTHONPATH),
and the directory cases live in. Committing those paths would leak the author's machine and
would not work for anyone else, so preset/cordis.patch.yml is generated and git-ignored.
The committed file is preset/cordis.patch.template.yml.

usage:
  python tools/make_preset.py                      # sensible defaults
  python tools/make_preset.py --python C:/Python312/python.exe --cases D:/argus-cases
  python tools/make_preset.py --print              # show the rendered patch, write nothing

Env overrides (useful when you run the lab stack from lab/t1):
  TIMESKETCH_URL, TIMESKETCH_USER, TIMESKETCH_PASSWORD
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = ROOT / "preset" / "cordis.patch.template.yml"
DEFAULT_OUT = ROOT / "preset" / "cordis.patch.yml"


def _posix(path: str | os.PathLike) -> str:
    return Path(path).expanduser().resolve().as_posix()


def render(values: dict[str, str]) -> str:
    text = TEMPLATE.read_text(encoding="utf-8")
    for key, value in values.items():
        text = text.replace("{{" + key + "}}", value)
    # {{model}} and friends are DSH template tokens that must survive untouched.
    leftover = [key for key in values if "{{" + key + "}}" in text]
    if leftover:
        raise SystemExit(f"unfilled placeholder(s) in template: {leftover}")
    return text


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="make_preset", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--python", default=sys.executable,
                    help="interpreter the MCP servers run under (default: the one running this script)")
    ap.add_argument("--cases", default=str(ROOT / "cases"),
                    help="ARGUS_HOME for the preset, i.e. where a session's cases live (default: <repo>/cases)")
    ap.add_argument("--out", default=str(DEFAULT_OUT), help="output path (default: preset/cordis.patch.yml)")
    ap.add_argument("--timesketch-url", default=os.environ.get("TIMESKETCH_URL", "http://127.0.0.1:5000"))
    ap.add_argument("--timesketch-user", default=os.environ.get("TIMESKETCH_USER", "argus"))
    ap.add_argument("--timesketch-password", default=os.environ.get("TIMESKETCH_PASSWORD", "ArgusLab!2026"),
                    help="local lab default; override for anything that is not a throwaway container")
    ap.add_argument("--print", dest="print_only", action="store_true", help="print, do not write")
    args = ap.parse_args(argv)

    if not TEMPLATE.exists():
        print(f"error: template missing: {TEMPLATE}", file=sys.stderr)
        return 2
    python = _posix(args.python)
    if not Path(args.python).exists():
        print(f"warning: --python does not exist: {args.python}", file=sys.stderr)

    cases = _posix(args.cases)
    if not cases.lower().endswith(("/cases", "\\cases")):
        print("note: --cases is not named 'cases'; the preset will still use it as ARGUS_HOME")

    values = {
        "ARGUS_ROOT": _posix(ROOT),
        "ARGUS_HOME": cases,
        "PYTHON": python,
        "PYTHONPATH": os.pathsep.join([_posix(ROOT / ".pylibs"), _posix(ROOT / ".pysite")]),
        "TIMESKETCH_URL": args.timesketch_url,
        "TIMESKETCH_USER": args.timesketch_user,
        "TIMESKETCH_PASSWORD": args.timesketch_password,
    }
    patch = render(values)

    if args.print_only:
        sys.stdout.write(patch)
        return 0

    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(patch, encoding="utf-8")
    Path(cases).mkdir(parents=True, exist_ok=True)
    print(f"wrote {args.out}")
    print(f"  interpreter : {python}")
    print(f"  repository  : {values['ARGUS_ROOT']}")
    print(f"  cases       : {cases}")
    print("next: python tools/check_preset.py   then install the bundle (Plugins > Add plugin -> preset/)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
