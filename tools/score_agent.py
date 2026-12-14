#!/usr/bin/env python3
"""
score_agent - find the newest ARGUS-preset DSH session and score it with agent_review.

The case eval (evals/run_eval.py) scores the case. This scores the *agent*: it needs a
session whose log records agentPreset == argus, i.e. one created with the ARGUS preset.
Headless (`dsh headless`) cannot produce one - it refuses sessions under a named preset -
so the session has to come from the GUI.

usage:
  python tools/score_agent.py                 # newest argus session, write evals/agent-review.json
  python tools/score_agent.py --list          # list every session and its preset, score nothing
  python tools/score_agent.py <session-dir>   # score a specific session explicitly

exit: 0 pass, 1 doctrine violations, 2 unreadable input, 3 no argus session found
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "evals"))
sys.path.insert(0, str(ROOT / ".pylibs"))

try:
    import zstandard  # noqa: E402
except Exception as exc:  # noqa: BLE001
    raise SystemExit(f"error: zstandard missing from .pylibs: {exc}") from exc

import agent_review  # noqa: E402


def _sessions_root() -> Path:
    home = os.environ.get("DSH_HOME")
    if not home:
        raise SystemExit("error: DSH_HOME is not set")
    return Path(home) / "sessions"


def _records(log: Path) -> list[dict]:
    with log.open("rb") as fh:
        data = zstandard.ZstdDecompressor().stream_reader(fh).read().decode("utf-8")
    return [json.loads(line) for line in data.splitlines() if line.strip()]


def _preset(records: list[dict]) -> str | None:
    preset = None
    for r in records:
        if r.get("type") == "session" and r.get("agentPreset"):
            ap = r["agentPreset"]
            preset = ap if isinstance(ap, str) else ap.get("id")
    # A session created blank records agentPreset "standard" at creation, then records the
    # seat the user actually picked; the last selection wins. Field name is agentPreset.
    for r in records:
        if r.get("type") == "agent-preset/selected" and isinstance(r.get("data"), dict):
            selected = r["data"].get("agentPreset") or r["data"].get("preset") or r["data"].get("id")
            if isinstance(selected, str) and selected:
                preset = selected
    return preset


def survey() -> list[dict]:
    root = _sessions_root()
    found: list[dict] = []
    for log in sorted(root.rglob("session*.jsonl.zstd")):
        try:
            records = _records(log)
        except Exception:  # noqa: BLE001
            continue
        found.append({
            "log": log,
            "dir": log.parent,
            "mtime": log.stat().st_mtime,
            "preset": _preset(records),
            "records": records,
        })
    return found


def main() -> int:
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    sessions = survey()

    if "--list" in sys.argv:
        for s in sorted(sessions, key=lambda x: x["mtime"], reverse=True):
            print(f"{s['preset'] or '-':12s} {s['dir'].name:48s} {s['log'].stat().st_size:>9,} bytes")
        return 0

    if args:
        target = Path(args[0]).expanduser()
        if not target.exists():
            print(f"error: no such session: {target}", file=sys.stderr)
            return 2
        for s in sessions:
            if s["dir"] == target.resolve() or s["log"] == target.resolve():
                return _score(s)
        # Not under DSH_HOME: score it directly.
        try:
            records = agent_review._load_records(target)
        except (FileNotFoundError, RuntimeError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        return _score({"log": target, "dir": target if target.is_dir() else target.parent,
                       "preset": _preset(records), "records": records})

    argus = [s for s in sessions if s["preset"] and "argus" in s["preset"].lower()]
    if not argus:
        print("No ARGUS session exists yet.", file=sys.stderr)
        print("", file=sys.stderr)
        print("A session's preset is fixed when it is created, and only the GUI can create one:", file=sys.stderr)
        print("  1. New session", file=sys.stderr)
        print("  2. Preset -> ARGUS", file=sys.stderr)
        print("  3. Paste the case task, then re-run: python tools/score_agent.py", file=sys.stderr)
        print("", file=sys.stderr)
        print(f"Scanned {len(sessions)} session log(s) under {_sessions_root()}; presets:", file=sys.stderr)
        for s in sorted(sessions, key=lambda x: x["mtime"], reverse=True)[:10]:
            print(f"  {s['preset'] or '-':12s} {s['dir'].name}", file=sys.stderr)
        return 3

    newest = max(argus, key=lambda x: x["mtime"])
    print(f"scoring: {newest['dir'].name}  (preset={newest['preset']})", file=sys.stderr)
    return _score(newest)


def _score(s: dict) -> int:
    r = agent_review.review(s["records"])
    print(agent_review.render(r))
    out = ROOT / "evals" / "agent-review.json"
    out.write_text(json.dumps(r, indent=2) + "\n", encoding="utf-8")
    print(f"json: {out}")
    return 0 if r["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
