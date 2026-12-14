#!/usr/bin/env python3
"""
argus-eval - score a finished case against an answer key.

  python evals/run_eval.py <case_id_or_path> <key.json> [--json out.json] [--write]

Exit codes: 0 pass, 1 fail (gates), 2 usage/IO error.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ARGUS = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ARGUS / "mcp" / "case"))

from eval_core import EvalError, render_scorecard, score_case  # noqa: E402
import core  # noqa: E402


def resolve_case(target: str) -> Path:
    p = Path(target).expanduser()
    if p.exists():
        return p.resolve()
    try:
        return core.open_case(target).root
    except core.ArgusError as e:
        raise EvalError(str(e)) from e


def main() -> int:
    ap = argparse.ArgumentParser(prog="argus-eval")
    ap.add_argument("case", help="case id under ARGUS_HOME, or a case directory")
    ap.add_argument("key", help="answer key json")
    ap.add_argument("--json", dest="json_out", default="", help="write the scorecard json here")
    ap.add_argument("--write", action="store_true", help="also save scorecard.md next to the case report")
    args = ap.parse_args()

    try:
        root = resolve_case(args.case)
        key = json.loads(Path(args.key).expanduser().read_text(encoding="utf-8-sig"))
        score = score_case(root, key)
    except (EvalError, OSError, json.JSONDecodeError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2

    card = render_scorecard(score)
    print(card)
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(score, indent=2) + "\n", encoding="utf-8")
        print(f"scorecard json: {args.json_out}")
    if args.write:
        out = root / "reports" / "scorecard.md"
        out.parent.mkdir(exist_ok=True)
        out.write_text(card, encoding="utf-8")
        print(f"scorecard: {out}")
    return 0 if score["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
