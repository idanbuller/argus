#!/usr/bin/env python3
"""
argus - the human-only CLI. Deliberately NOT exposed to the agent over MCP.

Everything a model must never do to its own work lives here:
  * approve / reject / contest a finding
  * raise or lower the case autonomy level (R0-R3)
  * verify evidence and export a bundle
  * render a report

Usage:
  python cli/argus.py list
  python cli/argus.py info         INC-2026-1212-001
  python cli/argus.py findings     INC-2026-1212-001 --status DRAFT
  python cli/argus.py review       INC-2026-1212-001 F-idan-001 --approve --as idan --note "checked $UsnJrnl"
  python cli/argus.py level        INC-2026-1212-001 R1 --as idan
  python cli/argus.py verify       INC-2026-1212-001
  python cli/argus.py export       INC-2026-1212-001 E:\\ArgusLab\\exports\\INC-001-v1
  python cli/argus.py verify-bundle E:\\ArgusLab\\exports\\INC-001-v1
  python cli/argus.py report       INC-2026-1212-001 --profile executive
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "mcp" / "case"))
import core  # noqa: E402
from core import ArgusError, Case  # noqa: E402


def _case(case_id: str) -> Case:
    return core.open_case(case_id)


def cmd_list(_: argparse.Namespace) -> int:
    base = core.case_root_from_env()
    print(f"ARGUS_HOME = {base}")
    if not base.exists():
        return 0
    for d in sorted(p for p in base.iterdir() if (p / "CASE.json").exists()):
        m = json.loads((d / "CASE.json").read_text(encoding="utf-8"))
        print(f"  {m['case_id']:<28} {m['status']:<8} {m['r_level']:<3} {m['name']}")
    return 0


def cmd_new(a: argparse.Namespace) -> int:
    base = core.case_root_from_env()
    case = Case.init(base, a.case, a.name, a.s, scope=a.scope, r_level=a.level)
    print(f"created {case.info()['case_id']} at {case.root}")
    print(f"  examiner: {a.s}   autonomy: {a.level}   scope: {a.scope or '(none)'}")
    print("next: register evidence with `evidence_register` before parsing it.")
    return 0


def cmd_info(a: argparse.Namespace) -> int:
    print(json.dumps(_case(a.case).info(), indent=2))
    return 0


def cmd_findings(a: argparse.Namespace) -> int:
    rows = _case(a.case).list_findings(status=a.status, limit=a.limit)
    if not rows:
        print("no findings")
        return 0
    for f in rows:
        print(f"{f['id']:<16} {f['status']:<10} {f['severity']:<8} {f['title'][:70]}")
        print(f"{'':16} cite: {', '.join(f['artifacts'])}")
    return 0


def cmd_review(a: argparse.Namespace) -> int:
    decision = "APPROVED" if a.approve else "REJECTED" if a.reject else "CONTESTED"
    c = _case(a.case)
    f = c.review_finding(a.finding, decision, reviewer=a.s, note=a.note or "")
    print(json.dumps({"id": f["id"], "status": f["status"], "reviewer": f["reviewed_by"],
                      "at": f["reviewed_at"], "note": f["review_note"]}, indent=2))
    return 0


def cmd_level(a: argparse.Namespace) -> int:
    c = _case(a.case)
    level = a.level.upper()
    if level not in core.VALID_R:
        raise ArgusError(f"level must be one of {sorted(core.VALID_R)}")
    meta = json.loads((c.root / "CASE.json").read_text(encoding="utf-8"))
    old = meta.get("r_level")
    meta["r_level"] = level
    meta["updated_at"] = core.utc_now()
    (c.root / "CASE.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    core._append_jsonl(c.root / "approvals.jsonl",
                       {"ts": core.utc_now(), "action": "r_level", "from": old, "to": level,
                        "reviewer": a.s, "note": a.note or ""})
    print(f"{a.s} set {c.info()['case_id']} autonomy {old} -> {level}")
    if level in ("R2", "R3"):
        print("NOTE: mutating actions are now permitted; every one must still be logged and justified.")
    return 0


def cmd_verify(a: argparse.Namespace) -> int:
    res = _case(a.case).verify_evidence()
    print(json.dumps(res, indent=2))
    return 0 if res["clean"] else 1


def cmd_export(a: argparse.Namespace) -> int:
    print(json.dumps(_case(a.case).export_bundle(a.dest), indent=2))
    return 0


def cmd_verify_bundle(a: argparse.Namespace) -> int:
    res = Case.verify_bundle(a.path)
    print(json.dumps(res, indent=2))
    return 0 if res["clean"] else 1


def cmd_report(a: argparse.Namespace) -> int:
    print(_case(a.case).render_report(profile=a.profile))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="argus", description="ARGUS human CLI - review, verify, export")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("list", help="list cases").set_defaults(fn=cmd_list)

    s = sub.add_parser("new", help="create a case")
    s.add_argument("case", help="case id, e.g. INC-2026-1214-001")
    s.add_argument("name", help="short case name")
    s.add_argument("--as", dest="s", required=True, help="examiner name (recorded in ids and audit)")
    s.add_argument("--scope", default="", help="what is in and out of scope")
    s.add_argument("--level", default="R0", choices=["R0", "R1", "R2", "R3"])
    s.set_defaults(fn=cmd_new)

    s = sub.add_parser("info", help="case metadata"); s.add_argument("case"); s.set_defaults(fn=cmd_info)

    s = sub.add_parser("findings", help="list findings")
    s.add_argument("case"); s.add_argument("--status", default=None); s.add_argument("--limit", type=int, default=100)
    s.set_defaults(fn=cmd_findings)

    s = sub.add_parser("review", help="approve / reject / contest a finding (human only)")
    s.add_argument("case"); s.add_argument("finding")
    g = s.add_mutually_exclusive_group(required=True)
    g.add_argument("--approve", action="store_true")
    g.add_argument("--reject", action="store_true")
    g.add_argument("--contest", action="store_true")
    s.add_argument("--as", dest="s", required=True, help="your name (recorded in approvals.jsonl)")
    s.add_argument("--note", default="")
    s.set_defaults(fn=cmd_review)

    s = sub.add_parser("level", help="set case autonomy R0-R3 (human only)")
    s.add_argument("case"); s.add_argument("level"); s.add_argument("--as", dest="s", required=True)
    s.add_argument("--note", default="")
    s.set_defaults(fn=cmd_level)

    s = sub.add_parser("verify", help="re-hash all registered evidence"); s.add_argument("case")
    s.set_defaults(fn=cmd_verify)

    s = sub.add_parser("export", help="export a portable bundle"); s.add_argument("case"); s.add_argument("dest")
    s.set_defaults(fn=cmd_export)

    s = sub.add_parser("verify-bundle", help="verify a bundle offline"); s.add_argument("path")
    s.set_defaults(fn=cmd_verify_bundle)

    s = sub.add_parser("report", help="render a report")
    s.add_argument("case"); s.add_argument("--profile", default="full",
                                           choices=["full", "executive", "timeline", "ioc"])
    s.set_defaults(fn=cmd_report)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.fn(args)
    except ArgusError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
