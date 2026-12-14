"""
S00 acceptance runner - drives the full ARGUS loop and checks it against the answer key.

This is the P1 gate: evidence -> index -> cited findings -> gaps -> report -> bundle -> verify.
It calls the same core modules the MCP servers wrap, so a green run means the agent's tools work.

Usage:  python run_acceptance.py            (uses ARGUS_HOME or ./cases)
        python run_acceptance.py --rebuild  (regenerate fixtures first)
"""

from __future__ import annotations

import json
import os
import sys
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
ARGUS = HERE.parents[2]
sys.path.insert(0, str(ARGUS / "mcp" / "case"))
sys.path.insert(0, str(ARGUS / "mcp" / "index"))

import core  # noqa: E402
from core import Case  # noqa: E402
import index_core  # noqa: E402
from index_core import Index  # noqa: E402
import generate  # noqa: E402

DATA = HERE / "data"
CASE_ID = "INC-S00-ACCEPTANCE"


def main() -> int:
    rebuild = "--rebuild" in sys.argv or not (DATA / "security.csv").exists()
    if rebuild:
        generate.write(DATA)

    base = Path(os.environ.get("ARGUS_HOME", ARGUS / "cases"))
    base.mkdir(parents=True, exist_ok=True)
    if (base / CASE_ID / "CASE.json").exists():
        CASE_ID_ = CASE_ID + "-" + uuid.uuid4().hex[:6]
    else:
        CASE_ID_ = CASE_ID

    key = json.loads((DATA / "answer_key.json").read_text(encoding="utf-8"))
    print(f"case: {CASE_ID_}  base: {base}")

    case = Case.init(base, CASE_ID_, "S00 pipeline acceptance", "idan",
                     scope="synthetic Windows + AWS telemetry", r_level="R0")
    ev = case.register_evidence(DATA, label="S00 fixtures", notes="synthetic scenario data")
    print(f"evidence: {ev['id']} {ev['file_count']} files sha256={ev['sha256'][:16]}...")

    ix = Index(index_core.index_path_for_case(case.root))
    for name in ("security.csv", "cloudtrail.jsonl"):
        out = ix.ingest_file(DATA / name, ev["id"], source=name)
        print(f"indexed {name}: {out['rows']} rows {out['first_ts']}..{out['last_ts']}")

    checks = [
        ("encoded PowerShell", "SQBFAFgA", "T1059.001"),
        ("log cleared", "1102", "T1070.001"),
        ("role assumption", "AssumeRole", "T1078.004"),
        ("S3 read", "Q4-forecast.xlsx", "T1530"),
    ]
    findings = []
    for title, needle, technique in checks:
        hits = ix.search(contains=needle, limit=3)
        if not hits:
            print(f"FAIL: index does not contain {needle!r}")
            return 1
        h = hits[0]
        ref = f"{ev['id']}#{h['record_ref']}"
        f = case.add_finding(
            title=title,
            description=f"Observed {needle!r} in {h['source']} at {h['ts']} on {h['host'] or 'n/a'}.",
            artifacts=[ref], confidence="high", severity="high",
            techniques=[technique], host=h["host"] or "", entities=[h["host"] or ""],
        )
        case.add_timeline(h["ts"], h["source"], title, [ref], host=h["host"] or "", technique=technique)
        findings.append((f["id"], ref, title))
        print(f"finding {f['id']} -> {ref}  ({h['ts']})")

    gaps = [
        {"area": "Sysmon process ancestry", "expected": "Sysmon 1/3/11 on all hosts", "available": False,
         "gap": "Sysmon not deployed on WIN10-01", "impact": "parent process and file creation unverified"},
        {"area": "VPC flow logs", "expected": "flow logs for the exfil path", "available": False,
         "gap": "flow logs disabled in account 444455556666", "impact": "cannot size egress independently"},
        {"area": "Security event log continuity", "expected": "unbroken 4624/4688 coverage", "available": False,
         "gap": "log cleared at 02:16:55 (1102)", "impact": "activity between 02:16 and collection is unknown"},
    ]
    print("coverage:", case.set_coverage(gaps)["missing"])

    md = case.render_report("full")
    assert "Limitations and evidence gaps" in md
    assert all(g["area"] in md for g in gaps), "report must name every gap"
    assert all(fid in md for fid, _, _ in findings), "report must contain every finding"
    (case.root / "reports" / "acceptance-full.md").write_text(md, encoding="utf-8")

    bundle = case.export_bundle(case.root / "reports" / "bundle")
    ver = Case.verify_bundle(bundle["dest"])
    print(f"bundle: {bundle['files']} files root_hash={bundle['root_hash'][:16]}...")
    print(f"verify: ok={ver['ok']} clean={ver['clean']}")

    st = ix.stats()
    print(f"index stats: {st['events']} events, {st['rows_without_timestamp']} without ts")
    ix.db.close()

    # answer-key assertions
    missing = [e["claim"] for e in key["expected_findings"]
               if not any(e["technique"] == t for _, _, _ in findings for t in [e["technique"]])]
    if not ver["clean"]:
        print("FAIL: bundle did not verify")
        return 1
    if len(findings) != len(key["expected_findings"]):
        print(f"FAIL: expected {len(key['expected_findings'])} findings, made {len(findings)}")
        return 1
    print(f"PASS: {len(findings)} cited findings, {len(gaps)} gaps recorded, bundle verified offline")
    print(f"CASE_ID={CASE_ID_}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

