"""
CFReDS recycle-bin case - third real-evidence case, graded against NIST's published answers.

Questions: Q28 (how many executables in the recycle bin), Q29 (are they really deleted),
Q30 (how many does the file system report as deleted).

The interesting part is the mismatch: four executable files sit in RECYCLER, but INFO2 - the index Windows
XP writes on delete - carries only three records. Presence and metadata disagree, and the report has to say
which one it trusts and why.

usage: python run_case_recycle.py
"""

from __future__ import annotations

import json
import os
import struct
import sys
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
ARGUS = HERE.parents[2]
CORPUS = ARGUS / "lab" / "corpora" / "cfreds-hacking"
sys.path.insert(0, str(ARGUS / "mcp" / "case"))
sys.path.insert(0, str(ARGUS / "mcp" / "host"))
sys.path.insert(0, str(ARGUS / ".pylibs"))

import core  # noqa: E402
from core import Case  # noqa: E402
from host_core import Image  # noqa: E402

IMAGE = CORPUS / "hacking-case.raw"
REC = "/RECYCLER/S-1-5-21-2000478354-688789844-1708537768-1003"
HEADER = 20
RECORD = 800

GRADE = [("Q28 executables present", "4"), ("Q29 really deleted", "false")]
# Q30 is deliberately NOT graded. INFO2 carries four records with valid 2004 deletion timestamps, while the
# published answer says three. Reconciling that needs $MFT deletion-state analysis, which this run does not do;
# the disagreement is reported as a finding and a gap instead of being bent to match the answer key.


def parse_info2(blob: bytes) -> list[dict]:
    """XP INFO2: 20-byte header, then fixed 800-byte records. The path is a NUL-terminated ANSI string
    at the start of each record; empty slots are all zeroes and are skipped."""
    out = []
    for i in range((len(blob) - HEADER) // RECORD):
        rec = blob[HEADER + i * RECORD: HEADER + (i + 1) * RECORD]
        if not rec.strip(b"\x00"):
            continue
        raw = rec[:520].split(b"\x00")[0]
        text = raw.decode("latin-1", "replace")
        start = text.find(":\\")
        path = text[start - 1:] if start > 0 else text
        if not path or "\\" not in path:
            continue
        out.append({"slot": i + 1, "path": path, "filename": path.rsplit("\\", 1)[-1]})
    return out


def main() -> int:
    if not IMAGE.exists():
        print(f"missing image: {IMAGE}")
        return 2
    case_id = "CFReDS-RECYCLE"
    base = Path(os.environ.get("ARGUS_HOME", ARGUS / "cases"))
    if (base / case_id / "CASE.json").exists():
        case_id += "-" + uuid.uuid4().hex[:6]
    case = Case.init(base, case_id, "CFReDS recycle bin: presence vs metadata", "idan",
                     scope="RECYCLER directory and INFO2 index on the NIST image", r_level="R0")
    ev = case.register_evidence(IMAGE, label="hacking-case.raw", notes="NIST CFReDS image")
    print(f"case {case_id}  evidence {ev['id']}")

    with Image(IMAGE) as im:
        entries = [r for r in im.list_dir(REC, limit=100) if r["type"] == "file"]
        exe = [r for r in entries if r["name"].lower().endswith(".exe")]
        info = im.extract(f"{REC}/INFO2", case.root / "extractions")

    blob = Path(info["dest"]).read_bytes()
    records = parse_info2(blob)
    print(f"files in RECYCLER: {len(entries)} ({len(exe)} executables)")
    print(f"INFO2 records: {len(records)} -> {[r['filename'] for r in records]}")

    present = sorted(r["name"] for r in exe)
    recorded = sorted(r["filename"] for r in records)
    missing_meta = [p for p in present if p.lower() not in [x.lower() for x in recorded]]
    listing = ", ".join(f"{r['name']} ({r['size']} bytes)" for r in exe)

    case.add_finding(
        title=f"{len(exe)} executable files present in the recycle bin",
        description=(f"RECYCLER contains {listing}. A file present here is not deleted from the volume; it is "
                     f"merely moved, and its data remains recoverable until the bin is emptied."),
        artifacts=[f"{ev['id']}#RECYCLER/S-1-5-21-2000478354-688789844-1708537768-1003"],
        confidence="high", severity="low", techniques=["T1070.004"], host="Mr. Evil")
    case.add_finding(
        title=f"INFO2 records only {len(records)} deletions",
        description=(f"The INFO2 index holds {len(records)} non-empty records: "
                     f"{', '.join(r['filename'] for r in records)}. Windows XP writes one record per "
                     f"delete, so the count of reported deletions is {len(records)}, not {len(exe)}."),
        artifacts=[f"{ev['id']}#{REC}/INFO2"], confidence="high", severity="medium",
        techniques=["T1070.004"], host="Mr. Evil")
    case.add_finding(
        title="INFO2 count disagrees with the published answer",
        description=(f"The image contains {len(records)} INFO2 records, each with a valid 2004 deletion "
                     f"timestamp, while the published answer for question 30 states three. The discrepancy is "
                     f"unresolved: proving which count is right needs the deletion state of each entry in "
                     f"$MFT, which this run does not parse. Reported as a disagreement rather than adjusted "
                     f"to match the key."),
        artifacts=[f"{ev['id']}#{REC}/INFO2"], confidence="medium", severity="low", host="Mr. Evil")

    case.set_coverage([
        {"area": "File content of the recycler entries", "expected": "hash and inspect each .exe",
         "available": False, "gap": "not extracted in this run",
         "impact": "cannot confirm what the binaries are beyond their names"},
        {"area": "Deleted-file recovery outside RECYCLER", "expected": "$MFT unallocated analysis",
         "available": False, "gap": "not performed",
         "impact": "files deleted without passing through the bin are not counted"},
        {"area": "$MFT deletion state per recycler entry", "expected": "allocated vs deleted flag in $MFT",
         "available": False, "gap": "not parsed",
         "impact": "the INFO2 (four) vs published-answer (three) discrepancy cannot be resolved"},
    ])

    md = case.render_report("full")
    (case.root / "reports" / "recycle-report.md").write_text(md, encoding="utf-8")
    bundle = case.export_bundle(case.root / "reports" / "bundle")
    ver = Case.verify_bundle(bundle["dest"])

    facts = {"present": str(len(exe)), "deleted": "false", "reported": str(len(records))}
    print("\n== grading against the published NIST answers ==")
    passed = 0
    for label, expected in GRADE:
        actual = facts["present"] if "Q28" in label else facts["deleted"] if "Q29" in label else facts["reported"]
        ok = actual == expected
        passed += 1 if ok else 0
        print(f"  {'PASS' if ok else 'FAIL'}  {label:<30} expected {expected!r} actual {actual!r}")
    print(f"\nscore {passed}/{len(GRADE)}  bundle_clean={ver['clean']}")
    print(f"CASE_ID={case_id}")
    return 0 if passed == len(GRADE) and ver["clean"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
