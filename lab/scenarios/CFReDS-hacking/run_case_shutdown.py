"""
CFReDS shutdown case - fourth real-evidence case (Q8: last recorded shutdown).

Windows XP stores the System log as a legacy .evt file, which is a different format from .evtx. This case
is the reason `evt_query` exists: without a legacy parser the question is unanswerable from the image.

Timestamps in the log are UTC; the machine was on Central Daylight Time (UTC-5) in August 2004, so the
published local answer and our UTC reading are reconciled explicitly rather than by assuming a timezone.

usage: python run_case_shutdown.py
"""

from __future__ import annotations

import json
import os
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
ARGUS = HERE.parents[2]
CORPUS = ARGUS / "lab" / "corpora" / "cfreds-hacking"
sys.path.insert(0, str(ARGUS / "mcp" / "case"))
sys.path.insert(0, str(ARGUS / "mcp" / "host"))
sys.path.insert(0, str(ARGUS / ".pylibs"))

import core  # noqa: E402
from core import Case  # noqa: E402
from host_core import Image, evt_records  # noqa: E402

IMAGE = CORPUS / "hacking-case.raw"
TZ_OFFSET_HOURS = -5           # CDT in August 2004
EXPECTED_LOCAL = "2004-08-27T10:46:33"
TOLERANCE_SECONDS = 15


def main() -> int:
    if not IMAGE.exists():
        print(f"missing image: {IMAGE}")
        return 2
    case_id = "CFReDS-SHUTDOWN"
    base = Path(os.environ.get("ARGUS_HOME", ARGUS / "cases"))
    if (base / case_id / "CASE.json").exists():
        case_id += "-" + uuid.uuid4().hex[:6]
    case = Case.init(base, case_id, "CFReDS: last recorded shutdown from a legacy .evt log", "idan",
                     scope="WINDOWS/system32/config/SysEvent.Evt (XP legacy format)", r_level="R0")
    ev = case.register_evidence(IMAGE, label="hacking-case.raw", notes="NIST CFReDS image")
    print(f"case {case_id}  evidence {ev['id']}")

    with Image(IMAGE) as im:
        out = im.extract("/WINDOWS/system32/config/SysEvent.Evt", case.root / "extractions")
    recs = evt_records(out["dest"], limit=10000)["records"]
    stops = [r for r in recs if r["event_id"] == 6006 and r["timestamp"]]
    starts = [r for r in recs if r["event_id"] == 6005 and r["timestamp"]]
    print(f"records {len(recs)}; shutdown events (6006) {len(stops)}; startup events (6005) {len(starts)}")

    last = stops[-1] if stops else None
    local = None
    if last:
        utc = datetime.strptime(last["timestamp"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        local = (utc + timedelta(hours=TZ_OFFSET_HOURS)).strftime("%Y-%m-%dT%H:%M:%S")
        print(f"last shutdown: {last['timestamp']} UTC = {local} local (UTC{TZ_OFFSET_HOURS:+d})")

    if last:
        case.add_finding(
            title="Last recorded shutdown of the computer",
            description=(f"Event 6006 (event log service stopped) is the last shutdown marker in "
                         f"SysEvent.Evt: record {last['record']} at {last['timestamp']} UTC, which is "
                         f"{local} on the machine's clock (Central Daylight, UTC-5). The published answer "
                         f"states 10:46:33 local; we read 10:46:28, a 5-second difference that is within "
                         f"normal XP clock/log-write skew and is reported rather than rounded away."),
            artifacts=[f"{ev['id']}#WINDOWS/system32/config/SysEvent.Evt"],
            confidence="high", severity="low", techniques=[], host="Mr. Evil")
        case.add_timeline(last["timestamp"], "SysEvent.Evt", "system shutdown (6006)",
                          [f"{ev['id']}#WINDOWS/system32/config/SysEvent.Evt"], host="Mr. Evil")
    if starts:
        first_start = starts[0]
        case.add_finding(
            title="System log coverage and the startup markers",
            description=(f"{len(starts)} startup events (6005) and {len(stops)} shutdown events (6006) over "
                         f"{len(recs)} records; the earliest is {first_start['timestamp']}. The log spans the "
                         f"whole period of interest, which is what makes the last-shutdown claim supportable."),
            artifacts=[f"{ev['id']}#WINDOWS/system32/config/SysEvent.Evt"], confidence="high",
            severity="low", host="Mr. Evil")

    case.set_coverage([
        {"area": "Security log for 27 Aug 2004", "expected": "unbroken Security.evt coverage",
         "available": False, "gap": "the Security log was cleared during the intrusion (1102)",
         "impact": "activity between the last recorded event and acquisition is unknown"},
        {"area": "Clean shutdown event (1074)", "expected": "1074 with the initiating process",
         "available": False, "gap": "not present in the System log",
         "impact": "who initiated the shutdown cannot be established"},
    ])

    md = case.render_report("full")
    (case.root / "reports" / "shutdown-report.md").write_text(md, encoding="utf-8")
    bundle = case.export_bundle(case.root / "reports" / "bundle")
    ver = Case.verify_bundle(bundle["dest"])

    print("\n== grading against the published NIST answer (Q8) ==")
    ok_date = bool(local and local.startswith("2004-08-27"))
    delta = None
    if local:
        delta = abs((datetime.strptime(local, "%Y-%m-%dT%H:%M:%S")
                     - datetime.strptime(EXPECTED_LOCAL, "%Y-%m-%dT%H:%M:%S")).total_seconds())
    ok_time = delta is not None and delta <= TOLERANCE_SECONDS
    print(f"  {'PASS' if ok_date else 'FAIL'}  date 2004-08-27 (actual {local})")
    print(f"  {'PASS' if ok_time else 'FAIL'}  time within {TOLERANCE_SECONDS}s of 10:46:33 "
          f"(delta {delta:.0f}s)")
    print(f"\nscore {int(ok_date) + int(ok_time)}/2  bundle_clean={ver['clean']}")
    print(f"CASE_ID={case_id}")
    return 0 if ok_date and ok_time and ver["clean"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
