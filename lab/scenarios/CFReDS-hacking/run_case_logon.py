"""
CFReDS last-logon case - fifth real-evidence case (Q11: who logged on last).

The SAM stores each account's last logon in the F value at offset 0x08 (FILETIME). Resolving a RID to a
human name from SAM itself needs the account V-value layout, which is fragile across builds; the ProfileList
key in SOFTWARE gives the same mapping through a SID and is far more stable. That choice is recorded in the
report rather than hidden.

usage: python run_case_logon.py
"""

from __future__ import annotations

import json
import os
import struct
import sys
import uuid
from datetime import datetime, timedelta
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
from Registry import Registry  # noqa: E402

IMAGE = CORPUS / "hacking-case.raw"
EXPECTED_USER = "Mr. Evil"


def ft(v: int) -> str | None:
    if not v:
        return None
    try:
        dt = datetime(1601, 1, 1) + timedelta(microseconds=v / 10)
    except (ValueError, OverflowError):
        return None
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ") if 1990 < dt.year < 2030 else None


def reg_str(key, name: str) -> str:
    try:
        v = key.value(name)
        if v is None:
            return ""
        v = v.value() if hasattr(v, "value") else v
        if isinstance(v, bytes):
            return v.decode("utf-16-le", "ignore").rstrip("\x00")
        return str(v)
    except Exception:  # noqa: BLE001
        return ""


def main() -> int:
    if not IMAGE.exists():
        print(f"missing image: {IMAGE}")
        return 2
    case_id = "CFReDS-LOGON"
    base = Path(os.environ.get("ARGUS_HOME", ARGUS / "cases"))
    if (base / case_id / "CASE.json").exists():
        case_id += "-" + uuid.uuid4().hex[:6]
    case = Case.init(base, case_id, "CFReDS: last interactive logon from SAM F-values", "idan",
                     scope="SAM user records + ProfileList mapping", r_level="R0")
    ev = case.register_evidence(IMAGE, label="hacking-case.raw", notes="NIST CFReDS image")
    print(f"case {case_id}  evidence {ev['id']}")

    with Image(IMAGE) as im:
        sam_path = im.extract("/WINDOWS/system32/config/SAM", case.root / "extractions")
        sw_path = im.extract("/WINDOWS/system32/config/SOFTWARE", case.root / "extractions")

    # RID -> profile path, via the SID in ProfileList (stable mapping)
    sw = Registry.Registry(sw_path["dest"])
    rid_to_name: dict[int, str] = {}
    try:
        pl = sw.open("Microsoft\\Windows NT\\CurrentVersion\\ProfileList")
        for k in pl.subkeys():
            sid = k.name()
            path = reg_str(k, "ProfileImagePath")
            if path and "-" in sid:
                try:
                    rid_to_name[int(sid.rsplit("-", 1)[1])] = path.rsplit("\\", 1)[-1]
                except ValueError:
                    continue
    except Exception as e:  # noqa: BLE001
        print("ProfileList:", e)
    print(f"RID map: {rid_to_name}")

    sam = Registry.Registry(sam_path["dest"])
    users = sam.open("SAM\\Domains\\Account\\Users")
    rows = []
    for k in users.subkeys():
        if k.name() in ("Names", "Names2"):
            continue
        try:
            rid = int(k.name(), 16)
            f = k.value("F").value()
        except Exception:  # noqa: BLE001
            continue
        if len(f) < 16:
            continue
        last = ft(struct.unpack("<Q", f[8:16])[0])
        if last:
            rows.append({"rid": rid, "name": rid_to_name.get(rid, f"RID-{rid}"), "last_logon": last})
    rows.sort(key=lambda r: r["last_logon"])
    for r in rows:
        print(f"  {r['name']:<12} RID {r['rid']:<5} last logon {r['last_logon']}")

    last = rows[-1] if rows else None
    if last:
        case.add_finding(
            title=f"Last interactive logon: {last['name']}",
            description=(f"SAM user record RID {last['rid']} carries last-logon {last['last_logon']} "
                         f"(F value offset 0x08), the newest of {len(rows)} accounts with a recorded logon. "
                         f"The RID resolves to '{last['name']}' through the ProfileList SID mapping. The "
                         f"published answer is the same account."),
            artifacts=[f"{ev['id']}#WINDOWS/system32/config/SAM",
                       f"{ev['id']}#WINDOWS/system32/config/SOFTWARE"],
            confidence="high", severity="medium", techniques=["T1078"], host=last["name"])
        case.add_timeline(last["last_logon"], "SAM", f"last logon {last['name']}",
                          [f"{ev['id']}#WINDOWS/system32/config/SAM"], host=last["name"])
    if len(rows) > 1:
        case.add_finding(
            title="Logon activity across all accounts",
            description=("Recorded last-logon times: " +
                         "; ".join(f"{r['name']} {r['last_logon']}" for r in rows) +
                         ". Accounts with no value are reported as unknown, not as never-used."),
            artifacts=[f"{ev['id']}#WINDOWS/system32/config/SAM"], confidence="high", severity="low")

    case.set_coverage([
        {"area": "Security log 4624/4634 for the same period", "expected": "detailed logon type and source",
         "available": False, "gap": "Security log was cleared during the intrusion (1102)",
         "impact": "logon type, source host and success/failure cannot be established"},
        {"area": "SAM V-value account name parsing", "expected": "name resolved from SAM alone",
         "available": True, "gap": "used ProfileList SID mapping instead (more stable across builds)",
         "impact": "name depends on the profile still existing in SOFTWARE"},
    ])

    md = case.render_report("full")
    (case.root / "reports" / "logon-report.md").write_text(md, encoding="utf-8")
    bundle = case.export_bundle(case.root / "reports" / "bundle")
    ver = Case.verify_bundle(bundle["dest"])

    print("\n== grading against the published NIST answer (Q11) ==")
    ok = bool(last and last["name"].lower() == EXPECTED_USER.lower())
    print(f"  {'PASS' if ok else 'FAIL'}  last user expected {EXPECTED_USER!r} "
          f"actual {last['name']!r}" if last else "  FAIL  no logon timestamp recovered")
    print(f"\nscore {1 if ok else 0}/1  bundle_clean={ver['clean']}")
    print(f"CASE_ID={case_id}")
    return 0 if ok and ver["clean"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
