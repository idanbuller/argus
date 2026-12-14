"""
S14 hunt runner - hypothesis-driven, counting-first, no alert to start from.

Hunts applied (each is a technique from the threat-hunt skill, not a keyword search):
  A  fleet rarity     : an image that appears on <= 3 hosts is not part of the estate baseline
  B  rare event type  : 4698 / 7045 / 1102 are absent from the benign baseline, so any hit is signal
  C  encoded command  : '-enc' in a command line, the one indicator worth a direct search

The runner reports which hosts it would investigate, then scores that set against the answer key -
including the hosts it wrongly accused, because a hunt that flags 20 hosts is not a hunt.
"""

from __future__ import annotations

import csv
import json
import os
import sys
import uuid
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
ARGUS = HERE.parents[2]
sys.path.insert(0, str(ARGUS / "mcp" / "case"))
sys.path.insert(0, str(ARGUS / "mcp" / "index"))

import core  # noqa: E402
import index_core  # noqa: E402
from core import Case  # noqa: E402
from index_core import Index  # noqa: E402

RARE_EVENTS = {"4698", "7045", "1102"}
SUSPICIOUS_FLAGS = ("-enc", "-encodedcommand", "frombase64string")


def main() -> int:
    data = HERE / "data"
    if not (data / "security.csv").exists():
        import importlib.util
        spec = importlib.util.spec_from_file_location("gen", HERE / "generate.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)  # type: ignore[union-attr]
        sys.argv = ["generate", str(data)]
        mod.main()

    key = json.loads((data / "answer_key.json").read_text(encoding="utf-8-sig"))
    base = Path(os.environ.get("ARGUS_HOME", ARGUS / "cases"))
    case_id = "HUNT-S14"
    if (base / case_id / "CASE.json").exists():
        case_id += "-" + uuid.uuid4().hex[:6]
    case = Case.init(base, case_id, key["name"], "idan", scope="50-host estate, no alert", r_level="R0")
    ev = case.register_evidence(data / "security.csv", label="security.csv (4688/4624/4698/7045/1102)")
    ix = Index(index_core.index_path_for_case(case.root))
    ing = ix.ingest_file(data / "security.csv", ev["id"], source="Security.csv")
    print(f"case {case_id}: indexed {ing['rows']} events across {len(ix.hosts())} hosts")

    rows = list(csv.DictReader((data / "security.csv").read_text(encoding="utf-8-sig").splitlines()))
    for i, r in enumerate(rows, start=2):  # header occupies line 1
        r["_line"] = i

    # ---- Hunt A: fleet rarity of the executed image
    hosts_for_image: dict[str, set[str]] = defaultdict(set)
    for r in rows:
        img = (r.get("Image") or "").strip()
        if img:
            hosts_for_image[img].add(r["Computer"])
    rare_images = {img for img, hosts in hosts_for_image.items() if len(hosts) <= 3}
    rare_hosts = {r["Computer"] for r in rows if (r.get("Image") or "").strip() in rare_images}
    print(f"A rarity    : {len(rare_images)} rare images -> {sorted(rare_hosts)}")

    # ---- Hunt B: event types absent from the baseline
    event_hosts = {r["Computer"] for r in rows if r.get("EventID") in RARE_EVENTS}
    print(f"B rare event: {sorted(event_hosts)}")

    # ---- Hunt C: encoded command lines
    enc_hosts = {r["Computer"] for r in rows
                 if any(f in (r.get("CommandLine") or "").lower() for f in SUSPICIOUS_FLAGS)}
    print(f"C encoded   : {sorted(enc_hosts)}")

    suspects = sorted(rare_hosts | event_hosts | enc_hosts)
    key_suspects = set(key["suspect_hosts"])
    caught = sorted(set(suspects) & key_suspects)
    missed = sorted(key_suspects - set(suspects))
    false_pos = sorted(set(suspects) - key_suspects)

    # ---- Findings, one per flagged host, citing the most decisive row
    for host in suspects:
        reason, tech, sev, cite = None, None, "medium", None
        hit = next((r for r in rows if r["Computer"] == host and r.get("EventID") == "4698"), None)
        if hit:
            reason = f"Scheduled task created outside working hours: {hit['CommandLine'][:120]}"
            tech, sev = "T1053.005", "high"
        else:
            hit = next((r for r in rows if r["Computer"] == host and r.get("EventID") == "7045"), None)
            if hit:
                reason = f"Service installed: {hit['CommandLine'][:120]}"
                tech, sev = "T1543.003", "high"
            else:
                hit = next((r for r in rows if r["Computer"] == host
                            and any(f in (r.get("CommandLine") or "").lower() for f in SUSPICIOUS_FLAGS)), None)
                if hit:
                    reason = f"Encoded PowerShell: {hit['CommandLine'][:120]}"
                    tech, sev = "T1059.001", "high"
                else:
                    hit = next(r for r in rows if r["Computer"] == host and (r.get("Image") or "") in rare_images)
                    reason = f"Rare image on this host: {hit.get('Image')}"
                    tech, sev = "T1204.002", "medium"
        cite = f"{ev['id']}#security.csv:{hit['_line']}"
        case.add_finding(title=f"Suspicious host in hunt: {host}", description=f"{reason} (host {host}, event {hit.get('EventID')}).",
                         artifacts=[cite], confidence="medium" if sev == "medium" else "high",
                         severity=sev, techniques=[tech], host=host)
        case.add_timeline(hit["TimeCreated"], "Security.csv", reason[:140], [cite], host=host, technique=tech)

    case.set_coverage([
        {"area": "Sysmon", "expected": "process ancestry, network, file creation", "available": False,
         "gap": "not deployed in the estate", "impact": "parent-child anomalies and C2 sockets unverified"},
        {"area": "Command-line auditing (4688 with arguments)", "expected": "all hosts", "available": False,
         "gap": "enabled on a subset only", "impact": "arguments missing on most hosts"},
    ])

    md = case.render_report("full")
    (case.root / "reports" / "hunt-report.md").write_text(md, encoding="utf-8")
    bundle = case.export_bundle(case.root / "reports" / "bundle")
    ver = Case.verify_bundle(bundle["dest"])

    print("\n== hunt result ==")
    print(f"suspects flagged : {suspects}")
    print(f"key suspects     : {sorted(key_suspects)}")
    print(f"caught {len(caught)}/{len(key_suspects)}  missed {missed}  false positives {false_pos}")
    print(f"findings {len(suspects)}  bundle_clean={ver['clean']}")
    ok = not missed and not false_pos and ver["clean"]
    print("PASS" if ok else "FAIL")
    ix.db.close()
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
