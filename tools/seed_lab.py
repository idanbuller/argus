"""
seed_lab - load every scenario into the running lab: ARGUS cases, the index, Splunk and Timesketch.

Idempotent by design:

  * an existing case directory is reused, not recreated
  * evidence already registered in a case (same sha256) is not registered again
  * Splunk ingest is skipped when the scenario already has events in index=lab
  * a Timesketch sketch with the same name is reused

usage:
  python tools/seed_lab.py                 # everything
  python tools/seed_lab.py --only S01,S14  # a subset
  python tools/seed_lab.py --skip-splunk --skip-timesketch
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import importlib.util
import json
import os
import sys
import tempfile
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCEN = ROOT / "lab" / "scenarios"
sys.path.insert(0, str(ROOT / ".pylibs"))


def _load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


case_core = _load("casecore", "mcp/case/core.py")
index_core = _load("indexcore", "mcp/index/index_core.py")
siem = _load("siemcore", "mcp/siem/siem_core.py")
tsk = _load("tscore", "mcp/timesketch/timesketch_core.py")

TS_KEYS = ("timestamp", "timecreated", "datetime", "@timestamp", "ts", "time", "utc_time")
MSG_KEYS = ("message", "msg", "commandline", "event", "description", "activity", "operation")


def flatten(row: dict) -> str:
    parts = []
    for k, v in row.items():
        if v in (None, "", []):
            continue
        if isinstance(v, (dict, list)):
            v = json.dumps(v, ensure_ascii=False)
        parts.append(f"{k}={v}")
    return " ".join(parts)[:2000]


def pick_ts(row: dict) -> str:
    low = {k.lower(): v for k, v in row.items()}
    for k in TS_KEYS:
        if low.get(k):
            return str(low[k])
    return ""


def load_rows(path: Path, limit: int = 20_000) -> list[dict]:
    rows: list[dict] = []
    if path.suffix.lower() == ".csv":
        with path.open("r", encoding="utf-8-sig", errors="replace", newline="") as fh:
            for r in csv.DictReader(fh):
                rows.append(dict(r))
                if len(rows) >= limit:
                    break
    else:
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue
                rows.append(obj if isinstance(obj, dict) else {"value": obj})
                if len(rows) >= limit:
                    break
    return rows


def scenario_files(sdir: Path) -> list[Path]:
    data = sdir / "data"
    if not data.exists():
        return []
    # .txt matters: S01's ransom note is evidence, and leaving it out is why S01-4 had no artefact.
    return sorted(p for p in data.iterdir() if p.suffix.lower() in (".csv", ".jsonl", ".txt"))


def _registered_hashes(case_root: Path) -> set[str]:
    """sha256 of every artefact already in the case, so re-seeding does not duplicate it.

    Re-running this tool used to register the same two CSVs on every pass; five passes left
    LAB-S01-ransomware with 10 evidence ids for 2 files and 75 index rows for 15 records.
    """
    try:
        doc = json.loads((case_root / "evidence.json").read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return set()
    return {str(e.get("sha256")) for e in doc.get("evidence", []) if e.get("sha256")}


def _labels(case_root: Path) -> dict[str, str]:
    try:
        doc = json.loads((case_root / "evidence.json").read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return {}
    return {str(e.get("id")): str(e.get("label") or e.get("name") or "") for e in doc.get("evidence", [])}


def _best_evidence(idx, ev_ids: list[str], terms: list[str], claim: str,
                   labels: dict[str, str]) -> str | None:
    """Which artefact does this expectation actually describe?

    Counting rows per artefact, not taking the first hit: "encrypt" appears in the ransom note
    as well as in the .locked file listing, and first-hit cited the note for the encryption
    finding. When no term matches any row (the S01-4 ransom note is a file, not a log row),
    fall back to name overlap with the artefact label.
    """
    counts: Counter = Counter()
    for term in terms:
        try:
            rows = idx.search(contains=term, limit=500)
        except Exception:  # noqa: BLE001
            rows = []
        for row in rows:
            eid = row.get("evidence_id")
            if eid:
                counts[eid] += 1
    if counts:
        return counts.most_common(1)[0][0]

    words = {w.strip(".,:;()").lower() for w in claim.split()}
    words = {w for w in words if len(w) > 3}
    scored = []
    for eid in ev_ids:
        label = labels.get(eid, "").lower()
        score = sum(1 for w in words if w in label)
        if score:
            scored.append((score, eid))
    if scored:
        return max(scored)[1]
    return ev_ids[0] if ev_ids else None


def splunk_has(sid: str) -> bool:
    try:
        r = siem.search(f'search index=lab scenario="{sid}" | stats count', earliest="-30d", max_results=1)
    except siem.SiemError:
        return False
    rows = r.get("rows") or []
    try:
        return bool(rows and int(float(rows[0].get("count", 0))) > 0)
    except (TypeError, ValueError):
        return False


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", default="", help="comma-separated scenario prefixes")
    ap.add_argument("--skip-splunk", action="store_true")
    ap.add_argument("--skip-timesketch", action="store_true")
    ap.add_argument("--skip-cases", action="store_true")
    args = ap.parse_args()

    wants = [w.strip() for w in args.only.split(",") if w.strip()]
    dirs = [d for d in sorted(SCEN.iterdir()) if d.is_dir()]
    if wants:
        dirs = [d for d in dirs if any(d.name.startswith(w) for w in wants)]

    ts_client = None
    if not args.skip_timesketch:
        try:
            ts_client = tsk.Client()
            ts_client.login()
            existing = {s["name"] for s in ts_client.sketches()}
        except Exception as e:  # noqa: BLE001
            print(f"[timesketch] unavailable: {e}")
            ts_client, existing = None, set()

    base = case_core.case_root_from_env()
    print(f"case root: {base}")
    results = []

    for sdir in dirs:
        files = scenario_files(sdir)
        if not files:
            continue
        sid = sdir.name
        meta = {}
        if (sdir / "scenario.json").exists():
            meta = json.loads((sdir / "scenario.json").read_text(encoding="utf-8-sig"))
        case_id = "LAB-" + sid
        row_summary = {"scenario": sid, "case": "-", "files": len(files), "indexed": 0, "splunk": "-",
                       "timesketch": "-"}

        # ---------------------------------------------------------------- case
        rows_all: list[dict] = []
        case = None
        if not args.skip_cases:
            try:
                try:
                    case = case_core.open_case(case_id)
                except case_core.ArgusError:
                    case = case_core.Case.init(base, case_id, meta.get("name", sid), "argus-seed",
                                               meta.get("scope", ""), r_level="R0")
                idx = index_core.make_index(case.root)
                known_sha = _registered_hashes(case.root)
                for f in files:
                    sha = hashlib.sha256(f.read_bytes()).hexdigest()
                    if sha in known_sha:
                        continue
                    ev = case.register_evidence(f, label=f.name, copy_into_case=True)
                    known_sha.add(sha)
                    try:
                        n = idx.ingest_file(f, ev["id"])
                        row_summary["indexed"] += int(n if isinstance(n, int) else n.get("rows", 0))
                    except Exception as e:  # noqa: BLE001
                        print(f"  [{sid}] index skip {f.name}: {type(e).__name__}: {e}")
                row_summary["case"] = case_id
            except Exception as e:  # noqa: BLE001
                print(f"  [{sid}] case failed: {type(e).__name__}: {e}")

        # ------------------------------------------------------------ findings
        # Seed DRAFT findings from the scenario answer key, each citing the evidence file whose rows
        # actually match. Nothing is approved: the human review gate stays intact.
        key_path = sdir / "data" / "answer_key.json"
        if case is not None and key_path.exists() and not case.list_findings(limit=1):
            try:
                key = json.loads(key_path.read_text(encoding="utf-8-sig"))
            except ValueError:
                key = {}
            ev_ids = list(case.evidence_ids()) if hasattr(case, "evidence_ids") else []
            created = 0
            for want in key.get("expected_findings", []):
                terms = [t for t in want.get("match_any", []) if t]
                hit_ev = _best_evidence(idx, ev_ids, terms,
                                        f"{want.get('claim', '')} {' '.join(terms)}",
                                        _labels(case.root))
                if not hit_ev:
                    continue
                try:
                    case.add_finding(title=want.get("claim", want.get("id", "finding")),
                                     description=f"Seeded from {key_path.name} ({want.get('id','')}); "
                                                 f"expected evidence terms: {', '.join(terms)}",
                                     artifacts=[hit_ev], techniques=[want["technique"]] if want.get("technique") else [],
                                     confidence="medium", severity="high")
                    created += 1
                except Exception as e:  # noqa: BLE001
                    print(f"  [{sid}] finding skipped: {type(e).__name__}: {e}")
            gaps = key.get("must_report_gaps") or []
            if gaps:
                case.set_coverage([{"area": g, "expected": "collection present", "available": False,
                                    "gap": "not collected in this scenario", "impact": "cannot confirm"}
                                   for g in gaps])
            if created:
                print(f"  [{sid}] findings seeded: {created} (DRAFT)")

        # -------------------------------------------------------------- splunk
        if not args.skip_splunk:
            if splunk_has(sid):
                row_summary["splunk"] = "already"
            else:
                for f in files:
                    rows = load_rows(f)
                    events = []
                    for r in rows:
                        ev = dict(r)
                        ev.setdefault("scenario", sid)
                        ev.setdefault("source_file", f.name)
                        if "message" not in ev:
                            ev["message"] = flatten(r)
                        if pick_ts(r) and "timestamp" not in ev:
                            ev["timestamp"] = pick_ts(r)
                        events.append(ev)
                        rows_all.append(ev)
                    try:
                        sent = siem.hec_send(events[:5000], sourcetype="_json", index="lab",
                                             host=sid)
                        row_summary["splunk"] = f"{sent['accepted']}"
                    except Exception as e:  # noqa: BLE001
                        row_summary["splunk"] = f"FAIL {str(e)[:40]}"
                        print(f"  [{sid}] splunk failed: {e}")

        # ---------------------------------------------------------- timesketch
        if ts_client is not None:
            name = f"LAB {sid}"
            if name in existing:
                row_summary["timesketch"] = "already"
            else:
                try:
                    sk = ts_client.create_sketch(name, meta.get("scope", sid))
                    if not rows_all:
                        for f in files:
                            rows_all.extend(load_rows(f))
                    tmp = Path(tempfile.mkdtemp(prefix="seed-ts-")) / f"{sid}.csv"
                    with tmp.open("w", encoding="utf-8", newline="") as fh:
                        w = csv.writer(fh)
                        w.writerow(["datetime", "message", "timestamp_desc", "scenario"])
                        for r in rows_all[:20000]:
                            w.writerow([pick_ts(r) or "1970-01-01T00:00:00", flatten(r), "seed", sid])
                    ts_client.upload(sk["id"], str(tmp), f"{sid.lower()}-seed")
                    row_summary["timesketch"] = f"sketch {sk['id']}"
                    existing.add(name)
                except Exception as e:  # noqa: BLE001
                    row_summary["timesketch"] = f"FAIL {str(e)[:40]}"
                    print(f"  [{sid}] timesketch failed: {e}")

        results.append(row_summary)
        print(f"  [{sid}] case={row_summary['case']} indexed={row_summary['indexed']} "
              f"splunk={row_summary['splunk']} timesketch={row_summary['timesketch']}")

    print("\nscenario                 files  indexed  splunk    timesketch")
    print("-" * 72)
    for r in results:
        print(f"{r['scenario']:<24} {r['files']:>5} {r['indexed']:>8}  {str(r['splunk']):<9} {r['timesketch']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())





