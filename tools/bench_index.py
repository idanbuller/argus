"""
bench_index - measure the index at realistic scale, not at demo scale.

Real cases are 10^6 events; the lab scenarios are 10^3. This generates a synthetic estate, times ingest,
measures the database, and times the three queries the agent actually issues (substring search, host
aggregation, timeline window).

usage: python tools/bench_index.py [--rows 200000] [--keep]
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "mcp" / "index"))
sys.path.insert(0, str(ROOT / ".pylibs"))

import index_core  # noqa: E402
from index_core import Index  # noqa: E402

TMP = ROOT / "lab" / ".bench"


def gen_csv(path: Path, rows: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    procs = ["svchost.exe", "chrome.exe", "OUTLOOK.EXE", "powershell.exe", "cmd.exe", "explorer.exe"]
    with path.open("w", encoding="utf-8") as fh:
        fh.write("TimeCreated,Computer,SubjectUserName,EventID,Image,CommandLine\n")
        for i in range(rows):
            ts = f"2026-12-12T{(i // 3600) % 24:02d}:{(i // 60) % 60:02d}:{i % 60:02d}Z"
            host = f"HOST-{i % 200:03d}"
            proc = procs[i % len(procs)]
            cmd = f"{proc} -arg{i % 50}" + (" -enc AAAA" if i % 5000 == 0 else "")
            fh.write(f"{ts},{host},CORP\\user{i % 300},4688,C:\\Windows\\{proc},{cmd}\n")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rows", type=int, default=200_000)
    ap.add_argument("--keep", action="store_true")
    args = ap.parse_args()

    if TMP.exists():
        shutil.rmtree(TMP, ignore_errors=True)
    TMP.mkdir(parents=True)
    csv_path = TMP / "estate.csv"
    t0 = time.time()
    gen_csv(csv_path, args.rows)
    print(f"generated {args.rows:,} rows in {time.time() - t0:.1f}s ({csv_path.stat().st_size / 1e6:.1f} MB)")

    ix = Index(TMP / "index.sqlite")
    t0 = time.time()
    out = ix.ingest_file(csv_path, "E-001", source="estate.csv")
    ingest_s = time.time() - t0
    rate = out["rows"] / ingest_s
    db_mb = (TMP / "index.sqlite").stat().st_size / 1e6
    print(f"ingest: {out['rows']:,} rows in {ingest_s:.1f}s = {rate:,.0f} rows/s; db {db_mb:.1f} MB")

    results = {"rows": out["rows"], "ingest_seconds": round(ingest_s, 2), "rows_per_second": round(rate),
               "db_mb": round(db_mb, 1)}

    def timed(label: str, fn, *a, **kw) -> None:
        t = time.time()
        rows = fn(*a, **kw)
        ms = (time.time() - t) * 1000
        results[label] = {"ms": round(ms), "rows": len(rows)}
        print(f"{label}: {ms:7.1f} ms  ({len(rows)} rows)")

    timed("search_substring", ix.search, contains="-enc", limit=50)
    timed("search_host", ix.search, host="HOST-017", limit=50)
    timed("aggregate_host", ix.aggregate, "host", top=25)
    timed("timeline_window", ix.timeline, start="2026-12-12T01:00:00Z", end="2026-12-12T02:00:00Z", limit=200)

    (ROOT / "evals" / "bench-index.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    ix.db.close()
    if not args.keep:
        shutil.rmtree(TMP, ignore_errors=True)
    print(f"\nwrote evals/bench-index.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
