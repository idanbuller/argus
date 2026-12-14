"""Load every scenario's rows into the OpenSearch `argus-events` index so Dashboards has data to explore."""

import importlib.util
import json
import os
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCEN = ROOT / "lab" / "scenarios"
os.environ["ARGUS_INDEX_BACKEND"] = "opensearch"
os.environ.setdefault("ARGUS_OPENSEARCH_URL", "http://127.0.0.1:9200")

sys.path.insert(0, str(ROOT / "mcp" / "index"))
spec = importlib.util.spec_from_file_location("indexcore", ROOT / "mcp/index/index_core.py")
ic = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ic)

idx = ic.make_index(ROOT / "lab" / "data" / "cases" / "LAB-OPENSEARCH")
total = 0
for sdir in sorted(d for d in SCEN.iterdir() if d.is_dir()):
    data = sdir / "data"
    if not data.exists():
        continue
    for f in sorted(p for p in data.iterdir() if p.suffix.lower() in (".csv", ".jsonl")):
        try:
            n = idx.ingest_file(f, f"seed:{sdir.name}:{f.name}")
            n = int(n if isinstance(n, int) else n.get("rows", 0))
            total += n
            print(f"{sdir.name:<24} {f.name:<26} {n:>6} rows")
        except Exception as e:  # noqa: BLE001
            print(f"{sdir.name:<24} {f.name:<26} FAILED {type(e).__name__}: {e}")

try:
    with urllib.request.urlopen("http://127.0.0.1:9200/argus-events/_count", timeout=20) as r:
        print("index count:", json.loads(r.read()).get("count"))
except Exception as e:  # noqa: BLE001
    print("count check failed:", e)
print("ingested rows:", total)

