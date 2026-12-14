"""Report what actually landed in the Splunk lab index."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "mcp" / "siem"))

import siem_core as sc  # noqa: E402

queries = [
    "search index=lab | stats count",
    "search index=lab | stats count by scenario",
    "search index=lab | head 2",
]
for q in queries:
    r = sc.search(q, earliest="-24h", max_results=25)
    rows = r["rows"]
    if not rows:
        print(f"{q[:52]:<54} -> EMPTY")
        continue
    if "head" in q:
        first = rows[0]
        print(f"{q[:52]:<54} -> _raw={str(first.get('_raw'))[:90]}")
    else:
        print(f"{q[:52]:<54} -> {rows[:15]}")
