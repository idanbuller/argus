"""Live check of the SIEM plane against the running Splunk: status, search with sid, HEC ingest."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "mcp" / "siem"))

import siem_core as sc  # noqa: E402


def show(label, fn):
    try:
        print(label, fn())
    except Exception as e:  # noqa: BLE001
        print(label, "FAILED:", type(e).__name__, str(e)[:300])


show("status:", sc.status)
show("search:", lambda: {k: v for k, v in sc.search(
    "index=_internal | head 2", earliest="-15m", max_results=2).items() if k in ("sid", "returned", "citation")})
show("hec:", lambda: sc.hec_send([{"source": "argus", "event": "smoke", "n": 1}], sourcetype="argus:json"))
