"""Live integration check against the running Timesketch: status, create sketch, upload a timeline."""

import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "mcp" / "timesketch"))

import timesketch_core as ts  # noqa: E402

c = ts.Client()
print("status:", c.status())

name = "argus-live-%s" % time.strftime("%Y%m%d-%H%M%S")
created = c.create_sketch(name, "ARGUS live integration check")
print("created:", created)

csv = ROOT / "lab" / ".tmp" / "ts_live_timeline.csv"
csv.parent.mkdir(parents=True, exist_ok=True)
csv.write_text(
    "datetime,message,timestamp_desc,hostname\n"
    "2026-12-13T09:00:00Z,user logon type 3,Logon,WS-01\n"
    "2026-12-13T09:01:00Z,powershell -enc launch,Process Execution,WS-01\n"
    "2026-12-13T09:02:00Z,service created PSEXESVC,Service,WS-01\n",
    encoding="utf-8")
try:
    print("upload:", c.upload(created["id"], str(csv), "argus-live-timeline"))
except Exception as e:
    print("upload FAILED:", type(e).__name__, str(e)[:400])
print("sketches now:", [s["name"] for s in c.sketches()][-3:])

