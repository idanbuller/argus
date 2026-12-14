"""Ensure the Splunk lab index exists and report where the seeded events actually landed."""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "mcp" / "siem"))

import siem_core as sc  # noqa: E402

c = sc.config()
auth = {"Authorization": "Splunk " + c["token"]}

code, body = sc._request(c["url"] + "/services/data/indexes?output_mode=json", headers=auth, timeout=25)
names = [e["name"] for e in json.loads(body).get("entry", [])] if code == 200 else []
print("indexes:", names)
if "lab" not in names:
    code, body = sc._request(c["url"] + "/services/data/indexes", "POST",
                             b"name=lab&datatype=event", {**auth, "Content-Type": "application/x-www-form-urlencoded"},
                             timeout=30)
    print("create lab index:", code, body[:150])
else:
    print("lab index already exists")

for q in ("search index=main | stats count", "search index=main | head 1"):
    r = sc.search(q, earliest="-60m", max_results=2)
    print(q, "->", r["rows"][:1] if r["rows"] else "EMPTY")
