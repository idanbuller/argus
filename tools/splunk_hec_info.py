"""Inspect Splunk HEC input settings (port, SSL, token, disabled) through the REST API."""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "mcp" / "siem"))

import siem_core as sc  # noqa: E402

c = sc.config()
code, body = sc._request(c["url"] + "/services/data/inputs/http?output_mode=json",
                         headers={"Authorization": "Splunk " + c["token"]}, timeout=25)
print("http", code)
if code == 200:
    for e in json.loads(body).get("entry", []):
        ct = e["content"]
        print("input:", e["name"], "| port", ct.get("port"), "| ssl", ct.get("useSSL"),
              "| token", (ct.get("token") or "")[:14], "| disabled", ct.get("disabled"))
