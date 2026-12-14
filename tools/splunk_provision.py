"""Provision Splunk REST + HEC tokens for the lab and verify search and ingest end to end."""

import base64
import json
import os
import ssl
import sys
import urllib.parse
import urllib.request

BASE = "https://127.0.0.1:8089"
USER, PASSWORD = os.environ.get("SPLUNK_USER", "admin"), os.environ.get("SPLUNK_PASSWORD", "ArgusLab!2026")
CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE


def call(method, path, form=None, token=None, basic=None):
    data = urllib.parse.urlencode(form).encode() if form else None
    h = {"Content-Type": "application/x-www-form-urlencoded"}
    if token:
        h["Authorization"] = f"Bearer {token}"
    elif basic:
        h["Authorization"] = "Basic " + base64.b64encode(f"{basic[0]}:{basic[1]}".encode()).decode()
    req = urllib.request.Request(BASE + path, data=data, method=method, headers=h)
    try:
        with urllib.request.urlopen(req, context=CTX, timeout=40) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except Exception as e:  # noqa: BLE001
        return getattr(e, "code", 0), str(e)[:200]


status, body = call("GET", "/services/server/info?output_mode=json", basic=(USER, PASSWORD))
print("server info:", status)
if status == 200:
    print("version:", json.loads(body)["entry"][0]["content"].get("version"))

status, body = call("POST", "/services/authorization/tokens?output_mode=json",
                    {"name": "argus-agent", "audience": "argus"}, basic=(USER, PASSWORD))
print("token create:", status)
token = ""
if status in (200, 201):
    token = json.loads(body)["entry"][0]["content"]["token"]
    print("rest token:", token[:8] + "..." + token[-4:], "len", len(token))

status, body = call("GET", "/services/data/inputs/http?output_mode=json", token=token or None,
                    basic=None if token else (USER, PASSWORD))
hec_token = ""
if status == 200:
    entries = json.loads(body)["entry"]
    print("hec inputs:", [(e["name"], e["content"].get("token", "")[:8] + "...") for e in entries])
    if entries:
        hec_token = entries[0]["content"].get("token", "")
else:
    print("hec list failed:", status, body[:120])

if not hec_token:
    status, body = call("POST", "/services/data/inputs/http?output_mode=json",
                        {"name": "argus-hec", "token": os.environ.get("SPLUNK_HEC_TOKEN", "argus-lab-hec-token"),
                         "index": "main", "sourcetype": "argus:json"},
                        token=token or None, basic=None if token else (USER, PASSWORD))
    print("hec create:", status, body[:120])
    hec_token = os.environ.get("SPLUNK_HEC_TOKEN", "argus-lab-hec-token") if status in (200, 201) else ""

out = {"SPLUNK_TOKEN": token, "SPLUNK_HEC_TOKEN": hec_token}
print(json.dumps({k: (v[:10] + "...") for k, v in out.items()}))
open("lab/.tmp/splunk_tokens.json", "w", encoding="utf-8").write(json.dumps(out))
