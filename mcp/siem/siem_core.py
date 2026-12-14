"""
siem_core - Splunk REST + HEC, read-only by default.

Two directions, deliberately separated:

  * **Search** (REST): pull evidence out of Splunk and cite the `sid` (search id) so a finding can be
    re-run by anyone with access.
  * **Ingest** (HEC): push lab telemetry in, so detections can be tested against a real SIEM.

No write operations against Splunk objects: no saved-search creation, no index deletion, no config changes.
"""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ARGUS = Path(__file__).resolve().parents[2]
ENV_FILE = ARGUS / ".env"


class SiemError(Exception):
    pass


def load_env() -> None:
    if not ENV_FILE.exists():
        return
    for line in ENV_FILE.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        if k.strip() not in os.environ:
            os.environ[k.strip()] = v.strip().strip('"').strip("'")


def config() -> dict:
    load_env()
    return {
        "url": os.environ.get("SPLUNK_URL", "https://127.0.0.1:8089").rstrip("/"),
        "token": os.environ.get("SPLUNK_TOKEN", ""),
        "hec_url": os.environ.get("SPLUNK_HEC_URL", "https://127.0.0.1:8088").rstrip("/"),
        "hec_token": os.environ.get("SPLUNK_HEC_TOKEN", ""),
        "verify": os.environ.get("SPLUNK_VERIFY_TLS", "false").lower() == "true",
    }


def _request(url: str, method: str = "GET", data: bytes | None = None,
             headers: dict | None = None, timeout: int = 30) -> tuple[int, bytes]:
    ctx = None
    if url.startswith("https") and not config()["verify"]:
        import ssl
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    req = urllib.request.Request(url, data=data, method=method,
                                 headers={"Accept": "application/json", **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        raise SiemError(f"cannot reach {url}: {e}") from e


def status() -> dict:
    c = config()
    out = {"search_url": c["url"], "hec_url": c["hec_url"],
           "search_token": bool(c["token"]), "hec_token": bool(c["hec_token"]), "reachable": False}
    if not c["token"]:
        out["error"] = "SPLUNK_TOKEN not configured"
        return out
    try:
        code, body = _request(f"{c['url']}/services/server/info?output_mode=json",
                              headers={"Authorization": f"Splunk {c['token']}"}, timeout=10)
    except SiemError as e:
        out["error"] = str(e)
        return out
    out["http"] = code
    out["reachable"] = code == 200
    if code == 200:
        try:
            entry = json.loads(body)["entry"][0]["content"]
            out["version"] = entry.get("version")
            out["server"] = entry.get("serverName")
        except (ValueError, KeyError, IndexError):
            pass
    elif code in (401, 403):
        out["error"] = f"auth rejected (HTTP {code})"
    return out


def search(query: str, earliest: str = "-24h", latest: str = "now", max_results: int = 100,
           poll_seconds: int = 30) -> dict:
    """Run a search job, wait for it, and return rows plus the sid used to reproduce them."""
    c = config()
    if not c["token"]:
        raise SiemError("SPLUNK_TOKEN not configured; cannot search")
    if len(query) > 8000:
        raise SiemError("query longer than 8000 characters; that is a code smell, not a search")
    form = urllib.parse.urlencode({
        "search": query if query.strip().startswith("|") or query.strip().startswith("search")
        else f"search {query}",
        "earliest_time": earliest, "latest_time": latest,
        "output_mode": "json", "max_count": max_results,
    }).encode()
    code, body = _request(f"{c['url']}/services/search/jobs", "POST", form,
                          {"Authorization": f"Splunk {c['token']}",
                           "Content-Type": "application/x-www-form-urlencoded"})
    if code in (401, 403):
        raise SiemError(f"auth rejected (HTTP {code})")
    if code != 201:
        raise SiemError(f"job creation failed (HTTP {code}): {body[:200]!r}")
    sid = json.loads(body).get("sid")
    if not sid:
        raise SiemError("no sid returned by Splunk")

    deadline = time.time() + poll_seconds
    while time.time() < deadline:
        code, body = _request(f"{c['url']}/services/search/jobs/{sid}?output_mode=json",
                              headers={"Authorization": f"Splunk {c['token']}"})
        if code != 200:
            raise SiemError(f"job status failed (HTTP {code})")
        content = json.loads(body)["entry"][0]["content"]
        if content.get("isDone"):
            break
        time.sleep(1)
    else:
        raise SiemError(f"search did not finish within {poll_seconds}s (sid {sid})")

    code, body = _request(f"{c['url']}/services/search/jobs/{sid}/results?output_mode=json&count=0",
                          headers={"Authorization": f"Splunk {c['token']}"})
    if code != 200:
        raise SiemError(f"results fetch failed (HTTP {code})")
    data = json.loads(body)
    rows = [r for r in data.get("results") or []]
    return {"sid": sid, "job_url": f"{c['url']}/services/search/jobs/{sid}",
            "query": query, "earliest": earliest, "latest": latest,
            "rows": rows[:max_results], "returned": len(rows),
            "citation": f"splunk:sid={sid}"}


def hec_send(events: list[dict], sourcetype: str = "argus:json", index: str = "",
             host: str = "argus", timeout: int = 20) -> dict:
    """Push events to the HTTP Event Collector. Lab ingest only."""
    c = config()
    if not c["hec_token"]:
        raise SiemError("SPLUNK_HEC_TOKEN not configured")
    payload_lines = []
    for e in events[:5000]:
        envelope = {"event": e, "sourcetype": sourcetype, "host": host}
        if index:
            envelope["index"] = index
        payload_lines.append(json.dumps(envelope))
    payload = ("\n".join(payload_lines)).encode()
    code, body = _request(f"{c['hec_url']}/services/collector/event", "POST", payload,
                          {"Authorization": f"Splunk {c['hec_token']}", "Content-Type": "application/json"})
    if code in (401, 403):
        raise SiemError(f"HEC auth rejected (HTTP {code})")
    if code not in (200, 201):
        raise SiemError(f"HEC rejected the batch (HTTP {code}): {body[:200]!r}")
    return {"accepted": len(payload_lines), "http": code, "bytes": len(payload)}
