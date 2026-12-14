"""
ARGUS SIEM MCP server - Splunk search and HEC ingest.

Tools: siem_status, splunk_search, splunk_hec.
Read-only against Splunk objects; the only write is event ingest to the HEC.
"""

from __future__ import annotations

import json
import sys
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import siem_core as sc  # noqa: E402

PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {"name": "argus-siem", "version": "0.1.0"}


def t_status(a: dict) -> dict:
    return sc.status()


def t_search(a: dict) -> dict:
    return sc.search(a["query"], earliest=a.get("earliest", "-24h"), latest=a.get("latest", "now"),
                     max_results=int(a.get("max_results", 100)),
                     poll_seconds=int(a.get("poll_seconds", 30)))


def t_hec(a: dict) -> dict:
    return sc.hec_send(a.get("events", []), sourcetype=a.get("sourcetype", "argus:json"),
                       index=a.get("index", ""), host=a.get("host", "argus"))


TOOLS = {
    "siem_status": {
        "fn": t_status,
        "description": "Check Splunk reachability and which tokens are configured (search REST and HEC).",
        "schema": {"type": "object", "properties": {}},
    },
    "splunk_search": {
        "fn": t_search,
        "description": ("Run a Splunk search and return rows plus the search id (sid) so the finding can be "
                        "reproduced. Read-only: creates a job, reads results, changes nothing."),
        "schema": {"type": "object", "properties": {
            "query": {"type": "string"},
            "earliest": {"type": "string", "default": "-24h"},
            "latest": {"type": "string", "default": "now"},
            "max_results": {"type": "integer", "default": 100},
            "poll_seconds": {"type": "integer", "default": 30}},
            "required": ["query"]},
    },
    "splunk_hec": {
        "fn": t_hec,
        "description": "Send events to the Splunk HTTP Event Collector (lab ingest for detection testing).",
        "schema": {"type": "object", "properties": {
            "events": {"type": "array", "items": {"type": "object"}},
            "sourcetype": {"type": "string"}, "index": {"type": "string"}, "host": {"type": "string"}},
            "required": ["events"]},
    },
}


def _send(o: dict) -> None:
    sys.stdout.write(json.dumps(o, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def handle(msg: dict) -> None:
    method, rid, params = msg.get("method"), msg.get("id"), (msg.get("params") or {})
    if method == "initialize":
        _send({"jsonrpc": "2.0", "id": rid, "result": {
            "protocolVersion": PROTOCOL_VERSION, "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": SERVER_INFO,
            "instructions": "ARGUS SIEM: Splunk search with sid citations, HEC ingest. No object writes."}})
        return
    if method in ("notifications/initialized", "initialized"):
        return
    if method == "ping":
        _send({"jsonrpc": "2.0", "id": rid, "result": {}})
        return
    if method == "tools/list":
        _send({"jsonrpc": "2.0", "id": rid, "result": {"tools": [
            {"name": n, "description": s["description"], "inputSchema": s["schema"]} for n, s in TOOLS.items()]}})
        return
    if method == "tools/call":
        name, args = params.get("name"), (params.get("arguments") or {})
        spec = TOOLS.get(name)
        if not spec:
            _send({"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": f"unknown tool: {name}"}], "isError": True}})
            return
        try:
            out = spec["fn"](args)
            _send({"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": json.dumps(out, ensure_ascii=False, default=str)}], "isError": False}})
        except sc.SiemError as e:
            _send({"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": f"ERROR: {e}"}], "isError": True}})
        except KeyError as e:
            _send({"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": f"ERROR: missing argument {e}"}], "isError": True}})
        except Exception as e:  # noqa: BLE001
            print(traceback.format_exc(), file=sys.stderr, flush=True)
            _send({"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": f"ERROR: {type(e).__name__}: {e}"}], "isError": True}})
        return
    if rid is not None:
        _send({"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": f"method not found: {method}"}})


def main() -> int:
    print("[argus-siem] ready", file=sys.stderr, flush=True)
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        for m in (msg if isinstance(msg, list) else [msg]):
            handle(m)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
