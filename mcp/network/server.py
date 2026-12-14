"""
ARGUS network MCP server - Zeek log analysis and beacon scoring.

Tools: net_summary, net_beacons, net_dns.
Read-only over log files; no live capture is started from here (the zeek compose service does that).
"""

from __future__ import annotations

import json
import sys
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import network_core as nc  # noqa: E402

PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {"name": "argus-network", "version": "0.1.0"}


def t_summary(a: dict) -> dict:
    return nc.summary(a["logs_dir"])


def t_beacons(a: dict) -> dict:
    return nc.beacons(a["logs_dir"], int(a.get("min_connections", 8)),
                      float(a.get("max_cv", 0.35)), float(a.get("min_interval", 5.0)))


def t_dns(a: dict) -> dict:
    return nc.dns_summary(a["logs_dir"], int(a.get("top", 10)))


TOOLS = {
    "net_summary": {
        "fn": t_summary,
        "description": "Summarise a Zeek conn.log: connection count, bytes, top talkers/destinations/services.",
        "schema": {"type": "object", "properties": {"logs_dir": {"type": "string"}}, "required": ["logs_dir"]},
    },
    "net_beacons": {
        "fn": t_beacons,
        "description": ("RITA-style beacon candidates from conn.log: repeated connections with low interval "
                        "jitter. Returns count, mean interval, coefficient of variation and a score."),
        "schema": {"type": "object", "properties": {
            "logs_dir": {"type": "string"}, "min_connections": {"type": "integer", "default": 8},
            "max_cv": {"type": "number", "default": 0.35},
            "min_interval": {"type": "number", "default": 5.0}},
            "required": ["logs_dir"]},
    },
    "net_dns": {
        "fn": t_dns,
        "description": "Summarise dns.log: query volume, response codes, long/random labels (tunnel smell).",
        "schema": {"type": "object", "properties": {"logs_dir": {"type": "string"},
                                                    "top": {"type": "integer", "default": 10}},
                   "required": ["logs_dir"]},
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
            "instructions": "ARGUS network: Zeek log analysis + beacon scoring. Read-only."}})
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
        except nc.NetworkError as e:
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
    print("[argus-network] ready", file=sys.stderr, flush=True)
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
