"""
ARGUS Timesketch MCP server - create sketches and push timelines.

Tools: ts_status, ts_sketches, ts_sketch_create, ts_upload.
Additive only: no sketch deletion, no timeline editing.
"""

from __future__ import annotations

import json
import sys
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import timesketch_core as ts  # noqa: E402

PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {"name": "argus-timesketch", "version": "0.1.0"}


def _client() -> ts.Client:
    return ts.Client()


def t_status(a: dict) -> dict:
    return _client().status()


def t_sketches(a: dict) -> list:
    return _client().sketches()


def t_create(a: dict) -> dict:
    return _client().create_sketch(a["name"], a.get("description", ""))


def t_upload(a: dict) -> dict:
    return _client().upload(a["sketch_id"], a["file_path"], a.get("timeline_name", ""))


TOOLS = {
    "ts_status": {
        "fn": t_status,
        "description": "Check Timesketch reachability and credentials, and how many sketches exist.",
        "schema": {"type": "object", "properties": {}},
    },
    "ts_sketches": {
        "fn": t_sketches,
        "description": "List sketches (id, name, description, created).",
        "schema": {"type": "object", "properties": {}},
    },
    "ts_sketch_create": {
        "fn": t_create,
        "description": "Create a sketch to hold timelines for one case or one question.",
        "schema": {"type": "object", "properties": {"name": {"type": "string"},
                                                    "description": {"type": "string"}},
                   "required": ["name"]},
    },
    "ts_upload": {
        "fn": t_upload,
        "description": "Upload a CSV/JSONL timeline into a sketch (Timesketch infers the columns).",
        "schema": {"type": "object", "properties": {"sketch_id": {"type": "string"},
                                                    "file_path": {"type": "string"},
                                                    "timeline_name": {"type": "string"}},
                   "required": ["sketch_id", "file_path"]},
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
            "instructions": "ARGUS Timesketch: create sketches, upload timelines. Additive only."}})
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
        except ts.TsError as e:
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
    print("[argus-timesketch] ready", file=sys.stderr, flush=True)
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
