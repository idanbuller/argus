"""
ARGUS memory MCP server - Volatility 3 plugins over a memory image, executed inside SIFT.

Tools: memory_status, memory_plugins, memory_run.
"""

from __future__ import annotations

import json
import sys
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import memory_core as mc  # noqa: E402

PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {"name": "argus-memory", "version": "0.1.0"}


def t_status(a: dict) -> dict:
    return mc.status()


def t_plugins(a: dict) -> list:
    return mc.list_plugins()


def t_run(a: dict) -> dict:
    return mc.run_plugin(a["image"], a["plugin"], timeout=int(a.get("timeout", 1200)),
                         use_container=a.get("container", ""))


TOOLS = {
    "memory_status": {
        "fn": t_status,
        "description": "Check Docker, the SIFT image and the allowed Volatility plugin set.",
        "schema": {"type": "object", "properties": {}},
    },
    "memory_plugins": {
        "fn": t_plugins,
        "description": "List the Volatility plugins this plane allows, with what each answers.",
        "schema": {"type": "object", "properties": {}},
    },
    "memory_run": {
        "fn": t_run,
        "description": ("Run one Volatility 3 plugin against a memory image inside the SIFT container "
                        "(read-only mount). Returns stdout, the exact command and the return code."),
        "schema": {"type": "object", "properties": {
            "image": {"type": "string", "description": "path to the memory image on the host"},
            "plugin": {"type": "string", "description": "e.g. windows.pslist"},
            "timeout": {"type": "integer", "default": 1200},
            "container": {"type": "string", "description": "optional: reuse a running SIFT container"}},
            "required": ["image", "plugin"]},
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
            "instructions": "ARGUS memory: Volatility 3 inside SIFT, read-only evidence mount."}})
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
        except mc.MemoryError_ as e:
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
    print("[argus-memory] ready", file=sys.stderr, flush=True)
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
