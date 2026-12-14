"""
ARGUS intel MCP server - indicator enrichment with explicit provenance.

Tools: intel_lookup, intel_status, intel_cache_stats, intel_cache_clear.
Read-only: no provider is ever asked to block, submit or modify anything.
"""

from __future__ import annotations

import json
import sqlite3
import sys
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import intel_core as ic  # noqa: E402

PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {"name": "argus-intel", "version": "0.1.0"}


def t_lookup(a: dict) -> dict:
    return ic.lookup(a["indicator"], a.get("providers"), use_cache=bool(a.get("use_cache", True)))


def t_status(a: dict) -> dict:
    rows = ic.provider_status()
    return {"providers": rows,
            "ready": [r["provider"] for r in rows if r["configured"]],
            "needs_key": [r["env_var"] for r in rows if r["needs_key"] and not r["configured"]]}


def t_cache_stats(a: dict) -> dict:
    db = ic._db()
    try:
        n, oldest, newest = db.execute(
            "SELECT COUNT(*), MIN(at), MAX(at) FROM cache").fetchone()
    finally:
        db.close()
    fmt = lambda t: ic.time.strftime("%Y-%m-%dT%H:%M:%SZ", ic.time.gmtime(t)) if t else None
    return {"entries": n, "oldest": fmt(oldest), "newest": fmt(newest), "path": str(ic.CACHE_DB)}


def t_cache_clear(a: dict) -> dict:
    days = float(a.get("older_than_days", 30))
    cutoff = int(ic.time.time() - days * 86400)
    db = ic._db()
    try:
        cur = db.execute("DELETE FROM cache WHERE at < ?", (cutoff,))
        db.commit()
        return {"deleted": cur.rowcount, "older_than_days": days}
    finally:
        db.close()


TOOLS = {
    "intel_lookup": {
        "fn": t_lookup,
        "description": ("Enrich an indicator (ip, domain, file hash, url) across free intelligence sources. "
                        "Returns MATCH / NO_MATCH / UNAVAILABLE per source plus an overall verdict that never "
                        "claims 'clean' when a source could not be asked."),
        "schema": {"type": "object", "properties": {
            "indicator": {"type": "string"},
            "providers": {"type": "array", "items": {"type": "string"},
                          "description": "optional subset; default is every provider that supports the type"},
            "use_cache": {"type": "boolean", "default": True}},
            "required": ["indicator"]},
    },
    "intel_status": {
        "fn": t_status,
        "description": "Which intelligence providers are configured and which environment variables are still missing.",
        "schema": {"type": "object", "properties": {}},
    },
    "intel_cache_stats": {
        "fn": t_cache_stats,
        "description": "Rows in the local enrichment cache and its time range.",
        "schema": {"type": "object", "properties": {}},
    },
    "intel_cache_clear": {
        "fn": t_cache_clear,
        "description": "Delete cached enrichment older than N days (default 30).",
        "schema": {"type": "object", "properties": {"older_than_days": {"type": "number", "default": 30}}},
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
            "instructions": ("ARGUS intel: read-only enrichment with provenance. A missing key is "
                             "UNAVAILABLE, never 'clean'.")}})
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
        except ic.IntelError as e:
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
    print("[argus-intel] ready", file=sys.stderr, flush=True)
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
