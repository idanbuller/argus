"""
ARGUS index MCP server - stdio JSON-RPC, stdlib only.

Tools: index_ingest, index_search, index_aggregate, index_timeline, index_hosts, index_stats.
Backend: SQLite at <case>/index.sqlite (same contract the OpenSearch backend will satisfy later).
"""

from __future__ import annotations

import json
import sys
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "case"))

import index_core as idx  # noqa: E402
from index_core import Index, IndexError_  # noqa: E402
import core as case_core  # noqa: E402  (argus case core: ARGUS_HOME resolution)

PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {"name": "argus-index", "version": "0.1.0"}


def _index(case_id: str):
    case = case_core.open_case(case_id)
    # Backend is chosen by environment (ARGUS_INDEX_BACKEND); default stays SQLite so T0 needs nothing.
    return idx.make_index(case.root)


def t_ingest(a: dict) -> dict:
    return _index(a["case_id"]).ingest_file(
        a["path"], evidence_id=a["evidence_id"], fmt=a.get("fmt", "auto"),
        source=a.get("source", ""), limit=a.get("limit"),
    )


def t_search(a: dict) -> list:
    return _index(a["case_id"]).search(
        contains=a.get("contains", ""), host=a.get("host", ""), actor=a.get("actor", ""),
        action=a.get("action", ""), evidence_id=a.get("evidence_id", ""),
        start=a.get("start", ""), end=a.get("end", ""), limit=int(a.get("limit", 50)),
        order=a.get("order", "asc"),
    )


def t_aggregate(a: dict) -> list:
    return _index(a["case_id"]).aggregate(a["field"], top=int(a.get("top", 25)))


def t_timeline(a: dict) -> list:
    return _index(a["case_id"]).timeline(start=a.get("start", ""), end=a.get("end", ""),
                                         limit=int(a.get("limit", 200)))


def t_hosts(a: dict) -> list:
    return _index(a["case_id"]).hosts()


def t_stats(a: dict) -> dict:
    return _index(a["case_id"]).stats()


TOOLS = {
    "index_ingest": {
        "fn": t_ingest,
        "description": ("Parse a CSV/TSV/JSON/JSONL/text file into the case index. Auto-detects timestamp, host, "
                        "actor, action and object columns via a documented alias list. Idempotent per record."),
        "schema": {"type": "object", "properties": {
            "case_id": {"type": "string"},
            "path": {"type": "string"},
            "evidence_id": {"type": "string", "description": "Registered evidence id this file belongs to (E-001)"},
            "fmt": {"type": "string", "enum": ["auto", "csv", "tsv", "json", "jsonl", "text"], "default": "auto"},
            "source": {"type": "string", "description": "Logical source name, e.g. 'Security.evtx'"},
            "limit": {"type": "integer"},
        }, "required": ["case_id", "path", "evidence_id"]},
    },
    "index_search": {
        "fn": t_search,
        "description": "Search indexed events by substring and/or exact fields and time range. Returns bounded rows with record_ref citations.",
        "schema": {"type": "object", "properties": {
            "case_id": {"type": "string"}, "contains": {"type": "string"}, "host": {"type": "string"},
            "actor": {"type": "string"}, "action": {"type": "string"}, "evidence_id": {"type": "string"},
            "start": {"type": "string"}, "end": {"type": "string"},
            "limit": {"type": "integer", "default": 50},
            "order": {"type": "string", "enum": ["asc", "desc"], "default": "asc"},
        }, "required": ["case_id"]},
    },
    "index_aggregate": {
        "fn": t_aggregate,
        "description": "Top values for one field (host, actor, action, object, source, evidence_id). Use for stack counting and rarity analysis.",
        "schema": {"type": "object", "properties": {
            "case_id": {"type": "string"},
            "field": {"type": "string", "enum": ["host", "actor", "action", "object", "source", "evidence_id"]},
            "top": {"type": "integer", "default": 25},
        }, "required": ["case_id", "field"]},
    },
    "index_timeline": {
        "fn": t_timeline,
        "description": "Chronological events across all indexed sources, optionally bounded by UTC ISO8601 start/end.",
        "schema": {"type": "object", "properties": {
            "case_id": {"type": "string"}, "start": {"type": "string"}, "end": {"type": "string"},
            "limit": {"type": "integer", "default": 200},
        }, "required": ["case_id"]},
    },
    "index_hosts": {
        "fn": t_hosts,
        "description": "Host inventory with event counts and observed time range - the fastest way to spot a host with suspiciously little or much telemetry.",
        "schema": {"type": "object", "properties": {"case_id": {"type": "string"}}, "required": ["case_id"]},
    },
    "index_stats": {
        "fn": t_stats,
        "description": "Index health: event count, time span, rows without a parsable timestamp, and per-ingest provenance.",
        "schema": {"type": "object", "properties": {"case_id": {"type": "string"}}, "required": ["case_id"]},
    },
}


def _send(obj: dict) -> None:
    sys.stdout.write(json.dumps(obj, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def handle(msg: dict) -> None:
    method, rid, params = msg.get("method"), msg.get("id"), (msg.get("params") or {})
    if method == "initialize":
        _send({"jsonrpc": "2.0", "id": rid, "result": {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": SERVER_INFO,
            "instructions": "ARGUS evidence index. Every row carries evidence_id + record_ref you can cite."}})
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
            _send({"jsonrpc": "2.0", "id": rid, "result": {
                "content": [{"type": "text", "text": json.dumps(out, ensure_ascii=False, default=str)}], "isError": False}})
        except (IndexError_, case_core.ArgusError) as e:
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
    print(f"[argus-index] ready; ARGUS_HOME={case_core.case_root_from_env()}", file=sys.stderr, flush=True)
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as e:
            print(f"[argus-index] bad json: {e}", file=sys.stderr, flush=True)
            continue
        for m in (msg if isinstance(msg, list) else [msg]):
            handle(m)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

