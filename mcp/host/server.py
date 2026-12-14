"""
ARGUS host MCP server - read-only disk image + event log access over stdio JSON-RPC.

Tools: disk_info, disk_list, disk_find, disk_extract, evtx_query.
Nothing here writes to evidence; extraction goes to the path the caller names (the case's
extractions/ directory by convention).
"""

from __future__ import annotations

import json
import sys
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "case"))

import host_core  # noqa: E402
from host_core import HostError, Image, evtx_records  # noqa: E402
import core as case_core  # noqa: E402

PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {"name": "argus-host", "version": "0.1.0"}


def t_disk_info(a: dict) -> dict:
    with Image(a["image"]) as im:
        out = im.info()
        out["root"] = im.list_dir("/", limit=int(a.get("limit", 50)))
        return out


def t_disk_list(a: dict) -> list:
    with Image(a["image"]) as im:
        return im.list_dir(a.get("path", "/"), limit=int(a.get("limit", 500)))


def t_disk_find(a: dict) -> dict:
    with Image(a["image"]) as im:
        return im.find(a["name"], start=a.get("start", "/"), limit=int(a.get("limit", 50)),
                       max_entries=int(a.get("max_entries", 200000)))


def t_disk_extract(a: dict) -> dict:
    dest = a.get("dest")
    if not dest and a.get("case_id"):
        case = case_core.open_case(a["case_id"])
        dest = str(case.root / "extractions")
    if not dest:
        raise HostError("provide dest= or case_id=")
    with Image(a["image"]) as im:
        return im.extract(a["path"], dest, max_bytes=int(a.get("max_bytes", 256 * 1024 * 1024)))


def t_evtx_query(a: dict) -> dict:
    return evtx_records(a["path"], limit=int(a.get("limit", 500)), contains=a.get("contains", ""))


def t_evt_query(a: dict) -> dict:
    """Legacy .evt (Windows XP/2003) - a different format that python-evtx cannot read."""
    from host_core import evt_records
    return evt_records(a["path"], limit=int(a.get("limit", 500)), contains=a.get("contains", ""))


TOOLS = {
    "disk_info": {"fn": t_disk_info,
                  "description": "Open a disk image (E01/EWF, dd) and report filesystem type, size and the root directory.",
                  "schema": {"type": "object", "properties": {"image": {"type": "string"}, "limit": {"type": "integer", "default": 50}},
                             "required": ["image"]}},
    "disk_list": {"fn": t_disk_list,
                  "description": "List one directory inside an image with MACB timestamps, inode, size and deleted flag.",
                  "schema": {"type": "object", "properties": {"image": {"type": "string"}, "path": {"type": "string", "default": "/"},
                                                              "limit": {"type": "integer", "default": 500}}, "required": ["image"]}},
    "disk_find": {"fn": t_disk_find,
                  "description": "Breadth-first filename search inside an image. Bounded by max_entries; reports truncation honestly.",
                  "schema": {"type": "object", "properties": {"image": {"type": "string"}, "name": {"type": "string"},
                                                              "start": {"type": "string", "default": "/"}, "limit": {"type": "integer", "default": 50},
                                                              "max_entries": {"type": "integer", "default": 200000}},
                             "required": ["image", "name"]}},
    "disk_extract": {"fn": t_disk_extract,
                     "description": "Extract one file from the image to disk, returning its SHA-256. Read-only on the source.",
                     "schema": {"type": "object", "properties": {"image": {"type": "string"}, "path": {"type": "string"},
                                                                 "dest": {"type": "string"}, "case_id": {"type": "string"},
                                                                 "max_bytes": {"type": "integer"}},
                                "required": ["image", "path"]}},
    "evtx_query": {"fn": t_evtx_query,
                   "description": "Read Windows .evtx records as XML, optionally filtering by substring. Bounded by limit.",
                   "schema": {"type": "object", "properties": {"path": {"type": "string"}, "limit": {"type": "integer", "default": 500},
                                                               "contains": {"type": "string"}}, "required": ["path"]}},
    "evt_query": {"fn": t_evt_query,
                  "description": ("Read a legacy Windows .evt log (XP/2003) - a different format from .evtx. "
                                  "Returns record number, timestamp, event id, type, source and the first strings."),
                  "schema": {"type": "object", "properties": {"path": {"type": "string"}, "limit": {"type": "integer", "default": 500},
                                                              "contains": {"type": "string"}}, "required": ["path"]}},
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
            "instructions": "ARGUS host plane: read-only image and event log access. Cite image paths and hashes."}})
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
        except (HostError, case_core.ArgusError) as e:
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
    print(f"[argus-host] ready; pylibs={host_core.PYLIBS}", file=sys.stderr, flush=True)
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
