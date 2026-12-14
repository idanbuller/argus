"""
ARGUS detection MCP server - stdio JSON-RPC.

Tools: detect_load, detect_compile, detect_test, detect_coverage.
Everything is offline: a rule is validated and back-tested against exported records, so a
detection can be proven before it ever reaches a SIEM.
"""

from __future__ import annotations

import json
import sys
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "index"))
sys.path.insert(0, str(HERE.parent.parent / ".pylibs"))

from detect_core import (DetectError, compile_kql, compile_spl, coverage, load_rule,  # noqa: E402
                         match_many)
import index_core  # noqa: E402

PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {"name": "argus-detect", "version": "0.1.0"}


def _records(path: str) -> list[dict]:
    p = Path(path).expanduser()
    if not p.exists():
        raise DetectError(f"no such records file: {p}")
    if p.suffix.lower() in (".jsonl", ".ndjson"):
        return [json.loads(l) for l in p.read_text(encoding="utf-8-sig").splitlines() if l.strip()]
    data = json.loads(p.read_text(encoding="utf-8-sig"))
    if isinstance(data, list):
        return data
    for key in ("events", "records", "Records", "data"):
        if isinstance(data, dict) and isinstance(data.get(key), list):
            return data[key]
    return [data]


def t_load(a: dict) -> dict:
    r = load_rule(a["path"])
    det = r.get("detection") or {}
    return {
        "title": r.get("title"), "id": r.get("id"), "level": r.get("level"),
        "tags": r.get("tags"), "logsource": r.get("logsource"),
        "selections": [k for k, v in det.items() if k != "condition" and isinstance(v, dict)],
        "condition": det.get("condition"),
        "supported": True,
        "limits": ["no aggregations", "no temporal correlation", "no near/sequence"],
    }


def t_compile(a: dict) -> dict:
    rule = load_rule(a["path"])
    target = (a.get("target") or "spl").lower()
    if target == "spl":
        query = compile_spl(rule, index=a.get("index", "*"), sourcetype=a.get("sourcetype", ""))
    elif target == "kql":
        query = compile_kql(rule, table=a.get("table", "SecurityEvent"))
    else:
        raise DetectError("target must be 'spl' or 'kql'")
    return {"rule": rule.get("title"), "target": target, "query": query}


def t_test(a: dict) -> dict:
    rule = load_rule(a["path"])
    records = _records(a["records"])
    res = match_many(rule, records)
    res["sample_size"] = len(records)
    if a.get("index_rule"):
        pass  # reserved: index a rule for coverage bookkeeping
    return res


def t_coverage(a: dict) -> dict:
    rules = [load_rule(p) for p in a.get("rule_paths", [])]
    return coverage(rules, a.get("techniques"))


TOOLS = {
    "detect_load": {
        "fn": t_load,
        "description": "Parse a Sigma rule (YAML or JSON) and report its selections, condition, tags and the supported subset.",
        "schema": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]}},
    "detect_compile": {
        "fn": t_compile,
        "description": "Compile a Sigma rule to a Splunk SPL or Microsoft KQL query (documented subset: no aggregations or correlations).",
        "schema": {"type": "object", "properties": {
            "path": {"type": "string"}, "target": {"type": "string", "enum": ["spl", "kql"], "default": "spl"},
            "index": {"type": "string"}, "sourcetype": {"type": "string"}, "table": {"type": "string"}},
            "required": ["path"]}},
    "detect_test": {
        "fn": t_test,
        "description": "Back-test a rule against exported records (JSON/JSONL). Returns hit counts, indexes and sample matches - the local equivalent of a SIEM search.",
        "schema": {"type": "object", "properties": {"path": {"type": "string"}, "records": {"type": "string"}},
                   "required": ["path", "records"]}},
    "detect_coverage": {
        "fn": t_coverage,
        "description": "Map ATT&CK techniques to the loaded rules and report coverage percentage and uncovered techniques.",
        "schema": {"type": "object", "properties": {
            "rule_paths": {"type": "array", "items": {"type": "string"}},
            "techniques": {"type": "array", "items": {"type": "string"}}}, "required": ["rule_paths"]}},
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
            "instructions": "ARGUS detection plane: Sigma subset to SPL/KQL, offline back-testing, ATT&CK coverage."}})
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
        except DetectError as e:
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
    print("[argus-detect] ready", file=sys.stderr, flush=True)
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
