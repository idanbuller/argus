"""
ARGUS cloud MCP server - stdio JSON-RPC.

Tools: cloud_normalize, cloud_chain, cloud_coverage, cloud_ingest.
Analysis is offline over exported logs; nothing here calls a cloud API, so no credentials are
needed and no request can touch a live tenant.
"""

from __future__ import annotations

import json
import sys
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "case"))
sys.path.insert(0, str(HERE.parent / "index"))

import cloud_core  # noqa: E402
from cloud_core import CloudError, coverage_audit, identity_chain, load_records, normalize_many  # noqa: E402
import index_core  # noqa: E402
import core as case_core  # noqa: E402

PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {"name": "argus-cloud", "version": "0.1.0"}


def t_normalize(a: dict) -> dict:
    rows = normalize_many(load_records(a["path"]))
    limit = int(a.get("limit", 100))
    stats: dict[str, int] = {}
    for r in rows:
        stats[r["provider"]] = stats.get(r["provider"], 0) + 1
    return {"rows": len(rows), "by_provider": stats, "sample": rows[:limit]}


def t_chain(a: dict) -> dict:
    rows = normalize_many(load_records(a["path"]))
    return identity_chain(rows)


def t_coverage(a: dict) -> dict:
    return coverage_audit(a.get("present", []), a.get("providers"))


def t_ingest(a: dict) -> dict:
    case = case_core.open_case(a["case_id"])
    rows = normalize_many(load_records(a["path"]))
    ix = index_core.make_index(case.root)
    tmp = case.root / "extractions" / "cloud-normalized.jsonl"
    tmp.parent.mkdir(parents=True, exist_ok=True)
    with tmp.open("w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps({k: v for k, v in r.items() if k != "raw"}, ensure_ascii=False) + "\n")
    out = ix.ingest_file(tmp, a["evidence_id"], fmt="jsonl", source=a.get("source", "cloud"))
    ix.db.close()
    out["by_provider"] = {p: sum(1 for r in rows if r["provider"] == p) for p in {r["provider"] for r in rows}}
    return out


TOOLS = {
    "cloud_normalize": {
        "fn": t_normalize,
        "description": ("Auto-detect and normalise cloud log exports (CloudTrail, M365 UAL, Azure Activity, "
                        "GCP audit, Kubernetes audit) into one row shape: ts, actor, action, resource, source_ip, result."),
        "schema": {"type": "object", "properties": {"path": {"type": "string"}, "limit": {"type": "integer", "default": 100}},
                   "required": ["path"]}},
    "cloud_chain": {
        "fn": t_chain,
        "description": ("Build the identity chain: principals, and every hop where the acting principal changes via "
                        "AssumeRole, consent grant, impersonation, role binding or token creation."),
        "schema": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]}},
    "cloud_coverage": {
        "fn": t_coverage,
        "description": ("Forensic readiness audit: which expected log sources are present or missing per provider, "
                        "with a readiness percentage and verdict. Use this to state evidence debt."),
        "schema": {"type": "object", "properties": {
            "present": {"type": "array", "items": {"type": "string"}, "description": "log sources the case actually has"},
            "providers": {"type": "array", "items": {"type": "string", "enum": ["aws", "azure", "m365", "gcp", "k8s"]}}},
            "required": ["present"]}},
    "cloud_ingest": {
        "fn": t_ingest,
        "description": "Normalise a cloud export and load it into the case index so timeline/search see it.",
        "schema": {"type": "object", "properties": {
            "case_id": {"type": "string"}, "path": {"type": "string"}, "evidence_id": {"type": "string"},
            "source": {"type": "string"}}, "required": ["case_id", "path", "evidence_id"]}},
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
            "instructions": "ARGUS cloud plane. Offline analysis of exported logs; no live API calls, no credentials."}})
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
        except (CloudError, case_core.ArgusError, index_core.IndexError_) as e:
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
    print(f"[argus-cloud] ready; ARGUS_HOME={case_core.case_root_from_env()}", file=sys.stderr, flush=True)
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
