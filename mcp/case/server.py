"""
ARGUS case MCP server - zero-dependency, stdio transport (JSON-RPC 2.0, newline-delimited).

Why hand-rolled instead of the official SDK: the agent must run on a stock Windows
Python, inside WSL, and in CI with no network and no pip. MCP's stdio transport is a
small, stable surface (initialize / tools.list / tools.call), so we implement exactly
that and nothing else.

Run:  python server.py          (speaks MCP on stdin/stdout; logs never touch stdout)
Wire: DSH mcp-client bundle -> transport: stdio, command: python, args: [<this file>]

Security posture:
  * The human-only operations (approve / reject findings, raise the R-level) are NOT
    registered here. They live in cli/argus.py. A model cannot approve its own work.
  * Tool results are JSON text inside a single content block. They are data, never
    instructions; the persona is responsible for treating them that way.
"""

from __future__ import annotations

import json
import sys
import traceback
from pathlib import Path
from typing import Any, Callable

sys.path.insert(0, str(Path(__file__).resolve().parent))
import core  # noqa: E402
from core import ArgusError, Case  # noqa: E402

PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {"name": "argus-case", "version": "0.1.0"}


def _resolve_case(case_id: str) -> Case:
    return core.open_case(case_id)


# --------------------------------------------------------------------- tool impls

def t_case_list(args: dict) -> Any:
    base = core.case_root_from_env()
    if not base.exists():
        return {"argus_home": str(base), "cases": []}
    cases = []
    for d in sorted(p for p in base.iterdir() if (p / "CASE.json").exists()):
        meta = json.loads((d / "CASE.json").read_text(encoding="utf-8"))
        cases.append({"case_id": meta.get("case_id"), "name": meta.get("name"),
                      "status": meta.get("status"), "updated_at": meta.get("updated_at")})
    return {"argus_home": str(base), "cases": cases}


def t_case_init(args: dict) -> Any:
    c = Case.init(
        base=core.case_root_from_env(),
        case_id=args["case_id"],
        name=args["name"],
        examiner=args["examiner"],
        scope=args.get("scope", ""),
        r_level=args.get("r_level", "R0"),
        client=args.get("client", ""),
    )
    return c.info()


def t_case_info(args: dict) -> Any:
    return _resolve_case(args["case_id"]).info()


def t_evidence_register(args: dict) -> Any:
    return _resolve_case(args["case_id"]).register_evidence(
        path=args["path"], label=args.get("label"), notes=args.get("notes", ""),
        copy_into_case=bool(args.get("copy_into_case", False)),
    )


def t_evidence_verify(args: dict) -> Any:
    return _resolve_case(args["case_id"]).verify_evidence()


def t_finding_add(args: dict) -> Any:
    return _resolve_case(args["case_id"]).add_finding(
        title=args["title"], description=args.get("description", ""),
        artifacts=args.get("artifacts", []), confidence=args.get("confidence", "medium"),
        techniques=args.get("techniques", []), entities=args.get("entities", []),
        severity=args.get("severity", "medium"), host=args.get("host", ""),
    )


def t_finding_list(args: dict) -> Any:
    return _resolve_case(args["case_id"]).list_findings(
        status=args.get("status"), limit=int(args.get("limit", 100))
    )


def t_timeline_add(args: dict) -> Any:
    return _resolve_case(args["case_id"]).add_timeline(
        ts=args["timestamp"], source=args.get("source", "unknown"),
        description=args.get("description", ""), artifacts=args.get("artifacts", []),
        host=args.get("host", ""), technique=args.get("technique", ""),
    )


def t_timeline_query(args: dict) -> Any:
    return _resolve_case(args["case_id"]).query_timeline(
        start=args.get("start", ""), end=args.get("end", ""),
        contains=args.get("contains", ""), limit=int(args.get("limit", 200)),
    )


def t_coverage_set(args: dict) -> Any:
    return _resolve_case(args["case_id"]).set_coverage(args.get("items", []))


def t_ioc_add(args: dict) -> Any:
    return _resolve_case(args["case_id"]).add_ioc(
        value=args["value"], ioc_type=args.get("type", "unknown"),
        context=args.get("context", ""), artifacts=args.get("artifacts", []),
    )


def t_report_render(args: dict) -> Any:
    c = _resolve_case(args["case_id"])
    md = c.render_report(profile=args.get("profile", "full"))
    if args.get("save", True):
        out = c.root / "reports" / f"report-{args.get('profile', 'full')}-{core.utc_now().replace(':', '')}.md"
        out.write_text(md, encoding="utf-8")
        return {"saved": str(out), "markdown": md}
    return {"markdown": md}


def t_report_html(args: dict) -> Any:
    c = _resolve_case(args["case_id"])
    html = c.render_report_html(profile=args.get("profile", "full"))
    out = c.root / "reports" / f"report-{args.get('profile', 'full')}-{core.utc_now().replace(':', '')}.html"
    out.write_text(html, encoding="utf-8")
    return {"saved": str(out), "bytes": len(html)}


def t_bundle_export(args: dict) -> Any:
    return _resolve_case(args["case_id"]).export_bundle(args["dest"])


def t_bundle_verify(args: dict) -> Any:
    return Case.verify_bundle(args["path"])


# ----------------------------------------------------------------- tool registry

TOOLS: dict[str, dict] = {
    "case_list": {
        "fn": t_case_list,
        "description": "List ARGUS cases under ARGUS_HOME with id, name, status and last update.",
        "schema": {"type": "object", "properties": {}},
    },
    "case_init": {
        "fn": t_case_init,
        "description": "Create a new case directory (CASE.json, evidence/findings/timeline/coverage, audit logs).",
        "schema": {
            "type": "object",
            "properties": {
                "case_id": {"type": "string", "description": "3-64 chars: letters, digits, dot, dash, underscore"},
                "name": {"type": "string"},
                "examiner": {"type": "string", "description": "Human owner; embedded in finding ids and audit"},
                "scope": {"type": "string", "description": "What is in and out of scope"},
                "r_level": {"type": "string", "enum": ["R0", "R1", "R2", "R3"], "default": "R0"},
                "client": {"type": "string"},
            },
            "required": ["case_id", "name", "examiner"],
        },
    },
    "case_info": {
        "fn": t_case_info,
        "description": "Case metadata and counts (evidence, findings by status, timeline entries, coverage items).",
        "schema": {"type": "object", "properties": {"case_id": {"type": "string"}}, "required": ["case_id"]},
    },
    "evidence_register": {
        "fn": t_evidence_register,
        "description": "Hash a file or directory tree and register it as evidence (E-001...). Read-only afterwards.",
        "schema": {
            "type": "object",
            "properties": {
                "case_id": {"type": "string"},
                "path": {"type": "string"},
                "label": {"type": "string"},
                "notes": {"type": "string"},
                "copy_into_case": {"type": "boolean", "default": False,
                                   "description": "Copy into <case>/evidence and re-hash the copy"},
            },
            "required": ["case_id", "path"],
        },
    },
    "evidence_verify": {
        "fn": t_evidence_verify,
        "description": "Recompute every registered hash; reports mismatched and missing evidence.",
        "schema": {"type": "object", "properties": {"case_id": {"type": "string"}}, "required": ["case_id"]},
    },
    "finding_add": {
        "fn": t_finding_add,
        "description": ("Record an investigative finding. REQUIRES at least one artifact reference that "
                        "resolves to registered evidence (e.g. 'E-001', 'E-001#path', 'E-001:offset'). "
                        "Findings are created as DRAFT; only a human CLI review can approve them."),
        "schema": {
            "type": "object",
            "properties": {
                "case_id": {"type": "string"},
                "title": {"type": "string"},
                "description": {"type": "string"},
                "artifacts": {"type": "array", "items": {"type": "string"},
                              "description": "Citation gate: must resolve to registered evidence ids"},
                "confidence": {"type": "string", "enum": ["low", "medium", "high"]},
                "severity": {"type": "string", "enum": ["low", "medium", "high", "critical"]},
                "techniques": {"type": "array", "items": {"type": "string"}, "description": "ATT&CK ids"},
                "entities": {"type": "array", "items": {"type": "string"}},
                "host": {"type": "string"},
            },
            "required": ["case_id", "title", "artifacts"],
        },
    },
    "finding_list": {
        "fn": t_finding_list,
        "description": "List findings, optionally filtered by status (DRAFT/APPROVED/REJECTED/CONTESTED).",
        "schema": {
            "type": "object",
            "properties": {"case_id": {"type": "string"}, "status": {"type": "string"}, "limit": {"type": "integer"}},
            "required": ["case_id"],
        },
    },
    "timeline_add": {
        "fn": t_timeline_add,
        "description": "Add a timeline entry (UTC ISO8601). Must cite at least one registered artifact.",
        "schema": {
            "type": "object",
            "properties": {
                "case_id": {"type": "string"},
                "timestamp": {"type": "string", "description": "UTC ISO8601, e.g. 2026-12-12T02:14:00Z"},
                "source": {"type": "string"},
                "description": {"type": "string"},
                "artifacts": {"type": "array", "items": {"type": "string"}},
                "host": {"type": "string"},
                "technique": {"type": "string"},
            },
            "required": ["case_id", "timestamp", "artifacts"],
        },
    },
    "timeline_query": {
        "fn": t_timeline_query,
        "description": "Query timeline entries by start/end (ISO8601 strings) and substring.",
        "schema": {
            "type": "object",
            "properties": {"case_id": {"type": "string"}, "start": {"type": "string"}, "end": {"type": "string"},
                           "contains": {"type": "string"}, "limit": {"type": "integer"}},
            "required": ["case_id"],
        },
    },
    "coverage_set": {
        "fn": t_coverage_set,
        "description": ("Record what evidence was expected vs available. Feeds the report's limitation "
                        "section; this is how the agent states what it could not see."),
        "schema": {
            "type": "object",
            "properties": {
                "case_id": {"type": "string"},
                "items": {"type": "array", "items": {
                    "type": "object",
                    "properties": {"area": {"type": "string"}, "expected": {"type": "string"},
                                   "available": {"type": "boolean"}, "gap": {"type": "string"},
                                   "impact": {"type": "string"}},
                    "required": ["area", "available"]}},
            },
            "required": ["case_id", "items"],
        },
    },
    "ioc_add": {
        "fn": t_ioc_add,
        "description": "Record an indicator with its source artifact. An IOC without a citation is rejected.",
        "schema": {
            "type": "object",
            "properties": {"case_id": {"type": "string"}, "value": {"type": "string"}, "type": {"type": "string"},
                           "context": {"type": "string"}, "artifacts": {"type": "array", "items": {"type": "string"}}},
            "required": ["case_id", "value", "artifacts"],
        },
    },
    "report_render": {
        "fn": t_report_render,
        "description": ("Render the case report as markdown. Profiles: full, executive, timeline, ioc. "
                        "Only APPROVED findings are promoted in the executive profile; DRAFT ones stay visible."),
        "schema": {
            "type": "object",
            "properties": {"case_id": {"type": "string"},
                           "profile": {"type": "string", "enum": ["full", "executive", "timeline", "ioc"]},
                           "save": {"type": "boolean", "default": True}},
            "required": ["case_id"],
        },
    },
    "bundle_export": {
        "fn": t_bundle_export,
        "description": "Export a portable, hash-manifested evidence bundle a third party can verify offline.",
        "schema": {"type": "object", "properties": {"case_id": {"type": "string"}, "dest": {"type": "string"}},
                   "required": ["case_id", "dest"]},
    },
    "report_export_html": {
        "fn": t_report_html,
        "description": ("Render a self-contained HTML report (no external CSS/JS) with findings, timeline, "
                        "evidence hashes and the limitations section - suitable for email or a filing."),
        "schema": {"type": "object", "properties": {
            "case_id": {"type": "string"},
            "profile": {"type": "string", "enum": ["full", "executive"]}},
            "required": ["case_id"]},
    },
    "bundle_verify": {
        "fn": t_bundle_verify,
        "description": "Verify a bundle directory: every file hash, the root hash, and missing files.",
        "schema": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]},
    },
}


# -------------------------------------------------------------------- JSON-RPC

def _log(msg: str) -> None:
    print(f"[argus-case] {msg}", file=sys.stderr, flush=True)


def _send(obj: dict) -> None:
    sys.stdout.write(json.dumps(obj, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def _result(req_id: Any, result: dict) -> None:
    _send({"jsonrpc": "2.0", "id": req_id, "result": result})


def _error(req_id: Any, code: int, message: str) -> None:
    _send({"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}})


def handle(msg: dict) -> None:
    method = msg.get("method")
    req_id = msg.get("id")
    params = msg.get("params") or {}

    if method == "initialize":
        _result(req_id, {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": SERVER_INFO,
            "instructions": ("ARGUS case spine. Findings require artifact citations. "
                             "Approval happens outside this server."),
        })
        return
    if method in ("notifications/initialized", "initialized"):
        return
    if method == "ping":
        _result(req_id, {})
        return
    if method == "tools/list":
        _result(req_id, {"tools": [
            {"name": name, "description": spec["description"], "inputSchema": spec["schema"]}
            for name, spec in TOOLS.items()
        ]})
        return
    if method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") or {}
        spec = TOOLS.get(name)
        if not spec:
            _result(req_id, {"content": [{"type": "text", "text": f"unknown tool: {name}"}], "isError": True})
            return
        try:
            out = spec["fn"](args)
            _result(req_id, {"content": [{"type": "text", "text": json.dumps(out, ensure_ascii=False, default=str)}],
                             "isError": False})
        except ArgusError as e:
            _result(req_id, {"content": [{"type": "text", "text": f"ERROR: {e}"}], "isError": True})
        except KeyError as e:
            _result(req_id, {"content": [{"type": "text", "text": f"ERROR: missing required argument {e}"}],
                             "isError": True})
        except Exception as e:  # noqa: BLE001 - never kill the server on a tool bug
            _log(traceback.format_exc())
            _result(req_id, {"content": [{"type": "text", "text": f"ERROR: {type(e).__name__}: {e}"}],
                             "isError": True})
        return
    if req_id is not None:
        _error(req_id, -32601, f"method not found: {method}")


def main() -> int:
    _log(f"ready ({SERVER_INFO['name']} {SERVER_INFO['version']}); ARGUS_HOME={core.case_root_from_env()}")
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as e:
            _log(f"bad json: {e}")
            continue
        if isinstance(msg, list):
            for m in msg:
                handle(m)
        else:
            handle(msg)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
