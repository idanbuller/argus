"""
ARGUS email MCP server - phishing and message triage from .eml files.

Tools: email_parse, email_attachments, email_iocs.
Everything is local: no message content leaves the machine.
"""

from __future__ import annotations

import json
import sys
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import email_core as ec  # noqa: E402

PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {"name": "argus-email", "version": "0.1.0"}


def t_parse(a: dict) -> dict:
    return ec.parse(a["path"], max_attachment_bytes=int(a.get("max_attachment_bytes", 50 * 1024 * 1024)))


def t_attachments(a: dict) -> list:
    dest = a.get("dest")
    if not dest and a.get("case_id"):
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "case"))
        import core as case_core
        dest = str(case_core.open_case(a["case_id"]).root / "extractions")
    if not dest:
        raise ec.EmailError("provide dest= or case_id=")
    return ec.attachments_to(a["path"], dest)


def t_iocs(a: dict) -> dict:
    parsed = ec.parse(a["path"])
    return {"message": parsed["path"], "sha256": parsed["sha256"],
            "domains": parsed["url_domains"], "urls": parsed["urls"],
            "ips_in_body": parsed["body_ips"],
            "attachment_hashes": [{"filename": x["filename"], "sha256": x.get("sha256", "")}
                                  for x in parsed["attachments"] if x.get("sha256")]}


TOOLS = {
    "email_parse": {
        "fn": t_parse,
        "description": ("Parse an .eml message: headers, authentication results (SPF/DKIM/DMARC as asserted by "
                        "the receiving MTA), Received chain, URLs, attachments with SHA-256, and the signals a "
                        "reviewer would look for. Observes; does not judge."),
        "schema": {"type": "object", "properties": {
            "path": {"type": "string"},
            "max_attachment_bytes": {"type": "integer", "description": "skip attachments larger than this"}},
            "required": ["path"]},
    },
    "email_attachments": {
        "fn": t_attachments,
        "description": "Write every attachment to disk with its SHA-256 (defaults to the case's extractions directory).",
        "schema": {"type": "object", "properties": {
            "path": {"type": "string"}, "dest": {"type": "string"}, "case_id": {"type": "string"}},
            "required": ["path"]},
    },
    "email_iocs": {
        "fn": t_iocs,
        "description": "Extract the indicators from a message in a form ready for intel_lookup.",
        "schema": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]},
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
            "instructions": "ARGUS email plane. Local parsing only; no message content leaves the host."}})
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
        except ec.EmailError as e:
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
    print("[argus-email] ready", file=sys.stderr, flush=True)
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
