"""
ARGUS toolbox MCP server - use external tools on demand.

Tools: tool_status, tool_install, tool_probe, tool_run, tool_help.
No shell, registry-gated, bounded output, every run audited (globally and, with case_id, in the case).
"""

from __future__ import annotations

import json
import sys
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import toolbox_core as tb  # noqa: E402

PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {"name": "argus-toolbox", "version": "0.1.0"}

RECIPES = {
    "juntei": [
        "auto-parse -d <evidence> -o <out>        parse a collected system or directory",
        "auto-parse --e01 -d <image.E01> -o <out>  native E01 parsing, no admin, closes the EWF gap",
        "auto-parse --vhdx -d <image.vhdx> -o <out>",
        "parse-file prefetch -d <evidence> -o prefetch.csv",
        "parse-registry <artifact> -d <hive> -o out.csv",
        "persistence-hunter -d <evidence> -o out.csv",
        "carve-evtx -f <image> -o <results>        recover cleared/deleted event logs",
        "yara-scan -d <evidence> -o <results>",
    ],
    "evtx_dump": [
        "<file.evtx> -o jsonl                  one JSON object per record",
        "<file.evtx> --no-confirm              non-interactive",
        "-t <file.evtx>                        print the XML template instead",
    ],
    "aliens_eye": [
        "<username> --json-stdout --only-found   machine-readable hits",
        "<username> --site github,reddit          limit platforms",
        "<username> --correlate --domains         cluster + domain check",
        "serve                                    its own MCP server (optional)",
    ],
    "crow_eye": [
        "install the MSI from https://crow-eye.com/download (0.15.2) and run it as Administrator for live collection",
        "new case -> select the image / collected folder / live host -> parse -> Workday or Correlation Engine",
        "Signals tab: first-seen program, its Origin and Steps; open a row to reach the source records",
        "export the case as CSV/JSON/SQLite, then index_ingest the export in ARGUS (GUI tools are not launched by tool_run)",
    ],
    "kangal": [
        "macOS only: tar -xzf kangal-darwin-universal.tar.gz; xattr -d com.apple.quarantine kangal-darwin-universal; ./kangal --help",
        "kangal list   |   kangal list chrome",
        "kangal collect --modules chrome,vscode_extensions,launch_items --no-archive",
        "output is gzip JSONL: decompress and index_ingest the .jsonl on the ARGUS host",
        "check event_time_desc on a row before comparing its time with a SIEM timestamp",
    ],
    "dfir_companion": [
        "start dfir-companion.exe (or the Linux AppImage / compose stack); dashboard http://127.0.0.1:4773/dashboard",
        "create a case, import CSV/JSON alerts or use the browser extension, then export CSV/JSON/Markdown reports",
        "index_ingest the export in ARGUS; keep the localhost bind and no AI/connectors for synthetic-only tests",
        "a KEV badge means a matched Sigma rule names a CISA KEV CVE - triage context, not proof of exploitation",
    ],
}


def t_status(a: dict) -> list:
    rows = tb.status()
    if a.get("installed_only"):
        rows = [r for r in rows if r["installed"]]
    return rows


def t_install(a: dict) -> dict:
    return tb.install(a["tool_id"], url=a.get("url"), sha256=a.get("sha256", ""), version=a.get("version", ""))


def t_probe(a: dict) -> dict:
    return tb.probe(a["tool_id"])


def t_run(a: dict) -> dict:
    return tb.run(a["tool_id"], a.get("args", []), timeout=int(a.get("timeout", 300)),
                  cwd=a.get("cwd"), case_id=a.get("case_id", ""), confirm=bool(a.get("confirm", False)))


def t_help(a: dict) -> dict:
    reg = tb.load_registry()
    tid = a["tool_id"]
    if tid not in reg:
        raise tb.ToolError(f"unknown tool {tid!r}; known: {sorted(reg)}")
    spec = dict(reg[tid])
    spec["recipes"] = RECIPES.get(tid, [])
    return spec


TOOLS = {
    "tool_status": {
        "fn": t_status,
        "description": "List registered external tools: installed state, binary path, safety class, whether it uses the network.",
        "schema": {"type": "object", "properties": {"installed_only": {"type": "boolean", "default": False}}},
    },
    "tool_install": {
        "fn": t_install,
        "description": ("Install a binary-release tool from a GitHub release asset URL (zip). Verifies SHA-256 when "
                        "supplied and records the resolved executable. Python-module tools install via pip, not here."),
        "schema": {"type": "object", "properties": {
            "tool_id": {"type": "string"}, "url": {"type": "string", "description": "exact asset URL, not the release page"},
            "sha256": {"type": "string"}, "version": {"type": "string"}},
            "required": ["tool_id"]},
    },
    "tool_probe": {
        "fn": t_probe,
        "description": "Run the tool's version command to prove it works before relying on it in an investigation.",
        "schema": {"type": "object", "properties": {"tool_id": {"type": "string"}}, "required": ["tool_id"]},
    },
    "tool_run": {
        "fn": t_run,
        "description": ("Run a registered tool with an argv list (no shell). Output is bounded and every call is audited. "
                        "Tools that touch the network require confirm=true."),
        "schema": {"type": "object", "properties": {
            "tool_id": {"type": "string"},
            "args": {"type": "array", "items": {"type": "string"}, "description": "argv, e.g. ['auto-parse','-d','E:/ev','-o','E:/out']"},
            "timeout": {"type": "integer", "default": 300},
            "cwd": {"type": "string"},
            "case_id": {"type": "string", "description": "optional; also writes the run into the case audit log"},
            "confirm": {"type": "boolean", "default": False, "description": "required for network tools"}},
            "required": ["tool_id", "args"]},
    },
    "tool_help": {
        "fn": t_help,
        "description": "Show a tool's registry entry and ready-to-adapt command recipes.",
        "schema": {"type": "object", "properties": {"tool_id": {"type": "string"}}, "required": ["tool_id"]},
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
            "instructions": ("ARGUS toolbox. Registry-gated external tools, argv only, bounded output, audited. "
                             "Network tools need confirm=true.")}})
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
        except tb.ToolError as e:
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
    print("[argus-toolbox] ready", file=sys.stderr, flush=True)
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
