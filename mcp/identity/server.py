"""
ARGUS identity MCP server - AD attack-path questions over the lab domain controller.

Tools: ad_status, ad_users, ad_groups, ad_computers, ad_group_members, ad_spns, ad_no_preauth, ad_privileged.
Read-only: samba-tool and ldbsearch queries, no directory writes.
"""

from __future__ import annotations

import json
import sys
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import identity_core as ic  # noqa: E402

PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {"name": "argus-identity", "version": "0.1.0"}


def t_status(a: dict) -> dict:
    ok, detail = ic.status()
    return {"domain": "CORP.LAB", "controller": ic.CONTAINER, "reachable": ok, "detail": detail}


def t_users(a: dict) -> list:
    return ic.users()


def t_groups(a: dict) -> list:
    return ic.groups()


def t_computers(a: dict) -> list:
    return ic.computers()


def t_members(a: dict) -> dict:
    return {"group": a["group"], "members": ic.group_members(a["group"])}


def t_spns(a: dict) -> list:
    return ic.spns()


def t_nopreauth(a: dict) -> list:
    return ic.no_preauth()


def t_privileged(a: dict) -> dict:
    return ic.privileged()


TOOLS = {
    "ad_status": {"fn": t_status, "description": "Is the domain controller answering, and which domain.",
                  "schema": {"type": "object", "properties": {}}},
    "ad_users": {"fn": t_users, "description": "All user accounts in the domain.",
                 "schema": {"type": "object", "properties": {}}},
    "ad_groups": {"fn": t_groups, "description": "All groups in the domain.",
                  "schema": {"type": "object", "properties": {}}},
    "ad_computers": {"fn": t_computers, "description": "Computer accounts in the domain.",
                     "schema": {"type": "object", "properties": {}}},
    "ad_group_members": {"fn": t_members, "description": "Direct members of one group.",
                         "schema": {"type": "object", "properties": {"group": {"type": "string"}},
                                    "required": ["group"]}},
    "ad_spns": {"fn": t_spns,
                "description": "Accounts with a servicePrincipalName - kerberoastable targets.",
                "schema": {"type": "object", "properties": {}}},
    "ad_no_preauth": {"fn": t_nopreauth,
                      "description": "Accounts without Kerberos pre-authentication - AS-REP roastable.",
                      "schema": {"type": "object", "properties": {}}},
    "ad_privileged": {"fn": t_privileged,
                      "description": ("Privileged group membership expanded through nested groups, so a "
                                      "two-hop path to Domain Admin is visible."),
                      "schema": {"type": "object", "properties": {}}},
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
            "instructions": "ARGUS identity: read-only AD queries against the lab DC."}})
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
        except ic.IdentityError as e:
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
    print("[argus-identity] ready", file=sys.stderr, flush=True)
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
