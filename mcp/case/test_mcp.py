"""End-to-end MCP stdio test for the ARGUS case server (no SDK, no network).

usage:
  python test_mcp.py gen   <requests.jsonl> <case_root>
  <pipe: Get-Content requests.jsonl | python server.py > responses.jsonl>
  python test_mcp.py check <responses.jsonl>

The split exists because this sandbox cannot always give a child process piped stdio;
a PowerShell pipeline is the portable way to drive a stdio server here.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

CASE_ID = "INC-TEST-001"


def gen(req_path: Path, case_root: Path, fixture: Path) -> None:
    calls = [
        ("initialize", {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "test", "version": "0"}}),
        ("tools/list", {}),
        ("tools/call", {"name": "case_list", "arguments": {}}),
        ("tools/call", {"name": "case_init", "arguments": {
            "case_id": CASE_ID, "name": "MCP smoke case", "examiner": "idan", "scope": "smoke"}}),
        ("tools/call", {"name": "case_info", "arguments": {"case_id": CASE_ID}}),
        ("tools/call", {"name": "evidence_register", "arguments": {
            "case_id": CASE_ID, "path": str(fixture), "label": "fixture", "copy_into_case": True}}),
        ("tools/call", {"name": "evidence_verify", "arguments": {"case_id": CASE_ID}}),
        # citation gate must reject this
        ("tools/call", {"name": "finding_add", "arguments": {
            "case_id": CASE_ID, "title": "uncited claim", "description": "no artifacts", "artifacts": []}}),
        # this one must succeed
        ("tools/call", {"name": "finding_add", "arguments": {
            "case_id": CASE_ID, "title": "Encoded PowerShell", "description": "history shows -enc",
            "artifacts": ["E-001"], "severity": "high", "techniques": ["T1059.001"]}}),
        ("tools/call", {"name": "timeline_add", "arguments": {
            "case_id": CASE_ID, "timestamp": "2026-12-12T02:14:00Z", "source": "artifact",
            "description": "encoded powershell", "artifacts": ["E-001"], "host": "WIN10-01"}}),
        ("tools/call", {"name": "coverage_set", "arguments": {"case_id": CASE_ID, "items": [
            {"area": "Sysmon", "expected": "all hosts", "available": False,
             "gap": "not deployed on WIN10-01", "impact": "process ancestry missing"}]}}),
        ("tools/call", {"name": "report_render", "arguments": {"case_id": CASE_ID, "profile": "full"}}),
        ("tools/call", {"name": "unknown_tool", "arguments": {}}),
    ]
    lines = []
    for i, (method, params) in enumerate(calls, start=1):
        lines.append(json.dumps({"jsonrpc": "2.0", "id": i, "method": method, "params": params}))
    req_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"wrote {len(lines)} requests to {req_path}")
    print(f"ARGUS_HOME must be {case_root}")


def check(resp_path: Path) -> int:
    raws = [l for l in resp_path.read_text(encoding="utf-8-sig").splitlines() if l.strip()]
    if not raws:
        print("FAIL: no responses (server produced nothing)")
        return 1
    by_id: dict[int, dict] = {}
    for r in raws:
        try:
            obj = json.loads(r)
        except json.JSONDecodeError:
            print("FAIL: non-JSON line on stdout (protocol corruption): " + ascii(r[:120]))
            return 1
        if "id" in obj:
            by_id[obj["id"]] = obj
    print(f"responses: {len(by_id)} (ids {sorted(by_id)})")

    def ok(i: int) -> bool:
        return "result" in by_id.get(i, {}) and not by_id[i]["result"].get("isError", False)

    def text(i: int) -> str:
        return by_id.get(i, {}).get("result", {}).get("content", [{}])[0].get("text", "")

    failures: list[str] = []
    if by_id.get(1, {}).get("result", {}).get("serverInfo", {}).get("name") != "argus-case":
        failures.append("initialize did not return serverInfo.name=argus-case")
    tools = by_id.get(2, {}).get("result", {}).get("tools", [])
    if len(tools) < 13:
        failures.append(f"tools/list returned {len(tools)} tools, expected >= 13")
    names = {t["name"] for t in tools}
    if "review_finding" in names:
        failures.append("SECURITY: review_finding must not be exposed over MCP")
    if not ok(3):
        failures.append("case_list failed")
    if not ok(4):
        failures.append("case_init failed: " + text(4))
    if not ok(5):
        failures.append("case_info failed")
    if not ok(6):
        failures.append("evidence_register failed: " + text(6))
    if "E-001" not in text(6):
        failures.append("evidence id E-001 not returned")
    if not ok(7):
        failures.append("evidence_verify failed")
    if ok(8):
        failures.append("CITATION GATE FAILED: uncited finding was accepted")
    if not ok(9):
        failures.append("cited finding rejected: " + text(9))
    if "F-idan-001" not in text(9):
        failures.append("finding id not F-idan-001: " + text(9))
    if not ok(10):
        failures.append("timeline_add failed")
    if not ok(11):
        failures.append("coverage_set failed")
    if not ok(12):
        failures.append("report_render failed")
    if "Sysmon" not in text(12):
        failures.append("report missing coverage gap")
    if ok(13):
        failures.append("unknown tool should return isError=true")

    if failures:
        print("\nFAILURES:")
        for f in failures:
            print("  -", f)
        return 1
    print("PASS: initialize, tools/list, case lifecycle, citation gate, timeline, coverage, report, error handling")
    return 0


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "gen" and len(sys.argv) == 4:
        gen(Path(sys.argv[2]), Path(sys.argv[3]), Path(sys.argv[3]).parent / "fixture.txt")
    elif cmd == "check" and len(sys.argv) == 3:
        raise SystemExit(check(Path(sys.argv[2])))
    else:
        print(__doc__)
        raise SystemExit(2)
