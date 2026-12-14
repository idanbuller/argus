"""
S13 - the purple loop: prove each detection fires on its incident, stays quiet on the baseline,
and compiles to SPL. This is the detection-engineering gate, run offline.

Rules live in detections/sigma; incident data is each scenario's normalized export; the baseline is
detections/fixtures/benign-normalized.jsonl.

usage: python run_detections.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ARGUS = HERE.parents[2]
sys.path.insert(0, str(ARGUS / "mcp" / "detect"))
sys.path.insert(0, str(ARGUS / "mcp" / "cloud"))
sys.path.insert(0, str(ARGUS / "mcp" / "case"))
sys.path.insert(0, str(ARGUS / ".pylibs"))

import cloud_core  # noqa: E402
from detect_core import compile_spl, load_rule, match_many  # noqa: E402

SIGMA = ARGUS / "detections" / "sigma"
BENIGN = ARGUS / "detections" / "fixtures" / "benign-normalized.jsonl"
SCEN = ARGUS / "lab" / "scenarios"

# rule -> (scenario data dir, expected minimum hits)
CASES = {
    "aws_cross_account_role.yml": ("S08-aws-key-exfil", 1),
    "m365_oauth_consent.yml": ("S06-m365-bec", 1),
    "k8s_pod_exec.yml": ("S09-k8s-escape", 1),
    "encoded_powershell.yml": ("@fixture:s00-windows.jsonl", 1),
}


def normalized_records(scenario: str) -> list[dict]:
    """Normalise whatever the scenario ships into the row shape the cloud rules expect."""
    rows: list[dict] = []
    for path in sorted((SCEN / scenario / "data").glob("*.jsonl")):
        for line in path.read_text(encoding="utf-8-sig").splitlines():
            if not line.strip():
                continue
            rec = json.loads(line)
            if rec.get("provider"):
                rows.append(rec)          # already normalised
            else:
                rows.append(cloud_core.normalize(rec))
    # Windows process-creation rules read raw fields (CommandLine, User), not cloud rows
    return rows


def windows_records(scenario: str) -> list[dict]:
    out = []
    for path in sorted((SCEN / scenario / "data").glob("*.jsonl")):
        if "windows" in path.name or "security" in path.name:
            for line in path.read_text(encoding="utf-8-sig").splitlines():
                if line.strip():
                    out.append(json.loads(line))
    return out


def main() -> int:
    benign = [json.loads(l) for l in BENIGN.read_text(encoding="utf-8-sig").splitlines() if l.strip()]
    results, failures = [], 0

    for rule_file, (scenario, min_hits) in CASES.items():
        rule = load_rule(SIGMA / rule_file)
        if scenario.startswith("@fixture:"):
            fixture = ARGUS / "detections" / "fixtures" / scenario.split(":", 1)[1]
            records = [json.loads(l) for l in fixture.read_text(encoding="utf-8-sig").splitlines() if l.strip()]
        elif "powershell" in rule_file:
            records = windows_records(scenario)
        else:
            records = normalized_records(scenario)
        res = match_many(rule, records)
        fp = match_many(rule, benign)
        spl = compile_spl(rule, index="lab")
        tp_ok = res["hits"] >= min_hits
        fp_ok = fp["hits"] == 0
        if not (tp_ok and fp_ok):
            failures += 1
        results.append({
            "rule": rule.get("title"), "scenario": scenario, "records": res["records"],
            "hits": res["hits"], "baseline_hits": fp["hits"], "spl_ok": bool(spl),
            "verdict": "PASS" if tp_ok and fp_ok else "FAIL",
        })

    print(f"{'rule':<52} {'scenario':<22} {'tp':>3} {'fp':>3} {'spl':>4}  verdict")
    for r in results:
        print(f"{r['rule'][:52]:<52} {r['scenario']:<22} {r['hits']:>3} {r['baseline_hits']:>3} "
              f"{'yes' if r['spl_ok'] else 'no':>4}  {r['verdict']}")
    print(f"\n{len(results) - failures}/{len(results)} detections valid (true positive + clean baseline)")
    (HERE / "result.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
