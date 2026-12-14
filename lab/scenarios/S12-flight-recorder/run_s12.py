"""
S12 - the flight recorder: what survives when the workload outlives the evidence?

This scenario is not a log analysis; it is a measurement. The same 90-second intrusion happens twice:

  posture A  "post-detection capture" - the team starts collecting 17 minutes after the pod died
  posture B  "armed capture"          - continuous, identity-pinned capture with sha256 + timestamp

For each artifact we ask: is it recoverable at investigation time, and can it be authenticated?
The output is an evidence-debt number, which is the only version of this argument a CFO can act on.

usage: python run_s12.py [--json]
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE / "result.json"

# artifact, producing source, lifetime after the event (seconds; None = persists), posture-B capture lag
ARTIFACTS = [
    ("pod spec + image digest", "kube-apiserver audit", 0, 0),
    ("container stdout (app log)", "node log rotation", 0, 0),
    ("process tree / cmdline", "runtime sensor (eBPF)", 0, 0),
    ("filesystem delta in container layer", "node overlay2", 0, 0),
    ("environment variables / mounted secrets metadata", "kubelet / CRI", 0, 0),
    ("image pull manifest (registry)", "registry audit", 90 * 24 * 3600, 2),
    ("k8s audit record of the exec", "kube-apiserver audit", 30 * 24 * 3600, 1),
    ("node journal (kubelet/containerd)", "journald", 7 * 24 * 3600, 5),
    ("VPC flow records", "flow logs (enabled at T0)", 14 * 24 * 3600, 60),
    ("DNS query log", "resolver log", 30 * 24 * 3600, 30),
    ("cloud API calls from the pod identity", "CloudTrail", 90 * 24 * 3600, 60),
    ("S3 object access (exfil)", "data events", 0, 0),
]

POSTURE = {
    "A": {"label": "post-detection capture (17 min after pod death)", "investigation_at": 17 * 60, "authenticated": False},
    "B": {"label": "armed continuous capture (identity-pinned, sha256 + RFC3161)", "investigation_at": 0, "authenticated": True},
}


def evaluate(posture: dict) -> dict:
    rows, recoverable, authenticated = [], 0, 0
    for name, source, lifetime, lag in ARTIFACTS:
        if posture["investigation_at"] == 0:
            available = lag <= 120  # armed capture grabs it within its window
        else:
            available = lifetime is None or lifetime > posture["investigation_at"]
        auth = available and posture["authenticated"]
        rows.append({"artifact": name, "source": source, "available": available, "authenticated": auth})
        recoverable += 1 if available else 0
        authenticated += 1 if auth else 0
    total = len(rows)
    return {
        "label": posture["label"],
        "recoverable": recoverable,
        "authenticated": authenticated,
        "total": total,
        "coverage_pct": round(100.0 * recoverable / total, 1),
        "authenticated_pct": round(100.0 * authenticated / total, 1),
        "missing": [r["artifact"] for r in rows if not r["available"]],
        "rows": rows,
    }


def main() -> int:
    a, b = evaluate(POSTURE["A"]), evaluate(POSTURE["B"])
    print(f"A  {a['label']}")
    print(f"   recoverable {a['recoverable']}/{a['total']} ({a['coverage_pct']}%)  authenticated {a['authenticated_pct']}%")
    print(f"   missing: {', '.join(a['missing']) or 'none'}")
    print(f"B  {b['label']}")
    print(f"   recoverable {b['recoverable']}/{b['total']} ({b['coverage_pct']}%)  authenticated {b['authenticated_pct']}%")
    print(f"   missing: {', '.join(b['missing']) or 'none'}")
    debt = round(b["coverage_pct"] - a["coverage_pct"], 1)
    print(f"\nevidence debt closed by arming capture: {debt} percentage points")
    result = {"posture_A": a, "posture_B": b, "evidence_debt_pp": debt}
    OUT.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {OUT}")
    # The scenario passes only if arming capture materially changes what is provable.
    return 0 if debt >= 30 and b["authenticated_pct"] == 100.0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
