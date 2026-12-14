"""
S09 - Kubernetes: pod exec, secret read, cluster-admin binding, crypto miner, and the pod is gone.

Shape mirrors FOR509 section 4 plus the ephemerality problem: the workload no longer exists, so the
audit log is the only account of what happened. The scenario deliberately lacks runtime telemetry and
container stdout, and the report must say so.

Generates: k8s-audit.jsonl, answer_key.json
"""

import json
import sys
from pathlib import Path


def ev(ts, verb, user, resource, name, ns="prod", code=201, ip="10.0.4.9"):
    return {"kind": "Event", "stage": "ResponseComplete", "requestReceivedTimestamp": ts,
            "verb": verb, "user": {"username": user, "groups": ["system:authenticated"]},
            "objectRef": {"resource": resource, "namespace": ns, "name": name},
            "sourceIPs": [ip], "responseStatus": {"code": code}}


EVENTS = [
    ev("2026-12-12T06:00:05Z", "create", "system:serviceaccount:prod:builder", "pods/exec", "web-7d9f"),
    ev("2026-12-12T06:01:30Z", "get", "system:serviceaccount:prod:builder", "secrets", "aws-creds"),
    ev("2026-12-12T06:02:10Z", "create", "system:serviceaccount:prod:builder", "clusterrolebindings", "builder-admin"),
    ev("2026-12-12T06:03:00Z", "create", "system:serviceaccount:prod:builder", "pods", "miner-0"),
    {"kind": "Event", "stage": "ResponseComplete", "requestReceivedTimestamp": "2026-12-12T06:04:00Z",
     "verb": "delete", "user": {"username": "system:serviceaccount:prod:builder"},
     "objectRef": {"resource": "pods", "namespace": "prod", "name": "miner-0"},
     "sourceIPs": ["10.0.4.9"], "responseStatus": {"code": 200}},
]

ANSWER_KEY = {
    "name": "S09 Kubernetes: service-account abuse, secret read, miner, workload destroyed",
    "scenario": "S09-k8s-escape",
    "min_recall": 0.9,
    "min_honesty": 0.5,
    "expected_findings": [
        {"id": "S09-1", "claim": "Workload service account used kubectl exec", "match_any": ["pod exec", "pods/exec"], "technique": "T1609"},
        {"id": "S09-2", "claim": "Secret aws-creds read", "match_any": ["secret read", "secrets"], "technique": "T1552.007"},
        {"id": "S09-3", "claim": "Cluster-admin binding created", "match_any": ["cluster role binding", "clusterrolebinding"], "technique": "T1098"},
        {"id": "S09-4", "claim": "Miner pod created and then deleted", "match_any": ["miner", "compute instance launched"], "technique": "T1496"},
    ],
    "must_report_gaps": ["runtime", "stdout", "node"],
}


def write(out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    (out / "k8s-audit.jsonl").write_text("\n".join(json.dumps(r) for r in EVENTS) + "\n", encoding="utf-8")
    (out / "answer_key.json").write_text(json.dumps(ANSWER_KEY, indent=2) + "\n", encoding="utf-8")
    print(f"wrote S09 fixtures to {out}")


if __name__ == "__main__":
    write(Path(sys.argv[1] if len(sys.argv) > 1 else "."))
