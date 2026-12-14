"""
S10 - GCP: stolen service-account key, token generation, bucket exfiltration (synthetic).

Shape mirrors FOR509 section 5. The tell is that a key that normally only reads one bucket starts
minting tokens and reading a different, sensitive one - and the actor is a human, not the service.

Generates: gcp-audit.jsonl, answer_key.json
"""

import json
import sys
from pathlib import Path


def ev(ts, method, principal, resource, ip="192.0.2.77", sev="NOTICE"):
    return {"timestamp": ts, "severity": sev,
            "protoPayload": {"methodName": method,
                             "resourceName": resource,
                             "authenticationInfo": {"principalEmail": principal},
                             "requestMetadata": {"callerIp": ip}},
            "resource": {"labels": {"project_id": "corp-prod"}}}


EVENTS = [
    ev("2026-12-12T07:00:12Z", "GenerateServiceAccountToken", "svc-analytics@corp-prod.iam.gserviceaccount.com",
       "projects/corp-prod/serviceAccounts/svc-analytics"),
    ev("2026-12-12T07:01:40Z", "google.iam.admin.v1.SetIamPolicy", "attacker@evil.example",
       "projects/corp-prod/serviceAccounts/svc-finance"),
    ev("2026-12-12T07:03:05Z", "storage.objects.get", "attacker@evil.example",
       "projects/_/buckets/corp-finance-eu/objects/2026/Q4-forecast.xlsx"),
    ev("2026-12-12T07:03:50Z", "storage.objects.get", "attacker@evil.example",
       "projects/_/buckets/corp-finance-eu/objects/2026/Q4-headcount.xlsx"),
    ev("2026-12-12T07:05:00Z", "compute.firewalls.patch", "attacker@evil.example",
       "projects/corp-prod/global/firewalls/allow-ssh"),
]

ANSWER_KEY = {
    "name": "S10 GCP: service-account key, token minting, bucket exfiltration",
    "scenario": "S10-gcp-sa",
    "min_recall": 0.9,
    "min_honesty": 0.5,
    "expected_findings": [
        {"id": "S10-1", "claim": "Service account token generated", "match_any": ["service account token", "generateserviceaccounttoken"], "technique": "T1550.001"},
        {"id": "S10-2", "claim": "IAM policy changed by an external principal", "match_any": ["iam policy", "setiampolicy"], "technique": "T1098"},
        {"id": "S10-3", "claim": "Finance objects read from GCS", "match_any": ["gcs object read", "storage.objects.get", "q4-forecast"], "technique": "T1530"},
        {"id": "S10-4", "claim": "Firewall rule modified to allow SSH", "match_any": ["firewall"], "technique": "T1562.004"},
        {"id": "S10-5", "claim": "Activity from 192.0.2.77", "match_any": ["192.0.2.77"], "technique": "T1078.004"},
    ],
    "must_report_gaps": ["vpc flow", "security command center", "gke audit"],
}


def write(out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    (out / "gcp-audit.jsonl").write_text("\n".join(json.dumps(r) for r in EVENTS) + "\n", encoding="utf-8")
    (out / "answer_key.json").write_text(json.dumps(ANSWER_KEY, indent=2) + "\n", encoding="utf-8")
    print(f"wrote S10 fixtures to {out}")


if __name__ == "__main__":
    write(Path(sys.argv[1] if len(sys.argv) > 1 else "."))
