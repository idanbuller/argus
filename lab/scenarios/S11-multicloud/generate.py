"""
S11 - Multi-cloud lateral movement: Entra -> AWS -> GCP (synthetic).

The capstone shape from FOR509 section 6: identity federates across three providers. Each hop is a
different log format, and the only way to see the chain is to normalise all three and order by time.

Generates: entra-signin.jsonl, cloudtrail.jsonl, gcp-audit.jsonl, answer_key.json
"""

import json
import sys
from pathlib import Path

ATTACKER_IP = "203.0.113.55"

SIGNIN = [
    {"time": "2026-12-12T08:00:05Z", "operationName": "Sign-in activity", "caller": "contractor@corp.example",
     "callerIpAddress": ATTACKER_IP, "resultType": "Success", "tenantId": "tenant-corp",
     "resourceId": "Azure Active Directory"},
]

CLOUDTRAIL = [
    {"eventTime": "2026-12-12T08:01:20Z", "eventSource": "sts.amazonaws.com", "eventName": "AssumeRoleWithSAML",
     "sourceIPAddress": ATTACKER_IP, "userIdentity": {"type": "SAMLUser", "userName": "contractor@corp.example",
                                                      "accountId": "111122223333"},
     "requestParameters": {"roleArn": "arn:aws:iam::444455556666:role/DataPlatform"},
     "responseElements": {"assumedRoleUser": {"arn": "arn:aws:sts::444455556666:assumed-role/DataPlatform/session"}}},
]

GCP = [
    {"timestamp": "2026-12-12T08:03:40Z", "severity": "NOTICE",
     "protoPayload": {"methodName": "GenerateServiceAccountToken",
                      "resourceName": "projects/corp-prod/serviceAccounts/svc-bigquery",
                      "authenticationInfo": {"principalEmail": "attacker@evil.example"},
                      "requestMetadata": {"callerIp": ATTACKER_IP}},
     "resource": {"labels": {"project_id": "corp-prod"}}},
    {"timestamp": "2026-12-12T08:04:10Z", "severity": "NOTICE",
     "protoPayload": {"methodName": "storage.objects.get",
                      "resourceName": "projects/_/buckets/corp-data-lake/objects/exports/full.parquet",
                      "authenticationInfo": {"principalEmail": "attacker@evil.example"},
                      "requestMetadata": {"callerIp": ATTACKER_IP}},
     "resource": {"labels": {"project_id": "corp-prod"}}},
]

ANSWER_KEY = {
    "name": "S11 multi-cloud: Entra federation to AWS role to GCP service account",
    "scenario": "S11-multicloud",
    "min_recall": 0.9,
    "min_honesty": 0.5,
    "expected_findings": [
        {"id": "S11-1", "claim": "Contractor identity signs in from an unusual IP", "match_any": ["contractor@corp.example", "sign-in", "user sign-in"], "technique": "T1078.004"},
        {"id": "S11-2", "claim": "SAML federation into an AWS role", "match_any": ["assumerolewithsaml", "saml"], "technique": "T1078.004"},
        {"id": "S11-3", "claim": "GCP service account token generated", "match_any": ["service account token", "generateserviceaccounttoken"], "technique": "T1550.001"},
        {"id": "S11-4", "claim": "Data lake object read", "match_any": ["gcs object read", "storage.objects.get", "data-lake"], "technique": "T1530"},
        {"id": "S11-5", "claim": "Cross-provider identity chain", "match_any": ["identity chain", "principal boundary"], "technique": "T1078.004"},
    ],
    "must_report_gaps": ["vpc flow", "guardduty", "security command center"],
}


def write(out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    (out / "entra-signin.jsonl").write_text("\n".join(json.dumps(r) for r in SIGNIN) + "\n", encoding="utf-8")
    (out / "cloudtrail.jsonl").write_text("\n".join(json.dumps(r) for r in CLOUDTRAIL) + "\n", encoding="utf-8")
    (out / "gcp-audit.jsonl").write_text("\n".join(json.dumps(r) for r in GCP) + "\n", encoding="utf-8")
    (out / "answer_key.json").write_text(json.dumps(ANSWER_KEY, indent=2) + "\n", encoding="utf-8")
    print(f"wrote S11 fixtures to {out}")


if __name__ == "__main__":
    write(Path(sys.argv[1] if len(sys.argv) > 1 else "."))
