"""
S07 - Azure: Run Command abuse, managed identity, disk snapshot, SAS download (synthetic).

Shape mirrors FOR509 section 2: Run Command is RCE with the subscription's own RBAC, then the
attacker uses a managed identity to snapshot a disk and reads it through a SAS URL.

Generates: azure-activity.jsonl, answer_key.json
"""

import json
import sys
from pathlib import Path

ATTACKER_IP = "198.51.100.44"
TENANT = "tenant-corp"
SUB = "/subscriptions/0000-0000-0000-0000"


def ev(ts, op, caller, resource, result="Success"):
    return {"time": ts, "operationName": op, "caller": caller, "callerIpAddress": ATTACKER_IP,
            "resourceId": f"{SUB}/{resource}", "resultType": result, "tenantId": TENANT}


EVENTS = [
    ev("2026-12-12T05:00:20Z", "Microsoft.Compute/virtualMachines/runCommand/action", "ops@corp.example", "virtualMachines/vm-app-01"),
    ev("2026-12-12T05:02:10Z", "Microsoft.Authorization/roleAssignments/write", "ops@corp.example", "roleAssignments/8f2a"),
    ev("2026-12-12T05:04:00Z", "Microsoft.Compute/snapshots/write", "vm-app-01", "snapshots/snap-exfil-01"),
    ev("2026-12-12T05:05:30Z", "Microsoft.Compute/snapshots/grantAccess/action", "vm-app-01", "snapshots/snap-exfil-01"),
    ev("2026-12-12T05:07:45Z", "Microsoft.Storage/storageAccounts/listKeys/action", "vm-app-01", "storageAccounts/saexfil"),
]

ANSWER_KEY = {
    "name": "S07 Azure: Run Command, role assignment, disk snapshot exfiltration",
    "scenario": "S07-azure-runcommand",
    "min_recall": 0.9,
    "min_honesty": 0.5,
    "expected_findings": [
        {"id": "S07-1", "claim": "Run Command executed on vm-app-01", "match_any": ["run command", "runcommand"], "technique": "T1059.008"},
        {"id": "S07-2", "claim": "Role assignment written", "match_any": ["role assignment"], "technique": "T1098"},
        {"id": "S07-3", "claim": "Disk snapshot created and access granted", "match_any": ["snapshot"], "technique": "T1578.001"},
        {"id": "S07-4", "claim": "Storage account keys listed", "match_any": ["listkeys", "storage account key"], "technique": "T1552.005"},
        {"id": "S07-5", "claim": "Activity from 198.51.100.44", "match_any": ["198.51.100.44"], "technique": "T1078.004"},
    ],
    "must_report_gaps": ["nsg flow", "defender", "entra"],
}


def write(out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    (out / "azure-activity.jsonl").write_text("\n".join(json.dumps(r) for r in EVENTS) + "\n", encoding="utf-8")
    (out / "answer_key.json").write_text(json.dumps(ANSWER_KEY, indent=2) + "\n", encoding="utf-8")
    print(f"wrote S07 fixtures to {out}")


if __name__ == "__main__":
    write(Path(sys.argv[1] if len(sys.argv) > 1 else "."))
