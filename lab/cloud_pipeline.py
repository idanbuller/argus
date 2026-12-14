"""
Cloud pipeline pieces shared by the scenario runner.

Kept separate from the runner so the detection content (which actions matter per provider) is reviewable
on its own - the same reason host detections live in scenario.json rather than in code.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ARGUS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ARGUS / "mcp" / "cloud"))

import cloud_core  # noqa: E402

WATCHLIST = {
    "aws-cloudtrail": {
        "AssumeRole": ("Cross-account role assumption", "T1078.004", "critical"),
        "AssumeRoleWithSAML": ("SAML role assumption", "T1078.004", "high"),
        "RunInstances": ("Compute instance launched", "T1578.002", "high"),
        "GetObject": ("S3 object read", "T1530", "high"),
        "PutBucketPolicy": ("S3 bucket policy modified", "T1562.008", "critical"),
        "GetCallerIdentity": ("Identity reconnaissance", "T1087.004", "low"),
        "CreateAccessKey": ("Access key created", "T1098.001", "high"),
    },
    "m365-ual": {
        "New-InboxRule": ("Inbox rule created", "T1564.008", "high"),
        "Set-InboxRule": ("Inbox rule modified", "T1564.008", "medium"),
        "Add OAuth2PermissionGrant.": ("OAuth consent granted", "T1528", "critical"),
        "Add service principal.": ("Service principal added", "T1136.003", "high"),
        "Send.": ("Mail sent", "T1048.003", "medium"),
        "UserLoggedIn": ("User sign-in", "T1078.004", "low"),
    },
    "azure-activity": {
        "Microsoft.Compute/virtualMachines/runCommand/action": ("Run Command executed", "T1059.008", "critical"),
        "Microsoft.Authorization/roleAssignments/write": ("Role assignment written", "T1098", "high"),
        "Microsoft.Compute/snapshots/write": ("Disk snapshot created", "T1578.001", "high"),
        "Microsoft.Compute/snapshots/grantAccess/action": ("Snapshot SAS URL issued", "T1578.001", "critical"),
        "Microsoft.Storage/storageAccounts/listKeys/action": ("Storage account keys listed", "T1552.005", "critical"),
        "Sign-in activity": ("User sign-in", "T1078.004", "medium"),
    },
    "k8s-audit": {
        "create pods/exec": ("Pod exec", "T1609", "critical"),
        "get secrets": ("Secret read", "T1552.007", "high"),
        "create clusterrolebindings": ("Cluster role binding created", "T1098", "high"),
        "create pods": ("Pod created", "T1610", "high"),
    },
    "gcp-audit": {
        "GenerateServiceAccountToken": ("Service account token generated", "T1550.001", "critical"),
        "SetIamPolicy": ("IAM policy changed", "T1098", "high"),
        "storage.objects.get": ("GCS object read", "T1530", "high"),
        "compute.firewalls.patch": ("Firewall rule modified", "T1562.004", "high"),
        "CreateServiceAccountKey": ("Service account key created", "T1098.001", "high"),
    },
}

PROVIDER_KEY = {"aws-cloudtrail": "aws", "m365-ual": "m365", "azure-activity": "azure",
                "k8s-audit": "k8s", "gcp-audit": "gcp"}


def watch(provider: str, action: str):
    """Exact match, or a fully-qualified GCP method name ending in a known action."""
    table = WATCHLIST.get(provider, {})
    if action in table:
        return table[action]
    for key, spec in table.items():
        if action.endswith(key):
            return spec
    return None


def read_jsonl(path: Path) -> list[tuple[int, dict]]:
    rows = []
    for i, line in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), start=1):
        if line.strip():
            rows.append((i, json.loads(line)))
    return rows


def normalize_files(data: Path) -> list[dict]:
    """Normalise every *.jsonl in the directory, keeping source/line for citations."""
    out: list[dict] = []
    for path in sorted(data.glob("*.jsonl")):
        for lineno, rec in read_jsonl(path):
            n = cloud_core.normalize(rec)
            n["_source"], n["_line"] = path.name, lineno
            out.append(n)
    return out


def coverage(telemetry_path: Path, providers: list[str]) -> dict:
    present = json.loads(telemetry_path.read_text(encoding="utf-8-sig"))["present"] if telemetry_path.exists() else []
    keys = [PROVIDER_KEY[p] for p in providers if p in PROVIDER_KEY]
    return cloud_core.coverage_audit(present, sorted(set(keys)))
