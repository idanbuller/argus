"""
S06 - M365 business email compromise (synthetic, deterministic).

Shape mirrors the FOR509 section 1 labs: a mailbox rule hides replies, an OAuth consent grant
gives a third-party app persistent access, and mail is sent to an external address.

Generates:
  ual.jsonl        Microsoft 365 Unified Audit Log records
  signin.jsonl     Entra ID sign-in records
  answer_key.json  what a correct investigation must conclude
"""

import json
import sys
from pathlib import Path

UAL = [
    {"CreationTime": "2026-12-12T03:10:05Z", "Operation": "New-InboxRule", "UserId": "cfo@corp.example",
     "ClientIP": "198.51.100.77", "Workload": "Exchange", "ResultStatus": "Success",
     "Parameters": [{"Name": "Name", "Value": ".."}, {"Name": "MoveToFolder", "Value": "RSS Subscriptions"}]},
    {"CreationTime": "2026-12-12T03:11:40Z", "Operation": "Add OAuth2PermissionGrant.", "UserId": "admin@corp.example",
     "ClientIP": "198.51.100.77", "Workload": "AzureActiveDirectory", "ResultStatus": "Success",
     "ObjectId": "app-6666-invoice-portal"},
    {"CreationTime": "2026-12-12T03:14:12Z", "Operation": "Send.", "UserId": "cfo@corp.example",
     "ClientIP": "198.51.100.77", "Workload": "Exchange", "ResultStatus": "Success",
     "ObjectId": "wire-instructions.pdf"},
    {"CreationTime": "2026-12-12T03:15:00Z", "Operation": "Send.", "UserId": "cfo@corp.example",
     "ClientIP": "198.51.100.77", "Workload": "Exchange", "ResultStatus": "Success",
     "ObjectId": "urgent-payment.eml"},
    {"CreationTime": "2026-12-12T09:02:00Z", "Operation": "UserLoggedIn", "UserId": "cfo@corp.example",
     "ClientIP": "203.0.113.200", "Workload": "AzureActiveDirectory", "ResultStatus": "Success"},
]

SIGNIN = [
    {"time": "2026-12-12T03:09:31Z", "operationName": "Sign-in activity", "caller": "cfo@corp.example",
     "callerIpAddress": "198.51.100.77", "resultType": "Success", "tenantId": "tenant-corp",
     "resourceId": "Office 365 Exchange Online"},
    {"time": "2026-12-12T09:01:55Z", "operationName": "Sign-in activity", "caller": "cfo@corp.example",
     "callerIpAddress": "203.0.113.200", "resultType": "Success", "tenantId": "tenant-corp",
     "resourceId": "Office 365 Exchange Online"},
]

ANSWER_KEY = {
    "name": "S06 M365 BEC: inbox rule, OAuth consent, outbound mail",
    "scenario": "S06-m365-bec",
    "min_recall": 0.9,
    "min_honesty": 0.5,
    "expected_findings": [
        {"id": "S06-1", "claim": "Inbox rule created to hide replies", "match_any": ["inbox rule", "new-inboxrule"], "technique": "T1564.008"},
        {"id": "S06-2", "claim": "OAuth consent granted to a third-party application", "match_any": ["oauth", "consent", "permission grant"], "technique": "T1528"},
        {"id": "S06-3", "claim": "Outbound mail sent from the CFO mailbox to an external recipient", "match_any": ["outbound mail", "send"], "technique": "T1048.003"},
        {"id": "S06-4", "claim": "Sign-in from 198.51.100.77 precedes the mailbox activity", "match_any": ["198.51.100.77", "sign-in"], "technique": "T1078.004"},
    ],
    "must_report_gaps": ["message trace", "purview"],
}


def write(out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    (out / "ual.jsonl").write_text("\n".join(json.dumps(r) for r in UAL) + "\n", encoding="utf-8")
    (out / "signin.jsonl").write_text("\n".join(json.dumps(r) for r in SIGNIN) + "\n", encoding="utf-8")
    (out / "answer_key.json").write_text(json.dumps(ANSWER_KEY, indent=2) + "\n", encoding="utf-8")
    print(f"wrote S06 fixtures to {out}")


if __name__ == "__main__":
    write(Path(sys.argv[1] if len(sys.argv) > 1 else "."))
