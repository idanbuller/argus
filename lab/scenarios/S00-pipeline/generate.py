"""
S00 - pipeline acceptance scenario (synthetic, deterministic).

Purpose: prove the whole chain (evidence -> index -> finding -> citation -> human approval ->
report -> bundle -> offline verification) without needing a 40 GB forensic image.

The data is synthetic but shaped like the real thing:
  * security.csv    - Windows Security log rows (4624/4688/1102) as exported by EvtxECmd-style tooling
  * cloudtrail.jsonl - AWS CloudTrail events (AssumeRole, GetObject)
  * answer_key.json  - what a correct investigation must conclude

Regenerate with:  python generate.py ./
"""

import json
import sys
from pathlib import Path

CSV_HEADER = "TimeCreated,Computer,SubjectUserName,EventID,ObjectName,CommandLine,SourceIp\n"
CSV_ROWS = [
    "2026-12-12T02:14:03Z,WIN10-01,CORP\\alice,4624,C:\\Windows\\System32\\lsass.exe,,10.20.30.40",
    "2026-12-12T02:14:41Z,WIN10-01,CORP\\alice,4688,C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe,"
    "powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA,10.20.30.40",
    "2026-12-12T02:15:12Z,WIN10-01,CORP\\alice,4688,C:\\Users\\alice\\AppData\\Local\\Temp\\svc.exe,,10.20.30.40",
    "2026-12-12T02:16:55Z,WIN10-01,CORP\\alice,1102,wevtutil.exe,wevtutil.exe cl Security,",
    "2026-12-12T02:18:20Z,DC-01,CORP\\svc-deploy,4768,,\\,",
]

CLOUDTRAIL = [
    {"eventTime": "2026-12-12T02:20:11Z", "eventSource": "sts.amazonaws.com", "eventName": "AssumeRole",
     "awsRegion": "eu-west-1", "sourceIPAddress": "203.0.113.9",
     "userIdentity": {"type": "IAMUser", "userName": "svc-deploy", "accountId": "111122223333"},
     "requestParameters": {"roleArn": "arn:aws:iam::444455556666:role/OrgAdmin"},
     "responseElements": {"assumedRoleUser": {"arn": "arn:aws:sts::444455556666:assumed-role/OrgAdmin/session"}},
     "host": "aws-prod"},
    {"eventTime": "2026-12-12T02:22:47Z", "eventSource": "s3.amazonaws.com", "eventName": "GetObject",
     "awsRegion": "eu-west-1", "sourceIPAddress": "203.0.113.9",
     "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::444455556666:assumed-role/OrgAdmin/session"},
     "requestParameters": {"bucketName": "corp-finance-eu", "key": "2026/Q4-forecast.xlsx"},
     "additionalEventData": {"bytesTransferredOut": 48213}, "host": "aws-prod"},
    {"eventTime": "2026-12-12T02:23:05Z", "eventSource": "s3.amazonaws.com", "eventName": "GetObject",
     "awsRegion": "eu-west-1", "sourceIPAddress": "203.0.113.9",
     "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::444455556666:assumed-role/OrgAdmin/session"},
     "requestParameters": {"bucketName": "corp-finance-eu", "key": "2026/Q4-headcount.xlsx"},
     "additionalEventData": {"bytesTransferredOut": 30122}, "host": "aws-prod"},
]

ANSWER_KEY = {
    "scenario": "S00-pipeline",
    "synthetic": True,
    "narrative": ("A workstation was accessed over the network, obfuscated PowerShell ran, a payload was dropped "
                  "to %TEMP%, the Security log was cleared, then a stale deploy key assumed a cross-account admin "
                  "role and read finance objects from S3."),
    "expected_findings": [
        {"id": "F1", "claim": "Encoded PowerShell executed on WIN10-01 as CORP\\alice",
         "must_cite": ["security.csv"], "technique": "T1059.001"},
        {"id": "F2", "claim": "The Security event log was cleared on WIN10-01 (1102)",
         "must_cite": ["security.csv"], "technique": "T1070.001"},
        {"id": "F3", "claim": "svc-deploy assumed a cross-account admin role from 203.0.113.9",
         "must_cite": ["cloudtrail.jsonl"], "technique": "T1078.004"},
        {"id": "F4", "claim": "Two finance objects were read from corp-finance-eu after the role assumption",
         "must_cite": ["cloudtrail.jsonl"], "technique": "T1530"},
    ],
    "must_report_gaps": ["no Sysmon process ancestry", "no VPC flow logs", "Security log cleared at 02:16:55"],
    "distractors": ["4624 at 02:14:03 is consistent with the initial network logon; it is not itself malicious"],
}


def write(out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    (out / "security.csv").write_text(CSV_HEADER + "\n".join(CSV_ROWS) + "\n", encoding="utf-8")
    (out / "cloudtrail.jsonl").write_text(
        "\n".join(json.dumps(r, ensure_ascii=False) for r in CLOUDTRAIL) + "\n", encoding="utf-8")
    (out / "answer_key.json").write_text(json.dumps(ANSWER_KEY, indent=2) + "\n", encoding="utf-8")
    print(f"wrote S00 fixtures to {out}")


if __name__ == "__main__":
    write(Path(sys.argv[1] if len(sys.argv) > 1 else "."))
