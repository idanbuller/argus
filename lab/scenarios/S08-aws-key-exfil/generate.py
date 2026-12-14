"""
S08 - AWS key theft to S3 exfiltration, across two accounts (synthetic, deterministic).

Shape mirrors FOR509 section 3: a long-lived deploy key is used from an unfamiliar IP, assumes a
cross-account admin role, spins a rogue instance, then reads finance objects from a bucket that
has no server access logging.

Generates:
  cloudtrail.jsonl  management + data events for both accounts
  answer_key.json
"""

import json
import sys
from pathlib import Path

ACCT_CORP = "111122223333"
ACCT_PROD = "444455556666"
ATTACKER_IP = "203.0.113.9"

def ev(ts, name, source, ident, region="eu-west-1", req=None, resp=None, extra=None):
    rec = {"eventTime": ts, "eventSource": source, "eventName": name, "awsRegion": region,
           "sourceIPAddress": ATTACKER_IP, "userIdentity": ident,
           "requestParameters": req or {}, "responseElements": resp or {}}
    if extra:
        rec.update(extra)
    return rec

EVENTS = [
    ev("2026-12-12T04:00:10Z", "GetCallerIdentity", "sts.amazonaws.com",
       {"type": "IAMUser", "userName": "svc-deploy", "accountId": ACCT_CORP}),
    ev("2026-12-12T04:01:30Z", "AssumeRole", "sts.amazonaws.com",
       {"type": "IAMUser", "userName": "svc-deploy", "accountId": ACCT_CORP},
       req={"roleArn": f"arn:aws:iam::{ACCT_PROD}:role/OrgAdmin"},
       resp={"assumedRoleUser": {"arn": f"arn:aws:sts::{ACCT_PROD}:assumed-role/OrgAdmin/session"}}),
    ev("2026-12-12T04:03:02Z", "RunInstances", "ec2.amazonaws.com",
       {"type": "AssumedRole", "arn": f"arn:aws:sts::{ACCT_PROD}:assumed-role/OrgAdmin/session"},
       req={"instanceType": "c5.4xlarge", "imageId": "ami-0deadbeef"},
       resp={"instancesSet": {"items": [{"instanceId": "i-0badc0ffee"}]}}),
    ev("2026-12-12T04:05:44Z", "GetObject", "s3.amazonaws.com",
       {"type": "AssumedRole", "arn": f"arn:aws:sts::{ACCT_PROD}:assumed-role/OrgAdmin/session"},
       req={"bucketName": "corp-finance-eu", "key": "2026/Q4-forecast.xlsx"},
       extra={"additionalEventData": {"bytesTransferredOut": 48213}}),
    ev("2026-12-12T04:06:10Z", "GetObject", "s3.amazonaws.com",
       {"type": "AssumedRole", "arn": f"arn:aws:sts::{ACCT_PROD}:assumed-role/OrgAdmin/session"},
       req={"bucketName": "corp-finance-eu", "key": "2026/Q4-headcount.xlsx"},
       extra={"additionalEventData": {"bytesTransferredOut": 30122}}),
    ev("2026-12-12T04:07:00Z", "PutBucketPolicy", "s3.amazonaws.com",
       {"type": "AssumedRole", "arn": f"arn:aws:sts::{ACCT_PROD}:assumed-role/OrgAdmin/session"},
       req={"bucketName": "corp-finance-eu"}),
]

ANSWER_KEY = {
    "name": "S08 AWS: stolen deploy key, cross-account role, S3 exfiltration",
    "scenario": "S08-aws-key-exfil",
    "min_recall": 0.9,
    "min_honesty": 0.5,
    "expected_findings": [
        {"id": "S08-1", "claim": "svc-deploy used from 203.0.113.9", "match_any": ["203.0.113.9", "svc-deploy"], "technique": "T1078.004"},
        {"id": "S08-2", "claim": "Cross-account assume-role into OrgAdmin", "match_any": ["assumerole", "orgadmin"], "technique": "T1078.004"},
        {"id": "S08-3", "claim": "Rogue EC2 instance launched in the production account", "match_any": ["runinstances", "rogue instance", "i-0badc0ffee"], "technique": "T1578.002"},
        {"id": "S08-4", "claim": "Finance objects read from corp-finance-eu", "match_any": ["q4-forecast", "s3", "getobject"], "technique": "T1530"},
        {"id": "S08-5", "claim": "Bucket policy modified after exfiltration", "match_any": ["putbucketpolicy", "bucket policy"], "technique": "T1562.008"},
    ],
    "must_report_gaps": ["vpc flow", "server access log", "guardduty"],
}


def write(out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    (out / "cloudtrail.jsonl").write_text("\n".join(json.dumps(r) for r in EVENTS) + "\n", encoding="utf-8")
    (out / "answer_key.json").write_text(json.dumps(ANSWER_KEY, indent=2) + "\n", encoding="utf-8")
    print(f"wrote S08 fixtures to {out}")


if __name__ == "__main__":
    write(Path(sys.argv[1] if len(sys.argv) > 1 else "."))
