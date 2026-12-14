"""Tests for the cloud plane: provider detection, normalisation, identity chain, coverage audit."""

import json
import shutil
import sys
import unittest
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from cloud_core import (CloudError, coverage_audit, detect_format, identity_chain,  # noqa: E402
                        load_records, norm_ts, normalize, normalize_many)

WORK = HERE / ".testwork"

AWS = {"eventTime": "2026-12-12T02:20:11Z", "eventSource": "sts.amazonaws.com", "eventName": "AssumeRole",
       "sourceIPAddress": "203.0.113.9", "userIdentity": {"type": "IAMUser", "userName": "svc-deploy", "accountId": "111122223333"},
       "responseElements": {"assumedRoleUser": {"arn": "arn:aws:sts::444455556666:assumed-role/OrgAdmin/session"}}}
AWS2 = {"eventTime": "2026-12-12T02:22:47Z", "eventSource": "s3.amazonaws.com", "eventName": "GetObject",
        "sourceIPAddress": "203.0.113.9",
        "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::444455556666:assumed-role/OrgAdmin/session"}}
UAL = {"CreationTime": "2026-12-12T02:30:00Z", "Operation": "Add OAuth2PermissionGrant.", "UserId": "admin@corp.example",
       "ClientIP": "198.51.100.7", "Workload": "AzureActiveDirectory", "ResultStatus": "Success"}
K8S = {"kind": "Event", "stage": "ResponseComplete", "requestReceivedTimestamp": "2026-12-12T02:35:00Z",
       "verb": "create", "user": {"username": "system:serviceaccount:prod:builder"},
       "objectRef": {"resource": "pods/exec", "namespace": "prod", "name": "web-1"},
       "sourceIPs": ["10.0.0.9"], "responseStatus": {"code": 201}}
GCP = {"timestamp": "2026-12-12T02:40:00Z", "severity": "NOTICE",
       "protoPayload": {"methodName": "GenerateServiceAccountToken", "resourceName": "projects/p/serviceAccounts/sa",
                        "authenticationInfo": {"principalEmail": "attacker@evil.example"},
                        "requestMetadata": {"callerIp": "192.0.2.5"}},
       "resource": {"labels": {"project_id": "corp-prod"}}}
AZ = {"time": "2026-12-12T02:45:00Z", "operationName": "Microsoft.Compute/virtualMachines/runCommand/action",
      "caller": "ops@corp.example", "resourceId": "/subscriptions/x/vm/vm1", "callerIpAddress": "192.0.2.9",
      "resultType": "Success", "tenantId": "tenant-1"}


class CloudTests(unittest.TestCase):
    def setUp(self):
        self.tmp = WORK / uuid.uuid4().hex
        self.tmp.mkdir(parents=True)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_detect_all_formats(self):
        self.assertEqual(detect_format(AWS), "aws-cloudtrail")
        self.assertEqual(detect_format(UAL), "m365-ual")
        self.assertEqual(detect_format(K8S), "k8s-audit")
        self.assertEqual(detect_format(GCP), "gcp-audit")
        self.assertEqual(detect_format(AZ), "azure-activity")
        self.assertEqual(detect_format({"hello": "world"}), "unknown")

    def test_normalise_fields(self):
        r = normalize(AWS)
        self.assertEqual(r["ts"], "2026-12-12T02:20:11Z")
        self.assertEqual(r["actor"], "svc-deploy")
        self.assertEqual(r["action"], "AssumeRole")
        self.assertEqual(r["source_ip"], "203.0.113.9")
        self.assertEqual(r["result"], "success")
        k = normalize(K8S)
        self.assertEqual(k["action"], "create pods/exec")
        self.assertEqual(k["resource"], "prod/web-1")
        g = normalize(GCP)
        self.assertEqual(g["actor"], "attacker@evil.example")
        self.assertEqual(g["account"], "corp-prod")

    def test_timezone_and_epoch(self):
        self.assertEqual(norm_ts("2026-12-12T04:14:00+02:00"), "2026-12-12T02:14:00Z")
        self.assertEqual(norm_ts(1765505640000), "2025-12-12T02:14:00Z")

    def test_identity_chain_detects_provider_hop(self):
        rows = normalize_many([AWS, AWS2, UAL])
        chain = identity_chain(rows)
        self.assertEqual(len(chain["principals"]), 3)
        # AssumeRole is the explicit hop: svc-deploy -> assumed-role ARN, at 02:20:11.
        self.assertGreaterEqual(len(chain["hops"]), 2)
        first = chain["hops"][0]
        self.assertEqual(first["from"], "svc-deploy")
        self.assertIn("assumed-role", first["to"])
        self.assertTrue(first["explicit"])
        self.assertEqual(first["via"], "AssumeRole")
        # then the M365 consent grant introduces a different principal in another provider
        self.assertTrue(any(h["provider"] == "m365-ual" for h in chain["hops"]))

    def test_coverage_audit(self):
        present = ["CloudTrail (management events)", "VPC Flow Logs", "GuardDuty findings",
                   "API server audit log", "container stdout/stderr"]
        res = coverage_audit(present, ["aws", "k8s"])
        aws = {r["source"]: r["available"] for r in res["providers"]["aws"]}
        self.assertTrue(aws["CloudTrail (management events)"])
        self.assertFalse(aws["S3 server access logs"])
        # a management-events export must NOT satisfy the data-events requirement
        self.assertFalse(aws["CloudTrail (data events: S3/Lambda)"])
        self.assertIn("S3 server access logs", res["missing"])
        self.assertTrue(0 < res["readiness_pct"] < 100)

    def test_coverage_data_events_alias(self):
        res = coverage_audit(["CloudTrail data events for S3"], ["aws"])
        aws = {r["source"]: r["available"] for r in res["providers"]["aws"]}
        self.assertTrue(aws["CloudTrail (data events: S3/Lambda)"])
        self.assertFalse(aws["CloudTrail (management events)"])

    def test_coverage_unknown_provider(self):
        with self.assertRaises(CloudError):
            coverage_audit([], ["oracle"])

    def test_load_records_envelope_and_jsonl(self):
        p = self.tmp / "ct.json"
        p.write_text(json.dumps({"Records": [AWS, AWS2]}), encoding="utf-8")
        self.assertEqual(len(load_records(p)), 2)
        q = self.tmp / "ual.jsonl"
        q.write_text(json.dumps(UAL) + "\n" + json.dumps(AZ) + "\n", encoding="utf-8")
        self.assertEqual(len(load_records(q)), 2)

    def test_unknown_shape_is_honest(self):
        r = normalize({"hello": "world"})
        self.assertEqual(r["provider"], "unknown")
        self.assertEqual(r["actor"], "")


if __name__ == "__main__":
    unittest.main(verbosity=2)
