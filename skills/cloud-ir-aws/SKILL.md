---
name: cloud-ir-aws
description: Investigate an AWS incident from CloudTrail, flow logs and resource state, and prove the identity path the attacker took.
whenToUse: The case involves AWS - a leaked key, an unknown instance, S3 exfiltration, or role assumption you cannot explain.
---

# AWS incident response

## Order of work

1. **Identity before resources.** Who acted, from where, with which credential? CloudTrail `userIdentity` distinguishes `IAMUser`, `AssumedRole`, `AWSService` and `Root` — the fix differs for each.
2. **Build the assume-role chain.** `AssumeRole*` returns an `assumedRoleUser.arn` in `responseElements`: that is the new principal. Follow it hop by hop; a chain into another account is the highest-signal event in the log.
3. **Then resources.** `RunInstances`, `CreateAccessKey`, `PutBucketPolicy`, `DeleteTrail`, `StopLogging`, `ModifySnapshotAttribute`. Deletions of logging first: `StopLogging`, `DeleteTrail`, `DeleteFlowLogs`, `DisassociateFromMasterAccount`.
4. **Data access is separate.** `GetObject` only appears in CloudTrail if **data events** are on. If they are not, the S3 volume is unknowable — say so, do not estimate.
5. **Containment inputs:** key ID (disable, do not delete: deletion destroys the evidence link), instance ID, role ARN, bucket, source IP/ASN.

## Traps

- `errorCode` present means the call failed — a failed `AssumeRole` is still reconnaissance.
- Console logins appear as `AwsConsoleSignIn`, not as IAM actions.
- `sourceIPAddress` can be `cloudformation.amazonaws.com` or an AWS service principal; that is not an attacker IP.
- A rogue instance in a different region is invisible to a regional trail: check `is_multi_region_trail`.
- GuardDuty findings are leads, not conclusions; reconcile with CloudTrail before writing a finding.

## What to record as gaps

Data events off · flow logs off · no GuardDuty · no S3 server access logs · trail not multi-region · retention shorter than the dwell time. Each is a sentence in the limitations section.
