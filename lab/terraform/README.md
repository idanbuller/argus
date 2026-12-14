# ARGUS cloud range

Purpose: a disposable, budget-capped cloud estate that produces the telemetry the cloud plane and
the S06-S11 scenarios need. **Nothing here is applied automatically.** Read the guardrails first.

## Guardrails (non-negotiable)

1. **Dedicated account / project / tenant.** Never run this in an account that holds anything real.
2. **Budget alarm before resources.** `aws_budgets_budget` is in `aws/main.tf`; set `budget_usd` and confirm
   the alarm email. Default cap is **$50/month** (decision D-002).
3. **No long-lived keys in the repo.** The deliberately weak key that S08 needs is created by Terraform and
   written to `terraform output -raw weak_access_key_id` / `_secret`; it is never committed.
4. **Destroy is part of the scenario.** `terraform destroy` is the last step of every run; `scripts/teardown.ps1`
   wraps it and verifies the account is clean.
5. **Region pinned** to `eu-west-1` (data residency), and CloudTrail is multi-region so events are not missed.

## AWS (automated)

```powershell
cd lab/terraform/aws
terraform init
terraform plan  -var="budget_usd=50" -var="alert_email=you@example.com"
terraform apply -var="budget_usd=50" -var="alert_email=you@example.com"

# produce S08-shaped telemetry (deliberately insecure, lab only)
powershell -File ../../scenarios/S08-aws-key-exfil/emulate.ps1

terraform destroy -var="budget_usd=50" -var="alert_email=you@example.com"
```

Creates: VPC + 2 subnets, one t3.micro (victim), one S3 bucket with versioning and **server access logging
off** (that absence is part of the lesson), an IAM user `svc-deploy` with a long-lived key and a
cross-account `AssumeRole` trust to `prod_role_arn`, CloudTrail (multi-region, data events on the bucket),
GuardDuty, VPC flow logs to S3, and the budget alarm.

## M365 (manual, $0)

The M365 Developer Program tenant (E5 sandbox) is enough for S06:

1. Join the developer program, create an instant sandbox.
2. Enable unified audit logging: `Set-AdminAuditLogConfig -UnifiedAuditLogIngestionEnabled $true`.
3. Create two users (`cfo@`, `admin@`) and one app registration with `Mail.Read` delegated permission.
4. Exercise the scenario with `scenarios/S06-m365-bec/emulate.ps1`, then export:
   `Search-UnifiedAuditLog -StartDate ... -EndDate ... | Export-Csv ual.csv`
5. Nothing in the tenant is destroyed; the scenario only adds a mailbox rule, a consent grant and two emails.
   Clean up with `Remove-InboxRule` and revoke the grant.

## GCP (manual, free tier)

For S10 (service-account key -> impersonation -> bucket exfiltration):

1. New project, enable Cloud Audit Logs (Admin Activity is on by default; enable **Data Access** for GCS).
2. Create a service account with `roles/storage.objectViewer`, download one key (this is the stolen credential).
3. Grant the attacker principal `roles/iam.serviceAccountTokenCreator` on that SA.
4. Run `scenarios/S10-gcp-sa/emulate.sh`, then export logs:
   `gcloud logging read 'protoPayload.methodName:"GenerateServiceAccountToken" OR protoPayload.methodName:"storage.objects.get"' --format=json > gcp-audit.json`
5. Delete the key, revoke the binding, disable Data Access logs.

## Cost expectations

| Range | Idle cost | Notes |
|---|---|---|
| AWS baseline (1 t3.micro, bucket, CloudTrail, GuardDuty) | ~$3-8/month if left running | destroy after each session |
| AWS with c5.4xlarge rogue instance (S08) | ~$0.68/hour | the scenario creates it and stops it at the end |
| M365 dev tenant | $0 | E5 sandbox |
| GCP | $0 within free tier | delete the bucket and key |

If a bill is a surprise, the range was left up: `scripts/teardown.ps1` lists every resource the module
can create and destroys them by tag `argus=lab`.

## Verification status

- Terraform **authored but not applied or validated** in this workspace (no `terraform` binary, no cloud
  credentials). Treat the first `terraform plan` as the review step, and read it before applying.
- The M365 and GCP paths are instructions, not automation, until the corresponding adapters get a live test.
