output "victim_instance_id" {
  value = aws_instance.victim.id
}

output "finance_bucket" {
  value = aws_s3_bucket.finance.bucket
}

output "cloudtrail_bucket" {
  value = aws_s3_bucket.trail.bucket
}

output "weak_access_key_id" {
  value     = aws_iam_access_key.deploy.id
  sensitive = false # the key is intentionally weak; the secret stays sensitive
}

output "weak_secret_access_key" {
  value     = aws_iam_access_key.deploy.secret
  sensitive = true
}

output "teardown_hint" {
  value = "terraform destroy -var=\"budget_usd=${var.budget_usd}\" -var=\"alert_email=${var.alert_email}\""
}
