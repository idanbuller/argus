variable "region" {
  description = "Region for the whole range. Pinned for data residency; CloudTrail is multi-region regardless."
  type        = string
  default     = "eu-west-1"
}

variable "budget_usd" {
  description = "Monthly budget cap in USD. The alarm fires at 50% actual and 100% forecast."
  type        = number
  default     = 50

  validation {
    condition     = var.budget_usd > 0 && var.budget_usd <= 200
    error_message = "Keep the lab cap at or below 200 USD."
  }
}

variable "alert_email" {
  description = "Email for budget alarms. Must be confirmed once from the AWS Budgets console."
  type        = string
}

variable "victim_instance_type" {
  description = "Small by default; the scenario raises it only when it needs a bigger box."
  type        = string
  default     = "t3.micro"
}

variable "prod_role_arn" {
  description = "Cross-account role the stolen key can assume (S08). Leave empty to skip the trust."
  type        = string
  default     = ""
}
