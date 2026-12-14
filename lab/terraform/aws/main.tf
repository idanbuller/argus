###############################################################################
# ARGUS AWS cloud range - deliberately small, deliberately disposable.
# Not applied by the build; review `terraform plan` before you run it.
###############################################################################

terraform {
  required_version = ">= 1.6.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.60"
    }
  }
}

provider "aws" {
  region = var.region
  default_tags {
    tags = {
      argus     = "lab"
      purpose   = "dfir-range"
      teardown  = "terraform-destroy"
      retention = "ephemeral"
    }
  }
}

data "aws_caller_identity" "current" {}

###############################################################################
# Network
###############################################################################
resource "aws_vpc" "lab" {
  cidr_block           = "10.90.0.0/16"
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = { Name = "argus-lab-vpc" }
}

resource "aws_subnet" "public" {
  vpc_id                  = aws_vpc.lab.id
  cidr_block              = "10.90.1.0/24"
  map_public_ip_on_launch = true
  tags                    = { Name = "argus-lab-public" }
}

resource "aws_internet_gateway" "lab" {
  vpc_id = aws_vpc.lab.id
  tags   = { Name = "argus-lab-igw" }
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.lab.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.lab.id
  }
  tags = { Name = "argus-lab-rt" }
}

resource "aws_route_table_association" "public" {
  subnet_id      = aws_subnet.public.id
  route_table_id = aws_route_table.public.id
}

resource "aws_security_group" "victim" {
  name        = "argus-lab-victim"
  description = "Lab victim: no inbound except ICMP from the range itself"
  vpc_id      = aws_vpc.lab.id

  ingress {
    description = "icmp from range only"
    from_port   = -1
    to_port     = -1
    protocol    = "icmp"
    cidr_blocks = ["10.90.0.0/16"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
  tags = { Name = "argus-lab-victim" }
}

###############################################################################
# Victim instance (the "corp" workstation in the cloud)
###############################################################################
data "aws_ami" "al2023" {
  most_recent = true
  owners      = ["amazon"]
  filter {
    name   = "name"
    values = ["al2023-ami-2023.*-x86_64"]
  }
}

resource "aws_instance" "victim" {
  ami                    = data.aws_ami.al2023.id
  instance_type          = var.victim_instance_type
  subnet_id              = aws_subnet.public.id
  vpc_security_group_ids = [aws_security_group.victim.id]

  metadata_options {
    http_tokens = "required" # IMDSv2 only - the lab teaches the difference
  }

  root_block_device {
    volume_size = 8
    encrypted   = true
  }

  tags = { Name = "argus-lab-victim" }
}

###############################################################################
# Evidence plumbing: the point of the range
###############################################################################
resource "aws_s3_bucket" "finance" {
  bucket        = "argus-lab-finance-${data.aws_caller_identity.current.account_id}"
  force_destroy = true
  tags          = { Name = "argus-lab-finance" }
}

# Deliberately NO aws_s3_bucket_logging here: its absence is the S08 lesson.
resource "aws_s3_bucket_versioning" "finance" {
  bucket = aws_s3_bucket.finance.id
  versioning_configuration { status = "Enabled" }
}

resource "aws_s3_object" "decoy" {
  bucket  = aws_s3_bucket.finance.id
  key     = "2026/Q4-forecast.xlsx"
  content = "synthetic lab object - not real finance data"
}

resource "aws_cloudtrail" "lab" {
  name                          = "argus-lab-trail"
  s3_bucket_name                = aws_s3_bucket.trail.id
  include_global_service_events = true
  is_multi_region_trail         = true
  enable_logging                = true

  event_selector {
    read_write_type           = "All"
    include_management_events = true
    data_resource {
      type   = "AWS::S3::Object"
      values = ["${aws_s3_bucket.finance.arn}/"]
    }
  }
  depends_on = [aws_s3_bucket_policy.trail]
}

resource "aws_s3_bucket" "trail" {
  bucket        = "argus-lab-trail-${data.aws_caller_identity.current.account_id}"
  force_destroy = true
}

data "aws_iam_policy_document" "trail" {
  statement {
    effect    = "Allow"
    actions   = ["s3:GetBucketAcl"]
    resources = [aws_s3_bucket.trail.arn]
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
  }
  statement {
    effect    = "Allow"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.trail.arn}/AWSLogs/${data.aws_caller_identity.current.account_id}/*"]
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
  }
}

resource "aws_s3_bucket_policy" "trail" {
  bucket = aws_s3_bucket.trail.id
  policy = data.aws_iam_policy_document.trail.json
}

resource "aws_flow_log" "lab" {
  vpc_id               = aws_vpc.lab.id
  traffic_type         = "ALL"
  log_destination_type = "s3"
  log_destination      = "${aws_s3_bucket.flow.arn}/vpcflow/"
}

resource "aws_s3_bucket" "flow" {
  bucket        = "argus-lab-flow-${data.aws_caller_identity.current.account_id}"
  force_destroy = true
}

resource "aws_guardduty_detector" "lab" {
  enable = true
  tags   = { argus = "lab" }
}

###############################################################################
# The weak credential S08 steals
###############################################################################
resource "aws_iam_user" "deploy" {
  name = "svc-deploy"
  tags = { argus = "lab" }
}

resource "aws_iam_access_key" "deploy" {
  user = aws_iam_user.deploy.name
}

resource "aws_iam_user_policy" "deploy" {
  name = "argus-lab-deploy"
  user = aws_iam_user.deploy.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:GetObject", "s3:ListBucket", "sts:AssumeRole"]
      Resource = [aws_s3_bucket.finance.arn, "${aws_s3_bucket.finance.arn}/*", var.prod_role_arn]
    }]
  })
}

###############################################################################
# Budget guardrail - created first, alarm on 50% / 100%
###############################################################################
resource "aws_budgets_budget" "lab" {
  name         = "argus-lab-budget"
  budget_type  = "COST"
  limit_amount = tostring(var.budget_usd)
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  cost_filter {
    name   = "TagKeyValue"
    values = ["user:argus$lab"]
  }

  notification {
    comparison_operator       = "GREATER_THAN"
    threshold                 = 50
    threshold_type            = "PERCENTAGE"
    notification_type         = "ACTUAL"
    subscriber_email_addresses = [var.alert_email]
  }

  notification {
    comparison_operator       = "GREATER_THAN"
    threshold                 = 100
    threshold_type            = "PERCENTAGE"
    notification_type         = "FORECASTED"
    subscriber_email_addresses = [var.alert_email]
  }
}
