# The change that goes through Zylor-X: a demo bucket with its public access block, a demo IAM
# role with an inline policy, and a demo security group with one ingress rule. All of them map to
# cataloged actions, so `zylorx plan` turns the plan into a contract with exact resource ARNs (or,
# for the new security group, "only the group this change creates"), plus the exact policy
# documents and the exact ingress rule, by hash.
#
# State lives in the bucket created by infra/terraform. Pass it at init:
#   terraform init -backend-config="bucket=<state_bucket output>" -backend-config="region=<region>"
terraform {
  required_version = ">= 1.10" # use_lockfile
  required_providers {
    aws = { source = "hashicorp/aws", version = ">= 5.0" }
  }
  backend "s3" {
    key          = "app/terraform.tfstate"
    use_lockfile = true
    encrypt      = true
  }
}

variable "region" {
  type = string
}

# Set by contract-plan to the contract's changeId. Resources this change creates carry it as the
# zylorx-change tag, and the session policy only lets the contract touch new resources with that tag.
variable "change_id" {
  type    = string
  default = "manual-change"
}

provider "aws" {
  region = var.region
}

data "aws_caller_identity" "current" {}

locals {
  bucket = "zylorx-demo-${data.aws_caller_identity.current.account_id}-${var.region}"
}

resource "aws_s3_bucket" "demo" {
  bucket = local.bucket
}

resource "aws_s3_bucket_public_access_block" "demo" {
  # `.bucket` (not `.id`) is known at plan time, so the contract gets the exact bucket ARN
  # instead of a wildcard.
  bucket                  = aws_s3_bucket.demo.bucket
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# A role nothing can use: only EC2 may assume it, and no instance profile carries it. Its inline
# policy only lists bucket names. It exists to exercise iam:CreateRole / iam:PutRolePolicy.
resource "aws_iam_role" "demo" {
  name = "zylorx-demo-${var.region}"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "demo" {
  # `.name` (not `.id`) is known at plan time, so the contract gets the exact role ARN.
  name = "list-buckets"
  role = aws_iam_role.demo.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "s3:ListAllMyBuckets"
      Resource = "*"
    }]
  })
}

# A security group in the default VPC that allows HTTPS from private addresses only, attached to
# nothing. Terraform also removes AWS's default allow-all egress rule from it, so it allows no
# outbound traffic either.
data "aws_vpc" "default" {
  default = true
}

resource "aws_security_group" "demo" {
  name        = "zylorx-demo"
  description = "Zylor-X demo: HTTPS from 10.0.0.0/8, attached to nothing"
  vpc_id      = data.aws_vpc.default.id
  tags = {
    "zylorx-change" = var.change_id
  }
}

resource "aws_vpc_security_group_ingress_rule" "https" {
  security_group_id = aws_security_group.demo.id
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  cidr_ipv4         = "10.0.0.0/8"
}

output "security_group" {
  value = aws_security_group.demo.id
}

output "role" {
  value = aws_iam_role.demo.name
}

output "bucket" {
  value = aws_s3_bucket.demo.bucket
}
