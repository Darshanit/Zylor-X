# The change that goes through Zylor-X: a demo bucket with its public access block, and a demo
# IAM role with an inline policy. All of them map to cataloged actions, so `zylorx plan` turns
# the plan into a contract with exact resource ARNs, and for the role, the exact trust and
# permissions documents (by hash).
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
  name               = "zylorx-demo-${var.region}"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "demo" {
  # `.name` (not `.id`) is known at plan time, so the contract gets the exact role ARN.
  name   = "list-buckets"
  role   = aws_iam_role.demo.name
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "s3:ListAllMyBuckets"
      Resource = "*"
    }]
  })
}

output "role" {
  value = aws_iam_role.demo.name
}

output "bucket" {
  value = aws_s3_bucket.demo.bucket
}
