# The change that goes through Zylor-X: a demo bucket and its public access block.
# Both map to cataloged actions (s3:CreateBucket, s3:PutBucketPublicAccessBlock), so
# `zylorx plan` can turn this plan into a contract with exact resource ARNs.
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

output "bucket" {
  value = aws_s3_bucket.demo.bucket
}
