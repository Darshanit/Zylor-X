terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = { source = "hashicorp/aws", version = ">= 5.0" }
  }
}

provider "aws" {
  region = var.region
}

data "aws_caller_identity" "current" {}

variable "region" {
  type    = string
  default = "us-east-1"
}

variable "github_repo" {
  description = "org/repo whose workflows may act as the broker."
  type        = string
}

variable "github_owner_id" {
  description = "Numeric GitHub id of the repo owner. GitHub puts it in OIDC subjects as owner@id/repo@id; see docs/GITHUB_ACTIONS_RUN.md to find it."
  type        = string
  default     = ""
}

variable "github_repo_id" {
  description = "Numeric GitHub id of the repo (`gh api repos/ORG/REPO --jq .id`). Set together with github_owner_id."
  type        = string
  default     = ""
}

variable "github_environment" {
  description = "GitHub environment the broker job must run in (protect it with required reviewers)."
  type        = string
  default     = "production"
}

variable "create_github_oidc_provider" {
  description = "Set false if the account already has the GitHub OIDC provider."
  type        = bool
  default     = true
}

variable "enforce_session_name" {
  description = "Only allow the target role to be assumed with an ec-* session name (i.e. through the broker)."
  type        = bool
  default     = true
}

variable "local_operator_arns" {
  description = "Extra IAM principals (e.g. your IAM user) allowed to act as the broker from a laptop, for the live experiment. Leave empty in production."
  type        = list(string)
  default     = []
}

variable "create_trail" {
  description = "Create a multi-region CloudTrail with an S3 bucket for long-term evidence. LookupEvents works without it (90 days, management events)."
  type        = bool
  default     = false
}

locals {
  account_id = data.aws_caller_identity.current.account_id

  # The ceiling: every action the 15-API catalog knows about. Session policies issued by the broker
  # can only narrow this, never widen it.
  catalog_actions = [
    "s3:CreateBucket", "s3:DeleteBucket", "s3:PutBucketPolicy", "s3:PutBucketPublicAccessBlock",
    "ec2:RunInstances", "ec2:TerminateInstances", "ec2:CreateSecurityGroup", "ec2:AuthorizeSecurityGroupIngress",
    "ec2:RevokeSecurityGroupIngress", "ec2:RevokeSecurityGroupEgress", "ec2:DeleteSecurityGroup",
    "iam:CreateRole", "iam:AttachRolePolicy", "iam:PutRolePolicy", "iam:DeleteRolePolicy", "iam:DeleteRole",
    "lambda:UpdateFunctionCode", "rds:DeleteDBInstance", "kms:ScheduleKeyDeletion", "dynamodb:DeleteTable",
  ]

  # Reads Terraform needs to refresh what it changes. Must match READ_ONLY_ACTIONS in src/broker.ts.
  read_only_actions = [
    "s3:Get*", "s3:List*", "ec2:Describe*", "iam:Get*", "iam:List*", "lambda:Get*", "lambda:List*",
    "rds:Describe*", "rds:List*", "kms:Describe*", "kms:Get*", "kms:List*", "dynamodb:Describe*", "dynamodb:List*",
  ]

  # How the repo appears in GitHub's OIDC `sub` claim: "owner@ownerId/repo@repoId" when GitHub
  # includes immutable ids (rename-proof), otherwise plain "owner/repo".
  gh_owner     = split("/", var.github_repo)[0]
  gh_name      = split("/", var.github_repo)[1]
  oidc_repo    = var.github_owner_id != "" && var.github_repo_id != "" ? "${local.gh_owner}@${var.github_owner_id}/${local.gh_name}@${var.github_repo_id}" : var.github_repo
  oidc_subject = "repo:${local.oidc_repo}"

  state_bucket      = "zylorx-tfstate-${local.account_id}-${var.region}"
  state_bucket_arn  = "arn:aws:s3:::${local.state_bucket}"
  state_objects_arn = "${local.state_bucket_arn}/app/*" # infra/app keeps its state and lock file under app/
}

# ---------------------------------------------------------------- broker (GitHub OIDC)

resource "aws_iam_openid_connect_provider" "github" {
  count           = var.create_github_oidc_provider ? 1 : 0
  url             = "https://token.actions.githubusercontent.com"
  client_id_list  = ["sts.amazonaws.com"]
  thumbprint_list = ["6938fd4d98bab03faadb97b34396831e3780aea1"]
}

locals {
  oidc_provider_arn = var.create_github_oidc_provider ? aws_iam_openid_connect_provider.github[0].arn : "arn:aws:iam::${local.account_id}:oidc-provider/token.actions.githubusercontent.com"
}

data "aws_iam_policy_document" "broker_trust" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [local.oidc_provider_arn]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = ["${local.oidc_subject}:environment:${var.github_environment}"]
    }
  }
}

resource "aws_iam_role" "broker" {
  name               = "zylorx-broker"
  assume_role_policy = data.aws_iam_policy_document.broker_trust.json
}

data "aws_iam_policy_document" "broker_permissions" {
  statement {
    sid       = "AssumeTargetOnly"
    actions   = ["sts:AssumeRole"]
    resources = [aws_iam_role.target.arn]
  }
  statement {
    sid       = "ReconcileFromCloudTrail"
    actions   = ["cloudtrail:LookupEvents"]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "broker" {
  name   = "broker"
  role   = aws_iam_role.broker.id
  policy = data.aws_iam_policy_document.broker_permissions.json
}

# ---------------------------------------------------------------- target role

data "aws_iam_policy_document" "target_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "AWS"
      identifiers = concat([aws_iam_role.broker.arn], var.local_operator_arns)
    }
    dynamic "condition" {
      for_each = var.enforce_session_name ? [1] : []
      content {
        test     = "StringLike"
        variable = "sts:RoleSessionName"
        values   = ["ec-*"]
      }
    }
  }
}

resource "aws_iam_role" "target" {
  name                 = "ec-target"
  assume_role_policy   = data.aws_iam_policy_document.target_trust.json
  max_session_duration = 3600
}

data "aws_iam_policy_document" "target_ceiling" {
  statement {
    sid       = "CatalogCeiling"
    actions   = local.catalog_actions
    resources = ["*"]
  }
  # Reads let Terraform refresh resources. Session policies grant the same list.
  statement {
    sid       = "ReadOnly"
    actions   = local.read_only_actions
    resources = ["*"]
  }
  statement {
    sid       = "TerraformState"
    actions   = ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"]
    resources = [local.state_objects_arn]
  }
  statement {
    sid           = "NoObjectReads"
    effect        = "Deny"
    actions       = ["s3:GetObject*"]
    not_resources = [local.state_objects_arn]
  }
  # Tagging a resource as part of creating it (the zylorx-change tag on a new security group).
  statement {
    sid       = "TagOnCreate"
    actions   = ["ec2:CreateTags"]
    resources = ["*"]
    condition {
      test     = "StringEquals"
      variable = "ec2:CreateAction"
      values   = ["CreateSecurityGroup"]
    }
  }
  # RunInstances also needs these supporting actions; the broker adds the matching resources to the session policy.
  statement {
    sid       = "IamPassRoleForInstances"
    actions   = ["iam:PassRole"]
    resources = ["*"]
    condition {
      test     = "StringEquals"
      variable = "iam:PassedToService"
      values   = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role_policy" "target" {
  name   = "catalog-ceiling"
  role   = aws_iam_role.target.id
  policy = data.aws_iam_policy_document.target_ceiling.json
}

# ---------------------------------------------------------------- plan role (GitHub OIDC, main branch only)

data "aws_iam_policy_document" "plan_trust" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [local.oidc_provider_arn]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = ["${local.oidc_subject}:ref:refs/heads/main"]
    }
  }
}

resource "aws_iam_role" "plan" {
  name                 = "zylorx-plan"
  assume_role_policy   = data.aws_iam_policy_document.plan_trust.json
  max_session_duration = 3600
}

# Planning only reads, plus the state lock file it writes while planning.
data "aws_iam_policy_document" "plan_permissions" {
  statement {
    sid       = "ReadOnly"
    actions   = local.read_only_actions
    resources = ["*"]
  }
  statement {
    sid       = "TerraformState"
    actions   = ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"]
    resources = [local.state_objects_arn]
  }
  statement {
    sid           = "NoObjectReads"
    effect        = "Deny"
    actions       = ["s3:GetObject*"]
    not_resources = [local.state_objects_arn]
  }
}

resource "aws_iam_role_policy" "plan" {
  name   = "plan"
  role   = aws_iam_role.plan.id
  policy = data.aws_iam_policy_document.plan_permissions.json
}

# ---------------------------------------------------------------- Terraform state for infra/app

resource "aws_s3_bucket" "state" {
  # force_destroy lets `terraform destroy` remove the bucket with its state versions in it.
  # This is an experiment account; set it to false for anything you care about.
  bucket        = local.state_bucket
  force_destroy = true
}

resource "aws_s3_bucket_versioning" "state" {
  bucket = aws_s3_bucket.state.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_public_access_block" "state" {
  bucket                  = aws_s3_bucket.state.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

data "aws_iam_policy_document" "state_bucket" {
  statement {
    sid       = "TlsOnly"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.state.arn, "${aws_s3_bucket.state.arn}/*"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_s3_bucket_policy" "state" {
  bucket     = aws_s3_bucket.state.id
  policy     = data.aws_iam_policy_document.state_bucket.json
  depends_on = [aws_s3_bucket_public_access_block.state]
}

# ---------------------------------------------------------------- optional long-term trail

resource "aws_s3_bucket" "trail" {
  count         = var.create_trail ? 1 : 0
  bucket        = "zylorx-trail-${local.account_id}-${var.region}"
  force_destroy = false
}

resource "aws_s3_bucket_public_access_block" "trail" {
  count                   = var.create_trail ? 1 : 0
  bucket                  = aws_s3_bucket.trail[0].id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

data "aws_iam_policy_document" "trail_bucket" {
  count = var.create_trail ? 1 : 0
  statement {
    sid       = "AclCheck"
    actions   = ["s3:GetBucketAcl"]
    resources = [aws_s3_bucket.trail[0].arn]
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
  }
  statement {
    sid       = "Write"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.trail[0].arn}/AWSLogs/${local.account_id}/*"]
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "s3:x-amz-acl"
      values   = ["bucket-owner-full-control"]
    }
  }
}

resource "aws_s3_bucket_policy" "trail" {
  count  = var.create_trail ? 1 : 0
  bucket = aws_s3_bucket.trail[0].id
  policy = data.aws_iam_policy_document.trail_bucket[0].json
}

resource "aws_cloudtrail" "main" {
  count                         = var.create_trail ? 1 : 0
  name                          = "zylorx"
  s3_bucket_name                = aws_s3_bucket.trail[0].id
  is_multi_region_trail         = true
  include_global_service_events = true
  enable_log_file_validation    = true
  depends_on                    = [aws_s3_bucket_policy.trail]
}

output "broker_role_arn" {
  value = aws_iam_role.broker.arn
}

output "target_role_arn" {
  value = aws_iam_role.target.arn
}

output "plan_role_arn" {
  value = aws_iam_role.plan.arn
}

output "state_bucket" {
  value = aws_s3_bucket.state.id
}

output "state_object_arn" {
  description = "Pass to `zylorx issue --state-object` so scoped sessions can use infra/app's state."
  value       = local.state_objects_arn
}
