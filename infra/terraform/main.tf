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

variable "github_audit_environment" {
  description = "GitHub environment the audit job runs in (holds the evidence key; limit it to the main branch). The auditor role can read CloudTrail and append evidence, nothing else."
  type        = string
  default     = "evidence"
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

variable "create_evidence_archive" {
  description = "Create the evidence bucket (S3 Object Lock) where contract-apply archives the evidence chain, and let the broker write to it."
  type        = bool
  default     = true
}

variable "evidence_retention_mode" {
  description = "Object Lock mode for archived evidence. GOVERNANCE: principals with s3:BypassGovernanceRetention (admins) can still delete, so experiments can be torn down. COMPLIANCE: nobody, root included, can delete or shorten retention until it expires. Use COMPLIANCE for real evidence."
  type        = string
  default     = "GOVERNANCE"
  validation {
    condition     = contains(["GOVERNANCE", "COMPLIANCE"], var.evidence_retention_mode)
    error_message = "evidence_retention_mode must be GOVERNANCE or COMPLIANCE."
  }
}

variable "evidence_retention_days" {
  description = "Default Object Lock retention for every object in the evidence bucket (chain segments, anchors, CloudTrail logs). 1 day suits experiments; real audit evidence usually needs years (e.g. 2555 = 7 years)."
  type        = number
  default     = 1
}

variable "evidence_force_destroy" {
  description = "Let `terraform destroy` empty the evidence bucket (bypassing GOVERNANCE retention, which needs an admin). Ignored by COMPLIANCE-locked objects. Set false for anything you care about."
  type        = bool
  default     = true
}

variable "create_trail" {
  description = "Create a multi-region CloudTrail trail (management events, log file validation) delivering into the evidence bucket, so raw events outlive LookupEvents' 90 days. Needs create_evidence_archive."
  type        = bool
  default     = true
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

  evidence_bucket     = "zylorx-evidence-${local.account_id}-${var.region}"
  evidence_bucket_arn = "arn:aws:s3:::${local.evidence_bucket}"
  trail_name          = "zylorx"
  trail_arn           = "arn:aws:cloudtrail:${var.region}:${local.account_id}:trail/${local.trail_name}"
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

# The broker only turns approved contracts into scoped sessions. Reading CloudTrail and writing
# evidence belong to the auditor, in a separate job, so code that runs during `terraform apply`
# (which can reach the broker's OIDC token) can neither skip the audit nor forge evidence.
data "aws_iam_policy_document" "broker_permissions" {
  statement {
    sid       = "AssumeTargetOnly"
    actions   = ["sts:AssumeRole"]
    resources = [aws_iam_role.target.arn]
  }
}

resource "aws_iam_role_policy" "broker" {
  name   = "broker"
  role   = aws_iam_role.broker.id
  policy = data.aws_iam_policy_document.broker_permissions.json
}

# ---------------------------------------------------------------- auditor (GitHub OIDC, audit job)

data "aws_iam_policy_document" "auditor_trust" {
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
      values   = ["${local.oidc_subject}:environment:${var.github_audit_environment}"]
    }
  }
}

resource "aws_iam_role" "auditor" {
  name                 = "zylorx-auditor"
  assume_role_policy   = data.aws_iam_policy_document.auditor_trust.json
  max_session_duration = 3600
}

data "aws_iam_policy_document" "auditor_permissions" {
  statement {
    sid       = "ReconcileFromCloudTrail"
    actions   = ["cloudtrail:LookupEvents"]
    resources = ["*"]
  }
  # Evidence archive: find the chain head, read segments, add new segments and anchors.
  # No delete, overwrite (the bucket policy demands If-None-Match) or retention changes.
  dynamic "statement" {
    for_each = var.create_evidence_archive ? [1] : []
    content {
      sid       = "EvidenceList"
      actions   = ["s3:ListBucket"]
      resources = [local.evidence_bucket_arn]
      condition {
        test     = "StringLike"
        variable = "s3:prefix"
        values   = ["chain/*", "anchors/*"]
      }
    }
  }
  dynamic "statement" {
    for_each = var.create_evidence_archive ? [1] : []
    content {
      sid     = "EvidenceReadAppend"
      actions = ["s3:GetObject", "s3:PutObject"]
      # only names the archive itself uses (12-digit sequence numbers), not arbitrary keys
      resources = [
        "${local.evidence_bucket_arn}/chain/????????????.jsonl",
        "${local.evidence_bucket_arn}/anchors/????????????.txt",
        "${local.evidence_bucket_arn}/anchors/????????????.sigstore.json",
      ]
    }
  }
  # The trail's log files (every region, any age), read-only, for `reconcile --trail-bucket`.
  dynamic "statement" {
    for_each = var.create_evidence_archive && var.create_trail ? [1] : []
    content {
      sid       = "TrailList"
      actions   = ["s3:ListBucket"]
      resources = [local.evidence_bucket_arn]
      condition {
        test     = "StringLike"
        variable = "s3:prefix"
        values   = ["AWSLogs/${local.account_id}/CloudTrail/*"]
      }
    }
  }
  dynamic "statement" {
    for_each = var.create_evidence_archive && var.create_trail ? [1] : []
    content {
      sid       = "TrailRead"
      actions   = ["s3:GetObject"]
      resources = ["${local.evidence_bucket_arn}/AWSLogs/${local.account_id}/CloudTrail/*"]
    }
  }
}

resource "aws_iam_role_policy" "auditor" {
  name   = "auditor"
  role   = aws_iam_role.auditor.id
  policy = data.aws_iam_policy_document.auditor_permissions.json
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
    actions       = ["s3:GetObject*", "s3:GetDataAccess"] # GetDataAccess vends S3 Access Grants credentials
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
  # A session can never change Zylor-X's own roles or the GitHub OIDC provider, whatever its
  # effects say, so even a session issued without a session policy cannot widen its own role.
  statement {
    sid     = "NoSelfChanges"
    effect  = "Deny"
    actions = ["iam:*"]
    resources = [
      "arn:aws:iam::${local.account_id}:role/ec-target",
      "arn:aws:iam::${local.account_id}:role/zylorx-broker",
      "arn:aws:iam::${local.account_id}:role/zylorx-plan",
      "arn:aws:iam::${local.account_id}:role/zylorx-auditor",
      "arn:aws:iam::${local.account_id}:oidc-provider/*",
    ]
  }
  # Every ec-target session, including one taken without the broker (and so without a session
  # policy), is limited to the regions the reconciler reads. Otherwise a bypass in another region
  # would be neither prevented nor reported (found in the 2026-12-13 guided pentest, step C2).
  statement {
    sid       = "OnlyAuditedRegions"
    effect    = "Deny"
    actions   = ["*"]
    resources = ["*"]
    condition {
      test     = "StringNotEquals"
      variable = "aws:RequestedRegion"
      values   = distinct([var.region, "us-east-1"])
    }
  }
  # A contract can never touch the evidence archive, whatever its effects say.
  dynamic "statement" {
    for_each = var.create_evidence_archive ? [1] : []
    content {
      sid       = "NoEvidenceAccess"
      effect    = "Deny"
      actions   = ["s3:*"]
      resources = [local.evidence_bucket_arn, "${local.evidence_bucket_arn}/*"]
    }
  }
  dynamic "statement" {
    for_each = var.create_evidence_archive && var.create_trail ? [1] : []
    content {
      sid       = "NoTrailChanges"
      effect    = "Deny"
      actions   = ["cloudtrail:*"]
      resources = ["*"]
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
    actions       = ["s3:GetObject*", "s3:GetDataAccess"] # GetDataAccess vends S3 Access Grants credentials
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

# ---------------------------------------------------------------- long-term evidence (Object Lock)

resource "aws_s3_bucket" "evidence" {
  count               = var.create_evidence_archive ? 1 : 0
  bucket              = local.evidence_bucket
  object_lock_enabled = true # also turns on versioning; cannot be turned off later
  force_destroy       = var.evidence_force_destroy
}

resource "aws_s3_bucket_object_lock_configuration" "evidence" {
  count  = var.create_evidence_archive ? 1 : 0
  bucket = aws_s3_bucket.evidence[0].id
  rule {
    default_retention {
      mode = var.evidence_retention_mode
      days = var.evidence_retention_days
    }
  }
}

resource "aws_s3_bucket_public_access_block" "evidence" {
  count                   = var.create_evidence_archive ? 1 : 0
  bucket                  = aws_s3_bucket.evidence[0].id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

data "aws_iam_policy_document" "evidence_bucket" {
  count = var.create_evidence_archive ? 1 : 0
  statement {
    sid       = "TlsOnly"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [local.evidence_bucket_arn, "${local.evidence_bucket_arn}/*"]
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
  # Chain segments and anchors are create-only: a write without If-None-Match (an overwrite that
  # would add a newer version over a segment) is refused for everyone. selftest/ is where the live
  # test (experiments/live-aws/archive-negative.ts) proves this.
  statement {
    sid     = "CreateOnly"
    effect  = "Deny"
    actions = ["s3:PutObject"]
    resources = [
      "${local.evidence_bucket_arn}/chain/*",
      "${local.evidence_bucket_arn}/anchors/*",
      "${local.evidence_bucket_arn}/selftest/*",
    ]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    condition {
      test     = "Null"
      variable = "s3:if-none-match"
      values   = ["true"]
    }
  }
  dynamic "statement" {
    for_each = var.create_trail ? [1] : []
    content {
      sid       = "CloudTrailAclCheck"
      actions   = ["s3:GetBucketAcl"]
      resources = [local.evidence_bucket_arn]
      principals {
        type        = "Service"
        identifiers = ["cloudtrail.amazonaws.com"]
      }
      condition {
        test     = "StringEquals"
        variable = "aws:SourceArn"
        values   = [local.trail_arn]
      }
    }
  }
  dynamic "statement" {
    for_each = var.create_trail ? [1] : []
    content {
      sid       = "CloudTrailWrite"
      actions   = ["s3:PutObject"]
      resources = ["${local.evidence_bucket_arn}/AWSLogs/${local.account_id}/*"]
      principals {
        type        = "Service"
        identifiers = ["cloudtrail.amazonaws.com"]
      }
      condition {
        test     = "StringEquals"
        variable = "s3:x-amz-acl"
        values   = ["bucket-owner-full-control"]
      }
      condition {
        test     = "StringEquals"
        variable = "aws:SourceArn"
        values   = [local.trail_arn]
      }
    }
  }
}

resource "aws_s3_bucket_policy" "evidence" {
  count      = var.create_evidence_archive ? 1 : 0
  bucket     = aws_s3_bucket.evidence[0].id
  policy     = data.aws_iam_policy_document.evidence_bucket[0].json
  depends_on = [aws_s3_bucket_public_access_block.evidence]
}

resource "aws_cloudtrail" "main" {
  count                         = var.create_evidence_archive && var.create_trail ? 1 : 0
  name                          = local.trail_name
  s3_bucket_name                = aws_s3_bucket.evidence[0].id
  is_multi_region_trail         = true
  include_global_service_events = true
  enable_log_file_validation    = true
  depends_on                    = [aws_s3_bucket_policy.evidence, aws_s3_bucket_object_lock_configuration.evidence]
}

output "broker_role_arn" {
  value = aws_iam_role.broker.arn
}

output "target_role_arn" {
  value = aws_iam_role.target.arn
}

output "auditor_role_arn" {
  description = "Set as the repo variable AUDITOR_ROLE_ARN (used by contract-apply's audit job)."
  value       = aws_iam_role.auditor.arn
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

output "evidence_bucket" {
  description = "Set as the repo variable EVIDENCE_BUCKET so contract-apply archives evidence here."
  value       = var.create_evidence_archive ? aws_s3_bucket.evidence[0].id : null
}
