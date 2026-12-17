# Quick start (about 30 minutes)

You will approve one change (a private S3 bucket), apply it with credentials that can do only that,
try one thing the approval does not cover, and see Zylor-X report it from CloudTrail.

Everything runs from your laptop against an AWS account you can throw away. No GitHub setup is
needed; the full GitHub Actions flow is in [GITHUB_ACTIONS_RUN.md](GITHUB_ACTIONS_RUN.md).

**You need:** Node 20+, Terraform 1.5+, the AWS CLI logged in as an admin user of a throwaway account,
and `jq`. Costs: nothing measurable (one empty bucket for a few minutes).

> Zylor-X is a 0.x preview and has not had an independent security review yet. Do not rely on it for
> production changes.

## 1. Install and make an approver key (2 min)

```bash
npm install -g zylor-x
mkdir zylorx-quickstart && cd zylorx-quickstart
zylorx keygen --out approver.key.json            # keep this private; it is your approval
zylorx trust-init --add approver=approver.key.json --out trust.json   # public keys only
```

## 2. Create the role changes run as (3 min)

Zylor-X never gives anyone this role directly. It gives out sessions of it, each limited to one
approved change. Create it with a ceiling (the most any change could ever do: here, S3 buckets):

```bash
ME=$(aws sts get-caller-identity --query Arn --output text)
ACCOUNT=$(aws sts get-caller-identity --query Account --output text)
REGION=${AWS_REGION:-$(aws configure get region)}   # or set it: REGION=us-east-1

aws iam create-role --role-name ec-target --assume-role-policy-document "$(jq -n --arg me "$ME" '{
  Version: "2012-10-17",
  Statement: [{ Effect: "Allow", Principal: { AWS: $me }, Action: "sts:AssumeRole",
                Condition: { StringLike: { "sts:RoleSessionName": "ec-*" } } }] }')"

aws iam put-role-policy --role-name ec-target --policy-name ceiling --policy-document '{
  "Version": "2012-10-17",
  "Statement": [{ "Effect": "Allow", "Resource": "*",
    "Action": ["s3:CreateBucket", "s3:DeleteBucket", "s3:PutBucketPublicAccessBlock", "s3:Get*", "s3:List*"] }] }'
sleep 15   # new roles take a few seconds to work everywhere
```

## 3. Plan the change (3 min)

```bash
cat > main.tf <<'EOF'
provider "aws" {}
data "aws_caller_identity" "me" {}

resource "aws_s3_bucket" "demo" {
  bucket = "zylorx-quickstart-${data.aws_caller_identity.me.account_id}"
}

resource "aws_s3_bucket_public_access_block" "demo" {
  bucket                  = aws_s3_bucket.demo.bucket # .bucket is known at plan time; .id is not
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
EOF
terraform init -input=false
terraform plan -out=tfplan -input=false
terraform show -json tfplan > plan.json
```

## 4. Turn the plan into a contract, and approve it (2 min)

```bash
zylorx plan --plan plan.json --account "$ACCOUNT" --region "$REGION" \
  --role "arn:aws:iam::$ACCOUNT:role/ec-target" --requester "$USER" \
  --intent "quick-start: one private bucket" --tfplan tfplan --out contract.json
jq '.effects' contract.json       # read what you are approving: 2 effects on 1 bucket
zylorx sign --in contract.json --key approver.key.json --role approver --out signed.json
zylorx verify --in signed.json --trust trust.json
```

The contract lists exactly two API calls on one bucket, and pins the public access block settings
with a hash. If someone edits it after you sign, `verify` fails.

## 5. Apply it with credentials limited to the contract (3 min)

```bash
(
  eval "$(zylorx issue --in signed.json --trust trust.json --usable-minutes 5 --format env)"
  aws sts get-caller-identity --query Arn --output text   # .../ec-target/ec-<contract hash>
  terraform apply -input=false tfplan

  echo "-- now try something the contract does not cover:"
  aws s3api create-bucket --bucket "zylorx-quickstart-$ACCOUNT-extra" --region "$REGION" \
    $( [ "$REGION" = us-east-1 ] || echo --create-bucket-configuration LocationConstraint=$REGION )
)
```

**Expected:** the apply succeeds; the extra bucket fails with `AccessDenied`. The credentials could
do the two approved calls and nothing else, and stop working 5 minutes after they were issued.

## 6. Check what really happened (5-15 min, mostly waiting)

<!-- verified end to end on real AWS (ap-south-1) on 2026-12-17: 2 matched, 1 attempted-denied -->

CloudTrail takes a few minutes to show events. Run this until the approved effects appear:

```bash
zylorx reconcile --in signed.json --trust trust.json --live --out report.json
```

While CloudTrail has not caught up you see `NO ACTIVITY FOUND` (not a clean result; try again in a few
minutes). Then:

```
VIOLATIONS: 2 matched, 0 unattested, 1 attempted-denied, 0 orphaned
 [medium] attempted-denied: AWS denied CreateBucket (AccessDenied) made under this contract's credentials
```

The two approved calls matched the contract; the extra bucket was blocked by AWS **and** reported.
Run step 5 without the extra bucket and the result is `CLEAN`.

## 7. Clean up (2 min)

```bash
terraform destroy -input=false -auto-approve     # as your admin user, not the contract
aws iam delete-role-policy --role-name ec-target --policy-name ceiling
aws iam delete-role --role-name ec-target
```

## Where next

- **Make it a team process:** [GITHUB_ACTIONS_RUN.md](GITHUB_ACTIONS_RUN.md) runs the same flow in
  GitHub Actions: a reviewed PR approves the contract, a protected environment gates the apply, and a
  separate audit job signs evidence into a tamper-evident archive.
- **What it can and cannot catch:** the README's "Known limits".
- **Try to break it:** [SECURITY_REVIEW.md](SECURITY_REVIEW.md) and [PENTEST_GUIDE.md](PENTEST_GUIDE.md).
