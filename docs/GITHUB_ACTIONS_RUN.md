# Running Zylor-X through GitHub Actions

This is the full loop with a human approval gate:

```
contract-plan (GitHub)  ->  you review + sign contract.json (laptop)  ->  PR to main
        ->  contract-apply (GitHub, waits for your approval in the `production` environment)
        ->  scoped STS session runs `terraform apply`  ->  CloudTrail  ->  reconcile  ->  signed evidence
```

The change being applied is `infra/app`: one S3 bucket plus its public access block. Both are
cataloged actions, so the contract lists exact ARNs. Everything here is free or fractions of a cent.

Values below are for the Zylor-X account (`667961682170`, `ap-south-1`); replace them for another account.

## 1. Create the AWS side (laptop, once)

```bash
aws login --profile zylorx-login
export AWS_PROFILE=zylorx
cd infra/terraform
terraform plan -out=tfplan -var region=ap-south-1 -var github_repo=Darshanit/Zylor-X \
  -var github_owner_id=157400637 -var github_repo_id=1449399318
terraform apply tfplan
terraform output
```

GitHub's OIDC token names the repo with immutable numeric ids (`repo:Darshanit@157400637/Zylor-X@1449399318:...`),
so the role trust policies must use the same form. For another repo: the repo id is `gh api repos/ORG/REPO --jq .id`
and the owner id is `gh api users/OWNER --jq .id`. If a workflow fails with "Not authorized to perform
sts:AssumeRoleWithWebIdentity", look up the subject GitHub actually sent:

```bash
aws cloudtrail lookup-events --region ap-south-1 \
  --lookup-attributes AttributeKey=EventName,AttributeValue=AssumeRoleWithWebIdentity \
  --max-results 1 --query 'Events[].CloudTrailEvent' --output text | jq -r .userIdentity.userName
```

This creates 11 resources: the GitHub OIDC provider, the `zylorx-plan`, `zylorx-broker` and `ec-target`
roles with their policies, and the Terraform state bucket (versioned, private, TLS-only).
`local_operator_arns` is not needed here: GitHub, not your laptop, acts as the broker.

## 2. Keys (laptop, once)

Keep keys **outside the repo**. `*.key.json` is git-ignored as a safety net.

```bash
cd ~/Projects/Zylor-X && npm run build
mkdir -p ~/zylorx-keys && chmod 700 ~/zylorx-keys
node dist/cli.js keygen --out ~/zylorx-keys/approver.key.json   # you sign contracts with this
node dist/cli.js keygen --out ~/zylorx-keys/evidence.key.json   # GitHub signs the evidence log with this
node dist/cli.js trust-init --add approver=$HOME/zylorx-keys/approver.key.json --out trust.json
```

`trust.json` holds public keys only. Commit it through a PR (main is protected).

## 3. GitHub settings (once)

**Settings → Secrets and variables → Actions → Variables → New repository variable:**

| Name | Value |
|---|---|
| `AWS_REGION` | `ap-south-1` |
| `AWS_ACCOUNT_ID` | `667961682170` |
| `PLAN_ROLE_ARN` | `terraform output plan_role_arn` |
| `BROKER_ROLE_ARN` | `terraform output broker_role_arn` |
| `TARGET_ROLE_ARN` | `terraform output target_role_arn` |
| `TF_STATE_BUCKET` | `terraform output state_bucket` |

**Settings → Environments → New environment → `production`:**
- Required reviewers: yourself. Leave "Prevent self-review" off, since you are the only reviewer.
- Deployment branches and tags: Selected branches → `main`.
- Environment secret `EVIDENCE_KEY_JSON`: the full contents of `~/zylorx-keys/evidence.key.json`.

## 4. Run it

1. **Actions → contract-plan → Run workflow.** The run summary shows the draft contract and the run id.
   Expect two effects: `s3:CreateBucket` and `s3:PutBucketPublicAccessBlock` on
   `arn:aws:s3:::zylorx-demo-667961682170-ap-south-1`. The contract expires 4 hours after the plan.
2. **Review and sign** (laptop):
   ```bash
   RUN_ID=<plan run id>
   gh run download "$RUN_ID" -n tfplan -D /tmp/zx-plan      # or download the artifact in the browser
   jq . /tmp/zx-plan/contract.json                          # read it: is this what you want to happen?
   ID=$(jq -r .id /tmp/zx-plan/contract.json)
   git checkout main && git pull && git checkout -b "approve-$ID"
   mkdir -p contracts
   node dist/cli.js sign --in /tmp/zx-plan/contract.json --key ~/zylorx-keys/approver.key.json \
     --role approver --out "contracts/$ID.signed.json"
   node dist/cli.js verify --in "contracts/$ID.signed.json" --trust trust.json
   git add "contracts/$ID.signed.json" && git commit -m "Approve contract $ID" && git push -u origin "approve-$ID"
   ```
   Open the PR and merge it.
3. **Actions → contract-apply → Run workflow** with `signed_contract` = `contracts/<id>.signed.json`
   and `plan_run_id` = the plan run id. Approve the deployment when GitHub asks.
4. The job applies with the scoped session (the log prints an `assumed-role/ec-target/ec-...` ARN),
   then polls CloudTrail for up to 20 minutes. Expected result: `CLEAN: 2 matched, 0 unattested,
   0 attempted-denied, 0 orphaned`. The `evidence` artifact holds `evidence.jsonl` and `reconcile-report.json`.

## 5. Tear down the demo bucket through a contract

Deleting is a change too, so it can go through the same loop:

1. **Actions → contract-plan → Run workflow** with **destroy** ticked and an intent such as
   `remove the zylorx demo bucket`. Expect two effects on the demo bucket: `s3:PutBucketPublicAccessBlock`
   (AWS uses this permission to remove the block) and `s3:DeleteBucket` (risk: critical).
2. Review, sign and merge exactly as in section 4, then run **contract-apply** with the new contract and run id.
3. Expected result: `CLEAN: 2 matched`. CloudTrail records the two calls as `DeleteBucketPublicAccessBlock`
   and `DeleteBucket`.

## 6. Clean up (laptop)

If the demo bucket still exists, remove it first (its state lives in the state bucket), then the AWS side:

```bash
export AWS_PROFILE=zylorx
cd infra/app
terraform init -backend-config="bucket=zylorx-tfstate-667961682170-ap-south-1" -backend-config="region=ap-south-1"
terraform destroy -var region=ap-south-1
cd ../terraform
terraform destroy -var region=ap-south-1 -var github_repo=Darshanit/Zylor-X \
  -var github_owner_id=157400637 -var github_repo_id=1449399318
```

These deletes run as `darshan-admin`, not through `ec-target`, so they never show up as findings.

## Why scoped sessions can read

Terraform refreshes what it creates, and reads and writes its state file. The broker therefore adds
two statements to every session policy besides the contract's effects: read-only `Get*`/`List*`/`Describe*`
on the cataloged services, and object access to the state prefix passed with `--state-object`. A final
Deny blocks every other S3 object read, so a session can inspect bucket settings but not bucket contents.
Reads change nothing and the reconciler ignores them; state object calls are S3 data events, which never
reach the reconciler's management-event feed.
