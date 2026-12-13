# Running Zylor-X through GitHub Actions

This is the full loop with a human approval gate:

```
contract-plan (GitHub)  ->  you review + sign contract.json (laptop)  ->  PR to main
        ->  contract-apply (GitHub, waits for your approval in the `production` environment)
        ->  scoped STS session runs `terraform apply`  ->  CloudTrail  ->  reconcile  ->  signed evidence
```

The change being applied is `infra/app`: an S3 bucket with its public access block, an IAM role
(`zylorx-demo-<region>`) with one inline policy, and a security group (`zylorx-demo`, default VPC)
with one ingress rule (HTTPS from 10.0.0.0/8, attached to nothing). All of them are cataloged actions,
so the contract lists exact ARNs, pins the exact trust, permissions and ingress-rule contents (see
"Policy documents" below), and limits the new security group's calls to the group this change creates
(see "New resources" below). The default VPC must exist in the region (it does in new accounts). Everything here is free or fractions of a cent.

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

This creates 18 resources: the GitHub OIDC provider, the `zylorx-plan`, `zylorx-broker`,
`zylorx-auditor` and `ec-target` roles with their policies, the Terraform state bucket (versioned, private, TLS-only), and the long-term
evidence store: the `zylorx-evidence-<account>-<region>` bucket (S3 Object Lock, create-only, TLS-only)
and a multi-region CloudTrail trail delivering into it (see "Long-term evidence" below). Pass
`-var create_trail=false` if the account already has a trail, or `-var create_evidence_archive=false`
to skip both.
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
| `AUDITOR_ROLE_ARN` | `terraform output auditor_role_arn` |
| `TARGET_ROLE_ARN` | `terraform output target_role_arn` |
| `TF_STATE_BUCKET` | `terraform output state_bucket` |
| `EVIDENCE_BUCKET` | `terraform output evidence_bucket` (optional: without it, evidence lives only in the run artifact) |
| `EVIDENCE_ANCHOR` | `rekor` (optional: also record each new chain head in Sigstore's public Rekor log) |

**Settings → Environments → New environment → `production`** (the `apply` job: broker, Terraform):
- Required reviewers: yourself. Leave "Prevent self-review" off, since you are the only reviewer.
- Deployment branches and tags: Selected branches → `main`.
- No secrets. (Delete `EVIDENCE_KEY_JSON` here if an older setup put it here.)

**Settings → Environments → New environment → `evidence`** (the `audit` job: CloudTrail, evidence):
- No required reviewers (it runs after the approved apply, without a second prompt).
- Deployment branches and tags: Selected branches → `main`. This matters: the evidence key and the
  auditor role must only be reachable from workflows on `main`.
- Environment secret `EVIDENCE_KEY_JSON`: the full contents of `~/zylorx-keys/evidence.key.json`.

Why two environments: code that runs during `terraform apply` (a provider, a module, a provisioner)
runs in the `apply` job and can reach whatever that job can. Keeping the evidence key and the
auditor role in a separate job on a fresh runner means such code cannot forge evidence, skip the
reconcile, or read CloudTrail; anything it does with the broker is reported as `orphaned`.

## 4. Run it

1. **Actions → contract-plan → Run workflow** (or `gh workflow run contract-plan.yml -f intent="..."`).
   The run summary shows the draft contract and the run id. Expect eight effects:
   - `s3:CreateBucket` and `s3:PutBucketPublicAccessBlock` on `arn:aws:s3:::zylorx-demo-667961682170-ap-south-1`
     (the block's four settings are pinned with a `documentSha256`)
   - `iam:CreateRole` and `iam:PutRolePolicy` on `arn:aws:iam::667961682170:role/zylorx-demo-ap-south-1`,
     each with a `documentSha256`
   - `ec2:CreateSecurityGroup`, two `ec2:RevokeSecurityGroupEgress` (Terraform removes AWS's default
     allow-all egress once for IPv4 `0.0.0.0/0` and once for IPv6 `::/0`, even when there is no IPv6 rule;
     each is pinned to its exact rule) and `ec2:AuthorizeSecurityGroupIngress` (with a `documentSha256`
     for the rule), all on `security-group/*` with `newResourcesOnly: true`

   The contract expires 4 hours after the plan.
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
   and `plan_run_id` = the plan run id. Approve the deployment when GitHub asks. Before anything
   touches AWS, the job checks that the plan run is a successful, manually started `contract-plan`
   run on `main`, that the signed contract is a committed `contracts/<id>.signed.json`, and that
   `plan.json`, the binary `tfplan` and the provider lock file all match the hashes in the signed
   contract (and its commit matches the plan run). The artifact is unpacked into its own directory,
   so it can never replace `trust.json`, the built CLI or the contract. Contracts planned before
   this check existed have no `tfplanSha256` and are refused: plan again.
4. The `apply` job applies with the scoped session (the log prints an `assumed-role/ec-target/ec-...`
   ARN) and hands only an issuance record (no secrets) to the `audit` job. The scoped credentials stop
   working 5 minutes after they are issued (STS cannot issue them for less than 15 minutes, so the
   session policy denies everything after that deadline). The `audit` job waits until then plus
   5 minutes for CloudTrail, and until every approved effect is visible, then reconciles: about
   10 minutes in all. You only need to approve the `apply` job; the audit finishes on its own.
   If a large apply needs longer than 5 minutes, set the repo variable `APPLY_MINUTES` (up to 15),
   otherwise it is cut off halfway. Expected result: `CLEAN: 8 matched, 0 unattested,
   0 attempted-denied, 0 orphaned`. IAM events are read from us-east-1, where CloudTrail records them. The `evidence` artifact holds `evidence.jsonl` and `reconcile-report.json`. With
   `EVIDENCE_BUCKET` set, the run summary also shows the new chain head and the archived segment.

## 5. Tear down infra/app through a contract

Deleting is a change too, so it can go through the same loop:

1. Start the plan with **destroy** ticked and a teardown intent (the plan refuses an intent that says "create"):
   `gh workflow run contract-plan.yml -R Darshanit/Zylor-X -f intent="remove the zylorx demo resources" -f destroy=true`.
   Expect six effects: `s3:PutBucketPublicAccessBlock` (AWS uses this permission to remove the block; pinned to "removed" with a `documentSha256`) and
   `s3:DeleteBucket` (critical) on the bucket, `iam:DeleteRolePolicy` and `iam:DeleteRole` on the role,
   `ec2:RevokeSecurityGroupIngress` and `ec2:DeleteSecurityGroup` on the group's exact ARN.
2. Review, sign and merge exactly as in section 4, then run **contract-apply** with the new contract and run id.
3. Expected result: `CLEAN: 6 matched`.

## Long-term evidence

The run artifact expires (90 days at most), and before this each run started its own chain. With
`EVIDENCE_BUCKET` set, every contract-apply run instead extends **one chain** kept in the evidence bucket:

```
s3://zylorx-evidence-667961682170-ap-south-1/
  chain/000000000000.jsonl          run 1's entries (seq 0..1)
  chain/000000000002.jsonl          run 2's entries, the first one committing to run 1's last hash
  anchors/000000000003.txt          optional: the statement "chain head at seq 3 is <hash>"
  anchors/000000000003.sigstore.json  ... signed by the workflow's GitHub identity, logged in Rekor
  AWSLogs/667961682170/CloudTrail/...  raw CloudTrail logs and their signed digest files
```

How each layer protects it:

| Threat | Protection |
|---|---|
| Edit or reorder an entry | Hash chain + Ed25519 signature on every entry |
| Overwrite a segment | Bucket policy refuses any `chain/` or `anchors/` write without `If-None-Match` (create-only); Object Lock keeps the original version anyway |
| Delete a segment | Object Lock retention. GOVERNANCE (default, for experiments): only principals with `s3:BypassGovernanceRetention` (admins) can. COMPLIANCE: nobody, root included, until retention ends |
| Two runs fork the chain | Workflow `concurrency`, and the archive refuses a segment that does not start at the current head |
| A change itself tampers with evidence | `ec-target` has an explicit Deny on the evidence bucket and on CloudTrail, whatever a contract says |
| Drop the newest segments (truncation) | The Rekor anchor: a public, append-only record outside AWS of the head at a given seq |
| Raw events gone after 90 days | The trail keeps CloudTrail logs in the same bucket, with log file validation |

The broker role may only list, read and create objects under `chain/` and `anchors/`; it cannot delete,
overwrite or change retention. Retention defaults to **1 day in GOVERNANCE mode** so the experiment
account can be torn down; for real evidence use
`-var evidence_retention_mode=COMPLIANCE -var evidence_retention_days=2555 -var evidence_force_destroy=false`
(7 years; this cannot be undone or shortened, and the bucket cannot be deleted until it ends).

**Re-check a change later** (every region, any age, from the trail's log files). The trail only has
events from after it started recording (a few minutes after `terraform apply` creates it) and delivers
files every few minutes; until a change's events are in S3, `reconcile` says `NO ACTIVITY FOUND`
rather than `CLEAN`:

```bash
node dist/cli.js reconcile --in contracts/<id>.signed.json --trust trust.json \
  --trail-bucket zylorx-evidence-667961682170-ap-south-1
```

**Check it from the laptop** (as `darshan-admin`):

```bash
export AWS_PROFILE=zylorx
B=zylorx-evidence-667961682170-ap-south-1
# The whole chain from genesis. Use the key whose keyId matches the EVIDENCE_KEY_JSON secret,
# or add evidence public keys to trust.json (role "evidence") and pass --trust trust.json instead.
node dist/cli.js evidence-verify --bucket "$B" --region ap-south-1 --key ~/zylorx-keys/evidence.key.json
# Against an anchored head: fails if anything after it was dropped.
node dist/cli.js evidence-verify --bucket "$B" --region ap-south-1 --key ~/zylorx-keys/evidence.key.json --head <hash>
# The anchor itself (needs cosign): proves contract-apply on main published that head at that time.
aws s3 cp "s3://$B/anchors/<seq 12 digits>.txt" head.txt
aws s3 cp "s3://$B/anchors/<seq 12 digits>.sigstore.json" head.sigstore.json
cosign verify-blob head.txt --bundle head.sigstore.json \
  --certificate-identity "https://github.com/Darshanit/Zylor-X/.github/workflows/contract-apply.yml@refs/heads/main" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
# CloudTrail's own integrity check of the raw logs.
aws cloudtrail validate-logs --region ap-south-1 \
  --trail-arn arn:aws:cloudtrail:ap-south-1:667961682170:trail/zylorx --start-time 2026-12-12T00:00:00Z
```

Rekor entries are public and permanent. The statement contains only the repo, bucket name, sequence
number and head hash, never evidence content, but leave `EVIDENCE_ANCHOR` unset if even that should
stay private.

## New resources

A security group's id only exists once it is created, so a contract for a new group can only name
`security-group/*`. On its own that would let the session change *any* group, a production one
included. Effects for resources created by the same change therefore carry `newResourcesOnly: true`:
the reconciler collects the resources the contract's own session created (here, the group id in the
`CreateSecurityGroup` response) and flags any call under such an effect that touches anything else.

That check is after the fact. The workflow also makes AWS block it up front: each plan run picks a
fresh change id (`chg-` plus 16 hex digits), passes it to Terraform as `-var change_id=…` (which tags the
group `zylorx-change=<id>`) and to `zylorx plan --change-id`, which writes it into the contract. The plan
fails if a new group in the plan does not carry that tag. The session policy then allows:

- `ec2:CreateSecurityGroup` on `security-group/*` only with `aws:RequestTag/zylorx-change` equal to the id,
  and `ec2:CreateTags` only during `CreateSecurityGroup` with the same tag;
- the rule and delete actions on `security-group/*` only with `aws:ResourceTag/zylorx-change` equal to the id.

So the session can create and change its own group and nothing else, whatever the other group is called.
The target role's ceiling (infra/terraform) allows `ec2:CreateTags` only during `CreateSecurityGroup`.

## Policy documents

For calls that carry a policy or a rule set (`iam:CreateRole`'s trust policy, `iam:PutRolePolicy`,
`s3:PutBucketPolicy`, and the ports and sources of `ec2:AuthorizeSecurityGroupIngress`),
an action and an ARN are not enough: approving "put a policy on role X" would cover any policy, including
`Action: "*"`. So the plan step hashes the exact document Terraform will send (RFC 8785 canonical JSON,
so formatting and key order don't matter) into the effect as `documentSha256`, and the reconciler flags
any such call whose document hashes differently, as `unattested`.

This check is detective, not preventive: IAM has no condition key for a policy's contents, so the session
policy cannot block a different document. The reconcile step catches it after the fact and fails the job.
To review the actual documents, read them in the plan (`jq '.resource_changes[] | select(.type|startswith("aws_iam")) | .change.after' /tmp/zx-plan/plan.json`).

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
The evidence bucket is emptied too: with the default GOVERNANCE retention, `force_destroy` deletes locked
objects using `darshan-admin`'s bypass permission. With COMPLIANCE retention, the destroy fails until
retention ends; that is the point of it. If a destroy stops at the evidence bucket, empty it by hand:

```bash
B=zylorx-evidence-667961682170-ap-south-1
aws s3api delete-objects --bucket "$B" --bypass-governance-retention --delete "$(aws s3api list-object-versions \
  --bucket "$B" --output json --query '{Objects: Versions[].{Key:Key,VersionId:VersionId}}')"
```

(Run it again if more than 1,000 versions exist, then re-run `terraform destroy`.)

## Why scoped sessions can read

Terraform refreshes what it creates, and reads and writes its state file. The broker therefore adds
two statements to every session policy besides the contract's effects: read-only `Get*`/`List*`/`Describe*`
on the cataloged services, and object access to the state prefix passed with `--state-object`. A final
Deny blocks every other S3 object read, so a session can inspect bucket settings but not bucket contents.
Reads change nothing and the reconciler ignores them; state object calls are S3 data events, which never
reach the reconciler's management-event feed.
