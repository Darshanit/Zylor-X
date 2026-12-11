# Zylor-X

Security platform for production cloud changes. Developers, CI/CD pipelines and AI coding agents change
production with valid credentials, so every single call looks legitimate. Existing tools check *who* is
calling or whether a *plan* is compliant. This checks whether **what actually happened matches what was approved**.

```
 terraform plan ─► draft contract ─► requester signs ─► human approver signs
                                                              │
                                  broker verifies, then STS AssumeRole with a session
                                  policy = exactly the contract's effects, 15 min, ec-<hash> session name
                                                              │
                                                  apply runs with those credentials
                                                              │
        CloudTrail ─► reconciler ─► clean | unattested | attempted-denied | orphaned
                                                              │
                                        signed, hash-chained evidence log
```

## What is in the box

| Piece | File | Notes |
|---|---|---|
| RFC 8785 canonicalization | `src/canonical.ts` | Used for every hash and signature |
| Ed25519 signing | `src/crypto.ts` | Node `crypto`, domain-separated per purpose |
| Contract format, sign, verify | `src/contract.ts` | Separation of duties, 24h max lifetime, rejects over-broad or uncatalogued effects |
| 20-API CloudTrail catalog | `src/catalog.ts` | IAM action ↔ CloudTrail event ↔ resource ARN extraction |
| Broker | `src/broker.ts` | Verifies, builds the session policy, calls STS (injectable for tests) |
| Terraform plan generator | `src/terraform.ts` | `terraform show -json` → draft contract; reports what it cannot cover |
| Reconciler | `src/reconciler.ts` | Classifies CloudTrail events against the contract |
| Evidence log | `src/evidence.ts` | Signed, hash-chained JSONL; detects edit, delete, reorder, truncate |
| CLI | `src/cli.ts` | `keygen trust-init plan sign verify issue reconcile evidence-verify` |
| AWS adapters | `src/aws.ts` | STS AssumeRole, CloudTrail LookupEvents |
| Terraform for the AWS side | `infra/terraform` | Broker role (GitHub OIDC), target role, optional trail |
| GitHub Actions | `.github/workflows` | CI, plan-and-draft, approved apply-and-reconcile |
| Live AWS experiment | `experiments/live-aws/run.ts` | Real STS + S3 + CloudTrail, classifies 4 scenarios |

The 20 cataloged APIs: `s3:{CreateBucket,DeleteBucket,PutBucketPolicy,PutBucketPublicAccessBlock}`,
`ec2:{RunInstances,TerminateInstances,CreateSecurityGroup,AuthorizeSecurityGroupIngress,RevokeSecurityGroupIngress,RevokeSecurityGroupEgress,DeleteSecurityGroup}`,
`iam:{CreateRole,AttachRolePolicy,PutRolePolicy,DeleteRolePolicy,DeleteRole}`, `lambda:UpdateFunctionCode`, `rds:DeleteDBInstance`,
`kms:ScheduleKeyDeletion`, `dynamodb:DeleteTable`. `s3:PutBucketPublicAccessBlock` also covers removing the block
(CloudTrail `DeleteBucketPublicAccessBlock`), because AWS authorizes both with that one IAM action.

## Finding types

- **unattested**: a successful mutating call under the contract's session that no effect covers (wrong action,
  wrong resource, over `maxCount`, uncataloged API, or unresolvable resource). Fails closed.
- **attempted-denied**: AWS denied a call made under the contract's credentials. The session policy held, but the actor tried something outside it.
- **orphaned**: a mutating call by the same target role, inside the contract window, with no contract session (a bypass of the broker).
- Approved effects that never ran are listed as `unusedEffects` (informational).

## Quick start

```bash
npm ci && npm test            # 44 tests, fully offline
npm run build

zylorx keygen --out requester.key.json
zylorx keygen --out approver.key.json
zylorx keygen --out evidence.key.json
zylorx trust-init --add requester=requester.key.json --add approver=approver.key.json --out trust.json

terraform show -json tfplan > plan.json
zylorx plan --plan plan.json --account 111122223333 --region us-east-1 \
  --role arn:aws:iam::111122223333:role/ec-target --requester ci --intent "add logs bucket" --out contract.json
zylorx sign --in contract.json --key requester.key.json --role requester --out s1.json
zylorx sign --in s1.json       --key approver.key.json  --role approver  --out signed.json   # a human, after review
zylorx issue     --in signed.json --trust trust.json --evidence-log ev.jsonl --evidence-key evidence.key.json --format env
zylorx reconcile --in signed.json --trust trust.json --live --evidence-log ev.jsonl --evidence-key evidence.key.json
zylorx evidence-verify --log ev.jsonl --key evidence.key.json
```

Exit codes: `0` ok, `1` violations or failed verification, `2` usage/runtime error.

## Running the live AWS experiment

1. `cd infra/terraform && terraform apply -var region=REGION -var github_repo=ORG/REPO [-var 'local_operator_arns=["arn:aws:iam::ACCOUNT:user/YOU"]'] [-var enforce_session_name=false]`.
   `local_operator_arns` lets your IAM user act as the broker from a laptop; `enforce_session_name=false` is only needed for scenario D (the orphan bypass).
2. With credentials for the broker role, or for a user listed in `local_operator_arns`:
   `EC_LIVE=1 EC_ACCOUNT_ID=... EC_REGION=... EC_TARGET_ROLE_ARN=... [EC_TRY_ORPHAN=1] npx tsx experiments/live-aws/run.ts`
3. It prints a verdict per scenario after CloudTrail delivers (5-15 min) and exits `0` only if every scenario was classified as expected.
4. `terraform destroy` with the same `-var` flags when you are done.

### IAM negative test

`experiments/live-aws/iam-negative.ts` checks that a policy wider than the approved one is caught. Under one
contract that pins the exact trust and permissions documents of a throwaway role, it creates the role, puts a
wider policy (`s3:*`), then the approved one, and deletes both. AWS allows the wider policy (a session policy
cannot see policy contents); the reconcile must report it as `unattested` while the four approved calls match.
Same prerequisites and environment variables as `run.ts`.

### Results (2026-12-11, ap-south-1, Terraform AWS provider 6.75.0)

All four scenarios were classified as expected, with real STS, S3 and CloudTrail:

| Scenario | AWS outcome | Zylor-X finding |
|---|---|---|
| A. create bucket in contract | succeeded | matched |
| B. create bucket outside contract | AccessDenied (session policy) | attempted-denied (medium) |
| C. delete bucket in contract | succeeded | matched |
| D. target role used directly, no contract (create + delete) | succeeded | orphaned ×2 (medium, critical) |

CloudTrail `LookupEvents` returned the events within about 2 minutes. The signed evidence chain verified intact.
Credentials came from `aws login` through a `credential_process` profile, because the Terraform AWS provider
does not read `login_session` profiles yet (hashicorp/terraform-provider-aws#45316).

## Running it through GitHub Actions

`contract-plan` and `contract-apply` run the same loop with a human approval gate (the `production`
environment) and Terraform state in S3. Setup and a step-by-step run: [docs/GITHUB_ACTIONS_RUN.md](docs/GITHUB_ACTIONS_RUN.md).

## Known limits (read before relying on it)

- **Management events only.** CloudTrail `LookupEvents` does not return S3 object-level or other data events; the catalog is deliberately management-plane only. Covering data events needs a trail plus an S3 log reader.
- **Event delivery lag.** Reconcile after 5-15 minutes, or re-run. A clean result early is not proof; `unusedEffects` helps spot "nothing arrived yet".
- **STS minimum is 900 s**, so credentials outlive short tasks. The reconciler window includes slack for this.
- **Session policy size.** Large contracts exceed STS's session-policy limit and are refused; split them.
- **Terraform side effects.** Some resources call extra APIs that the plan doesn't show (for example `aws_security_group` revoking AWS's default egress rule, which is now mapped). Unmapped ones are denied by the session policy and show up as `attempted-denied`; widen the catalog deliberately rather than loosening contracts.
- **Policy and rule contents are checked after the fact.** Effects that send a policy document (`iam:CreateRole`, `iam:PutRolePolicy`, `s3:PutBucketPolicy`) or an ingress rule set (`ec2:AuthorizeSecurityGroupIngress`) carry a `documentSha256`, and reconcile flags a call with any other content. IAM cannot enforce this in the session policy, so different content is caught, not prevented.
- **New resources are pinned after the fact.** A resource created by the change itself (a new security group) has no id at plan time, so its effects name `security-group/*` with `newResourcesOnly: true`, and reconcile flags any call that touches a group the session did not create. The session policy itself still allows those actions on any group.
- **Global services.** IAM events are recorded in us-east-1; `reconcile --live` reads the contract's region and us-east-1.
- **Plan generator coverage.** Only the resource/operation pairs in `src/terraform.ts` are mapped. Anything else is listed as `unsupported`, and `plan` refuses to emit a contract unless `--allow-unsupported` is passed. Unknown ids at plan time (new instances, security groups) become type-wide wildcards and are reported as `broad`.
- **Tamper evidence is not tamper proof.** Anchor the evidence head hash externally (a git tag, a ticket) to detect truncation of the tail.
- **Not independently audited.** `infra/terraform` and the GitHub workflows were written but not applied or run in this environment, and the live experiment has not been run against a real account yet.
