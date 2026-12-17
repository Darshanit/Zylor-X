# Zylor-X

> **Preview (0.x).** Works end to end on real AWS and has had an AI security review and a guided
> pentest, but **no independent human security review yet**. Try it on a throwaway account; do not
> rely on it for production changes. [Help review it](docs/SECURITY_REVIEW.md).

Security platform for production cloud changes. Developers, CI/CD pipelines and AI coding agents change
production with valid credentials, so every single call looks legitimate. Existing tools check *who* is
calling or whether a *plan* is compliant. This checks whether **what actually happened matches what was approved**.

```
 terraform plan ─► draft contract ─► (requester signs) ─► human approver signs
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
| Evidence archive | `src/archive.ts` | One chain across runs, kept as create-only segments in an S3 Object Lock bucket |
| CLI | `src/cli.ts` | `keygen trust-init plan sign verify issue reconcile evidence-verify evidence-head evidence-push anchor-push` |
| AWS adapters | `src/aws.ts` | STS AssumeRole, CloudTrail LookupEvents, S3 (archive, trail logs) |
| Trail reader | `src/trail.ts` | Events from the trail's log files in S3: every region, any age |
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
- **orphaned**: inside the contract window, the target role was assumed, or used for a mutating call, by any session other than this contract's own (a bypass of the broker). Session names are predictable, so another `ec-*` session counts too: changes to one target role must not overlap in time (contract-apply runs one at a time).
- Approved effects that never ran are listed as `unusedEffects` (informational).

## Quick start

**[docs/QUICKSTART.md](docs/QUICKSTART.md)**: in about 30 minutes on a throwaway AWS account, approve one
change, apply it with credentials limited to it, try something it does not cover, and watch AWS block
it and Zylor-X report it. No GitHub setup needed.

```bash
npm install -g zylor-x
zylorx keygen --out approver.key.json
zylorx trust-init --add approver=approver.key.json --out trust.json
terraform show -json tfplan > plan.json
zylorx plan --plan plan.json --account 111122223333 --region us-east-1 \
  --role arn:aws:iam::111122223333:role/ec-target --requester ci --intent "add logs bucket" --tfplan tfplan --out contract.json
zylorx sign --in contract.json --key approver.key.json --role approver --out signed.json   # a human, after review
eval "$(zylorx issue --in signed.json --trust trust.json --usable-minutes 5 --format env)" && terraform apply tfplan
zylorx reconcile --in signed.json --trust trust.json --live
```

From source: `npm ci && npm test && npm run build`, then `node dist/cli.js` in place of `zylorx`.
Exit codes: `0` ok, `1` violations or failed verification, `2` usage/runtime error (also "no activity found").

## Running the live AWS experiment

1. `cd infra/terraform && terraform apply -var region=REGION -var github_repo=ORG/REPO [-var 'local_operator_arns=["arn:aws:iam::ACCOUNT:user/YOU"]'] [-var enforce_session_name=false]`.
   `local_operator_arns` lets your IAM user act as the broker from a laptop; `enforce_session_name=false` is only needed for scenario D (the orphan bypass).
2. With credentials for the broker role, or for a user listed in `local_operator_arns`:
   `EC_LIVE=1 EC_ACCOUNT_ID=... EC_REGION=... EC_TARGET_ROLE_ARN=... [EC_TRY_ORPHAN=1] npx tsx experiments/live-aws/run.ts`
3. It prints a verdict per scenario after CloudTrail delivers (5-15 min) and exits `0` only if every scenario was classified as expected.
4. `terraform destroy` with the same `-var` flags when you are done.

To run every live check in one go (`run.ts`, `iam-negative.ts`, then `sg-negative.ts`), with a guaranteed cleanup of anything
named `ec-exp-*` at the end, even if a check fails or you press Ctrl+C:

```
EC_LIVE=1 EC_ACCOUNT_ID=... EC_REGION=... EC_TARGET_ROLE_ARN=... npm run live
```

It ends with `ALL LIVE CHECKS PASSED` (exit 0) or names the checks that failed. `npm run live:cleanup` lists
leftovers on its own; add `-- --delete` to remove them. Run both with your own admin credentials.

### IAM negative test

`experiments/live-aws/iam-negative.ts` checks that a policy wider than the approved one is caught. Under one
contract that pins the exact trust and permissions documents of a throwaway role, it creates the role, puts a
wider policy (`s3:*`), then the approved one, and deletes both. AWS allows the wider policy (a session policy
cannot see policy contents); the reconcile must report it as `unattested` while the four approved calls match.
Same prerequisites and environment variables as `run.ts`.

### Security-group test: blocked, not just caught

`experiments/live-aws/sg-negative.ts` checks that AWS itself refuses calls outside the change. Under one contract
with a `changeId`, it creates a security group tagged `zylorx-change=<changeId>`, tries to create a second group
without the tag, adds the approved rule to its own group, tries the same rule on the default VPC's existing
`default` group, and deletes its group. Both out-of-contract calls must be refused by AWS (EC2 reports `UnauthorizedOperation`) and appear as
`attempted-denied`, while the three approved calls match. If either is ever allowed, the test undoes it with
your own credentials and fails. Same prerequisites and environment variables as `run.ts`.

### Evidence archive test

`archive-negative.ts` (part of `npm run live`) works under a throwaway `selftest/` prefix of the evidence
bucket. It archives two segments, then checks that S3 refuses a fork from the same head (`If-None-Match`),
a plain overwrite (bucket policy `CreateOnly`) and deleting a locked version (Object Lock), that the chain
verifies, and that a contract which explicitly approves `s3:DeleteBucket` on the evidence bucket is still
denied (`ec-target`'s `NoEvidenceAccess`). It removes its objects afterwards with the governance bypass.

Result (2026-12-12, ap-south-1): `npm run live` passed all four tests, the archive test with 6/6 checks
(fork refused with 412 PreconditionFailed; overwrite, locked delete and the approved `DeleteBucket` all
AccessDenied). Through GitHub Actions with `EVIDENCE_BUCKET` and `EVIDENCE_ANCHOR=rekor` set, a create
run (CLEAN, 8 matched) archived `chain/000000000000.jsonl` (seq 0-1) and the teardown run (CLEAN,
6 matched) continued from its head into `chain/000000000002.jsonl` (seq 2-3); the archive verified as
4 entries in 2 segments, and each head was anchored in Rekor under `anchors/`.

### Results (2026-12-11, ap-south-1, Terraform AWS provider 6.75.0)

**Laptop experiment (`run.ts`).** All four scenarios were classified as expected, with real STS, S3 and CloudTrail:

| Scenario | AWS outcome | Zylor-X finding |
|---|---|---|
| A. create bucket in contract | succeeded | matched |
| B. create bucket outside contract | AccessDenied (session policy) | attempted-denied (medium) |
| C. delete bucket in contract | succeeded | matched |
| D. target role used directly, no contract (create + delete) | succeeded | orphaned ×2 (medium, critical) |

CloudTrail `LookupEvents` returned the events within about 2 minutes. The signed evidence chain verified intact.
Credentials came from `aws login` through a `credential_process` profile, because the Terraform AWS provider
does not read `login_session` profiles yet (hashicorp/terraform-provider-aws#45316).

**IAM negative test (`iam-negative.ts`).** AWS accepted a wider policy (`s3:*` on `*`) on the contract's role,
because a session policy cannot inspect policy contents. Reconcile reported exactly one finding,
`[critical] unattested: iam:PutRolePolicy sent a policy document … that differs from the approved one`, and the
four approved calls (create role, approved policy, delete policy, delete role) matched.

**Security-group test (`sg-negative.ts`): blocked, not just caught.** With change id `chg-4eff8fbb746f1436`:

| Step | AWS outcome | Zylor-X finding |
|---|---|---|
| A. create a group tagged with the change id | succeeded | matched |
| B. create a group without the tag | UnauthorizedOperation (session policy) | attempted-denied (medium) |
| C. add the approved rule to its own group | succeeded | matched |
| D. add the same rule to the VPC's existing `default` group | UnauthorizedOperation (session policy) | attempted-denied (high) |
| E. delete its own group | succeeded | matched |

Before tag scoping, B and D would have gone through in AWS and only been reported afterwards. `npm run live`
ran all three tests and the cleanup found nothing left over.

**Full loop through GitHub Actions** (plan → approver signature → `production` approval → scoped session runs
`terraform apply` → CloudTrail → reconcile → signed evidence). Every run's evidence chain verified intact.

| Change (`infra/app`) | Effects | Reconcile | Run |
|---|---|---|---|
| S3 bucket + public access block: create | 2 | CLEAN, 2 matched | [48764412330](https://github.com/Darshanit/Zylor-X/actions/runs/48764412330) |
| S3: teardown | 2 | CLEAN, 2 matched | [48769487518](https://github.com/Darshanit/Zylor-X/actions/runs/48769487518) |
| + IAM role with pinned trust and permissions documents: create | 4 | CLEAN, 4 matched | [48774523813](https://github.com/Darshanit/Zylor-X/actions/runs/48774523813) |
| S3 + IAM: teardown | 4 | CLEAN, 4 matched | [48775711477](https://github.com/Darshanit/Zylor-X/actions/runs/48775711477) |
| + security group (new-group pinning, hashed rules): first create | 7 | **1 finding**: a second default-egress removal | [48798312240](https://github.com/Darshanit/Zylor-X/actions/runs/48798312240) |
| S3 + IAM + security group: create after the fix | 8 | CLEAN, 8 matched | [48802084961](https://github.com/Darshanit/Zylor-X/actions/runs/48802084961) |
| S3 + IAM + security group: teardown | 6 | CLEAN, 6 matched | [48803383194](https://github.com/Darshanit/Zylor-X/actions/runs/48803383194) |

The one finding was real: Terraform's provider removes a new group's default egress twice (IPv4, then IPv6,
which AWS accepts even though no IPv6 rule exists), and the contract only allowed one. The reconcile flagged
the extra call instead of passing it; the mapping now pins both removals to their exact rules. CloudTrail
delivered events within 1-3 minutes in every run; IAM events come from us-east-1.

## Running it through GitHub Actions

`contract-plan` and `contract-apply` run the same loop with a human approval gate (the `production`
environment) and Terraform state in S3. Setup and a step-by-step run: [docs/GITHUB_ACTIONS_RUN.md](docs/GITHUB_ACTIONS_RUN.md).

## Known limits (read before relying on it)

- **Management events only.** CloudTrail `LookupEvents` does not return S3 object-level or other data events; the catalog is deliberately management-plane only. Covering data events needs a trail plus an S3 log reader.
- **Event delivery lag.** Reconcile after 5-15 minutes, or re-run. A clean result early is not proof; `unusedEffects` helps spot "nothing arrived yet".
- **STS minimum is 900 s**, so credentials outlive short tasks. The reconciler window includes slack for this.
- **Session policy size.** STS caps a session policy at 2,048 characters. Actions on the same resources share one statement (the demo's 8-effect create is about 1,870 characters including the tag and region conditions, about 2,010 with the usable-time deadline), but contracts touching many distinct resources can still exceed it; `issue` refuses them, so split the change.
- **Terraform side effects.** Some resources call extra APIs that the plan doesn't show (for example `aws_security_group` revoking AWS's default egress rule, which is now mapped). Unmapped ones are denied by the session policy and show up as `attempted-denied`; widen the catalog deliberately rather than loosening contracts.
- **Policy and rule contents are checked after the fact.** Effects that send a policy document (`iam:CreateRole`, `iam:PutRolePolicy`, `s3:PutBucketPolicy`) or an ingress rule set (`ec2:AuthorizeSecurityGroupIngress`) carry a `documentSha256`, and reconcile flags a call with any other content. IAM cannot enforce this in the session policy, so different content is caught, not prevented.
- **New security groups are pinned by tag.** A group created by the change has no id at plan time, so its effects name `security-group/*` with `newResourcesOnly: true`. When the contract has a `changeId` (the workflow always sets one), the session policy only lets the session create a group carrying the tag `zylorx-change=<changeId>` and only lets it change groups carrying that tag, so AWS blocks calls on any other group. Without a `changeId` this falls back to the after-the-fact check. Other resource types created by a change (S3 buckets, IAM roles) have names known at plan time and are pinned by exact ARN.
- **Managed policy attachments are pinned.** An `iam:AttachRolePolicy` effect must list the exact managed policy ARNs (`policyArns`); the session policy enforces them with `iam:PolicyARN` and the broker refuses the effect without them.
- **Apply and audit are separate jobs.** In GitHub Actions the `apply` job (broker, Terraform) never holds the evidence key or CloudTrail access; the `audit` job reconciles on a fresh runner as a separate auditor role, after the scoped credentials have expired. Code running inside `terraform apply` can still use the broker role (it shares the job's OIDC token): it cannot change Zylor-X's own roles (explicit Deny), and anything else it does through `ec-target` is reported as `orphaned`, but within the target role's ceiling it is detected rather than prevented.
- **Short usable window.** `issue --usable-minutes N` adds a deadline to the session policy, so the credentials stop working N minutes after issue even though STS issues them for at least 15; contract-apply uses 5 (repo variable `APPLY_MINUTES`). It adds about 140 characters to the session policy (the demo create is about 2,010 of 2,048), and an apply still running at the deadline is cut off halfway.
- **One region per contract.** Sessions are denied any request outside the contract's region and us-east-1 (global services), the two regions the reconciler reads.
- **Separation of duties is opt-in.** With only approver keys in `trust.json` (the demo setup), one approver signature is enough. Add a requester key to `trust.json` and every contract then needs a requester signature from a different key as well. Signatures dated outside the contract's lifetime do not count.
- **One issuance per contract.** Nothing stops the broker from issuing a contract twice within its window, but reconcile reports a second issuance of the same contract as `orphaned` (medium).
- **Resource wildcards.** Wildcards in the account or region part of an ARN are refused, as is a whole resource type (`role/*`, `arn:aws:s3:::*`) unless the effect is `newResourcesOnly` or creates resources whose IDs are unknown in advance (`ec2:RunInstances`, a bucket with a computed name). `zylorx plan` refuses such contracts up front and shows broad effects under "Needs attention" in the plan run summary.
- **Reads are broad within the contract's services.** Sessions may call `Get*`/`List*`/`Describe*` on the services the contract touches (Terraform needs them to refresh), which can reveal things like EC2 user data or Lambda environment variables of other resources. Object reads and `s3:GetDataAccess` are denied.
- **Global services.** IAM events are recorded in us-east-1; `reconcile --live` reads the contract's region and us-east-1.
- **Plan generator coverage.** Only the resource/operation pairs in `src/terraform.ts` are mapped. Anything else is listed as `unsupported`, and `plan` refuses to emit a contract unless `--allow-unsupported` is passed. Unknown ids at plan time (new instances, security groups) become type-wide wildcards and are reported as `broad`.
- **Tamper evidence, made durable.** The evidence chain is signed and hash-linked, and with `EVIDENCE_BUCKET` set, contract-apply archives it as create-only segments in an S3 Object Lock bucket, next to a CloudTrail trail (see [Long-term evidence](docs/GITHUB_ACTIONS_RUN.md#long-term-evidence)). GOVERNANCE retention (the experiment default) still lets an admin delete; only COMPLIANCE mode stops that. Truncation of the newest segments is caught only against an external anchor: the optional Sigstore Rekor record of each head, or a head hash you keep elsewhere.
- **Two event sources.** `reconcile --live` reads LookupEvents in the contract region and us-east-1 (last 90 days); `reconcile --trail-bucket B` reads the trail's log files in S3 from every region the trail wrote, at any age. The audit job uses both. The trail delivers files every few minutes, so an event in another region can reach S3 after the audit has run; re-run `reconcile --trail-bucket` later (it needs no credentials from the change) to check a change again, even months afterwards. Verified live 2026-12-13: a `run.ts` change re-checked from the trail's S3 files alone gave the same verdict as LookupEvents (2 matched, 1 attempted-denied).
- **Not independently audited.** The flow has been exercised against one real account (results above), but no one outside the project has reviewed the broker, reconciler, trust policies or workflows for ways around them.

## Security review

Want to try to break it? [docs/SECURITY_REVIEW.md](docs/SECURITY_REVIEW.md) explains what counts as a
break and offers three ways to help, from a one-hour read to a live attack on your own AWS account.
Report privately via **Security → Report a vulnerability**.

Thanks to everyone who has reviewed it so far (credited as findings are confirmed).
