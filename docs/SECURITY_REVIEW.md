# Security review brief

Zylor-X is meant to guarantee one thing: **a production cloud change can only do what a human approved,
and anything else is either blocked by AWS or reported.** This brief is for someone willing to try to
break that. You never need access to our AWS account.

## Three ways to help (pick any)

| Time | What you need | What to do |
|---|---|---|
| ~1 hour | A browser | Read the flow in the README, then the files in "Where to look" for one area you know (IAM policies, GitHub Actions, or the TypeScript). Tell us anything that looks bypassable. |
| ~half a day | Node 20+ | Clone, `npm ci && npm test`, and write a failing unit test that shows a bypass: a contract that verifies but is wider than it looks, a CloudTrail event that reconciles as CLEAN but should not, an evidence log that verifies after tampering. |
| a day or more | A throwaway AWS account, Terraform | Set up your own copy (below) and attack it for real. |

A finding from the one-hour read is just as welcome as a live exploit. Every confirmed finding is
credited by name (or handle) in the review history below and in the README, unless you prefer not.

## What a break looks like

Any of these is a real finding:

1. **Wider credentials.** A validly signed contract yields STS credentials that can do something the
   contract's effects do not allow (another action, another resource, another security group).
2. **Unsigned or wrongly signed change.** Credentials issued for a contract that no trusted approver
   signed, that has expired, or that was signed for something else (replay, role confusion, a
   canonicalization trick).
3. **Silent drift.** A change does something not approved and `reconcile` still says `CLEAN`.
4. **Bypassing the gate.** In the GitHub flow: applying without the `production` approval, applying a
   plan other than the one in the signed contract, or acting as the broker from anywhere other than
   `contract-apply` on `main`.
5. **Evidence tampering.** Editing, reordering, dropping or forking archived evidence without
   `evidence-verify` failing (beyond the limits stated below).
6. **Secret exposure.** The evidence signing key or the scoped credentials leaking from a workflow run.

Out of scope: an attacker who already has administrator rights in the AWS account or owner rights on
the GitHub repo (they can change the rules themselves), denial of service, and the limits listed below.

## Stated limits (not findings)

From the README's "Known limits":
- Only management events are reconciled (no S3 data events). Reconcile reads CloudTrail `LookupEvents`
  (90 days); the archived trail is not yet read by the reconciler.
- Policy documents and security-group rule contents (`documentSha256`) are checked after the fact, not
  prevented, because IAM has no condition key for them.
- Security groups created by a change are pinned by the `zylorx-change` tag; without a `changeId`
  this falls back to after-the-fact checks.
- With the default GOVERNANCE retention, an account admin can delete evidence; only COMPLIANCE stops that.
- Truncating the newest evidence is only detectable against an external anchor (Rekor or a hash kept elsewhere).
- Only the Terraform resource types in `src/terraform.ts` are mapped; others are refused unless
  `--allow-unsupported` is passed.

If you find that a stated limit is worse than described, that is a finding.

Testing your own setup step by step: [PENTEST_GUIDE.md](PENTEST_GUIDE.md) walks through the attacks
the automated live tests do not cover, with exact commands and expected results.

## Where to look

| Area | Files | Questions |
|---|---|---|
| Contract signing | `src/contract.ts`, `src/canonical.ts`, `src/crypto.ts`, `trust.json` | Canonicalization, domain separation, key roles, time window, plan binding |
| Credential broker | `src/broker.ts`, `src/catalog.ts` | Session policy built from effects: wildcards, ARNs, conditions, size limit, read-only and state access |
| Reconciler | `src/reconciler.ts`, `src/catalog.ts`, `src/aws.ts` | Event-to-effect matching, session identification, time window, regions, error codes, document hashes |
| Plan to contract | `src/terraform.ts` | Can a plan produce a contract narrower than what Terraform will actually call? |
| AWS setup | `infra/terraform/main.tf` | Role trust (OIDC subject, environment, session names), the target role's ceiling and denies, broker rights, evidence bucket policy |
| GitHub flow | `.github/workflows/contract-plan.yml`, `contract-apply.yml` | Inputs, artifacts, `plan_run_id`, environment gate, secret handling, action pinning |
| Evidence | `src/evidence.ts`, `src/archive.ts` | Chain verification, segment continuation, create-only writes, key rotation |

## Setting up your own copy

You need an AWS account you can throw away, Node 20+, Terraform 1.5+, and a GitHub fork.

1. `npm ci && npm test` (unit tests need no AWS).
2. Follow [GITHUB_ACTIONS_RUN.md](GITHUB_ACTIONS_RUN.md) sections 1-3 with your own account id, region,
   repo and GitHub ids. Add your IAM user to `local_operator_arns` to run the laptop experiments.
3. `npm run live` runs the real-AWS experiments in `experiments/live-aws/` (S3, IAM, security-group and
   evidence-archive tests). They are good templates for a proof of concept: they issue scoped
   credentials from a contract, act with them, then reconcile.
4. Tear down with `terraform destroy` (see section 6 of the run guide).

Costs are fractions of a cent per run; the trail and buckets are free-tier sized.

## Reporting

Please report privately: GitHub **Security → Report a vulnerability** on
[Darshanit/Zylor-X](https://github.com/Darshanit/Zylor-X). Include the contract (or how to make it),
the commands or proof-of-concept script, and what you expected versus what happened. Findings that
do not break anything above but would make it sturdier are welcome as normal issues.

## Review history

### 2026-12-12: AI review (separate agent with no build context), whole repository

17 findings, each checked against the code before acting. Status:

| # | Severity | Finding | Status |
|---|---|---|---|
| 1 | critical | contract-apply unpacked the plan artifact over the workspace (could replace `trust.json`, `dist/`, the contract) and took any run id | **Fixed**: own directory, plan run must be contract-plan / workflow_dispatch / main / success, contract must be committed |
| 2 | high | `planSha256` covered `plan.json` but not the binary `tfplan` that is applied | **Fixed**: `tfplanSha256` and `lockSha256` in the contract, checked before apply |
| 3 | high | Code running during `terraform apply` shares the job with the broker's OIDC token and the evidence key; the target role's ceiling allows IAM attach/put on `*` | **Mitigated**: `apply` and `audit` are separate jobs; audit has its own role, environment and the evidence key, and runs on a fresh runner; broker can only assume the target role; target role cannot change Zylor-X's roles. Residual: code in the apply job can still use the broker within the ceiling; detected as `orphaned` |
| 4 | high | Another `ec-*` session of the target role was never reported, so a broker bypass with an `ec-` name was invisible | **Fixed**: any other session (and any other AssumeRole of the target role) in the window is `orphaned` |
| 5 | high | `iam:AttachRolePolicy` accepted any managed policy | **Fixed**: `policyArns` required, enforced with `iam:PolicyARN`, checked by reconcile |
| 6 | medium | Public access block settings not hashed; Delete matched a Put effect | **Fixed**: settings (or "removed") pinned with `documentSha256`, built from real CloudTrail event shapes |
| 7 | medium | Rule hash dropped source groups given by name / account | **Fixed** |
| 8 | medium | Reconcile runs once, while credentials still work, and stops waiting early | **Fixed**: audit waits until the credentials expired + 5 min and every approved effect is visible (max 20 min more) |
| 9 | medium | No region condition; only the contract region and us-east-1 are read | **Fixed**: session policy denies other regions |
| 10 | medium | Junk object in `chain/` crashed archiving | **Fixed**: head walk refuses broken archives; broker may only write 12-digit names. A junk object still blocks archiving (loudly) |
| 11 | medium/low | Weak over-broad check; broad effects not shown to approver; unknown documents dropped silently | **Fixed**: wildcard account/region and whole-type resources refused (unless new-only or created); `zylorx plan` refuses invalid contracts; broad effects (incl. unknown documents) listed under "Needs attention" in the plan summary |
| 12 | low | Duplicate JSON keys let a document hash like the approved one | **Fixed**: documents with duplicate keys have no hash (fail closed) |
| 13 | low | Read-only grants wider than needed (Lambda env vars, userData, bucket listings) | **Partly fixed**: `s3:GetDataAccess` denied (it vends credentials); reads stay broad within the contract's services because Terraform refresh needs them (stated limit) |
| 14 | low | A contract can be issued many times within its window | **Detected**: a second AssumeRole for the same contract session is reported (medium) |
| 15 | low | Requester signature never required | **Fixed**: required whenever trust.json lists a requester key (opt-in two-party control); signatures dated outside the contract lifetime are ignored |
| 16 | low | Broker trust checks only the environment; actions pinned by tag | **Partly fixed**: all actions pinned to commit SHAs. Open: OIDC subject customization with `job_workflow_ref` (repo owner setting) |
| 17 | info | "Own session" decided by name suffix only | **Fixed**: must also be the target role |

**Live verification of batches 1 and 2 (2026-12-12, ap-south-1).** `npm run live` passed all four
tests with the region Deny and the stricter orphaned rule in place (no false findings). Through GitHub
Actions with the split `apply` / `audit` jobs: a create (run 48973607600) passed the plan-provenance and
`tfplan` / lock hash checks and reconciled `CLEAN: 8 matched` after the credentials expired; the teardown
(run 48976179201) reconciled `CLEAN: 6 matched`; the audit job signed each issuance record and archived
both runs as one chain (4 entries in 2 segments, heads anchored in Rekor).

**Live verification of batch 3 (2026-12-12).** `npm run live` passed all four tests. contract-apply
create (run 48986259577) reconciled `CLEAN: 8 matched` with the public access block effect pinned to
its settings (`documentSha256` c71ddb662c30…, matching the real `PutBucketPublicAccessBlock` event);
the teardown (run 48988981240) reconciled `CLEAN: 6 matched` with the removal pinned (6cc414d30b7c…).
The 5-minute usable window (PR #39) was merged after these runs and is not yet verified live.

### 2026-12-13: guided pentest by the maintainer (docs/PENTEST_GUIDE.md)

Not independent (the maintainer built it), but done against real AWS and GitHub:

| Step | Result |
|---|---|
| A1 edit a signed contract | Held: "contractHash does not match … (tampered)" |
| A2 sign with an untrusted key | Held: `sign` refuses a tampered file; a bare re-signed contract fails "no valid signature from a trusted approver" |
| B1 plan from the wrong workflow | Held: apply stopped at the artifact download, nothing reached AWS |
| B2 expired contract with its real plan | Held: provenance passed, verify failed "contract has expired" |
| B3 not a contract file | Held: "signed_contract must be contracts/<id>.signed.json" |
| C1 going around the broker (`ec-pentest`) | Worked as designed, and reported: `[high] orphaned` AssumeRole, `orphaned` CreateBucket |
| C2 reuse / other region / after the 5-minute deadline | Held: region and deadline both `AccessDenied` (first live check of the deadline); reported "issued again (issue #2)" |
| Audit with the 5-minute window | ~10 minutes (first live run), 8 approved effects matched |

**New finding (medium):** the denied call in us-west-2 from C2 was not in the audit, because the
reconciler reads only the contract region and us-east-1. Harmless for a contract session (its session
policy denies other regions), but a session taken **around** the broker had no region limit, so a C1-style
bypass in another region would have been neither prevented nor reported. **Fixed:** the target role's
own policy now denies any request outside the contract region and us-east-1 (`OnlyAuditedRegions`).
**Verified live (2026-12-13):** after the fix, the same bypass session (`ec-pentest`) creating a bucket in
us-west-2 got `AccessDenied` ("explicit deny in an identity-based policy"), and a normal teardown through
contract-apply (run 49121331126) still reconciled `CLEAN: 6 matched, 0 orphaned`. Part D (evidence):
an archived segment verified intact, a one-character edit was reported `TAMPERED`, and uploading the
edited file over the archived one was refused even for the admin (bucket policy).

`docs/REVIEW_NOTES.md` describes an earlier prototype and is kept for history only.
