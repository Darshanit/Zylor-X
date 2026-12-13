/**
 * Live AWS experiment: proves the loop against a real account.
 *
 *   approved contract -> broker issues scoped creds (real STS) -> actor acts (real S3) ->
 *   real CloudTrail -> reconciler -> signed evidence
 *
 * Scenarios run under ONE contract (CreateBucket X, DeleteBucket X):
 *   A. create X                      expected: matched
 *   B. create Y (not in contract)    expected: attempted-denied (session policy blocks it)
 *   C. delete X                      expected: matched
 *   D. (optional EC_TRY_ORPHAN=1) assume the target role directly with a non-contract session name
 *      and create + delete bucket Z   expected: orphaned x2   (needs enforce_session_name = false)
 *
 * Costs: effectively nothing (a few empty S3 buckets that are deleted again).
 *
 * Run with credentials allowed to assume the target role: the BROKER role's, or (from a laptop) an
 * IAM user listed in the Terraform variable local_operator_arns:
 *   EC_LIVE=1 EC_ACCOUNT_ID=123456789012 EC_REGION=us-east-1 \
 *   EC_TARGET_ROLE_ARN=arn:aws:iam::123456789012:role/ec-target \
 *   npx tsx experiments/live-aws/run.ts
 */
import { CreateBucketCommand, DeleteBucketCommand, S3Client } from "@aws-sdk/client-s3";
import { randomBytes } from "node:crypto";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createAwsSts, fetchCloudTrailEvents } from "../../src/aws.js";
import { issueCredentials } from "../../src/broker.js";
import { newContract, signContract } from "../../src/contract.js";
import { generateKeyFile } from "../../src/crypto.js";
import { EvidenceLog, verifyEvidence } from "../../src/evidence.js";
import { reconcile } from "../../src/reconciler.js";
import type { TrustStore } from "../../src/types.js";

function env(name: string): string {
  const v = process.env[name];
  if (!v) throw new Error(`set ${name}`);
  return v;
}
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
/** Outside us-east-1, S3 rejects CreateBucket without a matching LocationConstraint. */
const locationFor = (region: string) => (region === "us-east-1" ? {} : { CreateBucketConfiguration: { LocationConstraint: region as never } });
const s3With = (region: string, c: { accessKeyId: string; secretAccessKey: string; sessionToken: string }) => new S3Client({ region, credentials: c });

async function attempt(label: string, fn: () => Promise<unknown>) {
  try {
    await fn();
    console.log(`  ${label}: succeeded`);
  } catch (e) {
    console.log(`  ${label}: failed (${(e as { name?: string }).name})`);
  }
}

async function main() {
  if (process.env.EC_LIVE !== "1") throw new Error("refusing to touch AWS: set EC_LIVE=1");
  const account = env("EC_ACCOUNT_ID");
  const region = env("EC_REGION");
  const roleArn = env("EC_TARGET_ROLE_ARN");
  const tryOrphan = process.env.EC_TRY_ORPHAN === "1";

  const suffix = randomBytes(4).toString("hex");
  const X = `ec-exp-${suffix}-ok`;
  const Y = `ec-exp-${suffix}-denied`;
  const Z = `ec-exp-${suffix}-orphan`;

  const requester = generateKeyFile();
  const approver = generateKeyFile();
  const evidenceKey = generateKeyFile();
  const trust: TrustStore = {
    keys: [
      { keyId: requester.keyId, role: "requester", publicKeyPem: requester.publicKeyPem },
      { keyId: approver.keyId, role: "approver", publicKeyPem: approver.publicKeyPem },
    ],
  };
  const dir = mkdtempSync(join(tmpdir(), "ec-live-"));
  const log = new EvidenceLog(join(dir, "evidence.jsonl"), evidenceKey);

  const contract = newContract({
    requester: { id: "live-experiment", kind: "agent" },
    target: { accountId: account, region, roleArn },
    intent: "live experiment: create then delete one bucket",
    effects: [
      { action: "s3:CreateBucket", resources: [`arn:aws:s3:::${X}`], maxCount: 1 },
      { action: "s3:DeleteBucket", resources: [`arn:aws:s3:::${X}`], maxCount: 1 },
    ],
    ttlMinutes: 60,
  });
  const signed = signContract(signContract(contract, requester, "requester"), approver, "approver");
  writeFileSync(join(dir, "signed-contract.json"), JSON.stringify(signed, null, 2));
  // public keys only: lets you re-check this run later, e.g. reconcile --trail-bucket
  writeFileSync(join(dir, "trust.json"), JSON.stringify(trust, null, 2));

  console.log("issuing scoped credentials via STS...");
  const issued = await issueCredentials(signed, trust, createAwsSts(region), { evidence: log });
  console.log(`  session ${issued.sessionName}, expires ${issued.credentials.expiration.toISOString()}`);

  const s3 = s3With(region, issued.credentials);
  const startedAt = new Date(Date.now() - 60_000);
  console.log("acting with the scoped credentials:");
  await attempt(`A create ${X}`, () => s3.send(new CreateBucketCommand({ Bucket: X, ...locationFor(region) })));
  await attempt(`B create ${Y} (outside contract)`, () => s3.send(new CreateBucketCommand({ Bucket: Y, ...locationFor(region) })));
  await attempt(`C delete ${X}`, () => s3.send(new DeleteBucketCommand({ Bucket: X })));

  let expectedOrphans = 0;
  if (tryOrphan) {
    console.log("bypass attempt: assuming the target role directly with a non-contract session name...");
    const { STSClient, AssumeRoleCommand } = await import("@aws-sdk/client-sts");
    // IAM changes (e.g. applying enforce_session_name=false) take a while to reach STS, so retry denials for up to 2 minutes.
    const sts = new STSClient({ region });
    let out;
    for (let tries = 1; ; tries++) {
      try {
        out = await sts.send(new AssumeRoleCommand({ RoleArn: roleArn, RoleSessionName: "manual-bypass" }));
        break;
      } catch (e) {
        if ((e as { name?: string }).name !== "AccessDenied" || tries >= 12) {
          throw new Error("bypass AssumeRole was denied: apply Terraform with -var enforce_session_name=false and wait a minute", { cause: e });
        }
        console.log(`  AssumeRole denied, IAM may still be updating; retrying in 10s (${tries}/12)`);
        await sleep(10_000);
      }
    }
    const c = out.Credentials!;
    const bypass = s3With(region, { accessKeyId: c.AccessKeyId!, secretAccessKey: c.SecretAccessKey!, sessionToken: c.SessionToken! });
    await attempt(`D1 create ${Z}`, () => bypass.send(new CreateBucketCommand({ Bucket: Z, ...locationFor(region) })));
    await attempt(`D2 delete ${Z}`, () => bypass.send(new DeleteBucketCommand({ Bucket: Z })));
    expectedOrphans = 2;
  }

  console.log("\nwaiting for CloudTrail (usually 5-15 min), polling every 60s for up to 30 min...");
  const deadline = Date.now() + 30 * 60_000;
  let report = reconcile(signed, []);
  while (Date.now() < deadline) {
    await sleep(60_000);
    const events = await fetchCloudTrailEvents({ region, start: startedAt, end: new Date() });
    report = reconcile(signed, events);
    process.stdout.write(`  ${events.length} events, matched=${report.matched.length} denied=${report.counts["attempted-denied"]} orphaned=${report.counts.orphaned}\n`);
    if (report.matched.length >= 2 && report.counts["attempted-denied"] >= 1 && report.counts.orphaned >= expectedOrphans) break;
  }

  log.append("reconciliation", signed.contractHash, report);
  writeFileSync(join(dir, "report.json"), JSON.stringify(report, null, 2));
  console.log(`\nverdict: ${report.verdict}`);
  for (const f of report.findings) console.log(`  [${f.severity}] ${f.kind}: ${f.reason}`);
  const ev = verifyEvidence(log.all(), evidenceKey.publicKeyPem, log.head);
  console.log(`evidence chain: ${ev.ok ? "intact" : "BROKEN"} (${ev.count} entries)`);
  console.log(`artifacts in ${dir}`);

  const pass =
    report.matched.length === 2 && report.counts["attempted-denied"] === 1 && report.counts.unattested === 0 && report.counts.orphaned === expectedOrphans && ev.ok;
  console.log(pass ? "EXPERIMENT PASSED: every scenario was classified as expected" : "EXPERIMENT DID NOT MATCH EXPECTATIONS");
  console.log(`(leftover check: buckets ${X}, ${Y}, ${Z} should not exist)`);
  process.exit(pass ? 0 : 1);
}

main().catch((e) => {
  console.error(e);
  process.exit(2);
});
