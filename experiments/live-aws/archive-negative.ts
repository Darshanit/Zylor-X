/**
 * Live evidence-archive test: do S3 and IAM themselves stop the ways evidence could be rewritten?
 *
 * Works under selftest/<run>/ in the evidence bucket (never the real chain/), with a throwaway
 * evidence key, using your own admin credentials unless noted:
 *   A. archive two consecutive segments                         expected: both stored
 *   B. archive a second segment from the same head (a fork)     expected: refused (If-None-Match, 412)
 *   C. overwrite a segment with a plain PutObject               expected: AccessDenied (bucket policy CreateOnly)
 *   D. delete a segment version without the bypass header       expected: AccessDenied (Object Lock retention)
 *   E. verify the selftest chain from genesis                   expected: intact, head = the last push
 *   F. with contract-scoped credentials whose contract APPROVES
 *      s3:DeleteBucket on the evidence bucket, delete it        expected: AccessDenied (ec-target's NoEvidenceAccess)
 *      (if the Deny were missing, S3 would still refuse with BucketNotEmpty, so F is safe to run)
 *
 * Afterwards the selftest objects are removed with BypassGovernanceRetention (GOVERNANCE mode only;
 * under COMPLIANCE they stay until retention ends, which is reported, not treated as a failure).
 *
 *   EC_LIVE=1 EC_ACCOUNT_ID=123456789012 EC_REGION=ap-south-1 \
 *   EC_TARGET_ROLE_ARN=arn:aws:iam::123456789012:role/ec-target \
 *   npx tsx experiments/live-aws/archive-negative.ts
 *
 * EC_EVIDENCE_BUCKET defaults to zylorx-evidence-<account>-<region>. Costs fractions of a cent.
 */
import {
  DeleteBucketCommand,
  DeleteObjectCommand,
  ListObjectVersionsCommand,
  PutObjectCommand,
  S3Client,
} from "@aws-sdk/client-s3";
import { randomBytes } from "node:crypto";
import { archiveHead, pushSegment, segmentKey, verifyArchive } from "../../src/archive.js";
import { createAwsSts, createS3Archive } from "../../src/aws.js";
import { issueCredentials } from "../../src/broker.js";
import { newContract, signContract } from "../../src/contract.js";
import { generateKeyFile } from "../../src/crypto.js";
import { EvidenceLog, type ChainCheckpoint } from "../../src/evidence.js";
import type { TrustStore } from "../../src/types.js";

function env(name: string): string {
  const v = process.env[name];
  if (!v) throw new Error(`set ${name}`);
  return v;
}
const errName = (e: unknown) => (e as { name?: string }).name ?? String(e);

async function main() {
  if (process.env.EC_LIVE !== "1") throw new Error("refusing to touch AWS: set EC_LIVE=1");
  const account = env("EC_ACCOUNT_ID");
  const region = env("EC_REGION");
  const targetRoleArn = env("EC_TARGET_ROLE_ARN");
  const bucket = process.env.EC_EVIDENCE_BUCKET ?? `zylorx-evidence-${account}-${region}`;
  const root = `selftest/${new Date().toISOString().slice(0, 10)}-${randomBytes(4).toString("hex")}/`;

  const s3 = new S3Client({ region });
  const store = createS3Archive(bucket, region, { root, client: s3 });
  const key = generateKeyFile();
  const segment = (start: ChainCheckpoint, label: string) => {
    const log = new EvidenceLog(undefined, key, start);
    log.append("credentials-issued", label, { test: "archive-negative" });
    log.append("reconciliation", label, { verdict: "clean" });
    return log.all();
  };

  const results: { step: string; ok: boolean; detail: string }[] = [];
  const check = (step: string, ok: boolean, detail: string) => {
    results.push({ step, ok, detail });
    console.log(`  ${ok ? "ok  " : "FAIL"} ${step}: ${detail}`);
  };
  console.log(`bucket ${bucket}, test prefix ${root}`);

  try {
    // A
    const r1 = await pushSegment(store, segment(await archiveHead(store), "run-1"), key.publicKeyPem);
    const head1 = await archiveHead(store);
    const r2 = await pushSegment(store, segment(head1, "run-2"), key.publicKeyPem);
    check("A archive two segments", r1.key === segmentKey(0) && r2.key === segmentKey(2), `${r1.key}, ${r2.key}`);

    // B: a run that read head1 before run 2 archived. pushSegment re-reads the head and refuses; to prove
    // S3 itself refuses too, write the same key directly with If-None-Match.
    const fork = segment(head1, "fork");
    const b1 = await pushSegment(store, fork, key.publicKeyPem).then(() => "stored", (e: Error) => e.message);
    const b2 = await s3
      .send(new PutObjectCommand({ Bucket: bucket, Key: root + segmentKey(2), Body: "fork\n", IfNoneMatch: "*", ChecksumAlgorithm: "SHA256" }))
      .then(() => "stored", (e) => `${errName(e)} ${(e as { $metadata?: { httpStatusCode?: number } }).$metadata?.httpStatusCode ?? ""}`.trim());
    check("B fork from the same head", b1 !== "stored" && b2 !== "stored", `client: ${b1.slice(0, 60)}...; S3: ${b2}`);

    // C
    const c = await s3
      .send(new PutObjectCommand({ Bucket: bucket, Key: root + segmentKey(0), Body: "rewritten\n", ChecksumAlgorithm: "SHA256" }))
      .then(() => "stored", errName);
    check("C plain overwrite of a segment", c === "AccessDenied", c);

    // D
    const versions = await s3.send(new ListObjectVersionsCommand({ Bucket: bucket, Prefix: root + segmentKey(0) }));
    const vid = versions.Versions?.find((v) => v.Key === root + segmentKey(0))?.VersionId;
    const d = vid
      ? await s3.send(new DeleteObjectCommand({ Bucket: bucket, Key: root + segmentKey(0), VersionId: vid })).then(() => "deleted", errName)
      : "no version found";
    check("D delete a locked segment version", d === "AccessDenied", d);

    // E
    const v = await verifyArchive(store, key.publicKeyPem, r2.head);
    check("E verify the chain", v.ok && v.count === 4, v.ok ? `intact, ${v.count} entries, head ${v.head.slice(0, 16)}` : v.errors.join("; "));

    // F
    const requester = generateKeyFile();
    const approver = generateKeyFile();
    const trust: TrustStore = {
      keys: [
        { keyId: requester.keyId, role: "requester", publicKeyPem: requester.publicKeyPem },
        { keyId: approver.keyId, role: "approver", publicKeyPem: approver.publicKeyPem },
      ],
    };
    const contract = newContract({
      requester: { id: "live-archive-negative", kind: "agent" },
      target: { accountId: account, region, roleArn: targetRoleArn },
      intent: "live archive test: a contract that approves deleting the evidence bucket must still be blocked",
      effects: [{ action: "s3:DeleteBucket", resources: [`arn:aws:s3:::${bucket}`], maxCount: 1 }],
      ttlMinutes: 15,
    });
    const signed = signContract(signContract(contract, requester, "requester"), approver, "approver");
    const issued = await issueCredentials(signed, trust, createAwsSts(region), {});
    const scoped = new S3Client({ region, credentials: issued.credentials });
    const f = await scoped.send(new DeleteBucketCommand({ Bucket: bucket })).then(() => "deleted", errName);
    check("F approved DeleteBucket on the evidence bucket", f === "AccessDenied", `${f} (session ${issued.sessionName})`);
  } finally {
    console.log("removing the selftest objects:");
    let left = 0;
    const all = await s3.send(new ListObjectVersionsCommand({ Bucket: bucket, Prefix: root }));
    for (const o of [...(all.Versions ?? []), ...(all.DeleteMarkers ?? [])]) {
      try {
        await s3.send(new DeleteObjectCommand({ Bucket: bucket, Key: o.Key, VersionId: o.VersionId, BypassGovernanceRetention: true }));
      } catch (e) {
        left++;
        console.log(`  kept ${o.Key} (${errName(e)}; COMPLIANCE retention keeps it until it expires)`);
      }
    }
    console.log(left === 0 ? "  all removed" : `  ${left} object version(s) remain under ${root}`);
  }

  const failed = results.filter((r) => !r.ok);
  console.log(failed.length === 0 ? `ARCHIVE TEST PASSED (${results.length} checks)` : `ARCHIVE TEST FAILED: ${failed.map((r) => r.step).join(", ")}`);
  process.exit(failed.length === 0 && results.length === 6 ? 0 : 1);
}

main().catch((e) => {
  console.error(e);
  process.exit(2);
});
