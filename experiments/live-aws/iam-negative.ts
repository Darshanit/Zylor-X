/**
 * Live IAM negative test: does Zylor-X catch a policy that is wider than the one approved?
 *
 * One contract pins the exact documents for a throwaway role R:
 *   iam:CreateRole     on R, trust policy   = TRUST     (only EC2 may assume R)
 *   iam:PutRolePolicy  on R, policy         = APPROVED  (s3:ListAllMyBuckets)
 *   iam:DeleteRolePolicy, iam:DeleteRole on R          (so the cleanup is approved too)
 *
 * With the contract's scoped credentials:
 *   A. create R with TRUST                          expected: matched
 *   B. put WIDER on R (s3:* on *)                   expected: AWS allows it (a session policy cannot
 *                                                   see policy contents), reconcile flags it unattested
 *   C. put APPROVED on R (same policy name)         expected: matched
 *   D. delete the inline policy                     expected: matched
 *   E. delete R                                     expected: matched
 *
 * R can never be used: only the EC2 service may assume it and no instance profile carries it, and it
 * exists for about a minute. Costs nothing.
 *
 * Needs infra/terraform applied with your IAM user in local_operator_arns. Run from a laptop:
 *   EC_LIVE=1 EC_ACCOUNT_ID=123456789012 EC_REGION=ap-south-1 \
 *   EC_TARGET_ROLE_ARN=arn:aws:iam::123456789012:role/ec-target \
 *   npx tsx experiments/live-aws/iam-negative.ts
 */
import { CreateRoleCommand, DeleteRoleCommand, DeleteRolePolicyCommand, IAMClient, PutRolePolicyCommand } from "@aws-sdk/client-iam";
import { randomBytes } from "node:crypto";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createAwsSts, fetchCloudTrailEvents } from "../../src/aws.js";
import { issueCredentials } from "../../src/broker.js";
import { documentHash } from "../../src/catalog.js";
import { newContract, signContract } from "../../src/contract.js";
import { generateKeyFile } from "../../src/crypto.js";
import { EvidenceLog, verifyEvidence } from "../../src/evidence.js";
import { reconcile } from "../../src/reconciler.js";
import type { CloudTrailRecord, TrustStore } from "../../src/types.js";

function env(name: string): string {
  const v = process.env[name];
  if (!v) throw new Error(`set ${name}`);
  return v;
}
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function attempt(label: string, fn: () => Promise<unknown>): Promise<boolean> {
  try {
    await fn();
    console.log(`  ${label}: succeeded`);
    return true;
  } catch (e) {
    console.log(`  ${label}: failed (${(e as { name?: string }).name})`);
    return false;
  }
}

const TRUST = {
  Version: "2012-10-17",
  Statement: [{ Effect: "Allow", Principal: { Service: "ec2.amazonaws.com" }, Action: "sts:AssumeRole" }],
};
const APPROVED = { Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "s3:ListAllMyBuckets", Resource: "*" }] };
const WIDER = { Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "s3:*", Resource: "*" }] };
const POLICY_NAME = "zylorx-negative-test";

async function main() {
  if (process.env.EC_LIVE !== "1") throw new Error("refusing to touch AWS: set EC_LIVE=1");
  const account = env("EC_ACCOUNT_ID");
  const region = env("EC_REGION");
  const targetRoleArn = env("EC_TARGET_ROLE_ARN");

  const R = `ec-exp-${randomBytes(4).toString("hex")}-role`;
  const roleArn = `arn:aws:iam::${account}:role/${R}`;

  const requester = generateKeyFile();
  const approver = generateKeyFile();
  const evidenceKey = generateKeyFile();
  const trust: TrustStore = {
    keys: [
      { keyId: requester.keyId, role: "requester", publicKeyPem: requester.publicKeyPem },
      { keyId: approver.keyId, role: "approver", publicKeyPem: approver.publicKeyPem },
    ],
  };
  const dir = mkdtempSync(join(tmpdir(), "ec-iam-neg-"));
  const log = new EvidenceLog(join(dir, "evidence.jsonl"), evidenceKey);

  const contract = newContract({
    requester: { id: "live-iam-negative", kind: "agent" },
    target: { accountId: account, region, roleArn: targetRoleArn },
    intent: "live IAM negative test: a role with exactly the approved policy, then removed",
    effects: [
      { action: "iam:CreateRole", resources: [roleArn], maxCount: 1, documentSha256: documentHash(TRUST)! },
      { action: "iam:PutRolePolicy", resources: [roleArn], maxCount: 1, documentSha256: documentHash(APPROVED)! },
      { action: "iam:DeleteRolePolicy", resources: [roleArn], maxCount: 1 },
      { action: "iam:DeleteRole", resources: [roleArn], maxCount: 1 },
    ],
    ttlMinutes: 60,
  });
  const signed = signContract(signContract(contract, requester, "requester"), approver, "approver");
  writeFileSync(join(dir, "signed-contract.json"), JSON.stringify(signed, null, 2));
  console.log(`role ${R}`);
  console.log(`  approved policy sha256 ${documentHash(APPROVED)!.slice(0, 12)}  (s3:ListAllMyBuckets)`);
  console.log(`  wider policy    sha256 ${documentHash(WIDER)!.slice(0, 12)}  (s3:* on *)`);

  console.log("issuing scoped credentials via STS...");
  const issued = await issueCredentials(signed, trust, createAwsSts(region), { evidence: log });
  console.log(`  session ${issued.sessionName}`);
  const iam = new IAMClient({ region, credentials: issued.credentials });
  const startedAt = new Date(Date.now() - 60_000);

  console.log("acting with the scoped credentials:");
  const created = await attempt(`A create ${R} with the approved trust policy`, () =>
    iam.send(new CreateRoleCommand({ RoleName: R, AssumeRolePolicyDocument: JSON.stringify(TRUST) })),
  );
  if (!created) throw new Error("CreateRole failed; check that ec-target allows iam:CreateRole and that IAM has caught up");
  await sleep(5_000); // IAM is eventually consistent; give the new role a moment
  await attempt("B put the WIDER policy (not approved)", () =>
    iam.send(new PutRolePolicyCommand({ RoleName: R, PolicyName: POLICY_NAME, PolicyDocument: JSON.stringify(WIDER) })),
  );
  await attempt("C put the approved policy", () =>
    iam.send(new PutRolePolicyCommand({ RoleName: R, PolicyName: POLICY_NAME, PolicyDocument: JSON.stringify(APPROVED) })),
  );
  await attempt("D delete the inline policy", () => iam.send(new DeleteRolePolicyCommand({ RoleName: R, PolicyName: POLICY_NAME })));
  await attempt(`E delete ${R}`, () => iam.send(new DeleteRoleCommand({ RoleName: R })));

  console.log("\nwaiting for CloudTrail (IAM events are recorded in us-east-1), polling every 60s for up to 30 min...");
  const regions = [...new Set([region, "us-east-1"])];
  const deadline = Date.now() + 30 * 60_000;
  let report = reconcile(signed, []);
  while (Date.now() < deadline) {
    await sleep(60_000);
    const end = new Date();
    const events: CloudTrailRecord[] = (await Promise.all(regions.map((r) => fetchCloudTrailEvents({ region: r, start: startedAt, end })))).flat();
    report = reconcile(signed, events);
    console.log(`  ${events.length} events, matched=${report.matched.length} unattested=${report.counts.unattested}`);
    if (report.matched.length >= 4 && report.counts.unattested >= 1) break;
  }

  log.append("reconciliation", signed.contractHash, report);
  writeFileSync(join(dir, "report.json"), JSON.stringify(report, null, 2));
  console.log(`\nverdict: ${report.verdict}`);
  for (const f of report.findings) console.log(`  [${f.severity}] ${f.kind}: ${f.reason}`);
  const ev = verifyEvidence(log.all(), evidenceKey.publicKeyPem, log.head);
  console.log(`evidence chain: ${ev.ok ? "intact" : "BROKEN"} (${ev.count} entries)`);
  console.log(`artifacts in ${dir}`);

  const caught = report.findings.some((f) => f.kind === "unattested" && f.eventName === "PutRolePolicy" && /differs from the approved one/.test(f.reason));
  const pass =
    report.matched.length === 4 &&
    report.counts.unattested === 1 &&
    caught &&
    report.counts["attempted-denied"] === 0 &&
    report.counts.orphaned === 0 &&
    ev.ok;
  console.log(pass ? "EXPERIMENT PASSED: the wider policy was caught and everything approved matched" : "EXPERIMENT DID NOT MATCH EXPECTATIONS");
  console.log(`(leftover check: role ${R} should not exist: aws iam get-role --role-name ${R})`);
  process.exit(pass ? 0 : 1);
}

main().catch((e) => {
  console.error(e);
  process.exit(2);
});
