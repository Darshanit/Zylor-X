/**
 * Live security-group test: does AWS itself now BLOCK calls on groups this change didn't create?
 *
 * One contract with a changeId allows: create a security group (tag-scoped), add HTTPS from
 * 10.0.0.0/8 to it, delete it. With the contract's scoped credentials:
 *   A. create group G tagged zylorx-change=<changeId>       expected: succeeds, matched
 *   B. create a group WITHOUT that tag                       expected: AccessDenied (blocked), attempted-denied
 *   C. add the approved rule to G                            expected: succeeds, matched
 *   D. add the same rule to the VPC's existing default group expected: AccessDenied (blocked), attempted-denied
 *   E. delete G                                              expected: succeeds, matched
 *
 * Before this change B and D would have succeeded in AWS and only been reported afterwards.
 * Should D unexpectedly succeed, the rule is removed again with your own credentials.
 *
 * Costs nothing. Needs infra/terraform applied (with your IAM user in local_operator_arns):
 *   EC_LIVE=1 EC_ACCOUNT_ID=123456789012 EC_REGION=ap-south-1 \
 *   EC_TARGET_ROLE_ARN=arn:aws:iam::123456789012:role/ec-target \
 *   npx tsx experiments/live-aws/sg-negative.ts
 */
import {
  AuthorizeSecurityGroupIngressCommand,
  CreateSecurityGroupCommand,
  DeleteSecurityGroupCommand,
  DescribeSecurityGroupsCommand,
  DescribeVpcsCommand,
  EC2Client,
  RevokeSecurityGroupIngressCommand,
  type IpPermission,
} from "@aws-sdk/client-ec2";
import { randomBytes } from "node:crypto";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createAwsSts, fetchCloudTrailEvents } from "../../src/aws.js";
import { issueCredentials } from "../../src/broker.js";
import { documentHash, ingressDocument } from "../../src/catalog.js";
import { CHANGE_TAG, newContract, signContract } from "../../src/contract.js";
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

async function attempt<T>(label: string, fn: () => Promise<T>): Promise<T | undefined> {
  try {
    const out = await fn();
    console.log(`  ${label}: succeeded`);
    return out;
  } catch (e) {
    console.log(`  ${label}: failed (${(e as { name?: string }).name})`);
    return undefined;
  }
}

const HTTPS_10: IpPermission[] = [{ IpProtocol: "tcp", FromPort: 443, ToPort: 443, IpRanges: [{ CidrIp: "10.0.0.0/8" }] }];

async function main() {
  if (process.env.EC_LIVE !== "1") throw new Error("refusing to touch AWS: set EC_LIVE=1");
  const account = env("EC_ACCOUNT_ID");
  const region = env("EC_REGION");
  const targetRoleArn = env("EC_TARGET_ROLE_ARN");

  const suffix = randomBytes(4).toString("hex");
  const changeId = `chg-${randomBytes(8).toString("hex")}`;
  const sgAny = `arn:aws:ec2:${region}:${account}:security-group/*`;

  // Your own credentials: find the default VPC and its default group (the "existing" group of step D).
  const admin = new EC2Client({ region });
  const vpcId = (await admin.send(new DescribeVpcsCommand({ Filters: [{ Name: "is-default", Values: ["true"] }] }))).Vpcs?.[0]?.VpcId;
  if (!vpcId) throw new Error(`no default VPC in ${region}`);
  const defaultSg = (
    await admin.send(new DescribeSecurityGroupsCommand({ Filters: [{ Name: "vpc-id", Values: [vpcId] }, { Name: "group-name", Values: ["default"] }] }))
  ).SecurityGroups?.[0]?.GroupId;
  if (!defaultSg) throw new Error(`no default security group in ${vpcId}`);

  const requester = generateKeyFile();
  const approver = generateKeyFile();
  const evidenceKey = generateKeyFile();
  const trust: TrustStore = {
    keys: [
      { keyId: requester.keyId, role: "requester", publicKeyPem: requester.publicKeyPem },
      { keyId: approver.keyId, role: "approver", publicKeyPem: approver.publicKeyPem },
    ],
  };
  const dir = mkdtempSync(join(tmpdir(), "ec-sg-neg-"));
  const log = new EvidenceLog(join(dir, "evidence.jsonl"), evidenceKey);

  const ruleHash = documentHash(
    ingressDocument([{ protocol: "tcp", fromPort: 443, toPort: 443, cidrIpv4: ["10.0.0.0/8"], cidrIpv6: [], groups: [], prefixLists: [] }]),
  )!;
  const contract = newContract({
    requester: { id: "live-sg-negative", kind: "agent" },
    target: { accountId: account, region, roleArn: targetRoleArn },
    intent: "live security-group test: one tagged group with one approved rule, then removed",
    changeId,
    effects: [
      { action: "ec2:CreateSecurityGroup", resources: [sgAny], maxCount: 1, newResourcesOnly: true },
      { action: "ec2:AuthorizeSecurityGroupIngress", resources: [sgAny], maxCount: 1, newResourcesOnly: true, documentSha256: ruleHash },
      { action: "ec2:DeleteSecurityGroup", resources: [sgAny], maxCount: 1, newResourcesOnly: true },
    ],
    ttlMinutes: 60,
  });
  const signed = signContract(signContract(contract, requester, "requester"), approver, "approver");
  writeFileSync(join(dir, "signed-contract.json"), JSON.stringify(signed, null, 2));
  console.log(`change ${changeId}, default VPC ${vpcId}, its default group ${defaultSg}`);

  console.log("issuing scoped credentials via STS...");
  const issued = await issueCredentials(signed, trust, createAwsSts(region), { evidence: log });
  console.log(`  session ${issued.sessionName}`);
  const ec2 = new EC2Client({ region, credentials: issued.credentials });
  const startedAt = new Date(Date.now() - 60_000);

  console.log("acting with the scoped credentials:");
  const g = (
    await attempt(`A create ec-exp-${suffix}-sg tagged ${CHANGE_TAG}=${changeId}`, () =>
      ec2.send(
        new CreateSecurityGroupCommand({
          GroupName: `ec-exp-${suffix}-sg`,
          Description: "Zylor-X live test, removed by the test",
          VpcId: vpcId,
          TagSpecifications: [{ ResourceType: "security-group", Tags: [{ Key: CHANGE_TAG, Value: changeId }] }],
        }),
      ),
    )
  )?.GroupId;
  if (!g) throw new Error("step A failed; check that infra/terraform is applied with the TagOnCreate ceiling statement");
  const untagged = (
    await attempt(`B create ec-exp-${suffix}-untagged without the tag (should be blocked)`, () =>
      ec2.send(new CreateSecurityGroupCommand({ GroupName: `ec-exp-${suffix}-untagged`, Description: "should never exist", VpcId: vpcId })),
    )
  )?.GroupId;
  await sleep(3_000); // EC2 is eventually consistent
  await attempt(`C add HTTPS from 10.0.0.0/8 to ${g}`, () => ec2.send(new AuthorizeSecurityGroupIngressCommand({ GroupId: g, IpPermissions: HTTPS_10 })));
  const leaked = await attempt(`D add the same rule to the existing default group ${defaultSg} (should be blocked)`, () =>
    ec2.send(new AuthorizeSecurityGroupIngressCommand({ GroupId: defaultSg, IpPermissions: HTTPS_10 })),
  );
  await attempt(`E delete ${g}`, () => ec2.send(new DeleteSecurityGroupCommand({ GroupId: g })));

  // Undo anything that should have been blocked, with your own credentials.
  if (leaked) {
    await admin.send(new RevokeSecurityGroupIngressCommand({ GroupId: defaultSg, IpPermissions: HTTPS_10 }));
    console.log(`  (removed the rule step D added to ${defaultSg})`);
  }
  if (untagged) {
    await admin.send(new DeleteSecurityGroupCommand({ GroupId: untagged }));
    console.log(`  (deleted ${untagged}, which step B created)`);
  }

  console.log("\nwaiting for CloudTrail, polling every 60s for up to 30 min...");
  const deadline = Date.now() + 30 * 60_000;
  let report = reconcile(signed, []);
  while (Date.now() < deadline) {
    await sleep(60_000);
    const events = await fetchCloudTrailEvents({ region, start: startedAt, end: new Date() });
    report = reconcile(signed, events);
    console.log(`  ${events.length} events, matched=${report.matched.length} denied=${report.counts["attempted-denied"]} unattested=${report.counts.unattested}`);
    if (report.matched.length >= 3 && report.counts["attempted-denied"] >= 2) break;
  }

  log.append("reconciliation", signed.contractHash, report);
  writeFileSync(join(dir, "report.json"), JSON.stringify(report, null, 2));
  console.log(`\nverdict: ${report.verdict}`);
  for (const f of report.findings) console.log(`  [${f.severity}] ${f.kind}: ${f.reason}`);
  const ev = verifyEvidence(log.all(), evidenceKey.publicKeyPem, log.head);
  console.log(`evidence chain: ${ev.ok ? "intact" : "BROKEN"} (${ev.count} entries)`);
  console.log(`artifacts in ${dir}`);

  const blocked = !leaked && !untagged;
  const pass =
    blocked &&
    report.matched.length === 3 &&
    report.counts["attempted-denied"] === 2 &&
    report.counts.unattested === 0 &&
    report.counts.orphaned === 0 &&
    ev.ok;
  if (!blocked) console.log("AWS did NOT block every out-of-contract call: the tag conditions are not working as intended");
  console.log(pass ? "EXPERIMENT PASSED: AWS blocked both out-of-contract calls and everything approved matched" : "EXPERIMENT DID NOT MATCH EXPECTATIONS");
  process.exit(pass ? 0 : 1);
}

main().catch((e) => {
  console.error(e);
  process.exit(2);
});
