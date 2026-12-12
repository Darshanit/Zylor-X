import assert from "node:assert/strict";
import { test } from "node:test";
import { buildSessionPolicy, issueCredentials, type AssumeRoleInput, type StsLike } from "../src/broker.js";
import { EvidenceLog } from "../src/evidence.js";
import { lookupAction } from "../src/catalog.js";
import { newContract, signContract } from "../src/contract.js";
import { approved, keys, ROLE_ARN } from "./helpers.js";
import type { EffectSpec } from "../src/types.js";

const effects: EffectSpec[] = [
  { action: "s3:CreateBucket", resources: ["arn:aws:s3:::acme-logs"], maxCount: 1 },
  { action: "ec2:RunInstances", resources: ["arn:aws:ec2:us-east-1:111122223333:instance/*"], maxCount: 2 },
];

function mockSts() {
  const calls: AssumeRoleInput[] = [];
  const sts: StsLike = {
    async assumeRole(input) {
      calls.push(input);
      return { accessKeyId: "ASIA...", secretAccessKey: "secret", sessionToken: "token", expiration: new Date(Date.now() + input.DurationSeconds * 1000) };
    },
  };
  return { sts, calls };
}

test("session policy allows exactly the contract's mutating actions, plus reads", () => {
  const k = keys();
  const p = buildSessionPolicy(approved(effects, k).contract);
  const allows = p.Statement.filter((s) => s.Effect === "Allow" && s.Sid !== "ReadOnly");
  assert.deepEqual(allows.map((s) => s.Action), [["s3:CreateBucket"], ["ec2:RunInstances"]]);
  assert.deepEqual(allows[0]!.Resource, ["arn:aws:s3:::acme-logs"]);
  assert.ok(allows[1]!.Resource!.includes("arn:aws:ec2:*:*:subnet/*")); // RunInstances needs supporting resources
  // every action in the read-only statement is a read
  const ro = p.Statement.find((s) => s.Sid === "ReadOnly")!;
  assert.ok(ro.Action.every((a) => /:(Get|List|Describe)\*$/.test(a)));
  // bucket contents stay unreadable
  assert.deepEqual(p.Statement.find((s) => s.Sid === "NoObjectReads"), { Sid: "NoObjectReads", Effect: "Deny", Action: ["s3:GetObject*", "s3:GetDataAccess"], Resource: ["*"] });
});

test("session policy can include Terraform state objects and still blocks other object reads", () => {
  const k = keys();
  const state = ["arn:aws:s3:::acme-tfstate/app/*"];
  const p = buildSessionPolicy(approved(effects, k).contract, { stateObjects: state });
  assert.deepEqual(p.Statement.find((s) => s.Sid === "TerraformState"), {
    Sid: "TerraformState",
    Effect: "Allow",
    Action: ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
    Resource: state,
  });
  assert.deepEqual(p.Statement.find((s) => s.Sid === "NoObjectReads"), { Sid: "NoObjectReads", Effect: "Deny", Action: ["s3:GetObject*", "s3:GetDataAccess"], NotResource: state });
  assert.throws(() => buildSessionPolicy(approved(effects, k).contract, { stateObjects: ["*"] }), /S3 object ARN/);
  assert.throws(() => buildSessionPolicy(approved(effects, k).contract, { stateObjects: ["arn:aws:s3:::acme-tfstate"] }), /S3 object ARN/);
});

test("issues credentials bound to the contract session and logs evidence", async () => {
  const k = keys();
  const { sts, calls } = mockSts();
  const log = new EvidenceLog(undefined, k.evidence);
  const signed = approved(effects, k);
  const out = await issueCredentials(signed, k.trust, sts, { evidence: log });
  assert.equal(calls.length, 1);
  assert.equal(calls[0]!.RoleArn, ROLE_ARN);
  assert.equal(calls[0]!.RoleSessionName, out.sessionName);
  assert.equal(calls[0]!.DurationSeconds, 900);
  assert.deepEqual(JSON.parse(calls[0]!.Policy), out.policy);
  assert.equal(log.all()[0]!.type, "credentials-issued");
});

test("refuses unapproved, tampered and expired contracts without calling STS", async () => {
  const k = keys();
  const { sts, calls } = mockSts();
  const log = new EvidenceLog(undefined, k.evidence);

  const tampered = approved(effects, k);
  tampered.contract.effects[0]!.resources = ["arn:aws:s3:::other"];
  await assert.rejects(issueCredentials(tampered, k.trust, sts, { evidence: log }), /rejected/);

  const old = approved(effects, k, new Date(Date.now() - 3 * 3600_000));
  await assert.rejects(issueCredentials(old, k.trust, sts), /expired/);

  assert.equal(calls.length, 0);
  assert.equal(log.all()[0]!.type, "issuance-refused");
});

test("refuses a session policy that would not fit in STS limits", async () => {
  const k = keys();
  const many: EffectSpec[] = Array.from({ length: 40 }, (_, i) => ({ action: "s3:CreateBucket", resources: [`arn:aws:s3:::bucket-number-${i}`] }));
  await assert.rejects(issueCredentials(approved(many, k), k.trust, mockSts().sts), /split the change/);
});

test("effects that differ only in reconcile-time checks share one session-policy statement", () => {
  const k = keys();
  const sg = "arn:aws:ec2:us-east-1:111122223333:security-group/*";
  const p = buildSessionPolicy(
    approved(
      [
        { action: "ec2:RevokeSecurityGroupEgress", resources: [sg], maxCount: 1, newResourcesOnly: true, documentSha256: "a".repeat(64) },
        { action: "ec2:RevokeSecurityGroupEgress", resources: [sg], maxCount: 1, newResourcesOnly: true, documentSha256: "b".repeat(64) },
      ],
      k,
    ).contract,
  );
  assert.equal(p.Statement.filter((s) => s.Action.includes("ec2:RevokeSecurityGroupEgress")).length, 1);
});

test("merging statements by resource set grants exactly the same (action, resource) pairs", () => {
  const k = keys();
  const b = "arn:aws:s3:::acme-logs";
  const r = "arn:aws:iam::111122223333:role/app";
  const sg = "arn:aws:ec2:us-east-1:111122223333:security-group/*";
  const effects: EffectSpec[] = [
    { action: "s3:CreateBucket", resources: [b], maxCount: 1 },
    { action: "s3:PutBucketPublicAccessBlock", resources: [b], maxCount: 1 },
    { action: "iam:CreateRole", resources: [r], maxCount: 1 },
    { action: "iam:PutRolePolicy", resources: [r], maxCount: 1 },
    { action: "ec2:CreateSecurityGroup", resources: [sg], maxCount: 1, newResourcesOnly: true },
    { action: "ec2:AuthorizeSecurityGroupIngress", resources: [sg], maxCount: 1, newResourcesOnly: true },
  ];
  const p = buildSessionPolicy(approved(effects, k).contract);
  const granted = new Set<string>();
  for (const st of p.Statement.filter((s) => s.Effect === "Allow" && !s.Sid)) for (const a of st.Action) for (const res of st.Resource!) granted.add(`${a} ${res}`);
  const expected = new Set<string>();
  for (const e of effects) for (const res of [...e.resources, ...(lookupAction(e.action)!.supportingResources ?? [])]) expected.add(`${e.action} ${res}`);
  assert.deepEqual([...granted].sort(), [...expected].sort());
  // and it is smaller: bucket and role actions each share one statement
  assert.equal(p.Statement.filter((s) => s.Effect === "Allow" && !s.Sid).length, 4);
});

test("with a changeId, new-resource effects are tag-scoped so AWS refuses other resources", () => {
  const k = keys();
  const sg = "arn:aws:ec2:us-east-1:111122223333:security-group/*";
  const contract = newContract({
    requester: { id: "ci", kind: "pipeline" },
    target: { accountId: "111122223333", region: "us-east-1", roleArn: ROLE_ARN },
    intent: "new group",
    changeId: "chg-0001-abcd",
    effects: [
      { action: "ec2:CreateSecurityGroup", resources: [sg], maxCount: 1, newResourcesOnly: true },
      { action: "ec2:AuthorizeSecurityGroupIngress", resources: [sg], maxCount: 1, newResourcesOnly: true },
      { action: "ec2:DeleteSecurityGroup", resources: ["arn:aws:ec2:us-east-1:111122223333:security-group/sg-1"], maxCount: 1 },
    ],
  });
  const p = buildSessionPolicy(signContract(contract, k.approver, "approver").contract);
  const find = (action: string, resource: string) => p.Statement.filter((s) => s.Effect === "Allow" && s.Action.includes(action) && s.Resource?.includes(resource));
  // creating requires the change tag in the request
  assert.deepEqual(find("ec2:CreateSecurityGroup", sg)[0]!.Condition, { StringEquals: { "aws:RequestTag/zylorx-change": "chg-0001-abcd" } });
  // the VPC it goes into is a supporting resource, without the tag condition
  assert.equal(find("ec2:CreateSecurityGroup", "arn:aws:ec2:*:*:vpc/*")[0]!.Condition, undefined);
  // tagging is allowed only as part of that create call, with that value
  assert.deepEqual(find("ec2:CreateTags", sg)[0]!.Condition, {
    StringEquals: { "ec2:CreateAction": "CreateSecurityGroup", "aws:RequestTag/zylorx-change": "chg-0001-abcd" },
  });
  // later calls only work on groups already carrying the tag
  assert.deepEqual(find("ec2:AuthorizeSecurityGroupIngress", sg)[0]!.Condition, { StringEquals: { "aws:ResourceTag/zylorx-change": "chg-0001-abcd" } });
  // an effect on an exact, existing group is not tag-scoped
  assert.equal(find("ec2:DeleteSecurityGroup", "arn:aws:ec2:us-east-1:111122223333:security-group/sg-1")[0]!.Condition, undefined);
  // no unconditioned grant of the new-resource actions on the wildcard
  for (const a of ["ec2:CreateSecurityGroup", "ec2:AuthorizeSecurityGroupIngress", "ec2:CreateTags"]) {
    assert.ok(find(a, sg).every((s) => s.Condition), a);
  }
});

test("without a changeId the policy is unchanged (no tag conditions)", () => {
  const k = keys();
  const sg = "arn:aws:ec2:us-east-1:111122223333:security-group/*";
  const p = buildSessionPolicy(approved([{ action: "ec2:CreateSecurityGroup", resources: [sg], maxCount: 1, newResourcesOnly: true }], k).contract);
  assert.ok(p.Statement.filter((s) => s.Effect === "Allow").every((s) => !s.Condition));
});

test("sessions are denied everything outside the contract's region and us-east-1", () => {
  const k = keys();
  const deny = (region: string) => {
    const c = approved(effects, k).contract;
    return buildSessionPolicy({ ...c, target: { ...c.target, region } }).Statement.find((s) => s.Sid === "Regions");
  };
  assert.deepEqual(deny("ap-south-1"), {
    Sid: "Regions",
    Effect: "Deny",
    Action: ["*"],
    Resource: ["*"],
    Condition: { StringNotEquals: { "aws:RequestedRegion": ["ap-south-1", "us-east-1"] } },
  });
  assert.deepEqual(deny("us-east-1")!.Condition, { StringNotEquals: { "aws:RequestedRegion": "us-east-1" } });
});

test("changeId format is validated", () => {
  assert.throws(() =>
    newContract({ requester: { id: "x", kind: "pipeline" }, target: { accountId: "1", region: "r", roleArn: ROLE_ARN }, intent: "x", effects: [], changeId: "bad id!" }),
  );
});

test("read-only access covers only the contract's services, plus S3 for Terraform state", () => {
  const k = keys();
  const p = buildSessionPolicy(approved([{ action: "iam:CreateRole", resources: ["arn:aws:iam::111122223333:role/x"], maxCount: 1 }], k).contract);
  const reads = p.Statement.find((s) => s.Sid === "ReadOnly")!.Action;
  assert.ok(reads.length > 0);
  assert.ok(reads.every((a) => a.startsWith("iam:") || a.startsWith("s3:")), reads.join(","));
});

test("iam:AttachRolePolicy is limited to the listed managed policies, and refused without them", () => {
  const role = "arn:aws:iam::111122223333:role/app";
  const ro = "arn:aws:iam::aws:policy/ReadOnlyAccess";
  const contract = (e: EffectSpec) => newContract({ requester: { id: "ci", kind: "pipeline" }, target: { accountId: "111122223333", region: "us-east-1", roleArn: ROLE_ARN }, intent: "t", effects: [e] });
  const p = buildSessionPolicy(contract({ action: "iam:AttachRolePolicy", resources: [role], maxCount: 1, policyArns: [ro] }));
  const st = p.Statement.find((s) => (s.Action as string[]).includes("iam:AttachRolePolicy"))!;
  assert.deepEqual(st.Condition, { ArnEquals: { "iam:PolicyARN": [ro] } });
  assert.throws(() => buildSessionPolicy(contract({ action: "iam:AttachRolePolicy", resources: [role], maxCount: 1 })), /policyArns/);
  assert.throws(() => buildSessionPolicy(contract({ action: "iam:AttachRolePolicy", resources: [role], maxCount: 1, policyArns: ["arn:aws:iam::aws:policy/*"] })), /policyArns/);
});

test("usableSeconds adds a deadline: the session is denied everything after it", async () => {
  const k = keys();
  const { sts, calls } = mockSts();
  const now = new Date("2026-12-12T15:00:00.400Z");
  const signed = approved(effects, k, new Date(now.getTime() - 60_000));
  const out = await issueCredentials(signed, k.trust, sts, { now, usableSeconds: 300 });
  const st = out.policy.Statement.find((s) => s.Sid === "Until");
  assert.deepEqual(st, { Sid: "Until", Effect: "Deny", Action: ["*"], Resource: ["*"], Condition: { DateGreaterThan: { "aws:CurrentTime": "2026-12-12T15:05:00Z" } } });
  assert.equal(out.usableUntil, "2026-12-12T15:05:00.000Z");
  assert.equal(calls[0]!.DurationSeconds, 900); // STS minimum; the deadline cuts it short
  // without a deadline, usable until the credentials expire
  const plain = await issueCredentials(signed, k.trust, sts, { now });
  assert.equal(plain.usableUntil, plain.credentials.expiration.toISOString());
  assert.ok(!plain.policy.Statement.some((s) => s.Sid === "Until"));
  for (const bad of [30, 901, 1.5]) await assert.rejects(issueCredentials(signed, k.trust, sts, { now, usableSeconds: bad }), /usableSeconds/);
});
