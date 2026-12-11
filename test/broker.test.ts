import assert from "node:assert/strict";
import { test } from "node:test";
import { buildSessionPolicy, issueCredentials, type AssumeRoleInput, type StsLike } from "../src/broker.js";
import { EvidenceLog } from "../src/evidence.js";
import { lookupAction } from "../src/catalog.js";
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
  assert.deepEqual(p.Statement.at(-1), { Sid: "NoObjectReads", Effect: "Deny", Action: ["s3:GetObject*"], Resource: ["*"] });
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
  assert.deepEqual(p.Statement.at(-1), { Sid: "NoObjectReads", Effect: "Deny", Action: ["s3:GetObject*"], NotResource: state });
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
