import assert from "node:assert/strict";
import { test } from "node:test";
import { buildSessionPolicy, issueCredentials, type AssumeRoleInput, type StsLike } from "../src/broker.js";
import { EvidenceLog } from "../src/evidence.js";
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

test("session policy allows exactly the contract's actions", () => {
  const k = keys();
  const p = buildSessionPolicy(approved(effects, k).contract);
  assert.deepEqual(p.Statement.map((s) => s.Action), [["s3:CreateBucket"], ["ec2:RunInstances"]]);
  assert.deepEqual(p.Statement[0]!.Resource, ["arn:aws:s3:::acme-logs"]);
  assert.ok(p.Statement[1]!.Resource.includes("arn:aws:ec2:*:*:subnet/*")); // RunInstances needs supporting resources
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
