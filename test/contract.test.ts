import assert from "node:assert/strict";
import { test } from "node:test";
import { signContract, verifyContract, hashContract, sessionNameFor } from "../src/contract.js";
import { generateKeyFile, signPayload, verifyPayload } from "../src/crypto.js";
import { approved, contractWith, keys } from "./helpers.js";
import type { EffectSpec } from "../src/types.js";

const bucket: EffectSpec = { action: "s3:CreateBucket", resources: ["arn:aws:s3:::acme-logs"], maxCount: 1 };

test("signature domain separation", () => {
  const k = generateKeyFile();
  const sig = signPayload(k.privateKeyPem, "purpose-a", { x: 1 });
  assert.ok(verifyPayload(k.publicKeyPem, "purpose-a", { x: 1 }, sig));
  assert.ok(!verifyPayload(k.publicKeyPem, "purpose-b", { x: 1 }, sig));
  assert.ok(!verifyPayload(k.publicKeyPem, "purpose-a", { x: 2 }, sig));
});

test("approved contract verifies", () => {
  const k = keys();
  const r = verifyContract(approved([bucket], k), k.trust);
  assert.deepEqual(r.errors, []);
  assert.ok(r.ok);
});

test("requester signature alone is not approval", () => {
  const k = keys();
  const s = signContract(contractWith([bucket]), k.requester, "requester");
  const r = verifyContract(s, k.trust);
  assert.ok(!r.ok);
  assert.match(r.errors.join(), /trusted approver/);
});

test("tampering with effects after signing is detected", () => {
  const k = keys();
  const s = approved([bucket], k);
  s.contract.effects[0]!.resources = ["arn:aws:s3:::*"];
  const r = verifyContract(s, k.trust);
  assert.ok(!r.ok);
  assert.match(r.errors.join(), /tampered/);
});

test("re-hashing a tampered contract invalidates the signatures", () => {
  const k = keys();
  const s = approved([bucket], k);
  s.contract.effects[0]!.maxCount = 99;
  s.contractHash = hashContract(s.contract);
  const r = verifyContract(s, k.trust);
  assert.ok(!r.ok);
  assert.match(r.errors.join(), /invalid/);
});

test("approver whose key is not trusted does not count", () => {
  const k = keys();
  const rogue = generateKeyFile();
  const s = signContract(approved([bucket], k), rogue, "approver");
  s.signatures = s.signatures.filter((x) => x.keyId !== k.approver.keyId);
  assert.ok(!verifyContract(s, k.trust).ok);
});

test("a key trusted only as requester cannot approve", () => {
  const k = keys();
  const s = signContract(contractWith([bucket]), k.requester, "approver");
  assert.ok(!verifyContract(s, k.trust).ok);
});

test("separation of duties: same key as requester and approver is refused", () => {
  const k = keys();
  const trust = { keys: [...k.trust.keys, { keyId: k.requester.keyId, role: "approver" as const, publicKeyPem: k.requester.publicKeyPem }] };
  const s = signContract(signContract(contractWith([bucket]), k.requester, "requester"), k.requester, "approver");
  const r = verifyContract(s, trust);
  assert.ok(!r.ok);
  assert.match(r.errors.join(), /separation of duties/);
});

test("expiry and not-yet-valid windows", () => {
  const k = keys();
  const now = new Date("2026-01-01T00:00:00Z");
  const s = approved([bucket], k, now);
  assert.ok(verifyContract(s, k.trust, { now: new Date("2026-01-01T00:30:00Z") }).ok);
  assert.match(verifyContract(s, k.trust, { now: new Date("2026-01-01T02:00:00Z") }).errors.join(), /expired/);
  assert.match(verifyContract(s, k.trust, { now: new Date("2025-12-31T23:00:00Z") }).errors.join(), /not yet valid/);
  assert.ok(verifyContract(s, k.trust, { now: new Date("2027-01-01T00:00:00Z"), ignoreWindow: true }).ok);
});

test("over-broad, unknown and non-ARN resources are rejected", () => {
  const k = keys();
  for (const bad of [
    { action: "s3:CreateBucket", resources: ["*"] },
    { action: "s3:CreateBucket", resources: ["my-bucket"] },
    { action: "s3:GetObject", resources: ["arn:aws:s3:::x/*"] },
    { action: "s3:CreateBucket", resources: [] },
    { action: "s3:CreateBucket", resources: ["arn:aws:s3:::x"], maxCount: 0 },
    // a document hash only makes sense for calls that send a document, and must be real hex
    { action: "s3:CreateBucket", resources: ["arn:aws:s3:::x"], documentSha256: "a".repeat(64) },
    { action: "iam:PutRolePolicy", resources: ["arn:aws:iam::1:role/r"], documentSha256: "not-a-hash" },
  ] as EffectSpec[]) {
    assert.ok(!verifyContract(approved([bad], k), k.trust).ok, JSON.stringify(bad));
  }
});

test("session name is derived from the contract hash", () => {
  const k = keys();
  const s = approved([bucket], k);
  assert.match(sessionNameFor(s.contractHash), /^ec-[0-9a-f]{32}$/);
});

test("wildcards in account/region, and whole resource types, are refused unless the change creates them", async () => {
  const { validateEffects } = await import("../src/contract.js");
  const errs = (e: EffectSpec) => validateEffects([e]).join("; ");
  assert.match(errs({ action: "iam:PutRolePolicy", resources: ["arn:aws:iam::*:role/app"], maxCount: 1 }), /account/);
  assert.match(errs({ action: "ec2:AuthorizeSecurityGroupIngress", resources: ["arn:aws:ec2:*:111122223333:security-group/sg-1"], maxCount: 1 }), /region/);
  assert.match(errs({ action: "iam:PutRolePolicy", resources: ["arn:aws:iam::111122223333:role/*"], maxCount: 1 }), /whole resource type/);
  assert.match(errs({ action: "s3:DeleteBucket", resources: ["arn:aws:s3:::*"], maxCount: 1 }), /whole resource type/);
  assert.match(errs({ action: "ec2:AuthorizeSecurityGroupIngress", resources: ["arn:aws:ec2:us-east-1:111122223333:security-group/*"], maxCount: 1 }), /whole resource type/);
  // fine: named, prefixed, new-only, or created with IDs not known in advance
  assert.equal(errs({ action: "iam:PutRolePolicy", resources: ["arn:aws:iam::111122223333:role/app"], maxCount: 1 }), "");
  assert.equal(errs({ action: "s3:CreateBucket", resources: ["arn:aws:s3:::acme-*"], maxCount: 1 }), "");
  assert.equal(errs({ action: "ec2:AuthorizeSecurityGroupIngress", resources: ["arn:aws:ec2:us-east-1:111122223333:security-group/*"], maxCount: 1, newResourcesOnly: true }), "");
  assert.equal(errs({ action: "ec2:RunInstances", resources: ["arn:aws:ec2:us-east-1:111122223333:instance/*"], maxCount: 1 }), "");
});

test("once trust.json lists a requester key, a requester signature from a different key is required", () => {
  const k = keys();
  const onlyApprover = signContract(contractWith([bucket]), k.approver, "approver");
  assert.match(verifyContract(onlyApprover, k.trust).errors.join(), /trusted requester/);
  assert.ok(verifyContract(approved([bucket], k), k.trust).ok);
  // no requester keys in the trust store: approver alone is enough (single-approver setups)
  const approverOnlyTrust = { keys: k.trust.keys.filter((x) => x.role !== "requester") };
  assert.ok(verifyContract(onlyApprover, approverOnlyTrust).ok);
});

test("a signature dated outside the contract's lifetime does not count", () => {
  const k = keys();
  const c = contractWith([bucket]);
  const late = signContract(c, k.approver, "approver", new Date(Date.parse(c.expiresAt) + 60_000));
  const approverOnlyTrust = { keys: k.trust.keys.filter((x) => x.role !== "requester") };
  const r = verifyContract(late, approverOnlyTrust, { ignoreWindow: true });
  assert.ok(!r.ok);
  assert.match(r.errors.join(), /outside the contract's validity window/);
});
