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
