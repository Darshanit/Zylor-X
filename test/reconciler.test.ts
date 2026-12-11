import assert from "node:assert/strict";
import { test } from "node:test";
import { reconcile } from "../src/reconciler.js";
import { sessionNameFor } from "../src/contract.js";
import { documentHash } from "../src/catalog.js";
import { approved, ev, keys } from "./helpers.js";
import type { EffectSpec } from "../src/types.js";

const effects: EffectSpec[] = [
  { action: "s3:CreateBucket", resources: ["arn:aws:s3:::acme-*"], maxCount: 1 },
  { action: "ec2:TerminateInstances", resources: ["arn:aws:ec2:us-east-1:111122223333:instance/i-1"], maxCount: 1 },
];
const setup = () => {
  const signed = approved(effects, keys());
  return { signed, session: sessionNameFor(signed.contractHash) };
};
const create = (b: string) => ({ eventSource: "s3.amazonaws.com", eventName: "CreateBucket", requestParameters: { bucketName: b } });

test("everything inside the contract is clean; unused effects are reported", () => {
  const { signed, session } = setup();
  const r = reconcile(signed, [ev(create("acme-logs"), session), ev({ eventSource: "s3.amazonaws.com", eventName: "ListBuckets" }, session)]);
  assert.equal(r.verdict, "clean");
  assert.equal(r.matched.length, 1);
  assert.deepEqual(r.unusedEffects, [{ index: 1, action: "ec2:TerminateInstances" }]);
});

test("wrong resource is unattested", () => {
  const { signed, session } = setup();
  const r = reconcile(signed, [ev(create("evil-bucket"), session)]);
  assert.equal(r.verdict, "violations");
  assert.equal(r.findings[0]!.kind, "unattested");
});

test("action not in the contract is unattested", () => {
  const { signed, session } = setup();
  const e = ev({ eventSource: "rds.amazonaws.com", eventName: "DeleteDBInstance", requestParameters: { dBInstanceIdentifier: "prod" } }, session);
  const r = reconcile(signed, [e]);
  assert.equal(r.findings[0]!.kind, "unattested");
  assert.equal(r.findings[0]!.severity, "critical");
});

test("exceeding maxCount flags the extra call only", () => {
  const { signed, session } = setup();
  const t = Date.now();
  const r = reconcile(signed, [ev(create("acme-a"), session, new Date(t)), ev(create("acme-b"), session, new Date(t + 1000))]);
  assert.equal(r.matched.length, 1);
  assert.equal(r.findings.length, 1);
  assert.match(r.findings[0]!.reason, /maxCount/);
});

test("a multi-resource call is matched only if every resource is allowed", () => {
  const { signed, session } = setup();
  const e = ev({ eventSource: "ec2.amazonaws.com", eventName: "TerminateInstances", requestParameters: { instancesSet: { items: [{ instanceId: "i-1" }, { instanceId: "i-2" }] } } }, session);
  assert.equal(reconcile(signed, [e]).findings[0]!.kind, "unattested");
});

test("denied calls are attempted-denied, even read-only ones", () => {
  const { signed, session } = setup();
  const denied = ev({ eventSource: "iam.amazonaws.com", eventName: "AttachRolePolicy", requestParameters: { roleName: "admin" }, errorCode: "AccessDenied" }, session);
  const recon = ev({ eventSource: "iam.amazonaws.com", eventName: "ListUsers", errorCode: "AccessDenied" }, session);
  const r = reconcile(signed, [denied, recon]);
  assert.deepEqual(r.findings.map((f) => f.kind), ["attempted-denied", "attempted-denied"]);
});

test("unknown mutating API and undeterminable resources fail closed", () => {
  const { signed, session } = setup();
  const unknown = ev({ eventSource: "sqs.amazonaws.com", eventName: "DeleteQueue" }, session);
  const noRes = ev({ eventSource: "s3.amazonaws.com", eventName: "CreateBucket", requestParameters: {} }, session);
  const r = reconcile(signed, [unknown, noRes]);
  assert.deepEqual(r.findings.map((f) => f.kind), ["unattested", "unattested"]);
});

test("orphaned: the target role used outside any contract session", () => {
  const { signed, session } = setup();
  const sneaky = ev({ eventSource: "s3.amazonaws.com", eventName: "DeleteBucket", requestParameters: { bucketName: "prod-data" } }, "alice-laptop");
  const otherContract = ev(create("acme-z"), "ec-" + "f".repeat(32)); // belongs to some other contract
  const read = ev({ eventSource: "s3.amazonaws.com", eventName: "ListBuckets" }, "alice-laptop");
  const r = reconcile(signed, [sneaky, otherContract, read, ev(create("acme-ok"), session)]);
  assert.deepEqual(r.findings.map((f) => f.kind), ["orphaned"]);
  assert.equal(r.findings[0]!.severity, "critical");
});

test("orphaned events outside the contract window are ignored", () => {
  const { signed } = setup();
  const old = ev({ eventSource: "s3.amazonaws.com", eventName: "DeleteBucket", requestParameters: { bucketName: "x" } }, "bob", new Date(Date.now() - 10 * 24 * 3600_000));
  assert.equal(reconcile(signed, [old]).verdict, "clean");
});

test("other principals are out of scope; duplicate event ids are counted once", () => {
  const { signed, session } = setup();
  const stranger = ev(create("zzz"), "x");
  stranger.userIdentity = { type: "IAMUser", arn: "arn:aws:iam::111122223333:user/someone", principalId: "AIDA" };
  const a = ev(create("acme-a"), session);
  const r = reconcile(signed, [stranger, a, { ...a }]);
  assert.equal(r.verdict, "clean");
  assert.equal(r.eventsExamined, 2);
});

test("refuses to reconcile a tampered contract", () => {
  const { signed } = setup();
  signed.contract.effects[0]!.maxCount = 50;
  assert.throws(() => reconcile(signed, []), /tampered/);
});

test("a contract-approved teardown (block removal + bucket delete) reconciles clean", () => {
  const teardown: EffectSpec[] = [
    { action: "s3:PutBucketPublicAccessBlock", resources: ["arn:aws:s3:::demo-b"], maxCount: 1 },
    { action: "s3:DeleteBucket", resources: ["arn:aws:s3:::demo-b"], maxCount: 1 },
  ];
  const signed = approved(teardown, keys());
  const session = sessionNameFor(signed.contractHash);
  const r = reconcile(signed, [
    ev({ eventSource: "s3.amazonaws.com", eventName: "DeleteBucketPublicAccessBlock", requestParameters: { bucketName: "demo-b" } }, session),
    ev({ eventSource: "s3.amazonaws.com", eventName: "DeleteBucket", requestParameters: { bucketName: "demo-b" } }, session),
  ]);
  assert.equal(r.verdict, "clean");
  assert.equal(r.matched.length, 2);
  assert.deepEqual(r.unusedEffects, []);
});

test("IAM policy calls match only the approved document, whatever its formatting", () => {
  const perms = { Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "s3:ListAllMyBuckets", Resource: "*" }] };
  const role = "arn:aws:iam::111122223333:role/demo";
  const signed = approved([{ action: "iam:PutRolePolicy", resources: [role], maxCount: 2, documentSha256: documentHash(perms)! }], keys());
  const session = sessionNameFor(signed.contractHash);
  const put = (doc: string) => ev({ eventSource: "iam.amazonaws.com", eventName: "PutRolePolicy", requestParameters: { roleName: "demo", policyName: "p", policyDocument: doc } }, session);
  // same document, different key order and whitespace, and URL-encoded: both match
  const reordered = JSON.stringify({ Statement: [{ Resource: "*", Action: "s3:ListAllMyBuckets", Effect: "Allow" }], Version: "2012-10-17" }, null, 2);
  const ok = reconcile(signed, [put(reordered), put(encodeURIComponent(JSON.stringify(perms)))]);
  assert.equal(ok.verdict, "clean");
  assert.equal(ok.matched.length, 2);
  // a wider policy on the same role is caught even though action and role match
  const wider = JSON.stringify({ ...perms, Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] });
  const bad = reconcile(signed, [put(wider)]);
  assert.equal(bad.verdict, "violations");
  assert.equal(bad.findings[0]!.kind, "unattested");
  assert.match(bad.findings[0]!.reason, /differs from the approved one/);
});
