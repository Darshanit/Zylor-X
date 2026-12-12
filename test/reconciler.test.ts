import assert from "node:assert/strict";
import { test } from "node:test";
import { reconcile } from "../src/reconciler.js";
import { sessionNameFor } from "../src/contract.js";
import { documentHash, ingressDocument } from "../src/catalog.js";
import { ACCOUNT, REGION, approved, ev, keys } from "./helpers.js";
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
  // Another "ec-*" session is not trusted as some other contract's: anyone holding the broker role
  // can pick that name. Both bypasses are reported.
  assert.deepEqual(r.findings.map((f) => f.kind), ["orphaned", "orphaned"]);
  assert.equal(r.findings[0]!.severity, "critical");
  assert.match(r.findings[1]!.reason, /not issued for this contract/);
});

test("orphaned: assuming the target role under any other session name is reported", () => {
  const { signed, session } = setup();
  const assume = (name: string) => ({
    eventID: `assume-${name}`,
    eventTime: new Date().toISOString(),
    eventSource: "sts.amazonaws.com",
    eventName: "AssumeRole",
    readOnly: true,
    userIdentity: { type: "AssumedRole", arn: `arn:aws:sts::${ACCOUNT}:assumed-role/zylorx-broker/GitHubActions` },
    requestParameters: { roleArn: signed.contract.target.roleArn, roleSessionName: name },
  });
  const r = reconcile(signed, [assume(session), assume("ec-attacker"), assume("laptop")]);
  assert.deepEqual(r.findings.map((f) => [f.kind, f.severity]), [
    ["orphaned", "high"],
    ["orphaned", "high"],
  ]);
});

test("issuing credentials for the same contract twice is reported", () => {
  const { signed, session } = setup();
  const assume = (id: string) => ({
    eventID: id,
    eventTime: new Date().toISOString(),
    eventSource: "sts.amazonaws.com",
    eventName: "AssumeRole",
    userIdentity: { type: "AssumedRole", arn: `arn:aws:sts::${ACCOUNT}:assumed-role/zylorx-broker/GitHubActions` },
    requestParameters: { roleArn: signed.contract.target.roleArn, roleSessionName: session },
  });
  assert.equal(reconcile(signed, [assume("a")]).findings.length, 0);
  const r = reconcile(signed, [assume("a"), assume("b")]);
  assert.deepEqual(r.findings.map((f) => [f.kind, f.severity]), [["orphaned", "medium"]]);
  assert.match(r.findings[0]!.reason, /issued again/);
});

test("a session named like this contract's but on another role is not this contract's session", () => {
  const { signed, session } = setup();
  const impostor = ev(create("acme-x"), session);
  impostor.userIdentity = { type: "AssumedRole", arn: `arn:aws:sts::${ACCOUNT}:assumed-role/other-role/${session}`, principalId: `AROAOTHER:${session}` };
  const r = reconcile(signed, [impostor]);
  assert.equal(r.matched.length, 0);
  assert.equal(r.verdict, "clean"); // not the target role: out of scope, and it adds nothing to "created"
});

test("iam:AttachRolePolicy only matches the approved managed policy", () => {
  const k = keys();
  const roleArn = `arn:aws:iam::${ACCOUNT}:role/app`;
  const signed = approved(
    [{ action: "iam:AttachRolePolicy", resources: [roleArn], maxCount: 2, policyArns: ["arn:aws:iam::aws:policy/ReadOnlyAccess"] }],
    k,
  );
  const session = sessionNameFor(signed.contractHash);
  const attach = (policyArn: string) =>
    ev({ eventSource: "iam.amazonaws.com", eventName: "AttachRolePolicy", requestParameters: { roleName: "app", policyArn } }, session);
  const r = reconcile(signed, [attach("arn:aws:iam::aws:policy/ReadOnlyAccess"), attach("arn:aws:iam::aws:policy/AdministratorAccess")]);
  assert.equal(r.matched.length, 1);
  assert.deepEqual(r.findings.map((f) => f.kind), ["unattested"]);
  assert.match(r.findings[0]!.reason, /AdministratorAccess/);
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

test("new-resources-only effects: the session's own new group is fine, an existing group is not; rules must match", () => {
  const sgAny = `arn:aws:ec2:${REGION}:${ACCOUNT}:security-group/*`;
  const https10 = ingressDocument([{ protocol: "tcp", fromPort: 443, toPort: 443, cidrIpv4: ["10.0.0.0/8"], cidrIpv6: [], groups: [], prefixLists: [] }]);
  const signed = approved(
    [
      { action: "ec2:CreateSecurityGroup", resources: [sgAny], maxCount: 1, newResourcesOnly: true },
      { action: "ec2:RevokeSecurityGroupEgress", resources: [sgAny], maxCount: 1, newResourcesOnly: true },
      { action: "ec2:AuthorizeSecurityGroupIngress", resources: [sgAny], maxCount: 2, newResourcesOnly: true, documentSha256: documentHash(https10)! },
    ],
    keys(),
  );
  const s = sessionNameFor(signed.contractHash);
  const perm = (cidr: string, port: number) => ({ items: [{ ipProtocol: "tcp", fromPort: port, toPort: port, ipRanges: { items: [{ cidrIp: cidr }] }, ipv6Ranges: {}, groups: {}, prefixListIds: {} }] });
  const create = ev({ eventSource: "ec2.amazonaws.com", eventName: "CreateSecurityGroup", requestParameters: { groupName: "demo" }, responseElements: { groupId: "sg-new" } }, s);
  const revoke = ev({ eventSource: "ec2.amazonaws.com", eventName: "RevokeSecurityGroupEgress", requestParameters: { groupId: "sg-new" } }, s);
  const okRule = ev({ eventSource: "ec2.amazonaws.com", eventName: "AuthorizeSecurityGroupIngress", requestParameters: { groupId: "sg-new", ipPermissions: perm("10.0.0.0/8", 443) } }, s);
  const clean = reconcile(signed, [create, revoke, okRule]);
  assert.equal(clean.verdict, "clean");
  assert.equal(clean.matched.length, 3);

  // same approved rule, but on a group that already existed (say, production): caught
  const otherGroup = ev({ eventSource: "ec2.amazonaws.com", eventName: "AuthorizeSecurityGroupIngress", requestParameters: { groupId: "sg-prod", ipPermissions: perm("10.0.0.0/8", 443) } }, s);
  const r1 = reconcile(signed, [create, revoke, otherGroup]);
  assert.equal(r1.counts.unattested, 1);
  assert.match(r1.findings[0]!.reason, /did not create/);

  // right group, wider rule (SSH from anywhere): caught
  const sshWorld = ev({ eventSource: "ec2.amazonaws.com", eventName: "AuthorizeSecurityGroupIngress", requestParameters: { groupId: "sg-new", ipPermissions: perm("0.0.0.0/0", 22) } }, s);
  const r2 = reconcile(signed, [create, revoke, sshWorld]);
  assert.equal(r2.counts.unattested, 1);
  assert.match(r2.findings[0]!.reason, /rule set .* differs from the approved one/);
});

test("Terraform's two default-egress removals (real CloudTrail shapes, 2026-12-11) match exactly once each", () => {
  const sgAny = `arn:aws:ec2:${REGION}:${ACCOUNT}:security-group/*`;
  const allTraffic = (v4: string[], v6: string[]) =>
    documentHash(ingressDocument([{ protocol: "-1", fromPort: 0, toPort: 0, cidrIpv4: v4, cidrIpv6: v6, groups: [], prefixLists: [] }]))!;
  const signed = approved(
    [
      { action: "ec2:CreateSecurityGroup", resources: [sgAny], maxCount: 1, newResourcesOnly: true },
      { action: "ec2:RevokeSecurityGroupEgress", resources: [sgAny], maxCount: 1, newResourcesOnly: true, documentSha256: allTraffic(["0.0.0.0/0"], []) },
      { action: "ec2:RevokeSecurityGroupEgress", resources: [sgAny], maxCount: 1, newResourcesOnly: true, documentSha256: allTraffic([], ["::/0"]) },
    ],
    keys(),
  );
  const s = sessionNameFor(signed.contractHash);
  const g = "sg-0eb7d301f7adf3e39";
  const create = ev({ eventSource: "ec2.amazonaws.com", eventName: "CreateSecurityGroup", requestParameters: { groupName: "zylorx-demo" }, responseElements: { groupId: g } }, s);
  // requestParameters copied from the live events
  const v4 = ev(
    {
      eventSource: "ec2.amazonaws.com",
      eventName: "RevokeSecurityGroupEgress",
      requestParameters: { groupId: g, ipPermissions: { items: [{ ipProtocol: "-1", fromPort: 0, toPort: 0, groups: {}, ipRanges: { items: [{ cidrIp: "0.0.0.0/0" }] }, ipv6Ranges: {}, prefixListIds: {} }] } },
    },
    s,
  );
  const v6 = ev(
    {
      eventSource: "ec2.amazonaws.com",
      eventName: "RevokeSecurityGroupEgress",
      requestParameters: { groupId: g, ipPermissions: { items: [{ ipProtocol: "-1", fromPort: 0, toPort: 0, groups: {}, ipRanges: {}, ipv6Ranges: { items: [{ cidrIpv6: "::/0" }] }, prefixListIds: {} }] } },
    },
    s,
  );
  const r = reconcile(signed, [create, v4, v6]);
  assert.equal(r.verdict, "clean");
  assert.equal(r.matched.length, 3);
  // a third removal (say, of a real egress rule someone added) is not covered
  const extra = ev(
    {
      eventSource: "ec2.amazonaws.com",
      eventName: "RevokeSecurityGroupEgress",
      requestParameters: { groupId: g, ipPermissions: { items: [{ ipProtocol: "tcp", fromPort: 443, toPort: 443, ipRanges: { items: [{ cidrIp: "10.0.0.0/8" }] } }] } },
    },
    s,
  );
  assert.equal(reconcile(signed, [create, v4, v6, extra]).counts.unattested, 1);
});

test("public access block: approving 'block on' does not cover 'block off' or removing it (real CloudTrail shapes)", async () => {
  const { contractFromPlan } = await import("../src/terraform.js");
  const k = keys();
  const bucket = "zylorx-demo-667961682170-ap-south-1";
  const plan = (actions: string[], before: unknown, after: unknown) => ({
    resource_changes: [{ address: "aws_s3_bucket_public_access_block.demo", type: "aws_s3_bucket_public_access_block", change: { actions, before, after, after_unknown: {} } }],
  });
  const on = { bucket, block_public_acls: true, block_public_policy: true, ignore_public_acls: true, restrict_public_buckets: true };
  const make = (p: ReturnType<typeof plan>) =>
    contractFromPlan(p as never, { accountId: ACCOUNT, region: REGION, roleArn: `arn:aws:iam::${ACCOUNT}:role/ec-target`, requester: { id: "ci", kind: "pipeline" }, intent: "t", planSha256: "0".repeat(64) }).contract;
  const create = make(plan(["create"], null, on));
  const teardown = make(plan(["delete"], on, null));
  assert.ok(create.effects[0]!.documentSha256);
  assert.notEqual(create.effects[0]!.documentSha256, teardown.effects[0]!.documentSha256);

  // event shapes copied from CloudTrail (2026-12-12, ap-south-1)
  const put = (settings: Record<string, boolean>) => ({
    eventSource: "s3.amazonaws.com",
    eventName: "PutBucketPublicAccessBlock",
    requestParameters: { publicAccessBlock: "", bucketName: bucket, PublicAccessBlockConfiguration: { xmlns: "http://s3.amazonaws.com/doc/2006-03-01/", ...settings } },
  });
  const del = { eventSource: "s3.amazonaws.com", eventName: "DeleteBucketPublicAccessBlock", requestParameters: { publicAccessBlock: "", bucketName: bucket } };
  const allOn = { RestrictPublicBuckets: true, BlockPublicPolicy: true, BlockPublicAcls: true, IgnorePublicAcls: true };

  const signedCreate = approved(create.effects, k);
  const s1 = sessionNameFor(signedCreate.contractHash);
  assert.equal(reconcile(signedCreate, [ev(put(allOn), s1)]).verdict, "clean");
  assert.equal(reconcile(signedCreate, [ev(put({ ...allOn, BlockPublicPolicy: false }), s1)]).verdict, "violations");
  assert.equal(reconcile(signedCreate, [ev(del, s1)]).verdict, "violations");

  const signedTeardown = approved(teardown.effects, k);
  const s2 = sessionNameFor(signedTeardown.contractHash);
  assert.equal(reconcile(signedTeardown, [ev(del, s2)]).verdict, "clean");
  assert.equal(reconcile(signedTeardown, [ev(put({ ...allOn, BlockPublicAcls: false }), s2)]).verdict, "violations");
});
