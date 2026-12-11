import assert from "node:assert/strict";
import { test } from "node:test";
import { contractFromPlan, type TfPlan } from "../src/terraform.js";
import { documentHash } from "../src/catalog.js";
import { verifyContract, signContract } from "../src/contract.js";
import { ACCOUNT, REGION, ROLE_ARN, keys } from "./helpers.js";

const opts = { accountId: ACCOUNT, region: REGION, roleArn: ROLE_ARN, requester: { id: "gha", kind: "pipeline" as const }, intent: "deploy", planSha256: "abc" };
const rc = (address: string, type: string, actions: string[], before: any, after: any, after_unknown: any = {}) => ({
  address, type, mode: "managed", change: { actions, before, after, after_unknown },
});

test("maps creates, deletes and replaces to catalog actions with counts", () => {
  const plan: TfPlan = {
    resource_changes: [
      rc("aws_s3_bucket.logs", "aws_s3_bucket", ["create"], null, { bucket: "acme-logs" }),
      rc("aws_s3_bucket_policy.logs", "aws_s3_bucket_policy", ["create"], null, { bucket: "acme-logs", policy: '{"Version":"2012-10-17","Statement":[]}' }),
      rc("aws_instance.a[0]", "aws_instance", ["create"], null, {}, { id: true }),
      rc("aws_instance.a[1]", "aws_instance", ["create"], null, {}, { id: true }),
      rc("aws_instance.old", "aws_instance", ["delete"], { id: "i-123" }, null),
      rc("aws_dynamodb_table.t", "aws_dynamodb_table", ["delete"], { name: "t" }, null),
      rc("aws_s3_bucket.same", "aws_s3_bucket", ["no-op"], {}, {}),
      { address: "data.aws_caller_identity.me", type: "aws_caller_identity", mode: "data", change: { actions: ["read"] } },
    ],
  };
  const r = contractFromPlan(plan, opts);
  const byAction = Object.fromEntries(r.contract.effects.map((e) => [e.action, e]));
  assert.deepEqual(byAction["s3:CreateBucket"], { action: "s3:CreateBucket", resources: ["arn:aws:s3:::acme-logs"], maxCount: 1 });
  assert.equal(byAction["ec2:RunInstances"]!.maxCount, 2);
  assert.deepEqual(byAction["ec2:RunInstances"]!.resources, [`arn:aws:ec2:${REGION}:${ACCOUNT}:instance/*`]);
  assert.deepEqual(byAction["ec2:TerminateInstances"]!.resources, [`arn:aws:ec2:${REGION}:${ACCOUNT}:instance/i-123`]);
  assert.deepEqual(byAction["dynamodb:DeleteTable"]!.resources, [`arn:aws:dynamodb:${REGION}:${ACCOUNT}:table/t`]);
  assert.deepEqual(r.broad.sort(), ["aws_instance.a[0]", "aws_instance.a[1]"]);
  assert.deepEqual(r.unsupported, []);
  assert.equal(r.contract.source?.planSha256, "abc");
});

test("destroying a bucket and its public access block maps to two exact effects", () => {
  const plan: TfPlan = {
    resource_changes: [
      rc("aws_s3_bucket_public_access_block.demo", "aws_s3_bucket_public_access_block", ["delete"], { bucket: "demo-b" }, null),
      rc("aws_s3_bucket.demo", "aws_s3_bucket", ["delete"], { bucket: "demo-b" }, null),
    ],
  };
  const r = contractFromPlan(plan, opts);
  assert.deepEqual(
    r.contract.effects.map((e) => [e.action, e.resources, e.maxCount]).sort(),
    [
      ["s3:DeleteBucket", ["arn:aws:s3:::demo-b"], 1],
      ["s3:PutBucketPublicAccessBlock", ["arn:aws:s3:::demo-b"], 1],
    ],
  );
  assert.deepEqual(r.unsupported, []);
  assert.deepEqual(r.broad, []);
});

test("unsupported operations are reported, never silently dropped", () => {
  const plan: TfPlan = {
    resource_changes: [
      rc("aws_sqs_queue.q", "aws_sqs_queue", ["create"], null, {}),
      rc("aws_iam_user.u", "aws_iam_user", ["delete"], { name: "u" }, null),
    ],
  };
  const r = contractFromPlan(plan, opts);
  assert.deepEqual(r.unsupported.map((u) => u.address), ["aws_sqs_queue.q", "aws_iam_user.u"]);
  assert.equal(r.contract.effects.length, 0);
});

test("a replace is delete + create: unsupported halves are still reported", () => {
  const plan: TfPlan = { resource_changes: [rc("aws_dynamodb_table.t", "aws_dynamodb_table", ["delete", "create"], { name: "t" }, { name: "t" })] };
  const r = contractFromPlan(plan, opts);
  assert.deepEqual(r.contract.effects.map((e) => e.action), ["dynamodb:DeleteTable"]);
  assert.deepEqual(r.unsupported.map((u) => u.operation), ["create"]);
});

test("only ingress security group rules are mapped; unknown group ids become a wildcard", () => {
  const plan: TfPlan = {
    resource_changes: [
      rc("aws_security_group_rule.in", "aws_security_group_rule", ["create"], null, { type: "ingress" }, { security_group_id: true }),
      rc("aws_security_group_rule.out", "aws_security_group_rule", ["create"], null, { type: "egress" }),
    ],
  };
  const r = contractFromPlan(plan, opts);
  assert.equal(r.contract.effects.length, 1);
  assert.equal(r.contract.effects[0]!.action, "ec2:AuthorizeSecurityGroupIngress");
  assert.deepEqual(r.broad, ["aws_security_group_rule.in"]);
});

test("a generated contract can be signed and verified", () => {
  const k = keys();
  const plan: TfPlan = { resource_changes: [rc("aws_s3_bucket.b", "aws_s3_bucket", ["create"], null, { bucket: "acme-b" })] };
  const s = signContract(signContract(contractFromPlan(plan, opts).contract, k.requester, "requester"), k.approver, "approver");
  assert.ok(verifyContract(s, k.trust).ok);
});

test("IAM role and inline policy bind the exact policy documents", () => {
  const trust = { Version: "2012-10-17", Statement: [{ Effect: "Allow", Principal: { Service: "ec2.amazonaws.com" }, Action: "sts:AssumeRole" }] };
  const perms = { Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "s3:ListAllMyBuckets", Resource: "*" }] };
  const plan: TfPlan = {
    resource_changes: [
      rc("aws_iam_role.demo", "aws_iam_role", ["create"], null, { name: "demo", assume_role_policy: JSON.stringify(trust) }),
      rc("aws_iam_role_policy.a", "aws_iam_role_policy", ["create"], null, { role: "demo", policy: JSON.stringify(perms) }),
      rc("aws_iam_role_policy.b", "aws_iam_role_policy", ["create"], null, { role: "demo", policy: JSON.stringify({ ...perms, Statement: [] }) }),
    ],
  };
  const r = contractFromPlan(plan, opts);
  const create = r.contract.effects.find((e) => e.action === "iam:CreateRole")!;
  assert.deepEqual(create.resources, [`arn:aws:iam::${ACCOUNT}:role/demo`]);
  assert.equal(create.documentSha256, documentHash(trust));
  // different documents never share an effect
  const puts = r.contract.effects.filter((e) => e.action === "iam:PutRolePolicy");
  assert.equal(puts.length, 2);
  assert.ok(puts.some((e) => e.documentSha256 === documentHash(perms) && e.maxCount === 1));
  assert.deepEqual(r.broad, []);
  assert.deepEqual(r.unsupported, []);
});

test("a policy document unknown at plan time cannot be pinned and is reported as broad", () => {
  const plan: TfPlan = { resource_changes: [rc("aws_iam_role_policy.p", "aws_iam_role_policy", ["create"], null, { role: "demo" }, { policy: true })] };
  const r = contractFromPlan(plan, opts);
  assert.equal(r.contract.effects[0]!.documentSha256, undefined);
  assert.deepEqual(r.broad, ["aws_iam_role_policy.p"]);
});

test("destroying an IAM role and its inline policy maps to DeleteRolePolicy + DeleteRole", () => {
  const plan: TfPlan = {
    resource_changes: [
      rc("aws_iam_role_policy.a", "aws_iam_role_policy", ["delete"], { role: "demo", policy: "{}" }, null),
      rc("aws_iam_role.demo", "aws_iam_role", ["delete"], { name: "demo" }, null),
    ],
  };
  const r = contractFromPlan(plan, opts);
  assert.deepEqual(
    r.contract.effects.map((e) => [e.action, e.resources]).sort(),
    [
      ["iam:DeleteRole", [`arn:aws:iam::${ACCOUNT}:role/demo`]],
      ["iam:DeleteRolePolicy", [`arn:aws:iam::${ACCOUNT}:role/demo`]],
    ],
  );
  assert.deepEqual(r.unsupported, []);
});
