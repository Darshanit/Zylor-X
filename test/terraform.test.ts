import assert from "node:assert/strict";
import { test } from "node:test";
import { contractFromPlan, type TfPlan } from "../src/terraform.js";
import { documentHash, ingressDocument } from "../src/catalog.js";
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

const HTTPS_10 = ingressDocument([{ protocol: "tcp", fromPort: 443, toPort: 443, cidrIpv4: ["10.0.0.0/8"], cidrIpv6: [], groups: [], prefixLists: [] }]);

test("a new security group with an ingress rule: hidden egress revoke covered, pinned to the new group, rule hashed", () => {
  const plan: TfPlan = {
    resource_changes: [
      rc("aws_security_group.demo", "aws_security_group", ["create"], null, { name: "demo", vpc_id: "vpc-1" }, { id: true }),
      rc(
        "aws_vpc_security_group_ingress_rule.https",
        "aws_vpc_security_group_ingress_rule",
        ["create"],
        null,
        { ip_protocol: "tcp", from_port: 443, to_port: 443, cidr_ipv4: "10.0.0.0/8" },
        { security_group_id: true },
      ),
    ],
  };
  const r = contractFromPlan(plan, opts);
  const sgAny = `arn:aws:ec2:${REGION}:${ACCOUNT}:security-group/*`;
  const by = Object.fromEntries(r.contract.effects.map((e) => [e.action, e]));
  assert.deepEqual(Object.keys(by).sort(), ["ec2:AuthorizeSecurityGroupIngress", "ec2:CreateSecurityGroup", "ec2:RevokeSecurityGroupEgress"]);
  for (const e of r.contract.effects) {
    assert.deepEqual(e.resources, [sgAny]);
    assert.equal(e.newResourcesOnly, true);
    assert.equal(e.maxCount, 1);
  }
  assert.equal(by["ec2:AuthorizeSecurityGroupIngress"]!.documentSha256, documentHash(HTTPS_10));
  // Terraform removes the default egress twice, once per IP family; each removal is pinned to its exact rule
  const allTraffic = (v4: string[], v6: string[]) =>
    documentHash(ingressDocument([{ protocol: "-1", fromPort: 0, toPort: 0, cidrIpv4: v4, cidrIpv6: v6, groups: [], prefixLists: [] }]));
  const revokes = r.contract.effects.filter((e) => e.action === "ec2:RevokeSecurityGroupEgress");
  assert.deepEqual(revokes.map((e) => e.documentSha256).sort(), [allTraffic(["0.0.0.0/0"], []), allTraffic([], ["::/0"])].sort());
  assert.equal(r.contract.effects.length, 4);
  assert.deepEqual(r.broad, []);
  assert.deepEqual(r.unsupported, []);
});

test("ingress on an existing group keeps its exact ARN; deletes map to revoke + delete", () => {
  const add = contractFromPlan(
    { resource_changes: [rc("aws_vpc_security_group_ingress_rule.r", "aws_vpc_security_group_ingress_rule", ["create"], null, { security_group_id: "sg-9", ip_protocol: "-1", cidr_ipv4: "10.1.0.0/16" })] },
    opts,
  ).contract.effects[0]!;
  assert.deepEqual(add.resources, [`arn:aws:ec2:${REGION}:${ACCOUNT}:security-group/sg-9`]);
  assert.equal(add.newResourcesOnly, undefined);
  assert.ok(add.documentSha256);

  const down = contractFromPlan(
    {
      resource_changes: [
        rc("aws_vpc_security_group_ingress_rule.https", "aws_vpc_security_group_ingress_rule", ["delete"], { security_group_id: "sg-7" }, null),
        rc("aws_security_group.demo", "aws_security_group", ["delete"], { id: "sg-7" }, null),
      ],
    },
    opts,
  );
  assert.deepEqual(
    down.contract.effects.map((e) => [e.action, e.resources]).sort(),
    [
      ["ec2:DeleteSecurityGroup", [`arn:aws:ec2:${REGION}:${ACCOUNT}:security-group/sg-7`]],
      ["ec2:RevokeSecurityGroupIngress", [`arn:aws:ec2:${REGION}:${ACCOUNT}:security-group/sg-7`]],
    ],
  );
  assert.deepEqual(down.unsupported, []);
});

test("with a changeId the contract carries it, and a new security group must be tagged with it", () => {
  const sg = (tags: Record<string, string> | null) =>
    rc("aws_security_group.demo", "aws_security_group", ["create"], null, { name: "demo", vpc_id: "vpc-1", tags, tags_all: tags }, { id: true });
  const ok = contractFromPlan({ resource_changes: [sg({ "zylorx-change": "chg-0001-abcd" })] }, { ...opts, changeId: "chg-0001-abcd" });
  assert.equal(ok.contract.changeId, "chg-0001-abcd");
  assert.deepEqual(ok.untagged, []);
  const missing = contractFromPlan({ resource_changes: [sg(null)] }, { ...opts, changeId: "chg-0001-abcd" });
  assert.deepEqual(missing.untagged, ["aws_security_group.demo"]);
  const wrong = contractFromPlan({ resource_changes: [sg({ "zylorx-change": "other-change-1" })] }, { ...opts, changeId: "chg-0001-abcd" });
  assert.deepEqual(wrong.untagged, ["aws_security_group.demo"]);
  // without a changeId nothing is required
  assert.deepEqual(contractFromPlan({ resource_changes: [sg(null)] }, opts).untagged, []);
});

test("a managed policy attachment pins the policy ARN; an unknown ARN is broad and unpinned", () => {
  const ro = "arn:aws:iam::aws:policy/ReadOnlyAccess";
  const known = contractFromPlan({ resource_changes: [rc("aws_iam_role_policy_attachment.a", "aws_iam_role_policy_attachment", ["create"], null, { role: "demo", policy_arn: ro })] }, opts);
  assert.deepEqual(known.contract.effects[0]!.policyArns, [ro]);
  assert.deepEqual(known.broad, []);
  const unknown = contractFromPlan(
    { resource_changes: [rc("aws_iam_role_policy_attachment.a", "aws_iam_role_policy_attachment", ["create"], null, { role: "demo" }, { policy_arn: true })] },
    opts,
  );
  assert.equal(unknown.contract.effects[0]!.policyArns, undefined);
  assert.deepEqual(unknown.broad, ["aws_iam_role_policy_attachment.a"]);
});

test("the binary plan and lock file hashes are carried into the contract source", () => {
  const r = contractFromPlan({ resource_changes: [] }, { ...opts, tfplanSha256: "t".repeat(64), lockSha256: "l".repeat(64) });
  assert.equal(r.contract.source?.tfplanSha256, "t".repeat(64));
  assert.equal(r.contract.source?.lockSha256, "l".repeat(64));
});
