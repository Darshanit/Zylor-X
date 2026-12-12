import assert from "node:assert/strict";
import { test } from "node:test";
import { CATALOG, globMatch, isReadOnlyEvent, lookupAction, lookupEvent } from "../src/catalog.js";
import { ev } from "./helpers.js";

test("catalog has 20 unique APIs", () => {
  assert.equal(CATALOG.length, 20);
  assert.equal(new Set(CATALOG.map((a) => a.action)).size, 20);
  for (const a of CATALOG) assert.ok(lookupAction(a.action) && a.eventNames.length > 0);
});

test("glob matching", () => {
  assert.ok(globMatch("arn:aws:s3:::acme-*", "arn:aws:s3:::acme-logs"));
  assert.ok(!globMatch("arn:aws:s3:::acme-*", "arn:aws:s3:::other"));
  assert.ok(!globMatch("arn:aws:s3:::a.c", "arn:aws:s3:::abc")); // dots are literal
  assert.ok(globMatch("arn:aws:ec2:us-east-1:1:instance/i-?", "arn:aws:ec2:us-east-1:1:instance/i-a"));
});

test("resource extraction per API", () => {
  const s = "ec-x";
  const cases: [Parameters<typeof ev>[0], string[]][] = [
    [{ eventSource: "s3.amazonaws.com", eventName: "CreateBucket", requestParameters: { bucketName: "b1" } }, ["arn:aws:s3:::b1"]],
    [{ eventSource: "s3.amazonaws.com", eventName: "DeleteBucket", requestParameters: { bucketName: "b1" } }, ["arn:aws:s3:::b1"]],
    [{ eventSource: "s3.amazonaws.com", eventName: "PutBucketPolicy", requestParameters: { bucketName: "b1" } }, ["arn:aws:s3:::b1"]],
    [{ eventSource: "s3.amazonaws.com", eventName: "PutBucketPublicAccessBlock", requestParameters: { bucketName: "b1" } }, ["arn:aws:s3:::b1"]],
    [{ eventSource: "s3.amazonaws.com", eventName: "DeleteBucketPublicAccessBlock", requestParameters: { bucketName: "b1" } }, ["arn:aws:s3:::b1"]],
    [{ eventSource: "ec2.amazonaws.com", eventName: "RunInstances", responseElements: { instancesSet: { items: [{ instanceId: "i-1" }, { instanceId: "i-2" }] } } }, ["arn:aws:ec2:us-east-1:111122223333:instance/i-1", "arn:aws:ec2:us-east-1:111122223333:instance/i-2"]],
    [{ eventSource: "ec2.amazonaws.com", eventName: "TerminateInstances", requestParameters: { instancesSet: { items: [{ instanceId: "i-9" }] } } }, ["arn:aws:ec2:us-east-1:111122223333:instance/i-9"]],
    [{ eventSource: "ec2.amazonaws.com", eventName: "CreateSecurityGroup", responseElements: { groupId: "sg-1" } }, ["arn:aws:ec2:us-east-1:111122223333:security-group/sg-1"]],
    [{ eventSource: "ec2.amazonaws.com", eventName: "AuthorizeSecurityGroupIngress", requestParameters: { groupId: "sg-1" } }, ["arn:aws:ec2:us-east-1:111122223333:security-group/sg-1"]],
    [{ eventSource: "ec2.amazonaws.com", eventName: "RevokeSecurityGroupIngress", requestParameters: { groupId: "sg-1" } }, ["arn:aws:ec2:us-east-1:111122223333:security-group/sg-1"]],
    [{ eventSource: "ec2.amazonaws.com", eventName: "RevokeSecurityGroupEgress", requestParameters: { groupId: "sg-1" } }, ["arn:aws:ec2:us-east-1:111122223333:security-group/sg-1"]],
    [{ eventSource: "ec2.amazonaws.com", eventName: "DeleteSecurityGroup", requestParameters: { groupId: "sg-1" } }, ["arn:aws:ec2:us-east-1:111122223333:security-group/sg-1"]],
    [{ eventSource: "iam.amazonaws.com", eventName: "CreateRole", requestParameters: { roleName: "r" } }, ["arn:aws:iam::111122223333:role/r"]],
    [{ eventSource: "iam.amazonaws.com", eventName: "AttachRolePolicy", requestParameters: { roleName: "r" } }, ["arn:aws:iam::111122223333:role/r"]],
    [{ eventSource: "iam.amazonaws.com", eventName: "PutRolePolicy", requestParameters: { roleName: "r" } }, ["arn:aws:iam::111122223333:role/r"]],
    [{ eventSource: "iam.amazonaws.com", eventName: "DeleteRolePolicy", requestParameters: { roleName: "r" } }, ["arn:aws:iam::111122223333:role/r"]],
    [{ eventSource: "iam.amazonaws.com", eventName: "DeleteRole", requestParameters: { roleName: "r" } }, ["arn:aws:iam::111122223333:role/r"]],
    [{ eventSource: "lambda.amazonaws.com", eventName: "UpdateFunctionCode20150331v2", requestParameters: { functionName: "fn" } }, ["arn:aws:lambda:us-east-1:111122223333:function:fn"]],
    [{ eventSource: "lambda.amazonaws.com", eventName: "UpdateFunctionCode20150331v2", requestParameters: { functionName: "arn:aws:lambda:us-east-1:111122223333:function:fn:7" } }, ["arn:aws:lambda:us-east-1:111122223333:function:fn"]],
    [{ eventSource: "rds.amazonaws.com", eventName: "DeleteDBInstance", requestParameters: { dBInstanceIdentifier: "db1" } }, ["arn:aws:rds:us-east-1:111122223333:db:db1"]],
    [{ eventSource: "kms.amazonaws.com", eventName: "ScheduleKeyDeletion", requestParameters: { keyId: "k-1" } }, ["arn:aws:kms:us-east-1:111122223333:key/k-1"]],
    [{ eventSource: "dynamodb.amazonaws.com", eventName: "DeleteTable", requestParameters: { tableName: "t" } }, ["arn:aws:dynamodb:us-east-1:111122223333:table/t"]],
  ];
  const covered = new Set(cases.map(([p]) => lookupEvent(ev(p, s))!.action));
  assert.equal(covered.size, 20); // every cataloged API has at least one case
  // removing a public access block is authorized (and attested) as s3:PutBucketPublicAccessBlock
  assert.equal(lookupEvent(ev({ eventSource: "s3.amazonaws.com", eventName: "DeleteBucketPublicAccessBlock" }, s))!.action, "s3:PutBucketPublicAccessBlock");
  for (const [partial, want] of cases) {
    const e = ev(partial, s);
    assert.deepEqual(lookupEvent(e)!.resources(e), want, partial.eventName);
  }
});

test("read-only detection", () => {
  const s = "ec-x";
  assert.ok(isReadOnlyEvent(ev({ eventSource: "s3.amazonaws.com", eventName: "ListBuckets" }, s)));
  assert.ok(isReadOnlyEvent(ev({ eventSource: "x", eventName: "Whatever", readOnly: true }, s)));
  assert.ok(!isReadOnlyEvent(ev({ eventSource: "x", eventName: "DeleteThing" }, s)));
});

test("a policy document with a duplicated key has no hash (parsers disagree on which value wins)", async () => {
  const { documentHash, hasDuplicateKeys } = await import("../src/catalog.js");
  const ok = '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}';
  const dup = '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}],"Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}';
  assert.equal(hasDuplicateKeys(ok), false);
  assert.equal(hasDuplicateKeys(dup), true);
  assert.equal(hasDuplicateKeys('{"a":{"b":1,"b":2}}'), true);
  assert.equal(hasDuplicateKeys('{"a":"x\\"y","b":[1,{"c":null}]} '), false);
  assert.equal(hasDuplicateKeys("{bad"), true);
  assert.ok(documentHash(ok));
  assert.ok(documentHash(encodeURIComponent(ok)));
  assert.equal(documentHash(dup), undefined);
  assert.equal(documentHash(encodeURIComponent(dup)), undefined);
});

test("security-group source groups referenced by name or account change the rule hash", async () => {
  const { lookupEvent, documentHash } = await import("../src/catalog.js");
  const rule = (groups: unknown[]) => ({
    eventSource: "ec2.amazonaws.com",
    eventName: "AuthorizeSecurityGroupIngress",
    requestParameters: { groupId: "sg-1", ipPermissions: { items: [{ ipProtocol: "tcp", fromPort: 443, toPort: 443, ipRanges: { items: [{ cidrIp: "10.0.0.0/8" }] }, groups: { items: groups } }] } },
  });
  const h = (g: unknown[]) => {
    const e = rule(g) as never;
    return documentHash(lookupEvent(e)!.document!(e));
  };
  const base = h([]);
  assert.notEqual(h([{ groupName: "attacker-sg" }]), base);
  assert.notEqual(h([{ groupId: "sg-2", userId: "999999999999" }]), h([{ groupId: "sg-2" }]));
});
