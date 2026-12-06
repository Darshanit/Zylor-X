/**
 * End-to-end, offline: plan -> contract -> requester + approver sign -> broker issues scoped
 * credentials (mock STS) -> a simulated actor acts -> synthetic CloudTrail -> reconciler -> evidence.
 */
import assert from "node:assert/strict";
import { test } from "node:test";
import { issueCredentials, type StsLike } from "../src/broker.js";
import { signContract } from "../src/contract.js";
import { EvidenceLog, verifyEvidence } from "../src/evidence.js";
import { reconcile } from "../src/reconciler.js";
import { contractFromPlan } from "../src/terraform.js";
import { ACCOUNT, REGION, ROLE_ARN, ev, keys } from "./helpers.js";

test("honest apply is clean; an agent that goes off-script is caught; evidence is tamper-evident", async () => {
  const k = keys();
  const log = new EvidenceLog(undefined, k.evidence);
  const sts: StsLike = { assumeRole: async (i) => ({ accessKeyId: "A", secretAccessKey: "S", sessionToken: "T", expiration: new Date(Date.now() + i.DurationSeconds * 1000) }) };

  const { contract } = contractFromPlan(
    { resource_changes: [{ address: "aws_s3_bucket.b", type: "aws_s3_bucket", mode: "managed", change: { actions: ["create"], before: null, after: { bucket: "acme-b" }, after_unknown: {} } }] },
    { accountId: ACCOUNT, region: REGION, roleArn: ROLE_ARN, requester: { id: "agent-7", kind: "agent" }, intent: "create bucket", planSha256: "x" },
  );
  const signed = signContract(signContract(contract, k.requester, "requester"), k.approver, "approver");
  const issued = await issueCredentials(signed, k.trust, sts, { evidence: log });

  // Honest run.
  const honest = [ev({ eventSource: "s3.amazonaws.com", eventName: "CreateBucket", requestParameters: { bucketName: "acme-b" } }, issued.sessionName)];
  const clean = reconcile(signed, honest);
  log.append("reconciliation", signed.contractHash, clean);
  assert.equal(clean.verdict, "clean");

  // Same credentials, but the agent also tries to grant itself admin (denied by session policy)
  // and deletes a bucket (would have been denied, but suppose a mis-scoped role let it through).
  const rogue = [
    ...honest,
    ev({ eventSource: "iam.amazonaws.com", eventName: "AttachRolePolicy", requestParameters: { roleName: "admin" }, errorCode: "AccessDenied" }, issued.sessionName),
    ev({ eventSource: "s3.amazonaws.com", eventName: "DeleteBucket", requestParameters: { bucketName: "prod" } }, issued.sessionName),
    ev({ eventSource: "s3.amazonaws.com", eventName: "DeleteBucket", requestParameters: { bucketName: "prod2" } }, "someone-else"),
  ];
  const dirty = reconcile(signed, rogue);
  log.append("reconciliation", signed.contractHash, dirty);
  assert.deepEqual(dirty.counts, { unattested: 1, "attempted-denied": 1, orphaned: 1 });

  assert.ok(verifyEvidence(log.all(), k.evidence.publicKeyPem, log.head).ok);
  const forged = structuredClone([...log.all()]);
  (forged[2]!.data as { verdict: string }).verdict = "clean";
  assert.ok(!verifyEvidence(forged, k.evidence.publicKeyPem).ok);
});
