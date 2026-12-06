import { generateKeyFile, type KeyFile } from "../src/crypto.js";
import { newContract, signContract } from "../src/contract.js";
import type { CloudTrailRecord, Contract, EffectSpec, SignedContract, TrustStore } from "../src/types.js";

export const ACCOUNT = "111122223333";
export const REGION = "us-east-1";
export const ROLE_ARN = `arn:aws:iam::${ACCOUNT}:role/ec-target`;

export function keys() {
  const requester = generateKeyFile();
  const approver = generateKeyFile();
  const evidence = generateKeyFile();
  const trust: TrustStore = {
    keys: [
      { keyId: requester.keyId, role: "requester", publicKeyPem: requester.publicKeyPem },
      { keyId: approver.keyId, role: "approver", publicKeyPem: approver.publicKeyPem },
    ],
  };
  return { requester, approver, evidence, trust };
}

export function contractWith(effects: EffectSpec[], now = new Date(), ttlMinutes = 60): Contract {
  return newContract({
    requester: { id: "ci", kind: "pipeline" },
    target: { accountId: ACCOUNT, region: REGION, roleArn: ROLE_ARN },
    intent: "test change",
    effects,
    now,
    ttlMinutes,
  });
}

export function approved(effects: EffectSpec[], k: { requester: KeyFile; approver: KeyFile }, now = new Date()): SignedContract {
  const s1 = signContract(contractWith(effects, now), k.requester, "requester", now);
  return signContract(s1, k.approver, "approver", now);
}

let n = 0;
export function ev(partial: Partial<CloudTrailRecord> & { eventName: string; eventSource: string }, session: string, time = new Date()): CloudTrailRecord {
  return {
    eventID: `evt-${++n}`,
    eventTime: time.toISOString(),
    awsRegion: REGION,
    recipientAccountId: ACCOUNT,
    userIdentity: {
      type: "AssumedRole",
      arn: `arn:aws:sts::${ACCOUNT}:assumed-role/ec-target/${session}`,
      principalId: `AROAEXAMPLE:${session}`,
      sessionContext: { sessionIssuer: { arn: ROLE_ARN, userName: "ec-target" } },
    },
    ...partial,
  };
}
