/**
 * Broker: turns an approved contract into short-lived AWS credentials whose
 * session policy allows exactly the contract's effects and nothing else.
 */
import { lookupAction } from "./catalog.js";
import { sessionNameFor, verifyContract } from "./contract.js";
import type { EvidenceLog } from "./evidence.js";
import type { Contract, SignedContract, TrustStore } from "./types.js";

export interface IamPolicy {
  Version: "2012-10-17";
  Statement: { Effect: "Allow"; Action: string[]; Resource: string[] }[];
}

export interface AssumeRoleInput {
  RoleArn: string;
  RoleSessionName: string;
  Policy: string;
  DurationSeconds: number;
}

export interface IssuedCredentials {
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken: string;
  expiration: Date;
}

/** Minimal STS surface so the broker is testable without AWS. */
export interface StsLike {
  assumeRole(input: AssumeRoleInput): Promise<IssuedCredentials>;
}

/** STS rejects session policies whose packed size is too large; stay well under the plain-text limit. */
export const MAX_POLICY_CHARS = 2048;
/** STS minimum DurationSeconds. */
export const MIN_DURATION_SECONDS = 900;

export function buildSessionPolicy(contract: Contract): IamPolicy {
  const statement = contract.effects.map((e) => {
    const spec = lookupAction(e.action);
    if (!spec) throw new Error(`unknown action ${e.action}`);
    return {
      Effect: "Allow" as const,
      Action: [e.action],
      Resource: [...new Set([...e.resources, ...(spec.supportingResources ?? [])])],
    };
  });
  return { Version: "2012-10-17", Statement: statement };
}

export interface IssueOptions {
  now?: Date;
  durationSeconds?: number;
  evidence?: EvidenceLog;
}

export interface IssueResult {
  credentials: IssuedCredentials;
  sessionName: string;
  roleArn: string;
  issuedAt: string;
  policy: IamPolicy;
}

export async function issueCredentials(
  signed: SignedContract,
  trust: TrustStore,
  sts: StsLike,
  opts: IssueOptions = {},
): Promise<IssueResult> {
  const now = opts.now ?? new Date();
  const verdict = verifyContract(signed, trust, { now });
  if (!verdict.ok) {
    opts.evidence?.append("issuance-refused", signed.contractHash, { errors: verdict.errors }, now);
    throw new Error(`contract rejected: ${verdict.errors.join("; ")}`);
  }

  const policy = buildSessionPolicy(signed.contract);
  const policyJson = JSON.stringify(policy);
  if (policyJson.length > MAX_POLICY_CHARS) {
    throw new Error(`session policy is ${policyJson.length} chars (limit ${MAX_POLICY_CHARS}); split the change into several contracts`);
  }

  const remaining = Math.floor((Date.parse(signed.contract.expiresAt) - now.getTime()) / 1000);
  const duration = Math.max(MIN_DURATION_SECONDS, Math.min(opts.durationSeconds ?? MIN_DURATION_SECONDS, remaining));
  const sessionName = sessionNameFor(signed.contractHash);

  const credentials = await sts.assumeRole({
    RoleArn: signed.contract.target.roleArn,
    RoleSessionName: sessionName,
    Policy: policyJson,
    DurationSeconds: duration,
  });

  opts.evidence?.append(
    "credentials-issued",
    signed.contractHash,
    {
      sessionName,
      roleArn: signed.contract.target.roleArn,
      approvers: verdict.approverKeyIds,
      expiration: credentials.expiration.toISOString(),
      policy,
    },
    now,
  );
  return { credentials, sessionName, roleArn: signed.contract.target.roleArn, issuedAt: now.toISOString(), policy };
}
