/**
 * Broker: turns an approved contract into short-lived AWS credentials whose
 * session policy allows exactly the contract's effects and nothing else.
 */
import { lookupAction } from "./catalog.js";
import { CHANGE_TAG, sessionNameFor, verifyContract } from "./contract.js";
import type { EvidenceLog } from "./evidence.js";
import type { Contract, SignedContract, TrustStore } from "./types.js";

export interface IamStatement {
  Sid?: string;
  Effect: "Allow" | "Deny";
  Action: string[];
  Resource?: string[];
  NotResource?: string[];
  Condition?: Record<string, Record<string, string | string[]>>;
}

export interface IamPolicy {
  Version: "2012-10-17";
  Statement: IamStatement[];
}

/**
 * Read-only actions every scoped session gets, so tools like Terraform can refresh what they
 * change. Reads never mutate anything and the reconciler ignores them. S3 object reads are
 * excluded below: reading bucket settings is fine, reading bucket contents is not.
 */
export const READ_ONLY_ACTIONS = [
  "s3:Get*",
  "s3:List*",
  "ec2:Describe*",
  "iam:Get*",
  "iam:List*",
  "lambda:Get*",
  "lambda:List*",
  "rds:Describe*",
  "rds:List*",
  "kms:Describe*",
  "kms:Get*",
  "kms:List*",
  "dynamodb:Describe*",
  "dynamodb:List*",
];

/** Object-level actions a session needs on the Terraform state (state file and lock file). */
export const STATE_ACTIONS = ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"];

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

export interface SessionPolicyOptions {
  /**
   * S3 object ARN patterns for Terraform state (e.g. "arn:aws:s3:::my-state/app/*"). S3 object
   * calls are CloudTrail data events, so they never reach the reconciler's management-event feed.
   */
  stateObjects?: string[];
}

export function buildSessionPolicy(contract: Contract, opts: SessionPolicyOptions = {}): IamPolicy {
  // One Allow statement per distinct (resource set, condition), listing every action allowed on it.
  // Effects that differ only in what the reconciler checks (documents, new-only) collapse into the
  // same entry: Allow(a1 on R) + Allow(a2 on R) grants exactly what Allow([a1, a2] on R) grants.
  //
  // With a changeId, newResourcesOnly effects on tag-scopable actions are limited by tag, so AWS
  // itself refuses them on anything this change didn't create: the creating call must carry the
  // change's tag, and later calls only work on resources that already carry it.
  type Grant = { action: string; resources: string[]; condition?: IamStatement["Condition"] };
  const grants: Grant[] = [];
  const changeId = contract.changeId;
  for (const e of contract.effects) {
    const spec = lookupAction(e.action);
    if (!spec) throw new Error(`unknown action ${e.action}`);
    const supporting = spec.supportingResources ?? [];
    if (e.action === "iam:AttachRolePolicy") {
      // Without a policy list the session could attach any managed policy (AdministratorAccess included).
      if (!e.policyArns?.length || e.policyArns.some((a) => !/^arn:aws:iam::(aws|\d{12}):policy\/[^*?]+$/.test(a))) {
        throw new Error("iam:AttachRolePolicy effects must list policyArns (exact managed policy ARNs, no wildcards)");
      }
      grants.push({ action: e.action, resources: e.resources, condition: { ArnEquals: { "iam:PolicyARN": [...e.policyArns].sort() } } });
      continue;
    }
    if (changeId && e.newResourcesOnly && spec.tagScope) {
      const tagKey = spec.tagScope === "request" ? `aws:RequestTag/${CHANGE_TAG}` : `aws:ResourceTag/${CHANGE_TAG}`;
      grants.push({ action: e.action, resources: e.resources, condition: { StringEquals: { [tagKey]: changeId } } });
      if (supporting.length > 0) grants.push({ action: e.action, resources: supporting });
      if (spec.tagScope === "request" && spec.createAction) {
        // tagging on create is authorized as ec2:CreateTags, limited to this create call and this tag value
        grants.push({
          action: "ec2:CreateTags",
          resources: e.resources,
          condition: { StringEquals: { "ec2:CreateAction": spec.createAction, [`aws:RequestTag/${CHANGE_TAG}`]: changeId } },
        });
      }
    } else {
      grants.push({ action: e.action, resources: [...e.resources, ...supporting] });
    }
  }
  const merged = new Map<string, { resources: string[]; condition?: IamStatement["Condition"]; actions: Set<string> }>();
  for (const g of grants) {
    const resources = [...new Set(g.resources)].sort();
    const key = JSON.stringify([resources, g.condition ?? null]);
    const slot = merged.get(key) ?? { resources, ...(g.condition ? { condition: g.condition } : {}), actions: new Set<string>() };
    slot.actions.add(g.action);
    merged.set(key, slot);
  }
  const statement: IamStatement[] = [...merged.values()].map((v) => ({
    Effect: "Allow" as const,
    Action: [...v.actions].sort(),
    Resource: v.resources,
    ...(v.condition ? { Condition: v.condition } : {}),
  }));
  for (const r of opts.stateObjects ?? []) {
    if (!/^arn:aws:s3:::[a-z0-9.-]+\/.+$/.test(r)) throw new Error(`state object "${r}" must be an S3 object ARN pattern like arn:aws:s3:::bucket/prefix/*`);
  }
  // Reads only for the services this contract changes, plus S3 (Terraform's state backend), to keep
  // the session policy small. Terraform only refreshes the resources in its plan.
  const services = new Set(["s3", ...contract.effects.map((e) => e.action.split(":")[0]!)]);
  const reads = READ_ONLY_ACTIONS.filter((a) => services.has(a.split(":")[0]!));
  statement.push({ Sid: "ReadOnly", Effect: "Allow", Action: reads, Resource: ["*"] });
  const state = opts.stateObjects ?? [];
  if (state.length > 0) statement.push({ Sid: "TerraformState", Effect: "Allow", Action: STATE_ACTIONS, Resource: state });
  statement.push(
    state.length > 0
      ? { Sid: "NoObjectReads", Effect: "Deny", Action: ["s3:GetObject*", "s3:GetDataAccess"], NotResource: state }
      : { Sid: "NoObjectReads", Effect: "Deny", Action: ["s3:GetObject*", "s3:GetDataAccess"], Resource: ["*"] },
  );
  // Only the contract's region (and us-east-1, where global services such as IAM are served and
  // logged). The reconciler reads exactly these two regions, so a call anywhere else would be unseen.
  const regions = [...new Set([contract.target.region, "us-east-1"])].sort();
  statement.push({
    Sid: "Regions",
    Effect: "Deny",
    Action: ["*"],
    Resource: ["*"],
    Condition: { StringNotEquals: { "aws:RequestedRegion": regions.length === 1 ? regions[0]! : regions } },
  });
  return { Version: "2012-10-17", Statement: statement };
}

export interface IssueOptions extends SessionPolicyOptions {
  now?: Date;
  durationSeconds?: number;
  /**
   * Stop the credentials working this many seconds after issue (STS cannot issue them for less
   * than 15 minutes, but the session policy can deny everything after a deadline). Lets the
   * audit start sooner. Too short and a slow apply is cut off halfway.
   */
  usableSeconds?: number;
  evidence?: EvidenceLog;
}

export interface IssueResult {
  credentials: IssuedCredentials;
  sessionName: string;
  roleArn: string;
  issuedAt: string;
  policy: IamPolicy;
  approvers: string[];
  /** When the credentials stop working: the deadline if one was set, else their expiry. */
  usableUntil: string;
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

  const policy = buildSessionPolicy(signed.contract, opts.stateObjects ? { stateObjects: opts.stateObjects } : {});
  let deadline: Date | undefined;
  if (opts.usableSeconds !== undefined) {
    if (!Number.isInteger(opts.usableSeconds) || opts.usableSeconds < 60 || opts.usableSeconds > MIN_DURATION_SECONDS) {
      throw new Error(`usableSeconds must be a whole number from 60 to ${MIN_DURATION_SECONDS}`);
    }
    deadline = new Date(Math.floor(now.getTime() / 1000) * 1000 + opts.usableSeconds * 1000);
    policy.Statement.push({
      Sid: "Until",
      Effect: "Deny",
      Action: ["*"],
      Resource: ["*"],
      Condition: { DateGreaterThan: { "aws:CurrentTime": deadline.toISOString().replace(".000Z", "Z") } },
    });
  }
  const policyJson = JSON.stringify(policy);
  if (policyJson.length > MAX_POLICY_CHARS) {
    const hint = deadline ? " (or issue without a usable-time limit, which adds ~140 chars)" : "";
    throw new Error(`session policy is ${policyJson.length} chars (limit ${MAX_POLICY_CHARS}); split the change into several contracts${hint}`);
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

  const usableUntil = deadline && deadline < credentials.expiration ? deadline : credentials.expiration;
  opts.evidence?.append(
    "credentials-issued",
    signed.contractHash,
    {
      sessionName,
      roleArn: signed.contract.target.roleArn,
      approvers: verdict.approverKeyIds,
      expiration: credentials.expiration.toISOString(),
      usableUntil: usableUntil.toISOString(),
      policy,
    },
    now,
  );
  return {
    credentials,
    sessionName,
    roleArn: signed.contract.target.roleArn,
    issuedAt: now.toISOString(),
    policy,
    approvers: verdict.approverKeyIds,
    usableUntil: usableUntil.toISOString(),
  };
}
