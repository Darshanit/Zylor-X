/**
 * CloudTrail catalog: the 17 sensitive management-plane APIs this platform can
 * attest and reconcile. Each entry maps an IAM action to its CloudTrail event
 * and knows how to extract the affected resource ARNs from a CloudTrail record.
 *
 * Only *management events* are cataloged on purpose. CloudTrail LookupEvents (the
 * live fetch path) returns management events only; S3 object-level calls are data
 * events and need a separate trail + S3 log reader.
 */
import { canonicalize } from "./canonical.js";
import { sha256Hex } from "./crypto.js";
import type { CloudTrailRecord } from "./types.js";

export interface ApiSpec {
  /** IAM-style action used in contracts, e.g. "s3:CreateBucket". */
  action: string;
  eventSource: string;
  /** CloudTrail eventName values that correspond to this action. */
  eventNames: string[];
  risk: "medium" | "high" | "critical";
  /** Extra resource ARNs the call needs in the session policy beyond the contract resources. */
  supportingResources?: string[];
  resources(e: CloudTrailRecord): string[];
  /** For calls that send a policy document: the document from the CloudTrail record. */
  document?(e: CloudTrailRecord): unknown;
}

/**
 * sha256 of a policy document's RFC 8785 canonical JSON, so formatting and key order don't
 * matter. Accepts the parsed object or a JSON string (CloudTrail may URL-encode it).
 * Returns undefined when there is no parseable document.
 */
export function documentHash(doc: unknown): string | undefined {
  let v = doc;
  if (typeof doc === "string") {
    try {
      v = JSON.parse(doc);
    } catch {
      try {
        v = JSON.parse(decodeURIComponent(doc));
      } catch {
        return undefined;
      }
    }
  }
  if (v === null || typeof v !== "object") return undefined;
  return sha256Hex(canonicalize(v));
}

type P = Record<string, any>;
const rp = (e: CloudTrailRecord): P => (e.requestParameters ?? {}) as P;
const rs = (e: CloudTrailRecord): P => (e.responseElements ?? {}) as P;
const acct = (e: CloudTrailRecord) => e.recipientAccountId ?? "";
const region = (e: CloudTrailRecord) => e.awsRegion ?? "";

const bucketArn = (e: CloudTrailRecord) => (rp(e).bucketName ? [`arn:aws:s3:::${rp(e).bucketName}`] : []);
const roleArn = (e: CloudTrailRecord) => (rp(e).roleName ? [`arn:aws:iam::${acct(e)}:role/${rp(e).roleName}`] : []);
const sgArn = (e: CloudTrailRecord, id?: string) => (id ? [`arn:aws:ec2:${region(e)}:${acct(e)}:security-group/${id}`] : []);
const instanceArns = (e: CloudTrailRecord, items: any[] | undefined) =>
  (items ?? []).filter((i) => i?.instanceId).map((i) => `arn:aws:ec2:${region(e)}:${acct(e)}:instance/${i.instanceId}`);

export const CATALOG: ApiSpec[] = [
  { action: "s3:CreateBucket", eventSource: "s3.amazonaws.com", eventNames: ["CreateBucket"], risk: "medium", resources: bucketArn },
  { action: "s3:DeleteBucket", eventSource: "s3.amazonaws.com", eventNames: ["DeleteBucket"], risk: "critical", resources: bucketArn },
  {
    action: "s3:PutBucketPolicy",
    eventSource: "s3.amazonaws.com",
    eventNames: ["PutBucketPolicy"],
    risk: "critical",
    resources: bucketArn,
    document: (e) => rp(e).bucketPolicy,
  },
  // AWS authorizes DeletePublicAccessBlock with the same IAM action, so removing the block is
  // covered by (and only by) a contract effect for s3:PutBucketPublicAccessBlock.
  {
    action: "s3:PutBucketPublicAccessBlock",
    eventSource: "s3.amazonaws.com",
    eventNames: ["PutBucketPublicAccessBlock", "DeleteBucketPublicAccessBlock"],
    risk: "high",
    resources: bucketArn,
  },
  {
    action: "ec2:RunInstances",
    eventSource: "ec2.amazonaws.com",
    eventNames: ["RunInstances"],
    risk: "high",
    supportingResources: [
      "arn:aws:ec2:*::image/*",
      "arn:aws:ec2:*:*:network-interface/*",
      "arn:aws:ec2:*:*:subnet/*",
      "arn:aws:ec2:*:*:security-group/*",
      "arn:aws:ec2:*:*:volume/*",
    ],
    resources: (e) => instanceArns(e, rs(e).instancesSet?.items),
  },
  {
    action: "ec2:TerminateInstances",
    eventSource: "ec2.amazonaws.com",
    eventNames: ["TerminateInstances"],
    risk: "critical",
    resources: (e) => instanceArns(e, rp(e).instancesSet?.items),
  },
  {
    action: "ec2:CreateSecurityGroup",
    eventSource: "ec2.amazonaws.com",
    eventNames: ["CreateSecurityGroup"],
    risk: "medium",
    resources: (e) => sgArn(e, rs(e).groupId),
  },
  {
    action: "ec2:AuthorizeSecurityGroupIngress",
    eventSource: "ec2.amazonaws.com",
    eventNames: ["AuthorizeSecurityGroupIngress"],
    risk: "high",
    resources: (e) => sgArn(e, rp(e).groupId),
  },
  // IAM is global: CloudTrail records these in us-east-1 whatever region the caller uses.
  {
    action: "iam:CreateRole",
    eventSource: "iam.amazonaws.com",
    eventNames: ["CreateRole"],
    risk: "high",
    resources: roleArn,
    document: (e) => rp(e).assumeRolePolicyDocument, // the trust policy: who can become this role
  },
  { action: "iam:AttachRolePolicy", eventSource: "iam.amazonaws.com", eventNames: ["AttachRolePolicy"], risk: "critical", resources: roleArn },
  {
    action: "iam:PutRolePolicy",
    eventSource: "iam.amazonaws.com",
    eventNames: ["PutRolePolicy"],
    risk: "critical",
    resources: roleArn,
    document: (e) => rp(e).policyDocument,
  },
  { action: "iam:DeleteRolePolicy", eventSource: "iam.amazonaws.com", eventNames: ["DeleteRolePolicy"], risk: "high", resources: roleArn },
  { action: "iam:DeleteRole", eventSource: "iam.amazonaws.com", eventNames: ["DeleteRole"], risk: "high", resources: roleArn },
  {
    action: "lambda:UpdateFunctionCode",
    eventSource: "lambda.amazonaws.com",
    // CloudTrail records versioned event names for this API.
    eventNames: ["UpdateFunctionCode", "UpdateFunctionCode20150331", "UpdateFunctionCode20150331v2"],
    risk: "high",
    resources: (e) => {
      const fn: string | undefined = rp(e).functionName;
      if (!fn) return [];
      if (fn.startsWith("arn:")) return [fn.split(":").slice(0, 7).join(":")];
      return [`arn:aws:lambda:${region(e)}:${acct(e)}:function:${fn.split(":")[0]}`];
    },
  },
  {
    action: "rds:DeleteDBInstance",
    eventSource: "rds.amazonaws.com",
    eventNames: ["DeleteDBInstance"],
    risk: "critical",
    resources: (e) => (rp(e).dBInstanceIdentifier ? [`arn:aws:rds:${region(e)}:${acct(e)}:db:${rp(e).dBInstanceIdentifier}`] : []),
  },
  {
    action: "kms:ScheduleKeyDeletion",
    eventSource: "kms.amazonaws.com",
    eventNames: ["ScheduleKeyDeletion"],
    risk: "critical",
    resources: (e) => {
      const k: string | undefined = rp(e).keyId;
      if (!k) return [];
      return [k.startsWith("arn:") ? k : `arn:aws:kms:${region(e)}:${acct(e)}:key/${k}`];
    },
  },
  {
    action: "dynamodb:DeleteTable",
    eventSource: "dynamodb.amazonaws.com",
    eventNames: ["DeleteTable"],
    risk: "critical",
    resources: (e) => (rp(e).tableName ? [`arn:aws:dynamodb:${region(e)}:${acct(e)}:table/${rp(e).tableName}`] : []),
  },
];

const byAction = new Map(CATALOG.map((a) => [a.action, a]));
const byEvent = new Map<string, ApiSpec>();
for (const a of CATALOG) for (const n of a.eventNames) byEvent.set(`${a.eventSource}:${n}`, a);

export const lookupAction = (action: string) => byAction.get(action);
export const lookupEvent = (e: Pick<CloudTrailRecord, "eventSource" | "eventName">) => byEvent.get(`${e.eventSource}:${e.eventName}`);

/** Read-only API names never need a contract (Get*, List*, Describe*, Head*, Lookup*). */
export function isReadOnlyEvent(e: CloudTrailRecord): boolean {
  if (typeof e.readOnly === "boolean") return e.readOnly;
  return /^(Get|List|Describe|Head|Lookup|BatchGet|Select)/.test(e.eventName);
}

/** Glob match for ARN patterns: `*` = any run of characters, `?` = one character. */
export function globMatch(pattern: string, value: string): boolean {
  const re = new RegExp("^" + pattern.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".") + "$");
  return re.test(value);
}
