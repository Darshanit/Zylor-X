/**
 * CloudTrail catalog: the 20 sensitive management-plane APIs this platform can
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
  /** The call creates the resources it reports (so later calls in the same session may use them). */
  creates?: boolean;
  /**
   * How a newResourcesOnly effect for this action can be limited by tag in the session policy:
   * "request" when the call creates the resource (the tag must be in the request), "resource" when
   * it acts on an existing one (the resource must already carry the tag). Absent: not tag-scopable.
   */
  tagScope?: "request" | "resource";
  /** For tagScope "request": the API name that ec2:CreateTags's ec2:CreateAction condition expects. */
  createAction?: string;
}

/**
 * One security-group rule set in a canonical shape, so a planned rule (Terraform) and the logged
 * call (CloudTrail) hash the same. Descriptions are ignored: they don't change who can connect.
 */
export interface IngressRule {
  protocol: string;
  fromPort: number | null;
  toPort: number | null;
  cidrIpv4: string[];
  cidrIpv6: string[];
  groups: string[];
  prefixLists: string[];
}
export function ingressDocument(rules: IngressRule[]): { rules: IngressRule[] } {
  const norm = rules.map((r) => ({
    protocol: String(r.protocol).toLowerCase(),
    fromPort: r.fromPort ?? null,
    toPort: r.toPort ?? null,
    cidrIpv4: [...r.cidrIpv4].sort(),
    cidrIpv6: [...r.cidrIpv6].sort(),
    groups: [...r.groups].sort(),
    prefixLists: [...r.prefixLists].sort(),
  }));
  return { rules: norm.sort((a, b) => JSON.stringify(a).localeCompare(JSON.stringify(b))) };
}
const listOf = (v: any): any[] => (Array.isArray(v) ? v : Array.isArray(v?.items) ? v.items : []);
const num = (v: any): number | null => (v === undefined || v === null || v === "" ? null : Number(v));
/** Rule list from CloudTrail's ipPermissions (either a bare array or { items: [...] }), for ingress or egress calls. */
function ruleSetFromCloudTrail(e: CloudTrailRecord): { rules: IngressRule[] } | undefined {
  const perms = listOf(rp(e).ipPermissions);
  if (perms.length === 0) return undefined;
  return ingressDocument(
    perms.map((p) => ({
      protocol: p.ipProtocol ?? "",
      fromPort: num(p.fromPort),
      toPort: num(p.toPort),
      cidrIpv4: listOf(p.ipRanges).map((r) => r.cidrIp).filter(Boolean),
      cidrIpv6: listOf(p.ipv6Ranges).map((r) => r.cidrIpv6).filter(Boolean),
      // Every referenced group counts, also by name or account (the default VPC accepts names),
      // so an extra source group always changes the hash.
      groups: listOf(p.groups).map((g) => (g.groupId ? String(g.groupId) : `name:${g.groupName ?? "?"}`) + (g.userId ? `@${g.userId}` : "")),
      prefixLists: listOf(p.prefixListIds).map((x) => x.prefixListId).filter(Boolean),
    })),
  );
}

/**
 * sha256 of a policy document's RFC 8785 canonical JSON, so formatting and key order don't
 * matter. Accepts the parsed object or a JSON string (CloudTrail may URL-encode it).
 * Returns undefined when there is no parseable document.
 */
export function documentHash(doc: unknown): string | undefined {
  let v = doc;
  if (typeof doc === "string") {
    const text = /^\s*[{[]/.test(doc) ? doc : safeDecode(doc);
    if (text === undefined || hasDuplicateKeys(text)) return undefined; // ambiguous: parsers disagree on which value wins
    try {
      v = JSON.parse(text);
    } catch {
      return undefined;
    }
  }
  if (v === null || typeof v !== "object") return undefined;
  return sha256Hex(canonicalize(v));
}

function safeDecode(s: string): string | undefined {
  try {
    return decodeURIComponent(s);
  } catch {
    return undefined;
  }
}

/**
 * True if any JSON object in the text repeats a key. JSON.parse silently keeps the last value,
 * so a document with a duplicated "Statement" could hash like the approved one while another
 * parser (the one AWS uses) reads the other value. Returns true for unparseable text as well.
 */
export function hasDuplicateKeys(text: string): boolean {
  let i = 0;
  const ws = () => {
    while (i < text.length && " \t\n\r".includes(text[i]!)) i++;
  };
  const str = (): string => {
    const start = i++;
    while (i < text.length && text[i] !== '"') i += text[i] === "\\" ? 2 : 1;
    i++;
    return JSON.parse(text.slice(start, i)) as string;
  };
  const value = (depth: number): boolean => {
    if (depth > 64) throw new Error("too deep");
    ws();
    const ch = text[i];
    if (ch === "{") {
      i++;
      const keys = new Set<string>();
      ws();
      if (text[i] === "}") return (i++, false);
      for (;;) {
        ws();
        if (text[i] !== '"') throw new Error("key");
        const k = str();
        if (keys.has(k)) return true;
        keys.add(k);
        ws();
        if (text[i++] !== ":") throw new Error(":");
        if (value(depth + 1)) return true;
        ws();
        const sep = text[i++];
        if (sep === "}") return false;
        if (sep !== ",") throw new Error(",");
      }
    }
    if (ch === "[") {
      i++;
      ws();
      if (text[i] === "]") return (i++, false);
      for (;;) {
        if (value(depth + 1)) return true;
        ws();
        const sep = text[i++];
        if (sep === "]") return false;
        if (sep !== ",") throw new Error(",");
      }
    }
    if (ch === '"') return (str(), false);
    const m = /^(?:-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|true|false|null)/.exec(text.slice(i));
    if (!m) throw new Error("value");
    i += m[0].length;
    return false;
  };
  try {
    const dup = value(0);
    ws();
    return dup || i !== text.length;
  } catch {
    return true;
  }
}

type P = Record<string, any>;

/** The four public access block settings, normalised (an omitted setting is false, as in AWS). */
export function publicAccessBlockDocument(settings: unknown): Record<string, boolean> | undefined {
  if (!settings || typeof settings !== "object") return undefined;
  const s = settings as Record<string, unknown>;
  const on = (k: string) => s[k] === true || s[k] === "true";
  return {
    BlockPublicAcls: on("BlockPublicAcls"),
    BlockPublicPolicy: on("BlockPublicPolicy"),
    IgnorePublicAcls: on("IgnorePublicAcls"),
    RestrictPublicBuckets: on("RestrictPublicBuckets"),
  };
}
/** Stands for DeleteBucketPublicAccessBlock, which sends no settings. */
export const PUBLIC_ACCESS_BLOCK_REMOVED = { removed: true } as const;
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
  // The settings (or the removal) are pinned with documentSha256, so approving "turn the block
  // on" does not also cover "turn it off" or "remove it".
  {
    action: "s3:PutBucketPublicAccessBlock",
    eventSource: "s3.amazonaws.com",
    eventNames: ["PutBucketPublicAccessBlock", "DeleteBucketPublicAccessBlock"],
    risk: "high",
    resources: bucketArn,
    document: (e) =>
      e.eventName === "DeleteBucketPublicAccessBlock"
        ? PUBLIC_ACCESS_BLOCK_REMOVED
        : publicAccessBlockDocument(rp(e).PublicAccessBlockConfiguration),
  },
  {
    action: "ec2:RunInstances",
    creates: true,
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
    tagScope: "request",
    createAction: "CreateSecurityGroup",
    eventSource: "ec2.amazonaws.com",
    eventNames: ["CreateSecurityGroup"],
    risk: "medium",
    supportingResources: ["arn:aws:ec2:*:*:vpc/*"], // IAM also authorizes the VPC the group goes into
    resources: (e) => sgArn(e, rs(e).groupId),
    creates: true,
  },
  {
    action: "ec2:AuthorizeSecurityGroupIngress",
    tagScope: "resource",
    eventSource: "ec2.amazonaws.com",
    eventNames: ["AuthorizeSecurityGroupIngress"],
    risk: "high",
    supportingResources: ["arn:aws:ec2:*:*:security-group-rule/*"],
    resources: (e) => sgArn(e, rp(e).groupId),
    document: ruleSetFromCloudTrail, // which ports, from where
  },
  {
    action: "ec2:RevokeSecurityGroupIngress",
    tagScope: "resource",
    eventSource: "ec2.amazonaws.com",
    eventNames: ["RevokeSecurityGroupIngress"],
    risk: "medium",
    supportingResources: ["arn:aws:ec2:*:*:security-group-rule/*"],
    resources: (e) => sgArn(e, rp(e).groupId),
  },
  {
    // Terraform's aws_security_group removes AWS's default allow-all egress rules right after creating a
    // group: one call for IPv4 (0.0.0.0/0) and one for IPv6 (::/0), even when there is no IPv6 rule.
    action: "ec2:RevokeSecurityGroupEgress",
    tagScope: "resource",
    eventSource: "ec2.amazonaws.com",
    eventNames: ["RevokeSecurityGroupEgress"],
    risk: "medium",
    supportingResources: ["arn:aws:ec2:*:*:security-group-rule/*"],
    resources: (e) => sgArn(e, rp(e).groupId),
    document: ruleSetFromCloudTrail, // which rule is removed
  },
  {
    action: "ec2:DeleteSecurityGroup",
    tagScope: "resource",
    eventSource: "ec2.amazonaws.com",
    eventNames: ["DeleteSecurityGroup"],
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
