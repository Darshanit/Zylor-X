/**
 * Terraform plan -> draft contract.
 *
 * Input is the JSON from `terraform show -json tfplan`. Each planned create/update/delete
 * of a supported resource type is translated into the catalog actions Terraform will call.
 * Resource types or operations we cannot translate are reported as `unsupported`, because a
 * contract that silently omits them would make the real apply look like a violation.
 */
import { documentHash, ingressDocument, PUBLIC_ACCESS_BLOCK_REMOVED, publicAccessBlockDocument } from "./catalog.js";
import { CHANGE_TAG, newContract } from "./contract.js";

/** Resource types whose creation is tag-scoped in the session policy when the contract has a changeId. */
const TAG_SCOPED_CREATES = new Set(["aws_security_group"]);
import type { Contract, EffectSpec } from "./types.js";

interface TfChange {
  address: string;
  type: string;
  mode?: string;
  change: { actions: string[]; before?: Record<string, any> | null; after?: Record<string, any> | null; after_unknown?: Record<string, any> | null };
}
export interface TfPlan {
  resource_changes?: TfChange[];
}

export interface PlanOptions {
  accountId: string;
  region: string;
  roleArn: string;
  requester: Contract["requester"];
  intent: string;
  ttlMinutes?: number;
  planSha256: string;
  tfplanSha256?: string;
  lockSha256?: string;
  repo?: string;
  commit?: string;
  now?: Date;
  /** See Contract.changeId. Resources this plan creates must carry it as their zylorx-change tag. */
  changeId?: string;
}

export interface PlanResult {
  contract: Contract;
  /** Planned changes we could not express as catalog actions. The contract does NOT cover these. */
  unsupported: { address: string; type: string; operation: string }[];
  /** Addresses whose resource ids are unknown until apply, so a type-wide wildcard was used. */
  broad: string[];
  /**
   * With a changeId: new resources whose effects are tag-scoped but which the plan doesn't tag
   * zylorx-change=<changeId>. AWS would refuse their creation under the contract.
   */
  untagged: string[];
}

type Op = "create" | "update" | "delete";
interface Ctx {
  before: Record<string, any>;
  after: Record<string, any>;
  unknown: Record<string, any>;
  region: string;
  account: string;
}
interface Mapped {
  action: string;
  resource: string;
  broad?: boolean;
  /** sha256 of the canonical policy document the call will send, when known at plan time. */
  doc?: string;
  /** The resource will be created by this same change, so only it (not any existing one) may be touched. */
  newOnly?: boolean;
  /** iam:AttachRolePolicy: the managed policy being attached. */
  policyArn?: string;
}

/** Use the planned value if it is known now, else fall back to a wildcard. */
function known(value: unknown, isUnknown: unknown, build: (v: string) => string, wild: string): { resource: string; broad: boolean } {
  if (typeof value === "string" && value && !isUnknown) return { resource: build(value), broad: false };
  return { resource: wild, broad: true };
}
const one = (action: string, r: { resource: string; broad: boolean }): Mapped[] => [{ action, resource: r.resource, broad: r.broad }];

/**
 * Like `one`, for calls that send a policy document. If the document is known at plan time its
 * hash is bound into the effect; if not, the effect cannot pin it and is reported as broad.
 */
const withDoc = (action: string, r: { resource: string; broad: boolean }, value: unknown, isUnknown: unknown): Mapped[] => {
  const doc = isUnknown ? undefined : documentHash(value);
  return [{ action, resource: r.resource, broad: r.broad || doc === undefined, ...(doc ? { doc } : {}) }];
};
const PAB_FIELDS = { block_public_acls: "BlockPublicAcls", block_public_policy: "BlockPublicPolicy", ignore_public_acls: "IgnorePublicAcls", restrict_public_buckets: "RestrictPublicBuckets" } as const;
const pabSettings = (c: Ctx): Mapped[] =>
  withDoc(
    "s3:PutBucketPublicAccessBlock",
    bucket(c, "after"),
    publicAccessBlockDocument(Object.fromEntries(Object.entries(PAB_FIELDS).map(([tf, aws]) => [aws, c.after[tf]]))),
    Object.keys(PAB_FIELDS).some((f) => c.unknown[f]),
  );
const roleArnOf = (c: Ctx, name: unknown, isUnknown: unknown) =>
  known(name, isUnknown, (v) => `arn:aws:iam::${c.account}:role/${v}`, `arn:aws:iam::${c.account}:role/*`);

const bucket = (c: Ctx, side: "before" | "after") =>
  known(c[side].bucket, side === "after" && c.unknown.bucket, (v) => `arn:aws:s3:::${v}`, "arn:aws:s3:::*");
const role = (c: Ctx, field = "role") =>
  known(c.after[field], c.unknown[field], (v) => `arn:aws:iam::${c.account}:role/${v}`, `arn:aws:iam::${c.account}:role/*`);
const sgId = (c: Ctx) =>
  known(c.after.security_group_id, c.unknown.security_group_id, (v) => `arn:aws:ec2:${c.region}:${c.account}:security-group/${v}`, `arn:aws:ec2:${c.region}:${c.account}:security-group/*`);
/**
 * The two default-egress removals Terraform makes after CreateSecurityGroup, exactly as the provider
 * sends them (protocol -1, ports 0-0), one per IP family. Observed in CloudTrail on 2026-12-11.
 */
const allTraffic = (v4: string[], v6: string[]) =>
  documentHash(ingressDocument([{ protocol: "-1", fromPort: 0, toPort: 0, cidrIpv4: v4, cidrIpv6: v6, groups: [], prefixLists: [] }]))!;
const DEFAULT_EGRESS = [allTraffic(["0.0.0.0/0"], []), allTraffic([], ["::/0"])];
const sgArnOf = (c: Ctx, id: unknown) => `arn:aws:ec2:${c.region}:${c.account}:security-group/${id}`;
/** A group created in this same plan has no id yet: pin calls to "groups this session creates". */
const newSg = (c: Ctx, action: string): Mapped => ({ action, resource: `arn:aws:ec2:${c.region}:${c.account}:security-group/*`, newOnly: true });

/** The ingress rule a aws_vpc_security_group_ingress_rule will add, hashed like CloudTrail's ipPermissions. */
function ingressRuleDoc(a: Record<string, any>, unknown: Record<string, any>): string | undefined {
  const fields = ["ip_protocol", "from_port", "to_port", "cidr_ipv4", "cidr_ipv6", "referenced_security_group_id", "prefix_list_id"];
  if (fields.some((f) => unknown[f])) return undefined; // e.g. a rule that references a group created in the same plan
  return documentHash(
    ingressDocument([
      {
        protocol: a.ip_protocol ?? "",
        fromPort: a.from_port ?? null,
        toPort: a.to_port ?? null,
        cidrIpv4: a.cidr_ipv4 ? [a.cidr_ipv4] : [],
        cidrIpv6: a.cidr_ipv6 ? [a.cidr_ipv6] : [],
        groups: a.referenced_security_group_id ? [a.referenced_security_group_id] : [],
        prefixLists: a.prefix_list_id ? [a.prefix_list_id] : [],
      },
    ]),
  );
}
const ingressCreate = (c: Ctx): Mapped[] => {
  const doc = ingressRuleDoc(c.after, c.unknown);
  const target = sgId(c);
  const base: Mapped = target.broad
    ? { ...newSg(c, "ec2:AuthorizeSecurityGroupIngress") } // the group is created by this same change
    : { action: "ec2:AuthorizeSecurityGroupIngress", resource: target.resource };
  return [{ ...base, broad: doc === undefined, ...(doc ? { doc } : {}) }];
};

type Rule = Partial<Record<Op, (c: Ctx) => Mapped[]>>;
const RULES: Record<string, Rule> = {
  aws_s3_bucket: {
    create: (c) => one("s3:CreateBucket", known(c.after.bucket, c.unknown.bucket, (v) => `arn:aws:s3:::${v}`, "arn:aws:s3:::*")),
    delete: (c) => one("s3:DeleteBucket", bucket(c, "before")),
  },
  aws_s3_bucket_policy: {
    create: (c) => withDoc("s3:PutBucketPolicy", bucket(c, "after"), c.after.policy, c.unknown.policy),
    update: (c) => withDoc("s3:PutBucketPolicy", bucket(c, "after"), c.after.policy, c.unknown.policy),
  },
  aws_s3_bucket_public_access_block: {
    create: (c) => pabSettings(c),
    update: (c) => pabSettings(c),
    // Removing the block uses the same IAM permission (see the catalog entry), pinned to "removed".
    delete: (c) => withDoc("s3:PutBucketPublicAccessBlock", bucket(c, "before"), PUBLIC_ACCESS_BLOCK_REMOVED, false),
  },
  aws_instance: {
    create: (c) => one("ec2:RunInstances", { resource: `arn:aws:ec2:${c.region}:${c.account}:instance/*`, broad: true }),
    delete: (c) => one("ec2:TerminateInstances", known(c.before.id, false, (v) => `arn:aws:ec2:${c.region}:${c.account}:instance/${v}`, `arn:aws:ec2:${c.region}:${c.account}:instance/*`)),
  },
  aws_security_group: {
    // Terraform's provider also revokes AWS's default allow-all egress rule right after creating a
    // group. The plan doesn't show that call, but it happens, so the contract has to cover it.
    create: (c) => [newSg(c, "ec2:CreateSecurityGroup"), ...DEFAULT_EGRESS.map((doc) => ({ ...newSg(c, "ec2:RevokeSecurityGroupEgress"), doc }))],
    delete: (c) => [{ action: "ec2:DeleteSecurityGroup", resource: sgArnOf(c, c.before.id) }],
  },
  aws_vpc_security_group_ingress_rule: {
    create: ingressCreate,
    delete: (c) => [{ action: "ec2:RevokeSecurityGroupIngress", resource: sgArnOf(c, c.before.security_group_id) }],
  },
  aws_security_group_rule: {
    create: (c) => (c.after.type === "ingress" ? one("ec2:AuthorizeSecurityGroupIngress", sgId(c)) : []),
  },
  aws_iam_role: {
    // the trust policy decides who can become the role, so it is bound like a permissions policy
    create: (c) => withDoc("iam:CreateRole", roleArnOf(c, c.after.name, c.unknown.name), c.after.assume_role_policy, c.unknown.assume_role_policy),
    delete: (c) => one("iam:DeleteRole", roleArnOf(c, c.before.name, false)),
  },
  aws_iam_role_policy_attachment: {
    create: (c) => {
      const arn = typeof c.after.policy_arn === "string" && !c.unknown.policy_arn ? c.after.policy_arn : undefined;
      // without a known policy ARN the broker refuses the contract (any policy could be attached)
      return one("iam:AttachRolePolicy", role(c)).map((m) => ({ ...m, ...(arn ? { policyArn: arn } : { broad: true }) }));
    },
  },
  aws_iam_role_policy: {
    create: (c) => withDoc("iam:PutRolePolicy", role(c), c.after.policy, c.unknown.policy),
    update: (c) => withDoc("iam:PutRolePolicy", role(c), c.after.policy, c.unknown.policy),
    delete: (c) => one("iam:DeleteRolePolicy", roleArnOf(c, c.before.role, false)),
  },
  aws_lambda_function: {
    update: (c) =>
      one("lambda:UpdateFunctionCode", known(c.after.function_name, c.unknown.function_name, (v) => `arn:aws:lambda:${c.region}:${c.account}:function:${v}`, `arn:aws:lambda:${c.region}:${c.account}:function:*`)),
  },
  aws_db_instance: {
    delete: (c) => one("rds:DeleteDBInstance", known(c.before.identifier, false, (v) => `arn:aws:rds:${c.region}:${c.account}:db:${v}`, `arn:aws:rds:${c.region}:${c.account}:db:*`)),
  },
  aws_kms_key: {
    delete: (c) => one("kms:ScheduleKeyDeletion", known(c.before.key_id ?? c.before.id, false, (v) => `arn:aws:kms:${c.region}:${c.account}:key/${v}`, `arn:aws:kms:${c.region}:${c.account}:key/*`)),
  },
  aws_dynamodb_table: {
    delete: (c) => one("dynamodb:DeleteTable", known(c.before.name ?? c.before.id, false, (v) => `arn:aws:dynamodb:${c.region}:${c.account}:table/${v}`, `arn:aws:dynamodb:${c.region}:${c.account}:table/*`)),
  },
};

export function contractFromPlan(plan: TfPlan, opts: PlanOptions): PlanResult {
  // one effect per (action, policy document): two different documents must not share an effect
  const byAction = new Map<string, { action: string; doc?: string; newOnly?: boolean; resources: Set<string>; policyArns: Set<string>; count: number }>();
  const unsupported: PlanResult["unsupported"] = [];
  const broad = new Set<string>();
  const untagged = new Set<string>();

  for (const rc of plan.resource_changes ?? []) {
    if (rc.mode && rc.mode !== "managed") continue;
    const ops = rc.change.actions.filter((a): a is Op => a === "create" || a === "update" || a === "delete");
    for (const op of ops) {
      const ctx: Ctx = {
        before: rc.change.before ?? {},
        after: rc.change.after ?? {},
        unknown: rc.change.after_unknown ?? {},
        region: opts.region,
        account: opts.accountId,
      };
      const mapper = RULES[rc.type]?.[op];
      if (!mapper) {
        unsupported.push({ address: rc.address, type: rc.type, operation: op });
        continue;
      }
      if (opts.changeId && op === "create" && TAG_SCOPED_CREATES.has(rc.type)) {
        const tags = (ctx.after.tags_all ?? ctx.after.tags ?? {}) as Record<string, unknown>;
        if (tags[CHANGE_TAG] !== opts.changeId) untagged.add(rc.address);
      }
      for (const m of mapper(ctx)) {
        const key = `${m.action}|${m.doc ?? ""}|${m.newOnly ? "new" : ""}`;
        const slot = byAction.get(key) ?? { action: m.action, ...(m.doc ? { doc: m.doc } : {}), ...(m.newOnly ? { newOnly: true } : {}), resources: new Set<string>(), policyArns: new Set<string>(), count: 0 };
        slot.resources.add(m.resource);
        if (m.policyArn) slot.policyArns.add(m.policyArn);
        slot.count++;
        byAction.set(key, slot);
        if (m.broad) broad.add(rc.address);
      }
    }
  }

  const effects: EffectSpec[] = [...byAction.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([, v]) => ({
      action: v.action,
      resources: [...v.resources].sort(),
      maxCount: v.count,
      ...(v.doc ? { documentSha256: v.doc } : {}),
      ...(v.newOnly ? { newResourcesOnly: true } : {}),
      ...(v.policyArns.size > 0 ? { policyArns: [...v.policyArns].sort() } : {}),
    }));

  const contract = newContract({
    requester: opts.requester,
    target: { accountId: opts.accountId, region: opts.region, roleArn: opts.roleArn },
    intent: opts.intent,
    effects,
    ...(opts.changeId ? { changeId: opts.changeId } : {}),
    ...(opts.ttlMinutes !== undefined ? { ttlMinutes: opts.ttlMinutes } : {}),
    ...(opts.now ? { now: opts.now } : {}),
    source: {
      type: "terraform-plan",
      planSha256: opts.planSha256,
      ...(opts.tfplanSha256 ? { tfplanSha256: opts.tfplanSha256 } : {}),
      ...(opts.lockSha256 ? { lockSha256: opts.lockSha256 } : {}),
      ...(opts.repo ? { repo: opts.repo } : {}),
      ...(opts.commit ? { commit: opts.commit } : {}),
    },
  });
  return { contract, unsupported, broad: [...broad], untagged: [...untagged] };
}
