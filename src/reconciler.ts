/**
 * Reconciler: compares what CloudTrail says happened against what the contract allowed.
 *
 * Findings:
 *  - unattested       a successful mutating call made under the contract's session that no
 *                     effect covers (wrong action, wrong resource, over maxCount, unknown API,
 *                     or a resource we could not determine). Fails closed.
 *  - attempted-denied a call made under the contract's session that AWS denied. The session
 *                     policy held, but the actor tried something outside (or broken inside) the contract.
 *  - orphaned         inside the contract window, the target role was assumed, or used for a
 *                     mutating call, by any session other than this contract's own. Session names
 *                     are predictable (ec-<contract hash>), so another "ec-*" session is not trusted
 *                     as some other contract's: changes to one target role must not overlap in time.
 */
import { globMatch, isReadOnlyEvent, lookupEvent, documentHash } from "./catalog.js";
import { hashContract, SESSION_PREFIX, sessionNameFor } from "./contract.js";
import type { CloudTrailRecord, SignedContract } from "./types.js";

export type FindingKind = "unattested" | "attempted-denied" | "orphaned";

export interface Finding {
  kind: FindingKind;
  severity: "medium" | "high" | "critical";
  eventId: string;
  eventTime: string;
  eventSource: string;
  eventName: string;
  principal: string;
  resources: string[];
  reason: string;
}

export interface ReconcileReport {
  contractId: string;
  contractHash: string;
  sessionName: string;
  generatedAt: string;
  verdict: "clean" | "violations";
  eventsExamined: number;
  matched: { eventId: string; eventName: string; effectIndex: number; resources: string[] }[];
  findings: Finding[];
  /** Approved effects that never ran. Informational, not a violation. */
  unusedEffects: { index: number; action: string }[];
  counts: Record<FindingKind, number>;
}

export interface ReconcileOptions {
  now?: Date;
  /** Extra time after expiry to still attribute events (credentials outlive the contract by up to their duration). */
  slackMs?: number;
}

const DENIED = /AccessDenied|Unauthorized|Forbidden/i;

const principalOf = (e: CloudTrailRecord) => e.userIdentity?.arn ?? e.userIdentity?.principalId ?? "unknown";
const isAssumeRole = (e: CloudTrailRecord) => e.eventSource === "sts.amazonaws.com" && e.eventName === "AssumeRole";
const sessionOf = (e: CloudTrailRecord) => (e.userIdentity?.arn ?? "").split("/").at(-1) ?? "";

export function reconcile(signed: SignedContract, events: CloudTrailRecord[], opts: ReconcileOptions = {}): ReconcileReport {
  if (hashContract(signed.contract) !== signed.contractHash) throw new Error("contract hash mismatch: refusing to reconcile a tampered contract");
  const c = signed.contract;
  const sessionName = sessionNameFor(signed.contractHash);
  const roleName = c.target.roleArn.split("/").at(-1) ?? "";
  const viaTarget = (e: CloudTrailRecord) => (e.userIdentity?.arn ?? "").includes(`:assumed-role/${roleName}/`);
  // A session counts as this contract's only if it is the target role AND carries this contract's session name.
  const inOwnSession = (e: CloudTrailRecord) => viaTarget(e) && sessionOf(e) === sessionName;
  let ownIssues = 0;
  const windowStart = Date.parse(c.notBefore);
  const windowEnd = Date.parse(c.expiresAt) + (opts.slackMs ?? 20 * 60_000);

  const seen = new Set<string>();
  const sorted = events
    .filter((e) => (seen.has(e.eventID) ? false : (seen.add(e.eventID), true)))
    .sort((a, b) => Date.parse(a.eventTime) - Date.parse(b.eventTime));

  // Resources this contract's own session created (e.g. a new security group's id), which
  // newResourcesOnly effects may touch.
  const created = new Set<string>();
  for (const e of sorted) {
    const spec = lookupEvent(e);
    if (spec?.creates && inOwnSession(e) && !e.errorCode) for (const r of spec.resources(e)) created.add(r);
  }

  const usage = c.effects.map(() => 0);
  const findings: Finding[] = [];
  const matched: ReconcileReport["matched"] = [];

  const mk = (kind: FindingKind, severity: Finding["severity"], e: CloudTrailRecord, resources: string[], reason: string): Finding => ({
    kind,
    severity,
    eventId: e.eventID,
    eventTime: e.eventTime,
    eventSource: e.eventSource,
    eventName: e.eventName,
    principal: principalOf(e),
    resources,
    reason,
  });

  for (const e of sorted) {
    const spec = lookupEvent(e);
    const resources = spec ? spec.resources(e) : [];
    const inSession = inOwnSession(e);
    const viaRole = viaTarget(e);
    const t = Date.parse(e.eventTime);
    const inWindow = t >= windowStart && t <= windowEnd;

    // Who became the target role. The broker assumes it once, with this contract's session name.
    if (isAssumeRole(e)) {
      const req = (e.requestParameters ?? {}) as { roleArn?: string; roleSessionName?: string };
      if (req.roleArn === c.target.roleArn && req.roleSessionName === sessionName && !e.errorCode) {
        ownIssues++;
        // The broker issues one session per contract run; another one means the contract was reused.
        if (ownIssues > 1) {
          findings.push(mk("orphaned", "medium", e, [c.target.roleArn], `credentials for this contract were issued again (issue #${ownIssues}) by ${principalOf(e)}`));
        }
        continue;
      }
      if (req.roleArn === c.target.roleArn && req.roleSessionName !== sessionName && inWindow && !e.errorCode) {
        findings.push(
          mk("orphaned", "high", e, [c.target.roleArn], `${principalOf(e)} assumed the target role as "${req.roleSessionName ?? "?"}", not through this contract`),
        );
      }
      continue;
    }

    if (inSession) {
      const denied = !!e.errorCode && DENIED.test(e.errorCode);
      if (denied) {
        findings.push(
          mk("attempted-denied", spec?.risk ?? "medium", e, resources, `AWS denied ${e.eventName} (${e.errorCode}) made under this contract's credentials`),
        );
        continue;
      }
      if (e.errorCode || isReadOnlyEvent(e)) continue; // failed non-auth calls and reads change nothing

      if (!spec) {
        findings.push(mk("unattested", "high", e, resources, `${e.eventSource}:${e.eventName} is a mutating API outside the catalog; no contract can cover it`));
        continue;
      }
      if (resources.length === 0) {
        findings.push(mk("unattested", "high", e, resources, "could not determine the affected resources from the event, so it cannot be matched"));
        continue;
      }
      const byResource = c.effects
        .map((eff, index) => ({ eff, index }))
        .filter(({ eff }) => eff.action === spec.action && resources.every((r) => eff.resources.some((p) => globMatch(p, r))));
      if (byResource.length === 0) {
        findings.push(mk("unattested", spec.risk, e, resources, `no effect permits ${spec.action} on ${resources.join(", ")}`));
        continue;
      }
      const foreign = resources.filter((r) => !created.has(r));
      const ownedOk = byResource.filter(({ eff }) => !eff.newResourcesOnly || foreign.length === 0);
      if (ownedOk.length === 0) {
        findings.push(mk("unattested", spec.risk, e, resources, `${spec.action} touched ${foreign.join(", ")}, which this contract's session did not create`));
        continue;
      }
      const attached: unknown = (e.requestParameters as { policyArn?: unknown } | undefined)?.policyArn;
      const policyOk = ownedOk.filter(({ eff }) => !eff.policyArns || (typeof attached === "string" && eff.policyArns.includes(attached)));
      if (policyOk.length === 0) {
        findings.push(mk("unattested", spec.risk, e, resources, `${spec.action} attached ${String(attached)}, which is not an approved policy`));
        continue;
      }
      const docHash = spec.document ? documentHash(spec.document(e)) : undefined;
      const candidates = policyOk.filter(({ eff }) => eff.documentSha256 === undefined || eff.documentSha256 === docHash);
      if (candidates.length === 0) {
        findings.push(
          mk(
            "unattested",
            spec.risk,
            e,
            resources,
            docHash
              ? `${spec.action} sent a ${spec.action.startsWith("ec2:") ? "rule set" : "policy document"} (sha256 ${docHash.slice(0, 12)}) that differs from the approved one`
              : `${spec.action} carried no readable document, so it cannot be matched to the approved one`,
          ),
        );
        continue;
      }
      const open = candidates.find(({ eff, index }) => eff.maxCount === undefined || (usage[index] ?? 0) < eff.maxCount);
      if (!open) {
        findings.push(mk("unattested", spec.risk, e, resources, `${spec.action} exceeded the approved maxCount`));
        continue;
      }
      usage[open.index] = (usage[open.index] ?? 0) + 1;
      matched.push({ eventId: e.eventID, eventName: e.eventName, effectIndex: open.index, resources });
      continue;
    }

    // Not this contract's session: any other use of the target role in the window is a bypass of the broker.
    if (viaRole && !isReadOnlyEvent(e) && inWindow) {
      const failed = e.errorCode ? ` (failed: ${e.errorCode})` : "";
      const who = sessionOf(e) || "role";
      const why = who.startsWith(SESSION_PREFIX) ? "a session not issued for this contract" : "no contract session";
      findings.push(mk("orphaned", spec?.risk ?? "high", e, resources, `${e.eventName}${failed} by ${who} used the target role with ${why}`));
    }
  }

  const counts: Record<FindingKind, number> = { unattested: 0, "attempted-denied": 0, orphaned: 0 };
  for (const f of findings) counts[f.kind]++;

  return {
    contractId: c.id,
    contractHash: signed.contractHash,
    sessionName,
    generatedAt: (opts.now ?? new Date()).toISOString(),
    verdict: findings.length === 0 ? "clean" : "violations",
    eventsExamined: sorted.length,
    matched,
    findings,
    unusedEffects: c.effects.flatMap((eff, index) => ((usage[index] ?? 0) === 0 ? [{ index, action: eff.action }] : [])),
    counts,
  };
}
