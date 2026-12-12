import { randomUUID } from "node:crypto";
import { canonicalize } from "./canonical.js";
import { lookupAction } from "./catalog.js";
import { sha256Hex, signPayload, verifyPayload, type KeyFile } from "./crypto.js";
import type { Contract, ContractSignature, EffectSpec, SignedContract, TrustStore } from "./types.js";

export const MAX_LIFETIME_MS = 24 * 60 * 60 * 1000;

export interface NewContractInput {
  requester: Contract["requester"];
  target: Contract["target"];
  intent: string;
  effects: EffectSpec[];
  ttlMinutes?: number;
  now?: Date;
  source?: Contract["source"];
  changeId?: string;
}

/** Tag key Terraform writes on resources a change creates, and the broker's conditions check. */
export const CHANGE_TAG = "zylorx-change";
export const CHANGE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9-]{7,63}$/;

export function newContract(input: NewContractInput): Contract {
  if (input.changeId !== undefined && !CHANGE_ID_RE.test(input.changeId)) throw new Error("changeId must be 8-64 letters, digits or dashes");
  const now = input.now ?? new Date();
  const ttl = (input.ttlMinutes ?? 60) * 60_000;
  return {
    schema: "zylorx/v1",
    id: randomUUID(),
    createdAt: now.toISOString(),
    notBefore: now.toISOString(),
    expiresAt: new Date(now.getTime() + ttl).toISOString(),
    requester: input.requester,
    target: input.target,
    intent: input.intent,
    effects: input.effects,
    ...(input.source ? { source: input.source } : {}),
    ...(input.changeId ? { changeId: input.changeId } : {}),
  };
}

export const hashContract = (c: Contract): string => sha256Hex(canonicalize(c));

/** The exact bytes a signer commits to: which contract, in which role, when. */
const sigPayload = (contractHash: string, role: ContractSignature["role"], signedAt: string) => ({ contractHash, role, signedAt });

export function signContract(
  input: Contract | SignedContract,
  key: KeyFile,
  role: ContractSignature["role"],
  now: Date = new Date(),
): SignedContract {
  const base: SignedContract =
    "contract" in input ? structuredClone(input) : { contract: input, contractHash: hashContract(input), signatures: [] };
  if (base.contractHash !== hashContract(base.contract)) throw new Error("contractHash does not match contract");
  const signedAt = now.toISOString();
  const signature = signPayload(key.privateKeyPem, "contract-signature", sigPayload(base.contractHash, role, signedAt));
  base.signatures = base.signatures.filter((s) => !(s.keyId === key.keyId && s.role === role));
  base.signatures.push({ keyId: key.keyId, role, signedAt, signature });
  return base;
}

/** Structural and safety checks on the effect list, independent of signatures. */
export function validateEffects(effects: EffectSpec[]): string[] {
  const errors: string[] = [];
  if (!Array.isArray(effects) || effects.length === 0) return ["contract has no effects"];
  for (const [i, e] of effects.entries()) {
    const where = `effects[${i}] (${e.action})`;
    if (!lookupAction(e.action)) errors.push(`${where}: action is not in the CloudTrail catalog, so it could not be reconciled`);
    if (!Array.isArray(e.resources) || e.resources.length === 0) errors.push(`${where}: no resources listed`);
    for (const r of e.resources ?? []) {
      if (r === "*" || r === "arn:*" || /^arn:[^:]*:\*$/.test(r)) {
        errors.push(`${where}: resource "${r}" is over-broad`);
        continue;
      }
      if (!r.startsWith("arn:")) {
        errors.push(`${where}: resource "${r}" is not an ARN pattern`);
        continue;
      }
      const parts = r.split(":");
      if (parts.length < 6) {
        errors.push(`${where}: resource "${r}" is not a complete ARN`);
        continue;
      }
      // partition, service, region and account must be literal: a wildcard there reaches other accounts or regions
      if (parts.slice(1, 5).some((p) => /[*?]/.test(p))) errors.push(`${where}: resource "${r}" has a wildcard in its partition, service, region or account`);
      // A whole resource type (role/*, security-group/*, arn:aws:s3:::*) is only acceptable for resources
      // this change creates: either pinned to new resources, or an action that creates them with IDs not known in advance.
      const resource = parts.slice(5).join(":");
      if (/^(?:[A-Za-z0-9-]+[/:])?\*$/.test(resource) && !e.newResourcesOnly && !lookupAction(e.action)?.creates) {
        errors.push(`${where}: resource "${r}" covers a whole resource type; name the resources, or use newResourcesOnly`);
      }
    }
    if (e.maxCount !== undefined && (!Number.isInteger(e.maxCount) || e.maxCount < 1)) errors.push(`${where}: maxCount must be a positive integer`);
    if (e.documentSha256 !== undefined) {
      if (!/^[0-9a-f]{64}$/.test(e.documentSha256)) errors.push(`${where}: documentSha256 must be 64 lowercase hex characters`);
      if (!lookupAction(e.action)?.document) errors.push(`${where}: documentSha256 is only meaningful for actions that send a policy document`);
    }
  }
  return errors;
}

/** Allowed clock difference between the planner and the signer. */
const CLOCK_SKEW_MS = 5 * 60_000;

export interface VerifyOptions {
  now?: Date;
  /** Skip the time-window check (used when reconciling after expiry). */
  ignoreWindow?: boolean;
}

export interface VerifyResult {
  ok: boolean;
  errors: string[];
  approverKeyIds: string[];
  requesterKeyIds: string[];
}

export function verifyContract(signed: SignedContract, trust: TrustStore, opts: VerifyOptions = {}): VerifyResult {
  const errors: string[] = [];
  const c = signed.contract;
  const now = opts.now ?? new Date();

  if (c.schema !== "zylorx/v1") errors.push(`unsupported schema "${c.schema}"`);
  if (signed.contractHash !== hashContract(c)) errors.push("contractHash does not match the canonical contract (tampered)");
  errors.push(...validateEffects(c.effects));
  if (c.changeId !== undefined && !CHANGE_ID_RE.test(c.changeId)) errors.push("changeId must be 8-64 letters, digits or dashes");

  const nb = Date.parse(c.notBefore);
  const exp = Date.parse(c.expiresAt);
  if (Number.isNaN(nb) || Number.isNaN(exp)) errors.push("invalid notBefore/expiresAt");
  else {
    if (exp <= nb) errors.push("expiresAt must be after notBefore");
    if (exp - nb > MAX_LIFETIME_MS) errors.push("contract lifetime exceeds 24h");
    if (!opts.ignoreWindow) {
      if (now.getTime() < nb) errors.push("contract is not yet valid");
      if (now.getTime() >= exp) errors.push("contract has expired");
    }
  }

  const approverKeyIds: string[] = [];
  const requesterKeyIds: string[] = [];
  for (const s of signed.signatures) {
    const key = trust.keys.find((k) => k.keyId === s.keyId && k.role === s.role);
    if (!key) continue; // not a trusted key for that role: it simply does not count
    const at = Date.parse(s.signedAt);
    if (Number.isNaN(at) || at < nb - CLOCK_SKEW_MS || at > exp) {
      errors.push(`signature by ${s.keyId.slice(0, 12)} (${s.role}) is dated outside the contract's validity window`);
      continue;
    }
    const ok = verifyPayload(key.publicKeyPem, "contract-signature", sigPayload(signed.contractHash, s.role, s.signedAt), s.signature);
    if (!ok) {
      errors.push(`signature by ${s.keyId.slice(0, 12)} (${s.role}) is invalid`);
      continue;
    }
    (s.role === "approver" ? approverKeyIds : requesterKeyIds).push(s.keyId);
  }
  if (approverKeyIds.length === 0) errors.push("no valid signature from a trusted approver");
  // Two-party control is opt-in by key: once trust.json lists any requester key, a contract needs a
  // valid requester signature from a key that did not also approve it.
  if (trust.keys.some((k) => k.role === "requester") && !requesterKeyIds.some((k) => !approverKeyIds.includes(k))) {
    errors.push("no valid signature from a trusted requester (trust.json lists requester keys, so one is required)");
  }
  const overlap = approverKeyIds.filter((k) => requesterKeyIds.includes(k));
  if (overlap.length > 0 && approverKeyIds.every((k) => overlap.includes(k))) {
    errors.push("approver key is the same as the requester key (separation of duties)");
  }
  return { ok: errors.length === 0, errors, approverKeyIds, requesterKeyIds };
}

/** Deterministic STS role session name, so CloudTrail events trace back to the contract. */
export const SESSION_PREFIX = "ec-";
export const sessionNameFor = (contractHash: string): string => `${SESSION_PREFIX}${contractHash.slice(0, 32)}`;
