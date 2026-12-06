/**
 * Signed, hash-chained evidence log (JSONL). Each entry commits to the previous
 * entry's hash and is signed by the evidence key, so editing, deleting or
 * reordering any entry is detectable. Publishing the head hash somewhere
 * external (e.g. a git tag or a ticket) anchors the log against truncation.
 */
import { appendFileSync, existsSync, readFileSync } from "node:fs";
import { canonicalize } from "./canonical.js";
import { sha256Hex, signPayload, verifyPayload, type KeyFile } from "./crypto.js";

export interface EvidenceEntry {
  seq: number;
  ts: string;
  type: string;
  /** contractHash this entry is about. */
  subject: string;
  data: unknown;
  prevHash: string;
  hash: string;
  keyId: string;
  signature: string;
}

export const GENESIS = "0".repeat(64);

type Unsigned = Omit<EvidenceEntry, "hash" | "keyId" | "signature">;
const entryHash = (e: Unsigned & { keyId: string }) => sha256Hex(canonicalize(e));

export class EvidenceLog {
  private entries: EvidenceEntry[];
  constructor(
    private readonly path: string | undefined,
    private readonly key: KeyFile,
  ) {
    this.entries = path && existsSync(path) ? readEvidence(path) : [];
  }

  get head(): string {
    return this.entries.at(-1)?.hash ?? GENESIS;
  }

  all(): readonly EvidenceEntry[] {
    return this.entries;
  }

  append(type: string, subject: string, data: unknown, now: Date = new Date()): EvidenceEntry {
    const base = {
      seq: this.entries.length,
      ts: now.toISOString(),
      type,
      subject,
      data,
      prevHash: this.head,
      keyId: this.key.keyId,
    };
    const hash = entryHash(base);
    const signature = signPayload(this.key.privateKeyPem, "evidence-entry", { hash });
    const entry: EvidenceEntry = { ...base, hash, signature };
    this.entries.push(entry);
    if (this.path) appendFileSync(this.path, JSON.stringify(entry) + "\n");
    return entry;
  }
}

export function readEvidence(path: string): EvidenceEntry[] {
  return readFileSync(path, "utf8")
    .split("\n")
    .filter((l) => l.trim())
    .map((l) => JSON.parse(l) as EvidenceEntry);
}

export interface EvidenceVerdict {
  ok: boolean;
  errors: string[];
  head: string;
  count: number;
}

export function verifyEvidence(entries: readonly EvidenceEntry[], publicKeyPem: string, expectedHead?: string): EvidenceVerdict {
  const errors: string[] = [];
  let prev = GENESIS;
  for (const [i, e] of entries.entries()) {
    if (e.seq !== i) errors.push(`entry ${i}: sequence is ${e.seq}`);
    if (e.prevHash !== prev) errors.push(`entry ${i}: chain broken (prevHash mismatch)`);
    const { hash, signature, ...rest } = e;
    if (entryHash(rest as Unsigned & { keyId: string }) !== hash) errors.push(`entry ${i}: content does not match its hash`);
    if (!verifyPayload(publicKeyPem, "evidence-entry", { hash }, signature)) errors.push(`entry ${i}: bad signature`);
    prev = hash;
  }
  if (expectedHead && prev !== expectedHead) errors.push("head hash differs from the anchored head (log truncated or replaced)");
  return { ok: errors.length === 0, errors, head: prev, count: entries.length };
}
