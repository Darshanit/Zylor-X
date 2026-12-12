/**
 * Signed, hash-chained evidence log (JSONL). Each entry commits to the previous
 * entry's hash and is signed by the evidence key, so editing, deleting or
 * reordering any entry is detectable. Publishing the head hash somewhere
 * external (e.g. a git tag or a ticket) anchors the log against truncation.
 *
 * One chain can span many runs: a run's local file holds only that run's
 * entries (a "segment") and starts from a checkpoint, the head of the archived
 * chain (see archive.ts). Joining all segments in order gives the full chain.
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

/** Where a segment continues the chain: the next sequence number and the hash it must commit to. */
export interface ChainCheckpoint {
  nextSeq: number;
  prevHash: string;
}

export const GENESIS_CHECKPOINT: ChainCheckpoint = { nextSeq: 0, prevHash: GENESIS };

type Unsigned = Omit<EvidenceEntry, "hash" | "keyId" | "signature">;
const entryHash = (e: Unsigned & { keyId: string }) => sha256Hex(canonicalize(e));

export class EvidenceLog {
  private entries: EvidenceEntry[];
  private readonly start: ChainCheckpoint;
  /**
   * @param start checkpoint to continue from when the file is empty or missing (default: genesis).
   *   Once the file has entries, the log continues from its last entry.
   */
  constructor(
    private readonly path: string | undefined,
    private readonly key: KeyFile,
    start: ChainCheckpoint = GENESIS_CHECKPOINT,
  ) {
    this.entries = path && existsSync(path) ? readEvidence(path) : [];
    this.start = this.entries[0] ? { nextSeq: this.entries[0].seq, prevHash: this.entries[0].prevHash } : start;
  }

  get head(): string {
    return this.entries.at(-1)?.hash ?? this.start.prevHash;
  }

  get nextSeq(): number {
    const last = this.entries.at(-1);
    return last ? last.seq + 1 : this.start.nextSeq;
  }

  all(): readonly EvidenceEntry[] {
    return this.entries;
  }

  append(type: string, subject: string, data: unknown, now: Date = new Date()): EvidenceEntry {
    const base = {
      seq: this.nextSeq,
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

export function parseEvidence(text: string): EvidenceEntry[] {
  return text
    .split("\n")
    .filter((l) => l.trim())
    .map((l) => JSON.parse(l) as EvidenceEntry);
}

export function readEvidence(path: string): EvidenceEntry[] {
  return parseEvidence(readFileSync(path, "utf8"));
}

export const serializeEvidence = (entries: readonly EvidenceEntry[]): string => entries.map((e) => JSON.stringify(e) + "\n").join("");

export interface EvidenceVerdict {
  ok: boolean;
  errors: string[];
  head: string;
  count: number;
  /** Sequence number of the last entry, or -1 for an empty log from genesis. */
  lastSeq: number;
}

export interface EvidenceVerifyOptions {
  /** Anchored head hash the log must end at. */
  expectedHead?: string;
  /** Verify a segment that continues the chain from this checkpoint (default: genesis). */
  start?: ChainCheckpoint;
}

/**
 * @param keys one public key PEM, or evidence public keys by keyId (to verify a chain that spans key rotations).
 */
export function verifyEvidence(
  entries: readonly EvidenceEntry[],
  keys: string | ReadonlyMap<string, string>,
  opts: string | EvidenceVerifyOptions = {},
): EvidenceVerdict {
  const { expectedHead, start = GENESIS_CHECKPOINT } = typeof opts === "string" ? { expectedHead: opts } : opts;
  const errors: string[] = [];
  let prev = start.prevHash;
  for (const [i, e] of entries.entries()) {
    const want = start.nextSeq + i;
    if (e.seq !== want) errors.push(`entry ${want}: sequence is ${e.seq}`);
    if (e.prevHash !== prev) errors.push(`entry ${want}: chain broken (prevHash mismatch)`);
    const { hash, signature, ...rest } = e;
    if (entryHash(rest as Unsigned & { keyId: string }) !== hash) errors.push(`entry ${want}: content does not match its hash`);
    const pem = typeof keys === "string" ? keys : keys.get(e.keyId);
    if (!pem) errors.push(`entry ${want}: signed by unknown evidence key ${String(e.keyId).slice(0, 12)}`);
    else if (!verifyPayload(pem, "evidence-entry", { hash }, signature)) errors.push(`entry ${want}: bad signature`);
    prev = hash;
  }
  if (expectedHead && prev !== expectedHead) errors.push("head hash differs from the anchored head (log truncated or replaced)");
  return { ok: errors.length === 0, errors, head: prev, count: entries.length, lastSeq: start.nextSeq + entries.length - 1 };
}
