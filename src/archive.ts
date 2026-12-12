/**
 * Long-term evidence archive: the evidence chain kept as append-only segments in a store
 * (an S3 bucket with Object Lock in production, see infra/terraform).
 *
 *   chain/000000000000.jsonl   entries 0..k   (one segment per workflow run)
 *   chain/<first seq>.jsonl    entries k+1..  each segment continues the previous one's last hash
 *
 * Segments are created with "create only if absent" (S3 If-None-Match: *), so two runs that start
 * from the same head cannot both archive: the second is refused instead of forking the chain.
 * Object Lock keeps archived segments from being overwritten or deleted during retention.
 * SDK-free: the S3 adapter lives in aws.ts.
 */
import {
  GENESIS_CHECKPOINT,
  parseEvidence,
  serializeEvidence,
  verifyEvidence,
  type ChainCheckpoint,
  type EvidenceEntry,
  type EvidenceVerdict,
} from "./evidence.js";

export interface ArchiveStore {
  /** All keys under the prefix, in ascending lexical order. */
  list(prefix: string): Promise<string[]>;
  /** Object text, or undefined if it does not exist. */
  get(key: string): Promise<string | undefined>;
  /** Create the object; throw ObjectExistsError if the key is already taken. */
  putNew(key: string, body: string, contentType: string): Promise<void>;
}

export class ObjectExistsError extends Error {}

export const CHAIN_PREFIX = "chain/";
export const ANCHOR_PREFIX = "anchors/";
export const segmentKey = (firstSeq: number) => `${CHAIN_PREFIX}${String(firstSeq).padStart(12, "0")}.jsonl`;
const SEGMENT_KEY = /^chain\/(\d{12})\.jsonl$/;

/** The checkpoint the next segment must continue from: after the last archived entry, or genesis. */
export async function archiveHead(store: ArchiveStore): Promise<ChainCheckpoint> {
  const keys = (await store.list(CHAIN_PREFIX)).filter((k) => SEGMENT_KEY.test(k));
  const lastKey = keys.at(-1);
  if (!lastKey) return GENESIS_CHECKPOINT;
  const last = parseEvidence((await store.get(lastKey)) ?? "").at(-1);
  if (!last) throw new Error(`archived segment ${lastKey} is empty or unreadable`);
  return { nextSeq: last.seq + 1, prevHash: last.hash };
}

export interface PushResult {
  key: string;
  head: string;
  lastSeq: number;
}

/**
 * Archive one run's segment. It must continue the archived chain exactly and verify with `keys`;
 * nothing is written otherwise.
 */
export async function pushSegment(
  store: ArchiveStore,
  entries: readonly EvidenceEntry[],
  keys: string | ReadonlyMap<string, string>,
): Promise<PushResult> {
  const first = entries[0];
  if (!first) throw new Error("nothing to archive: the evidence segment is empty");
  const head = await archiveHead(store);
  if (first.seq !== head.nextSeq || first.prevHash !== head.prevHash) {
    throw new Error(
      `segment starts at seq ${first.seq} but the archive expects seq ${head.nextSeq} after ${head.prevHash.slice(0, 12)}; ` +
        "another run archived first or the segment was not started from the archive head (zylorx evidence-head)",
    );
  }
  const v = verifyEvidence(entries, keys, { start: head });
  if (!v.ok) throw new Error(`segment does not verify: ${v.errors.join("; ")}`);
  const key = segmentKey(first.seq);
  try {
    await store.putNew(key, serializeEvidence(entries), "application/x-ndjson");
  } catch (err) {
    if (err instanceof ObjectExistsError) throw new Error(`${key} already exists: another run archived a segment from the same head first`);
    throw err;
  }
  return { key, head: v.head, lastSeq: v.lastSeq };
}

export interface ArchiveVerdict extends EvidenceVerdict {
  segments: number;
}

/** Read every segment in order and verify the whole chain from genesis. */
export async function verifyArchive(
  store: ArchiveStore,
  keys: string | ReadonlyMap<string, string>,
  expectedHead?: string,
): Promise<ArchiveVerdict & { entries: EvidenceEntry[] }> {
  const all = await store.list(CHAIN_PREFIX);
  const errors: string[] = [];
  const entries: EvidenceEntry[] = [];
  let segments = 0;
  for (const key of all) {
    const m = SEGMENT_KEY.exec(key);
    if (!m) {
      errors.push(`unexpected object ${key} in the chain prefix`);
      continue;
    }
    segments++;
    const seg = parseEvidence((await store.get(key)) ?? "");
    if (seg.length === 0) errors.push(`${key} is empty`);
    else if (seg[0]!.seq !== Number(m[1])) errors.push(`${key} starts with seq ${seg[0]!.seq}`);
    entries.push(...seg);
  }
  const v = verifyEvidence(entries, keys, expectedHead ? { expectedHead } : {});
  return { ...v, ok: v.ok && errors.length === 0, errors: [...errors, ...v.errors], segments, entries };
}
