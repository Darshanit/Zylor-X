import assert from "node:assert/strict";
import { test } from "node:test";
import { archiveHead, ObjectExistsError, pushSegment, segmentKey, verifyArchive, type ArchiveStore } from "../src/archive.js";
import { generateKeyFile, type KeyFile } from "../src/crypto.js";
import { EvidenceLog, GENESIS_CHECKPOINT, serializeEvidence, type ChainCheckpoint } from "../src/evidence.js";

/** In-memory stand-in for an Object Lock bucket: create-only, no overwrite. */
class MemoryStore implements ArchiveStore {
  readonly objects = new Map<string, string>();
  async list(prefix: string) {
    return [...this.objects.keys()].filter((k) => k.startsWith(prefix)).sort();
  }
  async get(key: string) {
    return this.objects.get(key);
  }
  async putNew(key: string, body: string, _contentType?: string) {
    if (this.objects.has(key)) throw new ObjectExistsError(key);
    this.objects.set(key, body);
  }
}

function run(key: KeyFile, start: ChainCheckpoint, n = 2) {
  const log = new EvidenceLog(undefined, key, start);
  for (let i = 0; i < n; i++) log.append(i === 0 ? "credentials-issued" : "reconciliation", `c${start.nextSeq}`, { i });
  return log.all();
}

test("runs archive as consecutive segments and the whole chain verifies", async () => {
  const key = generateKeyFile();
  const store = new MemoryStore();
  assert.deepEqual(await archiveHead(store), GENESIS_CHECKPOINT);
  const r1 = await pushSegment(store, run(key, await archiveHead(store)), key.publicKeyPem);
  assert.equal(r1.key, "chain/000000000000.jsonl");
  const r2 = await pushSegment(store, run(key, await archiveHead(store), 3), key.publicKeyPem);
  assert.equal(r2.key, segmentKey(2));
  assert.deepEqual(await archiveHead(store), { nextSeq: 5, prevHash: r2.head });
  const v = await verifyArchive(store, key.publicKeyPem, r2.head);
  assert.deepEqual(v.errors, []);
  assert.equal(v.count, 5);
  assert.equal(v.segments, 2);
});

test("two runs from the same head cannot both archive (no fork)", async () => {
  const key = generateKeyFile();
  const store = new MemoryStore();
  const head = await archiveHead(store);
  const a = run(key, head);
  const b = run(key, head);
  await pushSegment(store, a, key.publicKeyPem);
  await assert.rejects(pushSegment(store, b, key.publicKeyPem), /another run archived first/);
  assert.equal(store.objects.size, 1);
});

test("a racing writer that wins the conditional create is reported, not overwritten", async () => {
  const key = generateKeyFile();
  const store = new MemoryStore();
  const seg = run(key, GENESIS_CHECKPOINT);
  // Simulate the race: the head read saw an empty archive, then another run created the key.
  const racing: ArchiveStore = {
    list: async () => [],
    get: async () => undefined,
    putNew: async (k, body, ct) => {
      await store.putNew(k, "someone else\n", ct);
      await store.putNew(k, body, ct);
    },
  };
  await assert.rejects(pushSegment(racing, seg, key.publicKeyPem), /already exists/);
  assert.equal(store.objects.get(segmentKey(0)), "someone else\n");
});

test("a segment signed by another key is refused before anything is written", async () => {
  const store = new MemoryStore();
  const seg = run(generateKeyFile(), GENESIS_CHECKPOINT);
  await assert.rejects(pushSegment(store, seg, generateKeyFile().publicKeyPem), /does not verify/);
  assert.equal(store.objects.size, 0);
});

test("an empty segment is refused", async () => {
  await assert.rejects(pushSegment(new MemoryStore(), [], generateKeyFile().publicKeyPem), /empty/);
});

test("a missing middle segment, an edited segment or a dropped tail is detected", async () => {
  const key = generateKeyFile();
  const fresh = async () => {
    const store = new MemoryStore();
    for (let i = 0; i < 3; i++) await pushSegment(store, run(key, await archiveHead(store)), key.publicKeyPem);
    return store;
  };

  const gap = await fresh();
  gap.objects.delete(segmentKey(2));
  assert.ok(!(await verifyArchive(gap, key.publicKeyPem)).ok);

  const edited = await fresh();
  edited.objects.set(segmentKey(2), edited.objects.get(segmentKey(2))!.replace('"i":1', '"i":7'));
  assert.ok(!(await verifyArchive(edited, key.publicKeyPem)).ok);

  const tail = await fresh();
  const anchored = (await verifyArchive(tail, key.publicKeyPem)).head;
  tail.objects.delete(segmentKey(4));
  const v = await verifyArchive(tail, key.publicKeyPem, anchored);
  assert.ok(!v.ok);
  assert.match(v.errors.join(), /anchored head/);
});

test("a segment stored under the wrong key name is flagged", async () => {
  const key = generateKeyFile();
  const store = new MemoryStore();
  store.objects.set(segmentKey(7), serializeEvidence(run(key, GENESIS_CHECKPOINT)));
  const v = await verifyArchive(store, key.publicKeyPem);
  assert.ok(!v.ok);
  assert.match(v.errors.join(), /starts with seq 0/);
});

test("a junk or out-of-order object in chain/ stops archiving instead of being built on", async () => {
  const key = generateKeyFile();
  for (const junk of [
    [segmentKey(999999999999 % 1e12), "not json\n"],
    ["chain/zzz", "x\n"],
    [segmentKey(5), serializeEvidence(run(key, { nextSeq: 5, prevHash: "a".repeat(64) }))],
  ] as const) {
    const store = new MemoryStore();
    await pushSegment(store, run(key, GENESIS_CHECKPOINT), key.publicKeyPem);
    store.objects.set(junk[0], junk[1]);
    await assert.rejects(archiveHead(store), /refusing to continue/);
    await assert.rejects(pushSegment(store, run(key, { nextSeq: 2, prevHash: "b".repeat(64) }), key.publicKeyPem), /refusing to continue/);
    assert.ok(!(await verifyArchive(store, key.publicKeyPem)).ok);
  }
});
