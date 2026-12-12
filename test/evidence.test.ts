import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { EvidenceLog, readEvidence, verifyEvidence } from "../src/evidence.js";
import { generateKeyFile } from "../src/crypto.js";

function build() {
  const key = generateKeyFile();
  const dir = mkdtempSync(join(tmpdir(), "ec-"));
  const path = join(dir, "evidence.jsonl");
  const log = new EvidenceLog(path, key);
  log.append("credentials-issued", "h1", { a: 1 });
  log.append("reconciliation", "h1", { verdict: "clean" });
  log.append("reconciliation", "h2", { verdict: "violations" });
  return { key, path, log };
}

test("intact log verifies and reloads from disk", () => {
  const { key, path, log } = build();
  const v = verifyEvidence(readEvidence(path), key.publicKeyPem, log.head);
  assert.deepEqual(v.errors, []);
  assert.equal(new EvidenceLog(path, key).all().length, 3);
});

test("editing an entry is detected", () => {
  const { key, path } = build();
  const lines = readFileSync(path, "utf8").trim().split("\n");
  lines[1] = lines[1]!.replace("clean", "violat0");
  writeFileSync(path, lines.join("\n") + "\n");
  assert.ok(!verifyEvidence(readEvidence(path), key.publicKeyPem).ok);
});

test("deleting a middle entry or truncating the tail is detected", () => {
  const { key, path, log } = build();
  const lines = readFileSync(path, "utf8").trim().split("\n");
  writeFileSync(path, [lines[0], lines[2]].join("\n") + "\n");
  assert.ok(!verifyEvidence(readEvidence(path), key.publicKeyPem).ok);
  writeFileSync(path, lines.slice(0, 2).join("\n") + "\n");
  const v = verifyEvidence(readEvidence(path), key.publicKeyPem, log.head);
  assert.ok(!v.ok);
  assert.match(v.errors.join(), /anchored head/);
});

test("a log re-signed with a different key does not verify", () => {
  const { path } = build();
  assert.ok(!verifyEvidence(readEvidence(path), generateKeyFile().publicKeyPem).ok);
});

test("a segment continues an earlier head and verifies from that checkpoint", () => {
  const { key, log } = build();
  const start = { nextSeq: log.nextSeq, prevHash: log.head };
  const seg = new EvidenceLog(undefined, key, start);
  seg.append("credentials-issued", "h3", {});
  seg.append("reconciliation", "h3", { verdict: "clean" });
  assert.equal(seg.all()[0]!.seq, 3);
  assert.equal(seg.all()[0]!.prevHash, log.head);
  assert.ok(verifyEvidence(seg.all(), key.publicKeyPem, { start }).ok);
  // From genesis the same segment is not a valid chain, and joined to the first part it is.
  assert.ok(!verifyEvidence(seg.all(), key.publicKeyPem).ok);
  assert.ok(verifyEvidence([...log.all(), ...seg.all()], key.publicKeyPem, seg.head).ok);
});

test("a log file that already has entries continues from its last entry, not the checkpoint", () => {
  const { key, path, log } = build();
  const reopened = new EvidenceLog(path, key, { nextSeq: 99, prevHash: "f".repeat(64) });
  reopened.append("x", "h", {});
  assert.equal(reopened.all().at(-1)!.seq, 3);
  assert.ok(verifyEvidence(readEvidence(path), key.publicKeyPem, reopened.head).ok);
  assert.notEqual(reopened.head, log.head);
});

test("a chain spanning a key rotation verifies with both keys by keyId, not with one", () => {
  const { key, log } = build();
  const newKey = generateKeyFile();
  const seg = new EvidenceLog(undefined, newKey, { nextSeq: log.nextSeq, prevHash: log.head });
  seg.append("reconciliation", "h4", {});
  const all = [...log.all(), ...seg.all()];
  const both = new Map([
    [key.keyId, key.publicKeyPem],
    [newKey.keyId, newKey.publicKeyPem],
  ]);
  assert.ok(verifyEvidence(all, both).ok);
  const v = verifyEvidence(all, new Map([[key.keyId, key.publicKeyPem]]));
  assert.ok(!v.ok);
  assert.match(v.errors.join(), /unknown evidence key/);
});
