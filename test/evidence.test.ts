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
