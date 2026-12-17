import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { generateKeyFile } from "../src/crypto.js";
import { readEvidence, verifyEvidence } from "../src/evidence.js";

const cli = (...args: string[]) =>
  execFileSync(process.execPath, ["--import", "tsx", "src/cli.ts", ...args], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });

test("evidence-append signs a record into the chain, continuing from a checkpoint", () => {
  const dir = mkdtempSync(join(tmpdir(), "zx-cli-"));
  const key = generateKeyFile();
  writeFileSync(join(dir, "ev.key.json"), JSON.stringify(key));
  writeFileSync(join(dir, "head.json"), JSON.stringify({ nextSeq: 4, prevHash: "c".repeat(64) }));
  writeFileSync(join(dir, "rec.json"), JSON.stringify({ type: "credentials-issued", sessionName: "ec-x" }));
  const log = join(dir, "ev.jsonl");
  const subject = "d".repeat(64);
  assert.match(
    cli("evidence-append", "--evidence-log", log, "--evidence-key", join(dir, "ev.key.json"), "--evidence-head", join(dir, "head.json"),
      "--type", "credentials-issued", "--subject", subject, "--data-file", join(dir, "rec.json")),
    /seq 4/,
  );
  const entries = readEvidence(log);
  assert.equal(entries[0]!.subject, subject);
  assert.ok(verifyEvidence(entries, key.publicKeyPem, { start: { nextSeq: 4, prevHash: "c".repeat(64) } }).ok);
  assert.throws(() => cli("evidence-append", "--evidence-log", log, "--evidence-key", join(dir, "ev.key.json"), "--type", "Bad Type!", "--subject", subject, "--data-file", join(dir, "rec.json")));
  assert.throws(() => cli("evidence-append", "--evidence-log", log, "--evidence-key", join(dir, "ev.key.json"), "--type", "x-y", "--subject", "nothex", "--data-file", join(dir, "rec.json")));
});

test("reconcile over events that show none of the approved effects is not reported as clean", async () => {
  const { approved, keys } = await import("./helpers.js");
  const dir = mkdtempSync(join(tmpdir(), "zx-cli-"));
  const k = keys();
  const signed = approved([{ action: "s3:CreateBucket", resources: ["arn:aws:s3:::acme-x"], maxCount: 1 }], k);
  writeFileSync(join(dir, "c.json"), JSON.stringify(signed));
  writeFileSync(join(dir, "t.json"), JSON.stringify(k.trust));
  writeFileSync(join(dir, "e.json"), "[]");
  let code = 0;
  let out = "";
  try {
    cli("reconcile", "--in", join(dir, "c.json"), "--trust", join(dir, "t.json"), "--events", join(dir, "e.json"));
  } catch (e) {
    code = (e as { status: number }).status;
    out = String((e as { stdout: string }).stdout);
  }
  assert.equal(code, 2);
  assert.match(out, /^NO ACTIVITY FOUND: 0 matched/m);
  assert.doesNotMatch(out, /CLEAN/);
});
