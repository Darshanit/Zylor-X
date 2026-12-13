import assert from "node:assert/strict";
import { test } from "node:test";
import { gzipSync } from "node:zlib";
import { readTrailEvents, trailFileTime, type TrailStore } from "../src/trail.js";

const ACCT = "111122223333";
const base = `AWSLogs/${ACCT}/CloudTrail/`;
const fileKey = (region: string, at: string, id = "a1") => {
  const d = new Date(at);
  const p = (n: number) => String(n).padStart(2, "0");
  const ymd = `${d.getUTCFullYear()}${p(d.getUTCMonth() + 1)}${p(d.getUTCDate())}`;
  return `${base}${region}/${d.getUTCFullYear()}/${p(d.getUTCMonth() + 1)}/${p(d.getUTCDate())}/${ACCT}_CloudTrail_${region}_${ymd}T${p(d.getUTCHours())}${p(d.getUTCMinutes())}Z_${id}.json.gz`;
};
const ev = (id: string, eventTime: string, region: string) => ({ eventID: id, eventTime, eventSource: "s3.amazonaws.com", eventName: "CreateBucket", awsRegion: region });

class MemoryTrail implements TrailStore {
  readonly objects = new Map<string, Uint8Array>();
  put(key: string, records: unknown[]) {
    this.objects.set(key, gzipSync(JSON.stringify({ Records: records })));
  }
  async listPrefixes(prefix: string) {
    const out = new Set<string>();
    for (const k of this.objects.keys()) if (k.startsWith(prefix)) out.add(prefix + k.slice(prefix.length).split("/")[0] + "/");
    return [...out].sort();
  }
  async list(prefix: string) {
    return [...this.objects.keys()].filter((k) => k.startsWith(prefix)).sort();
  }
  async get(key: string) {
    const b = this.objects.get(key);
    if (!b) throw new Error("missing");
    return b;
  }
}

test("file names carry the delivery time", () => {
  assert.equal(trailFileTime(fileKey("ap-south-1", "2026-12-13T13:55:00Z"))?.toISOString(), "2026-12-13T13:55:00.000Z");
  assert.equal(trailFileTime(`${base}ap-south-1/2026/12/13/digest.json`), undefined);
});

test("reads every region the trail wrote, within the window, without duplicates", async () => {
  const s = new MemoryTrail();
  s.put(fileKey("ap-south-1", "2026-12-13T13:55:00Z"), [ev("1", "2026-12-13T13:51:00Z", "ap-south-1"), ev("2", "2026-12-13T09:00:00Z", "ap-south-1")]);
  s.put(fileKey("us-west-2", "2026-12-13T13:56:00Z"), [ev("3", "2026-12-13T13:52:00Z", "us-west-2")]);
  s.put(fileKey("us-west-2", "2026-12-13T13:57:00Z", "b2"), [ev("3", "2026-12-13T13:52:00Z", "us-west-2")]); // same event twice
  s.put(fileKey("eu-west-1", "2026-12-12T08:00:00Z"), [ev("4", "2026-12-12T07:58:00Z", "eu-west-1")]); // before the window
  s.objects.set(`AWSLogs/${ACCT}/CloudTrail-Digest/x`, new Uint8Array()); // other prefix, ignored
  const r = await readTrailEvents(s, { account: ACCT, start: new Date("2026-12-13T13:40:00Z"), end: new Date("2026-12-13T14:00:00Z") });
  assert.deepEqual(r.events.map((e) => e.eventID).sort(), ["1", "3"]);
  assert.deepEqual(r.regions, ["ap-south-1", "eu-west-1", "us-west-2"]);
  assert.deepEqual(r.unreadable, []);
});

test("files delivered after the window ends (but within the lag) still count; later ones do not", async () => {
  const s = new MemoryTrail();
  s.put(fileKey("ap-south-1", "2026-12-14T00:20:00Z"), [ev("late", "2026-12-13T23:59:00Z", "ap-south-1")]); // next day's folder
  s.put(fileKey("ap-south-1", "2026-12-14T03:00:00Z", "b"), [ev("toolate", "2026-12-13T23:59:30Z", "ap-south-1")]);
  const r = await readTrailEvents(s, { account: ACCT, start: new Date("2026-12-13T23:00:00Z"), end: new Date("2026-12-14T00:00:00Z") });
  assert.deepEqual(r.events.map((e) => e.eventID), ["late"]);
});

test("an unreadable log file is reported, not skipped silently", async () => {
  const s = new MemoryTrail();
  const k = fileKey("ap-south-1", "2026-12-13T13:55:00Z");
  s.objects.set(k, new Uint8Array([1, 2, 3]));
  const r = await readTrailEvents(s, { account: ACCT, start: new Date("2026-12-13T13:40:00Z"), end: new Date("2026-12-13T14:00:00Z") });
  assert.deepEqual(r.unreadable, [k]);
});

test("a fixed region list limits what is read", async () => {
  const s = new MemoryTrail();
  s.put(fileKey("ap-south-1", "2026-12-13T13:55:00Z"), [ev("1", "2026-12-13T13:51:00Z", "ap-south-1")]);
  s.put(fileKey("us-west-2", "2026-12-13T13:56:00Z"), [ev("3", "2026-12-13T13:52:00Z", "us-west-2")]);
  const r = await readTrailEvents(s, { account: ACCT, start: new Date("2026-12-13T13:40:00Z"), end: new Date("2026-12-13T14:00:00Z"), regions: ["us-west-2"] });
  assert.deepEqual(r.events.map((e) => e.eventID), ["3"]);
});
