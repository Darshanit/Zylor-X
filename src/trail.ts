/**
 * Read CloudTrail events from a trail's log files in S3, instead of (or as well as) LookupEvents.
 *
 * LookupEvents covers one region per call and only the last 90 days. A multi-region trail writes
 * every region's events to S3 for as long as the bucket keeps them:
 *
 *   AWSLogs/<account>/CloudTrail/<region>/<yyyy>/<mm>/<dd>/<account>_CloudTrail_<region>_<yyyymmddThhmmZ>_<id>.json.gz
 *
 * Each file holds {"Records": [...]} in the same record format LookupEvents returns. The time in
 * the file name is when CloudTrail delivered it (after the events in it), so files are selected by
 * delivery time from the window start up to an hour past its end. SDK-free: the S3 adapter is in aws.ts.
 */
import { gunzipSync } from "node:zlib";
import type { CloudTrailRecord } from "./types.js";

export interface TrailStore {
  /** Immediate "sub-folders" under a prefix (S3 ListObjectsV2 with Delimiter "/"), with trailing "/". */
  listPrefixes(prefix: string): Promise<string[]>;
  /** All keys under a prefix. */
  list(prefix: string): Promise<string[]>;
  /** Raw object bytes. */
  get(key: string): Promise<Uint8Array>;
}

export interface TrailReadOptions {
  account: string;
  start: Date;
  end: Date;
  /** Only these regions (default: every region the trail has written). */
  regions?: string[];
  /** How long after an event its file may be delivered (default 60 minutes). */
  deliveryLagMs?: number;
}

const FILE_TIME = /_CloudTrail_[a-z0-9-]+_(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})Z_[^/]*\.json\.gz$/;

/** Delivery time encoded in a CloudTrail log file name, or undefined if the name does not match. */
export function trailFileTime(key: string): Date | undefined {
  const m = FILE_TIME.exec(key);
  if (!m) return undefined;
  return new Date(Date.UTC(+m[1]!, +m[2]! - 1, +m[3]!, +m[4]!, +m[5]!));
}

const pad = (n: number) => String(n).padStart(2, "0");
const dayPath = (d: Date) => `${d.getUTCFullYear()}/${pad(d.getUTCMonth() + 1)}/${pad(d.getUTCDate())}/`;

export interface TrailReadResult {
  events: CloudTrailRecord[];
  regions: string[];
  files: number;
  /** Files that could not be read or parsed: reported, never silently skipped. */
  unreadable: string[];
}

export async function readTrailEvents(store: TrailStore, opts: TrailReadOptions): Promise<TrailReadResult> {
  const base = `AWSLogs/${opts.account}/CloudTrail/`;
  const lag = opts.deliveryLagMs ?? 60 * 60_000;
  const lastDelivery = opts.end.getTime() + lag;
  const regions =
    opts.regions ??
    (await store.listPrefixes(base)).map((p) => p.slice(base.length).replace(/\/$/, "")).filter((r) => /^[a-z]{2}(-[a-z]+)+-\d$/.test(r));

  const days: string[] = [];
  for (let t = Date.UTC(opts.start.getUTCFullYear(), opts.start.getUTCMonth(), opts.start.getUTCDate()); t <= lastDelivery; t += 86_400_000) {
    days.push(dayPath(new Date(t)));
  }

  const events: CloudTrailRecord[] = [];
  const unreadable: string[] = [];
  const seen = new Set<string>();
  let files = 0;
  for (const region of regions) {
    for (const day of days) {
      for (const key of await store.list(`${base}${region}/${day}`)) {
        const at = trailFileTime(key)?.getTime();
        if (at === undefined || at < opts.start.getTime() || at > lastDelivery) continue;
        files++;
        let records: CloudTrailRecord[];
        try {
          const parsed = JSON.parse(gunzipSync(await store.get(key)).toString("utf8")) as { Records?: CloudTrailRecord[] };
          records = parsed.Records ?? [];
        } catch {
          unreadable.push(key);
          continue;
        }
        for (const r of records) {
          const t = Date.parse(r.eventTime);
          if (!(t >= opts.start.getTime() && t <= opts.end.getTime())) continue;
          if (r.eventID && seen.has(r.eventID)) continue;
          if (r.eventID) seen.add(r.eventID);
          events.push(r);
        }
      }
    }
  }
  return { events, regions, files, unreadable };
}
