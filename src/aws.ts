/** Thin adapters over the AWS SDK. Everything else in the library is SDK-free. */
import { CloudTrailClient, LookupEventsCommand } from "@aws-sdk/client-cloudtrail";
import { AssumeRoleCommand, STSClient } from "@aws-sdk/client-sts";
import type { StsLike } from "./broker.js";
import type { CloudTrailRecord } from "./types.js";

export function createAwsSts(region: string): StsLike {
  const client = new STSClient({ region });
  return {
    async assumeRole(input) {
      const out = await client.send(new AssumeRoleCommand(input));
      const c = out.Credentials;
      if (!c?.AccessKeyId || !c.SecretAccessKey || !c.SessionToken || !c.Expiration) throw new Error("STS returned no credentials");
      return { accessKeyId: c.AccessKeyId, secretAccessKey: c.SecretAccessKey, sessionToken: c.SessionToken, expiration: c.Expiration };
    },
  };
}

export interface LiveFetchOptions {
  region: string;
  start: Date;
  end: Date;
  /** Filter by CloudTrail "Username" (= role session name for assumed roles). */
  username?: string;
}

/**
 * Fetch management events through LookupEvents. Limits to know about:
 * - management events only (no S3 object-level data events);
 * - events can take several minutes to appear;
 * - LookupEvents is throttled to 2 requests/second per account/region.
 */
export async function fetchCloudTrailEvents(opts: LiveFetchOptions): Promise<CloudTrailRecord[]> {
  const client = new CloudTrailClient({ region: opts.region });
  const out: CloudTrailRecord[] = [];
  let next: string | undefined;
  do {
    const res = await client.send(
      new LookupEventsCommand({
        StartTime: opts.start,
        EndTime: opts.end,
        NextToken: next,
        MaxResults: 50,
        ...(opts.username ? { LookupAttributes: [{ AttributeKey: "Username", AttributeValue: opts.username }] } : {}),
      }),
    );
    for (const ev of res.Events ?? []) if (ev.CloudTrailEvent) out.push(JSON.parse(ev.CloudTrailEvent) as CloudTrailRecord);
    next = res.NextToken;
    if (next) await new Promise((r) => setTimeout(r, 600));
  } while (next);
  return out;
}
