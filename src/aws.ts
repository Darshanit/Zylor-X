/** Thin adapters over the AWS SDK. Everything else in the library is SDK-free. */
import { CloudTrailClient, LookupEventsCommand } from "@aws-sdk/client-cloudtrail";
import { GetObjectCommand, ListObjectsV2Command, NoSuchKey, PutObjectCommand, S3Client, S3ServiceException } from "@aws-sdk/client-s3";
import { AssumeRoleCommand, STSClient } from "@aws-sdk/client-sts";
import { ObjectExistsError, type ArchiveStore } from "./archive.js";
import type { TrailStore } from "./trail.js";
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

/**
 * Evidence archive in an S3 bucket. New objects are written with If-None-Match: * (create only)
 * and a SHA-256 checksum, which Object Lock buckets require on every PutObject.
 */
export function createS3Archive(bucket: string, region?: string, opts: { root?: string; client?: S3Client } = {}): ArchiveStore {
  const client = opts.client ?? new S3Client(region ? { region } : {});
  /** Optional key prefix the whole archive lives under (the live test uses one; the workflow does not). */
  const root = opts.root ?? "";
  return {
    async list(prefix) {
      const keys: string[] = [];
      let token: string | undefined;
      do {
        const res = await client.send(new ListObjectsV2Command({ Bucket: bucket, Prefix: root + prefix, ContinuationToken: token }));
        for (const o of res.Contents ?? []) if (o.Key) keys.push(o.Key.slice(root.length));
        token = res.IsTruncated ? res.NextContinuationToken : undefined;
      } while (token);
      return keys.sort();
    },
    async get(key) {
      try {
        const res = await client.send(new GetObjectCommand({ Bucket: bucket, Key: root + key }));
        return await res.Body?.transformToString("utf8");
      } catch (err) {
        if (err instanceof NoSuchKey) return undefined;
        throw err;
      }
    },
    async putNew(key, body, contentType) {
      try {
        await client.send(
          new PutObjectCommand({ Bucket: bucket, Key: root + key, Body: body, ContentType: contentType, IfNoneMatch: "*", ChecksumAlgorithm: "SHA256" }),
        );
      } catch (err) {
        // 412: the key exists. 409: a concurrent conditional write to the same key won the race.
        const status = err instanceof S3ServiceException ? err.$metadata.httpStatusCode : undefined;
        if (status === 412 || status === 409) throw new ObjectExistsError(key);
        throw err;
      }
    },
  };
}

/** A trail's log bucket, read-only. */
export function createS3TrailStore(bucket: string, region?: string): TrailStore {
  const client = new S3Client(region ? { region } : {});
  return {
    async listPrefixes(prefix) {
      const out: string[] = [];
      let token: string | undefined;
      do {
        const res = await client.send(new ListObjectsV2Command({ Bucket: bucket, Prefix: prefix, Delimiter: "/", ContinuationToken: token }));
        for (const p of res.CommonPrefixes ?? []) if (p.Prefix) out.push(p.Prefix);
        token = res.IsTruncated ? res.NextContinuationToken : undefined;
      } while (token);
      return out;
    },
    async list(prefix) {
      const keys: string[] = [];
      let token: string | undefined;
      do {
        const res = await client.send(new ListObjectsV2Command({ Bucket: bucket, Prefix: prefix, ContinuationToken: token }));
        for (const o of res.Contents ?? []) if (o.Key) keys.push(o.Key);
        token = res.IsTruncated ? res.NextContinuationToken : undefined;
      } while (token);
      return keys.sort();
    },
    async get(key) {
      const res = await client.send(new GetObjectCommand({ Bucket: bucket, Key: key }));
      if (!res.Body) throw new Error(`empty object ${key}`);
      return await res.Body.transformToByteArray();
    },
  };
}
