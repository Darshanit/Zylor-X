#!/usr/bin/env node
import { appendFileSync, readFileSync, writeFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { ANCHOR_PREFIX, archiveHead, pushSegment, verifyArchive } from "./archive.js";
import { createAwsSts, createS3Archive, createS3TrailStore, fetchCloudTrailEvents } from "./aws.js";
import { readTrailEvents } from "./trail.js";
import { issueCredentials } from "./broker.js";
import { validateEffects, hashContract, signContract, verifyContract } from "./contract.js";
import { generateKeyFile, sha256Hex, type KeyFile } from "./crypto.js";
import { EvidenceLog, GENESIS_CHECKPOINT, readEvidence, verifyEvidence, type ChainCheckpoint } from "./evidence.js";
import { reconcile } from "./reconciler.js";
import { contractFromPlan, type TfPlan } from "./terraform.js";
import type { CloudTrailRecord, SignedContract, TrustStore } from "./types.js";

const USAGE = `zylorx <command> [options]

  keygen          --out key.json
  trust-init      --add role=key.json [--add ...] --out trust.json      roles: requester|approver|broker|evidence
  plan            --plan plan.json --account ID --region R --role ARN --requester NAME
                  --intent TEXT [--requester-kind human|pipeline|agent] [--ttl-minutes N]
                  [--repo R] [--commit SHA] [--change-id ID] [--allow-unsupported]
                  [--tfplan tfplan] [--lock .terraform.lock.hcl] --out contract.json
                  --tfplan/--lock bind the saved binary plan and provider lock file to the contract
  sign            --in contract.json --key key.json --role requester|approver --out signed.json
  verify          --in signed.json --trust trust.json
  issue           --in signed.json --trust trust.json [--evidence-log f --evidence-key key.json [--evidence-head head.json]]
                  [--state-object arn:aws:s3:::bucket/prefix/* ...] [--format json|env|github] [--record issuance.json]
                  [--usable-minutes N]
                  --record: write an unsigned issuance record (no secrets) for a separate job to put into the evidence log
                  --usable-minutes: deny everything N minutes after issue (1-15), so the audit can start sooner
  reconcile       --in signed.json --trust trust.json (--events events.json | --live | --trail-bucket B)
                  --live: LookupEvents in the contract region and us-east-1 (last 90 days)
                  --trail-bucket: the trail's log files in S3, every region, any age (combine with --live)
                  [--evidence-log f --evidence-key key.json [--evidence-head head.json]] [--out report.json]
  evidence-verify (--log f [--evidence-head head.json] | --bucket B) (--key key.json | --trust trust.json) [--head HASH]
  evidence-head   --bucket B [--region R] --out head.json        where the next archived segment must start
  evidence-append --evidence-log f --evidence-key key.json [--evidence-head head.json] --type T --subject HASH --data-file f.json
  evidence-push   --bucket B [--region R] --log f (--key key.json | --trust trust.json) [--out result.json]
  anchor-push     --bucket B [--region R] --seq N --statement head.txt --bundle head.sigstore.json
                  store a public-ledger receipt (e.g. a Sigstore/Rekor bundle) for the chain head at seq N

  --evidence-head: continue the chain from an archive checkpoint when the log file is empty (default: genesis).
  --trust for evidence: verify with every key of role "evidence" in trust.json (survives key rotation).

Exit codes: 0 ok, 1 violations or verification failure, 2 usage or runtime error.`;

const readJson = <T>(path: string): T => JSON.parse(readFileSync(path, "utf8")) as T;
const writeJson = (path: string, value: unknown) => writeFileSync(path, JSON.stringify(value, null, 2) + "\n");
const need = (v: string | undefined, name: string): string => {
  if (!v) throw new UsageError(`missing --${name}`);
  return v;
};
class UsageError extends Error {}

function readSigned(path: string): SignedContract {
  const j = readJson<Partial<SignedContract>>(path);
  if (!j.contract || !j.contractHash || !Array.isArray(j.signatures)) {
    throw new UsageError(`${path} is not a signed contract envelope (a raw contract must be signed first: zylorx sign ...)`);
  }
  return j as SignedContract;
}

function openEvidence(logPath?: string, keyPath?: string, headPath?: string): EvidenceLog | undefined {
  if (!logPath && !keyPath) return undefined;
  const start = headPath ? readCheckpoint(headPath) : GENESIS_CHECKPOINT;
  return new EvidenceLog(need(logPath, "evidence-log"), readJson<KeyFile>(need(keyPath, "evidence-key")), start);
}

function readCheckpoint(path: string): ChainCheckpoint {
  const c = readJson<Partial<ChainCheckpoint>>(path);
  if (!Number.isInteger(c.nextSeq) || typeof c.prevHash !== "string" || !/^[0-9a-f]{64}$/.test(c.prevHash)) {
    throw new UsageError(`${path} is not an evidence checkpoint ({ nextSeq, prevHash })`);
  }
  return { nextSeq: c.nextSeq!, prevHash: c.prevHash };
}

/** Evidence public keys: the one in --key, or every "evidence" key in --trust (by keyId). */
function evidenceKeys(keyPath?: string, trustPath?: string): string | Map<string, string> {
  if (keyPath) return readJson<KeyFile>(keyPath).publicKeyPem;
  const trust = readJson<TrustStore>(need(trustPath, "key or --trust"));
  const keys = new Map(trust.keys.filter((k) => k.role === "evidence").map((k) => [k.keyId, k.publicKeyPem]));
  if (keys.size === 0) throw new UsageError(`${trustPath} has no key with role "evidence"`);
  return keys;
}

async function main(argv: string[]): Promise<number> {
  const [cmd, ...rest] = argv;
  if (!cmd || cmd === "help" || cmd === "--help") {
    console.log(USAGE);
    return 0;
  }
  const { values: v } = parseArgs({
    args: rest,
    allowPositionals: false,
    options: {
      out: { type: "string" },
      add: { type: "string", multiple: true },
      plan: { type: "string" },
      account: { type: "string" },
      region: { type: "string" },
      role: { type: "string" },
      requester: { type: "string" },
      "requester-kind": { type: "string" },
      intent: { type: "string" },
      "ttl-minutes": { type: "string" },
      repo: { type: "string" },
      commit: { type: "string" },
      "allow-unsupported": { type: "boolean" },
      in: { type: "string" },
      key: { type: "string" },
      trust: { type: "string" },
      format: { type: "string" },
      events: { type: "string" },
      live: { type: "boolean" },
      "trail-bucket": { type: "string" },
      "evidence-log": { type: "string" },
      "evidence-key": { type: "string" },
      "evidence-head": { type: "string" },
      bucket: { type: "string" },
      seq: { type: "string" },
      statement: { type: "string" },
      bundle: { type: "string" },
      log: { type: "string" },
      head: { type: "string" },
      "state-object": { type: "string", multiple: true },
      "usable-minutes": { type: "string" },
      "change-id": { type: "string" },
      record: { type: "string" },
      type: { type: "string" },
      subject: { type: "string" },
      "data-file": { type: "string" },
      tfplan: { type: "string" },
      lock: { type: "string" },
    },
  });

  switch (cmd) {
    case "keygen": {
      const key = generateKeyFile();
      writeFileSync(need(v.out, "out"), JSON.stringify(key, null, 2) + "\n", { mode: 0o600 });
      console.log(`keyId ${key.keyId}`);
      return 0;
    }
    case "trust-init": {
      const keys = (v.add ?? []).map((spec) => {
        const [role, file] = spec.split("=");
        if (!role || !file) throw new UsageError(`--add expects role=file, got "${spec}"`);
        const k = readJson<KeyFile>(file);
        return { keyId: k.keyId, role: role as TrustStore["keys"][number]["role"], publicKeyPem: k.publicKeyPem };
      });
      writeJson(need(v.out, "out"), { keys } satisfies TrustStore);
      return 0;
    }
    case "plan": {
      const planPath = need(v.plan, "plan");
      const planBytes = readFileSync(planPath);
      const result = contractFromPlan(JSON.parse(planBytes.toString("utf8")) as TfPlan, {
        accountId: need(v.account, "account"),
        region: need(v.region, "region"),
        roleArn: need(v.role, "role"),
        requester: { id: need(v.requester, "requester"), kind: (v["requester-kind"] as "human" | "pipeline" | "agent") ?? "pipeline" },
        intent: need(v.intent, "intent"),
        planSha256: sha256Hex(planBytes),
        ...(v.tfplan ? { tfplanSha256: sha256Hex(readFileSync(v.tfplan)) } : {}),
        ...(v.lock ? { lockSha256: sha256Hex(readFileSync(v.lock)) } : {}),
        ...(v["ttl-minutes"] ? { ttlMinutes: Number(v["ttl-minutes"]) } : {}),
        ...(v.repo ? { repo: v.repo } : {}),
        ...(v.commit ? { commit: v.commit } : {}),
        ...(v["change-id"] ? { changeId: v["change-id"] } : {}),
      });
      for (const t of result.untagged) {
        console.error(`untagged: ${t} must carry the tag zylorx-change=${v["change-id"]}; AWS would refuse to create it under this contract`);
      }
      if (result.untagged.length > 0) return 1;
      writeJson(need(v.out, "out"), result.contract);
      console.log(`${result.contract.effects.length} effect(s) written to ${v.out}`);
      for (const b of result.broad) console.warn(`warning: ${b} has ids or a document unknown until apply; its effect is broader than one exact resource`);
      const invalid = validateEffects(result.contract.effects);
      for (const e of invalid) console.error(`invalid: ${e}`);
      if (invalid.length > 0) {
        console.error("refusing: the contract would not verify. Make the unknown values known at plan time (or split the change).");
        return 1;
      }
      for (const u of result.unsupported) console.error(`unsupported: ${u.address} (${u.type}, ${u.operation}) is not covered by the contract`);
      if (result.unsupported.length > 0 && !v["allow-unsupported"]) {
        console.error("refusing: the apply would do things this contract cannot attest. Re-run with --allow-unsupported to accept that.");
        return 1;
      }
      return 0;
    }
    case "sign": {
      const input = readJson<SignedContract | SignedContract["contract"]>(need(v.in, "in"));
      const role = need(v.role, "role");
      if (role !== "requester" && role !== "approver") throw new UsageError("--role must be requester or approver");
      writeJson(need(v.out, "out"), signContract(input, readJson<KeyFile>(need(v.key, "key")), role));
      console.log(`signed as ${role}`);
      return 0;
    }
    case "verify": {
      const signed = readSigned(need(v.in, "in"));
      const r = verifyContract(signed, readJson<TrustStore>(need(v.trust, "trust")));
      console.log(r.ok ? `valid (contract ${hashContract(signed.contract).slice(0, 12)}, ${r.approverKeyIds.length} approver signature(s))` : "INVALID");
      for (const e of r.errors) console.log(` - ${e}`);
      return r.ok ? 0 : 1;
    }
    case "issue": {
      const signed = readSigned(need(v.in, "in"));
      const trust = readJson<TrustStore>(need(v.trust, "trust"));
      const evidence = openEvidence(v["evidence-log"], v["evidence-key"], v["evidence-head"]);
      let res: Awaited<ReturnType<typeof issueCredentials>>;
      try {
        res = await issueCredentials(signed, trust, createAwsSts(signed.contract.target.region), {
          ...(evidence ? { evidence } : {}),
          ...(v["state-object"] ? { stateObjects: v["state-object"] } : {}),
          ...(v["usable-minutes"] ? { usableSeconds: Math.round(Number(v["usable-minutes"]) * 60) } : {}),
        });
      } catch (err) {
        if (v.record) writeJson(v.record, { type: "issuance-refused", contractHash: signed.contractHash, error: err instanceof Error ? err.message : String(err) });
        throw err;
      }
      if (v.record) {
        writeJson(v.record, {
          type: "credentials-issued",
          contractHash: signed.contractHash,
          sessionName: res.sessionName,
          roleArn: res.roleArn,
          approvers: res.approvers,
          issuedAt: res.issuedAt,
          expiration: res.credentials.expiration.toISOString(),
          usableUntil: res.usableUntil,
          policy: res.policy,
        });
      }
      const c = res.credentials;
      const env = {
        AWS_ACCESS_KEY_ID: c.accessKeyId,
        AWS_SECRET_ACCESS_KEY: c.secretAccessKey,
        AWS_SESSION_TOKEN: c.sessionToken,
        AWS_REGION: signed.contract.target.region,
      };
      if (v.format === "env") for (const [k, val] of Object.entries(env)) console.log(`export ${k}='${val}'`);
      else if (v.format === "github") {
        for (const val of [env.AWS_ACCESS_KEY_ID, env.AWS_SECRET_ACCESS_KEY, env.AWS_SESSION_TOKEN]) console.log(`::add-mask::${val}`);
        const file = process.env.GITHUB_ENV;
        if (!file) throw new UsageError("GITHUB_ENV is not set; --format github only works inside GitHub Actions");
        for (const [k, val] of Object.entries(env)) appendFileSync(file, `${k}=${val}\n`);
        console.log(`credentials for session ${res.sessionName} exported to the job environment`);
      } else console.log(JSON.stringify({ sessionName: res.sessionName, expiration: c.expiration.toISOString(), env }, null, 2));
      return 0;
    }
    case "reconcile": {
      const signed = readSigned(need(v.in, "in"));
      const trust = readJson<TrustStore>(need(v.trust, "trust"));
      const ver = verifyContract(signed, trust, { ignoreWindow: true });
      if (!ver.ok) {
        console.error(`contract failed verification: ${ver.errors.join("; ")}`);
        return 1;
      }
      let events: CloudTrailRecord[];
      if (v.live || v["trail-bucket"]) {
        const c = signed.contract;
        const end = new Date(Math.min(Date.now(), Date.parse(c.expiresAt) + 20 * 60_000));
        const start = new Date(Date.parse(c.notBefore) - 60_000);
        events = [];
        if (v.live) {
          // Global services (IAM) log to us-east-1 whatever region the call used, so read both.
          const regions = [...new Set([c.target.region, "us-east-1"])];
          events.push(...(await Promise.all(regions.map((region) => fetchCloudTrailEvents({ region, start, end })))).flat());
        }
        if (v["trail-bucket"]) {
          const trail = await readTrailEvents(createS3TrailStore(v["trail-bucket"], v.region ?? c.target.region), {
            account: c.target.accountId,
            start,
            end,
          });
          console.log(`trail: ${trail.events.length} events from ${trail.files} file(s) in ${trail.regions.length} region(s)`);
          if (trail.unreadable.length > 0) {
            console.error(`trail: ${trail.unreadable.length} log file(s) could not be read: ${trail.unreadable.slice(0, 3).join(", ")}`);
            return 1;
          }
          events.push(...trail.events);
        }
      } else {
        const raw = readJson<CloudTrailRecord[] | { Records: CloudTrailRecord[] }>(need(v.events, "events (or --live)"));
        events = Array.isArray(raw) ? raw : raw.Records;
      }
      const report = reconcile(signed, events);
      const evidence = openEvidence(v["evidence-log"], v["evidence-key"], v["evidence-head"]);
      evidence?.append("reconciliation", signed.contractHash, report);
      if (v.out) writeJson(v.out, report);
      // "Clean" over an empty or wrong event source would be a false all-clear.
      const noActivity = report.verdict === "clean" && report.matched.length === 0 && signed.contract.effects.length > 0;
      console.log(`${noActivity ? "NO ACTIVITY FOUND" : report.verdict.toUpperCase()}: ${report.matched.length} matched, ${report.counts.unattested} unattested, ${report.counts["attempted-denied"]} attempted-denied, ${report.counts.orphaned} orphaned (${report.eventsExamined} events)`);
      for (const f of report.findings) console.log(` [${f.severity}] ${f.kind}: ${f.reason}`);
      for (const u of report.unusedEffects) console.log(` note: approved effect #${u.index} (${u.action}) never ran`);
      if (noActivity) {
        console.log("none of the approved effects appear in the events read, so this is not evidence of a clean change (wrong source, logs not delivered yet, or the change never ran)");
        return 2;
      }
      return report.verdict === "clean" ? 0 : 1;
    }
    case "evidence-verify": {
      const keys = evidenceKeys(v.key, v.trust);
      if (v.bucket) {
        const verdict = await verifyArchive(createS3Archive(v.bucket, v.region), keys, v.head);
        console.log(
          verdict.ok
            ? `intact: ${verdict.count} entries in ${verdict.segments} segment(s), head ${verdict.head} (seq ${verdict.lastSeq})`
            : "TAMPERED",
        );
        for (const e of verdict.errors) console.log(` - ${e}`);
        return verdict.ok ? 0 : 1;
      }
      const start = v["evidence-head"] ? readCheckpoint(v["evidence-head"]) : GENESIS_CHECKPOINT;
      const verdict = verifyEvidence(readEvidence(need(v.log, "log (or --bucket)")), keys, { start, ...(v.head ? { expectedHead: v.head } : {}) });
      const from = start.nextSeq === 0 ? "" : ` (segment from seq ${start.nextSeq})`;
      console.log(verdict.ok ? `intact: ${verdict.count} entries${from}, head ${verdict.head}` : "TAMPERED");
      for (const e of verdict.errors) console.log(` - ${e}`);
      return verdict.ok ? 0 : 1;
    }
    case "evidence-append": {
      const type = need(v.type, "type");
      if (!/^[a-z][a-z0-9-]{2,40}$/.test(type)) throw new UsageError("--type must be a short lowercase name like credentials-issued");
      const subject = need(v.subject, "subject");
      if (!/^[0-9a-f]{64}$/.test(subject)) throw new UsageError("--subject must be a contract hash (64 hex characters)");
      const log = openEvidence(need(v["evidence-log"], "evidence-log"), need(v["evidence-key"], "evidence-key"), v["evidence-head"])!;
      const entry = log.append(type, subject, readJson<unknown>(need(v["data-file"], "data-file")));
      console.log(`appended ${type} as seq ${entry.seq}`);
      return 0;
    }
    case "evidence-head": {
      const head = await archiveHead(createS3Archive(need(v.bucket, "bucket"), v.region));
      writeJson(need(v.out, "out"), head);
      console.log(`next segment starts at seq ${head.nextSeq} after ${head.prevHash}`);
      return 0;
    }
    case "evidence-push": {
      const res = await pushSegment(createS3Archive(need(v.bucket, "bucket"), v.region), readEvidence(need(v.log, "log")), evidenceKeys(v.key, v.trust));
      if (v.out) writeJson(v.out, { bucket: v.bucket, ...res });
      console.log(`archived s3://${v.bucket}/${res.key}; chain head ${res.head} (seq ${res.lastSeq})`);
      return 0;
    }
    case "anchor-push": {
      const seq = Number(need(v.seq, "seq"));
      if (!Number.isInteger(seq) || seq < 0) throw new UsageError("--seq must be a non-negative integer");
      const store = createS3Archive(need(v.bucket, "bucket"), v.region);
      const base = `${ANCHOR_PREFIX}${String(seq).padStart(12, "0")}`;
      await store.putNew(`${base}.txt`, readFileSync(need(v.statement, "statement"), "utf8"), "text/plain");
      await store.putNew(`${base}.sigstore.json`, readFileSync(need(v.bundle, "bundle"), "utf8"), "application/json");
      console.log(`stored s3://${v.bucket}/${base}.txt and .sigstore.json`);
      return 0;
    }
    default:
      throw new UsageError(`unknown command "${cmd}"`);
  }
}

main(process.argv.slice(2)).then(
  (code) => process.exit(code),
  (err) => {
    console.error(err instanceof UsageError ? `${err.message}\n\n${USAGE}` : `error: ${err instanceof Error ? err.message : err}`);
    process.exit(2);
  },
);
