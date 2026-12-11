/**
 * Finds (and with --delete, removes) anything the live experiments left behind: S3 buckets and IAM
 * roles whose names start with "ec-exp-". Nothing else is ever touched.
 *
 * Run with your own admin credentials (not the experiment's scoped ones):
 *   EC_REGION=ap-south-1 npx tsx experiments/live-aws/cleanup.ts            # list only
 *   EC_REGION=ap-south-1 npx tsx experiments/live-aws/cleanup.ts --delete   # remove
 *
 * Exit code: 0 when nothing is left over (or everything found was removed), 1 otherwise.
 */
import {
  DeleteRoleCommand,
  DeleteRolePolicyCommand,
  DetachRolePolicyCommand,
  IAMClient,
  ListAttachedRolePoliciesCommand,
  ListRolePoliciesCommand,
  paginateListRoles,
} from "@aws-sdk/client-iam";
import { DeleteBucketCommand, GetBucketLocationCommand, ListBucketsCommand, S3Client } from "@aws-sdk/client-s3";

const PREFIX = "ec-exp-";

async function main() {
  const region = process.env.EC_REGION ?? "us-east-1";
  const remove = process.argv.includes("--delete");
  let left = 0;

  const s3 = new S3Client({ region });
  const buckets = ((await s3.send(new ListBucketsCommand({}))).Buckets ?? []).map((b) => b.Name ?? "").filter((n) => n.startsWith(PREFIX));
  for (const name of buckets) {
    if (!remove) {
      console.log(`leftover bucket: ${name}`);
      left++;
      continue;
    }
    try {
      // A bucket must be deleted through its own region's endpoint.
      const loc = (await s3.send(new GetBucketLocationCommand({ Bucket: name }))).LocationConstraint || "us-east-1";
      await new S3Client({ region: loc }).send(new DeleteBucketCommand({ Bucket: name }));
      console.log(`deleted bucket: ${name}`);
    } catch (e) {
      console.log(`could not delete bucket ${name}: ${(e as Error).name} (${(e as Error).message})`);
      left++;
    }
  }

  const iam = new IAMClient({ region });
  const roles: string[] = [];
  for await (const page of paginateListRoles({ client: iam }, {})) {
    for (const r of page.Roles ?? []) if (r.RoleName?.startsWith(PREFIX)) roles.push(r.RoleName);
  }
  for (const name of roles) {
    if (!remove) {
      console.log(`leftover role: ${name}`);
      left++;
      continue;
    }
    try {
      for (const p of (await iam.send(new ListRolePoliciesCommand({ RoleName: name }))).PolicyNames ?? []) {
        await iam.send(new DeleteRolePolicyCommand({ RoleName: name, PolicyName: p }));
      }
      for (const p of (await iam.send(new ListAttachedRolePoliciesCommand({ RoleName: name }))).AttachedPolicies ?? []) {
        await iam.send(new DetachRolePolicyCommand({ RoleName: name, PolicyArn: p.PolicyArn }));
      }
      await iam.send(new DeleteRoleCommand({ RoleName: name }));
      console.log(`deleted role: ${name}`);
    } catch (e) {
      console.log(`could not delete role ${name}: ${(e as Error).name} (${(e as Error).message})`);
      left++;
    }
  }

  if (buckets.length + roles.length === 0) console.log(`no leftovers (nothing named ${PREFIX}*)`);
  process.exit(left === 0 ? 0 : 1);
}

main().catch((e) => {
  console.error(e);
  process.exit(2);
});
