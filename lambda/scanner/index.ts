import { S3Client, ListBucketsCommand, GetPublicAccessBlockCommand } from '@aws-sdk/client-s3';
import { EC2Client, DescribeSecurityGroupsCommand } from '@aws-sdk/client-ec2';
import { EventBridgeClient, PutEventsCommand } from '@aws-sdk/client-eventbridge';
import { bucketFinding, sgFinding, toEntry, chunk, type Finding } from './logic';

const REGION = process.env.SCAN_REGION!;
const HUB_REGION = process.env.HUB_REGION!;
const HUB_BUS_ARN = process.env.HUB_BUS_ARN!;
const s3 = new S3Client({ region: REGION });
const ec2 = new EC2Client({ region: REGION });
const bus = new EventBridgeClient({ region: HUB_REGION });

async function bucketNames(): Promise<string[]> {
  const names: string[] = [];
  let token: string | undefined;
  do {
    const r = await s3.send(new ListBucketsCommand({ BucketRegion: REGION, ContinuationToken: token }));
    names.push(...(r.Buckets ?? []).map((b) => b.Name!).filter(Boolean));
    token = r.ContinuationToken;
  } while (token);
  return names;
}

async function checkBucket(name: string): Promise<Finding | null> {
  const pab = await s3.send(new GetPublicAccessBlockCommand({ Bucket: name }))
    .then((r) => r.PublicAccessBlockConfiguration ?? {})
    .catch((e: any) => {
      if (e?.name === 'NoSuchPublicAccessBlockConfiguration') return undefined; // none set at all: a finding
      throw e;
    });
  return bucketFinding(name, pab);
}

async function securityGroupFindings(): Promise<Finding[]> {
  const out: Finding[] = [];
  let token: string | undefined;
  do {
    const r = await ec2.send(new DescribeSecurityGroupsCommand({ NextToken: token }));
    for (const sg of r.SecurityGroups ?? []) {
      const f = sgFinding(sg as any);
      if (f) out.push(f);
    }
    token = r.NextToken;
  } while (token);
  return out;
}

export const handler = async () => {
  const started = Date.now();
  const findings: Finding[] = [];

  const names = await bucketNames();
  for (const group of chunk(names, 10)) {
    const results = await Promise.all(group.map((n) => checkBucket(n)));
    findings.push(...(results.filter(Boolean) as Finding[]));
  }
  findings.push(...(await securityGroupFindings()));

  for (const group of chunk(findings, 10)) {
    const r = await bus.send(new PutEventsCommand({ Entries: group.map((f) => toEntry(f, REGION, HUB_BUS_ARN)) }));
    if (r.FailedEntryCount) throw new Error(`${r.FailedEntryCount} finding(s) could not be sent to the hub bus`);
  }

  console.log(JSON.stringify({ msg: 'scan done', region: REGION, buckets: names.length, findings: findings.map((f) => `${f.kind}:${f.resourceId}`), ms: Date.now() - started }));
  return { buckets: names.length, findings: findings.length };
};
