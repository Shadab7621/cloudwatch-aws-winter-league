import { S3Client, ListBucketsCommand, GetPublicAccessBlockCommand } from '@aws-sdk/client-s3';
import { EC2Client, DescribeSecurityGroupsCommand } from '@aws-sdk/client-ec2';
import { DynamoDBClient, ListTablesCommand, DescribeContinuousBackupsCommand } from '@aws-sdk/client-dynamodb';
import { EventBridgeClient, PutEventsCommand } from '@aws-sdk/client-eventbridge';
import { bucketFinding, sgFinding, tableFinding, toEntry, heartbeatEntry, chunk, waitUntilPass, type Finding } from './logic';

const REGION = process.env.SCAN_REGION!;
const HUB_REGION = process.env.HUB_REGION!;
const HUB_BUS_ARN = process.env.HUB_BUS_ARN!;
const PASSES = Number(process.env.SCAN_PASSES ?? '4');
const EVERY_MS = Number(process.env.SCAN_EVERY_MS ?? '15000');
const s3 = new S3Client({ region: REGION });
const ec2 = new EC2Client({ region: REGION });
const ddb = new DynamoDBClient({ region: REGION });
const bus = new EventBridgeClient({ region: HUB_REGION });
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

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

async function securityGroups(): Promise<{ total: number; findings: Finding[] }> {
  const findings: Finding[] = [];
  let total = 0;
  let token: string | undefined;
  do {
    const r = await ec2.send(new DescribeSecurityGroupsCommand({ NextToken: token }));
    for (const sg of r.SecurityGroups ?? []) {
      total++;
      const f = sgFinding(sg as any);
      if (f) findings.push(f);
    }
    token = r.NextToken;
  } while (token);
  return { total, findings };
}

async function checkTable(name: string): Promise<Finding | null> {
  try {
    const r = await ddb.send(new DescribeContinuousBackupsCommand({ TableName: name }));
    return tableFinding(name, r.ContinuousBackupsDescription?.PointInTimeRecoveryDescription?.PointInTimeRecoveryStatus);
  } catch (e: any) {
    // A table that is still being created or was just deleted is not a finding. Look again next pass.
    if (['TableNotFoundException', 'ContinuousBackupsUnavailableException', 'ResourceNotFoundException'].includes(e?.name)) return null;
    throw e;
  }
}

async function tableNames(): Promise<string[]> {
  const names: string[] = [];
  let token: string | undefined;
  do {
    const r = await ddb.send(new ListTablesCommand({ ExclusiveStartTableName: token }));
    names.push(...(r.TableNames ?? []));
    token = r.LastEvaluatedTableName;
  } while (token);
  return names;
}

async function onePass() {
  const findings: Finding[] = [];

  const buckets = await bucketNames();
  for (const group of chunk(buckets, 10)) {
    findings.push(...((await Promise.all(group.map(checkBucket))).filter(Boolean) as Finding[]));
  }
  const sgs = await securityGroups();
  findings.push(...sgs.findings);

  const tables = await tableNames();
  for (const group of chunk(tables, 10)) {
    findings.push(...((await Promise.all(group.map(checkTable))).filter(Boolean) as Finding[]));
  }

  const entries = [
    heartbeatEntry(REGION, HUB_BUS_ARN, { buckets: buckets.length, groups: sgs.total, tables: tables.length, findings: findings.length }, Date.now()),
    ...findings.map((f) => toEntry(f, REGION, HUB_BUS_ARN)),
  ];
  for (const group of chunk(entries, 10)) {
    const r = await bus.send(new PutEventsCommand({ Entries: group }));
    if (r.FailedEntryCount) throw new Error(`${r.FailedEntryCount} event(s) could not be sent to the hub bus`);
  }
  return { buckets: buckets.length, groups: sgs.total, tables: tables.length, findings: findings.map((f) => `${f.kind}:${f.resourceId}`) };
}

/** One invocation per minute runs several passes, so a change is seen within EVERY_MS instead of within a minute. */
export const handler = async () => {
  const start = Date.now();
  let failed = 0;
  for (let i = 0; i < PASSES; i++) {
    const wait = waitUntilPass(start, i, EVERY_MS, Date.now());
    if (wait > 0) await sleep(wait);
    const t = Date.now();
    try {
      const r = await onePass();
      console.log(JSON.stringify({ msg: 'scan done', region: REGION, pass: i + 1, ...r, ms: Date.now() - t }));
    } catch (e: any) {
      failed++;
      console.error(JSON.stringify({ msg: 'scan pass failed', region: REGION, pass: i + 1, error: String(e?.name ?? e), detail: String(e?.message ?? '') }));
    }
  }
  if (failed === PASSES) throw new Error('every scan pass failed'); // shows up in the Lambda error metric
  return { passes: PASSES, failed };
};
