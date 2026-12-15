import { DynamoDBClient, ConditionalCheckFailedException } from '@aws-sdk/client-dynamodb';
import { DynamoDBDocumentClient, QueryCommand, GetCommand, UpdateCommand, PutCommand } from '@aws-sdk/lib-dynamodb';
import { S3Client, CreateBucketCommand, PutBucketTaggingCommand, DeletePublicAccessBlockCommand } from '@aws-sdk/client-s3';
import { EC2Client, DescribeVpcsCommand, CreateSecurityGroupCommand, AuthorizeSecurityGroupIngressCommand } from '@aws-sdk/client-ec2';
import { randomBytes } from 'node:crypto';
import { computeStats, validateDemoRequest, demoBucketName, DEMO_TAG_KEY, DEMO_TAG_VALUE, type AuditRow } from './logic';

const ddb = DynamoDBDocumentClient.from(new DynamoDBClient({}));
const TABLE = process.env.TABLE_NAME!;
const DEMO_LIMIT = Number(process.env.DEMO_LIMIT ?? '150');
const COOLDOWN_MS = Number(process.env.COOLDOWN_SECONDS ?? '10') * 1000;
const REGIONS = (process.env.REGIONS ?? 'us-east-1,eu-west-1').split(',');
const TTL_SECONDS = 14 * 24 * 3600;

const json = (statusCode: number, body: unknown, extra: Record<string, string> = {}) => ({
  statusCode,
  headers: { 'content-type': 'application/json', 'cache-control': 'no-store', ...extra },
  body: JSON.stringify(body),
});

async function recentRows(limit: number): Promise<AuditRow[]> {
  const out = await ddb.send(new QueryCommand({
    TableName: TABLE,
    KeyConditionExpression: 'pk = :p',
    ExpressionAttributeValues: { ':p': 'EVENT' },
    ScanIndexForward: false,
    Limit: limit,
  }));
  return (out.Items ?? []) as AuditRow[];
}

async function demoState() {
  const [quota, cfg] = await Promise.all([
    ddb.send(new GetCommand({ TableName: TABLE, Key: { pk: 'QUOTA', sk: 'demo' } })),
    ddb.send(new GetCommand({ TableName: TABLE, Key: { pk: 'CONFIG', sk: 'demo' } })),
  ]);
  const used = Number(quota.Item?.count ?? 0);
  const enabled = cfg.Item?.enabled !== false; // on unless the kill switch is set to false
  return { used, limit: DEMO_LIMIT, remaining: Math.max(0, DEMO_LIMIT - used), enabled, lastAt: Number(quota.Item?.lastAt ?? 0) };
}

export const handler = async (event: any) => {
  const route: string = event.routeKey ?? `${event.requestContext?.http?.method} ${event.rawPath}`;
  try {
    if (route === 'GET /events') {
      const requested = Number(event.queryStringParameters?.limit ?? '60');
      const limit = Math.min(200, Math.max(1, Number.isFinite(requested) ? requested : 60));
      const rows = await recentRows(limit);
      return json(200, { events: rows.map(({ ...r }) => r) });
    }
    if (route === 'GET /stats') {
      const [rows, demo] = await Promise.all([recentRows(500), demoState()]);
      return json(200, { ...computeStats(rows), demo: { used: demo.used, limit: demo.limit, remaining: demo.remaining, enabled: demo.enabled }, generatedAt: new Date().toISOString() });
    }
    if (route === 'POST /violations') return await createViolation(event);
    return json(404, { error: 'Not found' });
  } catch (err: any) {
    console.error(JSON.stringify({ msg: 'api error', route, error: String(err?.name ?? err), detail: String(err?.message ?? '') }));
    return json(500, { error: 'Something went wrong on our side. Please try again.' });
  }
};

async function createViolation(event: any) {
  let body: any;
  try { body = event.body ? JSON.parse(event.isBase64Encoded ? Buffer.from(event.body, 'base64').toString() : event.body) : undefined; } catch { body = undefined; }
  const v = validateDemoRequest(body, REGIONS);
  if (!v.ok) return json(400, { error: v.error });

  const state = await demoState();
  if (!state.enabled) return json(503, { error: 'The demo button is switched off right now.', reason: 'disabled' });
  if (state.remaining <= 0) return json(429, { error: `The demo quota of ${DEMO_LIMIT} violations has been used up.`, reason: 'quota' });

  // Atomically take one quota slot and enforce a global cooldown, so a flood cannot create resources.
  const now = Date.now();
  try {
    await ddb.send(new UpdateCommand({
      TableName: TABLE,
      Key: { pk: 'QUOTA', sk: 'demo' },
      UpdateExpression: 'SET #c = if_not_exists(#c, :zero) + :one, lastAt = :now',
      ConditionExpression: 'attribute_not_exists(#c) OR (#c < :limit AND (attribute_not_exists(lastAt) OR lastAt < :cool))',
      ExpressionAttributeNames: { '#c': 'count' },
      ExpressionAttributeValues: { ':zero': 0, ':one': 1, ':now': now, ':limit': DEMO_LIMIT, ':cool': now - COOLDOWN_MS },
    }));
  } catch (e) {
    if (e instanceof ConditionalCheckFailedException) {
      const retryAfter = Math.max(1, Math.ceil((state.lastAt + COOLDOWN_MS - now) / 1000));
      return json(429, { error: 'Someone just triggered a violation. Try again in a few seconds.', reason: 'cooldown', retryAfterSeconds: retryAfter }, { 'retry-after': String(retryAfter) });
    }
    throw e;
  }

  try {
    const created = v.type === 's3-public' ? await createPublicBucket(v.region) : await createOpenSecurityGroup(v.region);
    await ddb.send(new PutCommand({
      TableName: TABLE,
      Item: { pk: 'DEMO', sk: created.resourceId, createdAtMs: now, type: v.type, region: v.region, ttl: Math.floor(now / 1000) + TTL_SECONDS },
    }));
    return json(201, {
      message: 'Violation created. AWS Config will flag it in about 2 to 3 minutes and CloudWatch will fix it automatically.',
      ...created, type: v.type, region: v.region, createdAt: new Date(now).toISOString(),
    });
  } catch (err: any) {
    // Give the quota slot back if the resource was never created.
    await ddb.send(new UpdateCommand({ TableName: TABLE, Key: { pk: 'QUOTA', sk: 'demo' }, UpdateExpression: 'SET #c = #c - :one', ExpressionAttributeNames: { '#c': 'count' }, ExpressionAttributeValues: { ':one': 1 } })).catch(() => undefined);
    console.error(JSON.stringify({ msg: 'create violation failed', type: v.type, region: v.region, error: String(err?.name ?? err), detail: String(err?.message ?? '') }));
    return json(502, { error: 'Could not create the test violation in that region. Please try again.' });
  }
}

async function createPublicBucket(region: string) {
  const s3 = new S3Client({ region });
  const name = demoBucketName(region, randomBytes(4).toString('hex'));
  await s3.send(new CreateBucketCommand({
    Bucket: name,
    ...(region === 'us-east-1' ? {} : { CreateBucketConfiguration: { LocationConstraint: region as any } }),
  }));
  await s3.send(new PutBucketTaggingCommand({ Bucket: name, Tagging: { TagSet: [{ Key: DEMO_TAG_KEY, Value: DEMO_TAG_VALUE }] } }));
  // The violation: drop the bucket-level Block Public Access settings. The bucket stays empty.
  await s3.send(new DeletePublicAccessBlockCommand({ Bucket: name }));
  return { resourceId: name, resourceType: 'AWS::S3::Bucket', violation: 'Bucket-level Block Public Access removed' };
}

async function createOpenSecurityGroup(region: string) {
  const ec2 = new EC2Client({ region });
  const vpcs = await ec2.send(new DescribeVpcsCommand({ Filters: [{ Name: 'isDefault', Values: ['true'] }] }));
  const vpcId = vpcs.Vpcs?.[0]?.VpcId;
  if (!vpcId) throw new Error(`No default VPC in ${region}`);
  const sg = await ec2.send(new CreateSecurityGroupCommand({
    GroupName: `cloudwatch-demo-${randomBytes(4).toString('hex')}`,
    Description: 'CloudWatch demo violation, deleted automatically',
    VpcId: vpcId,
    TagSpecifications: [{ ResourceType: 'security-group', Tags: [{ Key: DEMO_TAG_KEY, Value: DEMO_TAG_VALUE }, { Key: 'createdAtMs', Value: String(Date.now()) }] }],
  }));
  await ec2.send(new AuthorizeSecurityGroupIngressCommand({
    GroupId: sg.GroupId, IpPermissions: [{ IpProtocol: 'tcp', FromPort: 22, ToPort: 22, IpRanges: [{ CidrIp: '0.0.0.0/0' }] }],
  }));
  return { resourceId: sg.GroupId!, resourceType: 'AWS::EC2::SecurityGroup', violation: 'SSH (port 22) open to the whole internet' };
}
