import { DynamoDBClient, CreateTableCommand } from '@aws-sdk/client-dynamodb';
import { DynamoDBDocumentClient, QueryCommand, GetCommand, UpdateCommand, PutCommand, TransactWriteCommand } from '@aws-sdk/lib-dynamodb';
import { S3Client, CreateBucketCommand, PutBucketTaggingCommand, DeletePublicAccessBlockCommand } from '@aws-sdk/client-s3';
import { EC2Client, DescribeVpcsCommand, CreateSecurityGroupCommand, AuthorizeSecurityGroupIngressCommand } from '@aws-sdk/client-ec2';
import { SQSClient, GetQueueAttributesCommand } from '@aws-sdk/client-sqs';
import { randomBytes, createHash } from 'node:crypto';
import { computeStats, validateDemoRequest, demoBucketName, visitorIp, utcDay, publicEvent, mineRows, scanSummary, DEMO_TAG_KEY, DEMO_TAG_VALUE, type AuditRow } from './logic';

const ddb = DynamoDBDocumentClient.from(new DynamoDBClient({}));
const sqs = new SQSClient({});
const TABLE = process.env.TABLE_NAME!;
const DLQ_URL = process.env.DLQ_URL;
const ORIGIN_TOKEN = process.env.ORIGIN_TOKEN;
const TOTAL_LIMIT = Number(process.env.DEMO_TOTAL_LIMIT ?? '250');
const DAILY_LIMIT = Number(process.env.DEMO_DAILY_LIMIT ?? '100');
const VISITOR_DAILY_LIMIT = Number(process.env.VISITOR_DAILY_LIMIT ?? '10');
const COOLDOWN_MS = Number(process.env.COOLDOWN_SECONDS ?? '10') * 1000;
const VISITOR_COOLDOWN_MS = Number(process.env.VISITOR_COOLDOWN_SECONDS ?? '10') * 1000;
const SALT = process.env.VISITOR_SALT ?? 'cloudwatch';
const REGIONS = (process.env.REGIONS ?? 'us-east-1,eu-west-1').split(',');
const TTL_SECONDS = 14 * 24 * 3600;
const EVENTS_SHOWN = 60;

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

async function scanItems(): Promise<any[]> {
  const out = await ddb.send(new QueryCommand({ TableName: TABLE, KeyConditionExpression: 'pk = :p', ExpressionAttributeValues: { ':p': 'SCAN' } }));
  return out.Items ?? [];
}

async function demoState(now: number) {
  const day = utcDay(now);
  const [total, today, cfg] = await Promise.all([
    ddb.send(new GetCommand({ TableName: TABLE, Key: { pk: 'QUOTA', sk: 'total' } })),
    ddb.send(new GetCommand({ TableName: TABLE, Key: { pk: 'QUOTA', sk: `day#${day}` } })),
    ddb.send(new GetCommand({ TableName: TABLE, Key: { pk: 'CONFIG', sk: 'demo' } })),
  ]);
  const totalUsed = Number(total.Item?.count ?? 0);
  const dayUsed = Number(today.Item?.count ?? 0);
  return {
    enabled: cfg.Item?.enabled !== false, // on unless the kill switch is set to false
    totalUsed, totalLimit: TOTAL_LIMIT,
    dayUsed, dayLimit: DAILY_LIMIT,
    remainingToday: Math.max(0, Math.min(DAILY_LIMIT - dayUsed, TOTAL_LIMIT - totalUsed)),
    cooldownSeconds: VISITOR_COOLDOWN_MS / 1000,
    visitorDailyLimit: VISITOR_DAILY_LIMIT,
  };
}

async function dlqDepth(): Promise<number | null> {
  if (!DLQ_URL) return null;
  try {
    const r = await sqs.send(new GetQueueAttributesCommand({ QueueUrl: DLQ_URL, AttributeNames: ['ApproximateNumberOfMessages'] }));
    return Number(r.Attributes?.ApproximateNumberOfMessages ?? 0);
  } catch { return null; }
}

export const handler = async (event: any) => {
  const route: string = event.routeKey ?? `${event.requestContext?.http?.method} ${event.rawPath}`;
  try {
    if (route === 'GET /api/dashboard') {
      const now = Date.now();
      const [rows, demo, dlq, scans] = await Promise.all([recentRows(500), demoState(now), dlqDepth(), scanItems()]);
      // ?resource=<id> returns just that resource's rows (oldest first) so a visitor's own incident
      // is tracked even when the shared timeline is busy. Only a plain id shape is accepted.
      const wanted = event.queryStringParameters?.resource;
      const mine = mineRows(rows, wanted);
      return json(200, {
        events: rows.slice(0, EVENTS_SHOWN).map(publicEvent),
        ...(mine ? { mine } : {}),
        stats: { ...computeStats(rows), dlqDepth: dlq },
        demo,
        scan: scanSummary(scans, now),
        generatedAt: new Date(now).toISOString(),
      }, { 'cache-control': wanted ? 'public, max-age=1' : 'public, max-age=3' }); // a visitor watching their own run gets fresher answers
    }
    if (route === 'POST /api/violations') return await createViolation(event);
    return json(404, { error: 'Not found' });
  } catch (err: any) {
    console.error(JSON.stringify({ msg: 'api error', route, error: String(err?.name ?? err), detail: String(err?.message ?? '') }));
    return json(500, { error: 'Something went wrong on our side. Please try again.' });
  }
};

const counterKeys = (day: string, visitor: string) => ({
  total: { pk: 'QUOTA', sk: 'total' },
  day: { pk: 'QUOTA', sk: `day#${day}` },
  visitor: { pk: 'VISITOR', sk: `${day}#${visitor}` },
});

async function createViolation(event: any) {
  let body: any;
  try { body = event.body ? JSON.parse(event.isBase64Encoded ? Buffer.from(event.body, 'base64').toString() : event.body) : undefined; } catch { body = undefined; }
  const v = validateDemoRequest(body, REGIONS);
  if (!v.ok) return json(400, { error: v.error });

  const now = Date.now();
  const state = await demoState(now);
  if (!state.enabled) return json(503, { error: 'The demo button is switched off right now.', reason: 'disabled' });
  if (state.totalUsed >= TOTAL_LIMIT) return json(429, { error: 'The demo has reached its overall limit.', reason: 'quota' });
  if (state.dayUsed >= DAILY_LIMIT) return json(429, { error: `Today's demo allowance of ${DAILY_LIMIT} violations is used up. It resets at midnight UTC.`, reason: 'daily' });

  const viaCf = !!ORIGIN_TOKEN && event.headers?.['x-cw-origin'] === ORIGIN_TOKEN;
  const ip = visitorIp(event.headers, event.requestContext?.http?.sourceIp, viaCf);
  const visitor = createHash('sha256').update(`${SALT}:${ip}`).digest('hex').slice(0, 16); // the address itself is never stored
  const day = utcDay(now);
  const keys = counterKeys(day, visitor);
  const ttl = Math.floor(now / 1000) + 3 * 24 * 3600;

  // All three counters move together or not at all.
  try {
    await ddb.send(new TransactWriteCommand({
      TransactItems: [
        { Update: { // 0: overall cap + global cooldown, so a flood cannot create resources
          TableName: TABLE, Key: keys.total,
          UpdateExpression: 'SET #c = if_not_exists(#c, :zero) + :one, lastAt = :now',
          ConditionExpression: 'attribute_not_exists(#c) OR (#c < :limit AND (attribute_not_exists(lastAt) OR lastAt < :cool))',
          ExpressionAttributeNames: { '#c': 'count' },
          ExpressionAttributeValues: { ':zero': 0, ':one': 1, ':now': now, ':limit': TOTAL_LIMIT, ':cool': now - COOLDOWN_MS },
        } },
        { Update: { // 1: daily allowance
          TableName: TABLE, Key: keys.day,
          UpdateExpression: 'SET #c = if_not_exists(#c, :zero) + :one, #t = :ttl',
          ConditionExpression: 'attribute_not_exists(#c) OR #c < :limit',
          ExpressionAttributeNames: { '#c': 'count', '#t': 'ttl' },
          ExpressionAttributeValues: { ':zero': 0, ':one': 1, ':ttl': ttl, ':limit': DAILY_LIMIT },
        } },
        { Update: { // 2: per visitor (hashed) limit
          TableName: TABLE, Key: keys.visitor,
          UpdateExpression: 'SET #c = if_not_exists(#c, :zero) + :one, lastAt = :now, #t = :ttl',
          ConditionExpression: 'attribute_not_exists(#c) OR (#c < :limit AND (attribute_not_exists(lastAt) OR lastAt < :cool))',
          ExpressionAttributeNames: { '#c': 'count', '#t': 'ttl' },
          ExpressionAttributeValues: { ':zero': 0, ':one': 1, ':now': now, ':ttl': ttl, ':limit': VISITOR_DAILY_LIMIT, ':cool': now - VISITOR_COOLDOWN_MS },
        } },
      ],
    }));
  } catch (e: any) {
    if (e?.name === 'TransactionCanceledException') {
      const reasons: { Code?: string }[] = e.CancellationReasons ?? [];
      const failed = reasons.map((r) => r.Code).indexOf('ConditionalCheckFailed');
      if (failed === 1) return json(429, { error: `Today's demo allowance of ${DAILY_LIMIT} violations is used up. It resets at midnight UTC.`, reason: 'daily' });
      if (failed === 2) return json(429, { error: `One violation per ${VISITOR_COOLDOWN_MS / 1000} seconds and ${VISITOR_DAILY_LIMIT} per day for each visitor. Please wait a little.`, reason: 'visitor', retryAfterSeconds: VISITOR_COOLDOWN_MS / 1000 }, { 'retry-after': String(VISITOR_COOLDOWN_MS / 1000) });
      return json(429, { error: 'Someone just triggered a violation. Try again in a few seconds.', reason: 'cooldown', retryAfterSeconds: COOLDOWN_MS / 1000 }, { 'retry-after': String(COOLDOWN_MS / 1000) });
    }
    throw e;
  }

  try {
    const created = v.type === 's3-public' ? await createPublicBucket(v.region, v.exempt)
      : v.type === 'ssh-open' ? await createOpenSecurityGroup(v.region, 22, v.exempt)
      : v.type === 'ports-open' ? await createOpenSecurityGroup(v.region, 3389, v.exempt)
      : await createDemoTable(v.region, v.exempt);
    await ddb.send(new PutCommand({
      TableName: TABLE,
      Item: { pk: 'DEMO', sk: created.resourceId, createdAtMs: now, type: v.type, region: v.region, exempt: v.exempt, ttl: Math.floor(now / 1000) + TTL_SECONDS },
    }));
    return json(201, {
      message: v.exempt
        ? 'Exempt violation created. The scanner will flag it within seconds and CloudWatch will skip it because of the exempt tag.'
        : 'Violation created. The scanner will flag it within seconds and CloudWatch will fix it automatically.',
      ...created, type: v.type, region: v.region, exempt: v.exempt, createdAt: new Date(now).toISOString(),
    });
  } catch (err: any) {
    // Give the three allowances back if the resource was never created.
    for (const [key, vals] of [[keys.total, {}], [keys.day, {}], [keys.visitor, {}]] as const) {
      await ddb.send(new UpdateCommand({ TableName: TABLE, Key: key, UpdateExpression: 'SET #c = #c - :one', ExpressionAttributeNames: { '#c': 'count' }, ExpressionAttributeValues: { ':one': 1, ...vals } })).catch(() => undefined);
    }
    console.error(JSON.stringify({ msg: 'create violation failed', type: v.type, region: v.region, error: String(err?.name ?? err), detail: String(err?.message ?? '') }));
    return json(502, { error: 'Could not create the test violation in that region. Please try again.' });
  }
}

const demoTags = (exempt: boolean) => [
  { Key: DEMO_TAG_KEY, Value: DEMO_TAG_VALUE },
  ...(exempt ? [{ Key: 'cloudwatch-exempt', Value: 'true' }] : []),
];

async function createPublicBucket(region: string, exempt: boolean) {
  const s3 = new S3Client({ region });
  const name = demoBucketName(region, randomBytes(4).toString('hex'));
  await s3.send(new CreateBucketCommand({
    Bucket: name,
    ...(region === 'us-east-1' ? {} : { CreateBucketConfiguration: { LocationConstraint: region as any } }),
  }));
  await s3.send(new PutBucketTaggingCommand({ Bucket: name, Tagging: { TagSet: demoTags(exempt) } }));
  // The violation: drop the bucket-level Block Public Access settings. The bucket stays empty.
  await s3.send(new DeletePublicAccessBlockCommand({ Bucket: name }));
  return { resourceId: name, resourceType: 'AWS::S3::Bucket', violation: 'Bucket-level Block Public Access removed' };
}

async function createDemoTable(region: string, exempt: boolean) {
  const c = new DynamoDBClient({ region });
  const name = demoBucketName(region, randomBytes(4).toString('hex')); // cloudwatch-demo-<region>-<id>, valid as a table name too
  await c.send(new CreateTableCommand({
    TableName: name,
    AttributeDefinitions: [{ AttributeName: 'pk', AttributeType: 'S' }],
    KeySchema: [{ AttributeName: 'pk', KeyType: 'HASH' }],
    BillingMode: 'PAY_PER_REQUEST',
    Tags: demoTags(exempt),
  }));
  // The violation: point-in-time recovery is off, which is the default for a new table. The table stays empty.
  return { resourceId: name, resourceType: 'AWS::DynamoDB::Table', violation: 'Point-in-time recovery is off' };
}

async function createOpenSecurityGroup(region: string, port: number, exempt: boolean) {
  const ec2 = new EC2Client({ region });
  const vpcs = await ec2.send(new DescribeVpcsCommand({ Filters: [{ Name: 'isDefault', Values: ['true'] }] }));
  const vpcId = vpcs.Vpcs?.[0]?.VpcId;
  if (!vpcId) throw new Error(`No default VPC in ${region}`);
  const sg = await ec2.send(new CreateSecurityGroupCommand({
    GroupName: `cloudwatch-demo-${randomBytes(4).toString('hex')}`,
    Description: 'CloudWatch demo violation, deleted automatically',
    VpcId: vpcId,
    TagSpecifications: [{ ResourceType: 'security-group', Tags: [...demoTags(exempt), { Key: 'createdAtMs', Value: String(Date.now()) }] }],
  }));
  await ec2.send(new AuthorizeSecurityGroupIngressCommand({
    GroupId: sg.GroupId, IpPermissions: [{ IpProtocol: 'tcp', FromPort: port, ToPort: port, IpRanges: [{ CidrIp: '0.0.0.0/0' }] }],
  }));
  return { resourceId: sg.GroupId!, resourceType: 'AWS::EC2::SecurityGroup', violation: `${port === 22 ? 'SSH (port 22)' : 'RDP (port 3389)'} open to the whole internet` };
}
