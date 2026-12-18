import { DynamoDBClient, DescribeTableCommand, DescribeContinuousBackupsCommand, UpdateContinuousBackupsCommand, ListTagsOfResourceCommand } from '@aws-sdk/client-dynamodb';
import { DynamoDBDocumentClient, PutCommand, GetCommand, DeleteCommand } from '@aws-sdk/lib-dynamodb';
import { S3Client, PutPublicAccessBlockCommand, GetPublicAccessBlockCommand, GetBucketTaggingCommand } from '@aws-sdk/client-s3';
import { EC2Client, DescribeSecurityGroupsCommand, RevokeSecurityGroupIngressCommand } from '@aws-sdk/client-ec2';
import { randomUUID } from 'node:crypto';
import { parseComplianceEvent, portOffenders, riskyPortOffenders, describeOffenders, isExempt, latencyMs, publicAccessGaps, RECHECK_KINDS, type ComplianceEvent } from './logic';

const ddb = DynamoDBDocumentClient.from(new DynamoDBClient({}));
const TABLE = process.env.TABLE_NAME!;
const DRY_RUN = process.env.DRY_RUN === 'true';
const TTL_SECONDS = 14 * 24 * 3600;
const SEEN_TTL_SECONDS = 3600;
const LOCK_MS = 30 * 1000; // one fix per resource at a time, so two scans cannot fix the same thing twice
const EXEMPT_MARK_MS = 3600 * 1000; // an exempt resource is reported as "left alone" once an hour, not every scan

type Status = 'DETECTED' | 'FIXED' | 'FAILED' | 'SKIPPED' | 'VERIFIED';

/** One audit row. pk is constant so the API can read the newest rows with one Query. */
async function audit(e: ComplianceEvent, status: Status, message: string, extra: Record<string, unknown> = {}) {
  const now = Date.now();
  await ddb.send(new PutCommand({
    TableName: TABLE,
    Item: {
      pk: 'EVENT',
      sk: `${new Date(now).toISOString()}#${randomUUID().slice(0, 8)}`,
      status,
      message,
      region: e.region,
      resourceType: e.resourceType,
      resourceId: e.resourceId,
      rule: e.kind ?? e.ruleName,
      source: e.source,
      annotation: e.annotation,
      recordedTime: e.recordedTime,
      ttl: Math.floor(now / 1000) + TTL_SECONDS,
      ...extra,
    },
  }));
}

const stateKey = (e: ComplianceEvent) => ({ pk: 'STATE', sk: `${e.resourceId}#${e.kind}` });

/** EventBridge delivers at least once. A finished event id is remembered for an hour so it is not processed twice. */
async function alreadyHandled(e: ComplianceEvent): Promise<boolean> {
  if (!e.eventId) return false;
  const r = await ddb.send(new GetCommand({ TableName: TABLE, Key: { pk: 'SEEN', sk: e.eventId } }));
  return !!r.Item;
}
async function markHandled(e: ComplianceEvent) {
  if (!e.eventId) return;
  await ddb.send(new PutCommand({ TableName: TABLE, Item: { pk: 'SEEN', sk: e.eventId, ttl: Math.floor(Date.now() / 1000) + SEEN_TTL_SECONDS } }));
}

/** The scanner reports in once per pass. This keeps the latest result per region for the dashboard's "last scan" line. */
async function writeHeartbeat(evt: any) {
  const d = evt?.detail ?? {};
  if (!/^[a-z]{2}-[a-z]+-\d$/.test(String(d.awsRegion))) return { ignored: true };
  const num = (v: unknown) => (Number.isFinite(Number(v)) ? Number(v) : 0);
  await ddb.send(new PutCommand({
    TableName: TABLE,
    Item: { pk: 'SCAN', sk: d.awsRegion, at: num(d.at) || Date.now(), buckets: num(d.buckets), groups: num(d.groups), tables: num(d.tables), findings: num(d.findings), ttl: Math.floor(Date.now() / 1000) + 3600 },
  }));
  return { heartbeat: true };
}

const lockKey = (e: ComplianceEvent) => ({ pk: 'INFLIGHT', sk: e.resourceId });
async function acquire(e: ComplianceEvent): Promise<boolean> {
  try {
    await ddb.send(new PutCommand({
      TableName: TABLE,
      Item: { ...lockKey(e), until: Date.now() + LOCK_MS, ttl: Math.floor(Date.now() / 1000) + 600 },
      ConditionExpression: 'attribute_not_exists(pk) OR #u < :now',
      ExpressionAttributeNames: { '#u': 'until' },
      ExpressionAttributeValues: { ':now': Date.now() },
    }));
    return true;
  } catch (err: any) {
    if (err?.name === 'ConditionalCheckFailedException') return false;
    throw err;
  }
}
const release = (e: ComplianceEvent) => ddb.send(new DeleteCommand({ TableName: TABLE, Key: lockKey(e) })).catch(() => undefined);

const tableArnOf = async (ddbc: DynamoDBClient, name: string) => (await ddbc.send(new DescribeTableCommand({ TableName: name }))).Table?.TableArn;

/** Is the live resource tagged exempt right now? Any doubt means "no". */
async function isExemptNow(e: ComplianceEvent): Promise<boolean> {
  try {
    if (e.kind === 's3-public') {
      const tags = await new S3Client({ region: e.region }).send(new GetBucketTaggingCommand({ Bucket: e.resourceId })).then((r) => r.TagSet).catch(() => undefined);
      return isExempt(tags);
    }
    if (e.kind === 'ssh-open' || e.kind === 'ports-open') {
      const r = await new EC2Client({ region: e.region }).send(new DescribeSecurityGroupsCommand({ GroupIds: [e.resourceId] }));
      return isExempt(r.SecurityGroups?.[0]?.Tags);
    }
    if (e.kind === 'dynamodb-pitr') {
      const c = new DynamoDBClient({ region: e.region });
      const arn = await tableArnOf(c, e.resourceId);
      return isExempt((await c.send(new ListTagsOfResourceCommand({ ResourceArn: arn }))).Tags);
    }
  } catch { /* unknown: treat as not exempt */ }
  return false;
}
const exemptMarkKey = (e: ComplianceEvent) => ({ pk: 'EXEMPTMARK', sk: `${e.resourceId}#${e.kind}` });

/** Read the live resource: is it already compliant? Any doubt means "no", so we go on and fix it. */
async function compliantNow(e: ComplianceEvent): Promise<boolean> {
  try {
    if (e.kind === 's3-public') {
      const r = await new S3Client({ region: e.region }).send(new GetPublicAccessBlockCommand({ Bucket: e.resourceId }));
      return publicAccessGaps(r.PublicAccessBlockConfiguration).length === 0;
    }
    if (e.kind === 'ssh-open') {
      const r = await new EC2Client({ region: e.region }).send(new DescribeSecurityGroupsCommand({ GroupIds: [e.resourceId] }));
      return portOffenders((r.SecurityGroups?.[0]?.IpPermissions ?? []) as any, 22).length === 0;
    }
    if (e.kind === 'ports-open') {
      const r = await new EC2Client({ region: e.region }).send(new DescribeSecurityGroupsCommand({ GroupIds: [e.resourceId] }));
      return riskyPortOffenders((r.SecurityGroups?.[0]?.IpPermissions ?? []) as any).offenders.length === 0;
    }
    if (e.kind === 'dynamodb-pitr') {
      const r = await new DynamoDBClient({ region: e.region }).send(new DescribeContinuousBackupsCommand({ TableName: e.resourceId }));
      return r.ContinuousBackupsDescription?.PointInTimeRecoveryDescription?.PointInTimeRecoveryStatus === 'ENABLED';
    }
  } catch { /* unknown: treat as not compliant */ }
  return false;
}

export const handler = async (event: unknown) => {
  if ((event as any)?.['detail-type'] === 'Scanner Heartbeat') return writeHeartbeat(event);
  const e = parseComplianceEvent(event);
  console.log(JSON.stringify({ msg: 'received', eventId: e.eventId, resource: e.resourceId, region: e.region, rule: e.kind, compliance: e.compliance }));
  if (!e.kind || !e.resourceId || !e.region) return { ignored: true };
  if (await alreadyHandled(e)) {
    console.log(JSON.stringify({ msg: 'duplicate event ignored', eventId: e.eventId }));
    return { duplicate: true };
  }

  // A resource we fixed earlier has now been re-evaluated as compliant: record the verified fix.
  if (e.compliance === 'COMPLIANT') {
    const prev = await ddb.send(new GetCommand({ TableName: TABLE, Key: stateKey(e) }));
    if (prev.Item) {
      await audit(e, 'VERIFIED', 'AWS Config re-checked the resource and it is compliant', {
        verifyMs: latencyMs(String(prev.Item.fixedAtIso), Date.now()),
      });
      await ddb.send(new DeleteCommand({ TableName: TABLE, Key: stateKey(e) }));
    }
    await markHandled(e);
    return { verified: !!prev.Item };
  }
  if (e.compliance !== 'NON_COMPLIANT') return { ignored: true };

  if (!(await acquire(e))) {
    console.log(JSON.stringify({ msg: 'already being handled, skipped', resource: e.resourceId }));
    return { inflight: true };
  }
  try { return await handleViolation(e); } finally { await release(e); }
};

async function handleViolation(e: ComplianceEvent) {
  // The scanner reports an exempt resource on every pass, and Config reports it again later.
  // It is recorded once, then ignored for an hour while it stays exempt.
  const mark = await ddb.send(new GetCommand({ TableName: TABLE, Key: exemptMarkKey(e) }));
  if (mark.Item && Number(mark.Item.until) > Date.now() && (await isExemptNow(e))) return { repeat: true };

  // The scanner usually fixes a resource before Config reports it. That late Config alert is stale:
  // we fixed this resource a moment ago and it is compliant now, so it is not recorded a second time.
  if (e.source === 'config') {
    const prev = await ddb.send(new GetCommand({ TableName: TABLE, Key: stateKey(e) }));
    if (prev.Item && (await compliantNow(e))) {
      console.log(JSON.stringify({ msg: 'stale config alert ignored, already fixed', resource: e.resourceId }));
      await markHandled(e);
      return { stale: true };
    }
  }

  await audit(e, 'DETECTED', e.annotation || 'Non-compliant resource detected', {
    detectMs: latencyMs(e.recordedTime, Date.now()),
  });

  try {
    const outcome = await remediate(e);
    if (outcome.skipped) {
      await audit(e, 'SKIPPED', outcome.message);
      if (outcome.exempt) await ddb.send(new PutCommand({ TableName: TABLE, Item: { ...exemptMarkKey(e), until: Date.now() + EXEMPT_MARK_MS, ttl: Math.floor(Date.now() / 1000) + 2 * 3600 } }));
      await markHandled(e);
      return { skipped: true };
    }
    const fixMs = latencyMs(e.recordedTime, Date.now());
    // If this resource came from the demo button, also record the full time from creation to fix.
    const demo = await ddb.send(new GetCommand({ TableName: TABLE, Key: { pk: 'DEMO', sk: e.resourceId } })).catch(() => undefined);
    const demoExtra = demo?.Item ? { demo: true, e2eMs: Date.now() - Number(demo.Item.createdAtMs) } : {};
    await audit(e, 'FIXED', outcome.message, { fixMs, dryRun: DRY_RUN, before: outcome.before, after: outcome.after, ...demoExtra });
    await ddb.send(new PutCommand({
      TableName: TABLE,
      Item: { ...stateKey(e), fixedAtIso: new Date().toISOString(), ttl: Math.floor(Date.now() / 1000) + TTL_SECONDS },
    }));
    await markHandled(e);
    if (RECHECK_KINDS.includes(e.kind!)) await recheck(e);
    return { fixed: true, fixMs };
  } catch (err: any) {
    console.error(JSON.stringify({ msg: 'remediation failed', resource: e.resourceId, error: String(err?.name ?? err), detail: String(err?.message ?? '') }));
    await audit(e, 'FAILED', `${err?.name ?? 'Error'}: ${err?.message ?? 'remediation failed'}`);
    throw err; // lets EventBridge retry, then the dead-letter queue keeps the event
  }
}

/**
 * Kinds without an AWS Config rule are verified by reading the resource again right after the fix.
 * The row says so, so it is never mistaken for Config's independent check.
 */
async function recheck(e: ComplianceEvent) {
  try {
    for (let i = 0; i < 4; i++) {
      if (await compliantNow(e)) {
        const prev = await ddb.send(new GetCommand({ TableName: TABLE, Key: stateKey(e) }));
        await audit(e, 'VERIFIED', 'Read the resource again after the fix and it is compliant', {
          verifyMs: latencyMs(String(prev.Item?.fixedAtIso ?? new Date().toISOString()), Date.now()),
          source: 'recheck',
        });
        await ddb.send(new DeleteCommand({ TableName: TABLE, Key: stateKey(e) }));
        return;
      }
      await new Promise((r) => setTimeout(r, 1500));
    }
    console.warn(JSON.stringify({ msg: 'recheck did not confirm', resource: e.resourceId }));
  } catch (err: any) {
    console.warn(JSON.stringify({ msg: 'recheck failed', resource: e.resourceId, error: String(err?.name ?? err) }));
  }
}

interface Outcome { skipped?: boolean; exempt?: boolean; message: string; before?: string; after?: string }

async function remediate(e: ComplianceEvent): Promise<Outcome> {
  switch (e.kind) {
    case 's3-public': {
      const s3 = new S3Client({ region: e.region });
      const tags = await s3.send(new GetBucketTaggingCommand({ Bucket: e.resourceId })).then((r) => r.TagSet).catch(() => undefined);
      if (isExempt(tags)) return { skipped: true, exempt: true, message: 'Bucket has the cloudwatch-exempt tag, left unchanged' };
      const before = await s3.send(new GetPublicAccessBlockCommand({ Bucket: e.resourceId }))
        .then((r) => {
          const c = r.PublicAccessBlockConfiguration ?? {};
          const off = publicAccessGaps(c);
          return off.length ? `Block Public Access off: ${off.join(', ')}` : 'Block Public Access on';
        })
        .catch(() => 'Block Public Access not configured');
      const after = 'Block Public Access: all 4 settings on';
      if (DRY_RUN) return { message: `DRY RUN: would fix public access on ${e.resourceId}`, before, after };
      await s3.send(new PutPublicAccessBlockCommand({
        Bucket: e.resourceId,
        PublicAccessBlockConfiguration: { BlockPublicAcls: true, IgnorePublicAcls: true, BlockPublicPolicy: true, RestrictPublicBuckets: true },
      }));
      return { message: 'Turned on all four S3 Block Public Access settings', before, after };
    }
    case 'ssh-open': {
      const port = 22;
      const label = 'SSH';
      const ec2 = new EC2Client({ region: e.region });
      const res = await ec2.send(new DescribeSecurityGroupsCommand({ GroupIds: [e.resourceId] }));
      const sg = res.SecurityGroups?.[0];
      if (!sg) return { skipped: true, message: 'Security group no longer exists' };
      if (isExempt(sg.Tags)) return { skipped: true, exempt: true, message: 'Security group has the cloudwatch-exempt tag, left unchanged' };
      const offenders = portOffenders((sg.IpPermissions ?? []) as any, port);
      if (offenders.length === 0) return { skipped: true, message: `No world-open ${label} rule found, nothing to revoke` };
      const before = describeOffenders(offenders);
      const after = 'Rule revoked';
      if (DRY_RUN) return { message: `DRY RUN: would revoke ${offenders.length} rule(s) on ${e.resourceId}`, before, after };
      await ec2.send(new RevokeSecurityGroupIngressCommand({ GroupId: e.resourceId, IpPermissions: offenders as any }));
      return { message: `Revoked ${offenders.length} rule(s) that allowed ${label} from anywhere`, before, after };
    }
    case 'ports-open': {
      const ec2 = new EC2Client({ region: e.region });
      const res = await ec2.send(new DescribeSecurityGroupsCommand({ GroupIds: [e.resourceId] }));
      const sg = res.SecurityGroups?.[0];
      if (!sg) return { skipped: true, message: 'Security group no longer exists' };
      if (isExempt(sg.Tags)) return { skipped: true, exempt: true, message: 'Security group has the cloudwatch-exempt tag, left unchanged' };
      const { offenders, ports } = riskyPortOffenders((sg.IpPermissions ?? []) as any);
      if (offenders.length === 0) return { skipped: true, message: 'No world-open remote-access or database rule found, nothing to revoke' };
      const before = describeOffenders(offenders);
      const after = 'Rule revoked';
      if (DRY_RUN) return { message: `DRY RUN: would revoke ${offenders.length} rule(s) on ${e.resourceId}`, before, after };
      await ec2.send(new RevokeSecurityGroupIngressCommand({ GroupId: e.resourceId, IpPermissions: offenders as any }));
      return { message: `Revoked ${offenders.length} rule(s) that exposed ${ports.join(', ')} to the internet`, before, after };
    }
    case 'dynamodb-pitr': {
      const c = new DynamoDBClient({ region: e.region });
      const arn = await tableArnOf(c, e.resourceId).catch(() => undefined);
      if (!arn) return { skipped: true, message: 'Table no longer exists' };
      const tags = (await c.send(new ListTagsOfResourceCommand({ ResourceArn: arn }))).Tags;
      if (isExempt(tags)) return { skipped: true, exempt: true, message: 'Table has the cloudwatch-exempt tag, left unchanged' };
      const status = (await c.send(new DescribeContinuousBackupsCommand({ TableName: e.resourceId }))).ContinuousBackupsDescription?.PointInTimeRecoveryDescription?.PointInTimeRecoveryStatus;
      if (status === 'ENABLED') return { skipped: true, message: 'Point-in-time recovery is already on, nothing to change' };
      const before = 'Point-in-time recovery is off';
      const after = 'Point-in-time recovery is on';
      if (DRY_RUN) return { message: `DRY RUN: would turn on point-in-time recovery for ${e.resourceId}`, before, after };
      await c.send(new UpdateContinuousBackupsCommand({ TableName: e.resourceId, PointInTimeRecoverySpecification: { PointInTimeRecoveryEnabled: true } }));
      return { message: 'Turned on point-in-time recovery, so the table can be rolled back', before, after };
    }
    default:
      return { skipped: true, message: 'No remediation defined for this rule' };
  }
}
