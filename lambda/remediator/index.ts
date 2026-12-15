import { DynamoDBClient } from '@aws-sdk/client-dynamodb';
import { DynamoDBDocumentClient, PutCommand, GetCommand, DeleteCommand } from '@aws-sdk/lib-dynamodb';
import { S3Client, PutPublicAccessBlockCommand, PutBucketEncryptionCommand, GetBucketTaggingCommand } from '@aws-sdk/client-s3';
import { EC2Client, DescribeSecurityGroupsCommand, RevokeSecurityGroupIngressCommand } from '@aws-sdk/client-ec2';
import { randomUUID } from 'node:crypto';
import { parseComplianceEvent, sshOffenders, isExempt, latencyMs, type ComplianceEvent } from './logic';

const ddb = DynamoDBDocumentClient.from(new DynamoDBClient({}));
const TABLE = process.env.TABLE_NAME!;
const DRY_RUN = process.env.DRY_RUN === 'true';
const TTL_SECONDS = 14 * 24 * 3600;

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
      annotation: e.annotation,
      recordedTime: e.recordedTime,
      ttl: Math.floor(now / 1000) + TTL_SECONDS,
      ...extra,
    },
  }));
}

const stateKey = (e: ComplianceEvent) => ({ pk: 'STATE', sk: `${e.resourceId}#${e.kind}` });

export const handler = async (event: unknown) => {
  const e = parseComplianceEvent(event);
  console.log(JSON.stringify({ msg: 'received', resource: e.resourceId, region: e.region, rule: e.kind, compliance: e.compliance }));
  if (!e.kind || !e.resourceId || !e.region) return { ignored: true };

  // A resource we fixed earlier has now been re-evaluated as compliant: record the verified fix.
  if (e.compliance === 'COMPLIANT') {
    const prev = await ddb.send(new GetCommand({ TableName: TABLE, Key: stateKey(e) }));
    if (prev.Item) {
      await audit(e, 'VERIFIED', 'AWS Config re-checked the resource and it is compliant', {
        verifyMs: latencyMs(String(prev.Item.fixedAtIso), Date.now()),
      });
      await ddb.send(new DeleteCommand({ TableName: TABLE, Key: stateKey(e) }));
    }
    return { verified: !!prev.Item };
  }
  if (e.compliance !== 'NON_COMPLIANT') return { ignored: true };

  await audit(e, 'DETECTED', e.annotation || 'Non-compliant resource detected', {
    detectMs: latencyMs(e.recordedTime, Date.now()),
  });

  try {
    const outcome = await remediate(e);
    if (outcome.skipped) {
      await audit(e, 'SKIPPED', outcome.message);
      return { skipped: true };
    }
    const fixMs = latencyMs(e.recordedTime, Date.now());
    // If this resource came from the demo button, also record the full time from creation to fix.
    const demo = await ddb.send(new GetCommand({ TableName: TABLE, Key: { pk: 'DEMO', sk: e.resourceId } })).catch(() => undefined);
    const demoExtra = demo?.Item ? { demo: true, e2eMs: Date.now() - Number(demo.Item.createdAtMs) } : {};
    await audit(e, 'FIXED', outcome.message, { fixMs, dryRun: DRY_RUN, ...demoExtra });
    await ddb.send(new PutCommand({
      TableName: TABLE,
      Item: { ...stateKey(e), fixedAtIso: new Date().toISOString(), ttl: Math.floor(Date.now() / 1000) + TTL_SECONDS },
    }));
    return { fixed: true, fixMs };
  } catch (err: any) {
    console.error(JSON.stringify({ msg: 'remediation failed', resource: e.resourceId, error: String(err?.name ?? err), detail: String(err?.message ?? '') }));
    await audit(e, 'FAILED', `${err?.name ?? 'Error'}: ${err?.message ?? 'remediation failed'}`);
    throw err; // lets EventBridge retry, then the dead-letter queue keeps the event
  }
};

async function remediate(e: ComplianceEvent): Promise<{ skipped?: boolean; message: string }> {
  switch (e.kind) {
    case 's3-public':
    case 's3-encryption': {
      const s3 = new S3Client({ region: e.region });
      const tags = await s3.send(new GetBucketTaggingCommand({ Bucket: e.resourceId })).then((r) => r.TagSet).catch(() => undefined);
      if (isExempt(tags)) return { skipped: true, message: 'Bucket has the cloudwatch-exempt tag, left unchanged' };
      if (DRY_RUN) return { message: `DRY RUN: would fix ${e.kind} on ${e.resourceId}` };
      if (e.kind === 's3-public') {
        await s3.send(new PutPublicAccessBlockCommand({
          Bucket: e.resourceId,
          PublicAccessBlockConfiguration: { BlockPublicAcls: true, IgnorePublicAcls: true, BlockPublicPolicy: true, RestrictPublicBuckets: true },
        }));
        return { message: 'Turned on all four S3 Block Public Access settings' };
      }
      await s3.send(new PutBucketEncryptionCommand({
        Bucket: e.resourceId,
        ServerSideEncryptionConfiguration: { Rules: [{ ApplyServerSideEncryptionByDefault: { SSEAlgorithm: 'AES256' } }] },
      }));
      return { message: 'Turned on default AES-256 encryption' };
    }
    case 'ssh-open': {
      const ec2 = new EC2Client({ region: e.region });
      const res = await ec2.send(new DescribeSecurityGroupsCommand({ GroupIds: [e.resourceId] }));
      const sg = res.SecurityGroups?.[0];
      if (!sg) return { skipped: true, message: 'Security group no longer exists' };
      if (isExempt(sg.Tags)) return { skipped: true, message: 'Security group has the cloudwatch-exempt tag, left unchanged' };
      const offenders = sshOffenders((sg.IpPermissions ?? []) as any);
      if (offenders.length === 0) return { skipped: true, message: 'No world-open SSH rule found, nothing to revoke' };
      if (DRY_RUN) return { message: `DRY RUN: would revoke ${offenders.length} rule(s) on ${e.resourceId}` };
      await ec2.send(new RevokeSecurityGroupIngressCommand({ GroupId: e.resourceId, IpPermissions: offenders as any }));
      return { message: `Revoked ${offenders.length} rule(s) that allowed SSH from anywhere` };
    }
    default:
      return { skipped: true, message: 'No remediation defined for this rule' };
  }
}
