// Pure logic for the scanner, kept free of AWS calls so it can be unit tested.
import { portOffenders, riskyPortOffenders, describeOffenders, publicAccessGaps, SCANNER_SOURCE, type IpPermission, type PublicAccessBlock } from '../remediator/logic';

export interface Finding {
  kind: 's3-public' | 'ssh-open' | 'ports-open' | 'dynamodb-pitr';
  resourceType: string;
  resourceId: string;
  annotation: string;
}

/**
 * A bucket is a finding when any Block Public Access setting is off (or none is configured).
 * Exempt tags are not checked here: the remediator decides, so "left alone" is recorded in the audit trail.
 */
export function bucketFinding(name: string, pab: PublicAccessBlock | undefined): Finding | null {
  const gaps = publicAccessGaps(pab);
  if (gaps.length === 0) return null;
  return {
    kind: 's3-public',
    resourceType: 'AWS::S3::Bucket',
    resourceId: name,
    annotation: pab ? `Block Public Access off: ${gaps.join(', ')}` : 'Block Public Access not configured',
  };
}

/**
 * One finding per security group. SSH comes first; if it is already closed, remote-access and database ports are checked.
 * A group with both is reported twice over two passes, never twice at once, so two fixes cannot collide.
 */
export function sgFinding(sg: { GroupId?: string; IpPermissions?: IpPermission[] }): Finding | null {
  if (!sg.GroupId) return null;
  const perms = sg.IpPermissions ?? [];
  const ssh = portOffenders(perms, 22);
  if (ssh.length > 0) {
    return { kind: 'ssh-open', resourceType: 'AWS::EC2::SecurityGroup', resourceId: sg.GroupId, annotation: `Open to the internet: ${describeOffenders(ssh)}` };
  }
  const risky = riskyPortOffenders(perms);
  if (risky.offenders.length > 0) {
    return { kind: 'ports-open', resourceType: 'AWS::EC2::SecurityGroup', resourceId: sg.GroupId, annotation: `${risky.ports.join(', ')} open to the internet` };
  }
  return null;
}

/** A DynamoDB table is a finding when point-in-time recovery is off. Unknown or transitional states are not findings. */
export function tableFinding(name: string, pitrStatus: string | undefined): Finding | null {
  if (pitrStatus !== 'DISABLED') return null;
  return { kind: 'dynamodb-pitr', resourceType: 'AWS::DynamoDB::Table', resourceId: name, annotation: 'Point-in-time recovery is off' };
}

/** One EventBridge PutEvents entry for the hub bus. */
export function toEntry(f: Finding, region: string, busArn: string) {
  return {
    EventBusName: busArn,
    Source: SCANNER_SOURCE,
    DetailType: 'Scanner Finding',
    Detail: JSON.stringify({ awsRegion: region, ...f }),
  };
}

/** "I am alive and this is what I looked at", sent once per pass. */
export function heartbeatEntry(region: string, busArn: string, seen: { buckets: number; groups: number; tables: number; findings: number }, at: number) {
  return {
    EventBusName: busArn,
    Source: SCANNER_SOURCE,
    DetailType: 'Scanner Heartbeat',
    Detail: JSON.stringify({ awsRegion: region, at, ...seen }),
  };
}

export function chunk<T>(items: T[], size: number): T[][] {
  const out: T[][] = [];
  for (let i = 0; i < items.length; i += size) out.push(items.slice(i, i + size));
  return out;
}

/** Milliseconds to wait so that pass number `index` starts at start + index * every. Never negative. */
export function waitUntilPass(startMs: number, index: number, everyMs: number, nowMs: number): number {
  return Math.max(0, startMs + index * everyMs - nowMs);
}
