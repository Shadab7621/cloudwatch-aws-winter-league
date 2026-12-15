// Pure logic for the one-minute scanner, kept free of AWS calls so it can be unit tested.
import { portOffenders, describeOffenders, publicAccessGaps, SCANNER_SOURCE, type IpPermission, type PublicAccessBlock } from '../remediator/logic';

export interface Finding {
  kind: 's3-public' | 'ssh-open';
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

/** A security group is a finding when it lets the whole internet reach SSH (port 22). */
export function sgFinding(sg: { GroupId?: string; IpPermissions?: IpPermission[] }): Finding | null {
  if (!sg.GroupId) return null;
  const bad = portOffenders(sg.IpPermissions ?? [], 22);
  if (bad.length === 0) return null;
  return { kind: 'ssh-open', resourceType: 'AWS::EC2::SecurityGroup', resourceId: sg.GroupId, annotation: `Open to the internet: ${describeOffenders(bad)}` };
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

export function chunk<T>(items: T[], size: number): T[][] {
  const out: T[][] = [];
  for (let i = 0; i < items.length; i += size) out.push(items.slice(i, i + size));
  return out;
}
