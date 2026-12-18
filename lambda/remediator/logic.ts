// Pure logic for the remediator, kept free of AWS calls so it can be unit tested.

export type RuleKind = 's3-public' | 'ssh-open' | 'ports-open' | 'dynamodb-pitr';
export const RULE_KINDS: RuleKind[] = ['s3-public', 'ssh-open', 'ports-open', 'dynamodb-pitr'];
/** Kinds that have no AWS Config rule, so the remediator re-reads the resource itself to verify the fix. */
export const RECHECK_KINDS: RuleKind[] = ['ports-open', 'dynamodb-pitr'];

export interface ComplianceEvent {
  eventId: string;
  region: string;
  resourceType: string;
  resourceId: string;
  ruleName: string;
  kind: RuleKind | null;
  compliance: string; // NON_COMPLIANT | COMPLIANT | ...
  annotation: string;
  recordedTime: string; // when Config recorded the result (ISO)
  source: 'config' | 'scanner'; // who spotted it
}

export const SCANNER_SOURCE = 'cloudwatch.scanner';

/** Map the managed rule's logical id (part of its generated name) to what we do about it. */
export function kindFromRuleName(ruleName: string): RuleKind | null {
  if (ruleName.includes('S3NoPublic')) return 's3-public';
  if (ruleName.includes('SshClosed')) return 'ssh-open';
  return null;
}

/** Read what we need from an EventBridge "Config Rules Compliance Change" event. */
export function parseComplianceEvent(evt: any): ComplianceEvent {
  const d = evt?.detail ?? {};
  // The one-minute scanner sends its own, simpler event (see lambda/scanner).
  if (evt?.source === SCANNER_SOURCE) {
    return {
      eventId: evt?.id ?? '',
      region: d.awsRegion ?? evt?.region,
      resourceType: d.resourceType ?? '',
      resourceId: d.resourceId ?? '',
      ruleName: 'scanner',
      kind: RULE_KINDS.includes(d.kind) ? d.kind : null,
      compliance: 'NON_COMPLIANT',
      annotation: d.annotation ?? '',
      recordedTime: evt?.time ?? new Date().toISOString(),
      source: 'scanner',
    };
  }
  const result = d.newEvaluationResult ?? {};
  return {
    eventId: evt?.id ?? '',
    region: d.awsRegion ?? evt?.region,
    resourceType: d.resourceType ?? '',
    resourceId: d.resourceId ?? '',
    ruleName: d.configRuleName ?? '',
    kind: kindFromRuleName(d.configRuleName ?? ''),
    compliance: result.complianceType ?? '',
    annotation: result.annotation ?? '',
    recordedTime: result.resultRecordedTime ?? evt?.time ?? new Date().toISOString(),
    source: 'config',
  };
}

export interface IpPermission {
  IpProtocol?: string;
  FromPort?: number;
  ToPort?: number;
  IpRanges?: { CidrIp?: string; Description?: string }[];
  Ipv6Ranges?: { CidrIpv6?: string; Description?: string }[];
  UserIdGroupPairs?: unknown[];
  PrefixListIds?: unknown[];
}

/**
 * From a security group's ingress rules, return ONLY the pieces that expose the given TCP port
 * to the whole internet, shaped so they can be passed to RevokeSecurityGroupIngress.
 * Rules that merely include other ports or other sources are left alone.
 */
export function portOffenders(perms: IpPermission[], port: number): IpPermission[] {
  const out: IpPermission[] = [];
  for (const p of perms) {
    const allProtocols = p.IpProtocol === '-1';
    const tcp = p.IpProtocol === 'tcp';
    if (!allProtocols && !tcp) continue;
    const covers = allProtocols || (p.FromPort !== undefined && p.ToPort !== undefined && p.FromPort <= port && port <= p.ToPort);
    if (!covers) continue;
    const v4 = (p.IpRanges ?? []).filter((r) => r.CidrIp === '0.0.0.0/0');
    const v6 = (p.Ipv6Ranges ?? []).filter((r) => r.CidrIpv6 === '::/0');
    if (v4.length === 0 && v6.length === 0) continue;
    const item: IpPermission = { IpProtocol: p.IpProtocol };
    if (!allProtocols) {
      item.FromPort = p.FromPort;
      item.ToPort = p.ToPort;
    }
    if (v4.length) item.IpRanges = v4.map((r) => ({ CidrIp: r.CidrIp }));
    if (v6.length) item.Ipv6Ranges = v6.map((r) => ({ CidrIpv6: r.CidrIpv6 }));
    out.push(item);
  }
  return out;
}

export const sshOffenders = (perms: IpPermission[]) => portOffenders(perms, 22);

/** Remote-access and database ports that must never face the whole internet (SSH has its own check). */
export const RISKY_PORTS: { port: number; label: string }[] = [
  { port: 3389, label: 'RDP' },
  { port: 3306, label: 'MySQL' },
  { port: 5432, label: 'PostgreSQL' },
  { port: 1433, label: 'SQL Server' },
  { port: 27017, label: 'MongoDB' },
  { port: 6379, label: 'Redis' },
];

/** World-open rule pieces that expose any risky port, each piece once, plus the ports they expose. */
export function riskyPortOffenders(perms: IpPermission[]): { offenders: IpPermission[]; ports: string[] } {
  const unique = new Map<string, IpPermission>();
  const ports: string[] = [];
  for (const { port, label } of RISKY_PORTS) {
    const hit = portOffenders(perms, port);
    if (hit.length) ports.push(`${label} ${port}`);
    for (const h of hit) unique.set(JSON.stringify(h), h);
  }
  return { offenders: [...unique.values()], ports };
}

/** Short human text for the audit log, e.g. "tcp 22 from 0.0.0.0/0". */
export function describeOffenders(offenders: IpPermission[]): string {
  return offenders
    .map((o) => {
      const proto = o.IpProtocol === '-1' ? 'all traffic' : `${o.IpProtocol} ${o.FromPort === o.ToPort ? o.FromPort : `${o.FromPort}-${o.ToPort}`}`;
      const from = [...(o.IpRanges ?? []).map((r) => r.CidrIp), ...(o.Ipv6Ranges ?? []).map((r) => r.CidrIpv6)].join(', ');
      return `${proto} from ${from}`;
    })
    .join('; ');
}

/** Resources carrying this tag are skipped, so the engine never touches what an owner has exempted. */
export const EXEMPT_TAG = 'cloudwatch-exempt';
export function isExempt(tags: { Key?: string; Value?: string }[] | undefined): boolean {
  return (tags ?? []).some((t) => t.Key === EXEMPT_TAG && String(t.Value).toLowerCase() === 'true');
}

export function latencyMs(fromIso: string, toMs: number): number {
  const from = Date.parse(fromIso);
  return Number.isFinite(from) ? Math.max(0, toMs - from) : 0;
}

export interface PublicAccessBlock {
  BlockPublicAcls?: boolean;
  IgnorePublicAcls?: boolean;
  BlockPublicPolicy?: boolean;
  RestrictPublicBuckets?: boolean;
}
/** Which of the four S3 Block Public Access settings are off. A missing configuration counts as all off. */
export function publicAccessGaps(c: PublicAccessBlock | undefined): string[] {
  return ['BlockPublicAcls', 'IgnorePublicAcls', 'BlockPublicPolicy', 'RestrictPublicBuckets'].filter((k) => !(c as any)?.[k]);
}
