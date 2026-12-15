// Pure logic for the remediator, kept free of AWS calls so it can be unit tested.

export type RuleKind = 's3-public' | 'ssh-open' | 's3-encryption';

export interface ComplianceEvent {
  region: string;
  resourceType: string;
  resourceId: string;
  ruleName: string;
  kind: RuleKind | null;
  compliance: string; // NON_COMPLIANT | COMPLIANT | ...
  annotation: string;
  recordedTime: string; // when Config recorded the result (ISO)
}

/** Map the managed rule's logical id (part of its generated name) to what we do about it. */
export function kindFromRuleName(ruleName: string): RuleKind | null {
  if (ruleName.includes('S3NoPublic')) return 's3-public';
  if (ruleName.includes('SshClosed')) return 'ssh-open';
  if (ruleName.includes('S3Encrypted')) return 's3-encryption';
  return null;
}

/** Read what we need from an EventBridge "Config Rules Compliance Change" event. */
export function parseComplianceEvent(evt: any): ComplianceEvent {
  const d = evt?.detail ?? {};
  const result = d.newEvaluationResult ?? {};
  return {
    region: d.awsRegion ?? evt?.region,
    resourceType: d.resourceType ?? '',
    resourceId: d.resourceId ?? '',
    ruleName: d.configRuleName ?? '',
    kind: kindFromRuleName(d.configRuleName ?? ''),
    compliance: result.complianceType ?? '',
    annotation: result.annotation ?? '',
    recordedTime: result.resultRecordedTime ?? evt?.time ?? new Date().toISOString(),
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
 * From a security group's ingress rules, return ONLY the pieces that expose SSH (port 22)
 * to the whole internet, shaped so they can be passed to RevokeSecurityGroupIngress.
 * Rules that merely include other ports or other sources are left alone.
 */
export function sshOffenders(perms: IpPermission[]): IpPermission[] {
  const out: IpPermission[] = [];
  for (const p of perms) {
    const allProtocols = p.IpProtocol === '-1';
    const tcp = p.IpProtocol === 'tcp';
    if (!allProtocols && !tcp) continue;
    const coversSsh = allProtocols || (p.FromPort !== undefined && p.ToPort !== undefined && p.FromPort <= 22 && 22 <= p.ToPort);
    if (!coversSsh) continue;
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

/** Resources carrying this tag are skipped, so the engine never touches what an owner has exempted. */
export const EXEMPT_TAG = 'cloudwatch-exempt';
export function isExempt(tags: { Key?: string; Value?: string }[] | undefined): boolean {
  return (tags ?? []).some((t) => t.Key === EXEMPT_TAG && String(t.Value).toLowerCase() === 'true');
}

export function latencyMs(fromIso: string, toMs: number): number {
  const from = Date.parse(fromIso);
  return Number.isFinite(from) ? Math.max(0, toMs - from) : 0;
}
