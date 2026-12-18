import { bucketFinding, sgFinding, toEntry, chunk } from '../lambda/scanner/logic';
import { parseComplianceEvent, publicAccessGaps } from '../lambda/remediator/logic';

const ALL_ON = { BlockPublicAcls: true, IgnorePublicAcls: true, BlockPublicPolicy: true, RestrictPublicBuckets: true };

describe('bucket findings', () => {
  it('flags a bucket with no Block Public Access configuration', () => {
    expect(bucketFinding('b1', undefined)).toMatchObject({ kind: 's3-public', resourceId: 'b1', annotation: 'Block Public Access not configured' });
  });
  it('flags a bucket with any setting off and names the settings', () => {
    const f = bucketFinding('b2', { ...ALL_ON, BlockPublicPolicy: false });
    expect(f?.annotation).toBe('Block Public Access off: BlockPublicPolicy');
  });
  it('leaves a fully protected bucket alone', () => {
    expect(bucketFinding('b3', ALL_ON)).toBeNull();
  });
});

describe('security group findings', () => {
  const open22 = { IpProtocol: 'tcp', FromPort: 22, ToPort: 22, IpRanges: [{ CidrIp: '0.0.0.0/0' }] };
  it('flags world-open SSH', () => {
    expect(sgFinding({ GroupId: 'sg-1', IpPermissions: [open22] })).toMatchObject({ kind: 'ssh-open', resourceId: 'sg-1' });
  });
  it('ignores a private SSH rule and other ports', () => {
    expect(sgFinding({ GroupId: 'sg-2', IpPermissions: [{ ...open22, IpRanges: [{ CidrIp: '10.0.0.0/8' }] }] })).toBeNull();
    expect(sgFinding({ GroupId: 'sg-3', IpPermissions: [{ ...open22, FromPort: 443, ToPort: 443 }] })).toBeNull();
  });
});

describe('scanner event round trip', () => {
  it('the remediator reads what the scanner sends', () => {
    const f = bucketFinding('b5', undefined)!;
    const entry = toEntry(f, 'eu-west-1', 'arn:aws:events:ap-south-1:1:event-bus/x');
    const parsed = parseComplianceEvent({ id: 'e1', source: entry.Source, time: '2026-12-15T10:00:00Z', detail: JSON.parse(entry.Detail) });
    expect(parsed).toMatchObject({ source: 'scanner', kind: 's3-public', resourceId: 'b5', region: 'eu-west-1', compliance: 'NON_COMPLIANT', recordedTime: '2026-12-15T10:00:00Z' });
  });
  it('a Config event is still read as before', () => {
    const parsed = parseComplianceEvent({ id: 'e2', detail: { awsRegion: 'us-east-1', resourceId: 'sg-9', configRuleName: 'X-SshClosed-1', newEvaluationResult: { complianceType: 'NON_COMPLIANT' } } });
    expect(parsed).toMatchObject({ source: 'config', kind: 'ssh-open' });
  });
  it('an unknown scanner kind is ignored by the remediator', () => {
    expect(parseComplianceEvent({ source: 'cloudwatch.scanner', detail: { kind: 'nope', resourceId: 'x' } }).kind).toBeNull();
  });
});

describe('helpers', () => {
  it('splits into batches of ten for PutEvents', () => {
    expect(chunk([1, 2, 3, 4, 5], 2)).toEqual([[1, 2], [3, 4], [5]]);
    expect(publicAccessGaps(ALL_ON)).toEqual([]);
  });
});

import { tableFinding, heartbeatEntry, waitUntilPass } from '../lambda/scanner/logic';
import { riskyPortOffenders, RECHECK_KINDS } from '../lambda/remediator/logic';
import { scanSummary, DEMO_TYPES, validateDemoRequest } from '../lambda/api/logic';

describe('risky ports and tables', () => {
  const rdp = { IpProtocol: 'tcp', FromPort: 3389, ToPort: 3389, IpRanges: [{ CidrIp: '0.0.0.0/0' }] };
  const ssh = { IpProtocol: 'tcp', FromPort: 22, ToPort: 22, IpRanges: [{ CidrIp: '0.0.0.0/0' }] };
  it('reports open RDP as a ports-open finding naming the port', () => {
    const f = sgFinding({ GroupId: 'sg-r', IpPermissions: [rdp] });
    expect(f).toMatchObject({ kind: 'ports-open', resourceId: 'sg-r' });
    expect(f?.annotation).toContain('RDP 3389');
  });
  it('reports SSH first when a group has both, so two fixes never run at once', () => {
    expect(sgFinding({ GroupId: 'sg-b', IpPermissions: [rdp, ssh] })?.kind).toBe('ssh-open');
  });
  it('ignores a private database port and HTTPS', () => {
    expect(sgFinding({ GroupId: 'sg-ok', IpPermissions: [{ ...rdp, IpRanges: [{ CidrIp: '10.0.0.0/8' }] }, { ...rdp, FromPort: 443, ToPort: 443 }] })).toBeNull();
  });
  it('lists each exposed rule once even when a wide rule covers many ports', () => {
    const wide = { IpProtocol: 'tcp', FromPort: 0, ToPort: 65535, IpRanges: [{ CidrIp: '0.0.0.0/0' }] };
    const r = riskyPortOffenders([wide]);
    expect(r.offenders).toHaveLength(1);
    expect(r.ports.length).toBeGreaterThan(3);
  });
  it('flags a table only when point-in-time recovery is DISABLED', () => {
    expect(tableFinding('t1', 'DISABLED')).toMatchObject({ kind: 'dynamodb-pitr', resourceId: 't1' });
    for (const s of ['ENABLED', 'ENABLING', undefined]) expect(tableFinding('t2', s)).toBeNull();
  });
  it('checks ports and tables by re-reading them, since Config has no rule for these', () => {
    expect(RECHECK_KINDS).toEqual(['ports-open', 'dynamodb-pitr']);
  });
});

describe('scan passes and heartbeat', () => {
  it('schedules passes 15 seconds apart and never waits a negative time', () => {
    expect(waitUntilPass(1000, 0, 15000, 1000)).toBe(0);
    expect(waitUntilPass(1000, 2, 15000, 5000)).toBe(26000);
    expect(waitUntilPass(1000, 1, 15000, 99999)).toBe(0);
  });
  it('builds a heartbeat the remediator can store', () => {
    const e = heartbeatEntry('eu-west-1', 'arn:bus', { buckets: 4, groups: 3, tables: 1, findings: 0 }, 123);
    expect(e.DetailType).toBe('Scanner Heartbeat');
    expect(JSON.parse(e.Detail)).toEqual({ awsRegion: 'eu-west-1', at: 123, buckets: 4, groups: 3, tables: 1, findings: 0 });
  });
  it('summarises heartbeats from the oldest region and adds the counts', () => {
    const s = scanSummary([{ at: 9000, buckets: 4, groups: 2, tables: 0, findings: 0 }, { at: 4000, buckets: 3, groups: 5, tables: 1, findings: 1 }], 10000);
    expect(s).toEqual({ ageMs: 6000, regions: 2, buckets: 7, groups: 7, tables: 1, findings: 1 });
    expect(scanSummary([], 1)).toBeNull();
    expect(scanSummary([{ at: 'x' }], 1)).toBeNull();
  });
});

describe('demo request types', () => {
  it('accepts the four checks and rejects others', () => {
    for (const t of DEMO_TYPES) expect(validateDemoRequest({ type: t, region: 'us-east-1' }, ['us-east-1']).ok).toBe(true);
    expect(DEMO_TYPES).toHaveLength(4);
    expect(validateDemoRequest({ type: 'nope', region: 'us-east-1' }, ['us-east-1']).ok).toBe(false);
  });
});
