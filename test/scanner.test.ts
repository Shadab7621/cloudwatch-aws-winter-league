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
