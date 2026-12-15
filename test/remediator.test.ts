import { sshOffenders, kindFromRuleName, parseComplianceEvent, isExempt } from '../lambda/remediator/logic';

describe('sshOffenders', () => {
  it('returns only the world-open SSH piece and leaves other sources alone', () => {
    const out = sshOffenders([
      { IpProtocol: 'tcp', FromPort: 22, ToPort: 22, IpRanges: [{ CidrIp: '0.0.0.0/0' }, { CidrIp: '10.0.0.0/8' }] },
    ]);
    expect(out).toEqual([{ IpProtocol: 'tcp', FromPort: 22, ToPort: 22, IpRanges: [{ CidrIp: '0.0.0.0/0' }] }]);
  });
  it('catches a port range that includes 22 and all-protocol rules, plus IPv6', () => {
    const out = sshOffenders([
      { IpProtocol: 'tcp', FromPort: 0, ToPort: 65535, IpRanges: [{ CidrIp: '0.0.0.0/0' }] },
      { IpProtocol: '-1', Ipv6Ranges: [{ CidrIpv6: '::/0' }] },
    ]);
    expect(out).toHaveLength(2);
    expect(out[1]).toEqual({ IpProtocol: '-1', Ipv6Ranges: [{ CidrIpv6: '::/0' }] });
  });
  it('ignores other ports, private sources and non-tcp protocols', () => {
    expect(sshOffenders([
      { IpProtocol: 'tcp', FromPort: 443, ToPort: 443, IpRanges: [{ CidrIp: '0.0.0.0/0' }] },
      { IpProtocol: 'tcp', FromPort: 22, ToPort: 22, IpRanges: [{ CidrIp: '10.0.0.0/8' }] },
      { IpProtocol: 'udp', FromPort: 22, ToPort: 22, IpRanges: [{ CidrIp: '0.0.0.0/0' }] },
    ])).toEqual([]);
  });
});

describe('event parsing', () => {
  it('maps rule names and reads the Config event', () => {
    expect(kindFromRuleName('CloudWatchSpoke-us-east-1-S3NoPublic2D818034-ESkCjylI0daT')).toBe('s3-public');
    expect(kindFromRuleName('x-SshClosed905C2662-y')).toBe('ssh-open');
    expect(kindFromRuleName('x-S3Encrypted5750EE8A-y')).toBe('s3-encryption');
    expect(kindFromRuleName('something-else')).toBeNull();
    const e = parseComplianceEvent({
      region: 'us-east-1',
      detail: {
        awsRegion: 'us-east-1', resourceType: 'AWS::S3::Bucket', resourceId: 'b1', configRuleName: 'a-S3NoPublic1-b',
        newEvaluationResult: { complianceType: 'NON_COMPLIANT', annotation: 'missing', resultRecordedTime: '2026-12-15T10:58:01.554Z' },
      },
    });
    expect(e).toMatchObject({ kind: 's3-public', compliance: 'NON_COMPLIANT', resourceId: 'b1', region: 'us-east-1' });
  });
  it('honours the exempt tag', () => {
    expect(isExempt([{ Key: 'cloudwatch-exempt', Value: 'true' }])).toBe(true);
    expect(isExempt([{ Key: 'cloudwatch-exempt', Value: 'false' }])).toBe(false);
    expect(isExempt(undefined)).toBe(false);
  });
});
