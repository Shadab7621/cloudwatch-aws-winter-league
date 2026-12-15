import { computeStats, percentile, validateDemoRequest, demoBucketName, isDemoBucket, visitorIp, utcDay, publicEvent, mineRows } from '../lambda/api/logic';

describe('stats', () => {
  it('counts statuses and computes medians', () => {
    const s = computeStats([
      { sk: '1', status: 'DETECTED', region: 'us-east-1', rule: 's3-public' },
      { sk: '2', status: 'FIXED', region: 'us-east-1', rule: 's3-public', fixMs: 4000, e2eMs: 150000 },
      { sk: '3', status: 'FIXED', region: 'eu-west-1', rule: 'ssh-open', fixMs: 2000, e2eMs: 170000 },
      { sk: '4', status: 'FAILED', region: 'eu-west-1', rule: 'ssh-open' },
      { sk: '5', status: 'VERIFIED', region: 'eu-west-1', rule: 'ssh-open' },
    ]);
    expect(s.totals).toEqual({ detected: 1, fixed: 2, failed: 1, skipped: 0, verified: 1 });
    expect(s.byRegion['us-east-1']).toEqual({ detected: 1, fixed: 1 });
    expect(s.detectToFix.medianMs).toBe(2000);
    expect(s.violationToFix.count).toBe(2);
  });
  it('handles no data', () => {
    expect(percentile([], 50)).toBeNull();
    expect(computeStats([]).totals.fixed).toBe(0);
  });
});

describe('demo request validation', () => {
  const regions = ['us-east-1', 'eu-west-1'];
  it('accepts the two violation types in known regions, exempt optional', () => {
    expect(validateDemoRequest({ type: 'ssh-open', region: 'eu-west-1' }, regions)).toMatchObject({ ok: true, exempt: false });
    expect(validateDemoRequest({ type: 's3-public', region: 'us-east-1', exempt: true }, regions)).toMatchObject({ ok: true, exempt: true });
    expect(validateDemoRequest({ type: 'rdp-open', region: 'us-east-1' }, regions)).toMatchObject({ ok: false });
  });
  it('rejects anything else', () => {
    expect(validateDemoRequest(undefined, regions)).toMatchObject({ ok: false });
    expect(validateDemoRequest({ type: 'delete-everything', region: 'us-east-1' }, regions)).toMatchObject({ ok: false });
    expect(validateDemoRequest({ type: 's3-public', region: 'ap-south-1' }, regions)).toMatchObject({ ok: false });
    expect(validateDemoRequest({ type: 's3-public', region: 'us-east-1', exempt: 'yes' }, regions)).toMatchObject({ ok: false });
  });
  it('names demo buckets so cleanup can recognise them', () => {
    expect(isDemoBucket(demoBucketName('us-east-1', 'ab12'))).toBe(true);
    expect(isDemoBucket('somebody-elses-bucket')).toBe(false);
  });
});

describe('visitor identity', () => {
  it('uses the connection address for direct callers, ignoring a faked header', () => {
    expect(visitorIp({ 'x-forwarded-for': '1.2.3.4' }, '198.51.100.7')).toBe('198.51.100.7');
    expect(visitorIp(undefined, undefined)).toBe('unknown');
  });
  it('behind CloudFront takes the viewer, second from the end, so a faked first entry changes nothing', () => {
    expect(visitorIp({ 'x-forwarded-for': '9.9.9.9, 203.0.113.9, 130.176.0.1' }, '130.176.0.1', true)).toBe('203.0.113.9');
    expect(visitorIp({ 'x-forwarded-for': '203.0.113.9, 130.176.0.1' }, '130.176.0.1', true)).toBe('203.0.113.9');
    expect(visitorIp({}, '130.176.0.1', true)).toBe('130.176.0.1');
  });
  it('formats the UTC day', () => {
    expect(utcDay(Date.parse('2026-12-20T23:59:59Z'))).toBe('2026-12-20');
  });
});

describe('public event shape', () => {
  it('hides internal keys and exposes before/after', () => {
    const e = publicEvent({ pk: 'EVENT', sk: '2026-12-15T11:53:20.1Z#ab', ttl: 1, status: 'FIXED', before: 'tcp 22 from 0.0.0.0/0', after: 'Rule revoked', demo: true });
    expect(e).toMatchObject({ time: '2026-12-15T11:53:20.1Z', status: 'FIXED', before: 'tcp 22 from 0.0.0.0/0', demo: true });
    expect(e).not.toHaveProperty('ttl');
    expect(e).not.toHaveProperty('pk');
  });
});

describe('tracking one resource', () => {
  const rows = [
    { sk: '2026-12-15T10:02:00.000Z#b', status: 'FIXED', resourceId: 'cloudwatch-demo-us-east-1-aa11' },
    { sk: '2026-12-15T10:01:00.000Z#a', status: 'DETECTED', resourceId: 'cloudwatch-demo-us-east-1-aa11' },
    { sk: '2026-12-15T10:01:30.000Z#c', status: 'DETECTED', resourceId: 'other-bucket-1' },
  ];
  it('returns only that resource, oldest first', () => {
    const m = mineRows(rows, 'cloudwatch-demo-us-east-1-aa11')!;
    expect(m.map((r) => r.status)).toEqual(['DETECTED', 'FIXED']);
  });
  it('ignores missing or malformed ids', () => {
    expect(mineRows(rows, undefined)).toBeUndefined();
    expect(mineRows(rows, 'a b; drop')).toBeUndefined();
    expect(mineRows(rows, 'x')).toBeUndefined();
  });
});
