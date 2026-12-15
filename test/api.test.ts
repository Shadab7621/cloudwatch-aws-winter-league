import { computeStats, percentile, validateDemoRequest, demoBucketName, isDemoBucket } from '../lambda/api/logic';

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
  it('accepts the two violation types in known regions', () => {
    expect(validateDemoRequest({ type: 'ssh-open', region: 'eu-west-1' }, regions)).toMatchObject({ ok: true });
  });
  it('rejects anything else', () => {
    expect(validateDemoRequest(undefined, regions)).toMatchObject({ ok: false });
    expect(validateDemoRequest({ type: 'delete-everything', region: 'us-east-1' }, regions)).toMatchObject({ ok: false });
    expect(validateDemoRequest({ type: 's3-public', region: 'ap-south-1' }, regions)).toMatchObject({ ok: false });
  });
  it('names demo buckets so cleanup can recognise them', () => {
    expect(isDemoBucket(demoBucketName('us-east-1', 'ab12'))).toBe(true);
    expect(isDemoBucket('somebody-elses-bucket')).toBe(false);
  });
});
