// @ts-ignore front-end module without types
import { toCsv, toJson, COLS } from '../web/js/export.js';
// @ts-ignore front-end module without types
import { plain } from '../web/js/plain.js';

describe('audit export', () => {
  const rows = [
    { time: '2026-12-18T10:00:00Z', status: 'FIXED', rule: 's3-public', resourceId: 'b1', region: 'eu-west-1', message: 'Said "hello", then left', before: ['a', 'b'], fixMs: 1500, demo: true },
    { time: '2026-12-18T10:01:00Z', status: 'DETECTED', message: '=HYPERLINK("http://x")', fixMs: -5 },
  ];
  it('writes a header and one line per row, quoting commas and quotes', () => {
    const lines = toCsv(rows).trim().split('\r\n');
    expect(lines[0]).toBe(COLS.join(','));
    expect(lines).toHaveLength(3);
    expect(lines[1]).toContain('"Said ""hello"", then left"');
    expect(lines[1]).toContain('a; b');
  });
  it('marks text that a spreadsheet would run as a formula, but leaves numbers alone', () => {
    const line = toCsv(rows).trim().split('\r\n')[2];
    expect(line).toContain(`"'=HYPERLINK(""http://x"")"`);
    expect(line).toContain(',-5');
  });
  it('keeps only known columns in the JSON export', () => {
    const out = JSON.parse(toJson([{ status: 'FIXED', secret: 'nope', fixMs: 3 }]));
    expect(out).toEqual([{ status: 'FIXED', fixMs: 3 }]);
  });
});

describe('plain English line', () => {
  it('explains each fixed check and never blames anyone', () => {
    for (const k of ['s3-public', 'ssh-open', 'ports-open', 'dynamodb-pitr']) expect(plain(k, 'fixed').length).toBeGreaterThan(60);
  });
  it('explains an exempt skip, a failure and an open case', () => {
    expect(plain('ssh-open', 'skipped', 'Security group has the cloudwatch-exempt tag, left unchanged')).toContain('deliberately left it alone');
    expect(plain('ssh-open', 'skipped', 'Security group no longer exists')).toContain('no longer exists');
    expect(plain('ssh-open', 'failed')).toContain('retried');
    expect(plain('ssh-open', 'open')).toContain('on its way');
  });
});
