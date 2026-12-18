// Pure helpers for the API, free of AWS calls so they can be unit tested.

export interface AuditRow {
  sk: string;
  status: string;
  message?: string;
  region?: string;
  resourceType?: string;
  resourceId?: string;
  rule?: string;
  annotation?: string;
  detectMs?: number;
  fixMs?: number;
  e2eMs?: number;
  verifyMs?: number;
  demo?: boolean;
}

export function percentile(values: number[], p: number): number | null {
  if (values.length === 0) return null;
  const s = [...values].sort((a, b) => a - b);
  const idx = Math.min(s.length - 1, Math.max(0, Math.ceil((p / 100) * s.length) - 1));
  return s[idx];
}

export function computeStats(rows: AuditRow[]) {
  const totals = { detected: 0, fixed: 0, failed: 0, skipped: 0, verified: 0 };
  const byRegion: Record<string, { detected: number; fixed: number }> = {};
  const byRule: Record<string, { detected: number; fixed: number }> = {};
  const fixMs: number[] = [];
  const e2eMs: number[] = [];
  for (const r of rows) {
    const region = r.region ?? 'unknown';
    const rule = r.rule ?? 'unknown';
    byRegion[region] ??= { detected: 0, fixed: 0 };
    byRule[rule] ??= { detected: 0, fixed: 0 };
    switch (r.status) {
      case 'DETECTED': totals.detected++; byRegion[region].detected++; byRule[rule].detected++; break;
      case 'FIXED':
        totals.fixed++; byRegion[region].fixed++; byRule[rule].fixed++;
        if (typeof r.fixMs === 'number') fixMs.push(r.fixMs);
        if (typeof r.e2eMs === 'number') e2eMs.push(r.e2eMs);
        break;
      case 'FAILED': totals.failed++; break;
      case 'SKIPPED': totals.skipped++; break;
      case 'VERIFIED': totals.verified++; break;
    }
  }
  return {
    totals,
    byRegion,
    byRule,
    detectToFix: { count: fixMs.length, medianMs: percentile(fixMs, 50), p95Ms: percentile(fixMs, 95) },
    violationToFix: { count: e2eMs.length, medianMs: percentile(e2eMs, 50), p95Ms: percentile(e2eMs, 95) },
  };
}

export const DEMO_TYPES = ['s3-public', 'ssh-open', 'ports-open', 'dynamodb-pitr'] as const;
export type DemoType = (typeof DEMO_TYPES)[number];

export function validateDemoRequest(body: any, allowedRegions: string[]): { ok: true; type: DemoType; region: string; exempt: boolean } | { ok: false; error: string } {
  if (!body || typeof body !== 'object') return { ok: false, error: 'Send a JSON body like {"type":"ssh-open","region":"us-east-1"}' };
  if (!DEMO_TYPES.includes(body.type)) return { ok: false, error: `type must be one of: ${DEMO_TYPES.join(', ')}` };
  if (!allowedRegions.includes(body.region)) return { ok: false, error: `region must be one of: ${allowedRegions.join(', ')}` };
  if (body.exempt !== undefined && typeof body.exempt !== 'boolean') return { ok: false, error: 'exempt must be true or false' };
  return { ok: true, type: body.type, region: body.region, exempt: body.exempt === true };
}

/**
 * The visitor address as CloudFront saw it. CloudFront appends the real viewer address to the END of
 * X-Forwarded-For, so the last entry cannot be faked by the visitor (the first can). Without the
 * header (a direct call) fall back to the address API Gateway saw.
 */
export function visitorIp(
  headers: Record<string, string | undefined> | undefined,
  sourceIp: string | undefined,
  viaCloudFront = false,
): string {
  // Direct callers: the connection address is the only value they cannot fake.
  if (!viaCloudFront) return sourceIp ?? 'unknown';
  // Behind CloudFront the list is "whatever the client sent, viewer, CloudFront edge" because CloudFront appends
  // the viewer and API Gateway appends the edge. The viewer is therefore second from the end.
  const parts = (headers?.['x-forwarded-for'] ?? '').split(',').map((x) => x.trim()).filter(Boolean);
  return parts.length >= 2 ? parts[parts.length - 2] : (sourceIp ?? 'unknown');
}

export const utcDay = (ms: number) => new Date(ms).toISOString().slice(0, 10);

/** Fields the dashboard may see. Internal keys (ttl, pk) are never returned. */
export function publicEvent(r: any) {
  return {
    time: String(r.sk).split('#')[0],
    status: r.status,
    message: r.message,
    region: r.region,
    resourceType: r.resourceType,
    resourceId: r.resourceId,
    rule: r.rule,
    before: r.before,
    after: r.after,
    detectMs: r.detectMs,
    fixMs: r.fixMs,
    e2eMs: r.e2eMs,
    verifyMs: r.verifyMs,
    demo: r.demo === true,
    source: r.source,
  };
}

/**
 * Summary of the scanner heartbeats (one item per region). Age is measured from the OLDEST region, so one region
 * going quiet shows up instead of being hidden by the other.
 */
export function scanSummary(items: any[], nowMs: number) {
  const seen = items.filter((i) => Number.isFinite(Number(i?.at)) && Number(i.at) > 0);
  if (seen.length === 0) return null;
  const sum = (k: string) => seen.reduce((a, i) => a + (Number(i[k]) || 0), 0);
  return {
    ageMs: Math.max(0, nowMs - Math.min(...seen.map((i) => Number(i.at)))),
    regions: seen.length,
    buckets: sum('buckets'), groups: sum('groups'), tables: sum('tables'), findings: sum('findings'),
  };
}

export const DEMO_BUCKET_PREFIX = 'cloudwatch-demo-';
export const DEMO_TAG_KEY = 'project';
export const DEMO_TAG_VALUE = 'cloudwatch-demo';

/** Bucket names encode region and time so cleanup can find them without extra state. */
export function demoBucketName(region: string, rand: string): string {
  return `${DEMO_BUCKET_PREFIX}${region}-${rand}`.toLowerCase();
}
export function isDemoBucket(name: string): boolean {
  return name.startsWith(DEMO_BUCKET_PREFIX);
}

/** Rows for one tracked resource, oldest first. Returns undefined when the id is missing or malformed. */
export function mineRows(rows: any[], wanted?: string) {
  if (!wanted || !/^[A-Za-z0-9._-]{3,80}$/.test(wanted)) return undefined;
  return rows.filter((r) => r.resourceId === wanted).map(publicEvent).reverse();
}
