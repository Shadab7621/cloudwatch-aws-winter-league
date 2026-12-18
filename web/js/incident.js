import { STORE_KEY, INCIDENT_TTL_MS } from './config.js';

export function load() {
  try {
    const v = JSON.parse(localStorage.getItem(STORE_KEY) || 'null');
    if (v && v.resourceId && Date.now() - v.createdAtMs < INCIDENT_TTL_MS) return v;
  } catch { /* ignore */ }
  clear();
  return null;
}
export function save(v) { try { localStorage.setItem(STORE_KEY, JSON.stringify(v)); } catch { /* private mode */ } }
export function clear() { try { localStorage.removeItem(STORE_KEY); } catch { /* ignore */ } }

/** Reduce a resource's audit rows into the stepper's view of the world. */
export function summarize(rows) {
  const by = {};
  for (const r of rows || []) (by[r.status] = by[r.status] || r);
  const detected = by.DETECTED, fixed = by.FIXED, verified = by.VERIFIED, skipped = by.SKIPPED, failed = by.FAILED;
  let step = 'created';
  if (detected) step = 'detected';
  if (fixed) step = 'fixed';
  if (verified) step = 'verified';
  if (skipped) step = 'skipped';
  if (failed && !fixed && !skipped) step = 'failed';
  return { step, detected, fixed, verified, skipped, failed };
}
