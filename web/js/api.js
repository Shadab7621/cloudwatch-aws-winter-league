import { API_BASE } from './config.js';

async function call(path, init) {
  const res = await fetch(API_BASE + path, { ...init, headers: { accept: 'application/json', ...(init && init.headers) } });
  let body = null;
  try { body = await res.json(); } catch { /* empty body */ }
  return { ok: res.ok, status: res.status, body };
}
export const getDashboard = (resource) =>
  call('/api/dashboard' + (resource ? `?resource=${encodeURIComponent(resource)}` : ''));
export const createViolation = (payload) =>
  call('/api/violations', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(payload) });
