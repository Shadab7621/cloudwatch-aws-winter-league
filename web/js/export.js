// Turns the audit rows into a file the visitor can keep. Pure functions plus one small download helper.
export const COLS = ['time', 'status', 'rule', 'resourceType', 'resourceId', 'region', 'source', 'demo', 'message', 'before', 'after', 'detectMs', 'fixMs', 'e2eMs', 'verifyMs'];

function cell(v) {
  if (v == null) return '';
  let s = Array.isArray(v) ? v.join('; ') : String(v);
  // A spreadsheet would run text that starts like this as a formula, so it is marked as plain text.
  if (typeof v !== 'number' && /^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

export function toCsv(events) {
  return [COLS.join(','), ...events.map((e) => COLS.map((c) => cell(e[c])).join(','))].join('\r\n') + '\r\n';
}

export function toJson(events) {
  return JSON.stringify(events.map((e) => Object.fromEntries(COLS.filter((c) => e[c] !== undefined).map((c) => [c, e[c]]))), null, 2);
}

export const stamp = (d = new Date()) => d.toISOString().slice(0, 10);

export function download(name, text, type) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = document.createElement('a');
  a.href = url; a.download = name;
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
