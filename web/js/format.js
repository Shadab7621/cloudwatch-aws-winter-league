export function ms(v) {
  if (v == null || !isFinite(v)) return '—';
  if (v < 1000) return `${Math.round(v)} ms`;
  const s = v / 1000;
  if (s < 60) return `${s.toFixed(1)} s`;
  const m = Math.floor(s / 60);
  return `${m}m ${Math.round(s - m * 60)}s`;
}
export function clock(sec) {
  const s = Math.max(0, Math.floor(sec));
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`;
}
export function ago(iso, now = Date.now()) {
  const t = Date.parse(iso);
  if (!isFinite(t)) return '—';
  const d = Math.max(0, Math.round((now - t) / 1000));
  if (d < 10) return 'just now';
  if (d < 60) return `${d} s ago`;
  if (d < 3600) return `${Math.floor(d / 60)} min ago`;
  if (d < 86400) return `${Math.floor(d / 3600)} h ago`;
  return `${Math.floor(d / 86400)} d ago`;
}
export function hhmm(iso) {
  const d = new Date(iso);
  if (isNaN(d)) return '—';
  return d.toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}
export function lines(v) {
  if (v == null) return '—';
  return Array.isArray(v) ? (v.length ? v.join('\n') : '—') : String(v);
}
export const TYPE_LABEL = { 'AWS::S3::Bucket': 'S3 bucket', 'AWS::EC2::SecurityGroup': 'Security group', 'AWS::DynamoDB::Table': 'DynamoDB table' };
export const KIND_LABEL = { 's3-public': 'Public S3 bucket', 'ssh-open': 'SSH open to the internet', 'ports-open': 'Database or RDP port open', 'dynamodb-pitr': 'Table backups off' };
export function el(tag, cls, text) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text != null) n.textContent = text;
  return n;
}
