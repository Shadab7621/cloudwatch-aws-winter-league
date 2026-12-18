import { clock, ms, lines } from './format.js';

const CREATED = { 's3-public': 'Public bucket', 'ssh-open': 'Open SSH rule', 'ports-open': 'Open RDP rule', 'dynamodb-pitr': 'Table with backups off' };
import { SLOW_AFTER_MS } from './config.js';
import { summarize } from './incident.js';

const $ = (s) => document.querySelector(s);
const stage = $('#stage'), stepper = $('#stepper'), note = $('#stage-note'), elapsed = $('#elapsed');
const ORDER = ['created', 'detected', 'fixed', 'verified'];
const REGION_KEY = { 'us-east-1': 'us', 'eu-west-1': 'eu' };
let tick = null;

function setStep(li, state) { li.dataset.state = state; }
function meta(name, text) { const m = stepper.querySelector(`[data-meta="${name}"]`); if (m) m.textContent = text; }
function label(name, text) { const m = stepper.querySelector(`[data-lbl="${name}"]`); if (m) m.textContent = text; }

export function idle(lastDemo) {
  stage.dataset.step = 'idle'; stage.dataset.region = 'none';
  stepper.querySelectorAll('li').forEach((li) => setStep(li, 'todo'));
  label('fixed', 'Fixed automatically');
  meta('created', 'Waiting for your press'); meta('detected', 'Usually within seconds');
  meta('fixed', 'Takes seconds'); meta('verified', 'Checked again afterwards');
  elapsed.textContent = '0:00';
  note.textContent = lastDemo
    ? `Last demo: fixed ${ms(lastDemo.fixMs)} after detection, ${ms(lastDemo.e2eMs)} from button to fixed.`
    : 'Press the button to start. Detection usually takes seconds.';
  stop();
}

export function stop() { if (tick) { clearInterval(tick); tick = null; } }

export function track(inc, rows, now = Date.now()) {
  const s = summarize(rows);
  stage.dataset.region = REGION_KEY[inc.region] || 'none';
  stage.dataset.step = s.step;
  const li = {}; stepper.querySelectorAll('li').forEach((n) => { li[n.dataset.s] = n; });
  const idx = ORDER.indexOf(s.step);
  ORDER.forEach((k, i) => setStep(li[k], s.step === 'verified' || i < idx ? 'done' : i === idx ? 'now' : 'todo'));
  meta('created', `${CREATED[inc.type] || 'Violation'} in ${inc.region}`);
  const late = now - inc.createdAtMs > SLOW_AFTER_MS;
  // S3 and SSH fixes are confirmed by AWS Config. The other checks have no Config rule, so the engine re-reads the resource itself.
  const viaConfig = !['ports-open', 'dynamodb-pitr'].includes(inc.type);
  const flagged = s.detected && s.detected.source === 'scanner' ? 'Scanner flagged it' : 'Config flagged it';

  if (s.step === 'created') {
    meta('detected', late ? 'Taking longer than usual' : 'Usually within seconds');
    note.textContent = late ? 'Taking longer than usual. The page keeps watching.' : 'The scanner checks every 15 seconds, so this usually takes seconds.';
  }
  if (s.step === 'detected') {
    setStep(li.created, 'done'); setStep(li.detected, 'done'); setStep(li.fixed, 'now');
    meta('detected', flagged); meta('fixed', 'Reverting now');
    note.textContent = 'Detected. The remediator is reverting the change.';
  }
  if (s.fixed) {
    setStep(li.fixed, s.step === 'verified' ? 'done' : 'done');
    meta('detected', flagged); meta('fixed', `Fixed in ${ms(s.fixed.fixMs)}`);
    if (s.step === 'fixed') { setStep(li.verified, 'now'); meta('verified', viaConfig ? "Waiting for AWS Config's own re-check, not timed" : 'Re-reading the resource'); }
  }
  if (s.step === 'fixed') note.textContent = `Fixed in ${ms(s.fixed.e2eMs)}. Before: ${lines(s.fixed.before).split('\n')[0]}. Now: ${lines(s.fixed.after).split('\n')[0]}. ${viaConfig ? 'AWS Config will confirm separately.' : 'Re-reading it to confirm.'}`;
  if (s.step === 'verified') {
    meta('verified', viaConfig ? 'AWS Config confirmed it, not timed' : 'Re-read after the fix: compliant');
    note.textContent = `Done. Button to fixed took ${ms(s.fixed && s.fixed.e2eMs)}, and ${viaConfig ? 'AWS Config has confirmed it' : 'a re-read confirmed it'}.`;
  }
  if (s.step === 'skipped') {
    setStep(li.detected, 'done'); setStep(li.fixed, 'skip'); setStep(li.verified, 'todo');
    label('fixed', 'Left alone (exempt tag)'); meta('detected', flagged); meta('fixed', 'Nothing was changed'); meta('verified', 'Not needed');
    note.textContent = 'Detected, then deliberately left alone because the resource is tagged exempt.';
  }
  if (s.step === 'failed') {
    setStep(li.detected, 'done'); setStep(li.fixed, 'fail');
    meta('fixed', 'Retrying, alert sent');
    note.textContent = 'The fix failed. It is retried automatically, and a failure sends an alarm email.';
  }
  // The big timer stops when the fix lands. Config's later confirmation is shown, but not timed.
  const end = ['fixed', 'verified', 'skipped'].includes(s.step);
  const t0 = inc.createdAtMs;
  const endAt = s.fixed && ['fixed', 'verified'].includes(s.step) ? Date.parse(s.fixed.time) : s.skipped ? Date.parse(s.skipped.time) : null;
  stop();
  const draw = () => { elapsed.textContent = clock(((endAt || Date.now()) - t0) / 1000); };
  draw();
  if (!end) tick = setInterval(draw, 1000);
  return { done: ['verified', 'skipped', 'failed'].includes(s.step) ? s.step : null, step: s.step };
}
