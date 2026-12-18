import { POLL_SHARED_MS, POLL_MINE_MS } from './config.js';
import { getDashboard, createViolation } from './api.js';
import * as incident from './incident.js';
import * as stage from './stage.js';
import * as view from './view.js';
import { clock } from './format.js';

const $ = (s) => document.querySelector(s);
const form = $('#launcher'), btn = $('#f-go'), hint = $('#f-hint');
const pill = $('#live-pill'), pillText = $('#live-text');
let current = incident.load();
let sharedFails = 0, cooldownTimer = null, lastDemo = null, lastData = null;

function setPill(state, text) { pill.dataset.state = state; pillText.textContent = text; }
function say(text, tone) { hint.textContent = text; if (tone) hint.dataset.tone = tone; else delete hint.dataset.tone; }

function applyShared(data) {
  lastData = data;
  view.kpis(data.stats, data.demo);
  view.scanLine(data.scan);
  view.regions(data.stats, data.events, data.generatedAt);
  view.timeline(data.events);
  const f = data.events.find((e) => e.status === 'FIXED' && e.demo);
  lastDemo = f ? { fixMs: f.fixMs, e2eMs: f.e2eMs } : null;
  if (!current) stage.idle(lastDemo);
  if (!data.demo.enabled) { btn.disabled = true; say('The demo is switched off for now. The audit trail below is still live.'); }
  else if (!cooldownTimer && data.demo.remainingToday <= 0) { btn.disabled = true; say('The daily demo limit has been reached. Come back tomorrow, or read the audit trail below.'); }
  setPill(current ? 'busy' : 'ok', current ? 'Tracking your violation' : `Live · ${data.stats.totals.fixed} fixed so far`);
}

async function pollShared() {
  if (document.hidden) return schedule(pollShared, POLL_SHARED_MS);
  try {
    const r = await getDashboard();
    if (!r.ok || !r.body) throw new Error('bad response');
    sharedFails = 0; applyShared(r.body);
  } catch {
    sharedFails++; setPill('down', 'Reconnecting…');
  }
  schedule(pollShared, POLL_SHARED_MS * Math.min(4, 1 + sharedFails));
}

async function pollMine() {
  if (!current) return;
  if (!document.hidden) {
    try {
      const r = await getDashboard(current.resourceId);
      if (r.ok && r.body && r.body.mine) {
        const res = stage.track(current, r.body.mine);
        if (res.done) { current.finished = res.done; incident.save(current); return; }
      } else stage.track(current, []);
    } catch { /* keep trying */ }
  }
  schedule(pollMine, POLL_MINE_MS);
}

const timers = new Map();
function schedule(fn, delay) { clearTimeout(timers.get(fn)); timers.set(fn, setTimeout(fn, delay)); }

function startCooldown(sec) {
  clearInterval(cooldownTimer);
  let left = sec; btn.disabled = true;
  const tick = () => {
    if (left <= 0) { clearInterval(cooldownTimer); cooldownTimer = null; btn.disabled = false; btn.textContent = 'Trigger a live violation'; return; }
    btn.textContent = `Next press in ${clock(left)}`; left--;
  };
  tick(); cooldownTimer = setInterval(tick, 1000);
}

const REASONS = {
  quota: 'The overall demo limit has been reached.',
  daily: 'The daily demo limit has been reached. Try again tomorrow.',
  visitor: 'Limit per visitor: one press every 10 seconds and 10 a day. Wait a moment, or try again tomorrow (the day resets at 5:30 AM IST).',
  cooldown: 'Another visitor just pressed the button. Try again in a few seconds.',
  disabled: 'The demo is switched off for now.',
};

form.addEventListener('submit', async (ev) => {
  ev.preventDefault();
  if (btn.disabled) return;
  btn.disabled = true; btn.textContent = 'Creating…'; say('Creating a test resource…');
  const payload = { type: $('#f-type').value, region: $('#f-region').value, exempt: $('#f-exempt').checked };
  try {
    const r = await createViolation(payload);
    if (r.status === 201 && r.body) {
      current = { resourceId: r.body.resourceId, region: payload.region, type: payload.type, exempt: payload.exempt, createdAtMs: Date.parse(r.body.createdAt) || Date.now() };
      incident.save(current);
      say('Created. Watch the diagram: detection usually takes seconds.', 'ok');
      stage.track(current, []);
      setPill('busy', 'Tracking your violation');
      $('#live').scrollIntoView({ behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth', block: 'start' });
      startCooldown(10); schedule(pollMine, 1500);
    } else if (r.status === 429) {
      const reason = r.body && r.body.reason;
      say(REASONS[reason] || 'Too many requests. Try again shortly.', 'error');
      if (reason === 'visitor') startCooldown(10); else { btn.disabled = false; btn.textContent = 'Trigger a live violation'; }
    } else if (r.status === 503) {
      say(REASONS.disabled, 'error'); btn.textContent = 'Trigger a live violation';
    } else {
      say('Something went wrong creating the resource. Nothing was left behind. Try again.', 'error');
      btn.disabled = false; btn.textContent = 'Trigger a live violation';
    }
  } catch {
    say('Could not reach the API. Check your connection and try again.', 'error');
    btn.disabled = false; btn.textContent = 'Trigger a live violation';
  }
});


document.addEventListener('visibilitychange', () => { if (!document.hidden) { pollShared(); if (current && !current.finished) pollMine(); } });

view.initFilters();
view.initExport();
stage.idle(null);
if (current) { stage.track(current, []); if (!current.finished) schedule(pollMine, 500); else schedule(pollMine, 500); }
pollShared();
