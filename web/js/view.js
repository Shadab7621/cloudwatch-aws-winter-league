import { ms, ago, hhmm, lines, el, TYPE_LABEL } from './format.js';
import { plain } from './plain.js';
import { toCsv, toJson, stamp, download } from './export.js';

const $ = (s, r = document) => r.querySelector(s);

/* ---------- KPIs ---------- */
export function kpis(stats, demo) {
  const set = (k, v) => { const n = $(`[data-kpi="${k}"]`); if (n) n.textContent = v; };
  set('fixed', String(stats.totals.fixed));
  set('fix', stats.detectToFix.count ? ms(stats.detectToFix.medianMs) : '—');
  set('e2e', stats.violationToFix.count ? ms(stats.violationToFix.medianMs) : '—');
  set('verified', String(stats.totals.verified));
  set('left', demo.enabled ? String(demo.remainingToday) : 'Off');
}

/* ---------- last scan line ---------- */
let scanBase = null, scanTick = null;
const plural = (n, w) => `${n} ${w}${n === 1 ? '' : 's'}`;
const span = (ms) => { const s = Math.round(ms / 1000); return s >= 60 ? `${Math.floor(s / 60)} min` : `${s} s`; };
function drawScan() {
  const line = $('#scanline'), text = $('#scan-text');
  if (!line || !scanBase) return;
  const age = scanBase.ageMs + (Date.now() - scanBase.at), s = scanBase.scan;
  const stale = age > 90000;
  line.dataset.state = stale ? 'stale' : 'ok';
  text.textContent = stale
    ? `No scan result for ${span(age)}. The scanner may be paused.`
    : `Scanning every 15 s · last scan ${age < 2000 ? 'just now' : `${span(age)} ago`} · ${plural(s.buckets, 'bucket')}, ${plural(s.groups, 'security group')} and ${plural(s.tables, 'table')} checked`;
}
export function scanLine(scan) {
  const line = $('#scanline'), text = $('#scan-text');
  if (!line) return;
  if (!scan) { line.dataset.state = 'wait'; text.textContent = 'Waiting for the first scan result…'; scanBase = null; return; }
  scanBase = { ageMs: scan.ageMs, at: Date.now(), scan };
  drawScan();
  if (!scanTick) scanTick = setInterval(drawScan, 1000);
}

/* ---------- region cards ---------- */
export function regions(stats, events, generatedAt) {
  const last = {};
  for (const e of events) if (!last[e.region]) last[e.region] = e.time;
  const hubLast = events.length ? events[0].time : null;
  for (const card of document.querySelectorAll('.rcard')) {
    const r = card.dataset.region, st = card.querySelector('[data-state]'), tx = card.querySelector('[data-state-text]');
    let tone = 'ok', text = 'Watching';
    if (r === 'ap-south-1') {
      const q = stats.dlqDepth;
      card.querySelector('[data-r-dlq]').textContent = q == null ? '—' : `${q} waiting`;
      card.querySelector('[data-r-last]').textContent = hubLast ? ago(hubLast) : 'No runs yet';
      if (q > 0) { tone = 'bad'; text = 'Needs attention'; } else text = 'Healthy';
    } else {
      const b = stats.byRegion[r] || { detected: 0, fixed: 0 };
      card.querySelector('[data-r-count]').textContent = `${b.detected} / ${b.fixed}`;
      card.querySelector('[data-r-last]').textContent = last[r] ? ago(last[r]) : 'No activity yet';
      if (b.detected > b.fixed + (stats.totals.skipped ? 0 : 0) && last[r] && Date.now() - Date.parse(last[r]) < 10 * 60 * 1000) { tone = 'busy'; text = 'Handling a violation'; }
    }
    st.dataset.tone = tone; tx.textContent = text;
  }
}

/* ---------- audit timeline ---------- */
let filter = 'all';
const open = new Set();
const seen = new Set();
let firstRender = true;
let lastEvents = [];

function group(events) {
  const map = new Map();
  for (const e of events) {
    const k = e.resourceId || e.time;
    if (!map.has(k)) map.set(k, { id: k, rows: [] });
    map.get(k).rows.push(e);
  }
  return [...map.values()].map((g) => {
    const s = {};
    for (const r of g.rows) if (!s[r.status]) s[r.status] = r;
    const head = g.rows[0];
    return { ...g, s, head, newest: head.time, oldest: g.rows[g.rows.length - 1].time };
  });
}
function outcome(g) { return g.s.FAILED && !g.s.FIXED ? 'failed' : g.s.SKIPPED ? 'skipped' : g.s.FIXED ? 'fixed' : 'open'; }

function pip(cls, on, text) { const p = el('span', `pip ${cls}`, text); p.dataset.on = String(on); return p; }

function row(g) {
  const li = el('li', 'inc');
  li.dataset.id = g.id;
  const fixed = g.s.FIXED, ref = fixed || g.s.SKIPPED || g.s.DETECTED || g.head;
  const btn = el('button', 'inc-head'); btn.type = 'button';
  const body = el('div', 'inc-body'); body.id = `inc-${g.id.replace(/[^A-Za-z0-9_-]/g, '_')}`;
  btn.setAttribute('aria-controls', body.id);
  const isOpen = open.has(g.id);
  btn.setAttribute('aria-expanded', String(isOpen)); body.hidden = !isOpen;
  btn.append(el('span', 'inc-time', hhmm(g.oldest)));
  const what = el('span', 'inc-what');
  what.append(el('b', '', `${TYPE_LABEL[ref.resourceType] || 'Resource'}${ref.demo ? ' · demo' : ''}`), el('span', '', g.id));
  btn.append(what, el('span', 'inc-where', ref.region || ''));
  const pips = el('span', 'pips');
  pips.append(pip('p-detected', !!g.s.DETECTED, 'Detected'));
  if (g.s.SKIPPED) pips.append(pip('p-skipped', true, 'Left alone'));
  else if (g.s.FAILED && !g.s.FIXED) pips.append(pip('p-failed', true, 'Failed'));
  else pips.append(pip('p-fixed', !!g.s.FIXED, 'Fixed'), pip('p-verified', !!g.s.VERIFIED, 'Verified'));
  btn.append(pips, el('span', 'chev'));
  btn.lastChild.setAttribute('aria-hidden', 'true');

  const why = el('p', 'plain');
  why.append(el('b', '', 'In plain English: '), plain(ref.rule, outcome(g), g.s.SKIPPED && g.s.SKIPPED.message));
  const ba = el('div', 'ba');
  const b1 = el('div'), b2 = el('div');
  b1.append(el('h4', '', 'Before'), el('p', '', lines(fixed ? fixed.before : g.s.DETECTED && g.s.DETECTED.message)));
  b2.append(el('h4', '', 'After'), el('p', '', fixed ? lines(fixed.after) : g.s.SKIPPED ? g.s.SKIPPED.message : 'No change recorded'));
  ba.append(b1, b2);
  const tl = el('div', 'tl');
  const t = (label, v) => { if (v != null) { const s = el('span'); s.append(`${label} `); const b = el('b', '', v); s.append(b); tl.append(s); } };
  t('Rule', ref.rule);
  t('Fix took', fixed && fixed.fixMs != null ? ms(fixed.fixMs) : null);
  t('Button to fixed', fixed && fixed.e2eMs != null ? ms(fixed.e2eMs) : null);
  t('Verified after', g.s.VERIFIED && g.s.VERIFIED.verifyMs != null ? ms(g.s.VERIFIED.verifyMs) : null);
  body.append(why, ba, tl);
  btn.addEventListener('click', () => {
    const nowOpen = btn.getAttribute('aria-expanded') !== 'true';
    btn.setAttribute('aria-expanded', String(nowOpen)); body.hidden = !nowOpen;
    nowOpen ? open.add(g.id) : open.delete(g.id);
  });
  li.append(btn, body);
  if (!firstRender && !seen.has(g.id)) li.classList.add('fresh');
  return li;
}

export function timeline(events) {
  lastEvents = events;
  const list = $('#incidents'), none = $('#incidents-none'), empty = $('#incidents-empty');
  const groups = group(events);
  empty.hidden = groups.length > 0;
  const shown = groups.filter((g) => filter === 'all' || outcome(g) === filter);
  none.hidden = !groups.length || shown.length > 0;
  list.replaceChildren(...shown.map(row));
  groups.forEach((g) => seen.add(g.id));
  firstRender = false;
}

/** Download the rows currently loaded (the newest ones the API returns), as a spreadsheet or as JSON. */
export function initExport() {
  const csv = $('#dl-csv'), json = $('#dl-json');
  if (csv) csv.addEventListener('click', () => download(`cloudwatch-audit-${stamp()}.csv`, toCsv(lastEvents), 'text/csv;charset=utf-8'));
  if (json) json.addEventListener('click', () => download(`cloudwatch-audit-${stamp()}.json`, toJson(lastEvents), 'application/json'));
}

export function initFilters() {
  const chips = document.querySelectorAll('.chip');
  chips.forEach((c) => c.addEventListener('click', () => {
    filter = c.dataset.filter;
    chips.forEach((x) => x.setAttribute('aria-pressed', String(x === c)));
    timeline(lastEvents);
  }));
}
