import { getDashboard } from './api.js';
import * as view from './view.js';

const pill = document.getElementById('live-pill'), text = document.getElementById('live-text');
let fails = 0;
async function poll() {
  if (!document.hidden) {
    try {
      const r = await getDashboard();
      if (!r.ok || !r.body) throw new Error('bad');
      fails = 0;
      view.kpis(r.body.stats, r.body.demo);
      pill.dataset.state = 'ok'; text.textContent = `Live · ${r.body.stats.totals.fixed} fixed so far`;
    } catch { fails++; pill.dataset.state = 'down'; text.textContent = 'Reconnecting…'; }
  }
  setTimeout(poll, 10000 * Math.min(4, 1 + fails));
}
poll();
