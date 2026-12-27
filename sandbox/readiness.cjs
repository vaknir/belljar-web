// Presentation timing only. Never used for authorization, navigation checks or ref validation.
// Return a bounded sample to the isolated browser process. No page strings go into telemetry.
const {withVisibility} = require('./visibility.cjs');

const sample = withVisibility(function (V, checkOnly = false) {
  const clipped = el => {
    for (; el; el = el.parentElement) {
      if (V.assess(el).removed) return true;
    }
    return false;
  };
  const visible = el => {
    const box = el.getBoundingClientRect();
    // A faded spinner can keep its layout box even when its parent is fully transparent.
    return box.width > 0 && box.height > 0 &&
      el.checkVisibility({opacityProperty:true, visibilityProperty:true});
  };
  const indicators = document.querySelectorAll('[aria-busy=true], [role=progressbar], progress:not([value])');
  let busy = false;
  for (let i = 0; i < Math.min(indicators.length, 32); i++) {
    if (visible(indicators[i]) && !clipped(indicators[i])) { busy = true; break; }
  }
  const text = document.body?.innerText.trim() || '';
  if (checkOnly) {
    // Keep short, complete pages fast. Look for a standalone placeholder, not
    // prose about loading. No text crosses the evaluation boundary here.
    if (busy || !text) return true;
    const placeholder = /^(?:retrieving data|loading(?: (?:more|results|data|items|flights|products))?|please wait|searching)(?:[ \t]*(?:\.{1,3}|…))?$/i;
    const lines = text.slice(0, 4096).split('\n').filter(line => placeholder.test(line));
    if (!lines.length) return false;
    // innerText includes transparent and clipped live regions. Only dismiss a
    // match when we can account for the hidden text. Split labels or a scan
    // that hits its limit still get the normal retry.
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    for (let i = 0; i < 4096; i++) {
      const node = walker.nextNode();
      if (!node) return lines.length > 0;
      if (node.length > 4096) continue;
      const index = lines.indexOf(node.data.trim());
      if (index < 0) continue;
      const parent = node.parentElement;
      if (!parent || parent.closest('script,style,template') || !parent.getClientRects().length) continue;
      if (!clipped(parent) && !V.assess(parent).textHidden(node)) return true;
      lines.splice(index, 1);
      if (!lines.length) return false;
    }
    return true;
  }
  const controls = [];
  const labels = new Map();
  const candidates = document.querySelectorAll('button, input, select, textarea, [role=button], a[href]');
  for (let i = 0; i < Math.min(candidates.length, 80); i++) {
    const el = candidates[i];
    if (el.matches(':disabled, [aria-disabled=true]') || el.closest('[inert], [aria-hidden=true]') || !visible(el)) continue;
    const label = (el.getAttribute('aria-label') || el.textContent || '').trim().slice(0, 120);
    controls.push([i, el.tagName, label.slice(0, 60)]);
    // Repeated actionable labels can outlive a changing progress bar. Ignore
    // menus, placeholders and repeated identical controls.
    if (label.length >= 16 && !el.closest('nav,header,footer,[role=navigation],[role=menu],[role=dialog]') &&
        !clipped(el) && !/^(loading|please wait|searching)\b/i.test(label)) {
      const key = el.tagName + ':' + el.getAttribute('role') + ':' + label.replace(/\p{N}+/gu, '#');
      if (!labels.has(key)) labels.set(key,new Set());
      labels.get(key).add(label);
    }
  }
  // Bounded sample of repeated, visible content. Ignore menus and placeholder-only rows.
  const groups = new Map();
  const rows = document.querySelectorAll('article,li,tr,[role=listitem],[role=row],main section,main div,[role=main] div');
  let sampleRows = '';
  for (let i = 0; i < Math.min(rows.length, 240); i++) {
    const el = rows[i];
    if (el.closest('nav,header,footer,[role=navigation],[role=menu],[aria-hidden=true],[inert]') ||
        el.childElementCount < 2 || !visible(el) || el.getBoundingClientRect().height < 32) continue;
    const parent = el.parentElement;
    if (!parent || parent.childElementCount < 2 || clipped(el)) continue;
    const content = el.innerText.trim().slice(0, 400);
    if (content.length < 40) continue;
    const group = groups.get(parent) || {tag:el.tagName, items:new Set()};
    if (group.tag !== el.tagName) continue;
    group.items.add(content);
    groups.set(parent, group);
    if (group.items.size >= 3) { sampleRows = JSON.stringify([...group.items]); break; }
  }
  const recurring = [...labels.values()].find(items => items.size >= 3);
  // A dashboard can finish loading while its counters keep ticking. Compare
  // a bounded layout signature only for fully loaded, populated number lists.
  // This is a timing hint, never evidence. The snapshot keeps the real values.
  const lead = text.slice(0, 2048);
  const values = lead.match(/^[ \t]*\d[\d.,\u00a0\u202f]*[ \t]*$/gm);
  const counters = document.readyState === 'complete' && values?.length >= 3 &&
    !/(?:loading|retrieving|please wait|searching)\b/i.test(lead)
    ? lead.replace(/\d[\d.,\u00a0\u202f]*/g, '#') : '';
  return {readable:text.length > 40, complete:document.readyState === 'complete', busy, counters, rows:sampleRows,
    labels:recurring ? JSON.stringify([...recurring].slice(0, 6)) : '',
    controls:controls.length ? JSON.stringify([controls, text.length, text.slice(0, 4096), text.slice(-1024)]) : ''};
}, 'sample');

async function waitReady(page, network, budgetMs, inflight = () => false) {
  const start = Date.now(), end = start + budgetMs;
  let counters = '', countersSince = start;
  let stableLabels = '', labelsSince = start;
  let rows = '', rowsSince = start;
  let idle = false, previous = '', since = start;
  // Keep the normal idle signal and its deadline. A timed-out probe cannot extend the action.
  page.waitForLoadState('networkidle', {timeout:Math.max(1, budgetMs)}).then(() => {idle = true;}, () => {});
  delete network.readable_ms;
  delete network.controls_ms;
  network.ready_early = false;
  let timer;
  const timeout = new Promise(resolve => { timer = setTimeout(() => resolve('expired'), budgetMs); });
  try {
    while (Date.now() < end) {
      const state = await Promise.race([page.evaluate(sample).catch(() => null), timeout]);
      if (state === 'expired') break;  // no reading: network idle alone must not count as finished
      const now = Date.now();
      if (state?.readable) network.readable_ms ??= now - start;
      const key = state?.readable && !state.busy ? state.controls : '';
      if (key) network.controls_ms ??= now - start;
      if (!key || previous !== key) since = now;
      previous = key;
      if (idle && !state?.busy) return;
      const layout = state?.readable && !state.busy ? state.counters || '' : '';
      if (!layout || counters !== layout) countersSince = now;
      counters = layout;
      if (layout && now - countersSince >= 350) {
        network.ready_early = true;
        network.content_may_be_incomplete = true;
        return true;  // only populated counters, never ordinary result rows
      }
      const rowKey = state?.readable ? state.rows || '' : '';
      if (!rowKey || rowKey !== rows) rowsSince = now;
      rows = rowKey;
      const labelKey = state?.readable ? state.labels || '' : '';
      if (!labelKey || labelKey !== stableLabels) labelsSince = now;
      stableLabels = labelKey;
      if ((rows && now - rowsSince >= 1400) || (stableLabels && now - labelsSince >= 1400)) {
        network.content_may_be_incomplete = true;
        network.ready_early = true;
        return;
      }
      // A fully loaded, quiet document has already passed the load barrier.
      // Keep the longer window for hydration and pending API work.
      const quietMs = state?.complete ? 350 : 500;
      if (key && now - since >= quietMs && (!inflight() || now - since >= 1500)) {
        if (inflight()) network.content_may_be_incomplete = true;
        network.ready_early = true;
        return;
      }
      await new Promise(resolve => setTimeout(resolve, Math.max(0, Math.min(100, end - Date.now()))));
    }
    network.wait_limit_reached = true;
  } finally {
    clearTimeout(timer);
    network.readiness_ms = Date.now() - start;
  }
}

// One read-only retry before capture. Never reload, re-run an action or issue a request.
async function recheck(page, network, inflight, budgetMs = 1200, settledCounters = false) {
  delete network.content_rechecked;
  if (!network.ready_early) delete network.content_may_be_incomplete;
  let deadline, pause;
  const expired = new Promise(resolve => {
    deadline = setTimeout(() => resolve(null), budgetMs);
  });
  const probe = () => Promise.race([expired, page.evaluate(sample, true).catch(() => true)]);
  try {
    const first = await probe();
    if (first === false && !inflight()) return;
    network.content_may_be_incomplete = true;
    if (first === null) return;
    // A ticking read-only dashboard can poll forever. Still recheck once
    // and retain the provisional flag while work remains. A visible loader
    // or a failed probe always gets the full delay.
    const retryMs = settledCounters && first === false ? 150 : 750;
    const delay = new Promise(resolve => { pause = setTimeout(() => resolve(true), retryMs); });
    if (!await Promise.race([expired, delay])) return;
    network.content_rechecked = true;
    if (await probe() === false && !inflight()) delete network.content_may_be_incomplete;
  } finally {
    clearTimeout(deadline);
    clearTimeout(pause);
  }
}

module.exports = {waitReady, recheck};
