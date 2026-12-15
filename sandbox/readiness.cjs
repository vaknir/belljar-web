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
    const placeholder = /^(?:loading(?: (?:more|results|data|items|flights|products))?|please wait|searching)(?:[ \t]*(?:\.{1,3}|…))?$/i;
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
  const candidates = document.querySelectorAll('button, input, select, textarea, [role=button], a[href]');
  for (let i = 0; i < Math.min(candidates.length, 80); i++) {
    const el = candidates[i];
    if (el.matches(':disabled, [aria-disabled=true]') || el.closest('[inert], [aria-hidden=true]') || !visible(el)) continue;
    controls.push([i, el.tagName, (el.getAttribute('aria-label') || el.textContent || '').slice(0, 60)]);
  }
  return {readable:text.length > 40, busy,
    controls:controls.length ? JSON.stringify([controls, text.length, text.slice(0, 180)]) : ''};
}, 'sample');

async function waitReady(page, network, budgetMs, inflight = () => false) {
  const start = Date.now(), end = start + budgetMs;
  let idle = false, previous = '', since = start;
  // Keep the normal idle signal and its deadline. A timed-out probe cannot extend the action.
  page.waitForLoadState('networkidle', {timeout:Math.max(1, budgetMs)}).then(() => {idle = true;}, () => {});
  delete network.readable_ms;
  delete network.controls_ms;
  network.ready_early = false;
  let timer;
  const timeout = new Promise(resolve => { timer = setTimeout(() => resolve(null), budgetMs); });
  try {
    while (Date.now() < end) {
      const state = await Promise.race([page.evaluate(sample).catch(() => null), timeout]);
      const now = Date.now();
      if (state?.readable) network.readable_ms ??= now - start;
      const key = state?.readable && !state.busy ? state.controls : '';
      if (key) network.controls_ms ??= now - start;
      if (!key || previous !== key) since = now;
      previous = key;
      if (idle && !state?.busy) return;
      if (key && now - since >= 500 && !inflight()) {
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
async function recheck(page, network, inflight, budgetMs = 1200) {
  delete network.content_rechecked;
  delete network.content_may_be_incomplete;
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
    const delay = new Promise(resolve => { pause = setTimeout(() => resolve(true), 750); });
    if (!await Promise.race([expired, delay])) return;
    network.content_rechecked = true;
    if (await probe() === false && !inflight()) delete network.content_may_be_incomplete;
  } finally {
    clearTimeout(deadline);
    clearTimeout(pause);
  }
}

module.exports = {waitReady, recheck};
