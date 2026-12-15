// Browser scenarios for snapshot v2, run INSIDE the pinned image with no network:
//   docker run --network=none -v sandbox:/s:ro -v tests:/t:ro --entrypoint node <image> \
//     /t/fixtures/session/scenarios.cjs
// Fixtures are served through page.route (https://<anything>.test/<file>), so there is no
// socket. Prints one JSON object {scenario: result}; tests/test_snapshot_delta.py asserts on it.
// Fixture content never leaves the container except through this JSON.
const fs = require('node:fs');
const path = require('node:path');
const SANDBOX = process.env.BELLJAR_SANDBOX_DIR || '/s';
const FIXTURES = process.env.BELLJAR_FIXTURE_DIR || '/t/fixtures/session';
const {chromium} = require(process.env.BELLJAR_PATCHRIGHT || '/opt/app/node_modules/patchright');
const v2 = require(path.join(SANDBOX, 'snapshot_v2.cjs'));
const {snapshotPage} = require(path.join(SANDBOX, 'snapshot.cjs'));

const sameSite = host => host === 'www.fixture.test' || host.endsWith('.fixture.test');

async function newPage(browser, hits) {
  const context = await browser.newContext({serviceWorkers: 'block', acceptDownloads: false, permissions: []});
  await context.route('**/*', async route => {
    const url = new URL(route.request().url());
    if (url.hostname.endsWith('.test') && url.protocol === 'https:') {
      const file = path.join(FIXTURES, path.basename(url.pathname === '/' ? '/index.html' : url.pathname));
      if (hits) hits.push(`${route.request().method()} ${url.host}${url.pathname}`);
      if (fs.existsSync(file))
        return route.fulfill({status: 200, contentType: 'text/html; charset=utf-8', body: fs.readFileSync(file)});
    }
    return route.abort();
  });
  return context.newPage();
}
const open = async (browser, name, host = 'www.fixture.test') => {
  const page = await newPage(browser);
  await page.goto(`https://${host}/${name}`, {waitUntil: 'load'});
  return page;
};
const opts = extra => ({sameSite, ...extra});
// Page scripts live in the main world; Patchright evaluates in the isolated world by default.
const main = (page, fn) => page.evaluate(fn, undefined, undefined, false);
const byName = (snapshot, name) => snapshot.nodes.find(n => n.name === name);

const scenarios = {
  async fallback(browser) {
    const results = {};
    for (const javaScriptEnabled of [true, false]) {
      const page = await browser.newPage({javaScriptEnabled});
      await page.setContent('<body><noscript>Enable scripts here<em hidden>hidden fallback</em></noscript></body>');
      const snapshot = await v2.collectSnapshot(page, opts());
      results[javaScriptEnabled ? 'on' : 'off'] = {
        text: snapshot.nodes.map(n => n.text).join(' '), html: await page.evaluate(snapshotPage)
      };
      await page.close();
    }
    return results;
  },
  async names(browser) {
    const page = await open(browser, 'accessible-name.html');
    const snapshot = await v2.collectSnapshot(page, opts());
    return {nodes: snapshot.nodes.filter(n => n.kind !== 't' && n.id.startsWith('e'))
      .map(n => ({id: n.id, role: n.role, name: n.name, tag: n.tag, label: n.label, icons: n.icons}))};
  },
  async icons(browser) {return {snapshot: await v2.collectSnapshot(await open(browser, 'etihad-icons.html'), opts())};},
  async icons_nested(browser) {return {snapshot: await v2.collectSnapshot(await open(browser, 'etihad-icons-nested.html'), opts())};},
  async hashed(browser) {return {snapshot: await v2.collectSnapshot(await open(browser, 'hashed-icon.html'), opts())};},
  async states(browser) {return {snapshot: await v2.collectSnapshot(await open(browser, 'states.html'), opts())};},
  async clobber(browser) {return {snapshot: await v2.collectSnapshot(await open(browser, 'clobber.html'), opts())};},
  async frames(browser) {return {snapshot: await v2.collectSnapshot(await open(browser, 'frames.html'), opts())};},

  async overlay(browser) {
    const page = await open(browser, 'overlay.html');
    const snapshot = await v2.collectSnapshot(page, opts());
    const target = byName(snapshot, 'Select fare');
    const resolved = await v2.resolveRef(page, target.id);
    let message = '';
    try {await resolved.handle.click({timeout: 1500});} catch (error) {message = String(error.message);}
    const clicks = await main(page, () => window.__clicks);
    await resolved.handle.dispose();
    return {ok: resolved.ok, message_has_intercept: /intercepts pointer events/.test(message), clicks};
  },

  async label_change(browser) {
    const page = await open(browser, 'label-change.html');
    const snapshot = await v2.collectSnapshot(page, opts());
    const target = byName(snapshot, 'Continue');
    const before = await v2.resolveRef(page, target.id);
    await before.handle.dispose();
    await main(page, () => {document.getElementById('b').textContent = 'Pay now';});
    const after = await v2.resolveRef(page, target.id);
    const clicks = await main(page, () => window.__clicks);
    return {before_ok: before.ok, after: {ok: after.ok, error_kind: after.error_kind, changed: after.changed}, clicks};
  },

  async password(browser) {
    const page = await open(browser, 'password-field.html');
    const snapshot = await v2.collectSnapshot(page, opts());
    return {raw: JSON.stringify(snapshot), snapshot};
  },

  async page_scan(browser) {
    const page = await open(browser, 'page-script-scan.html');
    const before = await main(page, () => window.scan());
    await main(page, () => {window.__mutations = 0;});
    const snapshot = await v2.collectSnapshot(page, opts());
    const resolved = await v2.resolveRef(page, snapshot.nodes.find(n => n.id.startsWith('e')).id);
    if (resolved.ok) await resolved.handle.dispose();
    const after = await main(page, () => window.scan());
    const mutations = await main(page, () => window.__mutations);
    const again = await v2.collectSnapshot(page, opts());
    return {
      mutations, found_before: before.found, found_after: after.found, win_hits: after.winHits,
      same_symbols: JSON.stringify(before.sym) === JSON.stringify(after.sym),
      same_window_names: JSON.stringify(before.names) === JSON.stringify(after.names),
      same_attrs: JSON.stringify(before.attrs) === JSON.stringify(after.attrs),
      same_expandos: JSON.stringify(before.own) === JSON.stringify(after.own),
      same_html: before.html === after.html,
      refs_stable: JSON.stringify(snapshot.nodes.map(n => n.id)) === JSON.stringify(again.nodes.map(n => n.id)),
      same_document: snapshot.document_id === again.document_id,
      ids: snapshot.nodes.map(n => n.id),
    };
  },

  async stale_and_monotonic(browser) {
    const page = await open(browser, 'nav1.html');
    const first = await v2.collectSnapshot(page, opts());
    const alpha = byName(first, 'Alpha');
    const second = await v2.collectSnapshot(page, opts());
    await main(page, () => window.addRow());
    await main(page, () => history.pushState({}, '', '/pushed/state?x=1'));
    const pushed = await v2.collectSnapshot(page, opts());
    const third = await v2.collectSnapshot(page, opts());
    const gamma = byName(third, 'Gamma');
    const same = (a, b) => a && b && a.id === b.id;
    const live = await v2.resolveRef(page, alpha.id);
    if (live.ok) await live.handle.dispose();
    const unknown = await v2.resolveRef(page, 'e99999');
    const malformed = await v2.resolveRef(page, '#alpha');
    const textRef = await v2.resolveRef(page, first.nodes.find(n => n.id.startsWith('t')).id);
    await page.goto('https://www.fixture.test/nav2.html', {waitUntil: 'load'});
    const stale = await v2.resolveRef(page, alpha.id);
    const fourth = await v2.collectSnapshot(page, opts());
    const alpha2 = byName(fourth, 'Alpha');
    const numbers = id => Number(id.slice(1));
    return {
      stable_in_document: same(alpha, byName(second, 'Alpha')) && same(alpha, byName(third, 'Alpha')),
      new_element_new_ref: !!gamma && !first.nodes.some(n => n.id === gamma.id),
      live_ok: live.ok, unknown: unknown.error_kind, malformed: malformed.error_kind, text_ref: textRef.error_kind,
      stale: stale.error_kind, alpha_after_nav_differs: alpha2.id !== alpha.id,
      pushstate: {same_document: pushed.document_id === first.document_id, url_changed: pushed.url !== first.url,
        alpha_ref_kept: same(alpha, byName(pushed, 'Alpha'))},
      docs: [first.document_id, second.document_id, third.document_id, fourth.document_id],
      max_before_nav: Math.max(...[first, second, third].flatMap(s => s.nodes.map(n => numbers(n.id)))),
      min_after_nav: Math.min(...fourth.nodes.map(n => numbers(n.id))),
    };
  },

  async fingerprint_moves(browser) {
    const page = await open(browser, 'form-action.html');
    const snapshot = await v2.collectSnapshot(page, opts());
    const submit = byName(snapshot, 'Search'), plain = byName(snapshot, 'Details'), pay = byName(snapshot, 'Continue');
    const result = {submit_facts: {submit: submit.submit, form: submit.form, action: submit.form_action, input_type: submit.input_type},
      plain_submit: plain.submit, form_attr_button: {form: pay.form, submit: pay.submit, action: pay.form_action}};
    const check = async (node, o) => {
      const r = await v2.resolveRef(page, node.id, o);
      if (r.ok) await r.handle.dispose();
      return {ok: r.ok, error_kind: r.error_kind, changed: r.changed};
    };
    result.unchanged = await check(submit);
    await main(page, () => {document.getElementById('f').setAttribute('action', 'https://www.fixture.test/checkout/pay');});
    result.action_swapped = await check(submit);
    await main(page, () => {document.getElementById('f').setAttribute('action', '/search');});
    result.restored = await check(submit);
    await main(page, () => {const b = document.getElementById('plain'); b.style.left = '40px'; b.style.top = '310px';});
    result.plain_small_move_non_strict = await check(plain);
    await main(page, () => {document.getElementById('plain').style.top = '700px';});
    result.plain_big_move_non_strict = await check(plain);
    result.plain_big_move_strict = await check(plain, {strict: true});
    await main(page, () => {document.getElementById('pay').style.top = '410px';});
    result.pay_small_move = await check(pay);
    await main(page, () => {document.getElementById('pay').style.top = '900px';});
    result.pay_big_move = await check(pay);
    result.expect_mismatch = await check(plain, {expect: {role: 'link'}});
    result.expect_url_mismatch = await check(submit, {expect: {url: 'https://www.fixture.test/other'}});
    return result;
  },

  async truncation(browser) {
    const page = await open(browser, 'big.html');
    const started = Date.now();
    const full = await v2.collectSnapshot(page, opts());
    const ms = Date.now() - started;
    const small = await v2.collectSnapshot(page, opts({maxBytes: 20000}));
    return {ms, full: {nodes: full.nodes.length, omitted: full.omitted, truncated: full.truncated, limited_by: full.limited_by},
      small: {nodes: small.nodes.length, omitted: small.omitted, truncated: small.truncated, limited_by: small.limited_by,
        bytes: Buffer.byteLength(JSON.stringify(small)), first_id: small.nodes[0].id}};
  },

  async redaction(browser) {
    const page = await open(browser, 'echo.html');
    const secrets = new Set(['alice-top-secret']);
    const snapshot = await v2.collectSnapshot(page, opts({redact: v2.makeRedactor(() => secrets)}));
    return {raw: JSON.stringify(snapshot), snapshot};
  },

  async fetch_snapshot(browser) {
    const page = await open(browser, 'visibility.html');
    return {html: await page.evaluate(snapshotPage)};
  },
};

(async () => {
  const wanted = process.argv.slice(2);
  const browser = await chromium.launch({headless: true, chromiumSandbox: true});
  const out = {};
  try {
    for (const [name, fn] of Object.entries(scenarios)) {
      if (wanted.length && !wanted.includes(name)) continue;
      try {out[name] = await fn(browser);} catch (error) {out[name] = {scenario_error: String(error && error.stack || error)};}
      // One context per scenario at a time keeps the 1 GiB container well inside its limit.
      for (const context of browser.contexts()) await context.close().catch(() => {});
    }
  } finally {await browser.close();}
  process.stdout.write(JSON.stringify(out));
})().catch(error => {console.error(String(error)); process.exit(1);});
