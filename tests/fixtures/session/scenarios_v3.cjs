// Browser scenarios for snapshot v3, run INSIDE the online image with no network, like scenarios.cjs:
//   docker run --network=none -v sandbox:/s:ro -v tests:/t:ro --entrypoint node <image> /t/fixtures/session/scenarios_v3.cjs
// Fixtures are served through page.route (https://<anything>.test/<file>). Prints one JSON object {scenario: result};
// tests/test_snapshot_v3.py (its BELLJAR_TEST_DOCKER=1 part) asserts on it.
const fs = require('node:fs');
const path = require('node:path');
const SANDBOX = process.env.BELLJAR_SANDBOX_DIR || '/s';
const FIXTURES = process.env.BELLJAR_FIXTURE_DIR || '/t/fixtures/session';
const {chromium} = require(process.env.BELLJAR_PATCHRIGHT || '/opt/app/node_modules/patchright');
const v2 = require(path.join(SANDBOX, 'snapshot_v2.cjs'));
const v3 = require(path.join(SANDBOX, 'snapshot_v3.cjs'));

const sameSite = host => host === 'www.fixture.test' || host.endsWith('.fixture.test');

async function open(browser, name) {
  const context = await browser.newContext({serviceWorkers: 'block', acceptDownloads: false, permissions: []});
  await context.route('**/*', async route => {
    const url = new URL(route.request().url());
    if (url.hostname.endsWith('.test') && url.protocol === 'https:') {
      const file = path.join(FIXTURES, path.basename(url.pathname));
      if (fs.existsSync(file))
        return route.fulfill({status: 200, contentType: 'text/html; charset=utf-8', body: fs.readFileSync(file)});
    }
    return route.abort();
  });
  const page = await context.newPage();
  await page.goto(`https://www.fixture.test/${name}`, {waitUntil: 'load'});
  return page;
}

// What session.cjs hands the hook: a session with a CDP connection to the page.
const sessionFor = page => {
  let cdp = null;
  return {secrets: [], cdp: async () => (cdp = cdp || await page.context().newCDPSession(page))};
};

async function capture(browser, name) {
  const page = await open(browser, name);
  const started = Date.now();
  const snapshot = await v3.collectGlassView(page, sessionFor(page), {sameSite, secrets: () => []});
  return {page, snapshot, ms: Date.now() - started};
}

const compact = snapshot => ({
  raw: snapshot,  // the whole frame object, for the host's validation and renderer
  layout: snapshot.layout,
  nodes: snapshot.nodes.map(n => ({id: n.id, tag: n.tag, role: n.role, name: n.name, text: n.text, frame: n.frame,
    frame_host: n.frame_host, lh: n.lh, ov: n.ov, cg: n.cg})),
  frames: snapshot.frames,
});

const scenarios = {
  async hidden(browser) {
    const {snapshot, ms} = await capture(browser, 'v3-hidden.html');
    return {...compact(snapshot), ms};
  },
  async modal(browser) {
    const {page, snapshot, ms} = await capture(browser, 'v3-modal.html');
    // Refs inside the overlay still resolve and act, exactly as in v2.
    const target = snapshot.nodes.find(n => n.name === 'Confirm seat');
    const resolved = await v2.resolveRef(page, target.id);
    await resolved.handle.click({timeout: 3000});
    await resolved.handle.dispose();
    const clicks = await page.evaluate(() => window.__clicks, undefined, undefined, false);
    return {...compact(snapshot), ms, resolved: resolved.ok, clicks};
  },
  async combobox(browser) {
    const {snapshot, ms} = await capture(browser, 'v3-combobox.html');
    return {...compact(snapshot), ms};
  },
  async cards(browser) {
    const {page, snapshot, ms} = await capture(browser, 'v3-cards.html');
    const select = snapshot.nodes.filter(n => n.name === 'Select');
    const resolved = await v2.resolveRef(page, select[7].id);
    await resolved.handle.click({timeout: 3000});
    await resolved.handle.dispose();
    const picked = await page.evaluate(() => window.__picked, undefined, undefined, false);
    return {...compact(snapshot), ms, resolved: resolved.ok, picked};
  },
  async frames(browser) {
    const {snapshot, ms} = await capture(browser, 'v3-frames.html');
    return {...compact(snapshot), ms};
  },
  async review(browser) {
    const {snapshot, ms} = await capture(browser, 'v3-review.html');
    const page = await open(browser, 'v3-review.html');
    const plain = await v2.collectSnapshot(page, {sameSite, secrets: () => []});
    return {...compact(snapshot), ms, v2_texts: plain.nodes.filter(n => n.id[0] === 't').map(n => n.text)};
  },
  async clipped_modal(browser) {
    const {snapshot, ms} = await capture(browser, 'v3-clipped-modal.html');
    return {...compact(snapshot), ms};
  },
  async more(browser) {
    // The second review's cases: each page's v3 text next to v2's, and what got marked.
    const out = {};
    for (const name of ['v3-shell.html', 'v3-inline-roles.html', 'v3-frame-modal.html', 'v3-banner-cookie.html']) {
      const {snapshot} = await capture(browser, name);
      const page = await open(browser, name);
      const plain = await v2.collectSnapshot(page, {sameSite, secrets: () => []});
      out[name] = {...compact(snapshot), v2_texts: plain.nodes.filter(n => n.id[0] === 't' && !n.frame_host).map(n => n.text)};
      for (const context of browser.contexts()) await context.close().catch(() => {});
    }
    return out;
  },
  async flight_rows(browser) {
    // Dense result rows (the whole itinerary in the link's aria-label, about 330 characters) and a listbox with a nested toggle button.
    const {snapshot, ms} = await capture(browser, 'v3-flight-rows.html');
    return {...compact(snapshot), ms};
  },
  async v2_unchanged(browser) {
    // Without v3 the hook is plain v2: same refs, no marks, no layout report.
    const page = await open(browser, 'v3-cards.html');
    const snapshot = await v2.collectSnapshot(page, {sameSite, secrets: () => []});
    return {layout: snapshot.layout ?? null, marked: snapshot.nodes.some(n => 'cg' in n || 'ov' in n || 'lh' in n || '_p' in n),
      count: snapshot.nodes.length};
  },
};

(async () => {
  const browser = await chromium.launch({headless: true, args: ['--no-sandbox']});
  const out = {};
  for (const [name, run] of Object.entries(scenarios)) {
    try {out[name] = await run(browser);} catch (error) {out[name] = {scenario_error: String(error && error.stack || error).slice(0, 2000)};}
    for (const context of browser.contexts()) await context.close().catch(() => {});   // one scenario's pages at a time
  }
  await browser.close();
  process.stdout.write(JSON.stringify(out));
})();
