// Browser scenarios for snapshot v3, run INSIDE the online image with no network, like scenarios.cjs:
//   docker run --network=none -v sandbox:/s:ro -v tests:/t:ro --entrypoint node <image> /t/fixtures/session/scenarios_v3.cjs
// Fixtures are served through page.route (https://<anything>.test/<file>). Prints one JSON object {scenario: result};
// tests/test_snapshot_v3.py (its BELLJAR_TEST_DOCKER=1 part) asserts on it.
const path = require('node:path');
const SANDBOX = process.env.BELLJAR_SANDBOX_DIR || '/s';
const {chromium} = require(process.env.BELLJAR_PATCHRIGHT || '/opt/app/node_modules/patchright');
const v2 = require(path.join(SANDBOX, 'snapshot_v2.cjs'));
const v3 = require(path.join(SANDBOX, 'snapshot_v3.cjs'));
const {newPage} = require('./fixture_server.cjs');

const sameSite = host => host === 'www.fixture.test' || host.endsWith('.fixture.test');

async function open(browser, name) {
  const page = await newPage(browser);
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

// The scenario that only captures one fixture page.
const captured = name => async browser => {
  const {snapshot, ms} = await capture(browser, name);
  return {...compact(snapshot), ms};
};

const scenarios = {
  hidden: captured('v3-hidden.html'),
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
  combobox: captured('v3-combobox.html'),
  async cards(browser) {
    const {page, snapshot, ms} = await capture(browser, 'v3-cards.html');
    const select = snapshot.nodes.filter(n => n.name === 'Select');
    const resolved = await v2.resolveRef(page, select[7].id);
    await resolved.handle.click({timeout: 3000});
    await resolved.handle.dispose();
    const picked = await page.evaluate(() => window.__picked, undefined, undefined, false);
    return {...compact(snapshot), ms, resolved: resolved.ok, picked};
  },
  frames: captured('v3-frames.html'),
  async review(browser) {
    const {snapshot, ms} = await capture(browser, 'v3-review.html');
    const page = await open(browser, 'v3-review.html');
    const plain = await v2.collectSnapshot(page, {sameSite, secrets: () => []});
    return {...compact(snapshot), ms, v2_texts: plain.nodes.filter(n => n.id[0] === 't').map(n => n.text)};
  },
  clipped_modal: captured('v3-clipped-modal.html'),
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
  // Dense result rows (the whole itinerary in the link's aria-label, about 330 characters) and a listbox with a nested toggle button.
  flight_rows: captured('v3-flight-rows.html'),
  // A long paragraph with links, code and a struck price, and paragraphs with a hidden link or code in them.
  passage: captured('v3-passage.html'),
  // The same hidden words on a page with web components.
  component: captured('v3-component.html'),
  async passage_limits(browser) {
    const read = async html => {
      const page = await newPage(browser);
      await page.setContent(html);
      const started = Date.now();
      const snapshot = await v3.collectGlassView(page, sessionFor(page), {sameSite, secrets: () => []});
      return {snapshot, ms: Date.now() - started};
    };
    const hidden = `<s style="display:none">${'q '.repeat(20)}</s>`;
    const decoys = await read(`<p>${'q'.repeat(300_000)}${hidden.repeat(1000)}<a href="/x">z</a></p>`);
    const code = '<code>w '.repeat(140) + '<i>a</i>'.repeat(3800) + '</code>'.repeat(140);
    const nested = await read(`<p>${'word '.repeat(1190)}</p>`.repeat(52) + `<div>${code}</div>`.repeat(12));
    const deep = await read(`<p>${'<code>w '.repeat(140)}${'word '.repeat(400_000)}${'</code>'.repeat(140)}</p>`);
    const line = '<span>def</span> <span>f</span><span>(</span><span>a</span><span>):</span> <span>return</span> <span>a</span>\n';
    const listing = await read(`<pre>${line.repeat(1200)}</pre>`);
    const last = await read('<p>x</p>'.repeat(1499) + '<p>SEEN-LAST <a href="/x" style="position:absolute;left:-600px">HIDDEN-LAST</a> end</p>');
    const node = last.snapshot.nodes.at(-1);
    return {decoys: {ms: decoys.ms}, nested: {ms: nested.ms}, deep: {ms: deep.ms}, listing: {length: (listing.snapshot.nodes[0].passage || '').length},
      past_limit: {count: last.snapshot.nodes.length, text: node.text, text_cut: node.text_cut, passage: node.passage}};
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
