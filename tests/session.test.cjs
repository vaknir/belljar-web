// Unit tests for sandbox/session.cjs: pure helpers plus the command loop against a fake browser.
const test = require('node:test');
const assert = require('node:assert/strict');
const {EventEmitter} = require('node:events');
const path = require('node:path');
const fs = require('node:fs');
const session = require(path.join(__dirname, '../sandbox/session.cjs'));
const netGuard = require(path.join(__dirname, '../sandbox/net_guard.cjs'));
const {sameSite, belowSuffix, navVerdict, routeGuard, armCommitGuard} = require(path.join(__dirname, '../sandbox/session_guards.cjs'));
const {validateStart, capFrame, routeVerdict, newNetwork, errorKind, FRAME_CAP} = session;

const good = () => ({v: 6, url: 'https://example.com/', site: 'example.com',
  deny_hosts: {payment: ['stripe.com'], sso: [], consent: []},
  limits: {requests: 2000, connections: 400, concurrent_tunnels: 96, wall_ms: 600000}});

test('validateStart accepts the host frame and normalizes it', () => {
  const p = validateStart(good());
  assert.equal(p.url, 'https://example.com/');
  assert.deepEqual(p.deny.payment, ['stripe.com']);
  assert.equal(p.limits.wall_ms, 600000);
  assert.equal(validateStart({...good(), site: undefined, deny_hosts: undefined}).site, null);
});

test('validateStart refuses anything the host would never send', () => {
  const bad = [
    {v: 1}, {v: 2}, {v: 3}, {v: 4}, {v: 5}, {v: 7}, {v: undefined},
    {capabilities: 'payment_handoff'}, {capabilities: ['payment_handoff', 'payment_handoff']}, {capabilities: ['evaluate']},
    {capabilities: [1]}, {url: 'http://example.com/'}, {url: 'https://u:p@example.com/'}, {url: 'https://example.com:8443/'},
    {url: 'not a url'}, {url: 'https://example.com/' + 'a'.repeat(4100)}, {site: 'Example.COM'}, {site: 'a b'},
    {deny_hosts: {payment: 'stripe.com'}}, {deny_hosts: {payment: [1]}},
    {limits: {...good().limits, requests: 6001}}, {limits: {...good().limits, wall_ms: 3600001}},
    {limits: {...good().limits, connections: 0}}, {limits: {...good().limits, concurrent_tunnels: 1.5}},
    {limits: {...good().limits, requests: '2000'}}, {limits: {requests: 1}},
    {site_suffixes: 'x.example.com'}, {site_suffixes: ['example.com']}, {site_suffixes: ['x.other.com']},
    {site_suffixes: ['*.other.com']}, {site_suffixes: ['X.example.com']}, {site_suffixes: [1]},
    {site_suffixes: Array.from({length: 1001}, (_, i) => `s${i}.example.com`)}, {site: undefined, site_suffixes: ['a.example.com']},
  ];
  for (const patch of bad) assert.throws(() => validateStart({...good(), ...patch}), /Invalid session_start/, JSON.stringify(patch).slice(0, 60));
});

test('protocol v5: capabilities are granted only when asked for, and the constants match session_limits.py', () => {
  assert.equal(session.PROTOCOL_VERSION, 6);
  assert.deepEqual(session.CAPABILITIES, ['payment_handoff', 'navigate']);
  assert.deepEqual(validateStart({...good(), capabilities: ['navigate']}).capabilities, ['navigate']);
  assert.deepEqual(validateStart(good()).capabilities, []);
  assert.deepEqual(validateStart({...good(), capabilities: ['payment_handoff']}).capabilities, ['payment_handoff']);
});

test('validateStart carries the Public Suffix List rules below the site; absent means none', () => {
  assert.deepEqual(validateStart(good()).site_suffixes, []);
  const p = validateStart({...good(), site_suffixes: ['a.example.com', '*.b.example.com', '*.example.com']});
  assert.deepEqual(p.site_suffixes, ['a.example.com', '*.b.example.com', '*.example.com']);
});

test('sameSite is the exact registrable domain: a name under a suffix rule below the site is another site', () => {
  const s3 = ['s3.amazonaws.com', '*.compute.amazonaws.com'];
  assert.ok(sameSite('amazonaws.com', 'amazonaws.com', s3));
  assert.ok(sameSite('www.amazonaws.com', 'amazonaws.com', s3));
  assert.ok(!sameSite('s3.amazonaws.com', 'amazonaws.com', s3), 'the suffix itself is not the site');
  assert.ok(!sameSite('bucket.s3.amazonaws.com', 'amazonaws.com', s3));
  assert.ok(sameSite('compute.amazonaws.com', 'amazonaws.com', s3), '*.p excludes names strictly under p only');
  assert.ok(!sameSite('x.y.compute.amazonaws.com', 'amazonaws.com', s3));
  assert.ok(sameSite('fly10.emirates.com', 'emirates.com'), 'no rules: every subdomain is the site');
  assert.ok(!sameSite('emirates.com.evil.com', 'emirates.com'));
  assert.ok(!sameSite('notemirates.com', 'emirates.com'));
  assert.ok(!sameSite('', 'emirates.com'));
  assert.ok(!belowSuffix('a.example.com', undefined));
});

test('navVerdict judges every hop with the exact site: a hop to a PSL-separated name is external', () => {
  const params = {...validateStart({...good(), site: 'amazonaws.com', url: 'https://www.amazonaws.com/',
    site_suffixes: ['s3.amazonaws.com']})};
  const session = {params};
  assert.equal(navVerdict('https://www.amazonaws.com/x', params, session).allowed, true);
  assert.equal(navVerdict('https://bucket.s3.amazonaws.com/x', params, session).allowed, false);
});

test('capFrame leaves a small frame untouched', () => {
  const frame = {op: 'act_result', snapshot: {nodes: [{id: 'e1'}], html: 'x', truncated: false, omitted: 0}};
  assert.equal(capFrame(structuredClone(frame)), JSON.stringify(frame));
});

test('capFrame truncates nodes in document order, reports it, and never exceeds the cap', () => {
  const nodes = Array.from({length: 5000}, (_, i) => ({id: 'e' + i, name: 'n'.repeat(500)}));
  const frame = {op: 'act_result', outcome: 'done', snapshot: {title: 't', url: 'u', nodes, truncated: false, omitted: 0}};
  const text = capFrame(frame, 100_000);
  assert.ok(Buffer.byteLength(text) <= 100_000);
  const out = JSON.parse(text);
  assert.equal(out.error_kind, 'output_limit');
  assert.equal(out.outcome, 'done');
  assert.equal(out.snapshot.truncated, true);
  assert.equal(out.snapshot.nodes.length + out.snapshot.omitted, 5000);
  assert.deepEqual(out.snapshot.nodes.map(n => n.id), nodes.slice(0, out.snapshot.nodes.length).map(n => n.id));
  assert.ok(out.snapshot.nodes.length > 100, 'keeps as much as fits, not just a stub');
});

test('capFrame gives up passages before nodes, and that alone is not a cut page', () => {
  const nodes = Array.from({length: 100}, (_, i) => ({id: 't' + (i + 1), text: 'x', passage: 'p'.repeat(2000), passage_cut: true}));
  const out = JSON.parse(capFrame({op: 'act_result', outcome: 'done', snapshot: {title: 't', url: 'u', nodes, truncated: false, omitted: 0}}, 100_000));
  assert.equal(out.snapshot.nodes.length, 100);
  assert.ok(out.snapshot.nodes.every(n => n.passage === undefined && n.passage_cut === undefined));
  assert.deepEqual([out.error_kind, out.snapshot.truncated, out.snapshot.omitted], [undefined, false, 0]);
});

test('capFrame truncates the placeholder html at the real 2,000,000 byte cap', () => {
  const frame = {op: 'session_opened', outcome: 'done', snapshot: {title: 't', url: 'u', nodes: [], truncated: false, omitted: 0, html: 'x'.repeat(3_000_000)}};
  const text = capFrame(frame);
  assert.ok(Buffer.byteLength(text) <= FRAME_CAP);
  const out = JSON.parse(text);
  assert.equal(out.error_kind, 'output_limit');
  assert.equal(out.snapshot.truncated, true);
  assert.ok(out.snapshot.html.length > 1_900_000);
});

test('capFrame survives multibyte content and absurd non-snapshot fields', () => {
  const html = 'ש'.repeat(900_000);  // 2 bytes each, 6 bytes once JSON-escaped is not needed (raw utf8)
  const text = capFrame({op: 'x', snapshot: {title: '', url: '', nodes: [], truncated: false, omitted: 0, html}});
  assert.ok(Buffer.byteLength(text) <= FRAME_CAP);
  const text2 = capFrame({op: 'x', url: 'u'.repeat(300_000), snapshot: {title: 't', url: 'u', nodes: [{a: 'x'.repeat(10000)}], truncated: false, omitted: 0}}, 100_000);
  assert.ok(Buffer.byteLength(text2) > 0);
});

test('routeVerdict mirrors fetch rules and enforces the request budget', () => {
  const limits = {requests: 3};
  const n = newNetwork();
  assert.equal(routeVerdict({url: 'https://a.example/', method: 'GET'}, n, limits), null);
  assert.equal(routeVerdict({url: 'https://a.example/', method: 'POST'}, n, limits), null);
  assert.deepEqual(routeVerdict({url: 'https://a.example/', method: 'DELETE'}, n, limits), {kind: 'method'});
  assert.equal(n.blocked_methods, 1);
  assert.deepEqual(routeVerdict({url: 'https://a.example/', method: 'GET'}, n, limits), {kind: 'requests'});
  assert.equal(n.requests, 4);
  const m = newNetwork();
  for (const [url, kind] of [['http://a.example/', 'url'], ['https://u:p@a.example/', 'url'],
    ['https://a.example:8443/', 'url'], ['not a url', 'url'], ['wss://a.example/', 'url']]) {
    assert.deepEqual(routeVerdict({url, method: 'GET'}, m, {requests: 100}), {kind}, url);
  }
  for (const method of ['PUT', 'PATCH', 'DELETE', 'TRACE', 'CONNECT'])
    assert.deepEqual(routeVerdict({url: 'https://a.example/', method}, m, {requests: 100}), {kind: 'method'}, method);
});

test('errorKind only ever returns a fixed vocabulary', () => {
  assert.equal(errorKind(Object.assign(new Error('x'), {name: 'TimeoutError'})), 'timeout');
  assert.equal(errorKind(new Error('page.goto: net::ERR_NAME_NOT_RESOLVED at https://x')), 'net::ERR_NAME_NOT_RESOLVED');
  assert.equal(errorKind(new Error('SECRET-VALUE-123 leaked in message')), 'browser_failure');
  assert.equal(errorKind(undefined), 'browser_failure');
});

// ---- the command loop against a fake browser ------------------------------------------------------

function harness(overrides = {}, {status = 200, gotoError = null} = {}) {
  const written = [], sent = [], exits = [];
  const page = new EventEmitter();
  let routeHandler = null;
  const frame = {};
  Object.assign(page, {
    url: () => 'https://example.com/', title: async () => 'Example', mainFrame: () => frame,
    goto: async () => { if (gotoError) throw gotoError; return {status: () => status}; },
    waitForLoadState: async () => {}, waitForFunction: async () => {},
    evaluate: async () => '<p>placeholder html</p>',
  });
  const context = Object.assign(new EventEmitter(), {
    route: async (pattern, fn) => { routeHandler = fn; }, routeWebSocket: async () => {}, newPage: async () => page,
  });
  const browser = {closed: false, newContext: async () => context, close: async function () { this.closed = true; }};
  const proxy = {listen: (p, h, cb) => cb(), address: () => ({port: 1}), close: () => {}};
  const input = {close: () => { input.closedCalled = true; }};
  const ctx = {
    send: m => sent.push(m), sockets: new Map(), proxy, input, stdin: {destroy: () => {}},
    stdout: {write: (text, cb) => { written.push(JSON.parse(text)); cb && cb(); }},
    exit: code => exits.push(code), setConnectionLimit: n => { ctx.connectionLimit = n; },
    startDisplay: async () => ({kill: () => { ctx.displayKilled = true; }}),
    chromium: {launch: async options => { ctx.launchOptions = options; return browser; }},
  };
  const handle = session.startSession(ctx, good(), {...session.placeholderHooks, ...overrides});
  const settle = async (predicate = () => true) => {
    for (let i = 0; i < 200 && !predicate(); i++) await new Promise(r => setImmediate(r));
  };
  return {ctx, handle, page, browser, written, sent, exits, settle, route: req => routeHandler(req),
    context, frame};
}

test('open: launches sandboxed browser, announces ready, returns placeholder snapshot', async () => {
  const h = harness();
  await h.settle(() => h.written.length);
  assert.deepEqual(h.sent[0], {op: 'ready', v: 6, capabilities: []});
  assert.equal(h.written[0].op, 'session_opened');
  assert.equal(h.written[0].outcome, 'done');
  assert.equal(h.written[0].snapshot.html, '<p>placeholder html</p>');
  assert.equal(h.written[0].snapshot.title, 'Example');
  assert.equal(h.written[0].http_status, 200);
  assert.equal(h.written[0].network.navigation_attempts, 1);
  assert.equal(h.ctx.connectionLimit, 400 + 16);
  const args = h.ctx.launchOptions.args;
  assert.ok(args.includes('--disable-features=BackForwardCache'), 'spike a: bfcache makes goBack hang');
  assert.ok(args.includes('--disable-quic'));
  assert.equal(h.ctx.launchOptions.chromiumSandbox, true);
  assert.equal(h.ctx.launchOptions.headless, false);
  assert.match(h.ctx.launchOptions.proxy.server, /^http:\/\/127\.0\.0\.1:\d+$/);
  await h.handle.session.shutdown(0);
});

test('open failure frames use a fixed vocabulary and exit', async () => {
  for (const [opts, kind] of [[{status: 403}, 'http_error'], [{status: 429}, 'rate_limited'],
    [{gotoError: new Error('net::ERR_CONNECTION_REFUSED at https://x TOPSECRET')}, 'net::ERR_CONNECTION_REFUSED'],
    [{gotoError: Object.assign(new Error('boom TOPSECRET'), {name: 'Weird'})}, 'browser_failure']]) {
    const h = harness({}, opts);
    await h.settle(() => h.exits.length);
    assert.equal(h.written[0].op, 'session_opened');
    assert.equal(h.written[0].outcome, 'failed');
    assert.equal(h.written[0].error_kind, kind);
    assert.ok(!JSON.stringify(h.written).includes('TOPSECRET'));
    assert.deepEqual(h.exits, [1]);
  }
});

test('act and snapshot are seq-correlated; the stub dispatcher fails closed with a fixed kind', async () => {
  const h = harness();
  await h.settle(() => h.written.length);
  await h.handle.onFrame({op: 'act', seq: 1, action: {type: 'click', ref: 'e1'}});
  assert.equal(h.written[1].op, 'act_result');
  assert.equal(h.written[1].seq, 1);
  assert.equal(h.written[1].outcome, 'failed');
  assert.equal(h.written[1].error_kind, 'not_implemented');
  await h.handle.onFrame({op: 'snapshot', seq: 2});
  assert.equal(h.written[2].seq, 2);
  assert.equal(h.written[2].outcome, 'done');
  assert.equal(h.written[2].snapshot.html, '<p>placeholder html</p>');
  await h.handle.session.shutdown(0);
});

test('hooks: act and snapshot overrides plug in, exceptions never leak their message', async () => {
  const h = harness({
    act: async (page, s, frame) => { if (frame.action.type === 'boom') throw new Error('SECRET-xyz'); return {outcome: 'done', navigated: true}; },
    snapshot: async () => ({title: 'v2', url: 'u', nodes: [{id: 'e1'}], truncated: false, omitted: 0}),
  });
  await h.settle(() => h.written.length);
  assert.equal(h.written[0].snapshot.title, 'v2');
  await h.handle.onFrame({op: 'act', seq: 1, action: {type: 'back'}});
  assert.equal(h.written[1].outcome, 'done');
  assert.equal(h.written[1].navigated, true);
  await h.handle.onFrame({op: 'act', seq: 2, action: {type: 'boom'}});
  assert.equal(h.written[2].error_kind, 'browser_failure');
  assert.ok(!JSON.stringify(h.written).includes('SECRET-xyz'));
  await h.handle.session.shutdown(0);
});

test('a result for a Chromium error page carries nothing from it, whichever of the two addresses says so', async () => {
  const site = 'https://example.com/', error = 'chrome-error://chromewebdata/';
  for (const [pageUrl, snapshotUrl, shown] of [[error, site, false], [site, error, false], [site, site, true]]) {
    const h = harness({snapshot: async () => ({title: 'Privacy error', url: snapshotUrl, nodes: [{id: 'e1', name: 'Proceed'}],
      truncated: false, omitted: 0})});
    await h.settle(() => h.written.length);
    h.page.url = () => pageUrl;
    await h.handle.onFrame({op: 'snapshot', seq: 1});
    const {snapshot} = h.written[1];
    assert.equal(snapshot.nodes.length, shown ? 1 : 0, `${pageUrl} ${snapshotUrl}`);
    assert.equal(JSON.stringify(snapshot).includes('Pr'), shown, JSON.stringify(snapshot));
    if (!shown) assert.equal(snapshot.url, error);
    await h.handle.session.shutdown(0);
  }
});

test('a result frame over the 2,000,000 byte cap is truncated with output_limit, not a crash', async () => {
  const h = harness({snapshot: async () => ({title: 't', url: 'u', nodes: [], truncated: false, omitted: 0, html: 'y'.repeat(3_000_000)})});
  await h.settle(() => h.written.length);
  assert.equal(h.written[0].error_kind, 'output_limit');
  assert.equal(h.written[0].snapshot.truncated, true);
  await h.handle.onFrame({op: 'snapshot', seq: 1});
  assert.equal(h.written[1].error_kind, 'output_limit');
  assert.equal(h.exits.length, 0);
  await h.handle.session.shutdown(0);
});

test('protocol errors end the session: bad seq, replayed seq, unknown op, concurrent frame, frame before open', async () => {
  for (const frames of [[{op: 'act', seq: 2}], [{op: 'act', seq: 1}, {op: 'act', seq: 1}], [{op: 'wat', seq: 1}],
    [{op: 'act', seq: '1'}], [{op: 'act'}]]) {
    const h = harness();
    await h.settle(() => h.written.length);
    for (const f of frames) await h.handle.onFrame(f);
    assert.ok(h.sent.some(m => m.op === 'error'), JSON.stringify(frames));
    assert.deepEqual(h.exits, [1]);
  }
  const early = harness({snapshot: () => new Promise(() => {})});  // open never completes
  await early.settle();
  await early.handle.onFrame({op: 'act', seq: 1});
  assert.ok(early.sent.some(m => m.op === 'error'));
  assert.deepEqual(early.exits, [1]);
});

test('(a) EOF on stdin closes the browser and exits; session_close replies then exits', async () => {
  const eof = harness();
  await eof.settle(() => eof.written.length);
  await eof.handle.onEof();
  assert.equal(eof.browser.closed, true);
  assert.equal(eof.ctx.displayKilled, true);
  assert.equal(eof.ctx.input.closedCalled, true);
  assert.deepEqual(eof.exits, [0]);

  const closed = harness();
  await closed.settle(() => closed.written.length);
  await closed.handle.onFrame({op: 'session_close'});
  assert.equal(closed.written.at(-1).op, 'session_closed');
  assert.equal(typeof closed.written.at(-1).network.requests, 'number');
  assert.equal(closed.browser.closed, true);
  assert.deepEqual(closed.exits, [0]);
  await closed.handle.onFrame({op: 'act', seq: 1});  // after closing: ignored, no second exit
  assert.deepEqual(closed.exits, [0]);
});

// A Playwright route that records abort/continue; `request` overrides what its request answers (a main-frame document GET).
function fakeRoute(url, request = {}) {
  const o = {aborted: false, continued: false};
  const r = {url: () => url, method: () => 'GET', resourceType: () => 'document', isNavigationRequest: () => true,
    frame: () => ({parentFrame: () => null}), ...request};
  o.route = {request: () => r, abort: async () => { o.aborted = true; }, continue: async () => { o.continued = true; }};
  return o;
}

// Sends act 1 (a click) and, once the hook holds it, runs the container's 25 s per-action cap out on it.
async function capTheAct(h, t, held) {
  const first = h.handle.onFrame({op: 'act', seq: 1, action: {type: 'click', ref: 'e1'}});
  await h.settle(held);
  t.mock.timers.tick(25_000);
  await first;
}

test('(b) the in-container wall timer exits at wall_ms + 30 s whatever the host does', async t => {
  t.mock.timers.enable({apis: ['setTimeout']});
  const h = harness();
  t.mock.timers.tick(600000 + 29000);
  assert.deepEqual(h.exits, []);
  t.mock.timers.tick(1500);
  await h.settle(() => h.exits.length);
  assert.deepEqual(h.exits, [3]);
});

test('request budget: aborts the overflowing request, announces exhaustion once', async () => {
  const h = harness();
  await h.settle(() => h.written.length);
  const req = (url = 'https://example.com/x', method = 'GET') =>
    fakeRoute(url, {method: () => method, resourceType: () => 'xhr', isNavigationRequest: () => false});
  const ok = req();
  await h.route(ok.route);
  assert.equal(ok.continued, true);
  h.handle.session.network.requests = 2000;  // budget is 2000
  const over = req(), over2 = req();
  await h.route(over.route);
  await h.route(over2.route);
  assert.equal(over.aborted && over2.aborted, true);
  assert.equal(h.sent.filter(m => m.op === 'budget_exhausted').length, 1);
  assert.deepEqual(h.sent.find(m => m.op === 'budget_exhausted'), {op: 'budget_exhausted', kind: 'requests'});
  const put = req('https://example.com/x', 'PUT');
  h.handle.session.network.requests = 0; h.handle.session.budgetSpent = false;
  await h.route(put.route);
  assert.equal(put.aborted, true);
  assert.equal(h.handle.session.network.blocked_methods, 1);
  await h.handle.session.shutdown(0);
});

test('redirect hops are counted against the request budget even though route never sees them', async () => {
  const h = harness();
  await h.settle(() => h.written.length);
  const before = h.handle.session.network.requests;
  const req = redirected => ({redirectedFrom: () => redirected, resourceType: () => 'document', isNavigationRequest: () => false, frame: () => h.frame});
  h.page.emit('request', req({}));
  h.page.emit('request', req(null));
  assert.equal(h.handle.session.network.requests, before + 1);
  assert.equal(h.handle.session.network.redirect_hops, 1);
  h.handle.session.network.requests = 2000;
  h.page.emit('request', req({}));
  assert.ok(h.sent.some(m => m.op === 'budget_exhausted'));
  await h.handle.session.shutdown(0);
});

test('routeGuard and mainFrameNavigated hooks are called with the documented arguments', async () => {
  const calls = [];
  const h = harness({
    routeGuard: info => { calls.push(['guard', info.url, info.method]); return info.url.includes('stripe') ? 'payment' : null; },
    mainFrameNavigated: url => calls.push(['nav', url]),
  });
  await h.settle(() => h.written.length);
  const bad = fakeRoute('https://js.stripe.com/v3'), fine = fakeRoute('https://example.com/');
  await h.route(bad.route); await h.route(fine.route);
  assert.equal(bad.aborted, true);
  assert.equal(fine.aborted, false);
  h.page.emit('framenavigated', {url: () => 'https://example.com/next', __proto__: h.frame});
  assert.deepEqual(calls.filter(c => c[0] === 'guard').map(c => c[1]), ['https://js.stripe.com/v3', 'https://example.com/']);
  await h.handle.session.shutdown(0);
});

test('online.cjs: one-shot readiness is independent of the session branch', () => {
  const source = fs.readFileSync(path.join(__dirname, '../sandbox/online.cjs'), 'utf8');
  const startBranch = source.slice(source.indexOf("if (m.op === 'start')"), source.indexOf("if (m.op === 'session_start')"));
  assert.match(startBranch, /run\(m\.url, m\.adaptive_ready === true\)/);
  assert.ok(!startBranch.includes('session'), 'start branch must not know about sessions');
  assert.ok(source.includes("require('./session.cjs')"));
  assert.ok(!/^const .*require\('\.\/session\.cjs'\)/m.test(source), 'session.cjs must be loaded lazily');
});

test('a second frame while an action is in flight is a protocol error (the host never pipelines)', async () => {
  let release;
  const h = harness({act: () => new Promise(resolve => { release = resolve; })});
  await h.settle(() => h.written.length);
  const first = h.handle.onFrame({op: 'act', seq: 1});
  await h.settle(() => release);
  await h.handle.onFrame({op: 'act', seq: 2});
  assert.ok(h.sent.some(m => m.op === 'error'));
  assert.deepEqual(h.exits, [1]);
  release({outcome: 'done'});
  await first;
});

test('a session tells its page that the browser is online BEFORE the page is loaded, and can say it again', async () => {
  const order = [];
  const h = harness();
  h.context.newCDPSession = async () => ({send: async (method, params) => { order.push([method, params]); }});
  const goto = h.page.goto;
  h.page.goto = async (...args) => { order.push(['goto']); return goto.apply(h.page, args); };
  await h.settle(() => h.written.length);
  assert.equal(h.written[0].outcome, 'done');
  const stated = order.findIndex(([method]) => method === netGuard.ONLINE_COMMAND);
  const loaded = order.findIndex(([method]) => method === 'goto');
  assert.ok(stated >= 0 && loaded > stated, JSON.stringify(order.map(([method]) => method)));
  assert.deepEqual(order[stated][1], netGuard.ONLINE_CONDITIONS);
  // What session_handoff.cjs calls after it detaches a DevTools session of its own (the detach undoes the override).
  const before = order.filter(([method]) => method === netGuard.ONLINE_COMMAND).length;
  assert.equal(await h.handle.session.restateOnline(), true);
  assert.equal(order.filter(([method]) => method === netGuard.ONLINE_COMMAND).length, before + 1);
  await h.handle.session.shutdown(0);

  const deaf = harness();
  deaf.context.newCDPSession = async () => { throw new Error('no DevTools session'); };
  await deaf.settle(() => deaf.written.length);
  assert.equal(deaf.written[0].outcome, 'done', 'best effort: the page reads "offline" as before, the session is not refused');
  assert.equal(await deaf.handle.session.restateOnline(), false);
  await deaf.handle.session.shutdown(0);
});

test('redirectGuard: undefined installs no CDP interceptor; set, it fails denied hops and continues the rest', async () => {
  const none = harness();
  const noneCdp = [];   // the page's online state is a CDP call too (net_guard.cjs stateOnline): only the interceptor must be absent
  none.context.newCDPSession = async () => ({send: async method => { noneCdp.push(method); }});
  await none.settle(() => none.written.length);
  assert.equal(none.written[0].outcome, 'done');
  assert.ok(!noneCdp.includes('Fetch.enable'), 'no redirect guard: no interceptor');
  await none.handle.session.shutdown(0);

  const sentCdp = [];
  const cdp = Object.assign(new EventEmitter(), {send: async (method, params) => { sentCdp.push([method, params]); }});
  const h = harness({redirectGuard: info => new URL(info.to).hostname === 'pay.example' ? 'payment_host' : null});
  h.context.newCDPSession = async () => cdp;
  await h.settle(() => h.written.length);
  assert.deepEqual(sentCdp.find(([method]) => method === 'Fetch.enable'),
    ['Fetch.enable', {patterns: [{urlPattern: '*', requestStage: 'Response'}]}]);
  const paused = (id, status, location, url = 'https://example.com/a') => cdp.emit('Fetch.requestPaused', {
    requestId: id, responseStatusCode: status, resourceType: 'Fetch',
    request: {url, method: 'POST'}, responseHeaders: location ? [{name: 'Location', value: location}] : []});
  paused('r1', 307, 'https://pay.example/charge');      // denied hop
  paused('r2', 302, '/next');                             // allowed redirect
  paused('r3', 200, null);                                // ordinary response
  paused('r4', 302, 'http://[bad');                       // unparsable Location: fail closed
  await h.settle(() => sentCdp.filter(([, p]) => p && p.requestId).length >= 4);
  const by = id => sentCdp.filter(([, p]) => p && p.requestId === id).map(([m]) => m);
  assert.deepEqual(by('r1'), ['Fetch.failRequest']);
  assert.deepEqual(by('r2'), ['Fetch.continueResponse']);
  assert.deepEqual(by('r3'), ['Fetch.continueResponse']);
  assert.deepEqual(by('r4'), ['Fetch.failRequest']);
  assert.equal(h.handle.session.network.blocked_redirects, 2);
  // a throwing guard fails the hop rather than letting it through
  const boom = harness({redirectGuard: () => { throw new Error('policy bug'); }});
  const cdp2 = Object.assign(new EventEmitter(), {sent: [], send: async function (m, p) { this.sent.push([m, p]); }});
  boom.context.newCDPSession = async () => cdp2;
  await boom.settle(() => boom.written.length);
  cdp2.emit('Fetch.requestPaused', {requestId: 'x', responseStatusCode: 301, request: {url: 'https://example.com/', method: 'GET'},
    responseHeaders: [{name: 'location', value: 'https://example.org/'}]});
  await boom.settle(() => cdp2.sent.some(([m]) => m === 'Fetch.failRequest'));
  assert.deepEqual(cdp2.sent.filter(([m]) => !['Fetch.enable', 'Page.getFrameTree', 'Page.enable', netGuard.ONLINE_COMMAND].includes(m)).map(([m]) => m), ['Fetch.failRequest']);
  await h.handle.session.shutdown(0);
  await boom.handle.session.shutdown(0);
});

test('popups: closed, same-site https followed in the main page, anything else only reported', async () => {
  const h = harness();
  await h.settle(() => h.written.length);
  const s = h.handle.session;
  const gotos = [];
  h.page.goto = async url => { gotos.push(url); };
  const popup = url => { const p = {closed: false, url: () => url, close: async () => { p.closed = true; }}; return p; };
  const same = popup('https://example.com/offer');
  await s.handlePopup(same, h.page);
  assert.equal(same.closed, true);
  assert.deepEqual(s.popup, {host: 'example.com', followed: true});
  assert.deepEqual(gotos, ['https://example.com/offer']);
  gotos.length = 0;
  const other = popup('https://ads.example.net/x');
  await s.handlePopup(other, h.page);
  assert.equal(other.closed, true);
  assert.deepEqual(s.popup, {host: 'ads.example.net', followed: false});
  assert.deepEqual(s.blockedNavigation, {host: 'ads.example.net', category: null, via: 'popup', resource_type: null});
  assert.deepEqual(gotos, []);
  const pay = popup('https://js.stripe.com/pop');
  await s.handlePopup(pay, h.page);
  assert.equal(s.popup.followed, false);
  assert.deepEqual(gotos, []);
  await h.handle.session.shutdown(0);
});

test('downloads: cancelled and counted once each, from the page and from a new window, also one held for the user', async () => {
  const h = harness();
  await h.settle(() => h.written.length);
  assert.equal(h.written[0].network.downloads_cancelled, 0);
  const cancelled = [];
  const download = (name, fails) => ({cancel: async () => { cancelled.push(name); if (fails) throw new Error('already gone'); }});
  h.page.emit('download', download('main'));
  await h.handle.onFrame({op: 'snapshot', seq: 1});
  assert.equal(h.written[1].network.downloads_cancelled, 1);
  const popup = () => Object.assign(new EventEmitter(), {url: () => 'about:blank', close: async () => {}});
  const window1 = popup();
  h.context.emit('page', window1);
  window1.emit('download', download('popup', true));
  const s = h.handle.session, held = popup();
  s.handoff = {wantsPopup: () => true, holdPopup: async () => {}};
  h.context.emit('page', held);
  s.handoff = null;
  held.emit('download', download('held'));
  await h.handle.onFrame({op: 'snapshot', seq: 2});
  assert.equal(h.written[2].network.downloads_cancelled, 3);
  assert.deepEqual(cancelled, ['main', 'popup', 'held']);
  await s.shutdown(0);
});

test('redirect gate: only a Document request of the main frame is a main-frame hop (live bug: Etihad pixel redirect)', async () => {
  const seen = [];
  const cdp = Object.assign(new EventEmitter(), {sent: [], send: async function (method, params) {
    this.sent.push([method, params]);
    if (method === 'Page.getFrameTree') return {frameTree: {frame: {id: 'MAIN'}}};
  }});
  const h = harness({redirectGuard: info => { seen.push(info); return info.isMainFrame ? 'external_navigation' : null; }});
  h.context.newCDPSession = async () => cdp;
  await h.settle(() => h.written.length);
  const hop = (id, resourceType, frameId) => cdp.emit('Fetch.requestPaused', {requestId: id, responseStatusCode: 302,
    resourceType, frameId, request: {url: 'https://example.com/p', method: 'GET'},
    responseHeaders: [{name: 'Location', value: 'https://www.google.com/x'}]});
  hop('a', 'Image', 'MAIN');      // a tracking pixel of the main frame that redirects off-site: allowed
  hop('b', 'Document', 'MAIN');   // the page itself: judged as a navigation
  hop('c', 'Document', 'CHILD');  // an iframe document: not the main frame
  await h.settle(() => cdp.sent.filter(([m]) => m.startsWith('Fetch.') && m !== 'Fetch.enable').length >= 3);
  assert.deepEqual(seen.map(i => i.isMainFrame), [false, true, false]);
  const by = id => cdp.sent.filter(([, p]) => p && p.requestId === id).map(([m]) => m);
  assert.deepEqual([by('a'), by('b'), by('c')], [['Fetch.continueResponse'], ['Fetch.failRequest'], ['Fetch.continueResponse']]);
  await h.handle.session.shutdown(0);
});

test('B2: after an action blows its cap the next act is refused until the old one settles (no shared windows)', async t => {
  t.mock.timers.enable({apis: ['setTimeout']});
  let release, calls = 0;
  const h = harness({act: () => { calls++; return calls === 1 ? new Promise(resolve => { release = resolve; }) : {outcome: 'done'}; }});
  await h.settle(() => h.written.length);
  await capTheAct(h, t, () => release);
  assert.deepEqual([h.written[1].outcome, h.written[1].error_kind], ['failed', 'timeout']);
  await h.handle.onFrame({op: 'act', seq: 2, action: {type: 'click', ref: 'e1'}});
  assert.deepEqual([h.written[2].outcome, h.written[2].error_kind], ['failed', 'timeout']);
  assert.equal(calls, 1, 'the second act never reached the hook while the first was still running');
  release({outcome: 'done'});
  await h.settle(() => !h.handle.session.lateAct);
  await h.handle.onFrame({op: 'act', seq: 3, action: {type: 'click', ref: 'e1'}});
  assert.equal(calls, 2, 'once the old action settled, actions run again');
  assert.equal(h.exits.length, 0);
  await h.handle.session.shutdown(0);
});

test('L3: with an unknown main frame id every Document hop is judged as a main-frame hop', async () => {
  const seen = [];
  const cdp = Object.assign(new EventEmitter(), {sent: [], send: async function (method, params) { this.sent.push([method, params]); }});
  const h = harness({redirectGuard: info => { seen.push(info.isMainFrame); return null; }});
  h.context.newCDPSession = async () => cdp;   // Page.getFrameTree answers nothing: id stays unknown
  await h.settle(() => h.written.length);
  const hop = (id, resourceType) => cdp.emit('Fetch.requestPaused', {requestId: id, responseStatusCode: 302, resourceType,
    frameId: 'SOMETHING', request: {url: 'https://example.com/p', method: 'GET'},
    responseHeaders: [{name: 'Location', value: 'https://www.google.com/x'}]});
  hop('a', 'Document'); hop('b', 'Image');
  await h.settle(() => seen.length >= 2);
  assert.deepEqual(seen, [true, false]);
  await h.handle.session.shutdown(0);
});

test('online.cjs refuses {op:start} after session_start (one mode per container)', () => {
  const vm = require('node:vm');
  const input = new EventEmitter();
  const proxy = new EventEmitter();
  const stdout = new EventEmitter();
  const sent = [], exits = [];
  stdout.write = text => { sent.push(JSON.parse(text)); return true; };
  const started = [];
  const context = {
    require: name => {
      if (name === 'node:http') return {createServer: () => proxy};
      if (name === 'node:readline') return {createInterface: () => input};
      if (name === './snapshot.cjs') return {snapshotPage: () => ''};
      if (name === './session.cjs') return {startSession: (ctx, m) => { started.push(m.op); return {onFrame() {}, onEof() {}}; }};
      if (name === 'patchright') return {chromium: {}};
      return require(name);
    },
    process: {stdin: {}, stdout, exit: code => exits.push(code)},
    Buffer, URL, setInterval, clearInterval, setTimeout, clearTimeout,
  };
  vm.runInNewContext(fs.readFileSync(path.join(__dirname, '../sandbox/online.cjs'), 'utf8'), context);
  input.emit('line', JSON.stringify({op: 'session_start', v: 6}));
  assert.deepEqual(started, ['session_start']);
  input.emit('line', JSON.stringify({op: 'start', url: 'https://example.com/'}));
  assert.deepEqual(sent, [{op: 'error'}]);
  assert.deepEqual(exits, [1]);
});

// ---- review round 2 ---------------------------------------------------------------------------

test('S2: a request whose frame() throws (a popup\'s first navigation) neither kills the session nor skips the guards', async () => {
  const h = harness({routeGuard: (info, s) => routeGuard(info, s)});
  await h.settle(() => h.written.length);
  const outcome = fakeRoute('https://example.com/popup', {frame: () => { throw new Error('Request is not associated with a frame'); }});
  await h.route(outcome.route);                              // must not throw
  assert.equal(outcome.continued, true, 'judged as a main-frame hop of the same site: allowed');
  assert.equal(h.exits.length, 0);
  h.page.emit('request', {redirectedFrom: () => null, resourceType: () => 'document', isNavigationRequest: () => true,
    frame: () => { throw new Error('no frame'); }});         // the request listener must survive it too
  h.page.emit('requestfinished', {isNavigationRequest: () => true, frame: () => { throw new Error('no frame'); }});
  assert.equal(h.exits.length, 0);
  // while a commit guard is armed the same request is refused
  h.handle.session.commit = {blocked: 0, reported: 0, commitsAtArm: 0, acts: 0, token: 1};
  outcome.continued = false;
  await h.route(outcome.route);
  assert.equal(outcome.aborted, true);
  assert.equal(h.handle.session.commit.blocked, 1);
  await h.handle.session.shutdown(0);
});

test('S3: a one-letter or host-like secret corrupts no protocol field of the result frame (op, seq, ids, kinds)', async () => {
  for (const secret of ['e', '1', 'example', '0123', 'act_result', 'done']) {
    const h = harness({snapshot: async () => ({title: 't ' + secret, url: 'https://example.com/p' + secret,
      nodes: [{id: 'e41', tag: 'button', role: 'button', name: 'go ' + secret}], truncated: false, omitted: 0})});
    await h.settle(() => h.written.length);
    h.handle.session.secrets.add(secret);
    await h.handle.onFrame({op: 'act', seq: 1, action: {type: 'click', ref: 'e41'}});
    const frame = h.written[1];
    assert.equal(frame.op, 'act_result', secret);
    assert.equal(frame.seq, 1);
    assert.ok(['done', 'failed'].includes(frame.outcome));
    assert.equal(frame.snapshot.nodes[0].id, 'e41', 'refs are never rewritten');
    assert.equal(frame.snapshot.nodes[0].tag, 'button');
    assert.ok(frame.url.startsWith('https://example.com/'), 'the host part of a URL stays parseable: ' + frame.url);
    assert.doesNotThrow(() => new URL(frame.url));
    await h.handle.session.shutdown(0);
  }
});

test('late act extras: blocks of a timed-out action are reported in ITS frame and not lost to the late finish', async t => {
  t.mock.timers.enable({apis: ['setTimeout']});
  let release;
  const h = harness({act: async (page, s) => {
    s.commit = {blocked: 2, reported: 0, commitsAtArm: 0, acts: 0, token: 1};
    await new Promise(resolve => { release = resolve; });
    return {outcome: 'done'};
  }});
  await h.settle(() => h.written.length);
  await capTheAct(h, t, () => release);
  assert.deepEqual([h.written[1].error_kind, h.written[1].blocked_state_changes], ['timeout', 2]);
  release();                                                      // the late action finishes afterwards
  await h.settle(() => !h.handle.session.lateAct);
  assert.equal(h.handle.session.commit.reported, 2, 'marked reported only when the frame was built');
  await h.handle.session.shutdown(0);
});

test('round 3: blocks a capped action causes AFTER its frame was built are reported by the NEXT frame', async t => {
  t.mock.timers.enable({apis: ['setTimeout']});
  let release, calls = 0;
  const h = harness({act: async (page, s) => {
    calls++;
    if (calls === 1) {
      s.commit = {blocked: 1, reported: 0, commitsAtArm: 0, acts: 0, token: 1};
      await new Promise(resolve => { release = resolve; });
      s.commit.blocked += 2;                                  // the action finishes late and a request is blocked
    }
    return {outcome: 'done'};
  }});
  await h.settle(() => h.written.length);
  await capTheAct(h, t, () => release);
  assert.deepEqual([h.written[1].error_kind, h.written[1].blocked_state_changes], ['timeout', 1]);
  release();
  await h.settle(() => !h.handle.session.lateAct);
  await h.handle.onFrame({op: 'act', seq: 2, action: {type: 'scroll'}});
  const next = h.written[2];
  assert.equal(next.op, 'act_result');
  assert.equal(next.blocked_state_changes, 2, 'the late blocks are in the frame built next, not lost and not read by the action');
  await h.handle.onFrame({op: 'act', seq: 3, action: {type: 'scroll'}});
  assert.equal(h.written[3].blocked_state_changes, 0, 'and reported exactly once');
  await h.handle.session.shutdown(0);
});

test('round 3: login mode ends when the act ends, even one that blew its cap', async t => {
  t.mock.timers.enable({apis: ['setTimeout']});
  let release;
  const h = harness({act: async (page, s) => {
    s.commit = {blocked: 0, reported: 0, commitsAtArm: 0, acts: 0, token: 1, loginMode: true, loginPosts: 0};
    await new Promise(resolve => { release = resolve; });
    return {outcome: 'done'};
  }});
  await h.settle(() => h.written.length);
  await capTheAct(h, t, () => release);
  assert.equal(h.handle.session.commit.loginMode, false, 'a late login act cannot keep its exemption');
  release();
  await h.settle(() => !h.handle.session.lateAct);
  await h.handle.session.shutdown(0);
});

function cdpHarness() {
  const cdp = Object.assign(new EventEmitter(), {send: async () => {}});
  const h = harness();
  h.context.newCDPSession = async () => cdp;
  const mainNav = () => ({redirectedFrom: () => null, resourceType: () => 'document', isNavigationRequest: () => true,
    frame: () => h.frame});
  const playwrightNav = url => { h.frame.url = () => url; h.page.emit('framenavigated', h.frame); };
  const documentCommit = () => cdp.emit('Page.frameNavigated', {frame: {id: 'main'}});   // CDP: a real main-frame commit
  return {h, cdp, mainNav, playwrightNav, documentCommit};
}

test('round 5: only a CDP document commit counts: pushState, hash changes and navigations that never commit do not', async () => {
  const {h, cdp, mainNav, playwrightNav, documentCommit} = cdpHarness();
  await h.settle(() => h.written.length);
  const s = h.handle.session;
  assert.equal(s.docCommitsViaCdp, true);
  h.page.emit('request', mainNav()); documentCommit(); playwrightNav('https://example.com/');
  assert.equal(s.docCommits, 1);
  cdp.emit('Page.frameNavigated', {frame: {id: 'child', parentId: 'main'}});          // an iframe's commit is not the page's
  assert.equal(s.docCommits, 1, 'a subframe commit does not count');
  s.commit = {blocked: 0, reported: 0, commitsAtArm: 1, acts: 0, token: 1, loginMode: true, loginPosts: 0, loginForm: false};
  playwrightNav('https://example.com/#/step2');                         // pushState / hash: Playwright reports it, CDP does not
  assert.equal(s.docCommits, 1, 'same-document navigation is not a document commit');
  assert.equal(s.navCommits, 2, '(settle still sees it as a navigation)');
  assert.equal(s.commit.loginMode, true, 'an SPA that pushState()s before its fetch POST keeps its login window');
  h.page.emit('request', mainNav());                                     // a navigation that NEVER commits (204, download, our abort)
  playwrightNav('https://example.com/#/step3');                         // ...followed by a pushState
  assert.equal(s.docCommits, 1, 'a request without a commit followed by pushState is not a document commit');
  assert.equal(s.commit.loginMode, true);
  h.page.emit('request', mainNav()); documentCommit(); playwrightNav('https://example.com/next');
  assert.equal(s.docCommits, 2);
  assert.equal(s.commit.loginMode, false, 'the first real document commit re-arms the full guard');
  await s.shutdown(0);
});

test('round 5: a hash-only navigation does not end a flagged guard at the next act', async () => {
  const {h, mainNav, playwrightNav, documentCommit} = cdpHarness();
  await h.settle(() => h.written.length);
  const s = h.handle.session;
  h.page.emit('request', mainNav()); documentCommit(); playwrightNav('https://example.com/');
  const guard = require(path.join(__dirname, '../sandbox/session_guards.cjs'));
  guard.armCommitGuard(s, true);
  const armed = s.commit;
  playwrightNav('https://example.com/#only-a-hash');                    // no CDP document commit
  guard.armCommitGuard(s, false);                                        // the next act frame
  assert.equal(s.commit, armed, 'still armed: a same-document navigation is not a commit');
  h.page.emit('request', mainNav()); documentCommit(); playwrightNav('https://example.com/real');
  guard.armCommitGuard(s, false);
  assert.equal(s.commit, null, 'a real commit and a later act end it');
  await s.shutdown(0);
});

test('round 5: the login window reports the POSTs it let through (login_posts) in the frame of its act', async () => {
  const guard = require(path.join(__dirname, '../sandbox/session_guards.cjs'));
  let posts = 1;
  const h = harness({act: async (page, s) => {
    guard.armCommitGuard(s, false, {loginSubmit: true});
    for (let i = 0; i < posts; i++)
      guard.routeGuard({url: 'https://example.com/api/login', method: 'POST', resourceType: 'fetch', isNavigation: false,
        isMainFrame: true, isPageMain: true}, s);
    return {outcome: 'done'};
  }});
  h.handle.session.params.site = 'example.com';
  await h.settle(() => h.written.length);
  await h.handle.onFrame({op: 'act', seq: 1, action: {type: 'type_secret', ref: 'e1'}});
  assert.equal(h.written[1].login_posts, 1);
  posts = 0;
  await h.handle.onFrame({op: 'act', seq: 2, action: {type: 'scroll'}});
  assert.equal('login_posts' in h.written[2], false, 'nothing used, nothing reported');
  await h.handle.session.shutdown(0);
});

const connectedCookie = () => ({name:'session', value:'PRIVATE_COOKIE', domain:'.example.com', path:'/',
  expires:-1, httpOnly:true, secure:true, sameSite:'Lax'});
test('connected session start validates cookie scope and never accepts IdP or foreign cookies', () => {
  const c = connectedCookie();
  assert.deepEqual(validateStart({...good(), connection_cookies:[c]}).connectionCookies, [c]);
  for (const cookies of [[{...c,domain:'.google.com'}], [{...c,domain:'.evilexample.com'}],
    [{...c,secure:false}], [{...c,value:5}], [c,c,c].concat(Array(200).fill(c))])
    assert.throws(() => validateStart({...good(), connection_cookies:cookies}), /Invalid session_start/);
});
test('connected session blocks background POST even after commit guard disarms', () => {
  const state = {params:{site:'example.com',deny:{payment:[],sso:[],consent:[]},connectionCookies:[connectedCookie()]},
    commit:null, network:{}};
  assert.equal(routeGuard({url:'https://example.com/api',method:'POST',isNavigation:false,resourceType:'fetch'},state), 'connected_readonly');
  assert.equal(routeGuard({url:'https://example.com/api',method:'GET',isNavigation:false,resourceType:'fetch'},state), null);
});

test('adaptive readiness is an explicit start option', () => {
  assert.equal(validateStart({...good(), adaptive_ready:true}).adaptive_ready, true);
  assert.throws(() => validateStart({...good(), adaptive_ready:'yes'}));
});

test('research only requires navigation, a known site and no saved authority or handoff', () => {
  const start = {...good(),capabilities:['navigate','research_only']};
  assert.equal(validateStart(start).researchOnly,true);
  for (const patch of [{site:null},{handoff:true},{connection_cookies:[connectedCookie()]},{capabilities:['research_only']}])
    assert.throws(()=>validateStart({...start,...patch}));
});

test('an unresponsive first snapshot fails closed and cannot publish late references', async t => {
  t.mock.timers.enable({apis: ['setTimeout']});
  let finish;
  const h = harness({snapshot: () => new Promise(resolve => {finish = resolve;})});
  await h.settle(() => !!finish);
  assert.ok(finish);
  t.mock.timers.tick(6001);
  await h.settle(() => h.exits.length);
  assert.equal(h.written.length, 1);
  assert.equal(h.written[0].error_kind, 'timeout');
  assert.equal(h.written[0].outcome, 'failed');
  assert.deepEqual(h.written[0].snapshot.nodes, []);
  assert.deepEqual(h.exits, [1]);
  assert.equal(h.browser.closed, true);
  finish({nodes: [{id:'late'}]});
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(h.written.length, 1);
});

test('invalid session cannot prewarm the display or the driver', () => {
  let touched = false;
  const ctx = {startDisplay() { touched = true; }, get chromium() { touched = true; }};
  assert.throws(() => session.startSession(ctx, {...good(), v: 0}));
  assert.equal(touched, false);
});

test('refusal categories never echo untrusted headers or read the body', () => {
  const classify = headers => session.refusalCategory({headers: () => headers});
  assert.equal(classify({'content-type': 'text/plain; charset=utf-8'}), 'plain_text');
  assert.equal(classify({'content-type': 'text/html'}), 'html');
  assert.equal(classify({'www-authenticate': 'Basic realm=private'}), 'auth_requested');
  assert.equal(classify({'cf-mitigated': 'challenge'}), 'challenge');
  assert.equal(classify({'x-amzn-waf-action': 'captcha'}), 'challenge');
  assert.equal(classify({'content-type': 'private', 'set-cookie': 'secret'}), 'unspecified');
  assert.equal(session.refusalCategory({}), 'unspecified');
});

test('capFrame encodes a fitting frame once, including at the exact UTF-8 byte cap', () => {
  let encodes = 0;
  const text = 'שלום €';
  const expected = JSON.stringify({snapshot: {nodes: [{text}]}});
  const frame = {snapshot: {nodes: [{toJSON() { encodes++; return {text}; }}]}};
  assert.equal(capFrame(frame, Buffer.byteLength(expected)), expected);
  assert.equal(encodes, 1);
});
