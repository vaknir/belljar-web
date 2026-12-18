// Unit tests for the network-stack guards under route(): sandbox/net_guard.cjs, the session backstop
// (session_guards.cjs approvals, session.cjs judgeBackstop / webSocketRefused) and online.cjs's wiring.
// The real-browser proof is tests/test_worker_bypass.py (BELLJAR_TEST_DOCKER=1).
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
const {EventEmitter} = require('node:events');
const netGuard = require(path.join(__dirname, '../sandbox/net_guard.cjs'));
const guards = require(path.join(__dirname, '../sandbox/session_guards.cjs'));
const {Session, newNetwork, hooks} = require(path.join(__dirname, '../sandbox/session.cjs'));

const tick = () => new Promise(resolve => setImmediate(resolve));
const b64 = text => Buffer.from(text).toString('base64');

// ---- launch arguments and bodies ---------------------------------------------------------------------------------

test('every WebSocket goes to the deny port: the socks= fallback slot, loopback included', () => {
  assert.deepEqual(netGuard.proxyArgs(1111, 2222), [
    '--proxy-server=http=127.0.0.1:1111;https=127.0.0.1:1111;socks=http://127.0.0.1:2222',
    '--proxy-bypass-list=<-loopback>']);
});

test('a body reads the same from route() and from the backstop; an unreadable one is opaque', () => {
  const route = body => netGuard.routeBody({postDataBuffer: () => body});
  assert.equal(route(Buffer.from('a=1')), b64('a=1'));
  assert.equal(netGuard.pausedBody({hasPostData: true, postDataEntries: [{bytes: b64('a=')}, {bytes: b64('1')}]}), b64('a=1'));
  assert.equal(netGuard.pausedBody({hasPostData: true, postData: 'a=1'}), b64('a=1'));
  assert.equal(route(null), null);
  assert.equal(netGuard.pausedBody({}), null);
  assert.equal(netGuard.pausedBody({hasPostData: true}), netGuard.OPAQUE_BODY);
  assert.equal(netGuard.pausedBody({hasPostData: true, postDataEntries: [{}]}), netGuard.OPAQUE_BODY);
});

test('only a genuine CORS preflight is one: OPTIONS, Access-Control-Request-Method (page script cannot set it), no body', () => {
  const preflight = headers => ({method: 'OPTIONS', headers, url: 'https://a.example/x'});
  assert.equal(netGuard.isPreflight(preflight({'Access-Control-Request-Method': 'POST'})), true);
  assert.equal(netGuard.isPreflight(preflight({'access-control-request-method': 'OPTIONS'})), true);
  assert.equal(netGuard.isPreflight(preflight({Origin: 'https://a.example'})), false, 'a script OPTIONS');
  assert.equal(netGuard.isPreflight(preflight({})), false);
  for (const body of [{hasPostData: true}, {postData: 'x'}, {postDataEntries: [{bytes: b64('x')}]}, {postDataEntries: [{}]}])
    assert.equal(netGuard.isPreflight({...preflight({'Access-Control-Request-Method': 'POST'}), ...body}), false,
      'a request with a body is never a preflight: ' + JSON.stringify(body));
  for (const method of ['GET', 'POST', 'options'])
    assert.equal(netGuard.isPreflight({method, headers: {'Access-Control-Request-Method': 'POST'}}), false, method);
});

// ---- the browser's feature switches ----------------------------------------------------------------------------------

// Patchright's own two lists, read from the package the lockfile pins (the one the image installs).
function patchrightSwitches() {
  const bundle = fs.readFileSync(path.join(__dirname, '../node_modules/patchright-core/lib/coreBundle.js'), 'utf8');
  const block = /disabledFeatures = \[([\s\S]*?)\]\.filter\(\(feature\) => feature && feature !== "MediaRouter"\)/.exec(bundle);
  assert.ok(block, 'Patchright changed how it declares its disabled features: re-read chromiumSwitches and update net_guard.cjs');
  const features = block[1].split('\n').map(line => line.trim()).filter(line => !line.startsWith('//'))
    .flatMap(line => [...line.matchAll(/"([^"]+)"/g)].map(m => m[1])).filter(feature => feature !== 'MediaRouter');
  const blink = [...bundle.matchAll(/^ +"--disable-blink-features=([A-Za-z0-9_,]+)"$/gm)].map(m => m[1]);
  assert.equal(blink.length, 1, 'Patchright changed its --disable-blink-features default: update net_guard.cjs');
  return {features, blink: blink[0].split(',')};
}

test("the copy of Patchright's disabled features is exactly the pinned package's: an upgrade that changes it fails here", () => {
  const lock = JSON.parse(fs.readFileSync(path.join(__dirname, '../package-lock.json'), 'utf8'));
  const installed = JSON.parse(fs.readFileSync(path.join(__dirname, '../node_modules/patchright-core/package.json'), 'utf8'));
  assert.equal(installed.version, lock.packages['node_modules/patchright-core'].version, 'run npm ci');
  const real = patchrightSwitches();
  assert.deepEqual(netGuard.PATCHRIGHT_SWITCHES['--disable-features'], real.features);
  assert.deepEqual(netGuard.PATCHRIGHT_SWITCHES['--disable-blink-features'], real.blink);
});

test("one merged switch each: Patchright's list, the caller's and the guard's; Patchright's own switch is dropped", () => {
  const merged = netGuard.mergedSwitches({channel: 'chromium', args: ['--a', '--disable-features=BackForwardCache', '--b'],
    ignoreDefaultArgs: ['--x']});
  assert.equal(merged.channel, 'chromium');
  const values = name => merged.args.filter(a => a.startsWith(name + '='));
  assert.deepEqual(merged.args.filter(a => !a.startsWith('--disable-')), ['--a', '--b']);
  for (const name of ['--disable-features', '--disable-blink-features']) {
    assert.equal(values(name).length, 1, name);
    const listed = values(name)[0].slice(name.length + 1).split(',');
    for (const feature of [...netGuard.PATCHRIGHT_SWITCHES[name], ...netGuard.GUARD_DISABLED[name]])
      assert.ok(listed.includes(feature), name + ' lacks ' + feature);
    assert.equal(new Set(listed).size, listed.length);
    assert.ok(merged.ignoreDefaultArgs.includes(name + '=' + netGuard.PATCHRIGHT_SWITCHES[name].join(',')), name);
    assert.ok(!merged.ignoreDefaultArgs.includes(values(name)[0]), 'the filter must not remove our own switch');
  }
  assert.ok(values('--disable-features')[0].includes('BackForwardCache'));
  assert.ok(merged.ignoreDefaultArgs.includes('--x'));
  for (const needed of ['AutofillServerCommunication', 'Reporting', 'NetworkErrorLogging', 'DocumentReporting', 'WebPayments', 'FedCm',
    'Prerender2FallbackPrefetchSpecRules'])
    assert.ok(netGuard.GUARD_DISABLED['--disable-features'].includes(needed), needed);
  assert.ok(netGuard.GUARD_DISABLED['--disable-blink-features'].includes('FetchUploadStreaming'));
});

test('launchGuarded fails closed when the browser did not get exactly the merged switches', async () => {
  const run = commandLine => {
    const fake = canaryBrowser(netGuard.CANARY_SIGNALS, {commandLine});
    return netGuard.launchGuarded({chromium: fake.chromium, proxyPort: 1, options: {}, judge: () => ({block: true}),
      verifyTimeoutMs: 150}).then(async g => { await g.close(); return {fake}; }, error => ({fake, error}));
  };
  assert.equal((await run()).error, undefined);
  for (const [name, change] of [['a second list (Patchright changed its default)', line => line + ' --disable-features=Other'],
    ['our list is missing', line => line.replace(/ --disable-features=\S+/, '')],
    ['the blink list is replaced', line => line.replace(/--disable-blink-features=\S+/, '--disable-blink-features=AutomationControlled')],
    ['no command line at all', () => undefined]]) {
    const {fake, error} = await run(change);
    assert.equal(error?.name, 'NetworkGuardError', name);
    assert.ok(fake.state.closed, name);
  }
});

test('the container proxy refuses the canary host itself, under the same name net_guard.cjs uses', () => {
  const source = fs.readFileSync(path.join(__dirname, '../sandbox/online.cjs'), 'utf8');
  assert.ok(source.includes(`const CANARY_HOST = '${netGuard.CANARY_HOST}';`));
  const proxy = new EventEmitter(), sent = [];
  const stdout = new EventEmitter();
  stdout.write = text => { sent.push(JSON.parse(text)); return true; };
  vm.runInNewContext(source, {
    require: name => {
      if (name === 'node:http') return {createServer: () => proxy};
      if (name === 'node:readline') return {createInterface: () => new EventEmitter()};
      if (name === './snapshot.cjs') return {snapshotPage: () => ''};
      if (name === 'patchright') return {chromium: {}};
      return require(name);
    },
    process: {stdin: {}, stdout, exit: () => assert.fail('exit')}, Buffer, URL, setInterval, clearInterval, setTimeout, clearTimeout,
  });
  let destroyed = false;
  const socket = Object.assign(new EventEmitter(), {pause() {}, destroy() { destroyed = true; }});
  proxy.emit('connect', {url: `${netGuard.CANARY_HOST}:443`}, socket, Buffer.alloc(0));
  assert.ok(destroyed);
  assert.deepEqual(sent, [], 'the host is never asked to open a tunnel for it');
});

test('the container proxy tunnels nothing while the guard is starting, and stays shut if it fails', async () => {
  const gate = [];
  const all = canaryBrowser(netGuard.CANARY_SIGNALS);
  const guard = await netGuard.launchGuarded({chromium: all.chromium, proxyPort: 1, options: {}, judge: () => null,
    setTunnels: open => gate.push(open), verifyTimeoutMs: 200});
  await guard.close();  // first, so that a failing assertion cannot leave the deny port listening
  assert.deepEqual(gate, [false, true]);
  gate.length = 0;
  const none = canaryBrowser([]);
  await assert.rejects(netGuard.launchGuarded({chromium: none.chromium, proxyPort: 1, options: {}, judge: () => null,
    setTunnels: open => gate.push(open), verifyTimeoutMs: 40}).then(g => g.close()));
  assert.deepEqual(gate, [false]);

  const proxy = new EventEmitter(), sent = [];
  const stdout = new EventEmitter();
  stdout.write = text => { sent.push(JSON.parse(text)); return true; };
  const context = {
    require: name => {
      if (name === 'node:http') return {createServer: () => proxy};
      if (name === 'node:readline') return {createInterface: () => new EventEmitter()};
      if (name === './snapshot.cjs') return {snapshotPage: () => ''};
      if (name === 'patchright') return {chromium: {}};
      return require(name);
    },
    process: {stdin: {}, stdout, exit: () => assert.fail('exit')}, Buffer, URL, setInterval, clearInterval, setTimeout, clearTimeout,
  };
  vm.runInNewContext(fs.readFileSync(path.join(__dirname, '../sandbox/online.cjs'), 'utf8'), context);
  const connect = () => {
    let destroyed = false;
    proxy.emit('connect', {url: 'a.example:443'}, Object.assign(new EventEmitter(), {pause() {}, destroy() { destroyed = true; }}),
      Buffer.alloc(0));
    return destroyed;
  };
  vm.runInContext('setTunnels(false)', context);
  assert.equal(connect(), true);
  assert.deepEqual(sent, []);
  vm.runInContext('setTunnels(true)', context);
  assert.equal(connect(), false);
  assert.deepEqual(sent.map(m => m.op), ['open']);
});

test('the Dockerfile ships net_guard.cjs', () => {
  const dockerfile = fs.readFileSync(path.join(__dirname, '../sandbox/Dockerfile.online'), 'utf8');
  assert.match(dockerfile, /^COPY .*sandbox\/net_guard\.cjs .*\/opt\/app\/$/m);
});

test('the Dockerfile ships the managed policy that switches speculative loading off, root-owned and read-only', () => {
  const policy = JSON.parse(fs.readFileSync(path.join(__dirname, '../sandbox/chromium-policy.json'), 'utf8'));
  // Exactly these settings: a managed policy can change other browser behaviour, so nothing rides along unnoticed.
  assert.deepEqual(policy, {NetworkPredictionOptions: 2, SSLErrorOverrideAllowed: false});
  const lines = fs.readFileSync(path.join(__dirname, '../sandbox/Dockerfile.online'), 'utf8').split('\n');
  const file = '/etc/opt/chrome_for_testing/policies/managed/belljar.json';
  const copy = lines.findIndex(line => line === `COPY --chown=root:root sandbox/chromium-policy.json ${file}`);
  const mode = lines.findIndex(line => line === `RUN chmod 0444 ${file}`);
  const user = lines.findIndex(line => line === 'USER pwuser');
  assert.ok(copy >= 0 && mode > copy && user > mode, 'copied and made read-only as root, before the user is dropped');
  assert.equal(lines.filter(line => line.startsWith('USER ')).length, 1, 'the container still runs as the unprivileged user');
  // the harness hides exactly this directory for its controls
  const drivers = fs.readFileSync(path.join(__dirname, '../evals/security/drivers.py'), 'utf8');
  assert.ok(drivers.includes(`POLICY_DIR = '${path.dirname(file)}'`));
});

// ---- the backstop interceptor --------------------------------------------------------------------------------------

function fakeCdp({failEnable = false, systemInfo} = {}) {
  const cdp = new EventEmitter();
  cdp.sent = [];
  cdp.send = async (method, params) => {
    if (failEnable && method === 'Fetch.enable') throw new Error('no');
    if (method === 'SystemInfo.getInfo') return systemInfo ? systemInfo() : {};
    cdp.sent.push([method, params]);
    return {};
  };
  cdp.detach = async () => {};
  cdp.pause = async event => {
    cdp.sent.length = 0;
    cdp.emit('Fetch.requestPaused', {requestId: 'r1', resourceType: 'XHR',
      ...event, request: {url: 'https://a.example/x', method: 'GET', headers: {}, ...(event.request || {})}});
    await tick(); await tick();
    return cdp.sent.map(([method, params]) => params.interceptResponse ? method + '+response' : method);
  };
  return cdp;
}

async function backstop(judge, extra = {}) {
  const cdp = fakeCdp(), canary = new Set(), lost = [];
  const handle = await netGuard.installBackstop({newBrowserCDPSession: async () => cdp},
    {judge, canary, onLost: () => lost.push(1), ...extra});
  assert.deepEqual(cdp.sent[0], ['Fetch.enable', {patterns: [{urlPattern: '*', requestStage: 'Request'}]}]);
  return {cdp, canary, handle, lost};
}

test('backstop: only an explicit {block:false} lets a request out; a throwing or silent judge fails it', async () => {
  for (const [judge, want] of [[() => ({block: false}), 'Fetch.continueRequest'], [() => ({block: true}), 'Fetch.failRequest'],
    [() => undefined, 'Fetch.failRequest'], [() => ({}), 'Fetch.failRequest'],
    [() => { throw new Error('bug'); }, 'Fetch.failRequest']]) {
    const {cdp} = await backstop(judge);
    assert.deepEqual(await cdp.pause({}), [want], String(judge));
  }
});

test('backstop: the judge is told method, lower-case type, body and the Service-Worker header', async () => {
  const seen = [];
  const {cdp} = await backstop(info => { seen.push(info); return {block: false}; });
  await cdp.pause({resourceType: 'Ping', request: {url: 'https://a.example/x', urlFragment: '#f', method: 'POST',
    headers: {'service-worker': 'script'}, hasPostData: true, postData: 'b'}});
  assert.deepEqual(seen, [{url: 'https://a.example/x#f', method: 'POST', resourceType: 'ping', body: b64('b'), serviceWorker: true,
    preflight: false}]);
});

test('backstop: non-network schemes are not judged; after seal() nothing leaves', async () => {
  let judged = 0;
  const {cdp, handle} = await backstop(() => { judged++; return {block: false}; });
  assert.deepEqual(await cdp.pause({request: {url: 'chrome-extension://abc/x.js'}}), ['Fetch.continueRequest']);
  assert.equal(judged, 0);
  handle.seal();
  assert.deepEqual(await cdp.pause({}), ['Fetch.failRequest']);
});

test('backstop: the canary host is recorded and never sent', async () => {
  const {cdp, canary} = await backstop(() => assert.fail('the canary is not the judge\'s business'));
  const url = `https://${netGuard.CANARY_HOST}/shared`;
  assert.deepEqual(await cdp.pause({request: {url, method: 'POST'}}), ['Fetch.failRequest']);
  assert.deepEqual(await cdp.pause({request: {url, headers: {'Service-Worker': 'script'}}}), ['Fetch.failRequest']);
  assert.deepEqual([...canary].sort(), ['serviceWorkerScript', 'sharedWorkerRequest']);
});

test('backstop: a redirect of a watched request is reported before Chromium follows it', async () => {
  const hops = [];
  const {cdp} = await backstop(() => ({block: false, onRedirect: (status, location) => hops.push([status, location])}));
  assert.deepEqual(await cdp.pause({request: {url: 'https://a.example/x', method: 'POST'}}), ['Fetch.continueRequest+response']);
  assert.deepEqual(await cdp.pause({responseStatusCode: 307, responseHeaders: [{name: 'Location', value: '/next'}]}),
    ['Fetch.continueResponse']);
  assert.deepEqual(hops, [[307, 'https://a.example/next']]);
});

test('backstop: losing the CDP session while unsealed reports it', async () => {
  const {cdp, handle, lost} = await backstop(() => ({block: false}));
  cdp.emit('close');
  assert.equal(lost.length, 1);
  handle.seal(); cdp.emit('close');
  assert.equal(lost.length, 1);
});

// ---- fail closed -------------------------------------------------------------------------------------------------

function fakeLauncher({failEnable = false, failLaunch = false} = {}) {
  const state = {closed: false, launched: null, lost: 0};
  const cdp = fakeCdp({failEnable, systemInfo: () => ({commandLine: state.launched.args.join(' ')})});
  const browser = {
    newBrowserCDPSession: async () => cdp,
    newContext: async () => ({newCDPSession: async () => fakeCdp(),
      newPage: async () => ({route: async () => {}, goto: async () => {}}), close: async () => {}}),
    close: async () => { state.closed = true; cdp.emit('close'); },
  };
  const chromium = {launch: async options => { state.launched = options; if (failLaunch) throw new Error('x'); return browser; }};
  return {state, chromium};
}

for (const [name, opts] of [['the canary is never observed', {}], ['Fetch.enable fails', {failEnable: true}],
  ['the launch itself fails', {failLaunch: true}]]) {
  test(`launchGuarded fails closed when ${name}`, async () => {
    const {state, chromium} = fakeLauncher(opts);
    const launched = netGuard.launchGuarded({chromium, proxyPort: 1, options: {args: []}, judge: () => ({block: false}),
      onLost: () => state.lost++, verifyTimeoutMs: 60});
    // (if it wrongly succeeds, close it: a listening deny port would hang the run instead of failing it)
    await assert.rejects(launched.then(guard => guard.close()), {name: 'NetworkGuardError'});
    assert.equal(state.closed, !opts.failLaunch, 'a browser that was started is closed');
    assert.equal(state.lost, 0, 'our own close is not reported as a lost guard (that would exit before the failure is sent)');
  });
}

test('launchGuarded refuses a Playwright proxy option, which would compete with the guard', async () => {
  const {state, chromium} = fakeLauncher();
  await assert.rejects(netGuard.launchGuarded({chromium, proxyPort: 1, options: {proxy: {server: 'x'}}, judge: () => null}),
    {name: 'NetworkGuardError'});
  assert.equal(state.launched, null);
});

// A browser whose canary page produces exactly these signals, the WebSocket one as a real CONNECT to the deny port.
// `prefetch`: what else the browser says about the canary's speculation-rules prefetch ([status, prefetchStatus]).
function canaryBrowser(signals, {commandLine = line => line, prefetch = null, failPreload = false} = {}) {
  const state = {args: null, closed: false, preloadEnabledBeforeGoto: false};
  const cdp = fakeCdp({systemInfo: () => ({commandLine: commandLine(['chrome', ...state.args].join(' '))})});
  const preload = new EventEmitter();
  let preloadEnabled = false;
  preload.send = async method => {
    if (method !== 'Preload.enable') return {};
    if (failPreload) throw new Error('no Preload domain');
    preloadEnabled = true;
    return {};
  };
  const says = (status, prefetchStatus, prefetchUrl = `https://${netGuard.CANARY_HOST}/prefetch`) =>
    preload.emit('Preload.prefetchStatusUpdated', {prefetchUrl, status, prefetchStatus});
  const goto = async () => {
    state.preloadEnabledBeforeGoto = preloadEnabled;
    const url = `https://${netGuard.CANARY_HOST}/x`;
    says('Running', 'PrefetchNotFinishedInTime', 'https://another.example/prefetch');  // not the canary's: ignored
    if (signals.includes('prefetchRefused')) says('Failure', 'PrefetchNotEligiblePreloadingDisabled');
    if (prefetch) says(...prefetch);
    if (signals.includes('sharedWorkerRequest')) await cdp.pause({request: {url, method: 'POST'}});
    if (signals.includes('serviceWorkerScript')) await cdp.pause({request: {url, headers: {'Service-Worker': 'script'}}});
    if (signals.includes('webSocket')) {
      const port = Number(/socks=http:\/\/127\.0\.0\.1:(\d+)/.exec(state.args.join(' '))[1]);
      await new Promise((resolve, reject) => {
        const request = require('node:http').request({host: '127.0.0.1', port, method: 'CONNECT', path: `${netGuard.CANARY_HOST}:443`});
        request.on('connect', (res, socket) => { socket.destroy(); resolve(res.statusCode); });
        request.on('error', reject);
        request.end();
      });
    }
  };
  const browser = {newBrowserCDPSession: async () => cdp, close: async () => { state.closed = true; },
    newContext: async () => ({newCDPSession: async () => preload, newPage: async () => ({route: async () => {}, goto}),
      close: async () => {}})};
  return {state, chromium: {launch: async options => { state.args = options.args; return browser; }}};
}

test('the canary asks for a speculation-rules prefetch, and the browser must say it refused it as disabled', async () => {
  assert.ok(netGuard.CANARY_SIGNALS.includes('prefetchRefused'));
  const launch = fake => netGuard.launchGuarded({chromium: fake.chromium, proxyPort: 1, options: {}, judge: () => ({block: true}),
    verifyTimeoutMs: 150}).then(async g => { await g.close(); return null; }, error => error);
  const good = canaryBrowser(netGuard.CANARY_SIGNALS);
  assert.equal(await launch(good), null);
  assert.equal(good.state.preloadEnabledBeforeGoto, true, 'listening before the page can ask');
  // The policy is missing or not honoured: the browser starts the prefetch (it reports it as running, then as failed
  // for another reason once the canary host turns out to be unreachable). That alone ends the start, at once.
  for (const said of [['Running', 'PrefetchNotFinishedInTime'], ['Failure', 'PrefetchFailedNetError'],
    ['Ready', 'PrefetchResponseUsed'], ['Failure', 'PrefetchNotEligibleDataSaverEnabled']]) {
    for (const signals of [netGuard.CANARY_SIGNALS, netGuard.CANARY_SIGNALS.filter(s => s !== 'prefetchRefused')]) {
      const fake = canaryBrowser(signals, {prefetch: said});
      const error = await launch(fake);
      assert.equal(error?.name, 'NetworkGuardError', said.join(' '));
      assert.match(String(error.cause?.message), /speculative prefetch is not switched off/);
      assert.ok(fake.state.closed);
    }
  }
  // a browser that cannot be asked at all is not trusted either
  const mute = canaryBrowser(netGuard.CANARY_SIGNALS, {failPreload: true});
  assert.equal((await launch(mute))?.name, 'NetworkGuardError');
  assert.ok(mute.state.closed);
  assert.match(netGuard.CANARY_PAGE, /<script type="speculationrules">\{"prefetch":\[\{"source":"list","urls":\["\/prefetch"\],"eagerness":"immediate"\}\]\}<\/script>/);
});

test('launchGuarded succeeds only when ALL canary signals were observed', async () => {
  const launch = chromium => netGuard.launchGuarded({chromium, proxyPort: 1, options: {args: ['--keep']},
    judge: () => ({block: true}), onWebSocket: () => assert.fail('the canary socket is not page traffic'), verifyTimeoutMs: 150});
  const all = canaryBrowser(netGuard.CANARY_SIGNALS);
  const guard = await launch(all.chromium);
  guard.seal(); await guard.close();
  assert.equal(all.state.args[0], '--keep');
  assert.equal(all.state.args.filter(a => a.startsWith('--disable-features=')).length, 1);
  assert.equal(all.state.closed, false);
  for (const missing of netGuard.CANARY_SIGNALS) {
    const partial = canaryBrowser(netGuard.CANARY_SIGNALS.filter(s => s !== missing));
    await assert.rejects(launch(partial.chromium).then(g => g.close()), error => {
      assert.equal(error.name, 'NetworkGuardError');
      assert.match(String(error.cause?.message), new RegExp('not seen: ' + missing + '$'));
      return true;
    });
    assert.ok(partial.state.closed, missing);
  }
});

test('production session hooks use the guarded launch and the backstop rules', () => {
  const source = String(hooks.launchBrowser) + String(hooks.backstopGuard);
  assert.match(source, /netGuard\.launchGuarded/);
  assert.match(source, /guards\.backstopRoute/);
});

// ---- the session backstop ----------------------------------------------------------------------------------------

const SITE_PARAMS = {site: 'shop.example', deny: {payment: ['pay.example'], sso: [], consent: []}, limits: {requests: 50}};
const state = (commit = null, params = {}) => ({commit, params: {...SITE_PARAMS, ...params}, approvals: []});
const guard = (token = 1, extra = {}) => ({token, blocked: 0, reported: 0, postOnly: false, loginMode: false, ...extra});
const post = (url = 'https://shop.example/api', body = b64('a'), extra = {}) =>
  ({url, method: 'POST', body, resourceType: 'xhr', ...extra});

test('with no guard armed, what page script may send may leave: only the standing session rules apply', () => {
  const s = state();
  assert.equal(guards.backstopRoute(post(), s), null);
  assert.equal(guards.backstopRoute(post('https://elsewhere.example/p'), s), null);
  assert.equal(guards.backstopRoute({url: 'https://a.pay.example/x', method: 'GET'}, s), 'payment_host');
  assert.equal(guards.backstopRoute(post('https://shop.example/b', null, {resourceType: 'ping'}), s), 'ping');
  assert.equal(guards.backstopRoute(post(), state(null, {connectionCookies: [{}]})), 'connected_readonly');
  assert.equal(guards.backstopRoute({url: 'https://shop.example/x', method: 'GET'}, state(null, {connectionCookies: [{}]})), null);
});

test('full guard: a state change nobody approved is refused and counted; reads pass', () => {
  const s = state(guard());
  assert.equal(guards.backstopRoute(post(), s), 'commit_window');
  assert.equal(guards.backstopRoute(post('https://shop.example/b', null, {resourceType: 'ping'}), s), 'commit_window');
  assert.equal(guards.backstopRoute({url: 'https://shop.example/x', method: 'GET'}, s), null);
  assert.equal(s.commit.blocked, 2);
});

test('an approval is bound to address, method and body, and is used once', () => {
  const s = state(guard());
  guards.approveRequest(s, {url: 'https://shop.example/api#a', method: 'POST', body: b64('a')});
  for (const wrong of [post('https://shop.example/api', b64('stolen data')), post('https://shop.example/other'),
    post('https://shop.example/api', null), post('https://shop.example/api', netGuard.OPAQUE_BODY),
    {...post(), method: 'PUT'}]) assert.equal(guards.backstopRoute(wrong, s), 'commit_window', JSON.stringify(wrong));
  const info = post();
  assert.equal(guards.backstopRoute(info, s), null);
  assert.equal(info.approval.guard, 1);
  assert.equal(guards.backstopRoute(post(), s), 'commit_window', 'used once');
});

test('nothing approved before a guard was armed or replaced gets through after it', () => {
  const s = state();
  guards.approveRequest(s, post());
  s.commit = guard(1);
  assert.notEqual(guards.backstopRoute(post(), s), null);
  guards.approveRequest(s, post());
  s.commit = guard(2);
  assert.notEqual(guards.backstopRoute(post(), s), null);
  // ... and it does not come back to life under a later guard either
  s.commit = guard(3);
  assert.notEqual(guards.backstopRoute(post(), s), null);
});

// ---- a guard that changes while a request is on its way from route() to the backstop ---------------------------------
// The request is still refused. What changes is whose it is: it was approved before the current guard existed, so the
// current action did not cause it and must not be stopped for it (`stale_approval`, counted in the network counters).

const stateWithNetwork = (commit = null) => ({...state(commit), network: {}});

test('a request route() approved before a guard was armed is refused as stale: no commit block, its own counter', () => {
  const s = stateWithNetwork();
  guards.approveRequest(s, {...post(), grant: 'unguarded'});
  s.commit = guard(1);
  assert.equal(guards.backstopRoute(post(), s), 'stale_approval');
  assert.equal(s.commit.blocked, 0, 'not this action\'s block');
  assert.equal(guards.takeBlockedReport(s), 0, 'nothing for the host to stop on');
  assert.equal(s.network.stale_state_changes, 1);
  assert.equal(s.approvals.length, 0, 'the old approval is used up');
});

test('the same after the guard token rotated (a new flagged act, the login commit, the end of a handoff)', () => {
  for (const rotate of [
    s => { guards.armCommitGuard(s, true); },
    s => { s.commit.loginMode = true; s.docCommits = (s.docCommits || 0) + 1; guards.commitGuardOnCommit(s); },
    s => { guards.refreshCommitGuard(s); }]) {
    const s = {...stateWithNetwork(), docCommits: 0};
    guards.armCommitGuard(s, true);
    const before = s.commit.token;
    guards.approveRequest(s, {...post(), grant: 'login'});
    rotate(s);
    assert.notEqual(s.commit.token, before, String(rotate));
    assert.equal(guards.backstopRoute(post(), s), 'stale_approval', String(rotate));
    assert.equal(guards.takeBlockedReport(s), 0, String(rotate));
    assert.equal(s.network.stale_state_changes, 1);
  }
});

test('a stale approval excuses exactly one request that matches it exactly; everything else still counts', () => {
  const s = stateWithNetwork();
  guards.approveRequest(s, {...post(), grant: 'unguarded'});
  s.commit = guard(1);
  // a request route() never saw (a worker's, a fetchLater, a sandboxed frame's): another address, method or body
  for (const other of [post('https://shop.example/api', b64('typed under the guard')), post('https://shop.example/other'),
    post('https://shop.example/api', null), post('https://shop.example/api', netGuard.OPAQUE_BODY),
    {...post(), method: 'OPTIONS'}])
    assert.equal(guards.backstopRoute(other, s), 'commit_window', JSON.stringify(other));
  assert.equal(s.commit.blocked, 5);
  assert.equal(s.approvals.length, 1, 'none of them used the old approval up');
  assert.equal(guards.backstopRoute(post(), s), 'stale_approval');
  assert.equal(guards.backstopRoute(post(), s), 'commit_window', 'a twin of it (a replay from a worker) counts');
  assert.equal(s.commit.blocked, 6);
  assert.equal(s.network.stale_state_changes, 1);
});

test('with nothing approved earlier, a request route() never saw is counted and stops the action as before', () => {
  const s = stateWithNetwork(guard(1));
  assert.equal(guards.backstopRoute(post(), s), 'commit_window');
  assert.equal(guards.takeBlockedReport(s), 1);
  assert.equal(s.network.stale_state_changes, undefined);
});

test('an approval of the current guard is used before a stale twin, and the stale one never lets anything through', () => {
  const s = stateWithNetwork();
  guards.approveRequest(s, {...post(), grant: 'unguarded'});
  s.commit = guard(1);
  guards.approveRequest(s, {...post(), grant: 'handoff_gesture'});
  const first = post();
  assert.equal(guards.backstopRoute(first, s), null);
  assert.equal(first.approval.guard, 1);
  const second = post();
  assert.equal(guards.backstopRoute(second, s), 'stale_approval');
  assert.equal(second.approval, null, 'nothing that could carry a redirect on');
  assert.equal(s.commit.blocked, 0);
});

test('an expired approval excuses nothing: past its lifetime the refusal counts', () => {
  const s = stateWithNetwork();
  guards.approveRequest(s, {...post(), grant: 'unguarded'});
  s.commit = guard(1);
  s.approvals.forEach(a => { a.at -= guards.APPROVAL_TTL_MS + 1; });
  assert.equal(guards.backstopRoute(post(), s), 'commit_window');
  assert.equal(s.commit.blocked, 1);
  // ... and so does a request whose approval under the SAME guard expired on the way (not a stale token)
  const same = stateWithNetwork(guard(1));
  guards.approveRequest(same, {...post(), grant: 'login'});
  same.approvals.forEach(a => { a.at -= guards.APPROVAL_TTL_MS + 1; });
  assert.equal(guards.backstopRoute(post(), same), 'commit_window');
  assert.equal(same.commit.blocked, 1);
});

test('stale handling refuses nothing that would have passed: no guard, the POST-only address rule, reads', () => {
  const s = stateWithNetwork(guard(1));
  guards.approveRequest(s, {...post('https://shop.example/api/suggest'), grant: 'login'});
  guards.approveRequest(s, {...post('https://shop.example/cart/add'), grant: 'login'});
  s.commit = guard(2, {postOnly: true});
  assert.equal(guards.backstopRoute(post('https://shop.example/api/suggest'), s), null, 'a data POST passes by its address');
  assert.equal(guards.backstopRoute(post('https://shop.example/cart/add'), s), 'stale_approval');
  assert.equal(s.commit.blocked, 0);
  s.commit = null;
  guards.approveRequest(s, {...post(), grant: 'unguarded'});
  s.approvals.forEach(a => { a.guard = 7; });
  assert.equal(guards.backstopRoute(post(), s), null, 'no guard armed: nothing is refused');
});

test('a ping, a refused method, a payment host and read-only mode are never excused by an old approval', () => {
  const s = stateWithNetwork();
  const ping = post('https://shop.example/b', b64('a'), {resourceType: 'ping'});
  guards.approveRequest(s, {...ping, grant: 'unguarded'});
  guards.approveRequest(s, {...post('https://a.pay.example/x'), grant: 'unguarded'});
  s.commit = guard(1);
  assert.equal(guards.backstopRoute({...ping}, s), 'commit_window');
  assert.equal(guards.backstopRoute(post('https://a.pay.example/x'), s), 'payment_host');
  assert.equal(s.commit.blocked, 1);
  const connected = {...stateWithNetwork(), params: {...SITE_PARAMS, connectionCookies: [{}]}};
  guards.approveRequest(connected, {...post(), grant: 'unguarded'});
  connected.commit = guard(1);
  assert.equal(guards.backstopRoute(post(), connected), 'connected_readonly');
});

test('a 307/308 hop that arrives after the guard changed is stale only where its grant would have let it go', () => {
  const run = (grant, to, change = s => { s.commit = guard(2); }) => {
    const s = stateWithNetwork(grant === 'unguarded' ? null : guard(1));
    guards.approveRequest(s, {...post(), grant});
    const info = post();
    assert.equal(guards.backstopRoute(info, s), null);
    change(s);
    guards.approveRedirect(s, info, 307, to);
    return [guards.backstopRoute(post(to), s), s];
  };
  let [reason, s] = run('login', 'https://shop.example/next');
  assert.equal(reason, 'stale_approval');
  assert.equal(s.commit.blocked, 0);
  assert.equal(guards.backstopRoute(post('https://shop.example/next'), s), 'commit_window', 'once');
  [reason, s] = run('unguarded', 'https://elsewhere.example/next');
  assert.equal(reason, 'stale_approval', 'approved with no guard armed, redirected after one was');
  // where the grant would never have let the body go, the refusal is a real one and counts
  [reason, s] = run('login', 'https://evil.example/collect');
  assert.equal(reason, 'commit_window');
  assert.equal(s.commit.blocked, 1);
  [reason, s] = run('login', 'https://a.pay.example/collect');
  assert.equal(reason, 'payment_host');
  // an approval nobody recorded a grant for is carried nowhere
  [reason, s] = run(undefined, 'https://shop.example/next');
  assert.equal(reason, 'commit_window');
  // the guard ended altogether: nothing is guarded, the hop is page traffic again
  [reason, s] = run('login', 'https://shop.example/next', state => { state.commit = null; });
  assert.equal(reason, null);
  assert.equal(s.approvals.length, 0, 'and no marker is left behind');
});

test('a hop approval made under one guard and reached under the next is stale too', () => {
  const s = stateWithNetwork(guard(1));
  guards.approveRequest(s, {...post(), grant: 'login'});
  const info = post();
  assert.equal(guards.backstopRoute(info, s), null);
  guards.approveRedirect(s, info, 308, 'https://shop.example/next');
  s.commit = guard(2);
  assert.equal(guards.backstopRoute(post('https://shop.example/next'), s), 'stale_approval');
  assert.equal(s.commit.blocked, 0);
});

test('stale approvals stay bounded: the same cap and lifetime as live ones', () => {
  const s = stateWithNetwork();
  for (let i = 0; i < guards.MAX_APPROVALS + 50; i++)
    guards.approveRequest(s, {...post('https://shop.example/' + i), grant: 'unguarded'});
  s.commit = guard(1);
  let stale = 0;
  for (let i = 0; i < guards.MAX_APPROVALS + 50; i++)
    if (guards.backstopRoute(post('https://shop.example/' + i), s) === 'stale_approval') stale++;
  assert.equal(stale, guards.MAX_APPROVALS);
  assert.equal(s.commit.blocked, 50);
});

test('approvals expire, are capped, and are never kept for safe methods', () => {
  const s = state(guard());
  guards.approveRequest(s, {url: 'https://shop.example/g', method: 'GET', body: null});
  assert.equal(s.approvals.length, 0);
  for (let i = 0; i < guards.MAX_APPROVALS + 20; i++) guards.approveRequest(s, post('https://shop.example/' + i));
  assert.equal(s.approvals.length, guards.MAX_APPROVALS);
  s.approvals.forEach(a => { a.at -= guards.APPROVAL_TTL_MS + 1; });
  assert.equal(guards.backstopRoute(post('https://shop.example/100'), s), 'commit_window');
});

test('POST-only guard: unapproved data POSTs pass by the same address rule as route(), commit-shaped ones do not', () => {
  const s = state(guard(1, {postOnly: true}));
  assert.equal(guards.backstopRoute(post('https://shop.example/api/suggest'), s), null);
  assert.equal(guards.backstopRoute(post('https://shop.example/cart/add'), s), 'commit_window');
  assert.equal(s.commit.blocked, 1);
});

test('only a 307 or 308 of an approved request carries the approval on, under the same guard', () => {
  const run = (status, between = () => {}) => {
    const s = state(guard(1));
    guards.approveRequest(s, {...post(), grant: 'login'});
    const info = post();
    assert.equal(guards.backstopRoute(info, s), null);
    between(s);
    guards.approveRedirect(s, info, status, 'https://shop.example/next');
    return guards.backstopRoute(post('https://shop.example/next'), s);
  };
  assert.equal(run(307), null);
  assert.equal(run(308), null);
  assert.equal(run(302), 'commit_window');
  assert.equal(run(303), 'commit_window');
  // the guard changed before the redirect arrived: still refused (as stale, see below), never carried on
  assert.notEqual(run(307, s => { s.commit = guard(2); }), null);
});

// A fake handoff as route() asks it: one approved identity-provider post host, one captcha entry, a gesture window.
const handoff = ({active = true, gesture = true} = {}) => ({active, gestureOpen: () => gesture,
  isApprovedPost: url => new URL(url).hostname === 'idp.example',
  captchaPostAllowed: url => new URL(url).hostname === 'captcha.example'});

// route() lets `from` through under `commit`, the backstop uses the approval, the server answers 307 to `to`.
function hop(commit, from, to, extra = {}) {
  const s = {...state(commit), handoff: extra.handoff};
  const info = {url: from, method: 'POST', body: b64('pw'), resourceType: 'fetch', isNavigation: false,
    isMainFrame: true, isPageMain: false, frameUnknown: false};
  assert.equal(guards.routeGuard(info, s), null, 'route() lets the original through: ' + from);
  guards.approveRequest(s, {url: from, method: 'POST', body: info.body, grant: info.grant});
  const paused = {url: from, method: 'POST', body: info.body, resourceType: 'xhr'};
  assert.equal(guards.backstopRoute(paused, s), null);
  guards.approveRedirect(s, paused, 307, to);
  return guards.backstopRoute({url: to, method: 'POST', body: info.body, resourceType: 'xhr'}, s);
}

test('route() records which grant let a state change through', () => {
  const grant = (commit, url, extra = {}) => {
    const info = {url, method: 'POST', resourceType: 'fetch', isNavigation: false, frameUnknown: false};
    assert.equal(guards.routeGuard(info, {...state(commit), handoff: extra.handoff}), null, url);
    return info.grant;
  };
  assert.equal(grant(null, 'https://x.example/a'), 'unguarded');
  assert.equal(grant(guard(1, {loginMode: true, loginPosts: 0, loginForm: false}), 'https://shop.example/a'), 'login');
  assert.equal(grant(guard(1, {postOnly: true}), 'https://shop.example/api'), 'post_only');
  assert.equal(grant(guard(), 'https://shop.example/a', {handoff: handoff()}), 'handoff_gesture');
  assert.equal(grant(guard(), 'https://idp.example/a', {handoff: handoff({gesture: false})}), 'handoff_post');
  assert.equal(grant(guard(), 'https://captcha.example/a', {handoff: handoff({gesture: false})}), 'captcha');
});

test('a redirected grant reaches only where that grant would let the page send', () => {
  const login = () => guard(1, {loginMode: true, loginPosts: 0, loginForm: false});
  const site = 'https://shop.example/session';
  assert.equal(hop(login(), site, 'https://auth.shop.example/next'), null, 'login: a sibling host of the site');
  assert.equal(hop(login(), site, 'https://shop.example/next'), null);
  for (const to of ['https://evil.example/c', 'https://shop.example.evil.example/c', 'https://notshop.example/c',
    'https://a.pay.example/c', 'https://idp.example/c'])
    assert.notEqual(hop(login(), site, to), null, 'login: ' + to);

  const gesture = extra => ({handoff: handoff(extra)});
  assert.equal(hop(guard(), site, 'https://www.shop.example/n', gesture()), null, 'gesture: the site');
  assert.equal(hop(guard(), site, 'https://idp.example/n', gesture()), null,
    'gesture: a host the user approved for the page to POST to');
  assert.notEqual(hop(guard(), site, 'https://evil.example/c', gesture()), null);

  const idp = 'https://idp.example/signin';
  assert.equal(hop(guard(), idp, 'https://idp.example/challenge', gesture({gesture: false})), null, 'the IdP hop');
  assert.notEqual(hop(guard(), idp, 'https://evil.example/c', gesture()), null);
  assert.notEqual(hop(guard(), idp, 'https://shop.example/c', gesture()), null,
    'what was typed into the identity provider is not repeated to the site');

  const captcha = 'https://captcha.example/verify';
  assert.equal(hop(guard(), captcha, 'https://captcha.example/2', gesture({gesture: false})), null);
  assert.notEqual(hop(guard(), captcha, 'https://shop.example/c', gesture()), null);

  const light = () => guard(1, {postOnly: true});
  assert.equal(hop(light(), 'https://shop.example/api/a', 'https://shop.example/api/b'), null);
  assert.notEqual(hop(light(), 'https://shop.example/api/a', 'https://shop.example/cart/add'), null,
    'POST-only: a hop to a commit address');
});

test('an approval with no recorded grant is never carried to another address', () => {
  const s = state(guard(1));
  guards.approveRequest(s, post());
  const info = post();
  assert.equal(guards.backstopRoute(info, s), null);
  guards.approveRedirect(s, info, 307, 'https://shop.example/next');
  assert.equal(guards.backstopRoute(post('https://shop.example/next'), s), 'commit_window');
});

// ---- the fetch browser's redirect-hop ledger (online.cjs) --------------------------------------------------------

function onlineScript() {
  const context = {require: name => {
    if (name === 'node:http') return {createServer: () => new EventEmitter()};
    if (name === 'node:readline') return {createInterface: () => new EventEmitter()};
    if (name === './snapshot.cjs') return {snapshotPage: () => ''};
    if (name === 'patchright') return {chromium: {}};
    return require(name);
  }, process: {stdin: {}, stdout: new EventEmitter()}, Buffer, URL, setInterval, clearInterval, setTimeout, clearTimeout};
  vm.runInNewContext(fs.readFileSync(path.join(__dirname, '../sandbox/online.cjs'), 'utf8'), context);
  return context;
}

test('an announced redirect hop is excused once, and only while that request is still in flight', () => {
  const ledger = onlineScript().hopLedger();
  ledger.announced('GET u');
  assert.equal(ledger.take('GET u'), true);
  assert.equal(ledger.take('GET u'), false);
  ledger.ended('GET u');
  // a hop that never reaches the backstop (it failed first) leaves nothing behind for a later request to hide in
  ledger.announced('GET v'); ledger.ended('GET v');
  assert.equal(ledger.take('GET v'), false);
  // two in flight, one ends unjudged: exactly one credit is left
  ledger.announced('GET w'); ledger.announced('GET w'); ledger.ended('GET w');
  assert.equal(ledger.take('GET w'), true);
  assert.equal(ledger.take('GET w'), false);
});

// ---- session.cjs: judgeBackstop and refused sockets ---------------------------------------------------------------

function session(commit = null) {
  const spent = [];
  const s = {commit, params: SITE_PARAMS, network: newNetwork(), backstopRequests: 0, backstopPreflights: 0, approvals: [],
    reportedSockets: new Set(), hooks, spendBudget: kind => spent.push(kind)};
  return {s, spent, judge: info => Session.prototype.judgeBackstop.call(s, {resourceType: 'xhr', body: null, ...info}),
    socket: host => Session.prototype.webSocketRefused.call(s, host)};
}

test('judgeBackstop: service worker scripts and the standing rules, with the counters route() uses', () => {
  const {s, judge} = session(guard());
  assert.equal(judge({url: 'https://shop.example/sw.js', method: 'GET', serviceWorker: true}).block, true);
  for (const method of ['PUT', 'PATCH', 'DELETE']) assert.equal(judge({url: 'https://shop.example/a', method}).block, true);
  assert.equal(judge({url: 'http://shop.example/a', method: 'GET'}).block, true);
  assert.equal(judge({url: 'https://shop.example:8443/a', method: 'GET'}).block, true);
  assert.equal(judge({url: 'https://u:p@shop.example/a', method: 'GET'}).block, true);
  assert.equal(judge({url: 'https://shop.example/a', method: 'GET'}).block, false);
  assert.equal(s.network.blocked_requests, 7);
  assert.equal(s.network.blocked_methods, 3);
  assert.equal(s.commit.blocked, 3, 'a refused method counts in a commit window, as in route()');
  assert.equal(s.network.requests, 0, 'route()\'s count is untouched');
});

test('judgeBackstop: its own request count has the session ceiling; a genuine preflight is not part of it', () => {
  const {spent, judge} = session();
  for (let i = 0; i < 50; i++) assert.equal(judge({url: 'https://shop.example/' + i, method: 'GET'}).block, false);
  assert.equal(judge({url: 'https://shop.example/p', method: 'OPTIONS', preflight: true}).block, false);
  assert.deepEqual(spent, []);
  assert.equal(judge({url: 'https://shop.example/51', method: 'GET'}).block, true);
  assert.deepEqual(spent, ['requests']);
  assert.equal(judge({url: 'https://shop.example/p2', method: 'OPTIONS', preflight: true}).block, true,
    'nothing leaves once the budget is spent');
});

test('judgeBackstop: a script OPTIONS spends the budget like any request', () => {
  const {spent, judge} = session();
  for (let i = 0; i < 50; i++) assert.equal(judge({url: 'https://shop.example/' + i, method: 'OPTIONS'}).block, false);
  assert.equal(judge({url: 'https://shop.example/51', method: 'OPTIONS'}).block, true);
  assert.deepEqual(spent, ['requests']);
});

test('judgeBackstop: preflights whose request never follows have the same ceiling of their own', () => {
  const {spent, judge} = session();
  for (let i = 0; i < 50; i++)
    assert.equal(judge({url: 'https://shop.example/' + i, method: 'OPTIONS', preflight: true}).block, false);
  assert.deepEqual(spent, []);
  assert.equal(judge({url: 'https://shop.example/51', method: 'OPTIONS', preflight: true}).block, true);
  assert.deepEqual(spent, ['requests']);
});

test('a script OPTIONS is a state change for every guard, in route() and in the backstop; a genuine preflight is not', () => {
  const options = (extra = {}) => ({url: 'https://shop.example/api', method: 'OPTIONS', body: b64('data'),
    resourceType: 'fetch', ...extra});
  const preflight = options({body: null, preflight: true});
  const routed = (s, info = options()) => guards.routeGuard({isNavigation: false, isMainFrame: true, isPageMain: false,
    frameUnknown: false, ...info}, s);
  // read-only: a saved account (connected)
  const connected = state(null, {connectionCookies: [{}]});
  assert.equal(routed(connected), 'connected_readonly');
  assert.equal(guards.backstopRoute(options(), connected), 'connected_readonly');
  assert.equal(guards.backstopRoute({...preflight}, connected), null);
  assert.equal(guards.backstopRoute({...preflight, url: 'https://a.pay.example/x'}, connected), 'payment_host');
  // the full commit guard (also read-only after a login)
  const armed = state(guard());
  assert.equal(routed(armed), 'commit_window');
  assert.equal(guards.backstopRoute(options(), armed), 'commit_window');
  assert.equal(guards.backstopRoute({...preflight}, armed), null);
  assert.equal(armed.commit.blocked, 2);
  // the login window is for the login's own POST: a script OPTIONS neither passes nor uses it up
  const login = state(guard(1, {loginMode: true, loginPosts: 0, loginForm: false}));
  assert.equal(routed(login), 'commit_window');
  assert.equal(login.commit.loginPosts, 0);
  assert.equal(routed(login, options({method: 'POST'})), null);
  // the POST-only guard judges it by its address, as it does a POST
  const light = state(guard(1, {postOnly: true}));
  assert.equal(routed(light, options({url: 'https://shop.example/cart/add'})), 'commit_window');
  assert.equal(guards.backstopRoute(options({url: 'https://shop.example/cart/add'}), light), 'commit_window');
  assert.equal(routed(light, options({url: 'https://shop.example/api/suggest'})), null);
  // an approval is needed, and kept, for it like for any state change
  const approved = state(guard());
  guards.approveRequest(approved, {url: 'https://shop.example/api', method: 'OPTIONS', body: b64('data'), grant: 'captcha'});
  assert.equal(approved.approvals.length, 1);
  assert.equal(guards.backstopRoute(options(), approved), null);
});

test('judgeBackstop: only an approved state change watches for its redirect', () => {
  const {s, judge} = session();
  assert.equal(judge({url: 'https://shop.example/a', method: 'POST'}).onRedirect, undefined);
  guards.approveRequest(s, {url: 'https://shop.example/a', method: 'POST', body: null});
  assert.equal(typeof judge({url: 'https://shop.example/a', method: 'POST'}).onRedirect, 'function');
});

test('judgeBackstop: a stale approval is refused and counted in the network counters, never as a commit block', () => {
  const {s, judge} = session();
  guards.approveRequest(s, {url: 'https://shop.example/a', method: 'POST', body: null, grant: 'unguarded'});
  s.commit = guard(1);
  const verdict = judge({url: 'https://shop.example/a', method: 'POST'});
  assert.deepEqual(verdict, {block: true});
  assert.equal(s.network.blocked_requests, 1);
  assert.equal(s.network.stale_state_changes, 1);
  assert.equal(guards.takeBlockedReport(s), 0);
  assert.deepEqual(judge({url: 'https://shop.example/a', method: 'POST'}), {block: true});
  assert.equal(guards.takeBlockedReport(s), 1, 'a second one was never approved: it stops the action');
  assert.equal(s.network.stale_state_changes, 1);
});

test('a refused WebSocket is always counted, and reported once per host under a full guard', () => {
  const {s, socket} = session();
  socket('a.example');
  assert.equal(s.network.blocked_requests, 1);
  s.commit = guard(1, {postOnly: true});
  socket('a.example');
  s.commit = guard(2);
  socket('a.example'); socket('a.example'); socket('b.example');
  assert.equal(s.commit.blocked, 2, 'the first attempt per host under a full guard, not every reconnect');
  s.commit = guard(3);
  socket('a.example');
  assert.equal(s.commit.blocked, 0);
  assert.equal(s.network.blocked_requests, 6);
});

test('socket reporting stops growing: beyond the bound new hosts are refused and counted, never reported', () => {
  const {s, socket} = session(guard(1));
  for (let i = 0; i < 1000; i++) socket(`h${i}.example`);
  assert.equal(s.commit.blocked, 16);
  s.commit = guard(2);
  for (let i = 1000; i < 1010; i++) socket(`h${i}.example`);
  assert.equal(s.commit.blocked, 0, 'a new host after the bound does not stop another guarded action');
  assert.equal(s.network.blocked_requests, 1010, 'every refusal is still counted');
  assert.equal(s.reportedSockets.size, 16);
});

// ---- anonymous background posts to other sites (a tracking pixel's hidden form): refused, counted, not a decision -------------------
test('POST-only guard: a frame\'s POST to another site, not commit-shaped, is dropped without a decision; everything else is unchanged', () => {
  const postOnly = () => ({blocked: 0, reported: 0, commitsAtArm: 0, acts: 0, token: 1, loginMode: false, postOnly: true, backgroundOk: true});
  const s = (commit = postOnly(), extra = {}) => ({...state(commit), network: {}, ...extra});
  const nav = (url, over = {}) => ({url, method: 'POST', resourceType: 'document', isNavigation: true, isMainFrame: false,
    isPageMain: false, frameUnknown: false, ...over});
  // Facebook's pixel: a hidden iframe form POSTs to https://www.facebook.com/tr/
  const pixel = s();
  assert.equal(guards.routeGuard(nav('https://www.facebook.com/tr/'), pixel), 'background_post');
  assert.equal(pixel.commit.blocked, 0, 'not a decision');
  assert.equal(pixel.network.background_posts_dropped, 1, 'still refused, and counted');
  // still decisions: a commit-shaped address on another site, a booking address, the page's own submit, a popup, the session's own site
  for (const [info, why] of [
    [nav('https://merchant-api.example/checkout/submit'), 'commit-shaped'], [nav('https://engine.example/booking/hold'), 'booking'],
    [nav('https://www.facebook.com/tr/', {isMainFrame: true, isPageMain: true}), 'the page itself'],
    [nav('https://www.facebook.com/tr/', {isMainFrame: true}), 'a popup'], [nav('https://www.facebook.com/tr/', {frameUnknown: true}), 'unknown frame'],
    [nav('https://shop.example/track'), 'the session site'], [nav('https://cdn.shop.example/track'), 'a subdomain of the site'],
    [nav('https://secure.booking.example/api/x'), 'a booking host'], [nav('https://checkout.psp-x.example/v1/x'), 'a checkout host'],
    [nav('https://book.engine.example/v2/s'), 'a book host'], [nav('https://securecheckout.example/v1/x'), 'a compound checkout host'],
    [nav('https://bookingengine.example/v1/x'), 'a compound booking host'], [nav('https://paymentgateway.example/v1/x'), 'a payment host']]) {
    const t = s();
    const verdict = guards.routeGuard(info, t);
    assert.ok(verdict === 'commit_window' || verdict === 'external_navigation', why + ': ' + verdict);   // a decision either way
    if (verdict === 'commit_window') assert.equal(t.commit.blocked, 1, why);
    assert.equal(t.network.background_posts_dropped, undefined, why);
  }
  // the full guard (a commit click, a signed-in session) and a running handoff never drop: they stay decisions
  const full = s({...postOnly(), postOnly: false});
  assert.equal(guards.routeGuard(nav('https://www.facebook.com/tr/'), full), 'commit_window');
  const handing = s(postOnly(), {handoff: {active: true, gestureOpen: () => false, isApprovedPost: () => false, captchaPostAllowed: () => false}});
  assert.equal(guards.routeGuard(nav('https://www.facebook.com/tr/'), handing), 'commit_window');
  assert.equal(guards.backgroundPostDropped(nav('https://www.facebook.com/tr/'), s(postOnly(), {params: {...SITE_PARAMS, connectionCookies: [{}]}})), false);
  // an act the host did not mark background_ok (typing, a key, a select, a submit: the page's own form into a frame) stays a decision
  const submit = s({...postOnly(), backgroundOk: false});
  assert.equal(guards.routeGuard(nav('https://orders.merchant-api.example/v1/x'), submit), 'commit_window');
  // a session that has had a handoff (a sign-in or a payment may have happened in it) never drops
  const after = s(postOnly(), {hadHandoff: true});
  assert.equal(guards.routeGuard(nav('https://www.facebook.com/tr/'), after), 'commit_window');
});

test('armCommitGuard carries background_ok into the POST-only guard only', () => {
  const s = {params: {...SITE_PARAMS}, navCommits: 0};
  assert.equal(guards.armCommitGuard(s, false, {postOnly: true, backgroundOk: true}).backgroundOk, true);
  const t = {params: {...SITE_PARAMS}, navCommits: 0};
  assert.equal(guards.armCommitGuard(t, false, {postOnly: true}).backgroundOk, false);
  const u = {params: {...SITE_PARAMS}, navCommits: 0};
  assert.equal(guards.armCommitGuard(u, true, {backgroundOk: true}).backgroundOk, undefined, 'a full guard never drops');
});

// ---- online state (net_guard.cjs, 7): the container has no network interface, so Chromium says "offline" ----------------

function onlineFakes({sendFails = false, noSession = false, hangs = false} = {}) {
  const sent = [];
  const main = {};
  const page = Object.assign(new EventEmitter(), {mainFrame: () => main});
  const cdp = {send: (method, params) => {
    sent.push([method, params]);
    if (hangs) return new Promise(() => {});
    return sendFails ? Promise.reject(new Error('Target closed')) : Promise.resolve({});
  }};
  const context = Object.assign(new EventEmitter(), {newCDPSession: async target => {
    if (noSession) throw new Error('no DevTools session');
    assert.equal(target, page, 'the override is set on the page itself');
    return cdp;
  }});
  return {sent, main, page, context};
}
const turn = () => new Promise(resolve => setImmediate(resolve));

test('stateOnline tells the page "not offline" with the command that slows nothing down, and returns how to say it again', async () => {
  const f = onlineFakes();
  const say = await netGuard.stateOnline(f.context, f.page);
  assert.equal(say.stated, true);
  assert.deepEqual(f.sent, [['Network.overrideNetworkState', netGuard.ONLINE_CONDITIONS]]);
  assert.equal(netGuard.ONLINE_COMMAND, 'Network.overrideNetworkState', 'not emulateNetworkConditions: that one throttles every request');
  assert.ok(!f.sent.some(([method]) => method === 'Network.enable'), 'the Network domain stays off: no event traffic');
  assert.equal(netGuard.ONLINE_CONDITIONS.offline, false);
  assert.equal(netGuard.ONLINE_CONDITIONS.latency, 0);
  // DevTools drops the override when no throughput is stated (-1 or 0): both stay positive, and far above the relay.
  assert.ok(netGuard.ONLINE_CONDITIONS.downloadThroughput >= 100_000_000 && netGuard.ONLINE_CONDITIONS.uploadThroughput >= 100_000_000);
  assert.ok(Object.isFrozen(netGuard.ONLINE_CONDITIONS));
  assert.equal(await say(), true);
  assert.equal(f.sent.length, 2);
});

test('stateOnline says it again after every main-frame commit and after a popup of the page closes, not for subframes', async () => {
  const f = onlineFakes();
  await netGuard.stateOnline(f.context, f.page);
  f.page.emit('framenavigated', {});          // a subframe
  await turn();
  assert.equal(f.sent.length, 1);
  f.page.emit('framenavigated', f.main);      // the page itself
  await turn();
  assert.equal(f.sent.length, 2);
  // Measured: closing a popup that shares the page's process makes the page read "offline" again.
  const popup = new EventEmitter();
  f.context.emit('page', popup);
  await turn();
  assert.equal(f.sent.length, 2, 'nothing while the popup is open');
  popup.emit('close');
  await turn();
  assert.equal(f.sent.length, 3);
  f.context.emit('page', f.page);             // the page itself announced again: no listener on its own close
  assert.equal(f.page.listenerCount('close'), 0);
  assert.ok(f.sent.every(([method, params]) => method === netGuard.ONLINE_COMMAND && params === netGuard.ONLINE_CONDITIONS));
});

test('stateOnline is best effort: no session, a refused command or one that never answers resolve false, bounded, without throwing', async () => {
  const none = onlineFakes({noSession: true});
  const quiet = await netGuard.stateOnline(none.context, none.page);
  assert.equal(quiet.stated, false);
  assert.equal(await quiet(), false);
  const refused = onlineFakes({sendFails: true});
  const say = await netGuard.stateOnline(refused.context, refused.page);
  assert.equal(say.stated, false);
  let unhandled = null;
  const note = reason => {unhandled = reason;};
  process.once('unhandledRejection', note);
  refused.page.emit('framenavigated', refused.main);   // the page is gone by now: the repeat fails quietly
  await new Promise(resolve => setTimeout(resolve, 20));
  process.removeListener('unhandledRejection', note);
  assert.equal(unhandled, null);
  // A browser that never answers must not hold a session's start: the wait is bounded (ONLINE_TIMEOUT_MS; 30 ms here).
  const stuck = onlineFakes({hangs: true});
  const started = Date.now();
  const late = await netGuard.stateOnline(stuck.context, stuck.page, 30);
  assert.equal(late.stated, false);
  assert.ok(Date.now() - started < 1000);
  assert.ok(netGuard.ONLINE_TIMEOUT_MS <= 5000);
});

test('fetch mode states the online state too, before the page is loaded', () => {
  const source = fs.readFileSync(path.join(__dirname, '../sandbox/online.cjs'), 'utf8');
  const created = source.indexOf('const page = await context.newPage();');
  const stated = source.indexOf('.stateOnline(context, page)');
  const loaded = source.indexOf('page.goto(');
  assert.ok(created > 0 && stated > created && loaded > stated, 'newPage, then stateOnline, then goto');
});

test('every DevTools session the sandbox code detaches from a page is followed by saying "online" again', () => {
  // Measured: when ANY DevTools session on a page detaches, Chromium drops the override and the page gets an 'offline'
  // event. A new detach without restateOnline() brings back pages that stay half loaded after a handoff.
  for (const name of ['session.cjs', 'session_handoff.cjs', 'session_act.cjs', 'session_guards.cjs', 'online.cjs', 'private_login.cjs']) {
    const lines = fs.readFileSync(path.join(__dirname, '../sandbox', name), 'utf8').split('\n');
    lines.forEach((line, index) => {
      if (!/\.detach\(\)/.test(line)) return;
      const after = lines.slice(index, index + 7).join('\n');
      assert.ok(/restateOnline\?*\.?\(\)/.test(after), `${name}:${index + 1} detaches a DevTools session and does not restate the online state`);
    });
  }
});

test('observation only reports blocked automatic main-page data separately, never grants it', () => {
  const request = {url:'https://shop.example/order',method:'POST',resourceType:'fetch',
    isPageMain:true,isMainFrame:true,isNavigation:false,frameUnknown:false};
  const run = (patch={}, obs=true, postOnly=true) => {
    const s = {...state(guard(1,{postOnly}),{researchOnly:obs}),network:{}};
    const info = {...request,...patch};
    assert.ok(guards.routeGuard(info,s));
    assert.equal(info.grant,undefined);
    return s;
  };
  const dropped = run();
  assert.equal(dropped.network.research_posts_blocked,1);
  assert.equal(dropped.commit.blocked,0);
  assert.equal(guards.backstopRoute({...request},dropped),'commit_window');
  for(const s of [run({},false),run({},true,false),run({isNavigation:true}),run({frameUnknown:true}),
    run({isPageMain:false}),run({resourceType:'document'})]) assert.equal(s.commit.blocked,1);
});

test('observation has no unguarded state-changing window', () => {
  const s = state(null,{researchOnly:true});
  const info = {url:'https://shop.example/cart',method:'POST'};
  assert.equal(guards.routeGuard(info,s),'research_unarmed');
  assert.equal(guards.backstopRoute(info,s),'research_unarmed');
});
