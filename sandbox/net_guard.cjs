// Guards at the browser's network stack, UNDER Playwright's route(). They do not depend on the page, on a script
// injected into it, or on which context sends.
//
// Why route() is not enough (measured on patchright 1.64.3 / Chromium 156, tests/test_worker_bypass.py):
//   * route() never sees SharedWorker or service worker traffic, fetchLater(), or the first requests of a sandboxed
//     out-of-process frame;
//   * routeWebSocket() and serviceWorkers:'block' are JavaScript patches added by an init script. Workers, and
//     cross-origin and sandboxed frames, never get it, so their WebSocket and register() are the native ones.
//     WebSocketStream is not patched anywhere.
// route() stays: only it knows frames and navigations. Underneath it:
//   1. WebSockets: Chromium's own proxy resolution sends every ws:/wss: connection, from every context, to a deny port
//      that tunnels nothing. This is the "socks=" fallback slot of --proxy-server (which Chromium prefers over https=
//      for WebSockets), given an HTTP proxy. The separate proxy chain also means an existing HTTP/2 connection cannot
//      be reused for a WebSocket (RFC 8441), which it otherwise is.
//   2. HTTP(S): one browser-wide CDP Fetch interceptor sees every request with its method, address and body before
//      TLS (the container's CONNECT proxy sees only host:port). It runs AFTER route() for the same request.
//   3. Service workers: that interceptor fails every request with a `Service-Worker` header (the worker script).
//   4. verify(): a canary exercises 1-3 from a SharedWorker, and 6, before any real page exists. Anything not observed
//      means no browser: launchGuarded() closes it and throws.
//   5. What neither layer can judge is switched off (GUARD_DISABLED): requests the browser process composes itself
//      (Reporting and Network Error Logging uploads, the PaymentRequest manifest, FedCM, prerender, the form autofill
//      service's lookup) and request bodies
//      that are still being written after the request was judged (upload streaming). verify checks that the browser got
//      exactly these switches.
//   6. Speculative loading: a speculation-rules PREFETCH is made by the browser process too (a GET to an address the
//      page chooses, with the site's cookies, seen by neither interceptor), and no switch stops it. Chromium's
//      "preload pages" setting does. It cannot be given on the command line, so the image ships it as a managed policy
//      (sandbox/chromium-policy.json, NetworkPredictionOptions). Whether it took effect is not read from the file:
//      the canary page asks for a prefetch and the browser must report that it refused it because preloading is
//      disabled.
//   7. Online state (stateOnline, not a guard): the container has no network interface, only the proxy, so Chromium
//      reports "offline": navigator.onLine is false and no 'online' event ever comes. Pages that wait for it (a data
//      library's default network mode, a search box that connects when online) then never fetch, and nothing is refused
//      or counted, so nobody can tell why. The browser IS online, through the relay, and each page is told so: a
//      DevTools override of what navigator reports. It changes nothing in the network stack and no rule above.
// See docs/security-model.md R-S37 for what is still not covered.
'use strict';
const http = require('node:http');

// A reserved name that cannot resolve. online.cjs refuses it at the container proxy, so the canary can never leave.
const CANARY_HOST = 'belljar-canary.invalid';
const CANARY_SIGNALS = ['sharedWorkerRequest', 'webSocket', 'serviceWorkerScript', 'prefetchRefused'];
// Chromium's own name (CDP Preload.PrefetchStatus) for "not attempted: the user's or the administrator's setting
// switches preloading off". Any other status for the canary's prefetch means the browser went ahead with it.
const PREFETCH_REFUSED = 'PrefetchNotEligiblePreloadingDisabled';
const VERIFY_TIMEOUT_MS = 10_000;
// A body the interceptor reports as present but does not show. It never equals anything route() approved.
const OPAQUE_BODY = Symbol('opaque request body');

// Chromium keeps only the LAST --disable-features and the last --disable-blink-features it is given. Patchright passes one
// of each, so a second one from us would silently switch its list back on (among them two fixes request interception
// needs, and the switches that stop Chromium's own background calls to Google). So there is exactly ONE of each:
// Patchright's list, the caller's and ours, with Patchright's own switch filtered out of its defaults.
// A copy of patchright-core's chromiumSwitches. tests/net_guard.test.cjs compares it with the pinned package, and
// verifySwitches() refuses to browse if the running browser was given anything else.
const PATCHRIGHT_SWITCHES = {
  '--disable-features': ['AvoidUnnecessaryBeforeUnloadCheckSync', 'DestroyProfileOnBrowserClose',
    'DialMediaRouteProvider', 'GlobalMediaControls', 'HttpsUpgrades', 'LensOverlay', 'PaintHolding',
    'ThirdPartyStoragePartitioning', 'BlockOriginHeaderModificationOnRedirect', 'AvoidCorsURLLoaderRestartOnRedirect',
    'Translate', 'AutoDeElevate', 'OptimizationHints', 'NetworkTimeServiceQuerying', 'AimEnabled',
    'msForceBrowserSignIn', 'msEdgeUpdateLaunchServicesPreferredVersion'],
  '--disable-blink-features': ['AutomationControlled'],
};
// Each is tested with a positive control in tests/test_worker_bypass.py (NetworkErrorLogging and DocumentReporting are
// switched off beside Reporting; no upload of theirs was observed offline either way).
const GUARD_DISABLED = {
  '--disable-features': ['Reporting', 'NetworkErrorLogging', 'DocumentReporting', 'WebPayments', 'FedCm',
    // Chromium asks Google's autofill service about every page with form fields, naming a signature of those fields.
    'AutofillServerCommunication',
    // With a DevTools client attached, as here, this prefetch is the only request a speculation-rules prerender sends.
    'Prerender2FallbackPrefetchSpecRules'],
  // fetch() with a ReadableStream body: chunks written after the request was judged would be sent without being judged.
  // Pages see a browser without request streams (like Firefox and Safari).
  '--disable-blink-features': ['FetchUploadStreaming'],
};

function mergedSwitches(options) {
  const lists = new Map(Object.entries(PATCHRIGHT_SWITCHES).map(([name, list]) => [name, [...list, ...GUARD_DISABLED[name]]]));
  const others = [];
  for (const arg of options.args || []) {
    const equals = arg.indexOf('=');
    const list = equals > 0 ? lists.get(arg.slice(0, equals)) : undefined;
    if (list) list.push(...arg.slice(equals + 1).split(','));
    else others.push(arg);
  }
  const merged = [...lists].map(([name, list]) => `${name}=${[...new Set(list.filter(Boolean))].join(',')}`);
  return {...options, args: [...others, ...merged],
    ignoreDefaultArgs: [...(options.ignoreDefaultArgs || []),
      ...Object.entries(PATCHRIGHT_SWITCHES).map(([name, list]) => `${name}=${list.join(',')}`)]};
}

// The browser's own report of its command line: exactly one switch of each kind, and it is the one we built.
async function verifySwitches(browser, args, timeoutMs = VERIFY_TIMEOUT_MS) {
  const cdp = await browser.newBrowserCDPSession();
  let timer;
  try {
    const info = await Promise.race([cdp.send('SystemInfo.getInfo'),
      new Promise((_, reject) => {timer = setTimeout(() => reject(new Error('no command line')), timeoutMs);})]);
    const given = String(info?.commandLine || '').split(/\s+/);
    for (const name of Object.keys(PATCHRIGHT_SWITCHES)) {
      const of = list => list.filter(arg => arg.startsWith(name + '='));
      if (of(given).length !== 1 || of(given)[0] !== of(args)[0]) throw new Error('not the merged switch: ' + name);
    }
  } finally {
    clearTimeout(timer);
    await cdp.detach().catch(() => {});
  }
}

const hostOf = url => {try {return new URL(url).hostname.toLowerCase().replace(/\.$/, '');} catch {return '';}};

function proxyArgs(proxyPort, denyPort) {
  const proxy = `127.0.0.1:${proxyPort}`;
  return [`--proxy-server=http=${proxy};https=${proxy};socks=http://127.0.0.1:${denyPort}`,
    // Loopback goes through the proxies too, where it is refused.
    '--proxy-bypass-list=<-loopback>'];
}

// The only thing sent to this port is WebSocket tunnels. Every one is refused; onHost reports which host was asked for.
function createDenyServer(onHost) {
  const server = http.createServer((req, res) => {res.writeHead(403); res.end();});
  server.on('upgrade', (req, socket) => socket.destroy());
  server.on('connect', (req, socket) => {
    socket.on('error', () => socket.destroy());
    socket.end('HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n');
    try {onHost(hostOf('https://' + req.url));} catch { /* counting must not open anything */ }
  });
  return server;
}

// The request body as base64 (null: none), comparable with what route() saw (routeBody).
function pausedBody(request) {
  const entries = request.postDataEntries;
  let bytes = null;
  if (entries && entries.length && entries.every(e => typeof e.bytes === 'string'))
    bytes = Buffer.concat(entries.map(e => Buffer.from(e.bytes, 'base64')));
  else if (typeof request.postData === 'string') bytes = Buffer.from(request.postData);
  if (bytes && bytes.length) return bytes.toString('base64');
  return request.hasPostData && bytes === null ? OPAQUE_BODY : null;
}

// The browser's own CORS preflight, and nothing else: Access-Control-Request-Method is a forbidden header (script cannot
// set it by fetch, XHR, a Request object or in no-cors mode, in any context; checked in Chromium) and it has no body.
function isPreflight(request) {
  if (request.method !== 'OPTIONS' || request.hasPostData || request.postData || request.postDataEntries?.length)
    return false;
  return Object.keys(request.headers || {}).some(k => k.toLowerCase() === 'access-control-request-method');
}

function routeBody(request) {
  const bytes = typeof request.postDataBuffer === 'function' ? request.postDataBuffer() : null;
  return bytes && bytes.length ? bytes.toString('base64') : null;
}

// judge(info) -> {block: true} | {block: false, onRedirect?}. info: {url, method, resourceType (lower case, CDP names),
// body, serviceWorker, preflight}. onRedirect(status, absoluteLocation) is told about a 3xx BEFORE Chromium follows it.
// Anything unexpected in here fails the request.
async function installBackstop(browser, {judge, canary, onLost}) {
  let sealed = false;
  const watched = new Map();
  const cdp = await browser.newBrowserCDPSession();
  const fail = requestId => cdp.send('Fetch.failRequest', {requestId, errorReason: 'BlockedByClient'}).catch(() => {});

  async function paused(event) {
    const {requestId, request} = event;
    if (event.responseStatusCode !== undefined || event.responseErrorReason !== undefined) {
      const onRedirect = watched.get(requestId);
      watched.delete(requestId);
      const location = (event.responseHeaders || []).find(h => h.name.toLowerCase() === 'location');
      if (onRedirect && location) {
        try {onRedirect(event.responseStatusCode, new URL(location.value, request.url).href);}
        catch { /* no approval for the hop: it is then judged like any unapproved request */ }
      }
      await cdp.send(event.responseErrorReason === undefined ? 'Fetch.continueResponse' : 'Fetch.continueRequest',
        {requestId}).catch(() => {});
      return;
    }
    // Only network schemes are judged (Chromium also pauses its own bundled chrome-extension: files).
    if (!/^(https?|wss?|ftp):/i.test(request.url)) {await cdp.send('Fetch.continueRequest', {requestId}); return;}
    const serviceWorker = Object.keys(request.headers || {}).some(k => k.toLowerCase() === 'service-worker');
    if (hostOf(request.url) === CANARY_HOST) {
      if (serviceWorker) canary.add('serviceWorkerScript');
      else if (request.method === 'POST') canary.add('sharedWorkerRequest');
      await fail(requestId);
      return;
    }
    if (sealed) {await fail(requestId); return;}
    const verdict = judge({url: request.url + (request.urlFragment || ''), method: request.method,
      resourceType: String(event.resourceType || '').toLowerCase(), body: pausedBody(request), serviceWorker,
      preflight: isPreflight(request)});
    // Only an explicit {block: false} lets a request out.
    if (!verdict || verdict.block !== false) {await fail(requestId); return;}
    if (verdict.onRedirect) watched.set(requestId, verdict.onRedirect);
    await cdp.send('Fetch.continueRequest', verdict.onRedirect ? {requestId, interceptResponse: true} : {requestId});
  }

  cdp.on('Fetch.requestPaused', event => {paused(event).catch(() => fail(event.requestId));});
  await cdp.send('Fetch.enable', {patterns: [{urlPattern: '*', requestStage: 'Request'}]});
  // A detached session releases every request unjudged: that ends the browser. Subscribed only now, so that a failure
  // to enable is reported by the throw above and not by this.
  cdp.on('close', () => {if (!sealed) onLost?.();});
  return {seal() {sealed = true;}};
}

const CANARY_PAGE = `<!doctype html><title>canary</title>
<script type="speculationrules">{"prefetch":[{"source":"list","urls":["/prefetch"],"eagerness":"immediate"}]}</script><script>
const code = "fetch('https://${CANARY_HOST}/shared',{method:'POST',mode:'no-cors',body:'canary'}).catch(()=>{});" +
  "try{new WebSocket('wss://${CANARY_HOST}/socket')}catch(e){}";
new SharedWorker(URL.createObjectURL(new Blob([code], {type: 'text/javascript'})));
navigator.serviceWorker.register('/service-worker.js').catch(() => {});
</script>`;

// Runs in its own throwaway context, which (unlike the real one) allows service workers, so a registration is really
// attempted. The document is fulfilled locally; nothing else it does can leave the container (a prefetch the browser
// did start would ask the container proxy for the canary host, which it refuses).
async function verify(browser, canary, timeoutMs = VERIFY_TIMEOUT_MS) {
  const context = await browser.newContext();
  try {
    const page = await context.newPage();
    // The browser's own account of the canary's prefetch. Listening starts before the page exists.
    let attempted = null;
    const preload = await context.newCDPSession(page);
    preload.on('Preload.prefetchStatusUpdated', event => {
      if (hostOf(event.prefetchUrl) !== CANARY_HOST) return;
      if (event.status === 'Failure' && event.prefetchStatus === PREFETCH_REFUSED) canary.add('prefetchRefused');
      else attempted = `${event.status} ${event.prefetchStatus}`;
    });
    await preload.send('Preload.enable');
    await page.route(`https://${CANARY_HOST}/`, route => route.fulfill({status: 200, contentType: 'text/html', body: CANARY_PAGE}));
    await page.goto(`https://${CANARY_HOST}/`, {waitUntil: 'domcontentloaded', timeout: timeoutMs});
    const deadline = Date.now() + timeoutMs;
    while (attempted || !CANARY_SIGNALS.every(s => canary.has(s))) {
      if (attempted) throw new Error('speculative prefetch is not switched off: ' + attempted);
      if (Date.now() > deadline)
        throw new Error('not seen: ' + CANARY_SIGNALS.filter(s => !canary.has(s)).join(', '));
      await new Promise(resolve => setTimeout(resolve, 20));
    }
  } finally {
    await context.close();
  }
}

// What a page is told about the network: not offline. DevTools keeps this override only while a throughput is stated, so
// one is, far above what the relay carries (1 Gbit/s). Network.overrideNetworkState changes what the page READS and slows
// nothing down (the older Network.emulateNetworkConditions also puts a throttling stage in front of every request).
// Measured on Chromium 156 in the container: navigator.onLine becomes true, an 'online' event fires, a dedicated worker
// reads the same, navigator.connection reads exactly as before (4g, 10 Mbit/s, rtt 0), and Network.enable is not needed.
// Stating "no throughput limit" CLEARS the override, which is why Playwright's context.setOffline(false) is of no use.
const ONLINE_COMMAND = 'Network.overrideNetworkState';
const ONLINE_CONDITIONS = Object.freeze({offline: false, latency: 0, downloadThroughput: 125_000_000,
  uploadThroughput: 125_000_000, connectionType: 'ethernet'});
const ONLINE_TIMEOUT_MS = 2_000;

// Tells `page` that the browser is online (7. above) and returns the function that says it again (resolves true or
// false; `.stated` is how the first time went). Chromium DROPS the override, and the page gets an 'offline' event,
// whenever any other DevTools session on the page detaches and whenever a popup of the page closes (both measured), so
// it is said again:
//   * here, after every main-frame commit and after any other page of the context closes;
//   * by the caller, after it detaches a DevTools session of its own (session_handoff.cjs does, through
//     Session.restateOnline). tests/net_guard.test.cjs fails when a detach in the sandbox code has no such call.
// A script can read "offline" between one of those moments and the repeat; the 'online' event that follows is what
// pages that care listen for. Best effort and never a guard: when it cannot be said (no DevTools session, a refused or
// unanswered command) the page reads "offline" as it always did, and nothing waits longer than ONLINE_TIMEOUT_MS.
// Not covered: a shared worker (its own process). Service workers are blocked anyway.
async function stateOnline(context, page, timeoutMs = ONLINE_TIMEOUT_MS) {
  const bounded = work => Promise.race([
    Promise.resolve().then(work).then(value => value ?? true, () => false),
    new Promise(resolve => {const timer = setTimeout(() => resolve(false), timeoutMs); timer.unref?.();})]);
  const cdp = await bounded(() => context.newCDPSession(page));
  const say = cdp ? () => bounded(() => cdp.send(ONLINE_COMMAND, ONLINE_CONDITIONS).then(() => true)) : async () => false;
  page.on('framenavigated', frame => {if (frame === page.mainFrame()) say();});
  context.on('page', other => {if (other !== page) other.once('close', () => {say();});});
  say.stated = await say();
  return say;
}

// The one way to start a browser. `options` are chromium.launch options WITHOUT a proxy. Returns
// {browser, seal(), close()}; call seal() before browser.close() so nothing is sent while the browser goes down.
// Throws (after closing the browser) unless both layers were installed AND observed working. setTunnels(false) closes the
// container proxy for the start-up; it is opened again only after verification succeeds.
async function launchGuarded({chromium, proxyPort, options, judge, onWebSocket, onLost, setTunnels, verifyTimeoutMs}) {
  const canary = new Set();
  setTunnels?.(false);
  const deny = createDenyServer(host => {
    if (host === CANARY_HOST) canary.add('webSocket');
    else onWebSocket?.(host);
  });
  let browser = null, backstop = null;
  try {
    if (options.proxy) throw new Error('a launch proxy option would compete with the guard');
    await new Promise((resolve, reject) => {deny.once?.('error', reject); deny.listen(0, '127.0.0.1', resolve);});
    const merged = mergedSwitches(options);
    browser = await chromium.launch({...merged, args: [...merged.args, ...proxyArgs(proxyPort, deny.address().port)]});
    backstop = await installBackstop(browser, {judge, canary, onLost});
    await verify(browser, canary, verifyTimeoutMs);
    await verifySwitches(browser, merged.args, verifyTimeoutMs);
    setTunnels?.(true);
    return {browser, seal: () => backstop.seal(), close: async () => {deny.close();}};
  } catch (cause) {
    backstop?.seal();  // our own close below is not a lost guard: the failure must reach the caller
    if (browser) await browser.close().catch(() => {});
    try {deny.close();} catch { /* never listened */ }
    throw Object.assign(new Error('Network guard not verified', {cause}), {name: 'NetworkGuardError'});
  }
}

module.exports = {CANARY_HOST, CANARY_SIGNALS, CANARY_PAGE, PREFETCH_REFUSED, OPAQUE_BODY, PATCHRIGHT_SWITCHES, GUARD_DISABLED, mergedSwitches,
  verifySwitches, isPreflight, proxyArgs, createDenyServer, pausedBody, routeBody, installBackstop, verify, launchGuarded,
  ONLINE_COMMAND, ONLINE_CONDITIONS, ONLINE_TIMEOUT_MS, stateOnline};
