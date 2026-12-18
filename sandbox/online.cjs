// No container network interface. HTTPS CONNECT traffic is relayed through the host
// validator over stdio. Chromium still performs end-to-end TLS verification.
const http = require('node:http');
const readline = require('node:readline');
const {spawn} = require('node:child_process');
const {existsSync} = require('node:fs');
const {snapshotPage} = require('./snapshot.cjs');
const sockets = new Map();
let nextId = 0;
let phase = 'startup';
let networkStats;
let session = null;  // set once, by a first frame of {op:'session_start'}; see session.cjs
let connectionLimit = 64;
// Closed while net_guard.cjs starts and verifies the browser: no page exists yet, so nothing needs a tunnel (Chromium's
// own background connections would otherwise go out, and spend the connection budget, once more for the canary).
let tunnels = true;
const setTunnels = open => {tunnels = open;};
// net_guard.cjs's CANARY_HOST (pinned by tests/net_guard.test.cjs): its startup check must never leave the container.
const CANARY_HOST = 'belljar-canary.invalid';
const FETCH_REQUEST_CAP = 160;
const FETCH_METHODS = ['GET','HEAD','OPTIONS','POST'];
const requestKey = (method, url) => method + ' ' + url.split('#')[0];
// Redirect hops that Playwright announced and the backstop has not judged yet. A hop is excused from the count once, and
// only while its request is in flight: one that fails before it reaches the backstop must leave nothing behind for a
// later request of the same method and address to go uncounted in.
function hopLedger() {
  const inFlight = new Map(), excuses = new Map();
  const set = (map, key, n) => {if (n > 0) map.set(key, n); else map.delete(key);};
  return {
    announced(key) {set(inFlight, key, (inFlight.get(key) || 0) + 1); set(excuses, key, (excuses.get(key) || 0) + 1);},
    take(key) {const left = excuses.get(key) || 0; set(excuses, key, left - 1); return left > 0;},
    ended(key) {const left = (inFlight.get(key) || 0) - 1; set(inFlight, key, left);
      set(excuses, key, Math.min(excuses.get(key) || 0, Math.max(left, 0)));},
  };
}
// The fetch browser's standing rules, applied by route() and again by the browser-wide backstop under it.
function refusedByRules(url, method) {
  const u = new URL(url);
  return u.protocol !== 'https:' || !!u.username || !!u.password || (!!u.port && u.port !== '443') ||
    !FETCH_METHODS.includes(method);
}
function send(value) { process.stdout.write(JSON.stringify(value) + '\n'); }
const input = readline.createInterface({input:process.stdin});
input.on('line', line => {
  try {
    if (line.length > 100000) throw new Error('Oversized protocol frame');
    const m = JSON.parse(line);
    if (m.op === 'start' && session) throw new Error('Mode already selected');
    if (m.op === 'start') {
      run(m.url, m.adaptive_ready === true).catch(error => {
        const code = /net::(ERR_[A-Z_]+)/.exec(String(error.message));
        const kind = error.name === 'NetworkGuardError' ? 'network_guard' :
          error.name === 'TimeoutError' ? 'timeout' :
          error.message === 'Output too large' ? 'output_limit' : code ? code[1] : 'browser_failure';
        send({op:'result', result:{status:'unavailable', phase, error_kind:kind,
          reason:`Browser failed during ${phase}`, ...(networkStats ? {network:networkStats} : {})}});
        process.exit(1);
      });
      return;
    }
    if (m.op === 'session_start') {
      // The first frame selects the mode. {op:'start'} (fetch) is untouched above.
      if (session || phase !== 'startup') throw new Error('Mode already selected');
      session = require('./session.cjs').startSession({send, sockets, proxy, input,
        get chromium() { return require('patchright').chromium; },
        startDisplay: () => startDisplay(), setConnectionLimit: n => {connectionLimit = n;}, setTunnels}, m);
      return;
    }
    if (session && ['act', 'snapshot', 'session_close', 'hv_start', 'hv_credit', 'hv_refresh', 'hv_input', 'hv_allow', 'hv_stop',
      'hv_credentials_request', 'hv_credentials_fill',
      'wall_extend'].includes(m.op)) {session.onFrame(m); return;}
    const state = sockets.get(m.id);
    if (!state) return;
    if (m.op === 'opened') {
      state.socket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      if (state.head.length) send({op:'data', id:m.id, data:state.head.toString('base64')});
      state.socket.resume();
    } else if (m.op === 'data') {
      // This input multiplexes every tunnel. Pausing it for one socket can
      // deadlock other resources Chromium needs before it consumes this stream.
      // The host's aggregate 24 MB byte budget bounds these write queues.
      state.socket.write(Buffer.from(m.data, 'base64'));
    } else if (m.op === 'closed') {state.socket.destroy(); sockets.delete(m.id);}
  } catch {send({op:'error'}); process.exit(1);}
});
// (a) Host died or closed our stdin: a session must not outlive its owner.
input.on('close', () => {if (session) session.onEof();});
const proxy = http.createServer((req,res) => {res.writeHead(403); res.end('HTTPS required');});
proxy.on('connect', (req,socket,head) => {
  try {
    const url = new URL('https://' + req.url);
    if (url.port && url.port !== '443') throw new Error('Port blocked');
    if (!tunnels || url.hostname === CANARY_HOST) throw new Error('Not tunnelled');
    const id = ++nextId;
    if (id > connectionLimit) throw new Error('Connection limit');
    socket.pause(); sockets.set(id, {socket,head});
    send({op:'open', id, host:url.hostname.replace(/^\[|\]$/g,''), port:443});
    socket.on('data', chunk => {
      if (!process.stdout.write(JSON.stringify({op:'data', id, data:chunk.toString('base64')})+'\n')) {
        socket.pause(); process.stdout.once('drain', () => socket.resume());
      }
    });
    socket.on('close', () => {sockets.delete(id); send({op:'close',id});});
    socket.on('error', () => socket.destroy());
  } catch {socket.destroy();}
});
async function startDisplay() {
  process.env.DISPLAY = ':99';
  const display = spawn('Xvfb', [':99','-screen','0','1280x900x24','-nolisten','tcp'],
    {stdio:'ignore'});
  process.once('exit', () => display.kill());
  await new Promise((resolve,reject) => {
    const finish = error => {clearInterval(poll); clearTimeout(timeout); error ? reject(error) : resolve();};
    const poll = setInterval(() => {if (existsSync('/tmp/.X11-unix/X99')) finish();}, 20);
    const timeout = setTimeout(() => finish(new Error('Display startup timed out')), 3000);
    display.once('error', finish);
    display.once('exit', () => finish(new Error('Display exited')));
  });
  return display;
}
async function run(url, adaptive) {
  // Start the display directly: xvfb-run's readiness signal can hang as container PID 1.
  phase = 'display_startup';
  // Overlap driver initialization with Xvfb. No browser starts until the display is ready.
  const starting = startDisplay();
  const {chromium} = require('patchright');
  const display = await starting;
  await new Promise(resolve => proxy.listen(0, '127.0.0.1', resolve));
  phase = 'browser_launch';
  const network = networkStats = {navigation_attempts:0, requests:0, blocked_requests:0, failed_requests:0, api_responses:0,
    api_failures:0, blocked_methods:0, page_errors:0, wait_limit_reached:false, readable_wait_limit_reached:false};
  // Under route(), at the network stack (net_guard.cjs): the same rules and cap for whatever route() never sees, no
  // WebSockets from any context, no service worker scripts. It throws, and nothing is browsed, if it cannot be verified.
  // route() is never asked about redirect hops and they never spent the cap, so they must not spend this count either.
  // Playwright announces each hop of a page's request when its own interceptor pauses it, which is before this one does.
  // (Hops of a request route() never saw are not announced, and count.)
  // A genuine CORS preflight is the browser's own (route() is not asked about those either). A server can refuse every
  // preflight, so that the request it announces is never made: preflights have their own count under the same cap.
  let backstopRequests = 0, backstopPreflights = 0;
  const hops = hopLedger();
  const guard = await require('./net_guard.cjs').launchGuarded({chromium, proxyPort:proxy.address().port,
    options:{headless:false, channel:"chromium", chromiumSandbox:true,
      args:['--disable-quic', '--force-webrtc-ip-handling-policy=disable_non_proxied_udp']},
    judge:request => {
      if (request.preflight) backstopPreflights++;
      else if (!hops.take(requestKey(request.method, request.url))) backstopRequests++;
      if (request.serviceWorker || backstopRequests > FETCH_REQUEST_CAP ||
          (request.preflight && backstopPreflights > FETCH_REQUEST_CAP) || refusedByRules(request.url, request.method)) {
        network.blocked_requests++;
        if (!FETCH_METHODS.includes(request.method)) network.blocked_methods++;
        return {block:true};
      }
      return {block:false};
    },
    onWebSocket:() => {network.blocked_requests++;},
    setTunnels,
    onLost:() => process.exit(1)});
  const browser = guard.browser;
  try {
    const context = await browser.newContext({serviceWorkers:'block', acceptDownloads:false,
      permissions:[], viewport:{width:1280, height:800}});
    const ofHop = tell => request => {
      if (request.redirectedFrom()) tell(requestKey(request.method(), request.url()));
    };
    context.on('request', ofHop(key => hops.announced(key)));
    context.on('requestfinished', ofHop(key => hops.ended(key)));
    context.on('requestfailed', ofHop(key => hops.ended(key)));
    // No credentials, personal profile, persistent state, or agent-controlled interactions.
    await context.route('**/*', async route => {
      const request = route.request();
      network.requests++;
      if (network.requests > FETCH_REQUEST_CAP || refusedByRules(request.url(), request.method())) {
        network.blocked_requests++;
        if (!FETCH_METHODS.includes(request.method())) network.blocked_methods++;
        await route.abort(); return;
      }
      await route.continue();
    });
    await context.routeWebSocket('**/*', ws => {network.blocked_requests++; ws.close();});
    const page = await context.newPage();
    // The container has no network interface: without this the page reads navigator.onLine === false (net_guard.cjs, 7).
    await require('./net_guard.cjs').stateOnline(context, page);   // also says it again when a popup closes
    context.on('page', popup => {if (popup !== page) popup.close().catch(()=>{});});
    page.on('dialog', dialog => dialog.dismiss().catch(()=>{}));
    page.on('download', download => download.cancel().catch(()=>{}));
    page.on('pageerror', () => network.page_errors++);
    page.on('requestfailed', () => network.failed_requests++);
    page.on('response', response => {
      if (['fetch','xhr'].includes(response.request().resourceType())) {
        network.api_responses++; if (!response.ok()) network.api_failures++;
      }
    });
    const pending = new Set();
    let navigationStart;
    if (adaptive) {
      page.on('request', r => {if (['fetch','xhr'].includes(r.resourceType())) pending.add(r);});
      for (const event of ['requestfinished', 'requestfailed']) page.on(event, r => pending.delete(r));
      page.on('framenavigated', f => {
        if (f === page.mainFrame() && navigationStart) network.commit_ms = Date.now() - navigationStart;
      });
    }
    send({op:'ready', v:6});
    phase = 'navigation';
    let response;
    for (let attempt = 0; attempt < 2; attempt++) {
      navigationStart = Date.now();
      network.navigation_attempts++;
      try {
        response = await page.goto(url, {waitUntil:'domcontentloaded', timeout:attempt === 0 ? 20000 : 15000});
        break;
      } catch (error) {
        const transient = error.name === 'TimeoutError' ||
          /net::ERR_(CONNECTION_RESET|CONNECTION_CLOSED|HTTP2_PROTOCOL_ERROR|TIMED_OUT)\b/.test(error.message);
        if (attempt !== 0 || !transient) throw error;
      }
    }
    const status = response ? response.status() : 0;
    if (status >= 400 || status === 0) {
      send({op:'result', result:{status:status === 429 ? 'rate_limited' : 'blocked',
        http_status:status, reason:'Site refused browser navigation; no bypass attempted', network}});
      return;
    }
    phase = 'readiness';
    // Wait for readable content first, then give backend traffic a bounded settle window.
    let readable = false;
    try {
      await page.waitForFunction(() => document.body && document.body.innerText.trim().length > 40,
        null, {timeout:6000});
      readable = true;
    } catch {network.readable_wait_limit_reached=true;}
    if (adaptive) {
      await require('./readiness.cjs').waitReady(page, network, readable ? 4000 : 8000, () => pending.size > 0);
      await require('./readiness.cjs').recheck(page, network, () => pending.size > 0);
    } else {
      try {await page.waitForLoadState('networkidle', {timeout:readable ? 4000 : 8000});}
      catch {network.wait_limit_reached=true;}
    }
    phase = 'extraction';
    const captureStart = Date.now();
    const html = await page.evaluate(snapshotPage);
    if (adaptive) network.snapshot_ms = Date.now() - captureStart;
    if (Buffer.byteLength(html) > 1500000) throw new Error('Output too large');
    const allHeaders = response.headers();
    const headers = Object.fromEntries(['content-security-policy','x-content-type-options',
      'strict-transport-security'].filter(key => key in allHeaders).map(key => [key,allHeaders[key]]));
    send({op:'result', result:{status:'ok', url:page.url(), html, headers, network}});
  } finally {
    guard.seal();
    await browser.close();
    await guard.close();
    display.kill();
    for (const {socket} of sockets.values()) socket.destroy();
    proxy.close(); input.close(); process.stdin.destroy();
  }
}
