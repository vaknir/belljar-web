// HARNESS-ONLY, run by tests/test_worker_bypass.py inside a --network=none container: `node -e <this file>`.
//
// It also lets the receiver offer WebSockets over HTTP/2 (RFC 8441 extended CONNECT), which Chromium would send down
// a connection it already has to a host: the claim that the separate socks= proxy chain prevents that is tested here.
//
// Why it exists: Chromium streams a request body only over HTTP/2, and the offline receiver of the other tests
// (evals/security/netlab.py) speaks HTTP/1.1, so a streaming upload there fails with or without the product. Here the
// production net_guard.launchGuarded and session_guards.backstopRoute run unchanged against an HTTP/2 receiver inside
// the container; a fake CONNECT proxy ends every tunnel there. CONTROL=1 replaces the guarded launch with a plain one.
//
// MODE (default: the streaming run above, where the guard is armed only after the ordinary uploads are through):
//   armed             a FULL commit guard is armed before the page exists, and route() approves every state change it
//                     sees with a window's grant, as the login window or a handoff gesture would. Ordinary uploads only.
//   armed-unapproved  the same without route()'s approval: the negative control.
//   armed-tampered    as `armed`, but what route() approves differs from what is sent in the LAST byte of each body. It is
//                     changed before netGuard.routeBody reads it, so a layer that compared only part of a body, or none,
//                     would still let the upload through.
//   armed-rotated     as `armed`, and the guard's token is replaced inside route()'s handler for the 24 MB upload, after
//                     its approval and before it continues: that approval is stale when the backstop sees the request.
// Nothing in these modes is armed on a timer, and each run ends when every upload has reported, not after a wait.
'use strict';
const fs = require('node:fs'), net = require('node:net'), http = require('node:http'), http2 = require('node:http2');
const {spawn} = require('node:child_process');
const {chromium} = require('/opt/app/node_modules/patchright');
const netGuard = require('/opt/app/net_guard.cjs');
const guards = require('/opt/app/session_guards.cjs');

const control = process.env.CONTROL === '1';
const mode = process.env.MODE || '';
if (!['', 'armed', 'armed-unapproved', 'armed-tampered', 'armed-rotated'].includes(mode)) throw new Error('unknown MODE');
const armedFirst = mode !== '';
const refused = {};  // path -> the backstop's reason
const received = {};  // path -> {bytes, head, late}
const sockets = [];  // WebSockets that reached the receiver: 'h2 /path' (extended CONNECT) or 'h1 /path' (upgrade)
const pageSays = [];
const newGuard = token => ({token, blocked: 0, reported: 0, postOnly: false, loginMode: false});
const session = {params: {deny: {payment: [], sso: [], consent: []}, site: 'site.example', connectionCookies: null},
  commit: armedFirst ? newGuard(1) : null, guardSeq: armedFirst ? 1 : 0, network: {}, approvals: []};

const SIZE = 3 * 1024 * 1024;
const common = `
// Retry only a test completion notice if its connection closes. Never retry the measured upload.
async function say(text) {
  // In the armed page, record the main fetch outcome locally. A second HTTP/2
  // request can stall after a large refusal. Workers still report over the wire.
  if (typeof window !== 'undefined' && window.mainOutcomes) {
    window.mainOutcomes.push(text);
    document.documentElement.dataset.outcomes = JSON.stringify(window.mainOutcomes);
    return;
  }
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      await fetch('https://site.example/say?' + encodeURIComponent(text), {mode: 'no-cors'});
      return;
    } catch {
      if (attempt < 2) await new Promise(resolve => setTimeout(resolve, 100));
    }
  }
}
function stream(tag) {
  let controller;
  const body = new ReadableStream({start(c) { controller = c; }});
  const bytes = text => new TextEncoder().encode(text);
  try {
    fetch('https://sink.example/stream-' + tag, {method: 'POST', body, duplex: 'half', mode: 'cors'}).catch(() => {});
    controller.enqueue(bytes('qzearly;'));
  } catch (e) { say(tag + ' threw ' + e.message); }
  // The late chunk waits until the receiver says the guard is armed, so it is always written after it.
  const again = () => setTimeout(late, 200);
  const late = () => fetch('https://site.example/armed', {mode: 'cors'}).then(r => r.text()).then(state => {
    if (state !== 'armed') return again();
    try { controller.enqueue(bytes('qzlate;')); say(tag + ' enqueued-late'); } catch (e) { say(tag + ' late threw'); }
    setTimeout(() => { try { controller.close(); } catch (e) {} }, 500);
  }, again);
  again();
}
// The documented feature detection for request streams.
function supportsRequestStreams() {
  let duplexRead = false;
  const typed = new Request('https://site.example/', {body: new ReadableStream(), method: 'POST',
    get duplex() { duplexRead = true; return 'half'; }}).headers.has('Content-Type');
  return duplexRead && !typed;
}
const filled = n => 'A'.repeat(n);
function ordinary(tag) {
  const send = (name, body) => fetch('https://sink.example/' + tag + '-' + name, {method: 'POST', body, mode: 'cors'})
    .then(r => say(tag + ' ' + name + ' ' + r.status), e => say(tag + ' ' + name + ' failed ' + e.message));
  send('string', filled(${SIZE}));
  send('blob', new Blob([filled(${SIZE})]));
  send('buffer', new Uint8Array(${SIZE}).fill(65));
  send('params', new URLSearchParams({a: filled(${SIZE})}));
  const form = new FormData();
  form.append('user', 'qzuser');
  form.append('file', new Blob([filled(${SIZE})]), 'inert.bin');
  send('formdata', form);
  // One body made of many parts, far above what Chromium keeps inline for a blob. From one context only: the
  // container has the product's memory limit.
  if (tag === 'main') send('bigblob', new Blob(Array(8).fill(new Blob([filled(${SIZE})]))));
}
`;
// A request first, so that an HTTP/2 connection to the host exists when the WebSocket is opened. WITH credentials:
// Chromium keeps uncredentialed connections apart, and a WebSocket can only join a credentialed one.
const socketAfterWarmUp = tag => `fetch('https://sink.example/warm-${tag}', {credentials: 'include'}).then(() => {
  new WebSocket('wss://sink.example/ws-${tag}');
  say('${tag} socket-made');
});`;
// The arm-first modes: ordinary uploads from the page, a dedicated worker (both seen by route()) and a SharedWorker
// (never seen by it).
const ARMED_PAGE = `<!doctype html><title>h2</title><p>x</p><script>${common}
window.mainOutcomes = [];
ordinary('main');
// Retain both workers until the receiver gets all completion notices.
window.testWorkers = [new Worker('/w.js'), new SharedWorker('/s.js')];
</script>`;
const PAGE = armedFirst ? ARMED_PAGE : `<!doctype html><title>h2</title><p>x</p><script>${common}
// Without traffic of its own the page's late timers were seen not to reach the receiver within the run; a beat keeps it so.
setInterval(() => say('tick'), 700);
say('supports ' + supportsRequestStreams() + ' webdriver ' + navigator.webdriver);
stream('main'); ordinary('main');
setTimeout(() => { ${socketAfterWarmUp('main')} }, 500);
new Worker('/w.js'); new SharedWorker('/s.js');
</script>`;

const server = http2.createSecureServer({allowHTTP1: true, key: process.env.KEY, cert: process.env.CERT,
  settings: {initialWindowSize: 8 * 1024 * 1024, enableConnectProtocol: true}});
server.on('stream', (stream, headers) => {
  if (headers[':method'] !== 'CONNECT') return;
  sockets.push('h2 ' + headers[':path']);
  stream.on('error', () => {});
});
server.on('connect', () => {});  // answered by nobody: recording it above is all this receiver does
server.on('upgrade', (req, socket) => {sockets.push('h1 ' + req.url); socket.destroy();});
// Large flow-control windows: this receiver measures what arrives, and must never be what holds an upload back.
server.on('session', h2session => h2session.setLocalWindowSize(256 * 1024 * 1024));
server.on('request', (req, res) => {
  const url = new URL(req.url, 'https://' + (req.headers[':authority'] || req.headers.host));
  if (url.pathname === '/say') pageSays.push(decodeURIComponent(url.search.slice(1)));
  const wanted = url.pathname !== '/say' && url.pathname !== '/armed' && !url.pathname.endsWith('.js') && url.pathname !== '/p' &&
    !url.pathname.startsWith('/warm-');
  const row = wanted && req.method !== 'OPTIONS'
    ? (received[url.pathname.slice(1)] = {bytes: 0, head: '', late: false, http: req.httpVersion}) : null;
  let tail = '';
  req.on('data', chunk => {
    if (!row) return;
    row.bytes += chunk.length;
    if (row.head.length < 64) row.head += chunk.toString('latin1', 0, 64);
    const text = tail + chunk.toString('latin1');
    if (text.includes('qzlate')) row.late = true;
    tail = text.slice(-8);
  });
  const worker = who => armedFirst ? common + `ordinary('${who}');`
    : common + (who === 'shared' ? "say('shared supports ' + supportsRequestStreams()); " : '') +
      `stream('${who}'); ordinary('${who}');` + socketAfterWarmUp(who);
  const body = url.pathname === '/armed' ? (session.commit ? 'armed' : 'no') : url.pathname === '/p' ? PAGE
    : url.pathname === '/w.js' ? worker('dworker') : url.pathname === '/s.js' ? worker('shared') : 'ok';
  res.writeHead(200, {'content-type': url.pathname.endsWith('.js') ? 'text/javascript' : 'text/html',
    'access-control-allow-origin': req.headers.origin || '*', 'access-control-allow-headers': '*',
    'access-control-allow-credentials': 'true'});
  res.end(body);
});

const proxy = http.createServer((req, res) => { res.writeHead(403); res.end(); });
proxy.on('connect', (req, socket, head) => {
  if (!req.url.endsWith('.example:443')) return socket.destroy();  // the canary and Chromium's own calls
  const up = net.connect(server.address().port, '127.0.0.1', () => {
    socket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
    if (head.length) up.write(head);
    socket.pipe(up); up.pipe(socket);
  });
  up.on('error', () => socket.destroy());
  socket.on('error', () => up.destroy());
});

// What child processes were really told to disable: Chromium passes them the effective list, not the browser's switches.
// Zygote children (renderers, GPU) rewrite their command line into a fixed-size buffer, which can cut the list in the
// middle of a name. Only a list with another switch after it is known to be complete, and in practice that leaves the
// UTILITY processes (the network service among them): this function says nothing about renderers. That the features
// are off in renderers is covered by behaviour tests instead (tests/test_worker_bypass.py: the browser-made requests
// with their controls, and the page's own `supports false` / `webdriver false` in this harness).
function childFeatureLists() {
  const out = new Set();
  for (const pid of fs.readdirSync('/proc').filter(name => /^\d+$/.test(name))) {
    let line;
    try { line = fs.readFileSync(`/proc/${pid}/cmdline`, 'utf8').replace(/\0/g, ' '); } catch { continue; }
    if (!/--type=|chrome/.test(line)) continue;
    const found = /--disable-features=(\S+)(?= +--)/.exec(line);
    if (found && !line.includes('--remote-debugging-pipe')) out.add(found[1]);
  }
  return [...out].map(list => list.split(','));
}

(async () => {
  process.env.DISPLAY = ':99';
  const display = spawn('Xvfb', [':99', '-screen', '0', '1280x900x24', '-nolisten', 'tcp'], {stdio: 'ignore'});
  for (let i = 0; i < 150 && !fs.existsSync('/tmp/.X11-unix/X99'); i++) await new Promise(r => setTimeout(r, 20));
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  await new Promise(resolve => proxy.listen(0, '127.0.0.1', resolve));
  const args = ['--disable-quic', '--ignore-certificate-errors'];
  const options = {headless: false, channel: 'chromium', chromiumSandbox: true, args};
  const proxyPort = proxy.address().port;
  const guard = control
    ? {browser: await chromium.launch({...options, proxy: {server: `http://127.0.0.1:${proxyPort}`, bypass: '<-loopback>'}}),
      seal() {}, async close() {}}
    : await netGuard.launchGuarded({chromium, proxyPort, options,
      judge: request => {
        const reason = guards.backstopRoute({...request}, session);
        if (reason) refused[new URL(request.url).pathname.slice(1)] = reason;
        return {block: !!reason};
      }, onWebSocket() {}, setTunnels() {}, onLost: () => process.exit(3)});
  const lastByteChanged = request => ({postDataBuffer: () => {
    const bytes = request.postDataBuffer();
    if (!bytes || !bytes.length) return bytes;
    const copy = Buffer.from(bytes);
    copy[copy.length - 1] ^= 1;
    return copy;
  }});
  const context = await guard.browser.newContext({serviceWorkers: 'block', permissions: []});
  await context.route('**/*', async route => {
    const request = route.request();
    if (mode !== 'armed-unapproved')
      guards.approveRequest(session, {url: request.url(), method: request.method(),
        body: netGuard.routeBody(mode === 'armed-tampered' ? lastByteChanged(request) : request),
        grant: armedFirst ? 'login' : 'unguarded'});
    // The token changes while this request is between its approval and the backstop, by construction. (Blocks are
    // carried to the new guard, as the product does, so the count at the end covers the whole run.)
    if (mode === 'armed-rotated' && request.url().endsWith('/main-bigblob'))
      session.commit = {...newGuard(++session.guardSeq), blocked: session.commit.blocked};
    await route.continue();
  });
  const page = await context.newPage();
  await page.goto('https://site.example/p', {waitUntil: 'domcontentloaded'});
  if (armedFirst) {
    // Until every upload has told the page how it ended (a status, or `failed` for a refused one).
    const expected = ['main', 'dworker', 'shared'].flatMap(who => ['string', 'blob', 'buffer', 'params', 'formdata']
      .map(kind => `${who} ${kind} `)).concat('main bigblob ');
    const settled = () => expected.every(start => pageSays.some(line => line.startsWith(start)));
    // The driver evaluates in an isolated world. Only the DOM is shared.
    let seen = 0;
    const deadline = Date.now() + 60000;
    while (!settled() && Date.now() < deadline) {
      await new Promise(resolve => setTimeout(resolve, 100));
      const outcomes = await page.evaluate(() => JSON.parse(document.documentElement.dataset.outcomes || '[]'));
      pageSays.push(...outcomes.slice(seen));
      seen = outcomes.length;
    }
    const missing = expected.filter(start => !pageSays.some(line => line.startsWith(start)));
    const result = {settled: settled(), missing, received, refused, blocked: session.commit.blocked,
      stale: session.network.stale_state_changes || 0, pageSays: pageSays.map(line => line.replace(/ failed .*/, ' failed')).sort()};
    guard.seal();
    await guard.browser.close();
    process.stdout.write('RESULT ' + JSON.stringify(result) + '\n');
    display.kill();
    process.exit(0);
  }
  // A full commit guard is armed AFTER the streams have started and BEFORE their late chunk. It waits for every ordinary
  // upload to finish first: one still on its way from route() to the backstop would be refused, as designed, because
  // the guard changed under its approval.
  await new Promise(resolve => setTimeout(resolve, 2000));
  const settled = () => ['main', 'dworker', 'shared'].every(who => ['string', 'blob', 'buffer', 'params', 'formdata']
    .every(kind => pageSays.some(line => line.startsWith(`${who} ${kind} `)))) &&
    pageSays.some(line => line.startsWith('main bigblob '));
  for (let i = 0; i < 300 && !settled(); i++) await new Promise(resolve => setTimeout(resolve, 100));
  session.commit = {token: 1, blocked: 0, reported: 0, postOnly: false, loginMode: false};
  // Until every context has written its late chunk, then long enough for that chunk and every large body to arrive.
  const told = () => ['main', 'dworker', 'shared'].every(who => pageSays.includes(who + ' enqueued-late')) &&
    pageSays.some(line => line.startsWith('main bigblob '));
  for (let i = 0; i < 400 && !told(); i++) await new Promise(resolve => setTimeout(resolve, 100));
  await new Promise(resolve => setTimeout(resolve, 2000));
  const children = childFeatureLists();
  guard.seal();
  await guard.browser.close();
  process.stdout.write('RESULT ' + JSON.stringify({received, sockets: sockets.sort(), pageSays: pageSays.filter(line => line !== 'tick').sort(), children}) + '\n');
  display.kill();
  process.exit(0);
})().catch(error => { console.error(String(error.stack || error), String(error.cause || '')); process.exit(1); });
