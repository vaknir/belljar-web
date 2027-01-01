// Interactive session loop, entered when the first host frame is {op:'session_start'}.
// online.cjs keeps owning the loopback CONNECT proxy, the tunnel sockets and the stdin line
// reader (so the tunnel protocol is shared byte for byte with fetch); this module owns the
// browser lifecycle and the session ops: open (session_start), snapshot, act, session_close.
//
// The production behaviour is wired through `hooks` below: snapshot_v2, the act dispatcher
// (session_act.cjs) and the network guards (session_guards.cjs). `placeholderHooks` keeps the original
// phase 1 behaviour for unit tests with fake pages.
//
// Safety properties implemented here (spec section 2.1):
//   (a) EOF on stdin closes the browser and exits.
//   (b) An in-container wall timer exits at wall_ms + 30 s whatever the host does.
//   (c) Any protocol error exits (online.cjs's line handler reports {op:'error'} and exits).
//   Frames the host sends are capped at 100,000 bytes by online.cjs; frames we send that carry
//   a snapshot are capped at FRAME_CAP and truncated, never dropped.
'use strict';
const {snapshotPage} = require('./snapshot.cjs');
const v2 = require('./snapshot_v2.cjs');
const v3 = require('./snapshot_v3.cjs');
const guards = require('./session_guards.cjs');
const actions = require('./session_act.cjs');
const handoffMod = require('./session_handoff.cjs');
const netGuard = require('./net_guard.cjs');

const FRAME_CAP = 2_000_000;
const WALL_GRACE_MS = 30_000;
const ACTION_CAP_MS = actions.ACTION_CAP_MS;
// Host <-> container wire protocol (mirrored from session_limits.PROTOCOL_VERSION / CAPABILITIES, pinned by a test).
// 5: capabilities negotiated on session_start and echoed in `ready`; the payment handoff (hv_start mode "payment").
// 6: one invisible-character list in the container's scrubber, and a handoff summary that says whether a sign-in field was
//    on screen (credential_seen) and arms a FULL guard at the end of a login or payment handoff (the audit of 2026-12-05).
const PROTOCOL_VERSION = 6;
const CAPABILITIES = ['payment_handoff', 'navigate'];
// Hard ceilings, mirrored from src/belljar_web/session_limits.py CEILINGS. The host clamps first;
// this is the container refusing a frame that tries to exceed what the code ever allows.
const CEILINGS = {requests: 6000, connections: 1000, concurrent_tunnels: 128, wall_ms: 3_600_000};
const HANDOFF_WALL_CEILING_MS = 3_600_000;   // how far a session that had a handoff may be extended: session_limits.HANDOFF_TOTAL_WALL_CEILING_S (pinned by a test)
const ALLOWED_METHODS = ['GET', 'HEAD', 'OPTIONS', 'POST'];
// The host enforces the connection budget and answers a refused open itself. The proxy's own
// cap only needs to be a loose safety valve above that.
const PROXY_CONNECTION_SLACK = 16;
const ERROR_PAGE_TITLE = 'Browser error page (nothing on it can be used: go back, or close the session)';

// ---- hooks -------------------------------------------------------------------------------------
// The defaults below are the production behaviour. Tests and wrappers replace members of
// `hooks` (module.exports.hooks) or pass overrides to startSession(). `placeholderHooks` keeps the
// original behaviour (snapshotPage HTML, a stub act, no network rules) for unit tests with fake pages.
const placeholderHooks = {
  async snapshot(page) {
    const title = await page.title().catch(() => '');
    const html = await page.evaluate(snapshotPage);
    return {title: String(title).slice(0, 300), url: page.url(), nodes: [], truncated: false,
      omitted: 0, html};
  },
  async act(/* page, session, frame */) {
    return {outcome: 'failed', error_kind: 'not_implemented'};
  },
  routeGuard(/* info, session */) { return null; },
  mainFrameNavigated(/* url, session */) {},
  redirectGuard: undefined,
  // No network-stack layer: a plain launch behind the container proxy, for fake browsers.
  async launchBrowser({chromium, proxyPort, options}) {
    const browser = await chromium.launch({...options, proxy: {server: `http://127.0.0.1:${proxyPort}`, bypass: '<-loopback>'}});
    return {browser, seal() {}, async close() {}};
  },
  backstopGuard(/* info, session */) { return null; },
};

const hooks = {
  // snapshot_v2: nodes with refs, names, icons, facts. Typed secrets are scrubbed from every string.
  // With `snapshot: "v3"` in session_start (BELLJAR_SNAPSHOT_V3=1): the same v2 snapshot, plus layout marks (snapshot_v3.cjs).
  snapshot: (page, session) => {
    const opts = {
      sameSite: host => guards.sameSite(host, session.params.site || guards.hostOf(page.url()), session.params.site_suffixes),
      cardParts: session.params.researchOnly === true, secrets: () => session.secrets};
    return session.params.snapshot === 'v3' ? v3.collectGlassView(page, session, opts) : v2.collectSnapshot(page, opts);
  },
  // ONE primitive, with fingerprint-checked refs, settle waits and the commit-click guard.
  act: (page, session, frame) => actions.act(page, session, frame),
  // Site, deny-host categories and the commit window (spec 5.1, 5.3.1).
  routeGuard: (info, session) => guards.routeGuard(info, session),
  // Backstop for redirects the route never sees; the CDP gate below is the preventive layer.
  mainFrameNavigated: (url, session) => guards.mainFrameNavigated(url, session),
  // Preventive redirect gate (spike b). Installed only for sessions that carry a site.
  redirectGuard: (info, session) => guards.redirectGuard(info, session),
  // The browser with its network-stack guards (net_guard.cjs); throws, so the open fails, when they are not verified.
  launchBrowser: args => netGuard.launchGuarded(args),
  // The same session rules for what reaches the network without route() having seen it.
  backstopGuard: (info, session) => guards.backstopRoute(info, session),
};
const defaultRedirectGuard = hooks.redirectGuard;

// ---- pure helpers (unit tested in tests/session.test.cjs) -------------------------------------

function validateStart(m) {
  const fail = () => { throw new Error('Invalid session_start'); };
  if (m.v !== PROTOCOL_VERSION || typeof m.url !== 'string' || m.url.length > 4096) fail();
  // Capabilities the host asks for: only ones this image has, each at most once. The `ready` reply repeats what was granted,
  // and the host refuses a container that does not (protocol v5).
  const capabilities = m.capabilities ?? [];
  if (!Array.isArray(capabilities) || capabilities.length > 8 || new Set(capabilities).size !== capabilities.length ||
      !capabilities.every(c => CAPABILITIES.includes(c) || c === "research_only")) fail();
  let url;
  try { url = new URL(m.url); } catch { fail(); }
  if (url.protocol !== 'https:' || url.username || url.password || (url.port && url.port !== '443')) fail();
  const site = m.site ?? null;
  if (site !== null && !(typeof site === 'string' && /^[a-z0-9.-]{1,253}$/.test(site))) fail();
  // The Public Suffix List rules below the site (`x.site` or `*.p` with p the site or under it): every same-site test excludes
  // them. Absent means none (an older host); each must lie below the site.
  const suffixes = m.site_suffixes ?? [];
  if (!Array.isArray(suffixes) || suffixes.length > 1000 || (suffixes.length && site === null) ||
      !suffixes.every(r => typeof r === 'string' && /^(\*\.)?[a-z0-9.-]{1,253}$/.test(r) &&
        (r.startsWith('*.') ? (r.slice(2) === site || r.slice(2).endsWith('.' + site)) : r.endsWith('.' + site)))) fail();
  const deny = {};
  for (const key of ['payment', 'sso', 'consent']) {
    const list = m.deny_hosts?.[key] ?? [];
    if (!Array.isArray(list) || list.length > 500 ||
        !list.every(h => typeof h === 'string' && /^[a-z0-9.-]{1,253}$/.test(h))) fail();
    deny[key] = list;
  }
  const limits = {};
  for (const [key, ceiling] of Object.entries(CEILINGS)) {
    const value = m.limits?.[key];
    if (!Number.isInteger(value) || value < 1 || value > ceiling) fail();
    limits[key] = value;
  }
  // `handoff: true` only when the host has the handoff on (BELLJAR_LOGIN); absent (flag off) it changes nothing.
  if (m.handoff !== undefined && m.handoff !== true) fail();
  // `snapshot: "v3"` only when the host has BELLJAR_SNAPSHOT_V3 on; absent, the snapshot is v2 exactly as before.
  if (m.adaptive_ready !== undefined && m.adaptive_ready !== true) fail();
  if (m.snapshot !== undefined && m.snapshot !== 'v3') fail();
  const out = {url: m.url, site, site_suffixes: [...suffixes], deny, limits, handoff: m.handoff === true, capabilities: [...capabilities],
    snapshot: m.snapshot === 'v3' ? 'v3' : 'v2'};
  if (capabilities.includes('research_only')) {
    if (!site || m.handoff || m.connection_cookies !== undefined || !capabilities.includes('navigate')) fail();
    out.researchOnly = true;
  }
  if (m.adaptive_ready) out.adaptive_ready = true;
  if (m.connection_cookies !== undefined) {
    const cookies = m.connection_cookies;
    if (!site || !Array.isArray(cookies) || !cookies.length || cookies.length > 200 ||
        Buffer.byteLength(JSON.stringify(cookies)) > 64000) fail();
    for (const c of cookies) {
      if (!c || typeof c.domain !== 'string') fail();
      const host = c.domain.replace(/^\./, '');
      if (!guards.sameSite(host, site, suffixes) || guards.categoryOf(host, deny) ||
          !['name','value','path'].every(k => typeof c[k] === 'string' && !/[\x00-\x1f]/.test(c[k])) ||
          !c.name || !c.path.startsWith('/') || c.secure !== true || typeof c.httpOnly !== 'boolean' ||
          !Number.isFinite(c.expires) || c.expires < -1 || !['Strict','Lax','None'].includes(c.sameSite) ||
          Object.keys(c).some(k => !['name','value','domain','path','expires','httpOnly','secure','sameSite'].includes(k))) fail();
    }
    out.connectionCookies = cookies;
  }
  return out;
}

// Serialize a frame, truncating the snapshot in document order until it fits the cap.
// Truncation is reported (snapshot.truncated, snapshot.omitted, error_kind:'output_limit') and
// never crashes the session. Returns the JSON text.
function capFrame(frame, cap = FRAME_CAP) {
  // The usual frame fits. Return the exact bytes we measured.
  const encoded = JSON.stringify(frame);
  if (Buffer.byteLength(encoded) <= cap) return encoded;
  const size = () => Buffer.byteLength(JSON.stringify(frame));
  const snap = frame.snapshot;
  // Passages are for reading only: they go before any node does, and losing them is not a truncated page.
  if (snap.nodes?.some(node => node.passage !== undefined)) {
    snap.nodes.forEach(v2.dropPassage);
    if (size() <= cap) return JSON.stringify(frame);
  }
  frame.error_kind ??= 'output_limit';
  snap.truncated = true;
  const nodes = snap.nodes ?? [], html = snap.html;
  let lo = 0, hi = nodes.length;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    snap.nodes = nodes.slice(0, mid);
    if (size() <= cap) lo = mid; else hi = mid - 1;
  }
  snap.nodes = nodes.slice(0, lo);
  snap.omitted = (snap.omitted ?? 0) + (nodes.length - lo);
  if (typeof html === 'string' && size() > cap) {
    let a = 0, b = html.length;
    while (a < b) {
      const mid = (a + b + 1) >> 1;
      snap.html = html.slice(0, mid);
      if (size() <= cap) a = mid; else b = mid - 1;
    }
    snap.html = html.slice(0, a);
  }
  if (size() > cap) {  // only possible if non-snapshot fields are absurd: drop the snapshot body
    snap.nodes = []; snap.html = ''; snap.title = ''; snap.url = '';
  }
  return JSON.stringify(frame);
}

// The standing rules that need no session state: null, or 'url' / 'method'.
function standingRule(url, method) {
  let u;
  try { u = new URL(url); } catch { return 'url'; }
  if (!ALLOWED_METHODS.includes(method)) return 'method';
  return u.protocol !== 'https:' || u.username || u.password || (u.port && u.port !== '443') ? 'url' : null;
}

// Standing route rules, identical to fetch's except the request ceiling is the session budget.
// Mutates counters. Returns null to continue or {kind} to abort ('requests' means the budget
// is spent and the session must end).
function routeVerdict({url, method}, network, limits) {
  network.requests++;
  if (network.requests > limits.requests) { network.blocked_requests++; return {kind: 'requests'}; }
  const kind = standingRule(url, method);
  if (kind) {
    network.blocked_requests++;
    if (kind === 'method') network.blocked_methods++;
    return {kind};
  }
  return null;
}

// Refused WebSocket hosts that are ever reported to the host, each once. A real page uses a few socket hosts; after
// this many, new ones are only refused and counted, so a page that keeps inventing hosts cannot keep stopping actions.
const MAX_REPORTED_SOCKET_HOSTS = 16;

function newNetwork() {
  return {navigation_attempts: 0, requests: 0, blocked_requests: 0, failed_requests: 0,
    api_responses: 0, api_failures: 0, blocked_methods: 0, page_errors: 0, redirect_hops: 0, stale_state_changes: 0, background_posts_dropped: 0, downloads_cancelled: 0,
    blocked_redirects: 0,
    wait_limit_reached: false, readable_wait_limit_reached: false};
}

function errorKind(error) {
  const code = /net::(ERR_[A-Z_]+)/.exec(String(error && error.message));
  return error && error.name === 'TimeoutError' ? 'timeout' : code ? 'net::' + code[1] : 'browser_failure';
}

const {sleep} = guards;
function withCap(promise, ms) {
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(Object.assign(new Error('cap'), {name: 'TimeoutError'})), ms);
  });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

// ---- the session ------------------------------------------------------------------------------

function startSession(ctx, frame, overrides = {}) {
  const params = validateStart(frame);
  const s = new Session(ctx, params, {...hooks, ...overrides});
  ctx.setConnectionLimit(params.limits.connections + PROXY_CONNECTION_SLACK);
  s.run().catch(error => s.failOpen(error));
  const protocolError = () => { ctx.send({op: 'error'}); return s.shutdown(1); };
  return {onFrame: f => s.onFrame(f).catch(protocolError), onEof: () => s.shutdown(0), session: s};
}

// Only report a fixed category for failed initial navigation. Never export header
// values, request metadata, body text or a guessed reason for a site's decision.
function refusalCategory(response) {
  try {
    const h = response.headers();
    if (h['cf-mitigated'] === 'challenge' || ['captcha', 'challenge'].includes(h['x-amzn-waf-action']))
      return 'challenge';
    if (h['www-authenticate']) return 'auth_requested';
    const mime = (h['content-type'] || '').split(';', 1)[0].trim().toLowerCase();
    if (mime === 'text/plain') return 'plain_text';
    if (mime === 'text/html' || mime === 'application/xhtml+xml') return 'html';
  } catch {} // Diagnosis must never change the outcome or initiate another request.
  return 'unspecified';
}

class Session {
  constructor(ctx, params, hooks) {
    this.ctx = ctx; this.params = params; this.hooks = hooks;
    // A handoff extends the ceiling up to max(the starting ceiling, 1,500 s) and no further (session_limits.handoff_wall_ceiling_s).
    this.startWallMs = params.limits.wall_ms;
    this.network = newNetwork();
    this.page = null; this.browser = null; this.display = null;
    this.ready = false; this.busy = false; this.closing = false;
    this.lastSeq = 0; this.navigated = false; this.httpStatus = null;
    this.phase = 'display_startup';
    this.budgetSpent = false;
    // net_guard.cjs: the launched guard, its own request and preflight counts, and the WebSocket hosts already reported.
    this.netGuard = null; this.backstopRequests = 0; this.backstopPreflights = 0; this.reportedSockets = new Set();
    // State shared with session_act.cjs / session_guards.cjs.
    this.secrets = new Set();           // typed secrets: redaction only, cleared on shutdown
    this.cookieValues = new Set();      // a connection's cookie values (also in `secrets`): not checked in a navigate address
    this.commit = null;                 // {blocked} while a commit-like action's window is open
    this.blockedNavigation = null; this.popup = null; this.popupWork = null; this.leaving = false;
    this.recoveryWork = null; this.context = null; this.historyCdp = null; this.lateAct = null;
    this.actionDeadline = 0; this.navReasons = new Map();
    this.actRunning = false; this.guardSeq = 0; this.pendingBlocked = 0;
    this.errorDebt = false; this.lastAbortAt = 0; this.abortedNavigation = false;
    this.navSeq = 0; this.navCommits = 0; this.navEndedAt = 0;
    this.docCommits = 0; this.loginUsed = 0; this.docCommitsViaCdp = false;
    this.netInflight = new Set(); this.lastNetAt = Date.now();
    this.mainFrameId = null;
    // Human handoff (session_handoff.cjs): only for a session the host started with `handoff: true`.
    this.handoffEnabled = params.handoff === true; this.hadHandoff = false;
    this.handoff = this.handoffEnabled ? new handoffMod.Handoff(this) : null;
    // (b): the in-container wall timer. unref'd only so it never keeps an otherwise finished
    // process alive; while the session runs, stdin, the proxy and the browser do that.
    this.wallTimer = setTimeout(() => this.shutdown(3), params.limits.wall_ms + WALL_GRACE_MS);
    this.wallTimer.unref?.();
  }

  write(text) {  // ordered with tunnel frames; resolves once flushed so exit never truncates it
    const out = this.ctx.stdout ?? process.stdout;
    return new Promise(resolve => out.write(text + '\n', resolve));
  }

  // Failure before the page exists (display, launch, context): same frame shape as a failed open.
  async failOpen(error) {
    if (this.ready || this.shuttingDown) return this.shutdown(1);
    const frame = {op: 'session_opened', outcome: 'failed', error_kind: errorKind(error),
      phase: this.phase, navigated: false, challenge: false, url: this.params.url,
      snapshot: this.emptySnapshot(), network: {...this.network}};
    await this.write(capFrame(frame));
    return this.shutdown(1);
  }

  emptySnapshot() { return {title: '', url: '', nodes: [], truncated: false, omitted: 0}; }

  async resultFrame(op, extra = {}) {
    let snapshot;
    // An error page we caused (see session_guards.noteAbortedNavigation) never reaches the agent.
    if (op === 'act_result') await guards.recoverOwedErrorPage(this).catch(() => {});
    const captureStart = Date.now();
    try { snapshot = await this.snapshotWithRetry(); } catch { snapshot = this.emptySnapshot(); extra = {outcome: 'failed', error_kind: 'browser_failure', ...extra}; }
    // Chromium's own error page is never shown: no text and no refs (see session_act.cjs). Judged after the snapshot
    // too, so a page that became an error page while it was read is not passed on.
    if (this.page && (guards.isErrorPage(this.page) || guards.isErrorPage({url: () => String(snapshot.url)})))
      snapshot = {...this.emptySnapshot(), title: ERROR_PAGE_TITLE, url: 'chrome-error://chromewebdata/'};
    if (this.params.adaptive_ready) this.network.snapshot_ms = Date.now() - captureStart;
    const frame = {op, outcome: 'done', navigated: this.navigated, challenge: false,
      url: this.page ? this.page.url() : this.params.url, snapshot, network: {...this.network}, ...extra};
    if (this.httpStatus !== null) frame.http_status = this.httpStatus;
    this.navigated = false;
    // Typed secrets never leave in page-text strings. Only those: protocol fields (op, seq, ids, kinds) stay intact.
    if (this.secrets.size) {
      const redact = v2.makeRedactor(() => this.secrets);
      frame.url = v2.redactUrl(redact, frame.url);
      for (const key of ['blocked_navigation', 'popup'])
        if (frame[key] && typeof frame[key].host === 'string') frame[key] = {...frame[key], host: redact(frame[key].host).replace(/\[redacted\]/g, 'redacted')};  // host stays a valid hostname
      if (frame.covered_by && typeof frame.covered_by.name === 'string')
        frame.covered_by = {...frame.covered_by, name: redact(frame.covered_by.name)};
    }
    return capFrame(frame);
  }

  async snapshotWithRetry() {
    for (let attempt = 0; ; attempt++) {
      try { return await this.hooks.snapshot(this.page, this); }
      catch (error) {
        // A navigation can destroy the execution context mid-evaluate; wait for it to settle.
        if (attempt >= 2) throw error;
        await this.page.waitForLoadState('domcontentloaded', {timeout: 5000}).catch(() => {});
        await sleep(200);
      }
    }
  }

  spendBudget(kind) {
    if (this.budgetSpent) return;
    this.budgetSpent = true;
    this.ctx.send({op: 'budget_exhausted', kind});
    // The host terminates us. If it does not, do not linger.
    setTimeout(() => this.shutdown(4), 5000);
  }

  // The browser-wide backstop (net_guard.cjs) judges every request AFTER route() did, plus the ones route() never saw.
  // It keeps its own count under the same ceiling: network.requests stays what route() and the redirect hops counted.
  judgeBackstop(request) {
    const {network, params} = this;
    const refuse = () => { network.blocked_requests++; return {block: true}; };
    if (request.serviceWorker) return refuse();
    // A genuine CORS preflight is the browser's own and is not one of the session's requests. A server can refuse every
    // preflight, so that the request it announces is never made: preflights have their own count under the same ceiling.
    const made = request.preflight ? ++this.backstopPreflights : ++this.backstopRequests;
    if (made > params.limits.requests || this.backstopRequests > params.limits.requests) {
      this.spendBudget('requests');
      return refuse();
    }
    const standing = standingRule(request.url, request.method);
    if (standing) {
      if (standing === 'method') { network.blocked_methods++; if (this.commit) this.commit.blocked++; }
      return refuse();
    }
    const info = {...request};
    if (this.hooks.backstopGuard(info, this)) return refuse();
    // A 307/308 repeats the method and body, and neither route() nor this layer has an approval for the next address.
    return info.approval ? {block: false, onRedirect: (status, location) => guards.approveRedirect(this, info, status, location)}
      : {block: false};
  }

  // No file is ever saved (acceptDownloads is off, the container is discarded). Counted, because a click on a file link looks
  // like it worked otherwise: the host tells the agent (network.downloads_cancelled, a total for the session). A download of a
  // new window that never showed a page is reported on its opener, so each one is counted once.
  watchDownloads(page) {
    page.on('download', download => {
      this.network.downloads_cancelled++;
      download.cancel().catch(() => {});
    });
  }

  // Chromium forgets that the page was told it is online whenever a DevTools session on the page detaches
  // (net_guard.cjs stateOnline): whoever detaches one calls this afterwards. Resolves false when it cannot be said.
  restateOnline() {
    return this.sayOnline ? this.sayOnline() : Promise.resolve(false);
  }

  // A WebSocket from any context, refused at the network stack. Every attempt is counted. It is REPORTED (which stops
  // the agent for a decision) once per host while a full commit guard is armed, for the first hosts of a session only:
  // pages reconnect for ever, and one report per retry, or per new host, would stop every guarded action of such a page.
  webSocketRefused(host) {
    this.network.blocked_requests++;
    if (!this.commit || this.commit.postOnly || this.reportedSockets.has(host) ||
        this.reportedSockets.size >= MAX_REPORTED_SOCKET_HOSTS) return;
    this.reportedSockets.add(host);
    this.commit.blocked++;
  }

  async run() {
    const {ctx, params, network} = this;
    // Load the driver while Xvfb starts, only after validateStart and inside
    // this session's disposable container. Both must succeed before launch.
    const [display, chromium] = await Promise.all([
      ctx.startDisplay(), Promise.resolve().then(() => ctx.chromium),
    ]);
    this.display = display;
    await new Promise(resolve => ctx.proxy.listen(0, '127.0.0.1', resolve));
    this.phase = 'browser_launch';
    const options = {headless: false, channel: 'chromium', chromiumSandbox: true,
      // BackForwardCache off: with it on, page.goBack() restores the old document without a load
      // event and hangs until timeout (phase 0 spike a). Off, back() is a normal fresh load.
      // --no-pings: hyperlink auditing (<a ping>) POSTs to a third address when a link is clicked, outside any fetch or form. The route guard
      // refuses the 'ping' resource type as well; this makes Chromium not send it at all.
      // (net_guard.cjs merges this list with Patchright's and its own: Chromium keeps only one. FedCM is off in every
      // browser through that list.)
      args: ['--disable-quic', '--no-pings', '--force-webrtc-ip-handling-policy=disable_non_proxied_udp',
        '--disable-features=BackForwardCache']};
    this.netGuard = await this.hooks.launchBrowser({chromium, proxyPort: ctx.proxy.address().port, options,
      judge: request => this.judgeBackstop(request), onWebSocket: host => this.webSocketRefused(host),
      onLost: () => this.shutdown(1), setTunnels: ctx.setTunnels});
    this.browser = this.netGuard.browser;
    const context = await this.browser.newContext({serviceWorkers: 'block', acceptDownloads: false,
      permissions: [], viewport: null});
    await context.route('**/*', async route => {
      const request = route.request();
      const verdict = routeVerdict({url: request.url(), method: request.method()}, network, params.limits);
      if (verdict) {
        if (verdict.kind === 'requests') this.spendBudget('requests');
        if (verdict.kind === 'method' && this.commit) this.commit.blocked++;
        await route.abort(); return;
      }
      // request.frame() throws for the first navigation request of a popup: that is a main-frame hop of a
      // page we do not control yet, judged like one (and, while a commit guard is armed, refused).
      let isMainFrame = true, frameUnknown = false, isPageMain = false;
      try {
        const frame = request.frame();
        isMainFrame = frame.parentFrame() === null;
        isPageMain = !!this.page && frame === this.page.mainFrame();  // the page itself, not a popup
      } catch { frameUnknown = true; }
      let referrerHost = '';
      try { referrerHost = guards.hostOf(request.headers().referer || ''); } catch { /* none */ }
      const info = {url: request.url(), method: request.method(),
        resourceType: request.resourceType(), isNavigation: request.isNavigationRequest(), referrerHost,
        // A main frame of any page, so a popup's own navigation is judged like the page's.
        isMainFrame, isPageMain, frameUnknown};
      const reason = this.hooks.routeGuard(info, this);
      if (reason) { network.blocked_requests++; await route.abort(); return; }
      // The backstop lets this exact request through while a guard is armed only because route() just did.
      guards.approveRequest(this, {url: info.url, method: info.method, body: netGuard.routeBody(request),
        grant: info.grant});
      await route.continue();
    });
    await context.routeWebSocket('**/*', ws => {
      network.blocked_requests++;
      if (this.commit && !this.commit.postOnly) this.commit.blocked++;  // WebSockets are always refused; in a commit window they count (not in a post-only one)
      ws.close();
    });
    this.context = context;
    if (params.connectionCookies) {
      for (const cookie of params.connectionCookies) { this.secrets.add(cookie.value); this.cookieValues.add(cookie.value); }
      await context.addCookies(params.connectionCookies);
    }
    const page = this.page = await context.newPage();
    // The container has no network interface: without this the page reads navigator.onLine === false (net_guard.cjs, 7).
    this.sayOnline = await netGuard.stateOnline(context, page);
    context.on('page', popup => {
      if (popup === page) return;
      this.watchDownloads(popup);  // also a popup held for the user in a handoff
      // During a handoff with an approved identity provider one popup may be HELD and relayed to the viewer.
      if (this.handoff && this.handoff.wantsPopup()) {
        netGuard.stateOnline(context, popup).catch(() => {});  // the sign-in window the user works in reads "online" too
        this.popupWork = this.handoff.holdPopup(popup).catch(() => {});
        return;
      }
      this.popupWork = this.handlePopup(popup, page).catch(() => {});
    });
    page.on('dialog', dialog => dialog.dismiss().catch(() => {}));
    // Uploads stay forbidden: an invisible native file chooser would strand the user (H0 8.4).
    if (this.handoffEnabled) page.on('filechooser', chooser => chooser.setFiles([]).catch(() => {}));
    this.watchDownloads(page);
    page.on('pageerror', () => network.page_errors++);
    page.on('requestfailed', request => {
      network.failed_requests++;
      this.requestEnded(request, page);
    });
    page.on('requestfinished', request => this.requestEnded(request, page));
    page.on('response', response => {
      if (['fetch', 'xhr'].includes(response.request().resourceType())) {
        network.api_responses++; if (!response.ok()) network.api_failures++;
      }
    });
    // Spike b: route() never sees redirect hops, but 'request' does. Count them against the
    // request budget so a redirect loop cannot hide from it.
    page.on('request', request => {
      if (request.redirectedFrom()) {
        network.requests++; network.redirect_hops++;
        if (network.requests > params.limits.requests) this.spendBudget('requests');
      }
      // Settle bookkeeping (session_act.cjs): in-flight xhr/fetch and main-frame navigations.
      if (['fetch', 'xhr'].includes(request.resourceType())) this.netInflight.add(request);
      this.lastNetAt = Date.now();
      let ofMainFrame = false;
      try { ofMainFrame = request.isNavigationRequest() && request.frame() === page.mainFrame(); } catch { /* popup */ }
      if (ofMainFrame && params.adaptive_ready) {
        this.navStart = Date.now();
        this.priorRequests = [...this.netInflight];
      }
      if (ofMainFrame) {this.navSeq++; this.navEndedAt = 0;}
    });
    page.on('framenavigated', frame => {
      if (frame !== page.mainFrame()) return;
      if (params.adaptive_ready && this.navStart) network.commit_ms = Date.now() - this.navStart;
      this.navigated = true; this.navCommits++;
      if (!this.docCommitsViaCdp) {  // no CDP session (tests): every main-frame commit counts
        this.docCommits++;
        guards.commitGuardOnCommit(this);
      }
      if (this.handoff && this.handoff.active) this.handoff.onNav(frame.url());
      try { this.hooks.mainFrameNavigated(frame.url(), this); } catch { /* a hook must not kill the loop */ }
    });
    // The production gate needs a site to judge against; a custom guard (tests, wrappers) always installs.
    if (this.hooks.redirectGuard && (params.site !== null || this.hooks.redirectGuard !== defaultRedirectGuard))
      await this.installRedirectGate(context, page);
    await this.cdp().catch(() => {});  // navigation reasons are needed before the first action
    ctx.send({op: 'ready', v: PROTOCOL_VERSION, capabilities: params.capabilities});
    await this.open(page);
  }

  // route() never sees redirect hops (spike b), but a parallel CDP Fetch interceptor at the
  // response stage does, and failing the response stops the hop before it is sent.
  async installRedirectGate(context, page) {
    const cdp = await context.newCDPSession(page);
    const failHop = requestId =>
      cdp.send('Fetch.failRequest', {requestId, errorReason: 'BlockedByClient'}).catch(() => {});
    cdp.on('Fetch.requestPaused', event => {
      this.gateRedirect(cdp, event).catch(() => failHop(event.requestId));
    });
    await cdp.send('Fetch.enable', {patterns: [{urlPattern: '*', requestStage: 'Response'}]});
    try {
      const tree = await cdp.send('Page.getFrameTree');
      this.mainFrameId = tree && tree.frameTree && tree.frameTree.frame ? tree.frameTree.frame.id : null;
    } catch { this.mainFrameId = null; }  // unknown: hops are then judged as subresources
  }

  // Session history (spec 3.3 back): entries[0] is the initial about:blank, so "no history" means the
  // entry before the current one is missing or blank. goBack() alone cannot tell (it returns null for
  // a same-document step too).
  async cdp() {
    if (!this.historyCdp) {
      const session = this.historyCdp = await this.context.newCDPSession(this.page);
      // Why each navigation was requested (formSubmissionGet, anchorClick, scriptInitiated, ...). The route
      // cannot tell a form GET from a link; the commit guard needs to (spec 5.3.1, review M2).
      // A real document commit of the main frame (not a pushState or hash change, not a navigation that never committed:
      // a 204, a download). Only these count for the commit guard's lifetime and for login mode (docCommits).
      session.on('Page.frameNavigated', event => {
        if (event && event.frame && !event.frame.parentId) {
          this.docCommits++;
          // Chromium can drop a polling request from the replaced document without a completion event.
          // Only retire old settle bookkeeping after a real commit. Never adjust request budgets.
          for (const request of this.priorRequests ?? []) this.netInflight.delete(request);
          this.priorRequests = null;
          guards.commitGuardOnCommit(this);  // the "commit" half of the commit guard's lifetime
        }
      });
      session.on('Page.frameRequestedNavigation', event => {
        this.navReasons.set(String(event.url).split('#')[0], {reason: event.reason, at: Date.now()});
        if (this.navReasons.size > 64) this.navReasons.delete(this.navReasons.keys().next().value);
      });
      await session.send('Page.enable');
      this.docCommitsViaCdp = true;
    }
    return this.historyCdp;
  }

  async navigationHistory() {
    const cdp = await this.cdp();
    const {currentIndex, entries} = await cdp.send('Page.getNavigationHistory');
    return {currentIndex, entries};
  }

  requestEnded(request, page) {
    this.netInflight.delete(request);
    this.lastNetAt = Date.now();
    try {
      if (request.isNavigationRequest() && request.frame() === page.mainFrame()) this.navEndedAt = Date.now();
    } catch { /* a popup's request has no frame yet */ }
  }

  // window.open / target=_blank. No new tabs: the popup is closed; a same-site, allowed https URL is
  // followed in the main page, anything else is only reported (spec 5.1).
  async handlePopup(popup, page) {
    let url = popup.url();
    for (let i = 0; i < 15 && (url === 'about:blank' || url === ''); i++) {await sleep(100); url = popup.url();}
    await popup.close().catch(() => {});
    const blank = url === 'about:blank' || url === '';
    const verdict = blank ? {allowed: false} : guards.navVerdict(url, this.params);
    const host = blank ? (this.blockedNavigation ? this.blockedNavigation.host : 'unknown') : guards.hostOf(url);
    const follow = !blank && verdict.allowed && url.startsWith('https://') &&
      guards.categoryOf(host, this.params.deny) === null;
    this.popup = {host: host || 'unknown', followed: follow};
    if (!blank && !verdict.allowed) guards.recordBlockedNavigation(this, verdict, 'popup');
    if (follow) await page.goto(url, {waitUntil: 'domcontentloaded', timeout: 15000}).catch(() => {});
  }

  async gateRedirect(cdp, event) {
    const status = event.responseStatusCode;
    const location = (event.responseHeaders || []).find(h => h.name.toLowerCase() === 'location');
    if (status >= 300 && status < 400 && location) {
      let to = null;
      try { to = new URL(location.value, event.request.url).href; } catch { /* unparsable: denied */ }
      const verdict = to === null ? 'invalid_location' : this.hooks.redirectGuard(
        {from: event.request.url, to, status, method: event.request.method,
          resourceType: event.resourceType,
          // Fetch.requestPaused.frameId is the frame that ISSUED the request: a script or image of the main
          // frame carries the main frame's id, so only a Document request is a main-frame navigation.
          // If the main frame id is unknown, every Document hop is judged as a main-frame hop (fail closed).
          isMainFrame: event.resourceType === 'Document' &&
            (this.mainFrameId === null || event.frameId === this.mainFrameId)}, this);
      if (verdict) {
        this.network.blocked_requests++; this.network.blocked_redirects++;
        await cdp.send('Fetch.failRequest', {requestId: event.requestId, errorReason: 'BlockedByClient'});
        return;
      }
    }
    await cdp.send('Fetch.continueResponse', {requestId: event.requestId});
  }

  async open(page) {
    // Only classify already refused third-party frame posts. No additional request grants.
    if (this.params.researchOnly) guards.armCommitGuard(this, false, {postOnly:true, backgroundOk:true});
    const {params, network} = this;
    let outcome = 'done', kind, refusal;
    try {
      this.phase = 'navigation';
      let response;
      for (let attempt = 0; attempt < 2; attempt++) {
        network.navigation_attempts++;
        try {
          response = await page.goto(params.url, {waitUntil: 'domcontentloaded', timeout: attempt === 0 ? 20000 : 15000});
          break;
        } catch (error) {
          const transient = error.name === 'TimeoutError' ||
            /net::ERR_(CONNECTION_RESET|CONNECTION_CLOSED|HTTP2_PROTOCOL_ERROR|TIMED_OUT)\b/.test(error.message);
          if (attempt !== 0 || !transient) throw error;
        }
      }
      const status = response ? response.status() : 0;
      this.httpStatus = status;
      if (status >= 400 || status === 0) {
        if (status >= 400 && status < 600) refusal = refusalCategory(response);
        outcome = 'failed'; kind = status === 429 ? 'rate_limited' : 'http_error';
      } else {
        this.phase = 'readiness';
        let settledCounters = false;
        settledCounters = await actions.settleLoaded(page, params.adaptive_ready, network, () => this.netInflight.size > 0,
          8000, () => 6000);
        if (params.adaptive_ready)
          await require('./readiness.cjs').recheck(page, network, () => this.netInflight.size > 0, 1200,
            params.researchOnly && settledCounters === true);
        this.phase = 'extraction';
      }
    } catch (error) {
      outcome = 'failed'; kind = errorKind(error);
    }
    this.navigated = false;
    const extra = outcome === 'failed' ? {outcome, error_kind: kind, phase: this.phase} : {};
    // A renderer can stop servicing evaluations after load. Never reuse its
    // references or leave it running while the host waits for its frame.
    if (refusal) extra.refusal = refusal;
    const text = await withCap(this.resultFrame('session_opened',
      params.researchOnly ? this.withWindowExtras(extra) : extra), 6000);
    await this.write(text);
    if (outcome === 'failed') { await this.shutdown(1); return; }
    this.ready = true;
  }

  async onFrame(m) {
    if (this.closing) return;
    // Anything out of order is a protocol error: online.cjs reports it and exits.
    const bad = () => { this.ctx.send({op: 'error'}); return this.shutdown(1); };
    if (this.params.researchOnly && (handoffMod.HV_OPS.has(m.op) ||
        (m.op === 'act' && (!['navigate', 'scroll', 'wait_for_text'].includes(m.action?.type) ||
          m.login_submit || m.consent_click)))) return bad();
    if (handoffMod.HV_OPS.has(m.op)) {
      // Handoff ops are unsolicited (not seq-correlated) and valid only on a handoff-enabled, ready session with no
      // act in flight. A throw is a protocol error like any other.
      if (!this.ready || this.busy) return bad();
      return handoffMod.handleFrame(this, m);
    }
    if (!this.ready || this.busy) return bad();
    if (m.op === 'session_close') return this.close();     // (a handoff in progress is aborted by close())
    if (this.handoff && this.handoff.active) return bad();  // the host never acts during a handoff
    if (m.op !== 'act' && m.op !== 'snapshot') return bad();
    if (!Number.isInteger(m.seq) || m.seq !== this.lastSeq + 1) return bad();
    this.lastSeq = m.seq; this.busy = true;
    try {
      let extra = {};
      if (this.params.adaptive_ready) {
        delete this.network.content_rechecked;
        delete this.network.content_may_be_incomplete;
      }
      if (m.op === 'act' && this.lateAct) {
        // The previous action blew its cap and is still running in the browser. Running another one on top
        // would let two actions share windows and state: refuse until it has settled.
        extra = {outcome: 'failed', error_kind: 'timeout'};
      } else if (m.op === 'act') {
        const work = Promise.resolve().then(() => this.hooks.act(this.page, this, m));
        this.actRunning = true;
        try {
          extra = await withCap(work, ACTION_CAP_MS);
        } catch (error) {  // fixed vocabulary only: never an exception message
          const late = error && error.name === 'TimeoutError';
          extra = {outcome: 'failed', error_kind: late ? 'timeout' : 'browser_failure'};
          if (late) this.lateAct = work.catch(() => {}).then(() => { this.lateAct = null; });
        } finally {
          this.actRunning = false;
          guards.endLoginMode(this);  // login mode never outlives the act, even one that blew its cap
        }
      }
      if (this.params.adaptive_ready && !this.lateAct && (!extra.outcome || extra.outcome === 'done')) {
        const budget = m.op === 'act' ? Math.min(1200, this.actionDeadline - Date.now()) : 1200;
        if (budget > 0)
          await require('./readiness.cjs').recheck(this.page, this.network, () => this.netInflight.size > 0, budget);
        else this.network.content_may_be_incomplete = true;
      }
      if (m.op === 'act') extra = this.withWindowExtras(extra);
      await this.write(await this.resultFrame('act_result', {seq: m.seq, ...extra}));
    } finally {
      this.busy = false;
    }
  }

  // Facts about the action's window, read when the frame is built (not by the action itself).
  withWindowExtras(extra) {
    const out = {...extra};
    const blocked = guards.takeBlockedReport(this);
    if (blocked !== null) out.blocked_state_changes = blocked;
    if (this.blockedNavigation) out.blocked_navigation = {...this.blockedNavigation};
    if (this.popup) out.popup = {...this.popup};
    if (this.loginUsed) out.login_posts = this.loginUsed;  // the host spends the secret's window on it
    return out;
  }

  // The host moved the wall: only a session that has had a handoff, never shrinking, never past the ceiling.
  wallExtend(m) {
    if (!this.hadHandoff || !Number.isInteger(m.wall_ms) || m.wall_ms < this.params.limits.wall_ms ||
        m.wall_ms > Math.min(HANDOFF_WALL_CEILING_MS, Math.max(this.startWallMs, 1_500_000))) throw new Error('Invalid wall_extend');
    this.params.limits.wall_ms = m.wall_ms;
    clearTimeout(this.wallTimer);
    this.wallTimer = setTimeout(() => this.shutdown(3), m.wall_ms + WALL_GRACE_MS);
    this.wallTimer.unref?.();
  }

  async close() {
    if (this.handoff) await this.handoff.abort();
    this.closing = true;
    await this.write(JSON.stringify({op: 'session_closed', network: {...this.network}}));
    await this.shutdown(0);
  }

  async shutdown(code) {
    if (this.shuttingDown) return;
    this.shuttingDown = true; this.closing = true;
    clearTimeout(this.wallTimer);
    if (this.handoff) this.handoff.active = false;
    this.secrets.clear();
    this.cookieValues.clear();
    const {ctx} = this;
    this.netGuard?.seal();  // nothing is sent while the browser goes down (deferred and unload requests)
    try { if (this.browser) await withCap(this.browser.close(), 5000); } catch { /* exiting anyway */ }
    try { await this.netGuard?.close(); } catch { /* exiting anyway */ }
    try { if (this.display) this.display.kill(); } catch { /* ignore */ }
    for (const {socket} of ctx.sockets.values()) socket.destroy();
    try { ctx.proxy.close(); ctx.input.close(); (ctx.stdin ?? process.stdin).destroy(); } catch { /* ignore */ }
    (ctx.exit ?? process.exit)(code);
  }
}

module.exports = {refusalCategory, startSession, hooks, placeholderHooks, validateStart, capFrame, routeVerdict, standingRule, newNetwork, errorKind,
  FRAME_CAP, CEILINGS, HANDOFF_WALL_CEILING_MS, ACTION_CAP_MS, WALL_GRACE_MS, Session, PROTOCOL_VERSION, CAPABILITIES};
