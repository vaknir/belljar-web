// Human handoff, container side (docs/design/session-mode-addendum-handoff-sso.md sections 1.5-1.8 and 2.4; the wire shapes are
// in docs/design/session-seams.md "Handoff frames", the single source of truth).
//
// What this file does, and only this: stream the page (or one held popup) as JPEG frames, apply the viewer's input,
// keep the standing network rules in force with the handoff-mode exceptions the host approved, capture the values the
// user typed into sensitive fields for redaction, and clean up. It decides NOTHING about policy: whether a handoff may
// start, what the model is told and which host may be approved are the host's (H3-H5). `IDP_PROFILES` is DATA that
// makes the container refuse any approval that is not in its own table.
//
// Rules this file keeps (H0 findings, addendum section 8):
//   * Chromium is acked IMMEDIATELY. The rate is capped by a minimum interval with a TRAILING send (the newest frame
//     wins, so the last change of a page is never lost); host credits (<= 2) only gate forwarding. Ack pacing does not cap
//     fps (H0 8.2). `everyNthFrame` stays 1: H0 recommended 6 for 10 fps, but it counts compositor frames, so a SPARSE
//     update (a click that changes one label, a CAPTCHA tick settling) never reaches the 6th frame and is swallowed; a
//     static page then shows nothing at all (found live in H1). The price is encoding every frame Chromium renders.
//   * Frame geometry comes from the frame's metadata, never from constants (a popup is 480x559).
//   * A static page produces ONE frame: start, re-attach (`hv_refresh`) and every target switch restart the screencast.
//   * Printable characters are key events with `text` (pages see keydown/keypress/input/keyup); `insertText` is for
//     pastes and IME only (H0 8.3).
//   * The viewer's text is never logged, stored or put in an exception; sensitive values read back go to
//     `session.secrets` (redaction) and are never emitted.
'use strict';
const guards = require('./session_guards.cjs');
const { PrivateLogin } = require('./private_login.cjs');

// Hard-coded identity-provider profiles. The host may only ask for hosts that are listed here AND in the session's
// deny_hosts.sso (the container checks both). Mirrors src/belljar_web/guards.py IDP_PROFILES when H5 adds it.
const IDP_PROFILES = {
  google: {
    registrable: 'google.com',
    main_hosts: ['accounts.google.com'],
    post_hosts: ['accounts.google.com'],
    clear_origins: ['https://accounts.google.com'],
    clear_cookie_domains: ['google.com', 'youtube.com'],
    // Cookies of Google's country domains (google.de, google.co.uk, google.com.au ...) are cleared too: a sign-in can set
    // `SID_DE@.google.de` through accounts.google.com's own redirects. Mirrors guards.IDP_PROFILES (a test pins both).
    clear_cookie_labels: ['google'],
  },
};

// "This browser or app may not be secure": reported, never evaded. Mirrors guards.detect_idp_rejection (a test pins both).
const IDP_REJECTION = /this browser or app may not be secure|couldn.t sign you in|try using a different browser|to help keep your account secure, google blocked/i;
const HID = /^h_[A-Za-z0-9_-]{22}$/;
const REASONS = new Set(['login', 'captcha', 'sso', 'otp', 'payment']);
// Protocol v5: an `auth` handoff (login, captcha, sso, otp) is the handoff as it always was; a `payment` one opens the
// payment window of session_guards.cjs for its lifetime. The mode follows the reason, both ways.
const MODES = new Set(['auth', 'payment']);
const LOGIN_REASONS = new Set(['login', 'sso', 'otp']);   // the host counts the session as logged in from their start
const STOP_WHY = new Set(['done', 'cancelled', 'expired', 'not_opened', 'viewer_lost', 'agent_closed', 'listener_abuse',
  'session_ended']);
const FRAME_BYTES_CEILING = 600_000;
const GESTURE_CEILING_MS = 5_000;
const STEP_DOWN_BYTES = 300_000;
const BYTES_PER_S_BUDGET = 2_000_000;
const MAX_CREDITS = 2;
const MAX_INPUTS = 20_000;
const MAX_TEXT_CHARS = 8_192;
const MAX_SECRETS_PER_HANDOFF = 20;
const WHEEL_CLAMP = 2_000;
const POPUPS_PER_HANDOFF = 2;
const POPUP_URL_WAIT_MS = 3_000;
const CREDENTIAL_WATCH_MS = 1_000;

// key -> [code, windowsVirtualKeyCode, text]. Modifiers other than shift never pass.
const KEYS = {
  Enter: ['Enter', 13, '\r'], Tab: ['Tab', 9], Backspace: ['Backspace', 8], Delete: ['Delete', 46],
  Escape: ['Escape', 27], ArrowUp: ['ArrowUp', 38], ArrowDown: ['ArrowDown', 40], ArrowLeft: ['ArrowLeft', 37],
  ArrowRight: ['ArrowRight', 39], Home: ['Home', 36], End: ['End', 35], PageUp: ['PageUp', 33],
  PageDown: ['PageDown', 34], Space: ['Space', 32, ' '],
};
// The pre-filter classes of snapshot_v2.cjs (password, one-time-code, OTP name match).
// What a visible field must be named like to count as "asking for a credential" on a verification page.
const CREDENTIAL_NAME = '(^|[^a-z])(password|passwd|passcode|otp|one[ _-]?time|verification[ _-]code|security[ _-]code|2fa|card[ _-]?number|cc[-_]?num(ber)?|cvv|cvc|pin[ _-]code)([^a-z]|$)';
// What a field must be named like to count as a SIGN-IN (signInInPage): the credential names above without the card ones.
// A card field warns (the banner) but logs nobody in. `card` names a card field FIRST, whatever its type or masking (a CVV
// as a password field, a CSS-masked CVC, "Card security code"): "card" anywhere (giftcard_pin), cvv, cvc, csc, cc-num/cc-exp.
// A field called only "Security code" cannot be told from an SMS code and counts as a sign-in. Joined and camelCase names
// count too (otpcode, mfa_code, totp, verificationCode: signInInPage splits camelCase first): a miss is the unsafe direction.
const SIGN_IN_NAME = '(^|[^a-z])(password|passwd|passcode|otp|totp|mfa|2fa|two[ _-]?factor|one[ _-]?time|verification[ _-]?code|' +
  'security[ _-]?code|sms[ _-]?code|auth(entication|enticator)?[ _-]?code|pin[ _-]?code)(code|token)?([^a-z]|$)';
const CARD_NAME = 'card|cvv|cvc|(^|[^a-z])csc([^a-z]|$)|(^|[^a-z])cc[ _-]?(num|number|csc|exp)';
const SIGN_IN_ARGS = {name: SIGN_IN_NAME, card: CARD_NAME};
const OTP_NAME = '\\b(otp|one ?time|verification code|security code|passcode|2fa|authenticat(or|ion) code|sms code|pin code)\\b';

const isInt = v => Number.isInteger(v);
const hasControl = s => /[\p{Cc}\p{Cf}]/u.test(s);
const codePoints = s => [...s].length;
const origin = url => { try { const u = new URL(url); return u.protocol === 'https:' ? u.origin : null; } catch { return null; } };
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
// A host the host-side wire schema accepts (a page controls what hostOf() returns; an invalid value would end the session).
const safeHost = host => (typeof host === 'string' && /^[a-z0-9][a-z0-9._-]{0,252}$/.test(host) ? host : null);

// The public suffixes a country variant of a brand label may sit under: `google.<2-3 letters>` and `google.com.au`,
// `google.co.uk`. Clearing is the safe direction to be broad in; `idp_site` (guards.py) refuses such SESSION sites.
const CCTLD = '(?:[a-z]{2,3}|(?:com?|org|net|gov|edu)\\.[a-z]{2})';

function domainRegex(domains, labels = []) {
  function literalLabel(label) {
    if (typeof label !== 'string' || !/^[a-z0-9-]{1,63}$/.test(label)) throw new TypeError('Invalid cookie label');
    return label;
  }
  const names = domains.map(domain => domain.split('.').map(literalLabel).join('[.]'));
  const variants = labels.map(label => `${literalLabel(label)}[.]${CCTLD}`);
  return new RegExp(`^(?:.*[.])?(?:${names.concat(variants).join('|')})$`);
}

const SNAPSHOT_KEY = 'belljar.snapshot.v2';        // the isolated-world registry snapshot_v2.cjs keeps (secretEls lives there)
const INIT_KEY = 'belljar.handoff.initial';

// Runs INSIDE the page's isolated world (it is stringified: no closures, only `a`). mode 'baseline' remembers every text field's
// value; mode 'capture' returns the values to scrub from what the agent will read, and marks every field that was typed into (its
// value differs from the baseline, or it is new), is a credential-like field, or masks its text (`-webkit-text-security`) as a
// secret element, so the snapshot reports `filled` and never the value. Returns `{value, sensitive}` pairs. Open shadow roots are searched too.
function captureInPage(a) {
  const init = (globalThis[Symbol.for(a.initKey)] ||= new WeakMap());
  const key = Symbol.for(a.worldKey);
  // The same shape snapshot_v2.cjs creates for itself (world()): created here only if no snapshot ran in this document yet.
  const world = (globalThis[key] ||= {token: 'hv', next: 1, ids: new WeakMap(), byId: new Map(), redact: [], secretEls: new WeakSet()});
  const otp = new RegExp(a.pattern, 'i');
  const fields = [];
  const visit = root => {
    for (const el of root.querySelectorAll('*')) {
      if (el.shadowRoot) visit(el.shadowRoot);
      if (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA' || el.isContentEditable === true) fields.push(el);
    }
  };
  visit(document);
  const out = [];
  for (const el of fields) {
    const type = (el.type || '').toLowerCase();
    if (el.tagName === 'INPUT' && ['checkbox', 'radio', 'button', 'submit', 'reset', 'image', 'file', 'range', 'color', 'hidden'].includes(type)) continue;
    const value = el.tagName === 'INPUT' || el.tagName === 'TEXTAREA' ? el.value : el.innerText;
    if (typeof value !== 'string' || !value) continue;
    if (a.mode === 'baseline') { init.set(el, value); continue; }
    const tokens = String((el.getAttribute && el.getAttribute('autocomplete')) || '').toLowerCase().split(/\s+/);
    const hay = [el.name, el.id, el.getAttribute && el.getAttribute('aria-label'), el.placeholder].join(' ');
    let masked = false;
    try { masked = String(getComputedStyle(el).webkitTextSecurity || 'none') !== 'none'; } catch { /* not styled */ }
    const sensitive = type === 'password' || tokens.some(t => ['one-time-code', 'current-password', 'new-password'].includes(t)) ||
      otp.test(hay) || masked;
    const typed = init.get(el) !== value;
    if (!sensitive && !typed) continue;
    world.secretEls.add(el);          // marked whatever its length: the snapshot must never show it
    // A one or two character value would redact every such letter on every page, and a very long one is not worth a redaction
    // pattern: such a field is only marked (`filled`).
    if ((sensitive || value.length >= 3) && value.length <= 512) out.push({value, sensitive});
  }
  return out.slice(0, 20);
}

// Runs INSIDE the page (stringified): is a credential-like field VISIBLE? Open shadow roots are searched; a field that masks its text
// with CSS (`-webkit-text-security`) counts whatever it is called. Closed shadow roots cannot be reached from page script (residual).
function credentialInPage(pattern) {
  const re = new RegExp(pattern, 'i');
  const visit = root => {
    for (const el of root.querySelectorAll('*')) {
      if (el.shadowRoot && visit(el.shadowRoot)) return true;
      if (el.tagName !== 'INPUT' && el.tagName !== 'TEXTAREA') continue;
      const type = (el.type || '').toLowerCase();
      if (type === 'hidden') continue;
      const box = el.getBoundingClientRect(), style = getComputedStyle(el);
      if (box.width <= 0 || box.height <= 0 || style.visibility === 'hidden' || style.display === 'none') continue;
      const tokens = String(el.getAttribute('autocomplete') || '').toLowerCase().split(/\s+/);
      const hay = [el.name, el.id, el.getAttribute('aria-label'), el.placeholder].join(' ');
      const masked = String(style.webkitTextSecurity || 'none') !== 'none';
      if (type === 'password' || masked || tokens.some(t => ['current-password', 'new-password', 'one-time-code', 'cc-number', 'cc-csc'].includes(t)) ||
          re.test(hay)) return true;
    }
    return false;
  };
  return visit(document);
}

// Runs INSIDE the page (stringified): is a SIGN-IN field on screen, one a person could be using right now? A password, a
// one-time code, a username or passkey field (a push or passkey sign-in has nothing else to see; review H1), a field named
// like a code or password (`pattern`: a cross-site widget's `<input name="otp" autocomplete="off">`, whose typing is not
// captured), or one that masks its text with CSS (`-webkit-text-security`: a PIN). Narrower than the banner on purpose,
// because it makes the session count as logged in: in the viewport and not transparent, so a login form hidden in a closed
// header menu does not count, and card fields (autocomplete cc-*, or named or labelled like a card: `a.card`; never the
// id) do not either, whatever their type or masking, unless the page marks the field as a sign-in by its autocomplete. `a`: {name, card} patterns (SIGN_IN_ARGS).
function signInInPage(a) {
  const SIGN_IN = ['current-password', 'one-time-code', 'username', 'webauthn'];
  const re = new RegExp(a.name, 'i'), card = new RegExp(a.card, 'i');
  const visit = root => {
    for (const el of root.querySelectorAll('input')) {
      const type = (el.type || '').toLowerCase();
      if (type === 'hidden') continue;
      const tokens = String(el.getAttribute('autocomplete') || '').toLowerCase().split(/\s+/);
      // camelCase split into words (otpCode -> "otp Code"), so the word boundaries of the patterns see them.
      const words = parts => parts.join(' ')
        .replace(/([a-z])([A-Z])/g, '$1 $2').replace(/([A-Z])([A-Z][a-z])/g, '$1 $2');   // otpCode, OTPCode; "2FA" stays whole
      const hay = words([el.name, el.id, el.getAttribute('aria-label'), el.placeholder]);
      // The page's own sign-in hint (autocomplete) counts first, whatever the field is called ("login-card" is page layout,
      // a bank's "Card number" login). Without one, a card field (cc-* autocomplete, or card words in its NAME or LABEL;
      // never the id, which names layout) is no sign-in, however it is typed or styled: judged before the password and
      // masking tests.
      const hinted = tokens.some(t => SIGN_IN.includes(t));
      if (!hinted && (tokens.some(t => t.startsWith('cc-')) ||
          card.test(words([el.name, el.getAttribute('aria-label'), el.placeholder])))) continue;
      const box = el.getBoundingClientRect(), style = getComputedStyle(el);
      const masked = String(style.webkitTextSecurity || 'none') !== 'none';
      if (type !== 'password' && !hinted && !masked && !re.test(hay)) continue;
      const onScreen = box.width > 0 && box.height > 0 && box.bottom > 0 && box.right > 0 &&
        box.top < window.innerHeight && box.left < window.innerWidth;
      if (onScreen && style.visibility !== 'hidden' && style.display !== 'none' && Number(style.opacity) > 0.1) return true;
    }
    for (const el of root.querySelectorAll('*')) if (el.shadowRoot && visit(el.shadowRoot)) return true;
    return false;
  };
  return visit(document);
}

// ---- validation (pure, unit tested) ------------------------------------------------------------------------------

function validateStart(m) {
  const bad = () => { throw new Error('Invalid hv_start'); };
  if (typeof m.hid !== 'string' || !HID.test(m.hid) || !REASONS.has(m.reason)) bad();
  const mode = m.mode ?? 'auth';
  if (!MODES.has(mode) || (mode === 'payment') !== (m.reason === 'payment')) bad();
  if (!isInt(m.max_fps) || m.max_fps < 1 || m.max_fps > 10) bad();
  if (!isInt(m.quality) || m.quality < 30 || m.quality > 70) bad();
  if (!isInt(m.max_frame_bytes) || m.max_frame_bytes < 1000 || m.max_frame_bytes > FRAME_BYTES_CEILING) bad();
  if (!isInt(m.gesture_window_ms) || m.gesture_window_ms < 0 || m.gesture_window_ms > GESTURE_CEILING_MS) bad();
  const post = m.captcha_post ?? [];
  if (!Array.isArray(post) || post.length > 20) bad();
  for (const e of post) {
    if (!e || typeof e.host !== 'string' || !/^(@site|[a-z0-9.-]{1,253})$/.test(e.host) ||
        typeof e.path_prefix !== 'string' || !e.path_prefix.startsWith('/') || e.path_prefix.length > 200) bad();
  }
  return {hid: m.hid, reason: m.reason, mode, maxFps: m.max_fps, quality: m.quality, maxFrameBytes: m.max_frame_bytes,
    gestureMs: m.gesture_window_ms, captchaPost: post.map(e => ({host: e.host, path_prefix: e.path_prefix}))};
}

// An input event, or null when it must be dropped. `frame` is the last frame's {w, h} of the active target.
function validateEvent(ev, frame) {
  if (!ev || typeof ev !== 'object') return null;
  if (ev.kind === 'mouse') {
    if (!['pressed', 'released', 'moved', 'wheel'].includes(ev.type)) return null;
    if (!isInt(ev.x) || !isInt(ev.y) || ev.x < 0 || ev.y < 0 || !frame || ev.x >= frame.w || ev.y >= frame.h) return null;
    const button = ev.button ?? (ev.type === 'moved' || ev.type === 'wheel' ? 'none' : 'left');
    if (button !== 'left' && button !== 'none') return null;           // no right or middle button
    if ((ev.type === 'pressed' || ev.type === 'released') && button !== 'left') return null;
    const clicks = ev.clicks ?? 1;
    if (!isInt(clicks) || clicks < 1 || clicks > 3) return null;
    const out = {kind: 'mouse', type: ev.type, x: ev.x, y: ev.y, button, clicks};
    if (ev.type === 'wheel') {
      const dx = ev.dx ?? 0, dy = ev.dy ?? 0;
      if (!isInt(dx) || !isInt(dy)) return null;
      out.dx = Math.max(-WHEEL_CLAMP, Math.min(WHEEL_CLAMP, dx)); out.dy = Math.max(-WHEEL_CLAMP, Math.min(WHEEL_CLAMP, dy));
    }
    return out;
  }
  if (ev.kind === 'key') {
    if (typeof ev.key !== 'string' || !Object.hasOwn(KEYS, ev.key) || !['down', 'up'].includes(ev.type)) return null;
    if (ev.shift !== undefined && typeof ev.shift !== 'boolean') return null;
    return {kind: 'key', key: ev.key, type: ev.type, shift: ev.shift === true};
  }
  if (ev.kind === 'char') {
    if (typeof ev.ch !== 'string' || codePoints(ev.ch) !== 1 || hasControl(ev.ch)) return null;
    return {kind: 'char', ch: ev.ch};
  }
  if (ev.kind === 'text') {
    if (typeof ev.text !== 'string' || !ev.text.length || ev.text.length > 1024 || hasControl(ev.text)) return null;
    return {kind: 'text', text: ev.text};
  }
  return null;
}

// hv_allow: only hosts the container's own profile table lists, and only if the session's deny_hosts.sso lists them too.
function validateAllow(m, denySso) {
  const profile = typeof m.idp === 'string' && Object.hasOwn(IDP_PROFILES, m.idp) ? IDP_PROFILES[m.idp] : null;
  if (!profile) return null;
  const list = v => Array.isArray(v) && v.length >= 1 && v.length <= 8 && v.every(h => typeof h === 'string');
  if (!list(m.main_hosts) || !list(m.post_hosts)) return null;
  const sso = new Set(denySso || []);
  if (!m.main_hosts.every(h => profile.main_hosts.includes(h) && sso.has(h))) return null;
  if (!m.post_hosts.every(h => profile.post_hosts.includes(h) && sso.has(h))) return null;
  return {idp: m.idp, profile, main_hosts: new Set(m.main_hosts), post_hosts: new Set(m.post_hosts)};
}

// An https URL on exactly one of the hosts: no userinfo, port absent or 443, no trailing dot (the URL parser keeps one).
function exactHttpsHost(url, hosts) {
  let u;
  try { u = new URL(url); } catch { return false; }
  return u.protocol === 'https:' && !u.username && !u.password && (!u.port || u.port === '443') && hosts.has(u.hostname);
}

function captchaMatch(entries, url, site, suffixes = []) {
  let u;
  try { u = new URL(url); } catch { return false; }
  if (u.protocol !== 'https:') return false;
  return entries.some(e => {
    const hostOk = e.host === '@site' ? !!site && guards.sameSite(u.hostname, site, suffixes) : u.hostname === e.host;
    return hostOk && u.pathname.startsWith(e.path_prefix);
  });
}

// ---- the handoff -----------------------------------------------------------------------------------------------

class Handoff {
  constructor(session) {
    this.session = session;
    this.active = false; this.stopping = false;
    this.reset();
  }

  reset() {
    this.privateLogin?.invalidate();
    this.privateLogin = new PrivateLogin(this);
    this.hid = null; this.reason = null; this.opts = null; this.mode = 'auth';
    this.paymentChain = new Set();   // off-site hosts a payment host sent the viewer to, this payment handoff only
    this.credits = 0; this.n = 0; this.latest = null; this.timer = null; this.lastSentAt = -Infinity; this.forceNext = false;
    this.target = 'page'; this.cdp = null; this.pageCdp = null; this.popupCdp = null; this.held = null;
    this.lastMeta = null; this.nth = 6; this.quality = 55; this.degraded = false;
    this.lastSeq = 0; this.queue = Promise.resolve(); this.inputs = 0; this.textChars = 0;
    this.gestureAt = -Infinity; this.approved = null; this.allowRejected = false;
    this.window = []; this.popups = 0; this.seenOrigins = new Set(); this.secretsAdded = 0;
    this.stats = {frames: 0, frame_bytes: 0, dropped: 0, inputs: 0, sensitive_typed: false, credential_seen: false, popups: 0,
      blocked_navigations: 0};
    this.startCommits = 0; this.startBlocked = 0;
    this.credCheck = null;
  }

  get ctx() { return this.session.ctx; }
  emit(o) { this.ctx.send({...o, hid: this.hid}); }
  event(kind, extra = {}) { if (this.active) this.emit({op: 'hv_event', kind, ...extra}); }

  // -- start ---------------------------------------------------------------------------------------------------------
  async start(m) {
    const s = this.session;
    const opts = validateStart(m);
    if (this.active || this.stopping || !s.ready || s.busy || s.closing) throw new Error('hv_start out of order');
    // A payment handoff only where the host negotiated it (protocol v5 capabilities on session_start).
    if (opts.mode === 'payment' && !(s.params.capabilities || []).includes('payment_handoff')) throw new Error('Invalid hv_start');
    s.hadHandoff = true;
    this.reset();
    this.opts = opts; this.hid = opts.hid; this.reason = opts.reason; this.mode = opts.mode;
    this.quality = opts.quality; this.nth = 1;   // NOT everyNthFrame pacing: see the header (sparse updates would be swallowed)
    this.active = true;
    this.siteOrigin = origin(s.page.url());
    this.startCommits = s.docCommits || 0;
    const blocked = guards.takeBlockedReport(s);   // blocks the agent has not read are handed to the host now
    this.startBlocked = s.commit ? s.commit.blocked : 0;
    try {
      this.pageCdp = await s.context.newCDPSession(s.page);
      await this.attach(this.pageCdp, 'page', s.page);
    } catch {
      return this.failStart();
    }
    await this.baseline();
    const viewport = await this.viewport(s.page);
    this.lastMeta = viewport;
    this.emit({op: 'hv_started', viewport, ...(blocked ? {blocked_state_changes: blocked} : {})});
    this.startCredentialWatch();
  }

  async viewport(page) {
    try {
      return await page.evaluate(() => ({w: window.innerWidth, h: window.innerHeight}));
    } catch { return {w: 1050, h: 793}; }
  }

  async failStart() {
    const hid = this.hid;
    this.active = false;
    await this.detachAll();
    this.ctx.send({op: 'hv_stopped', hid, why: 'start_failed', summary: this.summary()});
    this.reset();
  }

  // -- screencast ----------------------------------------------------------------------------------------------------
  async attach(cdp, target, page) {
    this.cdp = cdp; this.target = target; this.targetPage = page;
    cdp.removeAllListeners?.('Page.screencastFrame');
    cdp.on('Page.screencastFrame', ev => this.onScreencastFrame(ev, cdp, target));
    await this.startScreencast(cdp);
  }

  startScreencast(cdp) {
    return cdp.send('Page.startScreencast', {format: 'jpeg', quality: this.quality, maxWidth: 1280, maxHeight: 900,
      everyNthFrame: this.nth});
  }

  async restartScreencast() {
    if (!this.active || !this.cdp) return;
    try {
      await this.cdp.send('Page.stopScreencast');
      this.forceNext = true;
      await this.startScreencast(this.cdp);
    } catch { /* the page is going away */ }
  }

  onScreencastFrame(ev, cdp, target) {
    // Ack Chromium at once: throttling is OURS (H0 8.2).
    cdp.send('Page.screencastFrameAck', {sessionId: ev.sessionId}).catch(() => {});
    if (!this.active || cdp !== this.cdp || target !== this.target) return;
    const md = ev.metadata || {};
    const meta = {w: Math.round(md.deviceWidth), h: Math.round(md.deviceHeight),
      scale: Math.round((md.pageScaleFactor ?? 1) * 1000) / 1000, offset_top: Math.round(md.offsetTop ?? 0)};
    if (!(meta.w > 0 && meta.h > 0)) return;
    this.lastMeta = {w: meta.w, h: meta.h};
    const data = ev.data;
    const bytes = Math.floor(data.length * 3 / 4) - (data.endsWith('==') ? 2 : data.endsWith('=') ? 1 : 0);
    if (bytes > this.opts.maxFrameBytes) { this.stats.dropped++; return; }
    if (bytes > STEP_DOWN_BYTES && !this.degraded && this.quality > 35) {
      this.degraded = true; this.quality = 35;
      this.restartScreencast();                         // the next frames are smaller
    }
    const now = Date.now();
    this.window = this.window.filter(([t]) => now - t < 5000);
    if (this.window.reduce((n, [, b]) => n + b, 0) + bytes > BYTES_PER_S_BUDGET * 5) { this.stats.dropped++; return; }
    this.latest = {data, meta, bytes, target};
    this.pump();
  }

  // Forward the newest frame when a credit is free and the minimum interval has passed; otherwise wait for either.
  pump() {
    if (!this.active || !this.latest || this.credits <= 0 || this.timer) return;
    const wait = this.forceNext ? 0 : this.lastSentAt + 1000 / this.opts.maxFps - Date.now();
    if (wait > 0) { this.timer = setTimeout(() => { this.timer = null; this.pump(); }, wait); return; }
    const f = this.latest; this.latest = null; this.credits--; this.n++; this.forceNext = false;
    this.lastSentAt = Date.now(); this.window.push([this.lastSentAt, f.bytes]);
    this.stats.frames++; this.stats.frame_bytes += f.bytes;
    this.emit({op: 'hv_frame', n: this.n, target: f.target, jpeg_b64: f.data, meta: f.meta});
  }

  credit(m) {
    if (!isInt(m.n) || m.n < 1 || m.n > 2) throw new Error('Invalid hv_credit');
    if (!this.active || m.hid !== this.hid) return;     // a late credit of an ended handoff
    this.credits = Math.min(MAX_CREDITS, this.credits + m.n);
    this.pump();
  }

  async refresh(m) {
    if (!this.active || m.hid !== this.hid) return;
    await this.restartScreencast();
  }

  // -- input ---------------------------------------------------------------------------------------------------------
  input(m) {
    if (!this.active || m.hid !== this.hid) return;              // stale handoff
    if (!isInt(m.seq) || m.seq <= this.lastSeq) return;          // replay or reorder
    this.lastSeq = m.seq;
    const ev = validateEvent(m.ev, this.lastMeta);
    if (!ev) return;
    if (this.inputs >= MAX_INPUTS) return;
    if (ev.kind === 'text' || ev.kind === 'char') {
      const len = ev.kind === 'text' ? ev.text.length : 1;
      if (this.textChars + len > MAX_TEXT_CHARS) return;
      this.textChars += len;
    }
    this.inputs++; this.stats.inputs++;
    // Strictly in arrival order, one at a time, whatever the browser's latency.
    this.queue = this.queue.then(() => this.apply(ev)).catch(() => {});
  }

  gestureOpen() { return this.active && Date.now() - this.gestureAt <= this.opts.gestureMs; }

  async apply(ev) {
    if (!this.active || !this.cdp) return;
    const cdp = this.cdp;
    if (ev.kind === 'mouse') {
      // The gesture window opens on a mouse PRESS, Enter and Space only (addendum 2.4): typing, pasting and releasing a button
      // are not "the user decided to submit", and must not let a page's script POST for the next five seconds.
      if (ev.type === 'pressed') { await this.captureSensitive(); this.gestureAt = Date.now(); }
      if (ev.type === 'wheel') {
        return cdp.send('Input.dispatchMouseEvent', {type: 'mouseWheel', x: ev.x, y: ev.y, deltaX: ev.dx, deltaY: ev.dy});
      }
      const type = {pressed: 'mousePressed', released: 'mouseReleased', moved: 'mouseMoved'}[ev.type];
      return cdp.send('Input.dispatchMouseEvent', {type, x: ev.x, y: ev.y, button: ev.type === 'moved' ? 'none' : 'left',
        clickCount: ev.type === 'moved' ? 0 : ev.clicks, buttons: ev.type === 'pressed' ? 1 : 0});
    }
    if (ev.kind === 'key') {
      const [code, vk, text] = KEYS[ev.key];
      if (ev.type === 'down' && (ev.key === 'Enter' || ev.key === 'Tab')) await this.captureSensitive();
      if (ev.type === 'down' && (ev.key === 'Enter' || ev.key === 'Space')) this.gestureAt = Date.now();
      const base = {key: ev.key === 'Space' ? ' ' : ev.key, code, windowsVirtualKeyCode: vk, modifiers: ev.shift ? 8 : 0};
      if (ev.type === 'up') return cdp.send('Input.dispatchKeyEvent', {type: 'keyUp', ...base});
      return cdp.send('Input.dispatchKeyEvent', text ? {type: 'keyDown', ...base, text, unmodifiedText: text}
        : {type: 'rawKeyDown', ...base});
    }
    if (ev.kind === 'char') {
      if (ev.ch === ' ') this.gestureAt = Date.now();          // the Space key (the viewer sends it as a character)
      await cdp.send('Input.dispatchKeyEvent', {type: 'keyDown', key: ev.ch, text: ev.ch, unmodifiedText: ev.ch});
      return cdp.send('Input.dispatchKeyEvent', {type: 'keyUp', key: ev.ch});
    }
    if (ev.kind === 'text') {
      return cdp.send('Input.insertText', {text: ev.text});
    }
  }

  // The values the page's fields held when the handoff began (or when a popup was held): whatever differs later was typed by the
  // user (or by a script reacting to the user), whatever the field is called or how it is styled (N1).
  async baseline() {
    const s = this.session;
    for (const page of [s.page, ...(this.held ? [this.held] : [])]) {
      let frames = [];
      try { frames = page.frames(); } catch { continue; }
      for (const frame of frames) {
        try { await frame.evaluate(captureInPage, {mode: 'baseline', pattern: OTP_NAME, worldKey: SNAPSHOT_KEY, initKey: INIT_KEY}); } catch { /* skip */ }
      }
    }
  }

  // -- sensitive values ----------------------------------------------------------------------------------------------
  // Deliberate deviation from "`.value` is never read" (spec 4.1): the value is read for REDACTION only, in the isolated
  // world, and never emitted. The host's SecretScrubber does not get it (addendum R-H4).
  async captureSensitive() {
    const s = this.session;
    const pages = [s.page, ...(this.held ? [this.held] : [])];
    const site = s.params.site || guards.hostOf(s.page.url());
    for (const page of pages) {
      let frames = [];
      try { frames = page.frames(); } catch { continue; }
      for (const frame of frames) {
        const host = guards.hostOf(frame.url());
        const sameSite = page !== s.page || frame === page.mainFrame() || (site && (host === site || host.endsWith('.' + site)));
        if (!sameSite) continue;
        let values = [];
        try {
          values = await frame.evaluate(captureInPage, {mode: 'capture', pattern: OTP_NAME, worldKey: SNAPSHOT_KEY, initKey: INIT_KEY});
        } catch { continue; }
        if (!Array.isArray(values)) continue;
        for (const item of values) {
          const value = typeof item === 'string' ? item : item && item.value;        // (a bare string is a credential-like value)
          const sensitive = typeof item === 'string' || !!(item && item.sensitive);
          if (typeof value !== 'string') continue;
          if (this.secretsAdded >= MAX_SECRETS_PER_HANDOFF && !s.secrets.has(value)) break;
          if (!s.secrets.has(value)) { s.secrets.add(value); this.secretsAdded++; }
          if (sensitive) this.stats.sensitive_typed = true;      // an ordinary field the user filled is scrubbed but is not "a credential"
        }
      }
    }
  }

  // -- a credential asked for on a verification page (T-H1) ---------------------------------------------------------------
  // During a `captcha` handoff a visible password / one-time-code / card field is a phishing sign: the viewer shows the red
  // banner (the host adds the fixed wording). Checked about once a second in every frame; reported on each appearance.
  startCredentialWatch() {
    if (this.reason !== 'captcha') return;
    this.credShown = false;
    this.credTimer = setInterval(() => this.checkCredential(), CREDENTIAL_WATCH_MS);
    if (this.credTimer.unref) this.credTimer.unref();
  }

  // One check at a time: a call while one runs gets THAT check's promise, so stop() can wait for it (review 2026-12-14: a
  // sample still running when the handoff stopped used to land after the end-of-handoff guard decision).
  checkCredential() {
    if (!this.active) return Promise.resolve();
    if (!this.credCheck) this.credCheck = this.runCredentialCheck().finally(() => { this.credCheck = null; });
    return this.credCheck;
  }

  async runCredentialCheck() {
    // The banner is a captcha handoff's only: a login page is MEANT to show a password field (and stop()'s last look runs
    // for every reason, where no watch ever set `credShown`).
    const visible = this.reason === 'captcha' && await this.credentialVisible();
    if (visible && !this.credShown) this.event('credential_visible');
    // Sticky: a sign-in shown at any time may have logged the browser in. Judged by its own, narrower test (signInInPage),
    // not by the banner's: a card field or a hidden header login warns, but is no sign-in.
    if (!this.stats.credential_seen && await this.signInVisible()) this.stats.credential_seen = true;
    this.credShown = visible;
  }

  async signInVisible() {
    return this.anyFrame(signInInPage, SIGN_IN_ARGS);
  }

  async anyFrame(fn, arg) {
    const pages = [this.session.page, ...(this.held ? [this.held] : [])];
    for (const page of pages) {
      let frames = [];
      try { frames = page.frames(); } catch { continue; }
      for (const frame of frames) {
        try {
          if (await frame.evaluate(fn, arg) === true) return true;   // exactly true: anything else a page returns is no
        } catch { /* a frame that cannot be read is not reported */ }
      }
    }
    return false;
  }

  async credentialVisible() {
    return this.anyFrame(credentialInPage, CREDENTIAL_NAME);
  }

  // -- approved hosts (data only; the policy is H5's) ------------------------------------------------------------------
  allow(m) {
    if (!this.active || m.hid !== this.hid) return;
    const approved = validateAllow(m, this.session.params.deny.sso);
    if (!approved) { this.event('allow_rejected'); return; }
    this.approved = approved;
  }

  isApprovedMain(url) { return !!(this.active && this.approved && exactHttpsHost(url, this.approved.main_hosts)); }
  isApprovedPost(url) { return !!(this.active && this.approved && exactHttpsHost(url, this.approved.post_hosts)); }
  captchaPostAllowed(url) {
    return this.active && this.reason === 'captcha' && captchaMatch(this.opts.captchaPost, url, this.session.params.site,
      this.session.params.site_suffixes);
  }

  // -- popups: exactly one held popup, only to an approved main host ----------------------------------------------------
  wantsPopup() { return !!(this.active && ((this.approved && this.approved.main_hosts.size) || this.mode === 'payment')); }

  async holdPopup(popup) {
    let url = popup.url();
    for (let i = 0; i < POPUP_URL_WAIT_MS / 20 && (url === 'about:blank' || url === ''); i++) { await sleep(20); url = popup.url(); }
    const host = safeHost(guards.hostOf(url));
    // Held: an approved identity provider's popup, or in the payment window a payment host's (a wallet such as PayPal).
    const allowedPopup = this.mode === 'payment' ? guards.paymentHostOk(host, this.session) && /^https:\/\//.test(url)
      : !!this.approved && exactHttpsHost(url, this.approved.main_hosts);
    if (!this.active || this.held || this.popups >= POPUPS_PER_HANDOFF || !allowedPopup) {
      await popup.close().catch(() => {});
      this.event('popup_refused', host ? {host} : {});     // a host the wire schema would refuse is not reported at all
      return;
    }
    this.privateLogin.invalidate();
    this.popups++; this.stats.popups++; this.held = popup;
    popup.on('dialog', d => d.dismiss().catch(() => {}));
    popup.on('download', d => d.cancel().catch(() => {}));
    popup.on('filechooser', fc => fc.setFiles([]).catch(() => {}));
    popup.on('close', () => this.onPopupClosed(popup));
    popup.on('framenavigated', f => { if (f === popup.mainFrame()) this.onNav(f.url(), popup); });
    this.event('popup_opened', {host});
    try {
      this.noteOrigin(url);
      await this.baseline();
      await this.cdp.send('Page.stopScreencast').catch(() => {});
      this.popupCdp = await this.session.context.newCDPSession(popup);
      await this.attach(this.popupCdp, 'popup', popup);
      this.onNav(popup.url(), popup);
      this.forceNext = true;
    } catch { await popup.close().catch(() => {}); }
  }

  async onPopupClosed(popup) {
    if (this.held !== popup) return;
    this.privateLogin.invalidate();
    this.held = null;
    if (this.popupCdp) {
      await this.popupCdp.detach().catch(() => {}); this.popupCdp = null;
      await this.session.restateOnline?.();   // a detached DevTools session takes the page's online state with it
    }
    if (!this.active) return;
    this.event('popup_closed');
    try {
      await this.attach(this.pageCdp, 'page', this.session.page);
      this.onNav(this.session.page.url());
      this.forceNext = true;
    } catch { /* closing */ }
  }

  // -- events from the session ------------------------------------------------------------------------------------------
  noteOrigin(url) {
    const o = origin(url);
    if (o) this.seenOrigins.add(o);
    return o;
  }
  onNav(url, page = this.session.page) {
    this.privateLogin.invalidate();
    const o = this.noteOrigin(url);
    if (o && page === this.targetPage) this.event('nav', {origin: o});
  }
  onBlockedNavigation(verdict) {
    this.stats.blocked_navigations++;
    const host = verdict && safeHost(verdict.host);
    if (host) this.event('blocked_navigation', {host});
  }

  // -- stop ------------------------------------------------------------------------------------------------------------
  summary(extra = {}) {
    const s = this.session;
    const blocked = s.commit ? Math.max(0, s.commit.blocked - this.startBlocked) : 0;
    return {frames: this.stats.frames, frame_bytes: this.stats.frame_bytes, inputs: this.stats.inputs,
      sensitive_typed: this.stats.sensitive_typed, credential_seen: this.stats.credential_seen, main_commits: Math.max(0, (s.docCommits || 0) - this.startCommits),
      popups: this.stats.popups, blocked_state_changes: blocked, blocked_navigations: this.stats.blocked_navigations,
      idp_cleared: 0, ended_off_site: false, commit_guard_armed: !!s.commit, ...extra};
  }

  async detachAll() {
    if (this.timer) { clearTimeout(this.timer); this.timer = null; }
    if (this.credTimer) { clearInterval(this.credTimer); this.credTimer = null; }
    for (const cdp of [this.popupCdp, this.pageCdp]) {
      if (!cdp) continue;
      await cdp.send('Page.stopScreencast').catch(() => {});
      await cdp.detach().catch(() => {});
    }
    this.popupCdp = this.pageCdp = this.cdp = null;
    // The page the agent gets back must not read "offline" (and it was just sent an 'offline' event by the detach).
    await this.session.restateOnline?.();
  }

  async stop(m) {
    if (!this.active || this.stopping || m.hid !== this.hid) return;
    if (!STOP_WHY.has(m.why)) throw new Error('Invalid hv_stop');
    this.stopping = true;
    this.privateLogin.invalidate();
    const s = this.session;
    const hid = this.hid;
    await this.queue.catch(() => {});
    // A check the 1 s watch has running lands first (its failure is the watch's, not the end's); then a last look of our own:
    // a sign-in shown less than a sampling interval before the end counts too.
    await this.credCheck?.catch(() => {});
    await this.checkCredential();
    await this.captureSensitive();
    this.active = false;                       // from here no frame, event or input is accepted
    // The guard comes first, before the slow steps below (detaching, clearing the IdP's state, going back to the site): the
    // page may be signed in now. An armed guard stays armed, as a fresh one; a session the handoff may have logged in gets a
    // FULL guard whatever was armed before (addendum 2.3, review M1): a login, code or SSO handoff, or a verification page
    // where a credential was typed or a sign-in field shown, and every payment handoff (review 2026-12-14: a card typed in
    // a cross-site frame is neither captured nor a sign-in, yet the page may hold a paid order now). During the handoff an
    // unarmed session stayed unarmed on purpose (2.4): sign-in pages poll with POSTs while the user approves on the phone.
    // The blocks counted for the summary are the starting guard's, taken before it is replaced.
    const blocked = s.commit ? Math.max(0, s.commit.blocked - this.startBlocked) : 0;
    guards.refreshCommitGuard(s, {full: this.mode === 'payment' || LOGIN_REASONS.has(this.reason) || this.stats.sensitive_typed ||
      this.stats.credential_seen});
    await this.detachAll();
    // Read the identity provider's rejection page BEFORE the page is taken off it (reported only, never evaded).
    const rejected = this.approved ? await this.idpRejected() : false;
    if (this.held) { const p = this.held; this.held = null; await p.close().catch(() => {}); }
    let cleared = 0;
    const approved = this.approved;
    this.approved = null;
    if (approved) cleared = await module.exports.clearIdpState(s, approved.profile, this.seenOrigins);
    let offSite = false;
    const payment = this.mode === 'payment';
    let endedCategory = 'site';
    try {
      const url = s.page.url();
      // The approved hosts are gone now: a page still on one of them is off-site and goes back to the last good page.
      // (The payment window is closed already, since `active` is false: the same verdict says whether it ended off-site.)
      if (url && url !== 'about:blank' && !url.startsWith('chrome-error://') && !guards.navVerdict(url, s.params, s).allowed) {
        offSite = true;
        endedCategory = guards.categoryOf(guards.hostOf(url), s.params.deny) === 'payment' ? 'payment' : 'other';
        // A payment handoff that ends off-site is not walked back blindly: the host closes the session.
        if (!payment && s.lastGoodUrl) await s.page.goto(s.lastGoodUrl, {waitUntil: 'domcontentloaded', timeout: 8000}).catch(() => {});
      }
    } catch { endedCategory = 'other'; offSite = true; }
    if (payment) {
      // What the agent knew of the page before is void: every ref is forgotten (an old ref is stale from now on).
      const v2 = require('./snapshot_v2.cjs');
      const refs = v2.stateFor(s.page);
      refs.refs.clear(); refs.keyToRef.clear();
    }
    // The guard was refreshed when the handoff stopped (above); the blocks are the starting guard's, counted before that.
    const summary = this.summary({idp_cleared: cleared, ended_off_site: offSite, blocked_state_changes: blocked,
      commit_guard_armed: !!s.commit, ...(rejected ? {idp_rejected_browser: true} : {}),
      ...(payment ? {mode: 'payment', ended_host_category: endedCategory} : {})});
    this.ctx.send({op: 'hv_stopped', hid, why: 'stop', summary});
    this.stopping = false;
    this.reset();
  }

  async idpRejected() {
    const pages = [this.session.page, ...(this.held ? [this.held] : [])];
    for (const page of pages) {
      try {
        const text = await page.evaluate(() => `${document.title}\n${document.body ? document.body.innerText.slice(0, 5000) : ''}`);
        if (IDP_REJECTION.test(text)) return true;
      } catch { /* a page that cannot be read is not reported */ }
    }
    return false;
  }

  // The session is closing: stop streaming quietly (the browser is about to go away anyway).
  async abort() {
    if (!this.active) return;
    this.active = false;
    await this.detachAll();
  }
}

// Delete the identity provider's cookies and storage (H0 8.5). Called through module.exports so a test can observe it.
async function clearIdpState(session, profile, seenOrigins = new Set()) {
  const context = session.context;
  const re = domainRegex(profile.clear_cookie_domains, profile.clear_cookie_labels || []);
  let removed = 0;
  try {
    const before = await context.cookies();
    await context.clearCookies({domain: re});
    const after = await context.cookies();
    removed = Math.max(0, before.length - after.length);
  } catch { /* nothing to clear or the browser is going away */ }
  const origins = new Set(profile.clear_origins);
  for (const o of seenOrigins) { try { if (re.test(new URL(o).hostname)) origins.add(o); } catch { /* skip */ } }
  let cdp = null;
  try {
    cdp = await context.newCDPSession(session.page);
    for (const o of origins) await cdp.send('Storage.clearDataForOrigin', {origin: o, storageTypes: 'all'}).catch(() => {});
    await cdp.send('Network.clearBrowserCache').catch(() => {});
  } catch { /* best effort */ }
  finally {
    if (cdp) await cdp.detach().catch(() => {});
    await session.restateOnline?.();   // the detach above undid it (net_guard.cjs stateOnline)
  }
  return removed;
}

const HV_OPS = new Set(['hv_start', 'hv_credit', 'hv_refresh', 'hv_input', 'hv_allow', 'hv_stop', 'wall_extend',
  'hv_credentials_request', 'hv_credentials_fill']);

// Entry point from Session.onFrame. Throws on a protocol violation (the session reports {op:'error'} and exits).
async function handleFrame(session, m) {
  if (!session.handoffEnabled) throw new Error('Handoff not enabled');
  const h = session.handoff;
  switch (m.op) {
    case 'hv_start': return h.start(m);
    case 'hv_credit': return h.credit(m);
    case 'hv_refresh': return h.refresh(m);
    case 'hv_input': return h.input(m);
    case 'hv_allow': return h.allow(m);
    case 'hv_credentials_request':
      if (!h.active || m.hid !== h.hid) return;
      h.queue = h.queue.then(() => h.privateLogin.request()).catch(() => h.privateLogin.result('refused'));
      return h.queue;
    case 'hv_credentials_fill':
      if (!h.active || m.hid !== h.hid) return;
      h.queue = h.queue.then(() => h.privateLogin.fill(m)).catch(() => h.privateLogin.result('refused'));
      return h.queue;
    case 'hv_stop': return h.stop(m);
    case 'wall_extend': return session.wallExtend(m);
    default: throw new Error('Unknown handoff op');
  }
}

module.exports = {Handoff, captureInPage, credentialInPage, signInInPage, SIGN_IN_ARGS, IDP_PROFILES, IDP_REJECTION, HV_OPS, handleFrame, clearIdpState, validateStart, validateEvent, validateAllow,
  exactHttpsHost, captchaMatch, domainRegex, KEYS, FRAME_BYTES_CEILING, STEP_DOWN_BYTES};
