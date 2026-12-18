// Container-side network rules for a session (spec 5.1 and 5.3.1). Pure functions plus the
// default hook factories wired into session.cjs. The host (src/belljar_web/guards.py) computes
// `site` (eTLD+1 from the vendored PSL) and the deny-host lists and sends them in session_start;
// this file only applies them, so it needs no PSL. Policy decisions that need page structure
// (payment controls, login, sensitive fields) are the host's; here is what must be enforced in
// real time inside the container: navigation and host blocking, redirect hops, and the commit-click
// network guard.
'use strict';

// Reads. OPTIONS is NOT one: `fetch(url, {method: 'OPTIONS', body, credentials: 'include'})` is a request page script
// composes, with a body and the session cookie, and what a server does with it is the server's business. The only
// OPTIONS that is not treated as a state change is the browser's own CORS preflight, which route() is never asked about
// and which the backstop recognises (net_guard.cjs isPreflight: `info.preflight`).
const SAFE_METHODS = new Set(['GET', 'HEAD']);

const hostOf = url => {try {return new URL(url).hostname.toLowerCase().replace(/\.$/, '');} catch {return '';}};

// An entry matches the exact host or any subdomain (same rule as guards.host_category).
function categoryOf(host, deny) {
  if (!host) return null;
  for (const name of ['payment', 'sso', 'consent']) {
    if ((deny[name] || []).some(h => host === h || host.endsWith('.' + h))) return name;
  }
  return null;
}

// Is `host` at or under one of `suffixes` (`x.site`, or `*.p`: strictly under p)? The Public Suffix List rules below the session's
// site, sent by the host in session_start.site_suffixes (guards.site_suffixes).
function belowSuffix(host, suffixes) {
  for (const rule of suffixes || []) {
    if (rule.startsWith('*.')) { if (host.endsWith('.' + rule.slice(2))) return true; }
    else if (host === rule || host.endsWith('.' + rule)) return true;
  }
  return false;
}
// The session's site, exactly its registrable domain (eTLD+1): the site or a name under it, and not at or under a Public Suffix
// List rule below the site (`bucket.s3.amazonaws.com` is not in `amazonaws.com`). The host's guards.host_in_site is the same rule.
const sameSite = (host, site, suffixes = []) => !!host && (host === site || (host.endsWith('.' + site) && !belowSuffix(host, suffixes)));

// ---- the payment handoff window (protocol v5, docs/design/payment-handoff.md) --------------------------------------
// Open ONLY between hv_started and hv_stopped of a handoff started with mode "payment"; the agent cannot act while any
// handoff runs. Inside it: payment-category hosts are reachable, and an off-site main-frame navigation (3-D Secure, a
// wallet) is allowed only when a payment-category host, or a host such a chain already reached, started it. A merchant
// page, an ad or a page script can never send the viewer to an arbitrary host. Closing the window (`active` false)
// restores every rule for the very next request.
const paymentWindow = session => {const h = session && session.handoff; return !!(h && h.active && h.mode === 'payment');};
const plainHttps = url => {
  try {const u = new URL(url); return u.protocol === 'https:' && !u.username && !u.password && (!u.port || u.port === '443');}
  catch {return false;}
};
// Is `host` a payment-category host, or one a payment chain reached, during the window?
function paymentHostOk(host, session) {
  if (!paymentWindow(session) || !host) return false;
  return categoryOf(host, session.params.deny) === 'payment' || session.handoff.paymentChain.has(host);
}
// An off-site main-frame hop to `url`, started by `fromHost` (the redirecting host, or the Referer of a navigation):
// allowed during the window when the starter is a payment host or already in the chain. The target joins the chain only
// once the request that reaches it has passed EVERY rule (`record` from the final gate), never on a check alone.
function paymentChainAllows(url, fromHost, session, record = false) {
  if (!paymentWindow(session) || !plainHttps(url)) return false;
  const host = hostOf(url);
  if (!host || categoryOf(host, session.params.deny)) return categoryOf(host, session.params.deny) === 'payment';
  if (session.handoff.paymentChain.has(host)) return true;
  if (!paymentHostOk(String(fromHost || '').toLowerCase().replace(/\.$/, ''), session)) return false;
  if (record) session.handoff.paymentChain.add(host);
  return true;
}

// Main-frame navigation verdict. Categories are checked before same-site (consent.google.com is
// same-site for google.com). `site` null means "no site rule" (placeholder sessions in tests).
function navVerdict(url, params, session, fromHost = null) {
  if (url === 'about:blank') return {allowed: true};
  let u;
  try {u = new URL(url);} catch {return {allowed: false, host: '', category: null, reason: 'invalid_url'};}
  const host = u.hostname.toLowerCase().replace(/\.$/, '');
  const category = categoryOf(host, params.deny);
  // The payment window: a provider's page, or a page a provider sent the viewer to (never sso/consent hosts).
  if (session && paymentWindow(session) && plainHttps(url) && (category === 'payment' ||
      (!category && !(params.site !== null && sameSite(host, params.site, params.site_suffixes)) && paymentChainAllows(url, fromHost, session))))
    return {allowed: true, host, chain: category ? null : host};   // `chain`: joins once the request is let through
  // A host the user approved for THIS handoff (exact host, https, no userinfo; session_handoff.cjs) is allowed, but a
  // payment host never is.
  if (category === 'sso' && session && session.handoff && session.handoff.isApprovedMain(url)) return {allowed: true, host};
  if (category) return {allowed: false, host, category, reason: category};
  if (params.site === null) return {allowed: true, host};
  if (u.protocol !== 'https:' || (u.port && u.port !== '443') || !sameSite(host, params.site, params.site_suffixes))
    return {allowed: false, host, category: null, reason: 'external_navigation'};
  return {allowed: true, host};
}

// `via` and `resourceType` are fixed vocabularies (route | redirect | backstop | popup; Playwright's
// resource types), reported so a blocked navigation can be traced to its source.
function recordBlockedNavigation(session, verdict, via = 'route', resourceType = null) {
  session.blockedNavigation = {host: verdict.host || 'unknown', category: verdict.category || null, via,
    resource_type: resourceType};
  session.network.blocked_navigations = (session.network.blocked_navigations || 0) + 1;
  if (session.handoff && session.handoff.active) session.handoff.onBlockedNavigation(verdict);  // the viewer's bar
}

// Commit-click guard lifetime (spec 5.3.1; review M1, B1, N3; login state machine, spec 15). A guard is a
// small object {blocked, reported, commitsAtArm, acts, token, loginMode, loginPosts}. Rules, in one place:
//   * every FLAGGED act arms a FRESH guard (new token); blocks nobody has read yet are carried over;
//   * a guard ends only after BOTH a main-frame document commit AND a later act frame have happened:
//       - at the start of the next act frame, if a commit has happened since it was armed;
//       - on a commit, but only when no act is running and at least one later act frame has arrived
//         (so a commit caused by the CURRENT act can never clear the guard that act is running under);
//   * the host's `login_submit` flag (a fresh type_secret into a credential form, then its submit/Enter, or the
//     type_secret itself) arms the guard in LOGIN MODE for that one act. The window is ONE shared budget: exactly one
//     same-site MAIN-FRAME form POST, or up to LOGIN_FETCH_POSTS same-site fetch/XHR POSTs, never both. Form POSTs into
//     iframes or other frames, cross-site requests, beacons, other resource types and popups stay blocked, and a form
//     GET is allowed only into the page's own main frame on the same site. The FIRST cross-document main-frame commit
//     during the act ends login mode and re-arms a FULL guard (no exemption for the landing page or its timers); a
//     pushState/hash change is not a commit, so an SPA that pushState()s before its fetch POST keeps its window. Login
//     mode never outlives its act. A guard armed earlier is never dropped: unread blocks carry over.
// Blocks are READ when the result frame is built (takeBlockedReport), never by the act, so a timed-out
// act that finishes later cannot mark its blocks as reported before the host sees them.
const LOGIN_FETCH_POSTS = 2;
// Cross-document main-frame commits (session.cjs counts them in docCommits: a pushState or hash change is no commit
// for the guard's lifetime). Test sessions that only carry navCommits count every commit.
const commitsOf = session => session.docCommits ?? session.navCommits;

function disarmCommitGuard(session) {
  const guard = session.commit;
  if (guard) session.pendingBlocked = (session.pendingBlocked || 0) + (guard.blocked - guard.reported);
  session.commit = null;
}

function armCommitGuard(session, flagged, {loginSubmit = false, postOnly = false, consentClick = false, backgroundOk = false} = {}) {
  session.loginUsed = 0;  // POSTs this act's login window let through (reported as login_posts)
  const current = session.commit;
  if (current) {
    current.acts++;
    current.loginMode = false;  // a login window never outlives its act
    // A POST-ONLY guard stays armed after its act's result is built, so a page's DELAYED submit or fetch (a setTimeout after an oninput, a change or
    // an Enter) still meets it, and it ends when the NEXT act starts (its unread blocks are carried and reported on that act's result, like a full
    // guard's). A timed-out act that is still running keeps the window until it settles.
    if (current.postOnly && !session.lateAct) disarmCommitGuard(session);
    else if (commitsOf(session) > current.commitsAtArm) disarmCommitGuard(session);
  }
  if (flagged || loginSubmit) {
    const carried = session.commit ? session.commit.blocked - session.commit.reported : 0;
    session.guardSeq = (session.guardSeq || 0) + 1;
    session.commit = {blocked: carried, reported: 0, commitsAtArm: commitsOf(session), acts: 0,
      token: session.guardSeq, loginMode: loginSubmit, loginPosts: 0, loginForm: false, postOnly: false};
  } else if (postOnly && !session.commit) {
    // Anonymous page, an act the host judged safe whose PAGE SCRIPTS could still turn it into a POST (typing, a key, a select, a click on a
    // toggle, any click on a page that has a payment-capable control): refuse every state-changing request (non-GET, beacon, WebSocket, ping)
    // for this act's window. GET navigations, form GETs included, still pass: this guard stops a script's POST, it does not stop a search.
    session.guardSeq = (session.guardSeq || 0) + 1;
    session.commit = {blocked: 0, reported: 0, commitsAtArm: commitsOf(session), acts: 0, token: session.guardSeq,
      loginMode: false, loginPosts: 0, loginForm: false, postOnly: true, consent: consentClick, backgroundOk};
  }
  return session.commit;
}

// The login act is over (its result frame is being built): back to a full guard, whatever happened.
function endLoginMode(session) {
  if (session.commit) session.commit.loginMode = false;
}

function commitGuardOnCommit(session) {
  const guard = session.commit;
  if (!guard) return;
  // A handoff is one long window with no act frames: the user's own navigations (a click on a link in the viewer) must not
  // disarm a guard that was armed, or a page timer could POST to anywhere without a gesture (S-M2).
  if (session.handoff && session.handoff.active) return;
  if (guard.loginMode) {  // the login's own commit: re-arm a FULL guard for the page that follows
    guard.loginMode = false;
    guard.commitsAtArm = commitsOf(session);
    guard.acts = 0;
    guard.token = session.guardSeq = (session.guardSeq || 0) + 1;
    return;
  }
  if (!session.params?.researchOnly && !session.actRunning && guard.acts >= 1 && commitsOf(session) > guard.commitsAtArm)
    disarmCommitGuard(session);
}

// A handoff ends: a guard that was armed stays armed, as a FRESH guard (new token, unread blocks carried; addendum 2.3).
// `full`: the handoff may have logged the browser in, so what follows is a FULL guard whatever was armed before: none, or
// the POST-only guard an anonymous act left (it would let a same-site POST with no commit word through; review M1).
function refreshCommitGuard(session, {full = false} = {}) {
  const current = session.commit;
  if (!current) return full ? armCommitGuard(session, true) : null;
  const carried = current.blocked - current.reported;
  session.guardSeq = (session.guardSeq || 0) + 1;
  session.commit = {blocked: carried, reported: 0, commitsAtArm: commitsOf(session), acts: 0, token: session.guardSeq,
    loginMode: false, loginPosts: 0, loginForm: false, postOnly: !full && current.postOnly === true,
    consent: !full && current.consent === true};
  return session.commit;
}

// Blocks since the last report (null when no guard was ever involved). Called when a result frame is built.
function takeBlockedReport(session) {
  const guard = session.commit;
  const pending = session.pendingBlocked || 0;
  if (!guard && !pending) return null;
  let count = pending;
  session.pendingBlocked = 0;
  if (guard) {count += guard.blocked - guard.reported; guard.reported = guard.blocked;}
  return count;
}

function navigationReason(session, url, reason) {
  const seen = session.navReasons && session.navReasons.get(String(url).split('#')[0]);
  return !!seen && seen.reason === reason && Date.now() - seen.at < 10_000;
}

// Our own abort of the PAGE's main-frame navigation (payment host, off-site, a blocked POST/form GET, a refused
// redirect hop) makes Chromium commit its error page some time later, and how long that takes depends on load.
// `errorDebt` says "an error page is owed": the act waits for it (settleAbortedNavigation), the commit hook
// recovers from it whenever it arrives, and the next act or result frame checks again (round 3).
function noteAbortedNavigation(session, info) {
  if (info && info.isNavigation && info.isPageMain) {
    session.abortedNavigation = true; session.errorDebt = true; session.lastAbortAt = Date.now();
  }
}

function formGetNavigation(session, url) {
  return navigationReason(session, url, 'formSubmissionGet');
}

// Login mode (see the lifetime notes above): is this non-GET request the login's own POST? One shared budget:
//   * a form-submission document navigation (CDP formSubmissionPost), same-site, into the page's MAIN frame: the one;
//   * or a same-site fetch/xhr, at most LOGIN_FETCH_POSTS of them (a script-driven login), none after a form POST.
function loginPostAllowed(info, session) {
  const {params, commit} = session;
  // The window is for the login's own POST. Anything else that changes state (a script OPTIONS) neither passes it nor
  // uses it up.
  if (info.method !== 'POST' || info.resourceType === 'ping' || info.frameUnknown) return false;
  if (params.site !== null && !sameSite(hostOf(info.url), params.site, params.site_suffixes)) return false;
  if (info.isNavigation) {
    if (!info.isPageMain || commit.loginForm || commit.loginPosts > 0) return false;
    if (!navigationReason(session, info.url, 'formSubmissionPost')) return false;
    commit.loginForm = true; session.loginUsed = (session.loginUsed || 0) + 1;
    return true;
  }
  if (info.resourceType === 'fetch' || info.resourceType === 'xhr') {
    if (commit.loginForm || commit.loginPosts >= LOGIN_FETCH_POSTS) return false;
    commit.loginPosts++; session.loginUsed = (session.loginUsed || 0) + 1;
    return true;
  }
  return false;
}

// Handoff mode (addendum 2.4). With NO commit guard armed nothing here applies. With one armed, a non-GET request
// passes only (a) within gesture_window_ms after a forwarded user gesture (mouse press, Enter, Space) and then only to the
// session's own site, (b) to an approved IdP post host, or (c) to a captcha_post entry in a captcha handoff. Beacons never pass. Everything else is blocked and counted as before.
const onSite = (url, params) => params.site === null || sameSite(hostOf(url), params.site, params.site_suffixes);

// Which of the three lets this request through, or null. A 307/308 of it is judged by the same one (redirectAllowed).
// The gesture comes first: it is the widest of the three.
function handoffGrant(info, session) {
  const h = session.handoff;
  if (!h || !h.active || info.resourceType === 'ping') return null;
  // A user gesture opens the window for the SITE's own hosts only: a page's script cannot POST anywhere else during it (S-M3).
  if (h.gestureOpen() && onSite(info.url, session.params)) return 'handoff_gesture';
  // The payment window: the user's own press may also send to the provider and to a page the provider sent them to.
  if (h.gestureOpen() && paymentHostOk(hostOf(info.url), session)) return 'handoff_payment';
  if (h.captchaPostAllowed(info.url)) return 'captcha';
  return h.isApprovedPost(info.url) ? 'handoff_post' : null;
}

// A form GET into any frame, or a popup's first request, while armed: allowed after a user gesture, or when it goes to
// an approved main host (the user clicked "Sign in with Google").
function handoffNavAllowed(info, session) {
  const h = session.handoff;
  if (!h || !h.active) return false;
  return h.gestureOpen() || h.isApprovedMain(info.url) || paymentHostOk(hostOf(info.url), session);
}

// What the POST-ONLY guard (anonymous page, an act whose effect page scripts decide) refuses. It is NOT "every POST": modern shops and airline sites read
// their own data through POST (a shop's promotion and stream APIs, Etihad's bot-manager sensor, OneTrust and ad pixels), and blocking those made typing
// into a search box impossible (measured live). It refuses what can place an order or send a form:
//   * a form submission (any non-GET NAVIGATION, in any frame),                    [requestSubmit() / submit() / a submit button]
//   * a request whose destination is the SITE'S OWN and whose path or query says commit (cart, checkout, order, pay, buy, place, ...).
// Cross-site tracking POSTs, the site's own read APIs, beacons and WebSockets are not counted (pings and WebSockets are refused anyway, silently).
// Documented limit: a same-site fetch/XHR POST whose address carries no commit word (a GraphQL mutation to /graphql) is not stopped by this guard.
// Commit words, matched as whole TOKENS after NFKC + case folding (fullwidth letters fold), camelCase and separator splitting on Unicode letters and
// digits, with the address percent-decoded (a Hebrew or Cyrillic path arrives encoded). Latin words are exact tokens; Hebrew, Russian and Arabic
// words are STEMS (found anywhere in a token), because those languages attach prefixes and suffixes. The list is a list, not
// a dictionary: English plus common European, transliterated Russian/Hebrew/Arabic and Turkish words. A language or word that is not here passes.
const COMMIT_TOKENS = new Set(['cart', 'carts', 'basket', 'bag', 'checkout', 'checkouts', 'order', 'orders', 'buy', 'purchase', 'purchases', 'pay', 'payment',
  'payments', 'billing', 'reserve', 'reservation', 'reservations', 'subscribe', 'subscription', 'donate', 'redeem', 'confirm', 'place', 'placed',
  'transaction', 'transactions', 'charge', 'invoice', 'submit', 'finalize', 'finalise', 'addtocart', 'addtobasket', 'addtobag', 'placeorder', 'buynow',
  // de, fr, es, it, pt, nl, pl, tr
  'warenkorb', 'kasse', 'bestellung', 'bestellungen', 'bestellen', 'commande', 'commandes', 'panier', 'paiement', 'achat', 'pedido', 'pedidos',
  'carrito', 'compra', 'pago', 'ordine', 'ordini', 'carrello', 'pagamento', 'carrinho', 'winkelwagen', 'bestelling', 'zamowienie', 'koszyk', 'sepet',
  'siparis', 'odeme', 'satin',
  // transliterated ru, he, ar
  'zakaz', 'zakazy', 'korzina', 'kupit', 'oformit', 'oplata', 'tashlum', 'hazmana', 'hazmanot', 'agala', 'kupa', 'talab', 'talabat', 'dafaa', 'sala']);
const COMMIT_STEMS = ['הזמנ', 'תשלום', 'עגלה', 'קופה', 'רכיש', 'заказ', 'корзин', 'оплат', 'купить', 'покупк', 'оформ', 'طلب', 'سلة', 'دفع', 'شراء'];
// Weaker commit words that a consent dialog's own endpoint legitimately carries (`/consent/submit`): they do not count for a click on a consent
// banner's control when the address also names consent. The strong ones (cart, order, pay, buy, place, ...) always count.
const CONSENT_TOKENS = new Set(['consent', 'consents', 'cookie', 'cookies', 'privacy', 'gdpr', 'ccpa', 'cmp', 'preferences', 'optanon', 'onetrust', 'trustarc']);
const WEAK_COMMIT_TOKENS = new Set(['submit', 'confirm', 'finalize', 'finalise', 'subscribe', 'subscription']);
function addressTokens(url) {
  let parsed;
  try { parsed = new URL(url); } catch { return null; }
  let text = parsed.pathname + ' ' + parsed.search;
  try { text = decodeURIComponent(text); } catch { /* keep the raw text */ }
  text = text.normalize('NFKC').replace(/([\p{Ll}\p{N}])(\p{Lu})/gu, '$1 $2').toLowerCase().normalize('NFD').replace(/\p{M}/gu, '');   // accents fold: sipariş = siparis
  return text.split(/[^\p{L}\p{N}]+/u).filter(Boolean);
}
function commitAddress(url, {consent = false} = {}) {
  const tokens = addressTokens(url);
  if (tokens === null) return true;   // unparseable: refuse
  const forgiving = consent && tokens.some(token => CONSENT_TOKENS.has(token));
  return tokens.some(token => {
    if (COMMIT_TOKENS.has(token) && !(forgiving && WEAK_COMMIT_TOKENS.has(token))) return true;
    return COMMIT_STEMS.some(stem => token.includes(stem));   // a stem anywhere in the token: Hebrew and Arabic attach prefixes (le-, ha-, al-)
  });
}
// A background POST the POST-only guard refuses without stopping the action: in a strictly anonymous session (the POST-only guard is
// only ever armed there; no connected account, no handoff running), a request of a FRAME that is not the page itself (a tracking
// pixel's hidden form, Facebook's /tr/) going to another site, to an address that is not commit-shaped. It is still refused; the
// result counts it in network.background_posts_dropped instead of making it a `commit` decision. The page's own submits, popups, the
// session's own site and every commit-shaped address (cart, checkout, order, pay, reservation, booking, ...) stay decisions.
// Only during an act the host marked `background_ok` (a click on an element that sends no form: never typing, a key, a select or a
// submit, which can send the page's own form into an embedded frame), and never in a session that has had a handoff (a
// sign-in or a payment may have happened in it). The host name counts too: secure.booking.example, checkout.psp.example.
const BACKGROUND_COMMIT_TOKENS = new Set(['booking', 'bookings', 'book']);
function backgroundPostDropped(info, session) {
  const guard = session.commit;
  if (!guard || !guard.postOnly || guard.backgroundOk !== true || session.params.connectionCookies || session.hadHandoff ||
      (session.handoff && session.handoff.active)) return false;
  if (info.frameUnknown || info.isPageMain || info.isMainFrame || info.resourceType === 'ping') return false;
  const site = session.params.site;
  const host = hostOf(info.url);
  if (!host || site === null || site === undefined || sameSite(host, site, session.params.site_suffixes)) return false;
  if (commitAddress(info.url)) return false;
  const tokens = addressTokens(info.url);
  // Host labels: a whole commit word, or a commit word of 6+ letters inside a compound name (securecheckout, bookingengine,
  // paymentgateway). Shorter words only as whole labels: "book" is inside "facebook", "cart" inside "cartoon".
  const labels = host.split(/[.-]/);
  const words = [...COMMIT_TOKENS, ...BACKGROUND_COMMIT_TOKENS].filter(word => word.length >= 6);
  const hostSays = labels.some(label => COMMIT_TOKENS.has(label) || BACKGROUND_COMMIT_TOKENS.has(label) ||
    words.some(word => label.includes(word)) || COMMIT_STEMS.some(stem => label.includes(stem)));
  return tokens !== null && !tokens.some(token => BACKGROUND_COMMIT_TOKENS.has(token)) && !hostSays;
}
function postOnlyRefuses(info, session) {
  if (info.isNavigation || info.frameUnknown) return true;
  const site = session.params.site;
  return (site === null || site === undefined || sameSite(hostOf(info.url), site, session.params.site_suffixes)) && commitAddress(info.url, {consent: session.commit.consent === true});
}

// hooks.routeGuard: runs after the standing rules (https, 443, methods, request budget).
function routeGuard(info, session) {
  const reason = judgeRoute(info, session);
  // A host a payment provider sent the viewer to joins the chain only now that the request passed every rule.
  if (!reason && info.paymentChainHost && paymentWindow(session)) session.handoff.paymentChain.add(info.paymentChainHost);
  return reason;
}

function judgeRoute(info, session) {
  const {params} = session;
  const host = hostOf(info.url);
  // Saved account authority is never allowed a mutation window, even on first load or during handoff.
  if (params.researchOnly && !session.commit && !SAFE_METHODS.has(info.method)) return 'research_unarmed';
  if (params.connectionCookies && !SAFE_METHODS.has(info.method)) return 'connected_readonly';
  // 1. Any request, any method, any frame, to a payment host: refused, except inside the payment handoff window.
  if (categoryOf(host, params.deny) === 'payment' && !paymentWindow(session)) {noteAbortedNavigation(session, info); return 'payment_host';}
  // 2. Main-frame navigation (of the page or of a popup) off-site or to sso/consent. Inside the payment window the Referer
  // names who started it: only a payment host (or a host of its chain) may take the viewer off the site.
  if (info.isNavigation && info.isMainFrame) {
    const verdict = navVerdict(info.url, params, session, info.referrerHost || null);
    if (verdict.allowed && verdict.chain) info.paymentChainHost = verdict.chain;
    if (!verdict.allowed) {
      recordBlockedNavigation(session, verdict, 'route', info.resourceType);
      noteAbortedNavigation(session, info);
      return verdict.reason;
    }
  }
  // 3. Commit-click network guard (5.3.1): for the action's window, nothing that changes state. In login
  // mode the form's own same-site POST is the one thing let through.
  // Hyperlink auditing (<a ping>) is a POST the page sends on a click, with no fetch in sight: refused in every state, armed or not.
  if (info.resourceType === 'ping') {
    if (session.commit && !session.commit.postOnly) { session.commit.blocked++; return 'commit_window'; }
    return 'ping';
  }
  // `info.grant` says which rule let a state change through; the caller keeps it with the backstop's approval.
  if (!session.commit && !SAFE_METHODS.has(info.method)) info.grant = 'unguarded';
  if (session.commit && !SAFE_METHODS.has(info.method)) {
    if (session.commit.loginMode && loginPostAllowed(info, session)) {info.grant = 'login'; return null;}
    const byHandoff = handoffGrant(info, session);
    if (byHandoff) {info.grant = byHandoff; return null;}
    // a data POST that is neither a form nor commit-shaped
    if (session.commit.postOnly && !postOnlyRefuses(info, session)) {info.grant = 'post_only'; return null;}
    // No user gesture is possible in a negotiated observation session. Refuse
    // sensitive data requests as before, but distinguish them from submissions.
    if (params.researchOnly && session.commit.postOnly && !session.hadHandoff &&
        !session.handoff && !params.connectionCookies && info.method === 'POST' &&
        info.isNavigation === false && info.isPageMain && info.isMainFrame && !info.frameUnknown &&
        ['fetch', 'xhr'].includes(info.resourceType) && sameSite(host, params.site, params.site_suffixes)) {
      session.network.research_posts_blocked = (session.network.research_posts_blocked || 0) + 1;
      return 'research_post_blocked';
    }
    if (backgroundPostDropped(info, session)) {
      if (session.network) session.network.background_posts_dropped = (session.network.background_posts_dropped || 0) + 1;
      return 'background_post';
    }
    session.commit.blocked++;
    noteAbortedNavigation(session, info);  // a refused form POST navigation
    return 'commit_window';
  }
  // A form submitted with GET carries its fields to the server as a navigation. Plain GET navigations
  // (links, address changes) still proceed; CDP tells us which kind this one is (review M2).
  // Any frame: a form can target a named iframe (S1). A popup's first navigation request cannot even name
  // its frame (frameUnknown): while armed it is refused too, it could be a form submitted with target=_blank.
  // In login mode only the page's own main frame, same site, may submit a GET form (a GET login).
  const loginGet = !!session.commit && session.commit.loginMode && !info.frameUnknown && !!info.isPageMain &&
    (session.params.site === null || sameSite(host, session.params.site, session.params.site_suffixes));
  if (session.commit && !session.commit.postOnly && info.isNavigation &&
      (info.frameUnknown || (formGetNavigation(session, info.url) && !loginGet)) && !handoffNavAllowed(info, session)) {
    session.commit.blocked++;
    session.abortedNavigation = true;  // Chromium may now show its error page: go back to the last good page
    noteAbortedNavigation(session, info);
    return info.frameUnknown ? 'commit_window_popup' : 'commit_window_form_get';
  }
  return null;
}

// ---- under route(): the browser-wide backstop (net_guard.cjs) ---------------------------------------------------
// It sees every request, also those route() never does (SharedWorker, service worker, fetchLater, a sandboxed frame's
// first requests), but cannot tell who sent one: no frame, no navigation. So while a guard is armed a state change
// passes only if route() approved exactly it (address, method AND body) under that same guard, and each approval is
// used once. Binding the body means an approval that was never used (an aborted request) cannot carry other data;
// binding the guard means nothing approved before a guard was armed or replaced gets through after it.
//
// A guard can change while a request is on its way from route() to here (tens to hundreds of milliseconds, longer for
// a large body): a flagged act arms one, the login's commit or the end of a handoff replaces its token. That request is
// REFUSED like every other one without an approval of the current guard. But it is not the current action's doing, so
// it is not one of its blocked state changes (which stop the agent for a decision): it is counted on its own, in
// network.stale_state_changes. "That request" means exactly: same address, method and body as an approval route()
// gave under an earlier guard, not yet used and not expired; each such approval excuses ONE refusal. Anything else that
// arrives without an approval (a worker's request, a fetchLater, a sandboxed frame's) is counted and reported as before.
// What a page can do with this: let approvals go unused while unguarded (at most MAX_APPROVALS, for APPROVAL_TTL_MS) and
// replay their twins from a worker afterwards. Each twin is refused; only its report is missing, and its address and
// body were fixed before the guard existed, so it carries nothing entered under the guard. A page gets the same by not
// sending at all.
const APPROVAL_TTL_MS = 10_000;
const MAX_APPROVALS = 256;
const guardToken = session => (session.commit ? session.commit.token : 0);
const withoutFragment = url => String(url).split('#')[0];

// `guard` is given only by approveRedirect, for a hop that outlived its guard: never the guard armed now.
function approveRequest(session, {url, method, body, grant, guard = guardToken(session)}) {
  if (SAFE_METHODS.has(method)) return;
  const now = Date.now();
  const live = (session.approvals || []).filter(a => now - a.at < APPROVAL_TTL_MS).slice(1 - MAX_APPROVALS);
  live.push({url: withoutFragment(url), method, body, grant, guard, at: now});
  session.approvals = live;
}

// A body the backstop cannot read arrives as a symbol, which route() never records: it matches nothing.
// `current` chooses between an approval of the guard armed now (the only kind that lets a request through) and one of
// an earlier guard (takeStaleApproval).
function takeMatching(session, {url, method, body}, current) {
  const now = Date.now(), address = withoutFragment(url), guard = guardToken(session);
  const index = (session.approvals || []).findIndex(a => a.url === address && a.method === method && a.body === body &&
    (a.guard === guard) === current && now - a.at < APPROVAL_TTL_MS);
  return index < 0 ? null : session.approvals.splice(index, 1)[0];
}
const takeApproval = (session, info) => takeMatching(session, info, true);

// Uses up the approval an EARLIER guard gave exactly this request, and counts the refusal that follows where the host
// and the agent can see it (the session's network counters) but not among the current action's blocked state changes.
// It never lets anything through: the caller refuses the request either way.
function takeStaleApproval(session, info) {
  if (!takeMatching(session, info, false)) return false;
  if (session.network) session.network.stale_state_changes = (session.network.stale_state_changes || 0) + 1;
  return true;
}

// Would the rule that let the original through also let the page send the same body to `location`? An unknown or
// missing grant says no. (Payment hosts are refused for every grant, and again by backstopRoute for every request.)
function redirectAllowed(session, grant, location) {
  const {params, handoff: h} = session;
  if (categoryOf(hostOf(location), params.deny) === 'payment' && !paymentWindow(session)) return false;
  switch (grant) {
    case 'handoff_payment': return paymentWindow(session) && (onSite(location, params) || paymentHostOk(hostOf(location), session));
    case 'unguarded': return true;  // nothing was guarded: page script may send there itself
    case 'login': return onSite(location, params);
    case 'post_only': return !postOnlyRefuses({url: location, isNavigation: false, frameUnknown: false}, session);
    // The gesture was already spent on the original: its time limit is not asked again for a slow server's redirect.
    case 'handoff_gesture': return !!h && h.active &&
      (onSite(location, params) || h.isApprovedPost(location) || h.captchaPostAllowed(location));
    // What went to an approved identity-provider or captcha address is not repeated anywhere else, the site included.
    case 'handoff_post': return !!h && h.active && h.isApprovedPost(location);
    case 'captcha': return !!h && h.active && h.captchaPostAllowed(location);
    default: return false;
  }
}

// 307 and 308 repeat the method and the body, and route() is not asked about the next address (it never was).
// When the guard changed between the original and its redirect, the hop is not approved. If the grant would have let it
// go there, the changed guard is the only reason, and the hop is recorded as approved under the OLD guard: refused when
// it arrives, as a stale approval and not as the current action's block. (With no guard armed any more there is
// nothing to record: the hop is ordinary page traffic.)
function approveRedirect(session, info, status, location) {
  const approval = info.approval;
  if ((status !== 307 && status !== 308) || !approval) return;
  const changed = approval.guard !== guardToken(session);
  if (changed && !session.commit) return;
  if (!redirectAllowed(session, approval.grant, location)) return;  // the hop is then judged as unapproved
  approveRequest(session, {url: location, method: info.method, body: info.body, grant: approval.grant,
    ...(changed ? {guard: approval.guard} : {})});
}

// hooks.backstopGuard: after the standing rules and the request budget. Sets info.approval when route() had approved it.
function backstopRoute(info, session) {
  const {params} = session;
  // A CORS preflight is the browser asking about a request it has not sent: no body, no cookies, and the request that
  // follows is judged on its own. Page script cannot make one. Like a read, it is still refused towards a payment host.
  const safe = SAFE_METHODS.has(info.method) || info.preflight === true;
  if (params.researchOnly && !session.commit && !safe) return 'research_unarmed';
  if (params.connectionCookies && !safe) return 'connected_readonly';
  if (categoryOf(hostOf(info.url), params.deny) === 'payment' && !paymentWindow(session)) return 'payment_host';
  if (safe) return null;
  info.approval = takeApproval(session, info);
  if (info.approval) return null;
  const full = !!session.commit && !session.commit.postOnly;
  // route() refuses every ping and beacon in every state, so none that arrives here was approved.
  if (info.resourceType === 'ping') {
    if (full) session.commit.blocked++;
    return full ? 'commit_window' : 'ping';
  }
  if (!session.commit) return null;  // no guard armed: page script may send this too
  // The POST-only guard judges by the address alone; every other window (login, handoff gesture) is route()'s to grant.
  if (session.commit.postOnly && !postOnlyRefuses({url: info.url, isNavigation: false, frameUnknown: false}, session)) return null;
  // Refused from here on. Asked last, so that an old approval never changes whether a request passes, only how a
  // refusal that has no other reason is counted.
  if (takeStaleApproval(session, info)) return 'stale_approval';
  session.commit.blocked++;
  return 'commit_window';
}

// Our own abort of a navigation can leave Chromium's error page behind. Go back to the last good page and
// return the promise, so the caller can AWAIT it before it takes a snapshot.
// Measured under load (round 3): page.goBack() issued right as the error page commits can fail at once with
// "Not attached to an active page" (the renderer is being swapped), and a navigation started before its
// document finished loading REPLACES its history entry, so there may be nothing to go back to. Hence: retry
// goBack a few times, then load the last good address again.
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
const RECOVERY_ATTEMPTS = 4;

async function leaveErrorPage(session) {
  const {page} = session;
  for (let attempt = 0; attempt < RECOVERY_ATTEMPTS; attempt++) {
    try {
      await page.goBack({waitUntil: 'commit', timeout: 10000});
      await page.waitForLoadState('domcontentloaded', {timeout: 8000}).catch(() => {});
      break;
    } catch { await sleep(250 * (attempt + 1)); }
  }
  if (String(page.url()).startsWith('chrome-error://') && session.lastGoodUrl)
    await page.goto(session.lastGoodUrl, {waitUntil: 'domcontentloaded', timeout: 10000}).catch(() => {});
}

function recoverFromErrorPage(session) {
  if (!session.page || session.leaving) return session.recoveryWork || Promise.resolve();
  session.leaving = true;
  session.errorDebt = false;
  session.recoveryWork = leaveErrorPage(session).catch(() => {}).finally(() => {session.leaving = false;});
  return session.recoveryWork;
}

const isErrorPage = page => String(page.url()).startsWith('chrome-error://');
const ERROR_PAGE_GRACE_MS = 6000;
const ERROR_DEBT_TTL_MS = 30_000;  // an error page that has not shown up by then is not ours any more
const owed = session => session.errorDebt === true && Date.now() - (session.lastAbortAt || 0) < ERROR_DEBT_TTL_MS;

// After an act: wait for the error page our abort owes (bounded by the grace and the per-action deadline, never
// a fixed 1 s poll that a loaded machine misses), then go back to the last good page BEFORE the snapshot.
async function settleAbortedNavigation(page, session, sleep, remaining) {
  const until = Math.min(owed(session) ? Math.max(Date.now() + 1000, (session.lastAbortAt || 0) + ERROR_PAGE_GRACE_MS)
    : Date.now() + 1000, Date.now() + Math.max(0, remaining));
  while (!isErrorPage(page) && !session.recoveryWork && Date.now() < until) await sleep(50);
  if (isErrorPage(page) && !session.recoveryWork) recoverFromErrorPage(session);
}

// Start of an act / build of a result frame: an owed error page that has arrived since is dealt with first.
async function recoverOwedErrorPage(session) {
  if (session.recoveryWork) await session.recoveryWork.catch(() => {});
  if (owed(session) && session.page && isErrorPage(session.page) && !session.recoveryWork)
    await recoverFromErrorPage(session);
}

// hooks.mainFrameNavigated: backstop for server redirects the route never saw. By the time this
// runs the redirected GET has been sent unless the redirect gate (below) was installed.
function mainFrameNavigated(url, session) {
  // The last allowed address the page committed: where recovery returns to when history cannot take it back.
  // Judged WITHOUT the session: a host approved for a handoff (the identity provider) is never "the last good page" to
  // return to, or Done on the provider's page would leave the session standing on a page the guard then blocks (L1).
  if (session.page && url.startsWith('https://') && navVerdict(url, session.params).allowed) session.lastGoodUrl = url;
  if (!session.page || session.leaving) return;
  if (url.startsWith('chrome-error://')) {
    // Our own abort of a blocked navigation can leave Chromium's error page behind. Return to the
    // last good page so the agent keeps a usable one; a real network error is left alone.
    if (session.blockedNavigation || session.abortedNavigation || owed(session)) recoverFromErrorPage(session);
    return;
  }
  const verdict = navVerdict(url, session.params, session);
  if (verdict.allowed) return;
  recordBlockedNavigation(session, verdict, 'backstop');
  session.leaving = true;
  session.recoveryWork = session.page.goto('about:blank').catch(() => {}).finally(() => {session.leaving = false;});
}

// hooks.redirectGuard: preventive gate for 3xx hops (CDP Fetch, see session.cjs).
function redirectGuard(info, session) {
  const {params} = session;
  const host = hostOf(info.to);
  if (categoryOf(host, params.deny) === 'payment' && !paymentWindow(session)) {
    if (info.isMainFrame) noteAbortedNavigation(session, {isNavigation: true, isPageMain: true});
    return 'payment_host';
  }
  if (info.isMainFrame) {
    // A redirect hop is started by the host that answered with it. This gate is the last word on the hop.
    const verdict = navVerdict(info.to, params, session, hostOf(info.from));
    if (verdict.allowed && verdict.chain && paymentWindow(session)) session.handoff.paymentChain.add(verdict.chain);
    if (!verdict.allowed) {
      recordBlockedNavigation(session, verdict, 'redirect');
      noteAbortedNavigation(session, {isNavigation: true, isPageMain: true});
      return verdict.reason;
    }
  }
  return null;
}

module.exports = {APPROVAL_TTL_MS, MAX_APPROVALS, approveRequest, takeApproval, takeStaleApproval, approveRedirect, backstopRoute, armCommitGuard, refreshCommitGuard, endLoginMode, settleAbortedNavigation, recoverOwedErrorPage, noteAbortedNavigation,
  ERROR_PAGE_GRACE_MS, isErrorPage, LOGIN_FETCH_POSTS, commitGuardOnCommit, commitAddress, postOnlyRefuses, disarmCommitGuard, takeBlockedReport, SAFE_METHODS, hostOf, categoryOf, sameSite, belowSuffix, navVerdict, backgroundPostDropped, routeGuard, mainFrameNavigated,
  redirectGuard, recordBlockedNavigation, recoverFromErrorPage, paymentWindow, paymentHostOk, paymentChainAllows};
