// The payment handoff window in the container (protocol v5, docs/design/payment-handoff.md): what it opens, for whom,
// and that closing it restores every rule for the very next request. Fake page and CDP, no browser.
const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const {EventEmitter} = require('node:events');
const H = require(path.join(__dirname, '../sandbox/session_handoff.cjs'));
const g = require(path.join(__dirname, '../sandbox/session_guards.cjs'));
const v2 = require(path.join(__dirname, '../sandbox/snapshot_v2.cjs'));

const HID = 'h_' + 'P'.repeat(22);
const startMsg = (extra = {}) => ({op: 'hv_start', hid: HID, reason: 'payment', mode: 'payment', max_fps: 10, quality: 55,
  max_frame_bytes: 600000, gesture_window_ms: 5000, captcha_post: [], ...extra});

class FakeCdp extends EventEmitter {
  constructor() { super(); this.sent = []; }
  async send(method, params) { this.sent.push([method, params]); return {}; }
  async detach() {}
}

function fixture({capabilities = ['payment_handoff'], url = 'https://shop.example.com/checkout'} = {}) {
  const sent = [];
  const page = new EventEmitter();
  let current = url;
  const frame = {url: () => current, evaluate: async () => []};
  Object.assign(page, {url: () => current, setUrl: u => { current = u; }, mainFrame: () => frame, frames: () => [frame],
    evaluate: async () => ({w: 1050, h: 793}), goto: async function (u) { this.went = (this.went || []).concat(u); current = u; }});
  const context = {newCDPSession: async () => new FakeCdp(), cookies: async () => [], clearCookies: async () => {}};
  const s = {ctx: {send: o => sent.push(o)}, page, context, ready: true, busy: false, closing: false, secrets: new Set(),
    params: {site: 'shop.example.com', capabilities, deny: {payment: ['stripe.com', 'paypal.com'], sso: ['accounts.google.com'],
      consent: ['consent.google.com']}},
    commit: null, pendingBlocked: 0, docCommits: 0, navCommits: 0, network: {}, hadHandoff: false, handoffEnabled: true,
    lastGoodUrl: url};
  s.handoff = new H.Handoff(s);
  return {s, h: s.handoff, sent, page};
}
const req = (url, extra = {}) => ({url, method: 'GET', resourceType: 'script', isNavigation: false, isMainFrame: false,
  isPageMain: false, ...extra});
const nav = (url, extra = {}) => req(url, {resourceType: 'document', isNavigation: true, isMainFrame: true, isPageMain: true, ...extra});
const post = (url, extra = {}) => req(url, {method: 'POST', resourceType: 'fetch', isMainFrame: true, isPageMain: true, ...extra});
const press = (h, seq) => h.input({hid: HID, seq, ev: {kind: 'mouse', type: 'pressed', x: 5, y: 5}});

test('hv_start: mode follows the reason both ways, defaults to auth, and needs the negotiated capability', async () => {
  assert.equal(H.validateStart(startMsg()).mode, 'payment');
  assert.equal(H.validateStart(startMsg({reason: 'login', mode: undefined})).mode, 'auth');
  for (const bad of [{mode: 'auth'}, {reason: 'login'}, {mode: 'buy'}, {reason: 'captcha', mode: 'payment'}]) {
    assert.throws(() => H.validateStart(startMsg(bad)), /Invalid hv_start/, JSON.stringify(bad));
  }
  const {h} = fixture({capabilities: []});
  await assert.rejects(h.start(startMsg()), /Invalid hv_start/, 'no payment window without the v5 capability');
  assert.equal(h.active, false);
});

test('outside the window every payment-host and off-site rule is exactly as before', () => {
  const {s} = fixture();
  assert.equal(g.routeGuard(req('https://js.stripe.com/v3/'), s), 'payment_host');
  assert.equal(g.backstopRoute(req('https://api.stripe.com/v1/tokens'), s), 'payment_host');
  assert.equal(g.redirectGuard({from: 'https://shop.example.com/pay', to: 'https://checkout.stripe.com/c', isMainFrame: true}, s), 'payment_host');
  assert.equal(g.navVerdict('https://acs.bank.example/3ds', s.params, s, 'checkout.stripe.com').reason, 'external_navigation');
  assert.equal(g.paymentWindow(s), false);
});

test('inside the payment window: providers are reachable; sso, consent, http and other ports are not', async () => {
  const {s, h} = fixture();
  await h.start(startMsg());
  assert.equal(g.paymentWindow(s), true);
  assert.equal(g.routeGuard(req('https://js.stripe.com/v3/'), s), null, 'the card iframe loads');
  assert.equal(g.backstopRoute(req('https://js.stripe.com/v3/'), s), null);
  assert.equal(g.routeGuard(nav('https://www.paypal.com/checkoutnow'), s), null, 'a wallet page');
  assert.equal(g.routeGuard(nav('https://accounts.google.com/o'), s), 'sso', 'identity providers stay blocked');
  assert.equal(g.routeGuard(nav('https://consent.google.com/'), s), 'consent');
  assert.notEqual(g.navVerdict('http://checkout.stripe.com/c', s.params, s).allowed, true);
  assert.notEqual(g.navVerdict('https://checkout.stripe.com:8443/c', s.params, s).allowed, true);
});

test('off-site navigation only when a provider (or a page a provider reached) started it, never the merchant or an ad', async () => {
  const {s, h} = fixture();
  await h.start(startMsg());
  const bank = 'https://acs.bank.example/3ds/challenge';
  assert.equal(g.routeGuard(nav(bank, {referrerHost: 'shop.example.com'}), s), 'external_navigation', 'the merchant page cannot');
  assert.equal(g.routeGuard(nav(bank, {referrerHost: 'ads.tracker.example'}), s), 'external_navigation', 'an ad cannot');
  assert.equal(g.routeGuard(nav(bank), s), 'external_navigation', 'no Referer: refused (fail closed)');
  assert.equal(g.routeGuard(nav(bank, {referrerHost: 'hooks.stripe.com'}), s), null, '3-D Secure started by the provider');
  assert.equal(g.routeGuard(nav('https://auth.bank.example/step2', {referrerHost: 'acs.bank.example'}), s), null,
    'the bank continues its own chain');
  assert.equal(g.redirectGuard({from: 'https://checkout.stripe.com/r', to: 'https://other-bank.example/acs', isMainFrame: true}, s), null,
    'a redirect answered by the provider');
  assert.equal(g.redirectGuard({from: 'https://shop.example.com/r', to: 'https://phish.example/acs', isMainFrame: true}, s),
    'external_navigation', 'a redirect answered by the merchant');
  assert.equal(g.navVerdict('https://shop.example.com/thanks', s.params, s).allowed, true, 'back to the merchant');
});

test('a state-changing request in the window still needs the user\'s own press, then may go to the provider and its chain', async t => {
  t.mock.timers.enable({apis: ['setTimeout', 'Date']});
  const {s, h} = fixture();
  await h.start(startMsg());
  g.armCommitGuard(s, true);
  assert.equal(g.routeGuard(post('https://api.stripe.com/v1/tokens'), s), 'commit_window', 'no gesture: refused');
  press(h, 1); await h.queue;
  assert.equal(g.routeGuard(post('https://api.stripe.com/v1/tokens'), s), null, 'the user pressed Pay');
  assert.equal(g.routeGuard(post('https://evil.example/collect'), s), 'commit_window', 'never to an arbitrary host');
  t.mock.timers.tick(8000);
  assert.equal(g.routeGuard(post('https://api.stripe.com/v1/tokens'), s), 'commit_window', 'the window of a press is 5 s');
});

test('stop closes the window for the very next request, wipes the refs, reports where it ended and walks nothing back', async () => {
  const {s, h, sent, page} = fixture();
  const state = v2.stateFor(page);
  state.refs.set('e1', {lid: 1}); state.keyToRef.set('e:1:1:1', 'e1');
  await h.start(startMsg());
  assert.equal(g.routeGuard(nav('https://acs.bank.example/x', {referrerHost: 'checkout.stripe.com'}), s), null);
  page.setUrl('https://shop.example.com/thanks');
  await h.stop({hid: HID, why: 'done'});
  const stopped = sent.find(o => o.op === 'hv_stopped');
  assert.equal(stopped.summary.mode, 'payment');
  assert.equal(stopped.summary.ended_host_category, 'site');
  assert.equal(state.refs.size, 0, 'old refs are stale from now on');
  assert.equal(state.keyToRef.size, 0);
  assert.equal(g.paymentWindow(s), false);
  assert.equal(g.routeGuard(req('https://js.stripe.com/v3/'), s), 'payment_host', 'restored at once');
  assert.equal(g.routeGuard(nav('https://acs.bank.example/x', {referrerHost: 'checkout.stripe.com'}), s), 'external_navigation',
    'the chain is gone with the window');
  assert.deepEqual(page.went || [], [], 'nothing navigated');
});

test('a payment handoff that ends on a provider or a bank says so and is NOT walked back (the host closes the session)', async () => {
  for (const [url, category] of [['https://checkout.stripe.com/c/pay', 'payment'], ['https://acs.bank.example/3ds', 'other']]) {
    const {h, sent, page} = fixture();
    await h.start(startMsg());
    page.setUrl(url);
    await h.stop({hid: HID, why: 'expired'});
    const summary = sent.find(o => o.op === 'hv_stopped').summary;
    assert.equal(summary.ended_off_site, true);
    assert.equal(summary.ended_host_category, category);
    assert.deepEqual(page.went || [], [], 'no blind navigation back');
  }
});

test('an auth handoff is unchanged: no window, no mode in its summary, an off-site end still goes back', async () => {
  const {s, h, sent, page} = fixture();
  await h.start(startMsg({reason: 'login', mode: undefined}));
  assert.equal(g.paymentWindow(s), false);
  assert.equal(g.routeGuard(req('https://js.stripe.com/v3/'), s), 'payment_host');
  page.setUrl('https://evil.example/x');
  await h.stop({hid: HID, why: 'done'});
  const summary = sent.find(o => o.op === 'hv_stopped').summary;
  assert.ok(!('mode' in summary) && !('ended_host_category' in summary));
  assert.deepEqual(page.went, ['https://shop.example.com/checkout']);
});

test('in the payment window a provider\'s popup (a wallet) is held for the viewer; any other popup is closed', async () => {
  const {h} = fixture();
  await h.start(startMsg());
  assert.equal(h.wantsPopup(), true);
  const popup = url => Object.assign(new EventEmitter(), {url: () => url, close: async function () { this.closed = true; }, mainFrame: () => ({})});
  const other = popup('https://evil.example/');
  await h.holdPopup(other);
  assert.equal(other.closed, true);
});

test('a host joins the payment chain only when the request reaching it passes every rule (review: the chain grew on a refused POST)', async () => {
  const {s, h} = fixture();
  await h.start(startMsg());
  g.armCommitGuard(s, true);
  const bankPost = nav('https://acs.bank.example/3ds', {method: 'POST', referrerHost: 'checkout.stripe.com'});
  assert.notEqual(g.routeGuard(bankPost, s), null, 'a POST navigation without the user\'s press is refused');
  assert.equal(s.handoff.paymentChain.has('acs.bank.example'), false, 'and the refused hop did not join the chain');
  assert.equal(g.routeGuard(nav('https://acs.bank.example/3ds', {referrerHost: 'shop.example.com'}), s), 'external_navigation',
    'so the merchant still cannot send the viewer there');
  assert.equal(g.routeGuard(nav('https://acs.bank.example/3ds', {referrerHost: 'checkout.stripe.com'}), s), null);
  assert.equal(s.handoff.paymentChain.has('acs.bank.example'), true, 'a hop that passed joins');
  assert.equal(g.navVerdict('https://other.example/x', s.params, s, 'checkout.stripe.com').allowed, true);
  assert.equal(s.handoff.paymentChain.has('other.example'), false, 'a check alone never records');
});

// ---- tech-lead review (2026-12-14): the end of a payment handoff arms a FULL guard, whatever was typed where --------------

for (const [label, arm] of [['no guard before', null], ['a POST-only guard before', 'post']]) {
  test(`review 2026-12-14: a payment handoff (card typed in a cross-site frame, nothing seen) ends with a full guard: ${label}`, async () => {
    const f = fixture();
    if (arm === 'post') g.armCommitGuard(f.s, false, {postOnly: true});
    await f.h.start(startMsg());
    await f.h.stop({hid: HID, why: 'done'});
    const {summary} = f.sent.find(o => o.op === 'hv_stopped');
    assert.equal(summary.sensitive_typed, false, 'a card in a cross-site frame is not captured');
    assert.equal(summary.credential_seen, false, 'and card fields are no sign-in');
    assert.ok(f.s.commit && !f.s.commit.postOnly, 'a full guard all the same');
    assert.equal(summary.commit_guard_armed, true);
    assert.equal(g.routeGuard(post('https://shop.example.com/api/graphql'), f.s), 'commit_window',
      'a same-site page POST after the handback is blocked until the agent acts');
  });
}
