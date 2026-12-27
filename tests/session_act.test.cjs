// Unit tests for sandbox/session_guards.cjs and the pure parts of sandbox/session_act.cjs.
// The browser-facing behaviour is covered end to end by tests/test_session_e2e.py.
const {test} = require('./virtual_clock.cjs');
const assert = require('node:assert/strict');
const path = require('node:path');
const g = require(path.join(__dirname, '../sandbox/session_guards.cjs'));
const act = require(path.join(__dirname, '../sandbox/session_act.cjs'));
// The obscured probe and the value read-back of `type` (session_act.cjs hitInPage / valueInPage): the fake field is never covered and
// every read sees a new value (the page kept what was typed).
let fakeValue = 0;

const deny = {
  payment: ['stripe.com', 'paypal.com', 'pay.google.com'],
  sso: ['accounts.google.com', 'okta.com'],
  consent: ['consent.google.com'],
};
const params = site => ({site, deny});
const fakeSession = (site = 'etihad.com') => ({params: params(site), network: {}, commit: null,
  blockedNavigation: null, page: null});

test('categoryOf matches the exact host and subdomains only, payment first', () => {
  assert.equal(g.categoryOf('js.stripe.com', deny), 'payment');
  assert.equal(g.categoryOf('stripe.com', deny), 'payment');
  assert.equal(g.categoryOf('notstripe.com', deny), null);
  assert.equal(g.categoryOf('stripe.com.evil.example', deny), null);
  assert.equal(g.categoryOf('login.okta.com', deny), 'sso');
  assert.equal(g.categoryOf('consent.google.com', deny), 'consent');
  assert.equal(g.categoryOf('www.google.com', deny), null);
  assert.equal(g.categoryOf('', deny), null);
});

test('navVerdict: categories before same-site, subdomains allowed, everything else external', () => {
  const v = url => g.navVerdict(url, params('etihad.com'));
  assert.deepEqual(v('https://www.etihad.com/en/book'), {allowed: true, host: 'www.etihad.com'});
  assert.equal(v('https://digital.etihad.com/x').allowed, true);
  assert.equal(v('https://etihad.com.evil.example/').reason, 'external_navigation');
  assert.equal(v('https://evil-etihad.com/').reason, 'external_navigation');
  assert.equal(v('http://www.etihad.com/').reason, 'external_navigation');
  assert.equal(v('https://www.etihad.com:8443/').reason, 'external_navigation');
  assert.equal(v('https://js.stripe.com/x').category, 'payment');
  assert.equal(v('not a url').allowed, false);
  assert.equal(v('about:blank').allowed, true);
  // consent.google.com is same-site for google.com but the category wins
  const google = g.navVerdict('https://consent.google.com/x', params('google.com'));
  assert.deepEqual([google.allowed, google.category, google.reason], [false, 'consent', 'consent']);
  assert.equal(g.navVerdict('https://accounts.google.com/', params('google.com')).category, 'sso');
  // no site rule (placeholder sessions): only the categories apply
  assert.equal(g.navVerdict('https://anything.example/', params(null)).allowed, true);
  assert.equal(g.navVerdict('https://js.stripe.com/', params(null)).allowed, false);
});

test('routeGuard: payment hosts abort any request, main-frame navigation off-site is recorded and aborted', () => {
  const s = fakeSession();
  const base = {method: 'GET', resourceType: 'document', isNavigation: true, isMainFrame: true};
  assert.equal(g.routeGuard({...base, url: 'https://js.stripe.com/v3', isNavigation: false, isMainFrame: false,
    resourceType: 'script'}, s), 'payment_host');
  assert.equal(g.routeGuard({...base, url: 'https://www.etihad.com/en'}, s), null);
  assert.equal(g.routeGuard({...base, url: 'https://evil.example/x'}, s), 'external_navigation');
  assert.deepEqual(s.blockedNavigation, {host: 'evil.example', category: null, via: 'route', resource_type: 'document'});
  assert.equal(s.network.blocked_navigations, 1);
  // third-party subresources are normal (CDNs), only payment hosts are refused for them
  assert.equal(g.routeGuard({...base, url: 'https://cdn.example.net/a.js', isNavigation: false, isMainFrame: false,
    resourceType: 'script'}, s), null);
  // an iframe navigation to another site is a subresource, not a main-frame navigation
  assert.equal(g.routeGuard({...base, url: 'https://ads.example.net/', isMainFrame: false}, s), null);
  const sso = fakeSession('google.com');
  assert.equal(g.routeGuard({...base, url: 'https://accounts.google.com/'}, sso), 'sso');
  assert.deepEqual(sso.blockedNavigation, {host: 'accounts.google.com', category: 'sso', via: 'route', resource_type: 'document'});
});

test('commit window: every non-GET request and every ping is aborted and counted; GET navigations proceed', () => {
  const s = fakeSession();
  s.commit = {blocked: 0};
  const req = (method, resourceType = 'fetch', isNavigation = false) => ({url: 'https://www.etihad.com/api', method,
    resourceType, isNavigation, isMainFrame: isNavigation});
  assert.equal(g.routeGuard(req('POST'), s), 'commit_window');
  assert.equal(g.routeGuard(req('POST', 'ping'), s), 'commit_window');
  assert.equal(g.routeGuard(req('GET', 'ping'), s), 'commit_window', 'a beacon-typed request is a state change');
  assert.equal(g.routeGuard(req('POST', 'document', true), s), 'commit_window', 'a form POST');
  assert.equal(g.routeGuard(req('GET'), s), null);
  assert.equal(g.routeGuard(req('GET', 'document', true), s), null, 'main-frame GET navigations still proceed');
  assert.equal(g.routeGuard(req('HEAD'), s), null);
  // a script OPTIONS carries a body and the session cookie; the browser's own preflights never reach route()
  assert.equal(g.routeGuard(req('OPTIONS'), s), 'commit_window');
  assert.equal(s.commit.blocked, 5);
  s.commit = null;  // outside the window POSTs flow (search forms)
  assert.equal(g.routeGuard(req('POST'), s), null);
});

test('redirectGuard: payment hosts for any hop, off-site only for main-frame hops', () => {
  const s = fakeSession();
  assert.equal(g.redirectGuard({to: 'https://js.stripe.com/x', isMainFrame: false}, s), 'payment_host');
  assert.equal(g.redirectGuard({to: 'https://other.example/', isMainFrame: false}, s), null);
  assert.equal(g.redirectGuard({to: 'https://other.example/', isMainFrame: true}, s), 'external_navigation');
  assert.equal(g.redirectGuard({to: 'https://www.etihad.com/ok', isMainFrame: true}, s), null);
  assert.equal(g.redirectGuard({to: 'https://consent.google.com/', isMainFrame: true}, s), 'consent');
});

test('mainFrameNavigated: denied landing goes to about:blank, our own error page returns to the last good page', async () => {
  const calls = [];
  const page = {goto: async url => calls.push(['goto', url]), goBack: async () => calls.push(['goBack']),
    waitForLoadState: async () => calls.push(['wait'])};
  const s = {...fakeSession(), page, leaving: false};
  g.mainFrameNavigated('https://www.etihad.com/ok', s);
  assert.deepEqual(calls, []);
  g.mainFrameNavigated('https://evil.example/landed', s);
  await s.recoveryWork;
  assert.deepEqual(calls, [['goto', 'about:blank']]);
  assert.equal(s.blockedNavigation.host, 'evil.example');
  assert.equal(s.leaving, false);
  // error page after OUR abort: go back, and do not overwrite the recorded host
  calls.length = 0;
  g.mainFrameNavigated('chrome-error://chromewebdata/', s);
  await s.recoveryWork;
  assert.deepEqual(calls.map(c => c[0]), ['goBack', 'wait']);
  assert.equal(s.blockedNavigation.host, 'evil.example');
  // a real network error (nothing blocked) is left alone
  const quiet = {...fakeSession(), page, leaving: false};
  calls.length = 0;
  g.mainFrameNavigated('chrome-error://chromewebdata/', quiet);
  assert.deepEqual(calls, []);
  // about:blank is inert
  g.mainFrameNavigated('about:blank', quiet);
  assert.deepEqual(calls, []);
});

test('kindOf maps Playwright messages to the fixed vocabulary and never forwards text', () => {
  const kind = (message, name = 'Error') => act.kindOf(Object.assign(new Error(message), {name}));
  assert.equal(kind('Timeout 8000ms exceeded.\n  - <div class="x"> intercepts pointer events', 'TimeoutError'), 'obscured');
  assert.equal(kind('element is not visible', 'TimeoutError'), 'not_visible');
  assert.equal(kind('element is not enabled', 'TimeoutError'), 'not_enabled');
  assert.equal(kind('Element is not an <input>, <textarea>, <select> or [contenteditable]'), 'not_editable');
  assert.equal(kind('Did not find some options'), 'option_not_found');
  assert.equal(kind('Execution context was destroyed, most likely because of a navigation'), 'stale_ref');
  assert.equal(kind('whatever', 'TimeoutError'), 'timeout');
  assert.equal(kind('SECRET-xyz exploded'), 'browser_failure');
  assert.equal(act.kindOf(undefined), 'browser_failure');
  const allowed = new Set(['obscured', 'not_visible', 'not_enabled', 'not_editable', 'option_not_found', 'stale_ref',
    'timeout', 'browser_failure']);
  for (const message of ['a', 'intercepts pointer events SECRET', 'x'.repeat(5000)])
    assert.ok(allowed.has(kind(message)));
});

test('cleanExpect keeps only the documented fingerprint fields', () => {
  const out = act.cleanExpect({role: 'button', tag: 'button', document_id: 3, url: 'https://x/', sensitive: 'password',
    form_sensitive: true, evil: 'x', __proto__: {polluted: 1}});
  assert.deepEqual(out, {role: 'button', tag: 'button', document_id: 3, url: 'https://x/'});
  assert.deepEqual(act.cleanExpect(null), {});
  assert.deepEqual(act.cleanExpect('x'), {});
});

test('act refuses unknown primitives with a fixed error and runs nothing', async () => {
  const session = {...fakeSession(), navSeq: 0, navCommits: 0, netInflight: new Set(), secrets: new Set()};
  for (const action of [{type: 'evaluate', script: 'alert(1)'}, {type: '__proto__'}, {type: 'constructor'}, null, {}]) {
    const r = await act.act({evaluate: () => assert.fail('must not evaluate')}, session, {action});
    assert.deepEqual(r, {outcome: 'failed', error_kind: 'browser_failure'}, JSON.stringify(action));
  }
  assert.deepEqual(Object.keys(act.PRIMITIVES).sort(),
    ['back', 'click', 'navigate', 'scroll', 'select', 'press', 'type', 'type_secret', 'wait_for_text'].sort());
});

test('press key allowlist in the container matches the host', () => {
  assert.deepEqual([...act.KEYS].sort(), ['ArrowDown', 'ArrowLeft', 'ArrowRight', 'ArrowUp', 'Backspace', 'End',
    'Enter', 'Escape', 'Home', 'PageDown', 'PageUp', 'Space', 'Tab']);
});

test('type_secret: registers for redaction before typing, zeroes the frame copy, never leaks into errors', async () => {
  const order = [];
  const secrets = new Set();
  const marks = [];
  const handle = {fill: async value => {order.push(['fill', value, secrets.has(value), marks.length]);},
    evaluate: async () => {marks.push(1);}, dispose: async () => {}};
  const v2 = require(path.join(__dirname, '../sandbox/snapshot_v2.cjs'));
  const original = v2.resolveRef;
  v2.resolveRef = async () => ({ok: true, handle, node: {tag: 'input', input_type: 'password'}});
  try {
    const session = {...fakeSession(), secrets, navSeq: 0, navCommits: 0, netInflight: new Set(), lastNetAt: 0,
      network: {}, commit: null};
    const frame = {action: {type: 'type_secret', ref: 'e2', secret_b64: Buffer.from('S3cr3t-Value').toString('base64')}};
    const page = {evaluate: async () => 0};
    const result = await act.PRIMITIVES.type_secret(page, session, frame, []);
    assert.deepEqual(result, {outcome: 'done'});
    assert.deepEqual(order, [['fill', 'S3cr3t-Value', true, 1]], 'registered for redaction and marked before it was typed');
    assert.equal(frame.action.secret_b64, '', 'the frame copy is blanked');
    // refusals are fixed kinds
    const bad = await act.PRIMITIVES.type_secret(page, session, {action: {ref: 'e2', secret_b64: ''}}, []);
    assert.equal(bad.error_kind, 'invalid_secret_file');
    v2.resolveRef = async () => ({ok: true, handle, node: {tag: 'button', input_type: 'submit'}});
    const button = await act.PRIMITIVES.type_secret(page, session,
      {action: {ref: 'e2', secret_b64: Buffer.from('abcd').toString('base64')}}, []);
    assert.equal(button.error_kind, 'secret_not_allowed');
    v2.resolveRef = async () => ({ok: false, error_kind: 'ref_changed'});
    const moved = await act.PRIMITIVES.type_secret(page, session,
      {action: {ref: 'e2', secret_b64: Buffer.from('abcd').toString('base64')}}, []);
    assert.equal(moved.error_kind, 'ref_changed');
  } finally {
    v2.resolveRef = original;
  }
});

test('typing is refused for sensitive-prefiltered and password fields even if the host forgot', async () => {
  const v2 = require(path.join(__dirname, '../sandbox/snapshot_v2.cjs'));
  const original = v2.resolveRef;
  const session = {...fakeSession(), navSeq: 0, navCommits: 0, netInflight: new Set(), secrets: new Set(), network: {}};
  const handle = {fill: async () => assert.fail('must not type'), type: async () => assert.fail('must not type'),
    press: async () => assert.fail('must not press'), dispose: async () => {}};
  try {
    for (const node of [{tag: 'input', input_type: 'password', sensitive_prefilter: false},
      {tag: 'input', input_type: 'text', sensitive_prefilter: true}, {tag: 'input', input_type: 'text'}]) {
      v2.resolveRef = async () => ({ok: true, handle, node});
      const typed = await act.PRIMITIVES.type(kbPage(), session, {action: {type: 'type', ref: 'e1', text: 'x'}}, []);
      assert.equal(typed.error_kind, 'field_forbidden', JSON.stringify(node));
      const pressed = await act.PRIMITIVES.press({}, session, {action: {type: 'press', ref: 'e1', key: 'Backspace'}}, []);
      assert.equal(pressed.error_kind, 'field_forbidden');
    }
    v2.resolveRef = async () => ({ok: true, handle, node: {tag: 'input', input_type: 'file', sensitive_prefilter: false}});
    const clicked = await act.PRIMITIVES.click({}, session, {action: {type: 'click', ref: 'e1'}}, []);
    assert.equal(clicked.error_kind, 'field_forbidden');
  } finally {
    v2.resolveRef = original;
  }
});

// ---- review fixes -----------------------------------------------------------------------------

test('M1: the commit guard stays armed until the next commit AND the next act frame, whichever is later', () => {
  const s = {...fakeSession(), navCommits: 5};
  g.armCommitGuard(s, true);                       // the commit-like click arms it
  assert.ok(s.commit && s.commit.acts === 0);
  g.commitGuardOnCommit(s);                        // its own navigation commits, but no later act yet
  assert.ok(s.commit, 'a commit alone does not disarm');
  s.navCommits = 6; g.commitGuardOnCommit(s);
  assert.ok(s.commit, 'still no later act frame');
  g.armCommitGuard(s, false);                      // the NEXT act frame arrives: both conditions now hold
  assert.equal(s.commit, null);
  // No commit yet when the next act arrives: stays armed through further acts, disarms on the commit
  const t = {...fakeSession(), navCommits: 1};
  g.armCommitGuard(t, true);
  g.armCommitGuard(t, false); g.armCommitGuard(t, false);
  assert.ok(t.commit && t.commit.acts === 2, 'a 7 s delayed POST after a form submit is still blocked');
  assert.equal(g.routeGuard({url: 'https://www.etihad.com/api', method: 'POST', resourceType: 'fetch', isNavigation: false,
    isMainFrame: false}, t), 'commit_window');
  t.navCommits = 2; g.commitGuardOnCommit(t);
  assert.equal(t.commit, null);
  // an already-armed guard is not re-armed with a fresh counter by the next flagged action
  const u = {...fakeSession(), navCommits: 0};
  const first = g.armCommitGuard(u, true); first.blocked = 3;
  assert.equal(g.armCommitGuard(u, true).blocked, 3);
});

test('M2: while armed, a form GET navigation is aborted and counted; a plain GET navigation proceeds', () => {
  const s = {...fakeSession(), navCommits: 0, navReasons: new Map()};
  g.armCommitGuard(s, true);
  const nav = url => ({url, method: 'GET', resourceType: 'document', isNavigation: true, isMainFrame: true});
  s.navReasons.set('https://www.etihad.com/search?q=1', {reason: 'formSubmissionGet', at: Date.now()});
  s.navReasons.set('https://www.etihad.com/link', {reason: 'anchorClick', at: Date.now()});
  assert.equal(g.routeGuard(nav('https://www.etihad.com/search?q=1#x'), s), 'commit_window_form_get');
  assert.equal(g.routeGuard(nav('https://www.etihad.com/link'), s), null);
  assert.equal(g.routeGuard(nav('https://www.etihad.com/unknown'), s), null);
  assert.equal(s.commit.blocked, 1);
  s.navReasons.set('https://www.etihad.com/old', {reason: 'formSubmissionGet', at: Date.now() - 60_000});
  assert.equal(g.routeGuard(nav('https://www.etihad.com/old'), s), null, 'a stale reason is not trusted');
  s.commit = null;  // not armed: form GETs (search) work
  assert.equal(g.routeGuard(nav('https://www.etihad.com/search?q=1'), s), null);
});

const actSession = (extra = {}) => ({...fakeSession(), navSeq: 0, navCommits: 0, netInflight: new Set(), secrets: new Set(),
  network: {}, lastNetAt: 0, actionDeadline: Date.now() + 20_000, ...extra});

// A page whose keyboard records what reaches it (the focus checks run through the handle's evaluate()).
const kbPage = (typed = []) => ({keyboard: {type: async char => typed.push('type:' + char), press: async key => typed.push('press:' + key)}});

test('type keys=true sends ONE character at a time, 40 ms apart, and the whole 256 characters fit the action cap', async () => {
  const v2 = require(path.join(__dirname, '../sandbox/snapshot_v2.cjs'));
  const original = v2.resolveRef;
  const typed = [];
  const handle = {fill: async () => {}, focus: async () => {}, evaluate: async fn => fn.name === 'hitInPage' ? true : fn.name === 'valueInPage' ? String(++fakeValue) : (fn.name === 'typableInPage' || fn.name === 'focusOkInPage' ? true : ''), dispose: async () => {}};
  v2.resolveRef = async () => ({ok: true, handle, node: {tag: 'input', input_type: 'text', sensitive_prefilter: false}});
  try {
    const started = Date.now();
    const r = await act.PRIMITIVES.type(kbPage(typed), actSession(), {action: {type: 'type', ref: 'e1', text: 'x'.repeat(256), keys: true}}, []);
    assert.equal(r.outcome, 'done');
    assert.equal(typed.length, 256);
    assert.ok(Date.now() - started < act.ACTION_CAP_MS, 'the per-character delay stays under the action cap');
  } finally { v2.resolveRef = original; }
});

test('obscured is reported within about 2 s with what covers the target, and secrets are scrubbed from the hint', async () => {
  const v2 = require(path.join(__dirname, '../sandbox/snapshot_v2.cjs'));
  const original = v2.resolveRef;
  const timeouts = [];
  const handle = {click: async options => { timeouts.push(options.timeout);
      throw Object.assign(new Error('Timeout\n - <div class="modal"> intercepts pointer events'), {name: 'TimeoutError'}); },
    evaluate: async () => ({role: 'dialog', name: 'Sign in as alice-test to continue', controls: 3, shadow: false}), dispose: async () => {}};
  v2.resolveRef = async () => ({ok: true, handle, node: {tag: 'button', input_type: 'button'}});
  try {
    const s = actSession({secrets: new Set(['alice-test'])});
    const r = await act.PRIMITIVES.click({}, s, {action: {type: 'click', ref: 'e1'}}, []);
    assert.deepEqual(r, {outcome: 'failed', error_kind: 'obscured', covered_by: {role: 'dialog', name: 'Sign in as [redacted] to continue', controls: 3, shadow: false}});
    assert.deepEqual(timeouts, [2000], 'fails fast: one 2 s attempt, no 8 s retry for an overlay');
    // a target that is merely slow to settle still gets the long wait
    const slow = [];
    handle.click = async options => { slow.push(options.timeout); if (slow.length === 1) throw Object.assign(new Error('waiting for element to be stable'), {name: 'TimeoutError'}); };
    assert.deepEqual(await act.PRIMITIVES.click({}, actSession(), {action: {type: 'click', ref: 'e1'}}, []), {outcome: 'done'});
    assert.deepEqual(slow, [2000, 8000]);
  } finally { v2.resolveRef = original; }
});

test('B2: every settle wait fits under the one per-action deadline', async () => {
  const waits = [];
  const page = {waitForLoadState: async (state, o) => { waits.push(['load', state, o.timeout]); throw new Error('slow'); },
    waitForFunction: async (fn, arg, o) => { waits.push(['fn', o.timeout]); throw new Error('slow'); }};
  const s = actSession({navSeq: 1, navCommits: 1, actionDeadline: Date.now() + 1000});
  const started = Date.now();
  await act.settle(page, s, {type: 'click'}, 0, 0);
  assert.ok(Date.now() - started < 1500);
  for (const [, , timeout] of waits.filter(w => w[0] === 'load')) assert.ok(timeout <= 1000, `load wait ${timeout}`);
  for (const w of waits.filter(w => w[0] === 'fn')) assert.ok(w[1] <= 1000);
  const expired = actSession({navSeq: 1, navCommits: 1, actionDeadline: Date.now() - 1});
  waits.length = 0;
  await act.settle(page, expired, {type: 'click'}, 0, 0);
  assert.deepEqual(waits, [], 'no waits at all once the deadline has passed');
  assert.ok(act.ACTION_BUDGET_MS < act.ACTION_CAP_MS);
});

test('B2: the quiet-window settle also stops at the per-action deadline', async () => {
  const page = {evaluate: async () => 0};   // the DOM never goes quiet
  const s = actSession({lastNetAt: Date.now(), actionDeadline: Date.now() + 300});
  const started = Date.now();
  await act.settle(page, s, {type: 'click'}, 0, 0);  // the click's own cap would be 5 s
  assert.ok(Date.now() - started < 1500, `settle ran ${Date.now() - started} ms past a 300 ms deadline`);
});

// ---- review round 2 ---------------------------------------------------------------------------

test('B1: a commit during a FLAGGED act never clears the guard that act runs under (fresh token per flagged act)', () => {
  // authed: scroll (flagged) then click a plain link (flagged): the link's page commits, then POSTs on load
  const s = {...fakeSession(), navCommits: 0};
  g.armCommitGuard(s, true);                         // scroll arms guard #1 (acts 0)
  const first = s.commit;
  g.armCommitGuard(s, true);                         // the click starts: #1 gets acts=1 but no commit yet -> replaced by a FRESH guard
  assert.notEqual(s.commit, first);
  assert.ok(s.commit.token > first.token);
  s.actRunning = true; s.navCommits++;               // the click's document commits while the act is running
  g.commitGuardOnCommit(s);
  assert.ok(s.commit, 'the commit caused by the current act must not clear its own guard');
  assert.equal(g.routeGuard({url: 'https://www.etihad.com/buy', method: 'POST', resourceType: 'fetch', isNavigation: false,
    isMainFrame: false}, s), 'commit_window', 'the POST the new page fires on load is blocked');
  s.actRunning = false;
  g.commitGuardOnCommit(s);                          // idle commit, but acts is still 0: still armed
  assert.ok(s.commit);
  // the guard armed BEFORE the current act and fully finished is what a commit may clear
  const t = {...fakeSession(), navCommits: 0};
  g.armCommitGuard(t, true);
  g.armCommitGuard(t, false);                        // later act: acts=1
  t.navCommits++; g.commitGuardOnCommit(t);          // idle commit, both conditions met
  assert.equal(t.commit, null);
});

test('B1 ordering: harmless action first then flagged; flagged then commit then next act', () => {
  const s = {...fakeSession(), navCommits: 3};
  g.armCommitGuard(s, false);                        // harmless action: nothing armed
  assert.equal(s.commit, null);
  g.armCommitGuard(s, true);                         // flagged action arms
  s.actRunning = true; s.navCommits++; g.commitGuardOnCommit(s); s.actRunning = false;
  assert.ok(s.commit, 'armed, commit happened during the flagged act');
  g.armCommitGuard(s, false);                        // NEXT act frame (unflagged): commit happened -> done
  assert.equal(s.commit, null);
  // flagged, then a commit while idle, then the next act (flagged): a new guard, nothing lost
  const u = {...fakeSession(), navCommits: 0};
  const a = g.armCommitGuard(u, true); a.blocked = 2;  // two blocks nobody has read
  u.navCommits++;
  g.armCommitGuard(u, true);
  assert.equal(g.takeBlockedReport(u), 2, 'unread blocks survive the guard that counted them');
  assert.equal(g.takeBlockedReport(u), 0, 'read once');
});

const post = (url, extra) => ({url, method: 'POST', resourceType: 'document', isNavigation: true, isMainFrame: true,
  isPageMain: true, ...extra});
const loginSession = () => ({...fakeSession(), navCommits: 0, navReasons: new Map()});

const fetchPost = (url, extra) => ({url, method: 'POST', resourceType: 'fetch', isNavigation: false, isMainFrame: true,
  isPageMain: true, ...extra});

test('login mode: one shared budget: ONE main-frame form POST or up to 2 fetch POSTs, same-site only', () => {
  const s = loginSession();
  s.navReasons.set('https://www.etihad.com/login', {reason: 'formSubmissionPost', at: Date.now()});
  g.armCommitGuard(s, false, {loginSubmit: true});
  assert.ok(s.commit.loginMode, 'a login-submit act is armed, in login mode');
  assert.equal(g.routeGuard(fetchPost('https://evil.example/collect'), s), 'commit_window', 'cross-site POST (not the count)');
  assert.equal(g.routeGuard(fetchPost('https://www.etihad.com.evil.example/c'), s), 'commit_window', 'look-alike host');
  assert.equal(g.routeGuard(post('https://evil.example/login', {isMainFrame: false, isPageMain: false}), s), 'commit_window');
  assert.equal(g.routeGuard({url: 'https://www.etihad.com/b', method: 'POST', resourceType: 'ping', isNavigation: false,
    isMainFrame: true, isPageMain: true}, s), 'commit_window', 'beacon');
  assert.equal(g.routeGuard(post('https://www.etihad.com/login', {frameUnknown: true}), s), 'commit_window', 'popup hop');
  assert.equal(g.routeGuard({url: 'https://www.etihad.com/x', method: 'PUT', resourceType: 'other', isNavigation: false,
    isMainFrame: true, isPageMain: true}, s), 'commit_window', 'any other resource type');
  assert.equal(g.routeGuard(post('https://www.etihad.com/fx/buy'), s), 'commit_window',
    'a POST navigation the form did not make (no formSubmissionPost reason)');
  assert.equal(g.routeGuard(post('https://www.etihad.com/login'), s), null, 'the ONE main-frame form POST');
  assert.equal(g.routeGuard(post('https://www.etihad.com/login'), s), 'commit_window', 'a second form POST');
  assert.equal(g.routeGuard(fetchPost('https://www.etihad.com/api/login'), s), 'commit_window', 'no fetch after the form POST');
  assert.equal(s.commit.blocked, 9);
  const t = loginSession();
  t.navReasons.set('https://www.etihad.com/login', {reason: 'formSubmissionPost', at: Date.now()});
  g.armCommitGuard(t, false, {loginSubmit: true});
  assert.equal(g.routeGuard(fetchPost('https://www.etihad.com/api/login'), t), null, 'a scripted login fetch (1)');
  assert.equal(g.routeGuard(fetchPost('https://www.etihad.com/api/login'), t), null, 'a scripted login fetch (2)');
  assert.equal(g.routeGuard(fetchPost('https://www.etihad.com/api/buy'), t), 'commit_window', 'the third is not the login');
  assert.equal(g.routeGuard(post('https://www.etihad.com/login'), t), 'commit_window', 'no form POST after fetch POSTs');
  const u = loginSession();
  u.navReasons.set('https://www.etihad.com/login', {reason: 'formSubmissionPost', at: Date.now()});
  g.armCommitGuard(u, false, {loginSubmit: true});
  assert.equal(g.routeGuard(fetchPost('https://www.etihad.com/api/login'), u), null);
  assert.equal(g.routeGuard(post('https://www.etihad.com/login'), u), 'commit_window', 'a form POST after one fetch POST');
});

test('R4-A: hidden form POSTs into named iframes are blocked in login mode (the CDP reason is still formSubmissionPost)', () => {
  const s = loginSession();
  for (let i = 1; i <= 4; i++) s.navReasons.set(`https://www.etihad.com/fx/ifr${i}`, {reason: 'formSubmissionPost', at: Date.now()});
  g.armCommitGuard(s, false, {loginSubmit: true});
  for (let i = 1; i <= 4; i++)
    assert.equal(g.routeGuard(post(`https://www.etihad.com/fx/ifr${i}`, {isMainFrame: false, isPageMain: false}), s),
      'commit_window', 'iframe ' + i);
  assert.equal(s.commit.blocked, 4);
  assert.equal(s.commit.loginForm, false, 'and none of them used the budget');
});

test('login mode: the FIRST commit re-arms a FULL guard (landing page and timers get no exemption)', () => {
  const s = loginSession();
  s.navReasons.set('https://www.etihad.com/login', {reason: 'formSubmissionPost', at: Date.now()});
  g.armCommitGuard(s, false, {loginSubmit: true});
  const token = s.commit.token;
  s.actRunning = true; s.navCommits++;                 // the POST response commits
  g.commitGuardOnCommit(s);
  assert.ok(s.commit && !s.commit.loginMode, 'login mode is over');
  assert.ok(s.commit.token > token, 'a fresh guard');
  assert.equal(s.commit.commitsAtArm, 1);
  const land = (url, method = 'POST') => ({url, method, resourceType: 'fetch', isNavigation: false, isMainFrame: true});
  assert.equal(g.routeGuard(land('https://www.etihad.com/fx/buy'), s), 'commit_window', 'POST on load of the landing page');
  s.navCommits++; g.commitGuardOnCommit(s);            // a second commit (location.replace to the return URL)
  assert.ok(s.commit, 'a commit during the login act clears nothing');
  assert.equal(g.routeGuard(land('https://www.etihad.com/fx/buy2'), s), 'commit_window', 'timer on the landing page');
  s.actRunning = false;
  // the next act (authenticated: flagged) replaces it by a fresh guard, nothing unread is lost
  g.armCommitGuard(s, true);
  assert.equal(g.takeBlockedReport(s), 2);
});

test('login mode never outlives its act, and never drops what an earlier guard counted', () => {
  const s = loginSession();
  const earlier = g.armCommitGuard(s, true); earlier.blocked = 4;   // a personal-data action armed it
  g.armCommitGuard(s, false, {loginSubmit: true});
  assert.ok(s.commit.loginMode);
  assert.equal(g.takeBlockedReport(s), 4, 'the contact guard\'s blocks are still reported');
  g.endLoginMode(s);                                                 // the act ended without any commit
  assert.equal(s.commit.loginMode, false);
  const fetchPost = {url: 'https://www.etihad.com/api/login', method: 'POST', resourceType: 'fetch', isNavigation: false,
    isMainFrame: true};
  assert.equal(g.routeGuard(fetchPost, s), 'commit_window', 'a late login-looking POST after the act is blocked');
  // an unflagged act in between leaves a login-mode guard alone only until the next act starts
  const t = loginSession();
  g.armCommitGuard(t, false, {loginSubmit: true});
  g.armCommitGuard(t, false);
  assert.equal(t.commit.loginMode, false, 'the next act frame ends login mode');
});

test('a plain act (no login_submit) never touches an armed guard', () => {
  const s = loginSession();
  const guard = g.armCommitGuard(s, true);
  guard.blocked = 1;
  assert.equal(g.armCommitGuard(s, false), s.commit);
  assert.equal(s.commit.blocked, 1);
  assert.equal(s.commit.loginMode, false);
});

test('login mode lets a same-site MAIN-frame form GET through; iframes and a plain guard never', () => {
  const s = loginSession();
  s.navReasons.set('https://www.etihad.com/s?u=a', {reason: 'formSubmissionGet', at: Date.now()});
  s.navReasons.set('https://evil.example/s?u=a', {reason: 'formSubmissionGet', at: Date.now()});
  const nav = (url, extra) => ({url, method: 'GET', resourceType: 'document', isNavigation: true,
    isMainFrame: true, isPageMain: true, ...extra});
  g.armCommitGuard(s, true);
  assert.equal(g.routeGuard(nav('https://www.etihad.com/s?u=a'), s), 'commit_window_form_get');
  const t = loginSession();
  t.navReasons = s.navReasons;
  g.armCommitGuard(t, false, {loginSubmit: true});
  assert.equal(g.routeGuard(nav('https://www.etihad.com/s?u=a'), t), null, 'a GET login into the main frame');
  assert.equal(g.routeGuard(nav('https://www.etihad.com/s?u=a', {isMainFrame: false, isPageMain: false}), t),
    'commit_window_form_get', 'a same-site named iframe');
  assert.equal(g.routeGuard(nav('https://evil.example/s?u=a', {isMainFrame: false, isPageMain: false}), t),
    'commit_window_form_get', 'a CROSS-site named iframe');
});

// ---- the error page our own abort leaves behind --------------------------------------------------

test('round 3: an error page that shows up SLOWLY (past the old 1 s poll) is still recovered before the snapshot', async () => {
  let url = 'https://www.etihad.com/start';
  const went = [];
  const page = {url: () => url, goBack: async () => { went.push('back'); url = 'https://www.etihad.com/start'; return {}; },
    waitForLoadState: async () => {}};
  const s = {...fakeSession(), page, leaving: false, navCommits: 0};
  g.routeGuard({url: 'https://evil.example/', method: 'GET', resourceType: 'document', isNavigation: true,
    isMainFrame: true, isPageMain: true}, s);
  assert.equal(s.errorDebt, true);
  setTimeout(() => { url = 'chrome-error://chromewebdata/'; g.mainFrameNavigated(url, s); }, 1800);
  const started = Date.now();
  await g.settleAbortedNavigation(page, s, ms => new Promise(r => setTimeout(r, ms)), 20_000);
  if (s.recoveryWork) await s.recoveryWork;
  assert.ok(Date.now() - started >= 1700, 'it waited for the slow error page');
  assert.deepEqual(went, ['back']);
  assert.equal(url, 'https://www.etihad.com/start', 'the agent is back on the last good page');
  assert.equal(s.errorDebt, false);
});

test('round 3: the wait is bounded by the per-action deadline and a missing error page is not waited for forever', async () => {
  const page = {url: () => 'https://www.etihad.com/start', goBack: async () => {}, waitForLoadState: async () => {}};
  const s = {...fakeSession(), page, leaving: false, errorDebt: true, lastAbortAt: Date.now()};
  const started = Date.now();
  await g.settleAbortedNavigation(page, s, ms => new Promise(r => setTimeout(r, ms)), 300);
  assert.ok(Date.now() - started < 1200, `waited ${Date.now() - started} ms with 300 ms left`);
});

test('round 3: an owed error page that arrives between acts is dealt with at the start of the next act', async () => {
  let url = 'chrome-error://chromewebdata/';
  const page = {url: () => url, goBack: async () => { url = 'https://www.etihad.com/start'; return {}; },
    waitForLoadState: async () => {}};
  const s = {...fakeSession(), page, leaving: false, errorDebt: true, lastAbortAt: Date.now()};
  await g.recoverOwedErrorPage(s);
  assert.equal(url, 'https://www.etihad.com/start');
  // a genuine network error page (nothing owed) is left alone
  url = 'chrome-error://chromewebdata/';
  const t = {...fakeSession(), page, leaving: false, errorDebt: false};
  await g.recoverOwedErrorPage(t);
  assert.equal(url, 'chrome-error://chromewebdata/');
});

test('S1: a form GET into ANY frame (named iframe) is refused while armed; frameUnknown (popup) too', () => {
  const s = {...fakeSession(), navCommits: 0, navReasons: new Map()};
  g.armCommitGuard(s, true);
  s.navReasons.set('https://www.etihad.com/search?e=a', {reason: 'formSubmissionGet', at: Date.now()});
  const nav = (url, extra) => ({url, method: 'GET', resourceType: 'document', isNavigation: true, isMainFrame: false, ...extra});
  assert.equal(g.routeGuard(nav('https://www.etihad.com/search?e=a'), s), 'commit_window_form_get', 'iframe target');
  assert.equal(g.routeGuard(nav('https://www.etihad.com/other'), s), null);
  assert.equal(g.routeGuard(nav('https://www.etihad.com/popup?e=a', {frameUnknown: true, isMainFrame: true}), s),
    'commit_window_popup', 'a popup\'s first request (no frame) while armed');
  assert.equal(s.commit.blocked, 2);
  s.commit = null;
  assert.equal(g.routeGuard(nav('https://www.etihad.com/popup', {frameUnknown: true, isMainFrame: true}), s), null);
});

test('B1: a commit while an act is RUNNING never clears a guard that was armed by an earlier act', () => {
  const s = {...fakeSession(), navCommits: 0};
  g.armCommitGuard(s, true);                // armed by act 1
  g.armCommitGuard(s, false);               // act 2 (unflagged) starts: acts=1, no commit yet, guard stays
  assert.ok(s.commit);
  s.actRunning = true; s.navCommits++;      // act 2's click commits a document
  g.commitGuardOnCommit(s);
  assert.ok(s.commit, 'the new page\'s scripts run while the act is still running: still guarded');
  s.actRunning = false;
  g.commitGuardOnCommit(s);
  assert.equal(s.commit, null, 'both conditions met and idle: now it ends');
});

test('S1c: after a blocked navigation the act goes back from Chromium\'s error page BEFORE it returns', async () => {
  const order = [];
  let url = 'https://www.etihad.com/start';
  const page = {url: () => url, evaluate: async () => 0,
    goBack: async () => { order.push('goBack'); }, waitForLoadState: async () => { order.push('loaded'); }};
  const s = actSession({page, leaving: false, recoveryWork: null});
  const original = act.PRIMITIVES.scroll;
  act.PRIMITIVES.scroll = async (p, session) => { url = 'chrome-error://chromewebdata/'; session.blockedNavigation = {host: 'example.org', category: null, via: 'route', resource_type: 'document'}; return {outcome: 'done'}; };
  try {
    await act.act(page, s, {action: {type: 'scroll', direction: 'down'}});
    order.push('returned');
    assert.deepEqual(order, ['goBack', 'loaded', 'returned']);
  } finally { act.PRIMITIVES.scroll = original; }
});

test('on an error page that is not ours (a certificate warning) only back runs', async () => {
  const page = {url: () => 'chrome-error://chromewebdata/', evaluate: async () => 0};
  const ran = [];
  const originals = {...act.PRIMITIVES};
  for (const kind of Object.keys(originals)) act.PRIMITIVES[kind] = async () => { ran.push(kind); return {outcome: 'failed', error_kind: 'no_history'}; };
  try {
    for (const kind of Object.keys(originals)) {
      const r = await act.act(page, actSession({page, leaving: false, recoveryWork: null}), {action: {type: kind}});
      assert.equal(r.error_kind, kind === 'back' ? 'no_history' : 'error_page', kind);
    }
    assert.deepEqual(ran, ['back']);
  } finally { Object.assign(act.PRIMITIVES, originals); }
});

test('round 3: the act never reads the blocked count itself (it is read when the result frame is built)', async () => {
  const page = {url: () => 'https://www.etihad.com/start', evaluate: async () => 0};
  const s = actSession({page});
  const original = act.PRIMITIVES.scroll;
  act.PRIMITIVES.scroll = async (p, session) => { session.commit.blocked += 2; return {outcome: 'done'}; };
  try {
    await act.act(page, s, {action: {type: 'scroll', direction: 'down'}, commit_guard: true});
    assert.equal(g.takeBlockedReport(s), 2, 'still unread after the act returned');
  } finally { act.PRIMITIVES.scroll = original; }
});

test('round 3: act() waits past the old 1 s poll for an error page our abort owes, and returns from it', async () => {
  let url = 'https://www.etihad.com/start';
  const went = [];
  const page = {url: () => url, evaluate: async () => 0,
    goBack: async () => { went.push('back'); url = 'https://www.etihad.com/start'; },
    waitForLoadState: async () => {}};
  const s = actSession({page, leaving: false, recoveryWork: null});
  const original = act.PRIMITIVES.scroll;
  act.PRIMITIVES.scroll = async (p, session) => {
    g.routeGuard({url: 'https://evil.example/', method: 'GET', resourceType: 'document', isNavigation: true,
      isMainFrame: true, isPageMain: true}, session);
    setTimeout(() => { url = 'chrome-error://chromewebdata/'; g.mainFrameNavigated(url, session); }, 1700);
    return {outcome: 'done'};
  };
  try {
    const started = Date.now();
    await act.act(page, s, {action: {type: 'scroll', direction: 'down'}});
    assert.ok(Date.now() - started >= 1600, 'waited for the slow error page');
    assert.deepEqual(went, ['back']);
    assert.equal(url, 'https://www.etihad.com/start', 'the result is taken on the last good page');
  } finally { act.PRIMITIVES.scroll = original; }
});

test('round 3: goBack failing right as the error page commits ("Not attached to an active page") is retried', async () => {
  let url = 'chrome-error://chromewebdata/', calls = 0;
  const page = {url: () => url, waitForLoadState: async () => {},
    goBack: async () => {
      calls++;
      if (calls <= 2) throw new Error('page.goBack: Protocol error (Page.getNavigationHistory): Not attached to an active page');
      url = 'https://www.etihad.com/start';
    }};
  const s = {...fakeSession(), page, leaving: false};
  await g.recoverFromErrorPage(s);
  assert.equal(calls, 3);
  assert.equal(url, 'https://www.etihad.com/start');
  assert.equal(s.leaving, false);
});

test('round 3: when history cannot take the page back (the navigation replaced its entry), the last good address is loaded', async () => {
  let url = 'chrome-error://chromewebdata/';
  const loaded = [];
  const page = {url: () => url, waitForLoadState: async () => {}, goBack: async () => null,
    goto: async target => { loaded.push(target); url = target; }};
  const s = {...fakeSession(), page, leaving: false};
  g.mainFrameNavigated('https://www.etihad.com/fx/nav', s);        // a good commit is remembered
  const t = {...fakeSession(), page: {url: () => 'x', goto: async () => {}}, leaving: false};
  g.mainFrameNavigated('https://evil.example/x', t);               // an off-site landing is NOT
  assert.equal(t.lastGoodUrl, undefined);
  await g.recoverFromErrorPage(s);
  assert.deepEqual(loaded, ['https://www.etihad.com/fx/nav']);
  assert.equal(url, 'https://www.etihad.com/fx/nav');
});

test('round 4 (M24): act() called with our error page already showing recovers BEFORE the primitive runs', async () => {
  let url = 'chrome-error://chromewebdata/';
  const order = [];
  const page = {url: () => url, evaluate: async () => 0,
    goBack: async () => { order.push('goBack'); url = 'https://www.etihad.com/start'; },
    waitForLoadState: async () => {}};
  const s = actSession({page, leaving: false, recoveryWork: null, errorDebt: true, lastAbortAt: Date.now()});
  const original = act.PRIMITIVES.scroll;
  act.PRIMITIVES.scroll = async () => { order.push('primitive:' + url); return {outcome: 'done'}; };
  try {
    await act.act(page, s, {action: {type: 'scroll', direction: 'down'}});
    assert.deepEqual(order, ['goBack', 'primitive:https://www.etihad.com/start']);
  } finally { act.PRIMITIVES.scroll = original; }
});

test('type refuses control characters in the text before touching the page (an Enter or a Tab typed with keys is not text)', async () => {
  const v2 = require(path.join(__dirname, '../sandbox/snapshot_v2.cjs'));
  const original = v2.resolveRef;
  const calls = [];
  const handle = {fill: async () => calls.push('fill'), type: async () => calls.push('type'), press: async () => calls.push('press'), focus: async () => {},
    evaluate: async fn => fn.name === 'hitInPage' ? true : fn.name === 'valueInPage' ? String(++fakeValue) : (fn.name === 'typableInPage' || fn.name === 'focusOkInPage' ? true : ''), dispose: async () => {}};
  v2.resolveRef = async () => ({ok: true, handle, node: {tag: 'input', input_type: 'text', sensitive_prefilter: false}});
  try {
    for (const text of ['hi\n', 'a\rb', 'a\tb', 'x\u2028y', 'x\u2029y', 'x\x0cy', 'x\x85y']) {
      for (const keys of [true, false]) {
        const r = await act.PRIMITIVES.type(kbPage(), actSession(), {action: {type: 'type', ref: 'e1', text, keys}}, []);
        assert.deepEqual(r, {outcome: 'failed', error_kind: 'browser_failure'}, JSON.stringify([text, keys]));
      }
    }
    assert.deepEqual(calls, [], 'nothing was typed');
    const ok = await act.PRIMITIVES.type(kbPage(), actSession(), {action: {type: 'type', ref: 'e1', text: 'hello', keys: true}}, []);
    assert.equal(ok.outcome, 'done');
  } finally { v2.resolveRef = original; }
});

test('C1: type only reaches text fields: a button, link, summary, submit input or editable control is refused on the facts AND on the live element', async () => {
  const v2 = require(path.join(__dirname, '../sandbox/snapshot_v2.cjs'));
  const original = v2.resolveRef;
  const calls = [];
  let live = true;
  const handle = {fill: async () => calls.push('fill'), focus: async () => calls.push('focus'), type: async () => calls.push('type'),
    evaluate: async fn => fn.name === 'hitInPage' ? true : fn.name === 'valueInPage' ? String(++fakeValue) : (fn.name === 'typableInPage' ? live : fn.name === 'focusOkInPage' ? true : ''), dispose: async () => {}};
  try {
    const refuse = [
      {tag: 'button', role: 'button'}, {tag: 'div', role: 'button'}, {tag: 'summary', role: 'button'}, {tag: 'button', role: 'textbox'},
      {tag: 'input', role: 'button', input_type: 'submit'}, {tag: 'input', role: 'button', input_type: 'button'}, {tag: 'input', input_type: 'checkbox'},
      {tag: 'a', role: 'link'}, {tag: 'div', role: 'textbox'}, {tag: 'div', role: 'button', contenteditable: true}, {tag: 'label', role: 'clickable'},
    ];
    for (const node of refuse) {
      v2.resolveRef = async () => ({ok: true, handle, node: {sensitive_prefilter: false, ...node}});
      for (const clear of [true, false]) for (const keys of [true, false]) {
        const r = await act.PRIMITIVES.type(kbPage(), actSession(), {action: {type: 'type', ref: 'e1', text: ' ', clear, keys}}, []);
        assert.deepEqual(r, {outcome: 'failed', error_kind: 'not_editable'}, JSON.stringify([node, clear, keys]));
      }
    }
    assert.deepEqual(calls, [], 'no key and no fill reached any of them');
    // legitimate targets still work
    for (const node of [{tag: 'input', input_type: 'search'}, {tag: 'input', input_type: 'text'}, {tag: 'textarea'}, {tag: 'div', role: 'textbox', contenteditable: true}]) {
      v2.resolveRef = async () => ({ok: true, handle, node: {sensitive_prefilter: false, ...node}});
      const r = await act.PRIMITIVES.type(kbPage(), actSession(), {action: {type: 'type', ref: 'e1', text: 'iphone', clear: false, keys: true}}, []);
      assert.equal(r.outcome, 'done', JSON.stringify(node));
    }
    // TOCTOU: the facts say text input, the LIVE element is no longer one: nothing is typed
    calls.length = 0; live = false;
    v2.resolveRef = async () => ({ok: true, handle, node: {tag: 'input', input_type: 'text', sensitive_prefilter: false}});
    assert.deepEqual(await act.PRIMITIVES.type(kbPage(), actSession(), {action: {type: 'type', ref: 'e1', text: 'x', keys: true}}, []), {outcome: 'failed', error_kind: 'not_editable'});
    assert.deepEqual(calls, []);
  } finally { v2.resolveRef = original; }
});

test('C1: the live check is the same judgement as the fact check (typableInPage against a tiny element)', () => {
  const mk = (localName, attrs = {}, type = '') => ({localName, type, ...{}, _a: attrs});
  const proto = {getAttribute: function (n) { return this._a[n] ?? null; }, hasAttribute: function (n) { return n in this._a; }};
  const vm = require('node:vm');
  const ctx = vm.createContext({Element: {prototype: proto}});
  const fn = vm.runInContext('(' + act.typableInPage.toString() + ')', ctx);
  for (const [el, expected] of [[mk('input', {}, 'text'), true], [mk('input', {}, 'submit'), false], [mk('textarea'), true], [mk('button'), false], [mk('a'), false],
    [mk('summary'), false], [mk('div', {contenteditable: 'true', role: 'textbox'}), true], [mk('div', {contenteditable: 'plaintext-only'}), true],
    [mk('div', {contenteditable: 'true', role: 'button'}), false], [mk('div', {contenteditable: 'false'}), false], [mk('div', {role: 'textbox'}), false]])
    assert.equal(fn(el), expected, JSON.stringify(el));
});

test('C1 TOCTOU: the element is re-checked AFTER the focus, right before the keys: a swap between the two checks types nothing', async () => {
  const v2 = require(path.join(__dirname, '../sandbox/snapshot_v2.cjs'));
  const original = v2.resolveRef;
  const calls = [];
  let probes = 0;
  const handle = {fill: async () => {}, focus: async () => calls.push('focus'), type: async () => calls.push('type'),
    evaluate: async fn => fn.name === 'hitInPage' ? true : fn.name === 'valueInPage' ? String(++fakeValue) : (fn.name === 'typableInPage' ? ++probes === 1 : fn.name === 'focusOkInPage' ? true : ''), dispose: async () => {}};   // a text field at first, a button once it has focus
  v2.resolveRef = async () => ({ok: true, handle, node: {tag: 'input', input_type: 'text', sensitive_prefilter: false}});
  try {
    const r = await act.PRIMITIVES.type(kbPage(), actSession(), {action: {type: 'type', ref: 'e1', text: ' ', keys: true, clear: false}}, []);
    assert.deepEqual(r, {outcome: 'failed', error_kind: 'not_editable'});
    assert.deepEqual(calls, ['focus'], 'focused, re-checked, and no key was typed');
  } finally { v2.resolveRef = original; }
});


// ---- round 4: the POST-ONLY guard (anonymous pages) and the focus check ------------------------------------------------------------------------

const postOnlySession = () => { const s = fakeSession('shop.example'); g.armCommitGuard(s, false, {postOnly: true}); return s; };
const postReq = (url, extra = {}) => ({url, method: 'POST', resourceType: 'fetch', isNavigation: false, isMainFrame: false, ...extra});

test('post-only guard: a form POST navigation and a commit-shaped same-site request are aborted and counted; data POSTs, third-party POSTs and GETs pass', () => {
  const s = postOnlySession();
  assert.ok(s.commit && s.commit.postOnly === true);
  // refused and counted
  assert.equal(g.routeGuard(postReq('https://www.shop.example/checkout/place', {resourceType: 'document', isNavigation: true, isMainFrame: true}), s), 'commit_window');
  assert.equal(g.routeGuard(postReq('https://www.shop.example/fx/placed'), s), 'commit_window');
  assert.equal(g.routeGuard(postReq('https://www.shop.example/api/v2/Orders'), s), 'commit_window');
  assert.equal(g.routeGuard(postReq('https://www.shop.example/api?action=addToCart'), s), 'commit_window');
  assert.equal(g.routeGuard(postReq('https://www.shop.example/cart/add'), s), 'commit_window');
  assert.equal(s.commit.blocked, 5);
  // a form POST to ANY site is a navigation: refused too (the first one above was same-site; this one is not even a commit-shaped path)
  assert.equal(g.routeGuard(postReq('https://www.shop.example/anything', {resourceType: 'document', isNavigation: true, isMainFrame: false}), s), 'commit_window');
  assert.equal(s.commit.blocked, 6);
  // let through, not counted: the site's own read APIs, third-party tracking, the bot-manager sensor, a GET form (a search)
  for (const url of ['https://www.shop.example/p_action/api/promotion/get/between-items-to-select/&b=0', 'https://www.shop.example/p_action/sse/streams',
    'https://www.shop.example/jNveROq8M/ja/7m/pJpWSxKWlXuipc', 'https://px.ads.linkedin.com/wa/?medium=fetch', 'https://ad.doubleclick.net/activity;src=1',
    'https://privacyportal-eu.onetrust.com/request/v1/consentreceipts', 'https://www.shop.example/api/search', 'https://www.shop.example/graphql'])
    assert.equal(g.routeGuard(postReq(url), s), null, url);
  assert.equal(s.commit.blocked, 6, 'nothing above was counted');
  // a form GET (the navigation was requested by a form submission): refused by a FULL guard, never by a post-only one (a search must work)
  const formGet = {url: 'https://www.shop.example/search?q=1', method: 'GET', resourceType: 'document', isNavigation: true, isMainFrame: true};
  s.navReasons = new Map([['https://www.shop.example/search?q=1', {reason: 'formSubmissionGet', at: Date.now()}]]);
  assert.equal(g.routeGuard(formGet, s), null, 'a form GET is not refused by a post-only guard');
  const full = fakeSession('shop.example'); g.armCommitGuard(full, true);
  full.navReasons = new Map([['https://www.shop.example/search?q=1', {reason: 'formSubmissionGet', at: Date.now()}]]);
  assert.equal(g.routeGuard(formGet, full), 'commit_window_form_get', 'the full guard still refuses it');
});

test('post-only guard: pings and WebSockets are refused silently (never a commit decision); a full guard still counts them', () => {
  const s = postOnlySession();
  assert.equal(g.routeGuard(postReq('https://px.example.net/b', {resourceType: 'ping'}), s), 'ping');
  assert.equal(s.commit.blocked, 0);
  const open = fakeSession('shop.example');
  assert.equal(g.routeGuard(postReq('https://px.example.net/b', {resourceType: 'ping'}), open), 'ping', 'even with no guard armed: hyperlink auditing is off');
  const full = fakeSession('shop.example'); g.armCommitGuard(full, true);
  assert.equal(g.routeGuard(postReq('https://px.example.net/b', {resourceType: 'ping'}), full), 'commit_window');
  assert.equal(full.commit.blocked, 1);
  // a FULL guard is unchanged: every non-GET is refused, form GETs too
  assert.equal(g.routeGuard(postReq('https://www.shop.example/api/search'), full), 'commit_window');
});

test('post-only guard: stays armed after its act (a page timer still meets it) and ends when the NEXT act starts, carrying what it blocked in between; never replaces or outlives a full guard', () => {
  const s = fakeSession('shop.example');
  g.armCommitGuard(s, false, {postOnly: true});
  g.routeGuard(postReq('https://www.shop.example/fx/placed'), s);
  assert.equal(g.takeBlockedReport(s), 1, 'read when the result frame is built');
  assert.ok(s.commit && s.commit.postOnly, 'still armed after the act: a setTimeout submit seconds later meets it');
  assert.equal(g.routeGuard(postReq('https://www.shop.example/cart/add'), s), 'commit_window', 'the delayed request between two acts is refused');
  // the next act starts: the guard ends, the unread block is carried to THAT act's result
  g.armCommitGuard(s, false);
  assert.equal(s.commit, null);
  assert.equal(g.takeBlockedReport(s), 1, 'a block between two acts is reported on the next act, never lost');
  assert.equal(g.takeBlockedReport(s), null);
  // a post-only act replaces nothing that is armed: a full guard an earlier flagged act armed keeps its longer lifetime
  g.armCommitGuard(s, true);
  const full = s.commit;
  g.armCommitGuard(s, false, {postOnly: true});
  assert.equal(s.commit, full);
  assert.equal(full.postOnly, false);
  // a flagged act replaces a post-only one with a full guard
  const t = fakeSession('shop.example');
  g.armCommitGuard(t, false, {postOnly: true});
  g.armCommitGuard(t, true);
  assert.equal(t.commit.postOnly, false);
  // a timed-out act that is still running keeps its window past the next frame until it settles
  const late = fakeSession('shop.example');
  g.armCommitGuard(late, false, {postOnly: true});
  late.lateAct = Promise.resolve();
  g.armCommitGuard(late, false);
  assert.ok(late.commit, 'kept while the late act runs');
  late.lateAct = null;
  g.armCommitGuard(late, false);
  assert.equal(late.commit, null, 'the next act (the late one is done) ends it');
  // a handoff keeps an armed guard as a FRESH guard of the SAME kind
  const h = fakeSession('shop.example');
  g.armCommitGuard(h, false, {postOnly: true, consentClick: true});
  g.refreshCommitGuard(h);
  assert.equal(h.commit.postOnly, true);
  assert.equal(h.commit.consent, true);
});

test('post-only guard: the commit-address vocabulary is token based (Unicode, NFKC, camelCase, separators, query, percent-decoding) and never matches a substring', () => {
  for (const url of ['https://x.example/cart/add', 'https://x.example/api/v1/orders', 'https://x.example/Checkout', 'https://x.example/m/addToCart', 'https://x.example/a?action=place-order',
    'https://x.example/fx/placed', 'https://x.example/buy_now', 'https://x.example/p?step=Pay', 'not a url',
    // round 5: plurals, other languages, transliterations, percent-encoded and fullwidth spellings
    'https://x.example/checkouts/x', 'https://x.example/ORDER', 'https://x.example/api/createOrder', 'https://x.example/sales_order', 'https://x.example/x?action=order',
    'https://x.example/warenkorb', 'https://x.example/kasse', 'https://x.example/bestellung', 'https://x.example/commande', 'https://x.example/panier', 'https://x.example/pedido',
    'https://x.example/carrito', 'https://x.example/sepet', 'https://x.example/sipari%C5%9F', 'https://x.example/zam%C3%B3wienie', 'https://x.example/%C3%B6deme',
    'https://x.example/zakaz', 'https://x.example/kupit', 'https://x.example/oformit', 'https://x.example/tashlum', 'https://x.example/hazmana', 'https://x.example/talab',
    'https://x.example/%D7%94%D7%96%D7%9E%D7%A0%D7%94', 'https://x.example/%D7%AA%D7%A9%D7%9C%D7%95%D7%9D', 'https://x.example/%D7%A2%D7%92%D7%9C%D7%94', 'https://x.example/%D7%A7%D7%95%D7%A4%D7%94',
    'https://x.example/%D0%B7%D0%B0%D0%BA%D0%B0%D0%B7', 'https://x.example/%D0%BA%D0%BE%D1%80%D0%B7%D0%B8%D0%BD%D0%B0', 'https://x.example/%D0%BE%D0%BF%D0%BB%D0%B0%D1%82%D0%B0',
    'https://x.example/%D8%B7%D9%84%D8%A8', 'https://x.example/%D8%A7%D9%84%D8%B3%D9%84%D8%A9', 'https://x.example/%D8%AF%D9%81%D8%B9',
    'https://x.example/%EF%BD%8F%EF%BD%92%EF%BD%84%EF%BD%85%EF%BD%92'])
    assert.equal(g.commitAddress(url), true, url);
  for (const url of ['https://x.example/api/search', 'https://x.example/graphql', 'https://x.example/promotion/get/between-products', 'https://x.example/autocomplete/suggest',
    'https://x.example/sse/streams', 'https://x.example/orderly', 'https://x.example/b/ja/7m/pJpWSxKWlXuipc', 'https://x.example/booking/availability',
    'https://x.example/api/v2/x', 'https://x.example/p_action/api', 'https://x.example/c/o', 'https://x.example/ord3r'])
    assert.equal(g.commitAddress(url), false, url);
});

test('post-only guard: a consent banner\'s own control may POST to its own endpoint even when it carries a WEAK commit word, never a strong one', () => {
  assert.equal(g.commitAddress('https://x.example/consent/submit'), true);
  assert.equal(g.commitAddress('https://x.example/consent/submit', {consent: true}), false);
  assert.equal(g.commitAddress('https://x.example/cookies?confirm=1', {consent: true}), false);
  assert.equal(g.commitAddress('https://x.example/consent/order', {consent: true}), true, 'a strong word still counts');
  assert.equal(g.commitAddress('https://x.example/cart/submit', {consent: true}), true, 'the address must name consent for the weak words to be forgiven');
  assert.equal(g.commitAddress('https://x.example/api/submit', {consent: true}), true);
  const s = fakeSession('shop.example');
  g.armCommitGuard(s, false, {postOnly: true, consentClick: true});
  assert.equal(g.routeGuard(postReq('https://www.shop.example/consent/submit'), s), null);
  assert.equal(g.routeGuard(postReq('https://www.shop.example/consent/pay'), s), 'commit_window');
  const plain = fakeSession('shop.example');
  g.armCommitGuard(plain, false, {postOnly: true});
  assert.equal(g.routeGuard(postReq('https://www.shop.example/consent/submit'), plain), 'commit_window', 'only a consent click gets the allowance');
});

test('focus check: the keyboard may reach the element itself, nothing focused, or a text field inside it; never another control', () => {
  const vm = require('node:vm');
  const fn = vm.runInContext('(' + act.focusOkInPage.toString() + ')', vm.createContext({}));
  const el = (localName, extra = {}) => ({localName, type: '', contains(o) { return o === this || (this.kids || []).includes(o); }, ...extra});
  const field = el('input', {type: 'text'}), button = el('button', {type: 'submit'});
  const inside = el('input', {type: 'search'}), insideButton = el('button');
  const widget = el('div', {kids: [inside, insideButton]});
  const withActive = (target, active) => Object.assign(target, {getRootNode: () => ({activeElement: active})});
  assert.equal(fn(withActive(field, field)), true, 'itself');
  assert.equal(fn(withActive(el('input', {type: 'text'}), null)), true, 'nothing focused');
  assert.equal(fn(withActive(el('input', {type: 'text'}), el('body'))), true, 'the body');
  assert.equal(fn(withActive(widget, inside)), true, 'a text field inside the widget');
  assert.equal(fn(withActive(widget, insideButton)), false, 'a button inside the widget');
  assert.equal(fn(withActive(field, button)), false, 'a Buy-now button the onfocus handler moved the focus to');
  assert.equal(fn(withActive(el('input', {type: 'text'}), el('input', {type: 'text'}))), false, 'another field');
  assert.equal(fn(withActive(el('input', {type: 'text'}), el('a'))), false, 'a link');
});

test('focus check: type with keys stops before ANY key when the focus has moved, and between characters; Enter after typing and press need the focus too', async () => {
  const v2 = require(path.join(__dirname, '../sandbox/snapshot_v2.cjs'));
  const original = v2.resolveRef;
  let focusOk = true, probes = 0, failAfter = Infinity;
  const handle = {fill: async () => {}, focus: async () => {}, dispose: async () => {},
    evaluate: async fn => fn.name === 'hitInPage' ? true : fn.name === 'valueInPage' ? String(++fakeValue) : (fn.name === 'typableInPage' ? true : fn.name === 'focusOkInPage' ? (++probes <= failAfter && focusOk) : '')};
  v2.resolveRef = async () => ({ok: true, handle, node: {tag: 'input', input_type: 'text', sensitive_prefilter: false}});
  try {
    const typed = [];
    // moved before the first key: nothing typed
    focusOk = false;
    assert.deepEqual(await act.PRIMITIVES.type(kbPage(typed), actSession(), {action: {type: 'type', ref: 'e1', text: 'a b', keys: true}}, []), {outcome: 'failed', error_kind: 'focus_changed'});
    assert.deepEqual(typed, []);
    // moved by the first key (onkeydown): the second character never goes out
    focusOk = true; probes = 0; failAfter = 1;           // the probe before char 1 passes; the probe before char 2 fails
    assert.deepEqual(await act.PRIMITIVES.type(kbPage(typed), actSession(), {action: {type: 'type', ref: 'e1', text: 'a b', keys: true}}, []), {outcome: 'failed', error_kind: 'focus_changed'});
    assert.deepEqual(typed, ['type:a']);
    // Enter after typing (submit) and a press with a ref: the focus is checked before the key
    typed.length = 0; focusOk = false; failAfter = Infinity;
    assert.deepEqual(await act.PRIMITIVES.type(kbPage(typed), actSession(), {action: {type: 'type', ref: 'e1', text: 'x', submit: true}}, []), {outcome: 'failed', error_kind: 'focus_changed'});
    assert.deepEqual(await act.PRIMITIVES.press(kbPage(typed), actSession(), {action: {type: 'press', ref: 'e1', key: 'Enter'}}, []), {outcome: 'failed', error_kind: 'focus_changed'});
    assert.deepEqual(typed, []);
    // all well: the key goes through the page's keyboard
    focusOk = true;
    assert.equal((await act.PRIMITIVES.press(kbPage(typed), actSession(), {action: {type: 'press', ref: 'e1', key: 'Enter'}}, [])).outcome, 'done');
    assert.deepEqual(typed, ['press:Enter']);
    // no ref: the key goes to whatever has focus (nothing to check)
    typed.length = 0;
    assert.equal((await act.PRIMITIVES.press(kbPage(typed), actSession(), {action: {type: 'press', key: 'Tab'}}, [])).outcome, 'done');
    assert.deepEqual(typed, ['press:Tab']);
  } finally { v2.resolveRef = original; }
});


test('N3: Enter and Space go out as rawKeyDown, char, keyUp with the focus re-checked BEFORE the char event; a focus that moved in the keydown handler sends no char', async () => {
  const v2 = require(path.join(__dirname, '../sandbox/snapshot_v2.cjs'));
  const original = v2.resolveRef;
  let focusOk = true;
  const sent = [];
  const cdp = {send: async (method, params) => { sent.push(params.type + (params.text ? ':' + JSON.stringify(params.text) : '')); if (params.type === 'rawKeyDown') focusOk = movedByKeydown ? false : focusOk; }};
  let movedByKeydown = false;
  const handle = {fill: async () => {}, focus: async () => {}, dispose: async () => {},
    evaluate: async fn => fn.name === 'hitInPage' ? true : fn.name === 'valueInPage' ? String(++fakeValue) : (fn.name === 'typableInPage' ? true : fn.name === 'focusOkInPage' ? focusOk : '')};
  v2.resolveRef = async () => ({ok: true, handle, node: {tag: 'input', input_type: 'text', sensitive_prefilter: false}});
  const session = () => actSession({cdp: async () => cdp});
  try {
    for (const key of ['Enter', 'Space']) {
      sent.length = 0; focusOk = true; movedByKeydown = false;
      assert.equal((await act.PRIMITIVES.press(kbPage(), session(), {action: {type: 'press', ref: 'e1', key}}, [])).outcome, 'done');
      assert.deepEqual(sent, ['rawKeyDown', 'char:' + JSON.stringify(key === 'Enter' ? '\r' : ' '), 'keyUp'], key);
      sent.length = 0; focusOk = true; movedByKeydown = true;   // the keydown handler moves the focus to a Buy-now button
      assert.deepEqual(await act.PRIMITIVES.press(kbPage(), session(), {action: {type: 'press', ref: 'e1', key}}, []), {outcome: 'failed', error_kind: 'focus_changed'});
      assert.deepEqual(sent, ['rawKeyDown', 'keyUp'], 'no char event (no keypress, no activation) reached the new focus: ' + key);
    }
    // type with submit takes the same path
    sent.length = 0; focusOk = true; movedByKeydown = true;
    assert.deepEqual(await act.PRIMITIVES.type(kbPage(), session(), {action: {type: 'type', ref: 'e1', text: 'x', submit: true}}, []), {outcome: 'failed', error_kind: 'focus_changed'});
    assert.ok(!sent.some(item => item.startsWith('char')));
    // other keys stay a plain press
    const typed = [];
    focusOk = true; movedByKeydown = false; sent.length = 0;
    assert.equal((await act.PRIMITIVES.press(kbPage(typed), session(), {action: {type: 'press', ref: 'e1', key: 'ArrowDown'}}, [])).outcome, 'done');
    assert.deepEqual(typed, ['press:ArrowDown']);
    assert.deepEqual(sent, []);
  } finally { v2.resolveRef = original; }
});

test('type and select: a field something else covers is obscured before anything is filled; a value the page threw away is not done', async () => {
  const v2 = require(path.join(__dirname, '../sandbox/snapshot_v2.cjs'));
  const original = v2.resolveRef;
  const make = ({hit = true, values = ['', 'Lisbon'], tag = 'input'} = {}) => {
    const calls = [];
    let read = 0;
    const handle = {fill: async v => calls.push(['fill', v]), focus: async () => {}, selectOption: async () => calls.push(['select']),
      scrollIntoViewIfNeeded: async () => calls.push(['scroll']),
      evaluate: async fn => fn.name === 'hitInPage' ? hit : fn.name === 'valueInPage' ? values[Math.min(read++, values.length - 1)]
        : fn.name === 'typableInPage' || fn.name === 'focusOkInPage' ? true
        : fn.toString().includes('elementFromPoint') ? {role: 'dialog', name: 'Pick dates', controls: 2, shadow: false}
        : fn.toString().includes('options') ? [{i: 0, label: 'Economy', value: 'y', disabled: false}] : '',
      dispose: async () => {}};
    v2.resolveRef = async () => ({ok: true, handle,
      node: tag === 'select' ? {tag: 'select', sensitive_prefilter: false} : {tag: 'input', input_type: 'text', sensitive_prefilter: false}});
    return calls;
  };
  try {
    let calls = make({hit: false});
    const covered = await act.PRIMITIVES.type(kbPage(), actSession(), {action: {type: 'type', ref: 'e1', text: 'Lisbon'}}, []);
    assert.equal(covered.error_kind, 'obscured');
    assert.deepEqual(covered.covered_by, {role: 'dialog', name: 'Pick dates', controls: 2, shadow: false});
    assert.deepEqual(calls.filter(c => c[0] !== 'scroll'), [], 'nothing was filled under the cover');
    calls = make({hit: false, tag: 'select'});
    const select = await act.PRIMITIVES.select(kbPage(), actSession(), {action: {type: 'select', ref: 'e1', option: 'Economy'}}, []);
    assert.equal(select.error_kind, 'obscured');
    assert.deepEqual(calls.filter(c => c[0] === 'select'), []);
    make({values: ['', '']});    // the page reset the field
    const reset = await act.PRIMITIVES.type(kbPage(), actSession(), {action: {type: 'type', ref: 'e1', text: 'Lisbon'}}, []);
    assert.deepEqual(reset, {outcome: 'failed', error_kind: 'value_unchanged'});
    make({values: ['Lisbon', 'Lisbon']});   // typed what was already there: kept
    assert.equal((await act.PRIMITIVES.type(kbPage(), actSession(), {action: {type: 'type', ref: 'e1', text: 'Lisbon'}}, [])).outcome, 'done');
    make({values: ['', '555-1234']});       // reformatted by the page: changed, so kept
    assert.equal((await act.PRIMITIVES.type(kbPage(), actSession(), {action: {type: 'type', ref: 'e1', text: '5551234'}}, [])).outcome, 'done');
  } finally { v2.resolveRef = original; }
});

test('type: a value that did not change is done with focus_shifted when the page moved the typing into another visible text field', async () => {
  const v2 = require(path.join(__dirname, '../sandbox/snapshot_v2.cjs'));
  const original = v2.resolveRef;
  const make = ({shifted, values = ['', '']}) => {
    let read = 0;
    const seen = [];
    const handle = {fill: async () => {}, focus: async () => {}, scrollIntoViewIfNeeded: async () => {},
      evaluate: async (fn, arg) => {
        if (fn.name === 'focusShiftedInPage') { seen.push(arg); return shifted; }
        return fn.name === 'hitInPage' ? true : fn.name === 'valueInPage' ? values[Math.min(read++, values.length - 1)]
          : fn.name === 'typableInPage' || fn.name === 'focusOkInPage' ? true : '';
      }, dispose: async () => {}};
    v2.resolveRef = async () => ({ok: true, handle, node: {tag: 'input', input_type: 'text', sensitive_prefilter: false}});
    return seen;
  };
  const type = extra => act.PRIMITIVES.type(kbPage(), actSession(), {action: {type: 'type', ref: 'e1', text: 'MUC', ...extra}}, []);
  try {
    let seen = make({shifted: true});
    assert.deepEqual(await type(), {outcome: 'done', focus_shifted: true});
    assert.deepEqual(seen, ['MUC'], 'asked once, with the typed text');
    make({shifted: false});
    assert.deepEqual(await type(), {outcome: 'failed', error_kind: 'value_unchanged'}, 'nobody holds the text: still a failure');
    seen = make({shifted: true, values: ['', 'MUC']});
    assert.deepEqual(await type(), {outcome: 'done'}, 'the field itself took the text: no shift is reported');
    assert.deepEqual(seen, [], 'and the page is not even asked');
    make({shifted: true});
    assert.deepEqual(await type({submit: true}), {outcome: 'failed', error_kind: 'focus_changed'},
      'Enter is never sent to a field the host did not judge');
  } finally { v2.resolveRef = original; }
});

test('focusShiftedInPage: only ANOTHER visible text field that holds the typed text counts', () => {
  const src = act.focusShiftedInPage;
  assert.equal(typeof src, 'function');
  const el = (over = {}) => ({localName: 'input', type: 'text', value: '', textContent: '', shadowRoot: null, contains: () => false,
    getBoundingClientRect: () => ({width: 100, height: 20}), ...over});
  const run = (target, active, typed = 'MUC') => {
    const saved = {document: globalThis.document, getComputedStyle: globalThis.getComputedStyle, Element: globalThis.Element};
    globalThis.document = {activeElement: active, body: {}};
    globalThis.getComputedStyle = node => node.style || {visibility: 'visible', display: 'block'};
    globalThis.Element = {prototype: {hasAttribute(name) { return name in (this.attrs || {}); }, getAttribute(name) { return (this.attrs || {})[name] ?? null; }}};
    try { return src(target, typed); } finally { Object.assign(globalThis, saved); }
  };
  const target = el();
  assert.equal(run(target, el({value: 'MUC'})), true);
  assert.equal(run(target, el({value: 'Munich MUC airport'})), true, 'contains the text');
  assert.equal(run(target, el({value: 'muc'})), true, 'case does not matter');
  assert.equal(run(target, el({localName: 'textarea', value: 'MUC'})), true);
  assert.equal(run(target, el({localName: 'div', attrs: {contenteditable: 'true'}, textContent: 'MUC'})), true);
  assert.equal(run(target, target), false, 'the field itself');
  assert.equal(run(target, el({value: 'VIE'})), false, 'another text');
  assert.equal(run(target, el({type: 'password', value: 'MUC'})), false, 'never a password field');
  for (const auto of ['cc-number', 'one-time-code', 'current-password', 'new-password', 'shipping cc-csc'])
    assert.equal(run(target, el({value: 'MUC', attrs: {autocomplete: auto}})), false, auto);
  assert.equal(run(target, el({value: 'MUC', style: {visibility: 'visible', display: 'block', webkitTextSecurity: 'disc'}})), false,
    'a field that masks what is typed');
  assert.equal(run(target, el({value: 'MUC', attrs: {autocomplete: 'off'}})), true);
  assert.equal(run(target, el({localName: 'button', value: 'MUC'})), false, 'not a text field');
  assert.equal(run(target, el({value: 'MUC', getBoundingClientRect: () => ({width: 0, height: 0})})), false, 'not visible');
  assert.equal(run(target, el({value: 'MUC', style: {visibility: 'hidden', display: 'block'}})), false);
  assert.equal(run(target, el({localName: 'div', attrs: {contenteditable: 'false'}, textContent: 'MUC'})), false);
  assert.equal(run(target, null), false);
  assert.equal(run(target, el({value: 'anything'}), '   '), false, 'nothing typed, nothing to find');
});

test('navigate: needs the capability, a plain https address and the session site; no explicit referer (the page policy applies)', async () => {
  const calls = [];
  const page = {url: () => 'https://www.etihad.com/en/', goto: async (url, opts) => { calls.push([url, opts]); }};
  const nav = act.PRIMITIVES.navigate;
  const s = (caps = ['navigate']) => ({...fakeSession(), params: {...params('etihad.com'), capabilities: caps}});
  const run = (url, caps) => nav(page, s(caps), {action: {type: 'navigate', url}});
  assert.deepEqual(await run('https://www.etihad.com/x', []), {outcome: 'failed', error_kind: 'browser_failure'}, 'no capability');
  for (const bad of ['http://www.etihad.com/', 'https://u:p@www.etihad.com/', 'https://www.etihad.com:8443/', 'nope', '',
    'https://www.etihad.com/' + 'a'.repeat(2100), 42])
    assert.deepEqual(await run(bad), {outcome: 'failed', error_kind: 'browser_failure'}, String(bad).slice(0, 40));
  for (const off of ['https://evil.example/', 'https://etihad.com.evil.example/', 'https://checkout.stripe.com/'])
    assert.deepEqual(await run(off), {outcome: 'failed', error_kind: 'navigation_blocked'}, off);
  assert.equal(calls.length, 0, 'nothing refused reached the browser');
  assert.deepEqual(await run('https://fly10.etihad.com/booking?d=2027-03-02'), {outcome: 'done'});
  assert.deepEqual(calls, [['https://fly10.etihad.com/booking?d=2027-03-02', {waitUntil: 'commit', timeout: 15000}]]);
});

test('navigate: a hop the route guard or redirect gate blocked is navigation_blocked, not a browser failure', async () => {
  const session = {...fakeSession(), params: {...params('etihad.com'), capabilities: ['navigate']}};
  const page = {url: () => 'https://www.etihad.com/', goto: async () => {
    session.blockedNavigation = {host: 'evil.example'}; throw new Error('net::ERR_BLOCKED_BY_CLIENT'); }};
  assert.deepEqual(await act.PRIMITIVES.navigate(page, session, {action: {type: 'navigate', url: 'https://www.etihad.com/r'}}),
    {outcome: 'failed', error_kind: 'navigation_blocked'});
  const other = {...fakeSession(), params: {...params('etihad.com'), capabilities: ['navigate']}};
  const broken = {url: () => 'https://www.etihad.com/', goto: async () => { throw new Error('net::ERR_TIMED_OUT'); }};
  await assert.rejects(act.PRIMITIVES.navigate(broken, other, {action: {type: 'navigate', url: 'https://www.etihad.com/r'}}),
    /ERR_TIMED_OUT/);
});

test('navigate: a value typed in a handoff (only the container holds it) never leaves in the address, in any spelling', async () => {
  const calls = [];
  const page = {url: () => 'https://www.etihad.com/', goto: async url => { calls.push(url); }};
  const session = {...fakeSession(), params: {...params('etihad.com'), capabilities: ['navigate']},
    secrets: new Set(['dana@example.invalid', 'pässwort 9'])};
  const run = url => act.PRIMITIVES.navigate(page, session, {action: {type: 'navigate', url}});
  for (const url of ['https://www.etihad.com/t?e=dana@example.invalid', 'https://www.etihad.com/t?e=dana%40example.invalid',
    'https://www.etihad.com/t?e=DANA%2540EXAMPLE.INVALID', 'https://www.etihad.com/t?p=p%C3%A4sswort+9',
    'https://www.etihad.com/t?p=p%u00E4sswort%209', 'https://www.etihad.com/p%C3%A4sswort%209/x', 'https://www.etihad.com/#dana@example.invalid'])
    assert.deepEqual(await run(url), {outcome: 'failed', error_kind: 'secret_in_url'}, url);
  assert.equal(calls.length, 0);
  assert.deepEqual(await run('https://www.etihad.com/t?e=someone-else'), {outcome: 'done'});
});

test('redirectGuard judges a main-frame hop by the exact site: a hop under a suffix rule below the site is refused', () => {
  const p = {...params('amazonaws.com'), site_suffixes: ['s3.amazonaws.com']};
  const session = {params: p, network: {}, commit: null, blockedNavigation: null};
  const hop = to => g.redirectGuard({from: 'https://www.amazonaws.com/a', to, status: 302, method: 'GET', resourceType: 'Document',
    isMainFrame: true}, session);
  assert.ok(hop('https://bucket.s3.amazonaws.com/x'), 'refused');
  assert.equal(hop('https://docs.amazonaws.com/x'), null);
});

test('navigate: the container loads exactly the address the host judged; any spelling Chromium would rewrite is refused', async () => {
  const calls = [];
  const page = {url: () => 'https://shop.example/', goto: async url => { calls.push(url); }};
  const session = {...fakeSession('shop.example'), params: {...params('shop.example'), capabilities: ['navigate']}};
  const run = url => act.PRIMITIVES.navigate(page, session, {action: {type: 'navigate', url}});
  for (const url of ['https://shop.example/order/./place', 'https://shop.example/order/%2e/place', 'https://shop.example/a/../b',
    'https://Shop.example/x', 'https://shop.example./x', 'https://shop.example/a b', 'https://shop.example'])
    assert.deepEqual(await run(url), {outcome: 'failed', error_kind: 'browser_failure'}, url);
  assert.equal(calls.length, 0);
  assert.deepEqual(await run('https://shop.example/order/place?x=1#y'), {outcome: 'done'});
});

test('navigate: cookie values and values shorter than 4 characters are not looked for; the redaction marker is not a secret', async () => {
  const page = {url: () => 'https://www.etihad.com/', goto: async () => {}};
  const session = {...fakeSession(), params: {...params('etihad.com'), capabilities: ['navigate']},
    secrets: new Set(['1', 'en', 'cookie-value-123']), cookieValues: new Set(['cookie-value-123'])};
  for (const url of ['https://www.etihad.com/p/123', 'https://www.etihad.com/men/x', 'https://www.etihad.com/?c=cookie-value-123',
    'https://www.etihad.com/?q=%5Bredacted%5D'])
    assert.deepEqual(await act.PRIMITIVES.navigate(page, session, {action: {type: 'navigate', url}}), {outcome: 'done'}, url);
});

test('captchaMatch: @site is the exact registrable domain', () => {
  const {captchaMatch} = require(path.join(__dirname, '../sandbox/session_handoff.cjs'));
  const entries = [{host: '@site', path_prefix: '/captcha'}];
  assert.ok(captchaMatch(entries, 'https://www.amazonaws.com/captcha/v', 'amazonaws.com', ['s3.amazonaws.com']));
  assert.ok(!captchaMatch(entries, 'https://bucket.s3.amazonaws.com/captcha/v', 'amazonaws.com', ['s3.amazonaws.com']));
});
