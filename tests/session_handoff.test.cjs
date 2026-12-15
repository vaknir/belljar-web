// Unit tests for sandbox/session_handoff.cjs and its wiring in session.cjs / session_guards.cjs (handoff H1).
// Fake pages and CDP sessions only; the real browser is covered by tests/test_session_handoff_live.py.
const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const {EventEmitter} = require('node:events');
const H = require(path.join(__dirname, '../sandbox/session_handoff.cjs'));
const g = require(path.join(__dirname, '../sandbox/session_guards.cjs'));
const session = require(path.join(__dirname, '../sandbox/session.cjs'));

const HID = 'h_' + 'A'.repeat(22);
const startMsg = (extra = {}) => ({op: 'hv_start', hid: HID, reason: 'captcha', max_fps: 10, quality: 55,
  max_frame_bytes: 600000, gesture_window_ms: 5000, captcha_post: [], ...extra});
const b64 = n => Buffer.alloc(n, 1).toString('base64');

class FakeCdp extends EventEmitter {
  constructor() { super(); this.sent = []; this.detached = false; }
  async send(method, params) { this.sent.push([method, params]); return {}; }
  async detach() { this.detached = true; }
  calls(method) { return this.sent.filter(([m]) => m === method).map(([, p]) => p); }
  frame(n, md = {}) {
    this.emit('Page.screencastFrame', {sessionId: this.sent.length + 1, data: b64(n),
      metadata: {deviceWidth: 1050, deviceHeight: 793, pageScaleFactor: 1, offsetTop: 0, ...md}});
  }
}

function fakePage(url = 'https://www.example.com/start') {
  const page = new EventEmitter();
  let current = url;
  const frame = {url: () => current, evaluate: async () => []};
  Object.assign(page, {url: () => current, setUrl: u => { current = u; }, mainFrame: () => frame, frames: () => [frame],
    evaluate: async () => ({w: 1050, h: 793}), close: async function () { this.closed = true; this.emit('close'); },
    goto: async function (u) { this.went = (this.went || []).concat(u); current = u; }, mainFrameObj: frame});
  return page;
}

function fixture({site = 'example.com', sso = ['accounts.google.com']} = {}) {
  const sent = [];
  const page = fakePage();
  const cdps = [];
  const context = {newCDPSession: async () => { const c = new FakeCdp(); cdps.push(c); return c; },
    cookies: async () => [], clearCookies: async () => {}};
  const s = {ctx: {send: o => sent.push(o)}, page, context, ready: true, busy: false, closing: false, secrets: new Set(),
    params: {site, deny: {payment: ['stripe.com'], sso, consent: []}}, commit: null, pendingBlocked: 0, docCommits: 0,
    navCommits: 0, network: {}, hadHandoff: false, handoffEnabled: true};
  s.handoff = new H.Handoff(s);
  return {s, h: s.handoff, sent, page, cdps, context};
}
const frames = sent => sent.filter(o => o.op === 'hv_frame');

// ---- validation ---------------------------------------------------------------------------------------------------------

test('validateStart accepts the documented shape and rejects every out-of-range field', () => {
  assert.equal(H.validateStart(startMsg()).maxFps, 10);
  for (const bad of [{hid: 'x'}, {reason: 'nope'}, {max_fps: 0}, {max_fps: 11}, {quality: 29}, {quality: 71}, {max_frame_bytes: 600001},
    {max_frame_bytes: 10}, {gesture_window_ms: 5001}, {gesture_window_ms: -1}, {captcha_post: [{host: 'UP.CASE', path_prefix: '/'}]},
    {captcha_post: [{host: 'a.com', path_prefix: 'no-slash'}]}, {captcha_post: 'x'}]) {
    assert.throws(() => H.validateStart(startMsg(bad)), /Invalid hv_start/, JSON.stringify(bad));
  }
  assert.deepEqual(H.validateStart(startMsg({captcha_post: [{host: '@site', path_prefix: '/cdn-cgi/challenge-platform/'}]})).captchaPost,
    [{host: '@site', path_prefix: '/cdn-cgi/challenge-platform/'}]);
});

test('validateEvent: the input table (bounds, buttons, keys, chars, text, clamps)', () => {
  const frame = {w: 1050, h: 793};
  const ok = ev => H.validateEvent(ev, frame);
  assert.deepEqual(ok({kind: 'mouse', type: 'pressed', x: 10, y: 20, button: 'left', clicks: 2}),
    {kind: 'mouse', type: 'pressed', x: 10, y: 20, button: 'left', clicks: 2});
  assert.equal(ok({kind: 'mouse', type: 'moved', x: 10, y: 20}).button, 'none');
  assert.equal(ok({kind: 'mouse', type: 'wheel', x: 5, y: 5, dx: 0, dy: 99999}).dy, 2000, 'the wheel is clamped');
  const dropped = [
    {kind: 'mouse', type: 'pressed', x: 1050, y: 0}, {kind: 'mouse', type: 'pressed', x: -1, y: 0}, {kind: 'mouse', type: 'pressed', x: 1.5, y: 0},
    {kind: 'mouse', type: 'pressed', x: 5, y: 5, button: 'right'}, {kind: 'mouse', type: 'pressed', x: 5, y: 5, button: 'middle'},
    {kind: 'mouse', type: 'pressed', x: 5, y: 5, button: 'none'}, {kind: 'mouse', type: 'moved', x: 5, y: 5, button: 'right'},
    {kind: 'mouse', type: 'wheel', x: 5, y: 5, button: 'middle', dy: 3}, {kind: 'mouse', type: 'pressed', x: 5, y: 5, clicks: 4},
    {kind: 'mouse', type: 'drag', x: 5, y: 5},
    {kind: 'key', key: 'F5', type: 'down'}, {kind: 'key', key: 'Control', type: 'down'}, {kind: 'key', key: 'Enter', type: 'press'},
    {kind: 'key', key: 'Enter', type: 'down', ctrl: true, shift: 'yes'}, {kind: 'key', key: '__proto__', type: 'down'},
    {kind: 'char', ch: 'ab'}, {kind: 'char', ch: ''}, {kind: 'char', ch: '\u0007'}, {kind: 'char', ch: '​'},
    {kind: 'text', text: ''}, {kind: 'text', text: 'x'.repeat(1025)}, {kind: 'text', text: 'a\u0001b'}, {kind: 'text', text: 'a‮b'},
    {kind: 'script', code: 'alert(1)'}, null, 'x'];
  for (const ev of dropped) assert.equal(ok(ev), null, JSON.stringify(ev));
  assert.equal(H.validateEvent({kind: 'mouse', type: 'pressed', x: 1, y: 1}, null), null, 'no frame yet: nothing to bound against');
  assert.deepEqual(ok({kind: 'char', ch: '😀'}), {kind: 'char', ch: '😀'}, 'one CODE POINT, not one UTF-16 unit');
  assert.equal(ok({kind: 'char', ch: 'ש'}).ch, 'ש');
  assert.equal(ok({kind: 'text', text: 'x'.repeat(1024)}).text.length, 1024);
  assert.deepEqual(Object.keys(H.KEYS).sort(), ['ArrowDown', 'ArrowLeft', 'ArrowRight', 'ArrowUp', 'Backspace', 'Delete', 'End', 'Enter',
    'Escape', 'Home', 'PageDown', 'PageUp', 'Space', 'Tab']);
});

test('validateAllow: only hosts in the container\'s own profile AND in deny_hosts.sso', () => {
  const sso = ['accounts.google.com', 'okta.com'];
  const good = {idp: 'google', main_hosts: ['accounts.google.com'], post_hosts: ['accounts.google.com']};
  assert.ok(H.validateAllow(good, sso));
  assert.equal(H.validateAllow(good, []), null, 'not in the session\'s sso list');
  for (const bad of [{idp: 'okta'}, {idp: '__proto__'}, {main_hosts: ['okta.com']}, {main_hosts: ['accounts.google.com.evil.com']},
    {main_hosts: []}, {post_hosts: ['evil.test']}, {main_hosts: 'accounts.google.com'}, {main_hosts: ['accounts.google.com', 'x.com']}])
    assert.equal(H.validateAllow({...good, ...bad}, sso), null, JSON.stringify(bad));
});

test('exactHttpsHost: lookalikes, userinfo, ports, trailing dot and schemes never match', () => {
  const hosts = new Set(['accounts.google.com']);
  assert.equal(H.exactHttpsHost('https://accounts.google.com/signin', hosts), true);
  for (const url of ['https://accounts.google.com.evil.com/', 'https://accounts-google.com/', 'https://accounts.google.co/',
    'https://accounts.google.com./', 'https://user@accounts.google.com/', 'https://accounts.google.com:8443/',
    'http://accounts.google.com/', 'https://xn--ccounts-8ve.google.com/', 'https://аccounts.google.com/', 'not a url'])
    assert.equal(H.exactHttpsHost(url, hosts), false, url);
  assert.equal(H.exactHttpsHost('https://ACCOUNTS.google.com/', hosts), true, 'the parser lowercases');
});

// ---- screencast pacing --------------------------------------------------------------------------------------------------

async function started(extra = {}, opts) {
  const f = fixture(opts);
  await f.h.start(startMsg(extra));
  return {...f, page_cdp: f.cdps[0]};
}

test('start: screencast on the page, everyNthFrame 1 whatever max_fps is (sparse updates must not be swallowed), hv_started with the viewport', async () => {
  const {h, sent, cdps} = await started();
  const [params] = cdps[0].calls('Page.startScreencast');
  assert.deepEqual([params.format, params.quality, params.everyNthFrame, params.maxWidth, params.maxHeight], ['jpeg', 55, 1, 1280, 900]);
  assert.deepEqual(sent.find(o => o.op === 'hv_started'), {op: 'hv_started', hid: HID, viewport: {w: 1050, h: 793}});
  assert.equal(h.active, true);
  for (const fps of [10, 5, 1]) {
    const f = fixture(); await f.h.start(startMsg({max_fps: fps}));
    assert.equal(f.cdps[0].calls('Page.startScreencast')[0].everyNthFrame, 1, `${fps} fps`);
  }
});

test('pacing: Chromium is acked immediately, credits gate forwarding, the newest frame wins, <= 2 in flight', async t => {
  t.mock.timers.enable({apis: ['setTimeout', 'Date']});
  const {h, sent, cdps} = await started();
  const cdp = cdps[0];
  for (let i = 0; i < 6; i++) cdp.frame(1000 + i);
  assert.equal(cdp.calls('Page.screencastFrameAck').length, 6, 'every frame is acked at once, forwarded or not');
  assert.equal(frames(sent).length, 0, 'no credit yet: nothing is forwarded');
  h.credit({hid: HID, n: 2});
  assert.equal(frames(sent).length, 1, 'the newest frame goes out at once');
  assert.equal(frames(sent)[0].n, 1);
  assert.equal(Buffer.from(frames(sent)[0].jpeg_b64, 'base64').length, 1005, 'latest wins: the 6th frame');
  cdp.frame(2000); cdp.frame(2001);
  assert.equal(frames(sent).length, 1, 'within the minimum interval: held');
  t.mock.timers.tick(100);
  assert.equal(frames(sent).length, 2, 'the trailing send happens when the interval has passed');
  assert.equal(Buffer.from(frames(sent)[1].jpeg_b64, 'base64').length, 2001, 'and it is the NEWEST one');
  cdp.frame(3000); t.mock.timers.tick(500);
  assert.equal(frames(sent).length, 2, 'both credits are spent: a stalled viewer gets nothing more');
  h.credit({hid: HID, n: 1});
  assert.equal(frames(sent).length, 3);
  h.credit({hid: HID, n: 2}); h.credit({hid: HID, n: 2}); h.credit({hid: HID, n: 2});
  assert.equal(h.credits, 2, 'the balance is capped at 2');
  assert.ok(sent.filter(o => o.op === 'hv_frame').every(o => o.target === 'page' && o.meta.w === 1050 && o.meta.h === 793));
});

test('the frame size comes from the frame metadata, never from constants (a popup is 480x559)', async () => {
  const {h, sent, cdps} = await started();
  h.credit({hid: HID, n: 2});
  cdps[0].frame(500, {deviceWidth: 480, deviceHeight: 559, pageScaleFactor: 1.5, offsetTop: 12});
  assert.deepEqual(frames(sent)[0].meta, {w: 480, h: 559, scale: 1.5, offset_top: 12});
  h.input({hid: HID, seq: 1, ev: {kind: 'mouse', type: 'pressed', x: 700, y: 10}});
  await h.queue;
  assert.equal(cdps[0].calls('Input.dispatchMouseEvent').length, 0, 'x=700 is outside the 480x559 frame: dropped');
});

test('frames over max_frame_bytes are dropped and counted; a frame over 300 KB steps the quality down once', async () => {
  const {h, sent, cdps} = await started({max_frame_bytes: 400000});
  h.credit({hid: HID, n: 2});
  cdps[0].frame(450000);
  assert.equal(frames(sent).length, 0);
  assert.equal(h.stats.dropped, 1);
  cdps[0].frame(350000);
  assert.equal(frames(sent).length, 1, 'over 300 KB but under the cap: forwarded');
  assert.equal(h.quality, 35, 'and the stream restarts at a lower quality');
  await new Promise(resolve => setImmediate(resolve));
  const starts = cdps[0].calls('Page.startScreencast');
  assert.equal(starts.length, 2); assert.equal(starts[1].quality, 35);
  cdps[0].frame(350000);
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(cdps[0].calls('Page.startScreencast').length, 2, 'stepped down only once');
});

test('the rolling byte budget (2 MB/s over 5 s) skips frames', async t => {
  t.mock.timers.enable({apis: ['setTimeout', 'Date']});
  const {h, sent, cdps} = await started({max_frame_bytes: 600000});
  for (let i = 0; i < 40; i++) {
    h.credit({hid: HID, n: 2});
    cdps[0].frame(290000); t.mock.timers.tick(100);
  }
  const bytes = frames(sent).reduce((n, f) => n + Buffer.from(f.jpeg_b64, 'base64').length, 0);
  assert.ok(bytes <= 2_000_000 * 5 + 290000, `forwarded ${bytes} bytes in 4 s`);
  assert.ok(h.stats.dropped > 0, 'some frames were skipped');
});

test('hv_refresh restarts the screencast (a static page produces one frame only) and forces the next send', async t => {
  t.mock.timers.enable({apis: ['setTimeout', 'Date']});
  const {h, sent, cdps} = await started();
  h.credit({hid: HID, n: 2});
  cdps[0].frame(100);
  assert.equal(frames(sent).length, 1);
  await h.refresh({hid: HID});
  assert.deepEqual(cdps[0].sent.slice(-2).map(([m]) => m), ['Page.stopScreencast', 'Page.startScreencast']);
  cdps[0].frame(100);   // the one frame the restart yields: no minimum-interval wait
  assert.equal(frames(sent).length, 2);
  await h.refresh({hid: 'h_' + 'B'.repeat(22)});
  assert.equal(cdps[0].calls('Page.startScreencast').length, 2, 'a stale hid does nothing');
});

// ---- input --------------------------------------------------------------------------------------------------------------

test('input: stale hid and non-increasing seq are ignored; valid events dispatch IN ORDER', async () => {
  const {h, cdps} = await started();
  const cdp = cdps[0];
  const click = (seq, extra = {}, hid = HID) => h.input({hid, seq, ev: {kind: 'mouse', type: 'released', x: 10, y: 10, ...extra}});
  click(1, {}, 'h_' + 'Z'.repeat(22)); await h.queue;
  assert.equal(cdp.calls('Input.dispatchMouseEvent').length, 0, 'wrong hid');
  click(5); click(5); click(3); click(6, {button: 'right'});
  await h.queue;
  assert.equal(cdp.calls('Input.dispatchMouseEvent').length, 1, 'seq 5 once; 5 again and 3 are replays; the right button is dropped');
  h.input({hid: HID, seq: 7, ev: {kind: 'char', ch: 'a'}}); h.input({hid: HID, seq: 8, ev: {kind: 'char', ch: 'b'}});
  await h.queue;
  const keys = cdp.calls('Input.dispatchKeyEvent');
  assert.deepEqual(keys.map(k => `${k.type}:${k.key}`), ['keyDown:a', 'keyUp:a', 'keyDown:b', 'keyUp:b']);
});

test('char is a key event with text (pages see keydown/keypress/input); insertText is only for text; Enter carries "\\r"', async () => {
  const {h, cdps} = await started();
  const cdp = cdps[0];
  h.input({hid: HID, seq: 1, ev: {kind: 'char', ch: '😀'}});
  h.input({hid: HID, seq: 2, ev: {kind: 'text', text: 'pasted'}});
  h.input({hid: HID, seq: 3, ev: {kind: 'key', key: 'Enter', type: 'down', shift: true}});
  h.input({hid: HID, seq: 4, ev: {kind: 'key', key: 'Enter', type: 'up'}});
  h.input({hid: HID, seq: 5, ev: {kind: 'key', key: 'Tab', type: 'down'}});
  h.input({hid: HID, seq: 6, ev: {kind: 'mouse', type: 'wheel', x: 5, y: 5, dx: 0, dy: 300}});
  await h.queue;
  const keys = cdp.calls('Input.dispatchKeyEvent');
  assert.deepEqual(keys[0], {type: 'keyDown', key: '😀', text: '😀', unmodifiedText: '😀'});
  assert.deepEqual(keys[1], {type: 'keyUp', key: '😀'});
  assert.deepEqual(cdp.calls('Input.insertText'), [{text: 'pasted'}]);
  assert.equal(keys[2].type, 'keyDown'); assert.equal(keys[2].text, '\r'); assert.equal(keys[2].modifiers, 8);
  assert.equal(keys[3].type, 'keyUp');
  assert.equal(keys[4].type, 'rawKeyDown', 'Tab has no text');
  assert.deepEqual(cdp.calls('Input.dispatchMouseEvent')[0], {type: 'mouseWheel', x: 5, y: 5, deltaX: 0, deltaY: 300});
  for (const k of keys) assert.ok(!('ctrlKey' in k) && ![2, 4].includes(k.modifiers), 'Ctrl/Alt/Meta never');
});

test('input limits per handoff: 8,192 text characters, 20,000 events', async () => {
  const {h, cdps} = await started();
  let seq = 0;
  for (let i = 0; i < 9; i++) h.input({hid: HID, seq: ++seq, ev: {kind: 'text', text: 'x'.repeat(1000)}});
  await h.queue;
  assert.equal(cdps[0].calls('Input.insertText').length, 8, 'the 9th paste would pass 8,192 characters');
  h.inputs = 19_999;
  h.input({hid: HID, seq: ++seq, ev: {kind: 'mouse', type: 'moved', x: 1, y: 1}});
  h.input({hid: HID, seq: ++seq, ev: {kind: 'mouse', type: 'moved', x: 1, y: 1}});
  await h.queue;
  assert.equal(h.stats.inputs, 8 + 1);
});

test('a mouse press (and Enter/Tab) reads sensitive values for redaction first, and the viewer\'s text never reaches secrets as such', async () => {
  const {s, h, cdps, page} = await started();
  page.mainFrameObj.evaluate = async () => ['S3cr3t-Typed', '482913'];
  h.input({hid: HID, seq: 1, ev: {kind: 'mouse', type: 'pressed', x: 5, y: 5}});
  await h.queue;
  assert.deepEqual([...s.secrets].sort(), ['482913', 'S3cr3t-Typed']);
  assert.equal(h.stats.sensitive_typed, true);
  const order = cdps[0].sent.map(([m]) => m).filter(m => m.startsWith('Input'));
  assert.deepEqual(order, ['Input.dispatchMouseEvent']);
  s.secrets.clear(); page.mainFrameObj.evaluate = async () => [];
  h.input({hid: HID, seq: 2, ev: {kind: 'char', ch: 'x'}});
  await h.queue;
  assert.equal(s.secrets.size, 0, 'plain characters are not read back');
});

test('sensitive capture: same-site frames only on the page, the popup\'s frames all, capped per handoff', async () => {
  const {s, h, page} = await started();
  const cross = {url: () => 'https://evil.test/f', evaluate: async () => ['cross-site-value']};
  const same = {url: () => 'https://login.example.com/f', evaluate: async () => ['same-site-value']};
  page.frames = () => [page.mainFrameObj, cross, same];
  page.mainFrameObj.evaluate = async () => ['main-value'];
  await h.captureSensitive();
  assert.deepEqual([...s.secrets].sort(), ['main-value', 'same-site-value']);
  const many = Array.from({length: 30}, (_, i) => 'v' + i);
  page.mainFrameObj.evaluate = async () => many;
  page.frames = () => [page.mainFrameObj];
  await h.captureSensitive();
  assert.ok(h.secretsAdded <= 20 + 0, `capped at 20: ${h.secretsAdded}`);
});

// ---- guards during a handoff ----------------------------------------------------------------------------------------------

const post = (url, extra = {}) => ({url, method: 'POST', resourceType: 'fetch', isNavigation: false, isMainFrame: true, isPageMain: true, ...extra});

test('handoff mode: with NO guard armed nothing changes; armed, a POST passes only after a gesture / to approved hosts / captcha endpoints', async t => {
  t.mock.timers.enable({apis: ['setTimeout', 'Date']});
  const {s, h} = await started({reason: 'captcha', captcha_post: [{host: 'challenges.cloudflare.com', path_prefix: '/'},
    {host: '@site', path_prefix: '/cdn-cgi/challenge-platform/'}]});
  s.params.deny.sso = ['accounts.google.com'];
  assert.equal(g.routeGuard(post('https://www.example.com/api'), s), null, 'no guard armed: unchanged');
  g.armCommitGuard(s, true);
  assert.equal(g.routeGuard(post('https://www.example.com/api'), s), 'commit_window', 'armed, no gesture');
  h.input({hid: HID, seq: 1, ev: {kind: 'mouse', type: 'pressed', x: 5, y: 5}}); await h.queue;
  assert.equal(g.routeGuard(post('https://www.example.com/api'), s), null, 'within the gesture window after a forwarded click');
  assert.equal(g.routeGuard(post('https://evil.example/x'), s), 'commit_window', 'S-M3: a gesture opens the window for the site only');
  assert.equal(g.routeGuard(post('https://sub.example.com/x'), s), null, 'the site\'s own subdomains');
  assert.equal(g.routeGuard(post('https://www.example.com/b', {resourceType: 'ping'}), s), 'commit_window', 'beacons never pass');
  t.mock.timers.tick(5001);
  assert.equal(g.routeGuard(post('https://www.example.com/api'), s), 'commit_window', '8 s after the last click: blocked');
  assert.equal(g.routeGuard(post('https://challenges.cloudflare.com/cdn-cgi/challenge-platform/h/b/x'), s), null, 'a captcha endpoint');
  assert.equal(g.routeGuard(post('https://www.example.com/cdn-cgi/challenge-platform/h/b/x'), s), null, '@site prefix');
  assert.equal(g.routeGuard(post('https://www.example.com/cart/buy'), s), 'commit_window');
  assert.equal(g.routeGuard(post('https://evil.test/challenge-platform/'), s), 'commit_window');
  assert.ok(s.commit.blocked >= 4, 'blocks are counted and reported through the normal path');
  // S-M3: typing, pasting and releasing a button are NOT gestures; Enter and Space (and a press) are
  let seq = 2;
  for (const ev of [{kind: 'char', ch: 'a'}, {kind: 'text', text: 'abc'}, {kind: 'mouse', type: 'released', x: 5, y: 5}, {kind: 'mouse', type: 'moved', x: 5, y: 5},
    {kind: 'key', key: 'Tab', type: 'down'}, {kind: 'key', key: 'Enter', type: 'up'}]) {
    h.input({hid: HID, seq: seq++, ev}); await h.queue;
    assert.equal(g.routeGuard(post('https://www.example.com/api'), s), 'commit_window', 'not a gesture: ' + JSON.stringify(ev));
  }
  for (const ev of [{kind: 'key', key: 'Enter', type: 'down'}, {kind: 'key', key: 'Space', type: 'down'}, {kind: 'char', ch: ' '}]) {
    t.mock.timers.tick(5001);
    h.input({hid: HID, seq: seq++, ev}); await h.queue;
    assert.equal(g.routeGuard(post('https://www.example.com/api'), s), null, 'a gesture: ' + JSON.stringify(ev));
  }
});

test('captcha endpoints pass only in a captcha handoff; an approved post host only after hv_allow and only while active', async () => {
  const {s, h, sent} = await started({reason: 'login', captcha_post: [{host: 'challenges.cloudflare.com', path_prefix: '/'}]});
  g.armCommitGuard(s, true);
  assert.equal(g.routeGuard(post('https://challenges.cloudflare.com/x'), s), 'commit_window', 'login handoff: captcha entries do not apply');
  assert.equal(g.routeGuard(post('https://accounts.google.com/signin/poll'), s), 'commit_window', 'not approved yet');
  h.allow({hid: HID, idp: 'google', main_hosts: ['accounts.google.com'], post_hosts: ['accounts.google.com']});
  assert.equal(g.routeGuard(post('https://accounts.google.com/signin/poll', {isPageMain: true}), s), null, 'approved post host, no gesture');
  assert.equal(g.routeGuard(post('https://accounts.google.com.evil.com/x'), s), 'commit_window', 'lookalike');
  h.allow({hid: HID, idp: 'google', main_hosts: ['accounts.google.com.evil.com'], post_hosts: []});
  assert.ok(sent.some(o => o.op === 'hv_event' && o.kind === 'allow_rejected'));
  h.active = false;
  assert.equal(g.routeGuard(post('https://accounts.google.com/signin/poll'), s), 'commit_window', 'inactive handoff: no exception');
});

test('a form GET and a popup\'s first request under an armed guard follow the gesture / approved-host rule', async t => {
  t.mock.timers.enable({apis: ['setTimeout', 'Date']});
  const {s, h} = await started();
  s.navReasons = new Map([['https://www.example.com/s?q=1', {reason: 'formSubmissionGet', at: Date.now()}]]);
  g.armCommitGuard(s, true);
  const nav = (url, extra) => ({url, method: 'GET', resourceType: 'document', isNavigation: true, isMainFrame: true, isPageMain: true, ...extra});
  assert.equal(g.routeGuard(nav('https://www.example.com/s?q=1'), s), 'commit_window_form_get');
  h.input({hid: HID, seq: 1, ev: {kind: 'mouse', type: 'pressed', x: 5, y: 5}}); await h.queue;
  assert.equal(g.routeGuard(nav('https://www.example.com/s?q=1'), s), null, 'the user pressed submit');
  t.mock.timers.tick(6000);
  assert.equal(g.routeGuard(nav('https://www.example.com/popup', {frameUnknown: true}), s), 'commit_window_popup');
});

test('navVerdict: an approved sso host is allowed for the handoff only; payment hosts and lookalikes never', async () => {
  const {s, h} = await started();
  const v = url => g.navVerdict(url, s.params, s);
  assert.equal(v('https://accounts.google.com/x').allowed, false, 'before approval');
  h.allow({hid: HID, idp: 'google', main_hosts: ['accounts.google.com'], post_hosts: ['accounts.google.com']});
  assert.equal(v('https://accounts.google.com/x').allowed, true);
  assert.equal(g.navVerdict('https://accounts.google.com/x', s.params).allowed, false, 'callers that pass no session see the old rule');
  for (const url of ['https://accounts.google.com.evil.com/', 'https://accounts-google.com/', 'https://accounts.google.com./',
    'https://accounts.google.com:8443/', 'http://accounts.google.com/', 'https://consent.google.com/', 'https://js.stripe.com/'])
    assert.equal(v(url).allowed, false, url);
  assert.equal(g.categoryOf('accounts.google.com', s.params.deny), 'sso', 'the host list itself is unchanged');
  await h.stop({hid: HID, why: 'done'});
  assert.equal(v('https://accounts.google.com/x').allowed, false, 'the approval did not outlive the handoff');
});

// ---- popups -------------------------------------------------------------------------------------------------------------

function fakePopup(url) {
  const p = fakePage(url);
  return p;
}

test('popup hold: one held popup relayed through ITS OWN CDP session, switch back on close; others refused', async () => {
  const {h, sent, cdps, s} = await started();
  assert.equal(h.wantsPopup(), false, 'no approved IdP: the normal popup rules apply');
  h.allow({hid: HID, idp: 'google', main_hosts: ['accounts.google.com'], post_hosts: ['accounts.google.com']});
  assert.equal(h.wantsPopup(), true);
  const popup = fakePopup('https://accounts.google.com/fx/popup');
  await h.holdPopup(popup);
  assert.equal(h.held, popup);
  assert.equal(h.target, 'popup');
  assert.equal(cdps.length, 2, 'a CDP session on the popup');
  assert.equal(cdps[0].calls('Page.stopScreencast').length, 1, 'the page stops streaming');
  assert.equal(cdps[1].calls('Page.startScreencast').length, 1);
  assert.ok(sent.some(o => o.op === 'hv_event' && o.kind === 'popup_opened' && o.host === 'accounts.google.com'));
  h.credit({hid: HID, n: 2});
  cdps[1].frame(300, {deviceWidth: 480, deviceHeight: 559});
  assert.equal(frames(sent)[0].target, 'popup');
  cdps[0].frame(300);
  assert.equal(frames(sent).length, 1, 'frames of the page are ignored while the popup is shown');
  h.input({hid: HID, seq: 1, ev: {kind: 'char', ch: 'q'}}); await h.queue;
  assert.equal(cdps[1].calls('Input.dispatchKeyEvent').length, 2, 'input routes to the popup');
  assert.equal(cdps[0].calls('Input.dispatchKeyEvent').length, 0);
  const second = fakePopup('https://accounts.google.com/fx/popup2');
  await h.holdPopup(second);
  assert.equal(second.closed, true, 'a second simultaneous popup is closed');
  assert.ok(sent.some(o => o.kind === 'popup_refused'));
  await popup.close();
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(h.target, 'page'); assert.equal(h.held, null);
  assert.ok(sent.some(o => o.kind === 'popup_closed'));
  assert.equal(cdps[0].calls('Page.startScreencast').length, 2, 'the page streams again');
  assert.equal(cdps[1].detached, true);
  const evil = fakePopup('https://evil.test/x');
  await h.holdPopup(evil);
  assert.equal(evil.closed, true);
  assert.equal(s.hadHandoff, true);
});

test('popups per handoff: at most two, and nothing is held once the handoff is over', async () => {
  const {h} = await started();
  h.allow({hid: HID, idp: 'google', main_hosts: ['accounts.google.com'], post_hosts: ['accounts.google.com']});
  for (let i = 0; i < 2; i++) { const p = fakePopup('https://accounts.google.com/p' + i); await h.holdPopup(p); await p.close(); await new Promise(r => setImmediate(r)); }
  const third = fakePopup('https://accounts.google.com/p3');
  await h.holdPopup(third);
  assert.equal(third.closed, true);
  await h.stop({hid: HID, why: 'done'});
  assert.equal(h.wantsPopup(), false);
});

// ---- stop, clearing, wall ---------------------------------------------------------------------------------------------------

test('stop: summary, held popup closed, screencast stopped, approved hosts dropped; idempotent for a stale hid', async () => {
  const {h, sent, cdps, page} = await started();
  h.credit({hid: HID, n: 2}); cdps[0].frame(2000);
  h.input({hid: HID, seq: 1, ev: {kind: 'char', ch: 'a'}}); await h.queue;
  await h.stop({hid: 'h_' + 'Y'.repeat(22), why: 'done'});
  assert.equal(h.active, true, 'a stale hv_stop is ignored');
  await assert.rejects(() => h.stop({hid: HID, why: 'because'}), /Invalid hv_stop/);
  await h.stop({hid: HID, why: 'viewer_lost'});
  const stopped = sent.find(o => o.op === 'hv_stopped');
  assert.deepEqual(stopped, {op: 'hv_stopped', hid: HID, why: 'stop', summary: {frames: 1, frame_bytes: 2000, inputs: 1,
    sensitive_typed: false, credential_seen: false, main_commits: 0, popups: 0, blocked_state_changes: 0, blocked_navigations: 0,
    idp_cleared: 0, ended_off_site: false, commit_guard_armed: false}});
  assert.equal(cdps[0].detached, true);
  assert.equal(h.active, false);
  cdps[0].frame(100); h.credit({hid: HID, n: 1});
  assert.equal(frames(sent).length, 1, 'nothing is sent after the end');
  assert.equal(page.went, undefined);
});

test('stop: IdP state is cleared only if an approval was accepted; a page left off-site goes back to the last good URL', async () => {
  const f = await started();
  const calls = [];
  const original = H.clearIdpState;
  H.clearIdpState = async (s, profile, seen) => { calls.push([profile.registrable, [...seen]]); return 7; };
  try {
    await f.h.stop({hid: HID, why: 'done'});
    assert.deepEqual(calls, [], 'no approval: nothing to clear');
    const g2 = await started();
    g2.s.lastGoodUrl = 'https://www.example.com/last-good';
    g2.h.allow({hid: HID, idp: 'google', main_hosts: ['accounts.google.com'], post_hosts: ['accounts.google.com']});
    g2.h.onNav('https://accounts.google.com/signin');
    g2.page.setUrl('https://accounts.google.com/signin');
    await g2.h.stop({hid: HID, why: 'done'});
    assert.deepEqual(calls, [['google.com', ['https://accounts.google.com']]]);
    const summary = g2.sent.find(o => o.op === 'hv_stopped').summary;
    assert.equal(summary.idp_cleared, 7); assert.equal(summary.ended_off_site, true);
    assert.deepEqual(g2.page.went, ['https://www.example.com/last-good']);
  } finally { H.clearIdpState = original; }
});

test('clearIdpState: the cookies of the IdP registrable domains and the storage of every origin seen; lookalikes and the site stay', async () => {
  const cleared = []; const storage = [];
  let cookies = [{domain: '.google.com'}, {domain: 'accounts.google.com'}, {domain: '.youtube.com'}, {domain: 'evilgoogle.com'}, {domain: 'example.com'}];
  const cdp = new FakeCdp();
  cdp.send = async (m, p) => { if (m === 'Storage.clearDataForOrigin') storage.push(p.origin); cdp.sent.push([m, p]); return {}; };
  const context = {cookies: async () => cookies, clearCookies: async ({domain}) => { cleared.push(domain); cookies = cookies.filter(c => !domain.test(c.domain.replace(/^\./, ''))); },
    newCDPSession: async () => cdp};
  const removed = await H.clearIdpState({context, page: {}}, H.IDP_PROFILES.google,
    new Set(['https://accounts.google.com', 'https://www.google.com', 'https://accounts.youtube.com', 'https://evilgoogle.com', 'https://example.com']));
  assert.equal(removed, 3);
  assert.deepEqual(cookies.map(c => c.domain), ['evilgoogle.com', 'example.com']);
  const re = cleared[0];
  for (const ok of ['google.com', 'accounts.google.com', 'youtube.com', 'a.b.youtube.com']) assert.ok(re.test(ok), ok);
  for (const no of ['evilgoogle.com', 'google.com.evil.com', 'notyoutube.com']) assert.ok(!re.test(no), no);
  assert.deepEqual(storage.sort(), ['https://accounts.google.com', 'https://accounts.youtube.com', 'https://www.google.com']);
  assert.ok(cdp.calls('Network.clearBrowserCache').length === 1 && cdp.detached);
});

test('hv_started hands over the commit-guard blocks nobody has read yet (not lost to the handoff)', async () => {
  const f = fixture();
  g.armCommitGuard(f.s, true); f.s.commit.blocked = 3;
  await f.h.start(startMsg());
  assert.equal(f.sent.find(o => o.op === 'hv_started').blocked_state_changes, 3);
  assert.equal(g.takeBlockedReport(f.s), 0, 'they were read exactly once');
  f.s.commit.blocked += 2;
  await f.h.stop({hid: HID, why: 'done'});
  assert.equal(f.sent.find(o => o.op === 'hv_stopped').summary.blocked_state_changes, 2, 'blocks DURING the handoff are in the summary');
});

test('a screencast that cannot start ends the handoff with start_failed (the session stays open)', async () => {
  const f = fixture();
  f.context.newCDPSession = async () => { const c = new FakeCdp(); c.send = async () => { throw new Error('no screencast'); }; return c; };
  await f.h.start(startMsg());
  assert.equal(f.sent.find(o => o.op === 'hv_stopped').why, 'start_failed');
  assert.equal(f.h.active, false);
});

test('hv_start out of order (busy, not ready, already active) is a protocol error', async () => {
  for (const mutate of [s => { s.busy = true; }, s => { s.ready = false; }]) {
    const f = fixture(); mutate(f.s);
    await assert.rejects(() => f.h.start(startMsg()), /out of order/);
  }
  const f = await started();
  await assert.rejects(() => f.h.start(startMsg()), /out of order/);
});

// ---- session wiring ----------------------------------------------------------------------------------------------------

function sessionHarness(handoff) {
  const written = [], sent = [], exits = [];
  const page = new EventEmitter(); const frame = {url: () => 'https://www.example.com/', evaluate: async () => []};
  Object.assign(page, {url: () => 'https://www.example.com/', title: async () => 'T', mainFrame: () => frame, frames: () => [frame],
    goto: async () => ({status: () => 200}), waitForLoadState: async () => {}, waitForFunction: async () => {},
    evaluate: async () => ({w: 1050, h: 793})});
  const cdps = [];
  const context = Object.assign(new EventEmitter(), {route: async () => {}, routeWebSocket: async () => {}, newPage: async () => page,
    newCDPSession: async () => { const c = new FakeCdp(); cdps.push(c); return c; }, cookies: async () => [], clearCookies: async () => {}});
  const browser = {newContext: async () => context, close: async () => {}};
  const ctx = {send: m => sent.push(m), sockets: new Map(), proxy: {listen: (p, h, cb) => cb(), address: () => ({port: 1}), close: () => {}},
    input: {close: () => {}}, stdin: {destroy: () => {}}, stdout: {write: (text, cb) => { written.push(JSON.parse(text)); cb && cb(); }},
    exit: code => exits.push(code), setConnectionLimit: () => {}, startDisplay: async () => ({kill: () => {}}),
    chromium: {launch: async options => { ctx.launchOptions = options; return browser; }}};
  const start = {v: 6, url: 'https://www.example.com/', site: 'example.com',
    deny_hosts: {payment: ['stripe.com'], sso: ['accounts.google.com'], consent: []},
    limits: {requests: 100, connections: 10, concurrent_tunnels: 5, wall_ms: 600000}, ...(handoff === undefined ? {} : {handoff})};
  const handle = session.startSession(ctx, start, {...session.placeholderHooks});
  const settle = async (predicate = () => true) => { for (let i = 0; i < 300 && !predicate(); i++) await new Promise(r => setImmediate(r)); };
  return {ctx, handle, page, written, sent, exits, settle, cdps, context};
}

test('flag off: no FedCm flag, no file-chooser listener, and every handoff op is a protocol error (byte-identical behaviour)', async () => {
  const h = sessionHarness();
  await h.settle(() => h.written.length);
  assert.deepEqual(h.ctx.launchOptions.args, ['--disable-quic', '--no-pings', '--force-webrtc-ip-handling-policy=disable_non_proxied_udp',
    '--disable-features=BackForwardCache']);  // --no-pings (round 4): hyperlink auditing is off in every session, handoff or not
  assert.equal(h.page.listenerCount('filechooser'), 0);
  assert.equal(h.handle.session.handoff, null);
  await h.handle.onFrame({op: 'hv_start', hid: HID});
  assert.ok(h.sent.some(m => m.op === 'error'), 'a container that was not told about handoff refuses the op');
  assert.deepEqual(h.exits, [1]);
});

test('flag on: the same launch arguments (FedCM is off in EVERY browser, net_guard.cjs), file choosers are cancelled', async () => {
  const h = sessionHarness(true);
  await h.settle(() => h.written.length);
  const netGuard = require(path.join(__dirname, '../sandbox/net_guard.cjs'));
  const lists = netGuard.mergedSwitches(h.ctx.launchOptions).args.filter(a => a.startsWith('--disable-features='));
  assert.equal(lists.length, 1, 'one list, so nothing replaces another');
  assert.ok(['BackForwardCache', 'FedCm'].every(f => lists[0].includes(f)), lists[0]);
  assert.equal(h.page.listenerCount('filechooser'), 1);
  let files = 'untouched';
  h.page.emit('filechooser', {setFiles: async f => { files = f; }});
  assert.deepEqual(files, [], 'the chooser is answered with no files');
  await h.handle.session.shutdown(0);
});

test('session_start validates the handoff field: only true or absent', () => {
  assert.equal(session.validateStart({v: 6, url: 'https://x.com/', site: 'x.com', limits: {requests: 1, connections: 1, concurrent_tunnels: 1, wall_ms: 1000}}).handoff, false);
  assert.equal(session.validateStart({v: 6, url: 'https://x.com/', site: 'x.com', handoff: true, limits: {requests: 1, connections: 1, concurrent_tunnels: 1, wall_ms: 1000}}).handoff, true);
  for (const bad of [false, 1, 'yes', null, {}])
    assert.throws(() => session.validateStart({v: 6, url: 'https://x.com/', site: 'x.com', handoff: bad, limits: {requests: 1, connections: 1, concurrent_tunnels: 1, wall_ms: 1000}}), /Invalid session_start/);
});

test('act/snapshot during a handoff is a protocol error; session_close during one aborts it and closes', async () => {
  const h = sessionHarness(true);
  await h.settle(() => h.written.length);
  await h.handle.onFrame({op: 'hv_start', ...startMsg()});
  assert.ok(h.sent.some(m => m.op === 'hv_started'));
  await h.handle.onFrame({op: 'act', seq: 1, action: {type: 'scroll'}});
  assert.ok(h.sent.some(m => m.op === 'error'));
  assert.deepEqual(h.exits, [1]);
  const k = sessionHarness(true);
  await k.settle(() => k.written.length);
  await k.handle.onFrame({op: 'hv_start', ...startMsg()});
  await k.handle.onFrame({op: 'session_close'});
  assert.equal(k.handle.session.handoff.active, false);
  assert.ok(k.written.some(m => m.op === 'session_closed'));
  assert.deepEqual(k.exits, [0]);
});

test('wall_extend: only after a handoff, never shrinking, never above max(its start, 1,500 s); moves the in-container timer', async t => {
  const none = sessionHarness(true);
  await none.settle(() => none.written.length);
  await none.handle.onFrame({op: 'wall_extend', wall_ms: 900000});
  assert.ok(none.sent.some(m => m.op === 'error'), 'no handoff yet: refused');
  const h = sessionHarness(true);
  await h.settle(() => h.written.length);
  await h.handle.onFrame({op: 'hv_start', ...startMsg()});
  await h.handle.onFrame({op: 'hv_stop', hid: HID, why: 'done'});
  await h.settle(() => h.sent.some(m => m.op === 'hv_stopped'));
  const before = h.handle.session.wallTimer;
  await h.handle.onFrame({op: 'wall_extend', wall_ms: 1200000});
  assert.equal(h.handle.session.params.limits.wall_ms, 1200000);
  assert.notEqual(h.handle.session.wallTimer, before, 'the timer was replaced');
  assert.equal(h.exits.length, 0);
  for (const bad of [1500001, 3600001, 1100000, 'x', 1.5]) {
    const k = sessionHarness(true);
    await k.settle(() => k.written.length);
    await k.handle.onFrame({op: 'hv_start', ...startMsg()}); await k.handle.onFrame({op: 'hv_stop', hid: HID, why: 'done'});
    await k.settle(() => k.sent.some(m => m.op === 'hv_stopped'));
    await k.handle.onFrame({op: 'wall_extend', wall_ms: 1200000});
    await k.handle.onFrame({op: 'wall_extend', wall_ms: bad});
    assert.ok(k.sent.some(m => m.op === 'error'), String(bad));
  }
  await h.handle.session.shutdown(0);
});

test('shutdown while a handoff streams: nothing is sent afterwards', async () => {
  const h = sessionHarness(true);
  await h.settle(() => h.written.length);
  await h.handle.onFrame({op: 'hv_start', ...startMsg()});
  await h.handle.onFrame({op: 'hv_credit', hid: HID, n: 2});
  await h.handle.session.shutdown(0);
  const count = h.sent.length;
  h.cdps[0].frame(500);
  assert.equal(h.sent.length, count);
});

// ---- H4/H5 container additions -------------------------------------------------------------------------------------------------

test('stop re-arms a FRESH guard (new token, unread blocks carried) and hv_stopped reports whether one is armed', async () => {
  const f = fixture();
  g.armCommitGuard(f.s, true);
  const token = f.s.commit.token;
  f.s.commit.blocked = 2;
  await f.h.start(startMsg());
  assert.equal('commit_guard_armed' in f.sent.find(o => o.op === 'hv_started'), false, 'the start frame says nothing about the guard');
  f.s.commit.blocked += 1;
  await f.h.stop({hid: HID, why: 'done'});
  assert.equal(f.sent.find(o => o.op === 'hv_stopped').summary.commit_guard_armed, true, 'S-M2: reported at the END, where it is true');
  assert.ok(f.s.commit, 'a guard that was armed stays armed');
  assert.ok(f.s.commit.token > token, 'as a fresh one');
  assert.equal(f.s.commit.blocked - f.s.commit.reported, 1, 'unread blocks carry over, nothing is lost or double counted');
  const none = fixture();
  await none.h.start(startMsg());
  assert.equal('commit_guard_armed' in none.sent.find(o => o.op === 'hv_started'), false);
  await none.h.stop({hid: HID, why: 'done'});
  assert.equal(none.s.commit, null, 'no guard before, none after');
  assert.equal(none.sent.find(o => o.op === 'hv_stopped').summary.commit_guard_armed, false);
});

test('stop reports the identity provider\'s "browser not secure" page (read BEFORE the page is taken off it) and never evades it', async () => {
  const f = await started();
  f.h.allow({hid: HID, idp: 'google', main_hosts: ['accounts.google.com'], post_hosts: ['accounts.google.com']});
  f.s.lastGoodUrl = 'https://www.example.com/last-good';
  f.page.setUrl('https://accounts.google.com/signin/rejected');
  const order = [];
  f.page.evaluate = async () => { order.push('read'); return 'Sign in\nThis browser or app may not be secure'; };
  f.page.goto = async function (u) { order.push('goto:' + u); this.went = (this.went || []).concat(u); this.setUrl(u); };
  const original = H.clearIdpState;
  H.clearIdpState = async () => 0;
  try { await f.h.stop({hid: HID, why: 'done'}); } finally { H.clearIdpState = original; }
  const stopped = f.sent.find(o => o.op === 'hv_stopped');
  assert.equal(stopped.summary.idp_rejected_browser, true);
  assert.equal(stopped.summary.ended_off_site, true);
  assert.ok(order.indexOf('read') < order.findIndex(x => x.startsWith('goto:')), 'the text was read before leaving the page');
  assert.deepEqual(f.page.went, ['https://www.example.com/last-good']);
  const calm = await started();
  calm.page.evaluate = async () => 'Sign in\nThis browser or app may not be secure';   // the same words on a site that was never approved
  await calm.h.stop({hid: HID, why: 'done'});
  assert.equal('idp_rejected_browser' in calm.sent.find(o => o.op === 'hv_stopped').summary, false, 'only when approved AND rejected');
});

test('the rejection regex matches the documented wording only', () => {
  for (const yes of ['This browser or app may not be secure', 'try using a different browser', "Couldn't sign you in"])
    assert.ok(H.IDP_REJECTION.test(yes), yes);
  for (const no of ['Welcome back', 'secure browser', 'sign you in']) assert.ok(!H.IDP_REJECTION.test(no), no);
});

// ---- security review round (S-M1, S-M2, L1, L2, M26, M41, popup host) --------------------------------------------------------

test('S-M2: a user navigation during a handoff does NOT disarm an armed commit guard (real session_guards), and the end reports it', async () => {
  const {s, h, sent} = await started({reason: 'login'});
  s.params.deny.sso = ['accounts.google.com'];
  g.armCommitGuard(s, true);                 // the agent typed personal data in a flagged act
  g.armCommitGuard(s, false);                // ... and scrolled: acts = 1, the next commit would normally end the guard
  assert.ok(s.commit && s.commit.acts >= 1);
  s.actRunning = false;
  s.docCommits++; g.commitGuardOnCommit(s);  // the USER clicks a link in the viewer: one main-frame commit
  assert.ok(s.commit, 'still armed');
  assert.equal(g.routeGuard(post('https://evil.example/x', {resourceType: 'fetch'}), s), 'commit_window', 'a page POST with no gesture is still blocked');
  await h.stop({hid: HID, why: 'done'});
  assert.ok(s.commit, 'and after the handoff');
  assert.equal(sent.find(o => o.op === 'hv_stopped').summary.commit_guard_armed, true);
  s.docCommits++; s.actRunning = false; s.commit.acts = 1;
  g.commitGuardOnCommit(s);
  assert.equal(s.commit, null, 'outside a handoff the normal rule applies again');
});

test('S-M1: a visible password / code / card field during a captcha handoff raises credential_visible, once per appearance; never for other reasons', async t => {
  t.mock.timers.enable({apis: ['setInterval', 'setTimeout', 'Date']});
  const f = await started({reason: 'captcha'});
  let visible = false;
  const seen = [];
  f.page.mainFrameObj.evaluate = async (fn, arg) => { if (fn !== H.credentialInPage) return []; seen.push(arg); return visible; };
  const events = () => f.sent.filter(o => o.op === 'hv_event' && o.kind === 'credential_visible').length;
  t.mock.timers.tick(1000); await new Promise(r => setImmediate(r));
  assert.equal(events(), 0, 'nothing visible');
  visible = true;
  t.mock.timers.tick(1000); await new Promise(r => setImmediate(r));
  t.mock.timers.tick(1000); await new Promise(r => setImmediate(r));
  assert.equal(events(), 1, 'reported once while it stays visible');
  visible = false;
  t.mock.timers.tick(1000); await new Promise(r => setImmediate(r));
  visible = true;
  t.mock.timers.tick(1000); await new Promise(r => setImmediate(r));
  assert.equal(events(), 2, 'and again when it re-appears');
  assert.ok(seen.length && seen.every(p => /password/.test(p) && /otp/.test(p) && /card/.test(p)), 'the field-name pattern covers password, otp and card fields');
  await f.h.stop({hid: HID, why: 'done'});
  assert.equal(f.h.credTimer, null, 'the interval itself is cleared, not just ignored');
  const before = f.sent.length;
  t.mock.timers.tick(5000); await new Promise(r => setImmediate(r));
  assert.equal(f.sent.length, before, 'the watch stops with the handoff');
  const login = await started({reason: 'login'});
  login.page.mainFrameObj.evaluate = async (fn, arg) => (/password/.test(arg) ? true : []);
  t.mock.timers.tick(3000); await new Promise(r => setImmediate(r));
  assert.equal(login.sent.filter(o => o.kind === 'credential_visible').length, 0, 'a login handoff is MEANT to show a password field');
});

// A tiny DOM for the two page-side functions: elements with tagName/type/name/..., optional shadowRoot, a computed style table.
function fakeDom(elements, {masked = new Set()} = {}) {
  const make = d => ({tagName: d.tag || 'INPUT', type: d.type || 'text', name: d.name || '', id: '', placeholder: '', value: d.value ?? '',
    isContentEditable: !!d.editable, innerText: d.value ?? '', shadowRoot: d.shadow ? {querySelectorAll: () => d.shadow.map(make)} : null,
    getAttribute: a => (a === 'autocomplete' ? d.autocomplete || '' : a === 'aria-label' ? d.label || '' : null),
    getBoundingClientRect: () => ({width: d.w ?? 100, height: d.h ?? 20}), _d: d});
  const all = elements.map(make);
  const document = {querySelectorAll: () => all};
  const getComputedStyle = el => ({visibility: 'visible', display: 'block', webkitTextSecurity: masked.has(el._d) ? 'disc' : 'none'});
  return {document, getComputedStyle, all};
}
const runInPage = (fn, dom, arg, globals = {}) =>
  Function('document', 'getComputedStyle', 'globalThis', 'return (' + fn.toString() + ')(arguments[3])')(dom.document, dom.getComputedStyle, globals, arg);

test('S-M1: the page-side detector ignores hidden and invisible fields and finds password, one-time-code, named, masked and shadow-root fields', () => {
  const cases = [
    {d: {type: 'hidden', name: 'password'}, expect: false},
    {d: {name: 'q'}, expect: false},
    {d: {type: 'password', name: 'x'}, expect: true},
    {d: {type: 'password', name: 'x', w: 0, h: 0}, expect: false},
    {d: {name: 'otp_code'}, expect: true},
    {d: {name: 'card number'}, expect: true},
    {d: {name: 'x', autocomplete: 'one-time-code'}, expect: true},
    {d: {name: 'g-recaptcha-response'}, expect: false},
    {d: {name: 'pin', label: 'PIN'}, masked: true, expect: true},                       // text-security masking, unrecognised name
    {d: {name: 'wrapper', shadow: [{type: 'password', name: 'p'}]}, expect: true},      // an OPEN shadow root
    {d: {name: 'wrapper', shadow: [{name: 'q'}]}, expect: false},
  ];
  for (const c of cases) {
    const dom = fakeDom([c.d], {masked: c.masked ? new Set([c.d]) : new Set()});
    assert.equal(runInPage(H.credentialInPage, dom, "(^|[^a-z])(password|passwd|passcode|otp|one[ _-]?time|card[ _-]?number)([^a-z]|$)"), c.expect, JSON.stringify(c.d));
  }
});

test('N1: a typed field the classifier does not recognise (name=pin, masked by CSS or not) is scrubbed and marked, an untouched one is not', () => {
  const pin = {name: 'pin', label: 'PIN', value: ''};
  const plain = {name: 'nickname', value: 'prefilled by the page'};
  const dom = fakeDom([pin, plain], {masked: new Set([pin])});
  const globals = {};
  const args = mode => ({mode, pattern: '(^|[^a-z])(otp)([^a-z]|$)', worldKey: 'w', initKey: 'i'});
  // globalThis is replaced by a plain object keyed through Symbol.for, as in the page's isolated world
  runInPage(H.captureInPage, dom, args('baseline'), globals);
  dom.all[0].value = '4829';                      // the user typed the PIN
  const out = runInPage(H.captureInPage, dom, args('capture'), globals);
  assert.deepEqual(out, [{value: '4829', sensitive: true}], 'scrubbed (masked, so also a credential); the prefilled field is left alone');
  assert.ok(globals[Symbol.for('w')].secretEls.has(dom.all[0]), 'marked: the snapshot reports `filled` and never the value');
  assert.ok(!globals[Symbol.for('w')].secretEls.has(dom.all[1]));
  // the same field NOT masked and NOT recognised: typed is enough
  const dom2 = fakeDom([{name: 'pin', label: 'PIN', value: ''}]);
  const g2 = {};
  runInPage(H.captureInPage, dom2, args('baseline'), g2);
  dom2.all[0].value = '4829';
  assert.deepEqual(runInPage(H.captureInPage, dom2, args('capture'), g2), [{value: '4829', sensitive: false}]);
  assert.ok(g2[Symbol.for('w')].secretEls.has(dom2.all[0]));
  dom2.all[0].value = '12';                        // two characters: marked, but not added to the redaction list
  assert.deepEqual(runInPage(H.captureInPage, dom2, args('capture'), g2), []);
  assert.ok(g2[Symbol.for('w')].secretEls.has(dom2.all[0]));
  // a field inside an open shadow root and a field that appeared after the baseline
  const dom3 = fakeDom([{name: 'host', shadow: [{name: 'inner', value: ''}]}, {name: 'late', value: ''}]);
  const g3 = {};
  runInPage(H.captureInPage, dom3, args('baseline'), g3);
  const late = fakeDom([{name: 'host', shadow: [{name: 'inner', value: 'typed-in-shadow'}]}, {name: 'late', value: 'typed-late'}]);
  const got = runInPage(H.captureInPage, late, args('capture'), g3);
  assert.deepEqual(got.map(g => g.value).sort(), ['typed-in-shadow', 'typed-late']);
});

test('N1: the handoff scrubs the typed values into session.secrets at the next press and at the end, and only a credential-like field counts as sensitive_typed', async () => {
  const {s, h, sent, page} = await started({reason: 'captcha'});
  page.mainFrameObj.evaluate = async (fn, arg) => (arg && arg.mode === 'capture' ? [{value: 'answer-xk3f9', sensitive: false}] : []);
  await h.stop({hid: HID, why: 'done'});
  assert.ok(s.secrets.has('answer-xk3f9'), 'a field the user filled is scrubbed from what the agent reads');
  assert.equal(sent.find(o => o.op === 'hv_stopped').summary.sensitive_typed, false, 'but an ordinary answer is not a credential');
  const f = await started({reason: 'login'});
  const modes = [];
  f.page.mainFrameObj.evaluate = async (fn, arg) => { modes.push(arg && arg.mode); return arg && arg.mode === 'capture' ? [{value: 'pin-4829', sensitive: true}] : []; };
  await f.h.baseline();
  f.h.input({hid: HID, seq: 1, ev: {kind: 'mouse', type: 'pressed', x: 5, y: 5}}); await f.h.queue;
  await f.h.stop({hid: HID, why: 'done'});
  assert.ok(modes.includes('baseline') && modes.includes('capture'));
  assert.equal(f.sent.find(o => o.op === 'hv_stopped').summary.sensitive_typed, true);
});

test('L1: an approved IdP page is never remembered as the last good page', () => {
  const {s, h} = fixture();
  s.active = true; h.active = true; h.approved = {main_hosts: new Set(['accounts.google.com']), post_hosts: new Set(), profile: H.IDP_PROFILES.google};
  s.params.deny.sso = ['accounts.google.com'];
  s.lastGoodUrl = 'https://www.example.com/start';
  g.mainFrameNavigated('https://accounts.google.com/signin/v2', s);
  assert.equal(s.lastGoodUrl, 'https://www.example.com/start', 'the identity provider is not "where to go back to"');
  g.mainFrameNavigated('https://www.example.com/after', s);
  assert.equal(s.lastGoodUrl, 'https://www.example.com/after');
});

test('L2: the cookie domains cleared include Google\'s country domains, and nothing that merely looks like them', () => {
  const re = H.domainRegex(H.IDP_PROFILES.google.clear_cookie_domains, H.IDP_PROFILES.google.clear_cookie_labels);
  for (const yes of ['google.com', '.google.com', 'accounts.google.com', 'youtube.com', 'google.de', 'www.google.co.uk', 'google.com.au',
    'accounts.google.fr', 'google.co.jp'].map(d => d.replace(/^\./, '')))
    assert.ok(re.test(yes), yes);
  for (const no of ['example.com', 'notgoogle.com', 'google.de.evil.com', 'evilgoogle.de', 'google', 'mygoogle.co.uk', 'google.example', 'accounts.google.com.evil.tld'])
    assert.ok(!re.test(no), no);
});

test('L2: clearIdpState hands context.clearCookies the broadened pattern', async () => {
  const f = fixture();
  let seen = null;
  f.context.clearCookies = async o => { seen = o.domain; };
  await H.clearIdpState(f.s, H.IDP_PROFILES.google, new Set());
  assert.ok(seen.test('google.de') && seen.test('google.com') && !seen.test('example.com'));
});

test('M26: both the main AND the post hosts must be in deny_hosts.sso (one is not enough)', () => {
  H.IDP_PROFILES.zz = {registrable: 'a.test', main_hosts: ['a.test'], post_hosts: ['b.a.test'], clear_origins: [], clear_cookie_domains: []};
  try {
    const m = {idp: 'zz', main_hosts: ['a.test'], post_hosts: ['b.a.test']};
    assert.ok(H.validateAllow(m, ['a.test', 'b.a.test']));
    assert.equal(H.validateAllow(m, ['b.a.test']), null, 'only the post host is in the sso list');
    assert.equal(H.validateAllow(m, ['a.test']), null, 'only the main host is in the sso list');
  } finally { delete H.IDP_PROFILES.zz; }
});

test('M41: characters typed and then the handoff ends (no press, no Enter): the values are captured AT STOP', async () => {
  const {s, h, sent, page} = await started({reason: 'login'});
  page.mainFrameObj.evaluate = async () => ['typed-then-done-12'];
  h.input({hid: HID, seq: 1, ev: {kind: 'char', ch: 't'}}); await h.queue;
  assert.equal(s.secrets.size, 0, 'nothing read yet');
  await h.stop({hid: HID, why: 'done'});
  assert.ok(s.secrets.has('typed-then-done-12'));
  assert.equal(sent.find(o => o.op === 'hv_stopped').summary.sensitive_typed, true);
});

test('a popup whose host the wire schema would refuse is closed and NOT reported (it would end the session)', async () => {
  const {h, sent} = await started();
  h.allow({hid: HID, idp: 'google', main_hosts: ['accounts.google.com'], post_hosts: ['accounts.google.com']});
  for (const url of ['https://_weird.test/x', 'https://' + 'a'.repeat(300) + '.test/', 'https://exa mple.test/']) {
    const popup = fakePopup(url);
    await h.holdPopup(popup);
    assert.equal(popup.closed, true, url);
  }
  const refused = sent.filter(o => o.op === 'hv_event' && o.kind === 'popup_refused');
  assert.ok(refused.every(o => o.host === undefined || /^[a-z0-9][a-z0-9._-]{0,252}$/.test(o.host)), JSON.stringify(refused));
  assert.ok(!refused.some(o => o.host === '_weird.test'));
});

test('N1: every handoff takes the field baseline at its start, and a held popup gets one too', async () => {
  const f = fixture();
  const modes = [];
  f.page.mainFrameObj.evaluate = async (fn, arg) => { modes.push(arg && arg.mode); return []; };
  await f.h.start(startMsg({reason: 'login'}));
  assert.deepEqual(modes.filter(Boolean), ['baseline'], 'the page was baselined before hv_started');
  assert.ok(f.sent.findIndex(o => o.op === 'hv_started') >= 0);
  f.h.allow({hid: HID, idp: 'google', main_hosts: ['accounts.google.com'], post_hosts: ['accounts.google.com']});
  const popup = fakePopup('https://accounts.google.com/fx/popup');
  popup.mainFrameObj.evaluate = async (fn, arg) => { modes.push('popup:' + (arg && arg.mode)); return []; };
  await f.h.holdPopup(popup);
  assert.ok(modes.includes('popup:baseline'), 'the popup was baselined when it was held');
});

test('a pasted value longer than 512 characters into an unrecognised field is MARKED (snapshot shows only `filled`), just not put in the redaction list', () => {
  const dom = fakeDom([{tag: 'TEXTAREA', name: 'memo', value: ''}]);
  const globals = {};
  const args = mode => ({mode, pattern: '(^|[^a-z])(otp)([^a-z]|$)', worldKey: 'w', initKey: 'i'});
  runInPage(H.captureInPage, dom, args('baseline'), globals);
  dom.all[0].value = 'x'.repeat(600);
  assert.deepEqual(runInPage(H.captureInPage, dom, args('capture'), globals), [], 'too long for the redaction list');
  assert.ok(globals[Symbol.for('w')].secretEls.has(dom.all[0]), 'but the field is marked: the first 200 characters never reach the model');
  dom.all[0].value = 'y'.repeat(512);
  assert.equal(runInPage(H.captureInPage, dom, args('capture'), globals).length, 1, '512 still goes to the list');
});

// ---- review M1 (2026-12-05): a login handoff ends with a full guard, armed before or not --------------------------------

const timerPost = url => ({url, method: 'POST', isNavigation: false, isMainFrame: false, resourceType: 'fetch'});

for (const reason of ['login', 'otp', 'sso']) {
  test(`M1: a ${reason} handoff in an unguarded session leaves the sign-in alone, then ends with a full guard`, async () => {
    const {s, h, sent} = await started({reason});
    // During the handoff nothing changes for an unguarded session (addendum 2.4): sign-in pages poll with POSTs.
    assert.equal(g.routeGuard(timerPost('https://www.example.com/poll'), s), null);
    await h.stop({hid: HID, why: 'done'});
    const {summary} = sent.find(o => o.op === 'hv_stopped');
    assert.equal(summary.commit_guard_armed, true);
    assert.ok(s.commit && !s.commit.postOnly && !s.commit.loginMode, 'a full guard');
    // A landing-page timer POST after the handoff, before the agent's next act, is refused.
    assert.equal(g.routeGuard(timerPost('https://www.example.com/api/account/cancel'), s), 'commit_window');
  });
}

test('M1: a captcha handoff with no credential typed or shown leaves an unguarded session unguarded', async () => {
  const {s, h, sent} = await started();
  await h.stop({hid: HID, why: 'done'});
  assert.equal(sent.find(o => o.op === 'hv_stopped').summary.commit_guard_armed, false);
  assert.equal(s.commit, null);
});

test('M1/H1: a sign-in shown in any frame during a captcha handoff is reported and ends with a full guard', async () => {
  const {s, h, sent} = await started();
  h.signInVisible = async () => true;                // e.g. a sign-in inside a cross-site frame, where typing is not captured
  await h.checkCredential();
  h.signInVisible = async () => false;               // gone again before the end: still reported (sticky)
  await h.checkCredential();
  await h.stop({hid: HID, why: 'done'});
  const {summary} = sent.find(o => o.op === 'hv_stopped');
  assert.equal(summary.credential_seen, true);
  assert.equal(summary.commit_guard_armed, true);
  assert.equal(g.routeGuard(timerPost('https://www.example.com/api'), s), 'commit_window');
});

test('M1: a guard armed before the handoff is refreshed, not replaced by a second one, and reported armed', async () => {
  const {s, h, sent} = await started({reason: 'login'});
  g.armCommitGuard(s, true);
  const before = s.commit.token;
  await h.stop({hid: HID, why: 'done'});
  assert.equal(sent.find(o => o.op === 'hv_stopped').summary.commit_guard_armed, true);
  assert.notEqual(s.commit.token, before, 'a fresh guard (new token)');
});

test('M1 (security review): a login handoff that starts under the POST-only guard an anonymous act left ends with a FULL guard', async () => {
  const {s, h, sent} = await started({reason: 'login'});
  g.armCommitGuard(s, false, {postOnly: true});        // the agent typed its username just before asking for the handoff
  assert.equal(g.routeGuard(timerPost('https://www.example.com/api/account/delete'), s), null, 'POST-only lets this through');
  await h.stop({hid: HID, why: 'done'});
  assert.equal(sent.find(o => o.op === 'hv_stopped').summary.commit_guard_armed, true);
  assert.equal(s.commit.postOnly, false);
  assert.equal(g.routeGuard(timerPost('https://www.example.com/api/account/delete'), s), 'commit_window');
});

test('M1: a captcha handoff with no sign-in keeps the POST-only guard it had (no upgrade it does not need)', async () => {
  const {s, h} = await started();
  g.armCommitGuard(s, false, {postOnly: true});
  await h.stop({hid: HID, why: 'done'});
  assert.equal(s.commit.postOnly, true);
});

test('H1 (security review): a username or passkey field shown during a captcha handoff counts as a sign-in, without the banner', async () => {
  const {s, h, sent} = await started();
  h.credentialVisible = async () => false;
  h.signInVisible = async () => true;
  await h.checkCredential();
  assert.equal(sent.filter(o => o.op === 'hv_event' && o.kind === 'credential_visible').length, 0, 'no password banner');
  await h.stop({hid: HID, why: 'done'});
  const {summary} = sent.find(o => o.op === 'hv_stopped');
  assert.equal(summary.credential_seen, true);
  assert.equal(summary.commit_guard_armed, true);
  assert.ok(s.commit && !s.commit.postOnly);
});

test('H1: the end of a handoff takes one last look, so a sign-in shown just before it still counts', async () => {
  const {h, sent} = await started();
  let looked = 0;
  h.credentialVisible = async () => false;
  h.signInVisible = async () => { looked++; return true; };
  await h.stop({hid: HID, why: 'done'});
  assert.ok(looked >= 1);
  assert.equal(sent.find(o => o.op === 'hv_stopped').summary.credential_seen, true);
});

test('H1 (tech-lead review): a card field raises the banner but is no sign-in: the session is not counted as logged in', async () => {
  const {s, h, sent} = await started();
  h.credentialVisible = async () => true;
  h.signInVisible = async () => false;
  await h.checkCredential();
  assert.equal(sent.filter(o => o.op === 'hv_event' && o.kind === 'credential_visible').length, 1, 'the banner still warns');
  await h.stop({hid: HID, why: 'done'});
  const {summary} = sent.find(o => o.op === 'hv_stopped');
  assert.equal(summary.credential_seen, false);
  assert.equal(summary.commit_guard_armed, false);
  assert.equal(s.commit, null);
});

test('M1 (tech-lead review): the full guard is armed BEFORE the slow end steps (going back to the site)', async () => {
  const f = await started({reason: 'login'});
  f.s.lastGoodUrl = 'https://www.example.com/last-good';
  f.page.setUrl('https://elsewhere.example/');          // left off-site: stop() goes back, which can take seconds
  let guardWhileGoingBack;
  f.page.goto = async function (u) { guardWhileGoingBack = f.s.commit && !f.s.commit.postOnly; this.went = [u]; };
  await f.h.stop({hid: HID, why: 'done'});
  assert.equal(guardWhileGoingBack, true);
});

// ---- tech-lead review (2026-12-14): what counts as a sign-in kept the code-name and masked criteria ------------------------

// A DOM for signInInPage: boxes with an on-screen position, an opacity, `window`'s viewport and `querySelectorAll('input')`.
function signInDom(elements, {masked = new Set()} = {}) {
  const make = d => ({tagName: d.tag || 'INPUT', type: d.type || 'text', name: d.name || '', id: d.id || '',
    placeholder: d.placeholder || '', shadowRoot: d.shadow ? root(d.shadow.map(make)) : null,
    getAttribute: a => (a === 'autocomplete' ? d.autocomplete || '' : a === 'aria-label' ? d.label || '' : null),
    getBoundingClientRect: () => ({width: 100, height: 20, top: d.top ?? 10, left: 10, bottom: (d.top ?? 10) + 20, right: 110}),
    _d: d});
  const root = all => ({querySelectorAll: sel => (sel === 'input' ? all.filter(e => e.tagName === 'INPUT') : all)});
  const document = root(elements.map(make));
  const getComputedStyle = el => ({visibility: 'visible', display: 'block', opacity: String(el._d.opacity ?? 1),
    webkitTextSecurity: masked.has(el._d) ? 'disc' : 'none'});
  return {document, getComputedStyle, window: {innerWidth: 1050, innerHeight: 793}};
}
const runSignIn = (dom, arg) => Function('document', 'getComputedStyle', 'window', 'return (' + H.signInInPage.toString() + ')(arguments[3])')(
  dom.document, dom.getComputedStyle, dom.window, arg);

test('review 2026-12-14: a one-time code or a masked field named anything counts as a sign-in; card fields do not', () => {
  const cases = [
    {d: {name: 'otp', autocomplete: 'off'}, expect: true},                     // a cross-site widget's code field
    {d: {name: 'passcode'}, expect: true},
    {d: {id: 'two-fa', placeholder: 'Verification code'}, expect: true},
    {d: {name: 'x', label: '2FA code'}, expect: true},
    {d: {name: 'pin', label: 'PIN'}, masked: true, expect: true},              // masked by CSS, a name no list knows
    {d: {name: 'x', autocomplete: 'one-time-code'}, expect: true},
    {d: {type: 'password', name: 'x'}, expect: true},
    {d: {name: 'user', autocomplete: 'username'}, expect: true},
    {d: {name: 'card number'}, expect: false},
    {d: {name: 'cc-num'}, expect: false},
    {d: {name: 'cardnumber', autocomplete: 'cc-number'}, expect: false},
    {d: {name: 'cvv'}, expect: false},
    {d: {name: 'cvc'}, expect: false},
    {d: {name: 'security code', autocomplete: 'cc-csc'}, expect: false},      // a card's security code says so
    {d: {name: 'cvc', autocomplete: 'cc-csc'}, masked: true, expect: false},  // a masked CVC is still a card field
    {d: {name: 'q'}, expect: false},
    {d: {name: 'otp', opacity: 0}, expect: false},
    {d: {name: 'otp', top: 5000}, expect: false},
    {d: {name: 'wrapper', shadow: [{name: 'otp'}]}, expect: true},
  ];
  for (const c of cases) {
    const dom = signInDom([c.d], {masked: c.masked ? new Set([c.d]) : new Set()});
    assert.equal(runSignIn(dom, H.SIGN_IN_ARGS), c.expect, JSON.stringify(c.d));
  }
});

test('review 2026-12-14: a code field in a cross-site frame during a captcha handoff ends with a full guard', async () => {
  const {s, h, sent, page} = await started();
  const widget = signInDom([{name: 'otp', autocomplete: 'off'}]);
  page.mainFrameObj.evaluate = async (fn, arg) => (fn === H.signInInPage ? runSignIn(widget, arg) : fn === H.credentialInPage ? false : []);
  await h.checkCredential();
  await h.stop({hid: HID, why: 'done'});
  const {summary} = sent.find(o => o.op === 'hv_stopped');
  assert.equal(summary.credential_seen, true);
  assert.equal(summary.commit_guard_armed, true);
  assert.ok(s.commit && !s.commit.postOnly);
});

test('review 2026-12-14: stop waits for a credential check already running, then takes its own last look', async () => {
  const {s, h, sent} = await started();
  let release;
  const gate = new Promise(r => { release = r; });
  h.credentialVisible = async () => { await gate; return false; };
  let looks = 0;
  h.signInVisible = async () => { looks++; return true; };
  const inflight = h.checkCredential();                 // the 1 s sampler is mid-check when the handoff stops
  const stopping = h.stop({hid: HID, why: 'done'});
  await new Promise(r => setTimeout(r, 20));
  assert.equal(sent.some(o => o.op === 'hv_stopped'), false, 'the end decision waits for the running check');
  release();
  await inflight; await stopping;
  const {summary} = sent.find(o => o.op === 'hv_stopped');
  assert.equal(summary.credential_seen, true, 'the running check landed before the decision, not after it');
  assert.equal(summary.commit_guard_armed, true);
  assert.ok(s.commit && !s.commit.postOnly, 'a full guard');
  assert.ok(looks >= 1);
});

test('review 2026-12-14: the last look runs even when the running check found nothing', async () => {
  const {h, sent} = await started();
  let release;
  const gate = new Promise(r => { release = r; });
  let calls = 0;
  h.credentialVisible = async () => { calls++; if (calls === 1) await gate; return false; };
  let looks = 0;
  h.signInVisible = async () => ++looks >= 2;            // shown only after the running check looked, before the end
  const inflight = h.checkCredential();
  const stopping = h.stop({hid: HID, why: 'done'});
  await new Promise(r => setTimeout(r, 20));
  release();
  await inflight; await stopping;
  assert.ok(calls >= 2, 'a fresh look after the running one');
  assert.equal(sent.find(o => o.op === 'hv_stopped').summary.credential_seen, true);
});

test('review 2026-12-14: the last look at stop raises no credential_visible banner outside a captcha handoff', async () => {
  for (const reason of ['login', 'otp', 'sso']) {
    const {h, sent} = await started({reason});
    let asked = 0;
    h.credentialVisible = async () => { asked++; return true; };   // the login page is MEANT to show a password field
    h.signInVisible = async () => true;
    await h.stop({hid: HID, why: 'done'});
    assert.equal(sent.filter(o => o.op === 'hv_event' && o.kind === 'credential_visible').length, 0, reason);
    assert.equal(asked, 0, `${reason}: the banner test is not even run`);
    assert.equal(sent.find(o => o.op === 'hv_stopped').summary.credential_seen, true, `${reason}: the sign-in is still seen`);
  }
  const captcha = await started();
  captcha.h.credentialVisible = async () => true;
  captcha.h.signInVisible = async () => false;
  await captcha.h.stop({hid: HID, why: 'done'});
  assert.equal(captcha.sent.filter(o => o.op === 'hv_event' && o.kind === 'credential_visible').length, 1, 'a captcha still warns');
});

test('re-review 2026-12-14: a card field is no sign-in whatever its type or masking, judged on its name and label first', () => {
  const cases = [
    {d: {type: 'password', name: 'cvv'}, expect: false},                       // a CVV as a password field, no autocomplete
    {d: {name: 'cvc'}, masked: true, expect: false},                           // a CSS-masked CVC, no autocomplete
    {d: {name: 'card_cvc_x', placeholder: 'Security code'}, expect: false},   // "Security code" on a card field
    {d: {name: 'f3', label: 'Card security code'}, expect: false},
    {d: {name: 'giftcard_pin'}, masked: true, expect: false},
    {d: {type: 'password', name: 'cc-csc'}, expect: false},
    {d: {name: 'csc'}, masked: true, expect: false},
    // still sign-ins
    {d: {type: 'password', name: 'password'}, expect: true},
    {d: {name: 'code', placeholder: 'Security code'}, expect: true},          // an SMS "security code": no card word, counts
    {d: {name: 'pin'}, masked: true, expect: true},
    {d: {name: 'accesscode', label: 'Discord code'}, masked: true, expect: true},   // "disCord": no card word
  ];
  for (const c of cases) {
    const dom = signInDom([c.d], {masked: c.masked ? new Set([c.d]) : new Set()});
    assert.equal(runSignIn(dom, H.SIGN_IN_ARGS), c.expect, JSON.stringify(c.d));
  }
});

test('re-review 2026-12-14: camelCase and joined code names count as a sign-in (a miss is the unsafe direction)', () => {
  const yes = ['otpCode', 'otp-code', 'otpcode', 'verificationCode', 'verificationcode', 'mfa_code', 'mfaCode', 'totp',
    'totpToken', 'twoFactorCode', 'two_factor', 'smsCode', 'authCode', 'authenticationCode', 'passwordConfirm', 'pinCode', 'OTP', 'OTPCode', 'MFAToken', '2FA'];
  const no = ['q', 'search', 'promoCode', 'zipCode', 'couponcode', 'oauthState', 'username_hint', 'phototype', 'cardCode', 'cardNumber'];
  for (const name of yes) assert.equal(runSignIn(signInDom([{name}]), H.SIGN_IN_ARGS), true, name);
  for (const name of no) assert.equal(runSignIn(signInDom([{name}]), H.SIGN_IN_ARGS), false, name);
});

test('third review 2026-12-14: an explicit sign-in hint beats the card words, and the card test ignores the element id', () => {
  const cases = [
    // a page-layout id ("login-card") or a bank's "Card number" login is still a sign-in field when the page says so
    {d: {type: 'password', name: 'password', id: 'login-card-password', autocomplete: 'current-password'}, expect: true},
    {d: {type: 'email', name: 'email', id: 'signin-card__user', autocomplete: 'username'}, expect: true},
    {d: {name: 'code', id: 'auth-card-otp', autocomplete: 'one-time-code'}, expect: true},
    {d: {name: 'cardNumber', label: 'Card number', autocomplete: 'username'}, expect: true},
    {d: {type: 'password', name: 'password', id: 'card-body-pw'}, expect: true},            // the id alone is layout
    // a card field stays out: no sign-in hint, card words in its name or label
    {d: {type: 'password', name: 'cvv', id: 'login-card-cvv'}, expect: false},
    {d: {name: 'cvc', autocomplete: 'cc-csc'}, masked: true, expect: false},
  ];
  for (const c of cases) {
    const dom = signInDom([c.d], {masked: c.masked ? new Set([c.d]) : new Set()});
    assert.equal(runSignIn(dom, H.SIGN_IN_ARGS), c.expect, JSON.stringify(c.d));
  }
});

test('after a handoff the page is told it is online again: the handoff detaches a DevTools session, which undoes it', async () => {
  // Measured in the container: any DevTools session that detaches from a page takes the page's online override with it
  // and the page gets an 'offline' event (net_guard.cjs stateOnline). Without the repeat, a page that waits for "online"
  // stays half loaded after exactly the step this is for: the user signing in or passing a check in the viewer.
  const h = sessionHarness(true);
  await h.settle(() => h.written.length);
  const events = [];
  h.handle.session.restateOnline = async () => { events.push('restate'); return true; };
  await h.handle.onFrame({op: 'hv_start', ...startMsg()});
  const screencast = h.cdps.filter(c => c.sent.some(([method]) => method === 'Page.startScreencast'));
  assert.equal(screencast.length, 1, 'the handoff holds a DevTools session on the page');
  const detach = screencast[0].detach.bind(screencast[0]);
  screencast[0].detach = async () => { events.push('detach'); return detach(); };
  await h.handle.onFrame({op: 'hv_stop', hid: HID, why: 'done'});
  await h.settle(() => events.includes('restate'));
  assert.deepEqual(events.filter(e => e === 'detach' || e === 'restate').slice(0, 2), ['detach', 'restate']);
  await h.handle.session.shutdown(0);
});

test('cookie cleanup accepts only literal domain names and labels', () => {
  assert.throws(() => H.domainRegex(['invalid name']), TypeError);
  assert.throws(() => H.domainRegex(['example.org'], ['two.labels']), TypeError);
  assert.ok(H.domainRegex(['example.org']).test('.example.org'));
});
