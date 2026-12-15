'use strict';
// Drives the viewer page's script (src/belljar_web/handoff_viewer.html) in a node:vm context against a tiny fake DOM.
// The registry of elements is built from the `id="..."` attributes in the HTML, so a script that asks for an id the page
// does not have fails here. No jsdom, no browser, no network.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const HTML = fs.readFileSync(path.join(__dirname, '..', 'src', 'belljar_web', 'handoff_viewer.html'), 'utf8');
const SCRIPT = /<script nonce="__CSP_NONCE__">([\s\S]*?)<\/script>/.exec(HTML)[1];
const IDS = [...HTML.matchAll(/\sid="([^"]+)"/g)].map(m => m[1]);

class El {
  constructor(id) {
    this.id = id; this.textContent = ''; this.hidden = false; this.disabled = false; this.value = '';
    this.listeners = {}; this.width = 1050; this.height = 793; this.focused = 0; this.drawn = [];
  }
  addEventListener(type, fn) { (this.listeners[type] ||= []).push(fn); }
  getBoundingClientRect() { return { left: 100, top: 50, width: 500, height: 400 }; }
  focus() { this.focused += 1; }
  blur() { this.blurred = (this.blurred || 0) + 1; }
  setPointerCapture() {}
  getContext() { return { drawImage: (...args) => this.drawn.push(args) }; }
  fire(type, props = {}) {
    const event = { type, isTrusted: true, prevented: false, preventDefault() { this.prevented = true; }, currentTarget: this, ...props };
    for (const fn of this.listeners[type] || []) fn(event);
    return event;
  }
}

function makeViewer(bootOverrides = {}, env = {}) {
  const boot = {
    hid: 'h_ABCDEFGHIJKLMNOPQRSTUV', nonce: 'NONCE', reason: 'login', reason_label: 'Sign in', remaining_s: 300,
    can_extend: true, arming_ms: 1500, gate: null,
    decision: { origin: 'https://www.example.com', host: 'www.example.com', unicode: null, unusual: false },
    ...bootOverrides,
  };
  const els = Object.fromEntries(IDS.map(id => [id, new El(id)]));
  els['hv-boot'].textContent = JSON.stringify(boot);
  for (const id of ['banner', 'notice', 'changed', 'gate', 'decision-tag', 'live-tag']) els[id].hidden = true;
  const sockets = [];
  class FakeWebSocket {
    constructor(url) { this.url = url; this.readyState = 0; this.sent = []; this.listeners = {}; sockets.push(this); }
    addEventListener(type, fn) { (this.listeners[type] ||= []).push(fn); }
    send(data) { this.sent.push(JSON.parse(data)); }
    emit(type, event = {}) { for (const fn of this.listeners[type] || []) fn(event); }
    open() { this.readyState = 1; this.emit('open'); }
    say(message) { this.emit('message', { data: JSON.stringify(message) }); }
    frame(blob) { this.emit('message', { data: blob }); }
  }
  let now = 1_000_000;
  const timers = [];
  const decoded = [];
  const context = {
    document: { getElementById: id => els[id] ?? null, cookie: env.cookie ?? 'hvm=1' },
    window: (() => { const w = {}; w.self = w; w.top = env.framed ? {} : w; return w; })(),
    location: { protocol: 'http:', host: '127.0.0.1:5555', pathname: '/h/TOKEN' },
    WebSocket: FakeWebSocket,
    createImageBitmap: async blob => { decoded.push(blob); return { close() {} }; },
    Date: { now: () => now },
    setTimeout: (fn, ms) => { const timer = { fn, at: now + ms }; timers.push(timer); return timer; },
    clearTimeout: timer => { timer.fn = () => {}; },
    setInterval: () => 0,
    JSON, Math, Array, Infinity, String, Number,
  };
  vm.createContext(context);
  vm.runInContext(SCRIPT, context);
  const ws = sockets[0];
  return {
    closeSocket() { ws.readyState = 3; ws.emit('close'); },
    els, ws, sockets, decoded, boot,
    advance(ms) { now += ms; for (const t of timers.splice(0).filter(Boolean)) { if (t.at <= now) t.fn(); else timers.push(t); } },
    sentOf: type => ws.sent.filter(m => m.t === type),
    ready(extra = {}) {
      ws.open(); ws.say({ t: 'ready', hid: boot.hid, state: 'armed', input_enabled: false, remaining_s: 300, can_extend: true,
        gate: boot.gate ? 'pending' : null, arming_ms: 1500, ...extra });
    },
    active(extra = {}) { ws.say({ t: 'state', state: 'active', input_enabled: true, remaining_s: 290, can_extend: true,
      gate: boot.gate ? 'allowed' : null, ...extra }); },
    async frame(n = 1, w = 400, h = 300) { ws.say({ t: 'meta', n, target: 'page', w, h, scale: 1, offset_top: 0 }); ws.frame({ size: 10 });
      await new Promise(r => setImmediate(r)); },
  };
}

test('every id the script asks for exists in the page and the first message is the hello', () => {
  const v = makeViewer();
  assert.equal(v.ws.url, 'ws://127.0.0.1:5555/h/TOKEN/ws');
  v.ws.open();
  assert.deepEqual(v.ws.sent, [{ t: 'hello', nonce: 'NONCE' }]);
  assert.equal(v.els.decision.textContent, 'www.example.com');
  assert.equal(v.els.live.textContent, 'www.example.com');
  assert.equal(v.els.reason.textContent, 'Sign in');
  assert.equal(v.els['decision-tag'].hidden, true);
});

test('the viewer explains the task, privacy boundary and one clear completion path', () => {
  const v = makeViewer();
  assert.equal(v.els['task-summary'].textContent, 'Sign in on www.example.com');
  assert.match(HTML, /Sign in securely/);
  assert.match(HTML, /does not return your live screen, clicks or typing through MCP/);
  assert.match(HTML, /id="done"[^>]*>Done — continue<\/button>/);
  assert.match(HTML, /Privacy and connection details/);
  assert.match(HTML, /class="session-footer"/);
});

test('an unusual host is shown with its Unicode form and the red tag', () => {
  const v = makeViewer({ decision: { origin: 'https://xn--ccounts-0cd.example', host: 'xn--ccounts-0cd.example',
    unicode: '\u0430ccounts.example', unusual: true } });
  assert.equal(v.els.decision.textContent, 'xn--ccounts-0cd.example (\u0430ccounts.example)');
  assert.equal(v.els['decision-tag'].hidden, false);
});

test('controls stay disabled for the arming delay and a script-made click does nothing', () => {
  const v = makeViewer();
  v.ready();
  for (const id of ['done', 'cancel', 'extend']) assert.equal(v.els[id].disabled, true, id);
  v.advance(1499);
  assert.equal(v.els.done.disabled, true);
  v.advance(30);
  for (const id of ['done', 'cancel', 'extend']) assert.equal(v.els[id].disabled, false, id);
  v.els.done.fire('click', { isTrusted: false });
  assert.equal(v.sentOf('done').length, 0);
  v.els.done.fire('click');
  assert.deepEqual(v.sentOf('done'), [{ t: 'done' }]);
  v.els.cancel.fire('click');
  v.els.extend.fire('click');
  assert.deepEqual([v.sentOf('cancel'), v.sentOf('extend')], [[{ t: 'cancel' }], [{ t: 'extend' }]]);
});

test('a click inside the delay is ignored even if the button were enabled', () => {
  const v = makeViewer();
  v.ready();
  v.els.done.disabled = false;
  v.els.done.fire('click');
  assert.equal(v.sentOf('done').length, 0);
});

test('+2 min is disabled when the host says the ceiling is reached', () => {
  const v = makeViewer();
  v.ready({ can_extend: false });
  v.advance(1600);
  assert.equal(v.els.extend.disabled, true);
  assert.equal(v.els.done.disabled, false);
});

test('no input is sent until the host says input is enabled', async () => {
  const v = makeViewer();
  v.ready();
  await v.frame();
  v.els.screen.fire('pointerdown', { button: 0, clientX: 300, clientY: 250, detail: 1, pointerId: 1 });
  v.els.kbd.fire('keydown', { key: 'a' });
  assert.equal(v.sentOf('in').length, 0);
  v.active();
  v.els.kbd.fire('keydown', { key: 'a' });
  assert.equal(v.sentOf('in').length, 1);
});

test('frames are drawn at the meta size and acked; the canvas follows a size change', async () => {
  const v = makeViewer();
  v.ready(); v.active();
  await v.frame(1, 400, 300);
  assert.deepEqual([v.els.screen.width, v.els.screen.height], [400, 300]);
  assert.deepEqual(v.sentOf('ack'), [{ t: 'ack', n: 1 }]);
  assert.equal(v.els.screen.drawn.length, 1);
  await v.frame(2, 480, 559);
  assert.deepEqual([v.els.screen.width, v.els.screen.height], [480, 559]);
  assert.deepEqual(v.sentOf('ack').map(m => m.n), [1, 2]);
  assert.equal(v.els.status.textContent, 'You\u2019re in control. Complete the requested step, then choose \u201cI\u2019m signed in \u2014 continue\u201d.');
});

test('a binary message with no meta before it is ignored', async () => {
  const v = makeViewer();
  v.ready();
  v.ws.frame({ size: 1 });
  await new Promise(r => setImmediate(r));
  assert.equal(v.sentOf('ack').length, 0);
});

test('mouse coordinates are mapped from the canvas box to the frame CSS pixels', async () => {
  const v = makeViewer();
  v.ready(); v.active();
  await v.frame(1, 1000, 800);                              // canvas box is 500x400: factor 2
  const down = v.els.screen.fire('pointerdown', { button: 0, clientX: 100 + 250, clientY: 50 + 100, detail: 2, pointerId: 1 });
  assert.equal(down.prevented, true);
  v.els.screen.fire('pointerup', { button: 0, clientX: 100 + 999, clientY: 50 + 999, detail: 1, pointerId: 1 });   // outside: clamped
  const [pressed, released] = v.sentOf('in').map(m => m.ev);
  assert.deepEqual(pressed, { kind: 'mouse', type: 'pressed', x: 500, y: 200, button: 'left', clicks: 2 });
  assert.deepEqual(released, { kind: 'mouse', type: 'released', x: 999, y: 799, button: 'left', clicks: 1 });
  assert.deepEqual(v.sentOf('in').map(m => m.seq), [1, 2]);
  assert.ok(v.sentOf('in').every(m => m.hid === v.boot.hid));
});

test('a phone tap clicks the remote button without opening a keyboard, even if focus shifts the canvas', async () => {
  const v = makeViewer();
  v.ready(); v.active();
  await v.frame(1, 1000, 800);
  // Hiding a phone keyboard can change the viewport between down and up. Keep the gesture's coordinate mapping.
  v.els.screen.fire('pointerdown', { pointerType: 'touch', button: 0, clientX: 350, clientY: 150, pointerId: 7 });
  v.els.screen.getBoundingClientRect = () => ({ left: 100, top: 120, width: 500, height: 400 });
  v.els.screen.fire('pointerup', { pointerType: 'touch', button: 0, clientX: 350, clientY: 150, pointerId: 7 });
  assert.equal(v.els.kbd.focused, 0, 'tapping the website must never open the soft keyboard');
  assert.deepEqual(v.sentOf('in').map(m => m.ev), [
    { kind: 'mouse', type: 'pressed', x: 500, y: 200, button: 'left', clicks: 1 },
    { kind: 'mouse', type: 'released', x: 500, y: 200, button: 'left', clicks: 1 },
  ]);
});

test('a cancelled phone gesture releases the remote button and ignores a second finger', async () => {
  const v = makeViewer();
  v.ready(); v.active();
  await v.frame();
  const tap = { pointerType: 'touch', button: 0, clientX: 300, clientY: 200, pointerId: 7 };
  v.els.screen.fire('pointerdown', tap);
  v.els.screen.fire('pointerdown', { ...tap, pointerId: 8 });
  v.els.screen.fire('pointercancel', { pointerId: 8 });
  assert.equal(v.sentOf('in').length, 1);
  v.els.screen.fire('pointercancel', { pointerId: 7 });
  v.els.screen.fire('pointerup', tap);
  assert.deepEqual(v.sentOf('in').map(m => m.ev.type), ['pressed', 'released']);
});

test('the phone keyboard opens only from its explicit control after approval and closes when input stops', async () => {
  const v = makeViewer({ gate: { text: 'Approve Google', idp: 'Google' } });
  assert.ok(v.els.keyboard, 'a keyboard control must be available next to the remote website');
  v.ready(); v.advance(1600);
  await v.frame();
  v.els.screen.fire('pointerdown', { pointerType: 'touch', button: 0, clientX: 300, clientY: 200, pointerId: 7 });
  v.els.keyboard.fire('click');
  assert.equal(v.els.kbd.focused, 0);
  assert.equal(v.els.keyboard.disabled, true);
  v.active();
  v.els.keyboard.fire('click', { isTrusted: false });
  assert.equal(v.els.kbd.focused, 0);
  v.els.keyboard.fire('click');
  assert.equal(v.els.kbd.focused, 1);
  v.els.kbd.value = 'private';
  v.ws.say({ t: 'end', outcome: 'done' });
  assert.equal(v.els.keyboard.disabled, true);
  assert.equal(v.els.kbd.value, '');
  assert.ok(v.els.kbd.blurred > 0);
});

test('private login requests no credentials from the agent and clears the form before sending a one-use fill', async () => {
  const v = makeViewer({ private_credentials: true });
  assert.ok(v.els.credentials, 'the private login control is present');
  v.ready(); v.active(); await v.frame();
  v.els.credentials.fire('click', { isTrusted: false });
  assert.deepEqual(v.sentOf('credentials_request'), [{ t: 'credentials_request' }]);
  v.ws.say({ t: 'credentials', status: 'offer', request_id: 'c_test', origin: 'https://accounts.google.com', fields: ['username','password'] });
  assert.equal(v.els['private-login'].hidden, false);
  assert.equal(v.els['credential-origin'].textContent, 'https://accounts.google.com');
  v.els['credential-username'].value = 'synthetic-user';
  v.els['credential-password'].value = 'synthetic-password';
  v.els['private-login'].fire('submit');
  assert.deepEqual(v.sentOf('credentials_fill'), [{t:'credentials_fill', request_id:'c_test',
    values:{username:'synthetic-user', password:'synthetic-password'}}]);
  assert.equal(v.els['credential-password'].value, '');
  assert.equal(v.els['credential-username'].value, '');
  v.els['private-login'].fire('submit');
  assert.equal(v.sentOf('credentials_fill').length, 1);
  v.ws.say({t:'credentials', status:'filled'});
  assert.match(v.els.status.textContent, /Details filled.*website/i);
  assert.equal(v.els['credential-status'].hidden, true, 'show one next-step instruction');
  assert.match(HTML, /autocomplete="username"/);
  assert.match(HTML, /type="password"[^>]*autocomplete="current-password"/);
});

test('the login form appears without searching for a button and does not repeat requests on every frame', async () => {
  const v = makeViewer({reason:'login', private_credentials:true});
  v.ready();
  await v.frame();
  assert.equal(v.sentOf('credentials_request').length, 0, 'input is still locked');
  v.active();
  assert.equal(v.sentOf('credentials_request').length, 1);
  await v.frame(2); await v.frame(3);
  assert.equal(v.sentOf('credentials_request').length, 1);
  v.ws.say({t:'credentials', status:'offer', request_id:'c_x', origin:'https://example.com', fields:['username','password']});
  assert.equal(v.els['private-login'].hidden, false);
  assert.equal(v.sentOf('credentials_fill').length, 0, 'the user must explicitly fill');
});

test('Google sign-in only offers the form after approval and arrival at the Google page', async () => {
  const v = makeViewer({reason:'sso', private_credentials:true, gate:{host:'accounts.google.com', text:'Approve Google'}});
  v.ready(); await v.frame();
  assert.equal(v.sentOf('credentials_request').length, 0);
  v.active({gate:'allowed'});
  assert.equal(v.sentOf('credentials_request').length, 0, 'still on the original website');
  v.ws.say({t:'event', kind:'nav', origin:{host:'accounts.google.com', origin:'https://accounts.google.com'}, changed:true});
  assert.equal(v.sentOf('credentials_request').length, 1);
});

test('private login stays hidden by default and discards values when the page changes or disconnects', async () => {
  const off = makeViewer();
  assert.equal(off.els.credentials.hidden, true);
  off.ws.say({t:'credentials', status:'offer', request_id:'c_x', origin:'https://example.com', fields:['password']});
  assert.equal(off.els['private-login'].hidden, true);
  const v = makeViewer({private_credentials:true});
  v.ready(); v.active(); await v.frame();
  for (const stop of [() => v.ws.say({t:'event', kind:'nav', origin:{host:'example.com'}, changed:true}),
                      () => v.ws.emit('close')]) {
    v.ws.say({t:'credentials', status:'offer', request_id:'c_x', origin:'https://example.com', fields:['password']});
    v.els['credential-password'].value = 'private';
    stop();
    assert.equal(v.els['private-login'].hidden, true);
    assert.equal(v.els['credential-password'].value, '');
  }
});

test('right and middle buttons are never sent and the context menu is suppressed', async () => {
  const v = makeViewer();
  v.ready(); v.active();
  await v.frame();
  v.els.screen.fire('pointerdown', { button: 2, clientX: 300, clientY: 200, detail: 1, pointerId: 1 });
  v.els.screen.fire('pointerdown', { button: 1, clientX: 300, clientY: 200, detail: 1, pointerId: 1 });
  v.els.screen.fire('pointerup', { button: 2, clientX: 300, clientY: 200, detail: 1, pointerId: 1 });
  assert.equal(v.els.screen.fire('contextmenu').prevented, true);
  assert.equal(v.sentOf('in').length, 0);
});

test('a press outside the canvas box sends nothing, and pointer moves are coalesced to about 30 per second', async () => {
  const v = makeViewer();
  v.ready(); v.active();
  await v.frame(1, 500, 400);
  v.els.screen.fire('pointerdown', { button: 0, clientX: 50, clientY: 50, detail: 1, pointerId: 1 });
  assert.equal(v.sentOf('in').length, 0);
  for (let i = 0; i < 60; i += 1) { v.els.screen.fire('pointermove', { clientX: 150, clientY: 100, buttons: 0 }); v.advance(16); }
  const moves = v.sentOf('in').length;
  assert.ok(moves >= 15 && moves <= 30, String(moves));
  v.advance(100);
  v.els.screen.fire('pointermove', { clientX: 150, clientY: 100, buttons: 1 });
  assert.equal(v.sentOf('in').at(-1).ev.button, 'left');
});

test('wheel deltas are scaled by deltaMode and the page does not scroll', async () => {
  const v = makeViewer();
  v.ready(); v.active();
  await v.frame(1, 500, 400);
  const wheel = v.els.screen.fire('wheel', { clientX: 200, clientY: 150, deltaX: 0, deltaY: 3, deltaMode: 1 });
  assert.equal(wheel.prevented, true);
  assert.deepEqual(v.sentOf('in')[0].ev, { kind: 'mouse', type: 'wheel', x: 100, y: 100, button: 'none', dx: 0, dy: 48 });
});

test('printable keys become char events; named keys go down and up; Ctrl, Alt and Meta combinations send nothing', () => {
  const v = makeViewer();
  v.ready(); v.active();
  v.els.kbd.fire('keydown', { key: 'S' });
  v.els.kbd.fire('keydown', { key: '\u05e9' });
  v.els.kbd.fire('keydown', { key: '\u{1f600}' });
  v.els.kbd.fire('keydown', { key: ' ' });
  v.els.kbd.fire('keydown', { key: 'Enter', shiftKey: true });
  v.els.kbd.fire('keyup', { key: 'Enter', shiftKey: true });
  v.els.kbd.fire('keydown', { key: 'Tab' });
  const prevented = v.els.kbd.fire('keydown', { key: 'Backspace' }).prevented;
  for (const mod of ['ctrlKey', 'altKey', 'metaKey']) {
    v.els.kbd.fire('keydown', { key: 'c', [mod]: true });
    v.els.kbd.fire('keydown', { key: 'Enter', [mod]: true });
    v.els.kbd.fire('keyup', { key: 'Enter', [mod]: true });
  }
  v.els.kbd.fire('keydown', { key: 'F12' });
  v.els.kbd.fire('keydown', { key: 'Shift' });
  v.els.kbd.fire('keydown', { key: 'Dead' });
  v.els.kbd.fire('keydown', { key: 'Unidentified', keyCode: 229 });
  assert.equal(prevented, true);
  assert.deepEqual(v.sentOf('in').map(m => m.ev), [
    { kind: 'char', ch: 'S' }, { kind: 'char', ch: '\u05e9' }, { kind: 'char', ch: '\u{1f600}' }, { kind: 'char', ch: ' ' },
    { kind: 'key', key: 'Enter', type: 'down', shift: true }, { kind: 'key', key: 'Enter', type: 'up', shift: true },
    { kind: 'key', key: 'Tab', type: 'down', shift: false }, { kind: 'key', key: 'Backspace', type: 'down', shift: false }]);
});

test('AltGr characters are sent, a plain Ctrl+Alt is not', () => {
  const v = makeViewer();
  v.ready(); v.active();
  v.els.kbd.fire('keydown', { key: '@', ctrlKey: true, altKey: true, getModifierState: m => m === 'AltGraph' });
  v.els.kbd.fire('keydown', { key: '@', ctrlKey: true, altKey: true, getModifierState: () => false });
  assert.deepEqual(v.sentOf('in').map(m => m.ev), [{ kind: 'char', ch: '@' }]);
});

test('a paste becomes one text event with controls stripped and the length capped', () => {
  const v = makeViewer();
  v.ready(); v.active();
  const event = v.els.kbd.fire('paste', { clipboardData: { getData: () => 'p\u00e4ss\nw\u200dord\r\n' } });
  assert.equal(event.prevented, true);
  v.els.kbd.fire('paste', { clipboardData: { getData: () => 'x'.repeat(2000) } });
  v.els.kbd.fire('paste', { clipboardData: { getData: () => '\n\r' } });
  const [first, second] = v.sentOf('in').map(m => m.ev);
  assert.deepEqual(first, { kind: 'text', text: 'p\u00e4sswor' + 'd', paste: true });
  assert.equal(second.text.length, 1024);
  assert.equal(v.sentOf('in').length, 2);
});

test('an IME result is sent at compositionend, and no key events while composing', () => {
  const v = makeViewer();
  v.ready(); v.active();
  v.els.kbd.fire('compositionstart');
  v.els.kbd.fire('keydown', { key: 'a', isComposing: true });
  v.els.kbd.fire('keydown', { key: 'Process', keyCode: 229 });
  v.els.kbd.fire('compositionend', { data: '\u3053\u3093' });
  assert.deepEqual(v.sentOf('in').map(m => m.ev), [{ kind: 'text', text: '\u3053\u3093', paste: false }]);
});

test('events update the live origin, flag a change, show the notices and the password banner', () => {
  const v = makeViewer({ reason: 'captcha' });
  v.ready();
  v.ws.say({ t: 'event', kind: 'nav', origin: { host: 'login.example.org', unicode: null, unusual: false }, changed: true });
  assert.equal(v.els.live.textContent, 'login.example.org');
  assert.equal(v.els.changed.hidden, false);
  assert.equal(v.els.changed.textContent, 'Address changed to login.example.org');
  v.ws.say({ t: 'event', kind: 'nav', origin: { host: 'www.example.com', unicode: null, unusual: false }, changed: false });
  assert.equal(v.els.changed.hidden, true);
  v.ws.say({ t: 'event', kind: 'nav', origin: { host: 'xn--a.example', unicode: '\u0430.example', unusual: true }, changed: true });
  assert.equal(v.els['live-tag'].hidden, false);
  assert.equal(v.els.live.textContent, 'xn--a.example (\u0430.example)');
  v.ws.say({ t: 'event', kind: 'blocked_navigation', host: { host: 'auth.other.example', unicode: null, unusual: false } });
  assert.equal(v.els.notice.textContent, 'Sign-in tried to continue to auth.other.example, which is not part of this session.');
  assert.equal(v.els.banner.hidden, true);
  v.ws.say({ t: 'event', kind: 'credential_visible', banner: 'Verification pages never need your password. This page is asking for one.' });
  assert.equal(v.els.banner.hidden, false);
  assert.match(v.els.banner.textContent, /^Verification pages never need your password/);
});

test('the approval gate: panel shown, Allow and Don\'t allow enabled after the delay, input off until the host says so', () => {
  const gate = { idp: 'Google', host: 'accounts.google.com', text: 'www.example.com wants to use Google sign-in (accounts.google.com).' };
  const v = makeViewer({ reason: 'sso', gate });
  v.ready();
  assert.equal(v.els.gate.hidden, false);
  assert.match(v.els['gate-text'].textContent, /Allow accounts.google.com/);
  assert.equal(v.els['gate-description'].textContent, gate.text);
  assert.match(HTML, /id="allow"[^>]*>Allow and continue<\/button>/);
  assert.equal(v.els.allow.disabled, true);
  v.advance(1600);
  assert.equal(v.els.allow.disabled, false);
  v.els.allow.fire('click', { isTrusted: false });
  assert.equal(v.sentOf('sso').length, 0);
  v.els.allow.fire('click');
  v.els.deny.fire('click');
  assert.deepEqual(v.sentOf('sso'), [{ t: 'sso', allow: true }, { t: 'sso', allow: false }]);
  v.active({ gate: 'allowed' });
  assert.equal(v.els.gate.hidden, true);
  assert.equal(v.els.allow.disabled, true);
});

test('the end message shows the fixed text, turns the controls off and a later close is not an error', () => {
  const v = makeViewer();
  v.ready(); v.advance(1600);
  v.ws.say({ t: 'end', outcome: 'agent_closed' });
  assert.equal(v.els.status.textContent, 'The agent closed the session.');
  assert.equal(v.els.done.disabled, true);
  v.ws.emit('close');
  assert.equal(v.els.status.textContent, 'The agent closed the session.');
  const w = makeViewer();
  w.ready();
  w.ws.say({ t: 'end', outcome: 'something_new' });
  assert.equal(w.els.status.textContent, 'This handoff ended.');
});

test('Done clearly says control returned to the agent', () => {
  const v = makeViewer();
  v.ready(); v.advance(1600);
  v.ws.say({ t: 'end', outcome: 'done' });
  assert.equal(v.els.status.textContent, 'Done \u2014 control returned to the agent. You can close this tab.');
  assert.equal(v.els['flow-title'].textContent, 'You’re all set');
  assert.equal(v.els['website-frame'].hidden, true);
  assert.equal(v.els['session-footer'].hidden, true);
});

test('a dropped connection says how to reconnect and stops input', async () => {
  const v = makeViewer();
  v.ready(); v.active();
  await v.frame();
  v.ws.emit('close');
  assert.match(v.els.status.textContent, /Reload this page within 30 seconds/);
  v.els.kbd.fire('keydown', { key: 'a' });
  assert.equal(v.sentOf('in').length, 0);
});

test('unknown and malformed messages are ignored', () => {
  const v = makeViewer();
  v.ready();
  v.ws.emit('message', { data: '{{{' });
  v.ws.say({ t: 'wat' });
  v.ws.say({ nope: 1 });
  v.ws.say(null);
  assert.equal(v.els.status.textContent, 'Preparing the secure viewer…');
});

test('host-supplied text only ever goes in through textContent (no markup is interpreted)', () => {
  assert.ok(!/innerHTML|insertAdjacentHTML|document\.write|createElement/.test(SCRIPT));
  const v = makeViewer();
  v.ready();
  v.ws.say({ t: 'event', kind: 'nav', origin: { host: '<img src=x onerror=alert(1)>', unicode: null, unusual: false }, changed: true });
  assert.equal(v.els.live.textContent, '<img src=x onerror=alert(1)>');
});


// ---- re-review round: cookies, framing, "someone else has this link", the opens counter ------------------------------------------

test('S2: a browser that did not keep the marker cookie is told so and never opens a socket', () => {
  for (const cookie of ['', 'other=1', 'hvm=0', 'xhvm=1']) {
    const v = makeViewer({}, { cookie });
    assert.equal(v.sockets.length, 0, JSON.stringify(cookie));
    assert.match(v.els.status.textContent, /blocks cookies for the viewer/);
  }
  assert.equal(makeViewer({}, { cookie: 'a=1; hvm=1; b=2' }).sockets.length, 1, 'the marker among other cookies');
});

test('S1: a viewer inside a frame says so and never opens a socket', () => {
  const v = makeViewer({}, { framed: true });
  assert.equal(v.sockets.length, 0);
  assert.match(v.els.status.textContent, /inside a frame/);
});

test('R3: a socket refused before it ever opened says someone else has the link; a later drop says disconnected', () => {
  const refused = makeViewer();
  refused.closeSocket();                                  // the handshake got a 409: the socket never opened
  assert.match(refused.els.status.textContent, /Someone else has this link\. If you did not open it somewhere else, tell the agent to stop/);
  assert.equal(refused.els.opens.hidden, false);
  assert.match(refused.els.opens.textContent, /someone else has this link: if you did not open it elsewhere, tell the agent to stop/i);
  const dropped = makeViewer();
  dropped.ready();
  dropped.closeSocket();
  assert.match(dropped.els.status.textContent, /^Disconnected\. Reload this page within 30 seconds/);
});

test('the opens counter: shown from the boot data and from state messages once it is more than one', () => {
  const quiet = makeViewer({ opens: 1 });
  assert.equal(quiet.els.opens.hidden, true);
  const loud = makeViewer({ opens: 3 });
  assert.equal(loud.els.opens.hidden, false);
  assert.match(loud.els.opens.textContent, /opened 3 times/);
  const live = makeViewer({ opens: 1 });
  live.ready({ opens: 1 });
  assert.equal(live.els.opens.hidden, true);
  live.active({ opens: 2 });
  assert.equal(live.els.opens.hidden, false);
  assert.match(live.els.opens.textContent, /opened 2 times/);
});

test('the request code is shown in the trusted bar and on the private sign-in form, as the host sent it', () => {
  const v = makeViewer({ request_code: 'ABC-DEF' });
  assert.equal(v.els['request-code-value'].textContent, 'ABC-DEF');
  assert.equal(v.els['credential-code-value'].textContent, 'ABC-DEF');
  assert.equal(v.els['request-code'].hidden, false);
  assert.equal(v.els['credential-code'].hidden, false);
  // Nothing the website or the socket sends afterwards can change it.
  v.ready({ request_code: 'ZZZ-ZZZ' });
  v.active({ request_code: 'ZZZ-ZZZ' });
  v.ws.say({ t: 'event', kind: 'nav', origin: null, host: null, banner: null, changed: true, request_code: 'ZZZ-ZZZ' });
  assert.equal(v.els['request-code-value'].textContent, 'ABC-DEF');
});

test('both code lines are outside the website frame and the form line is inside the private form', () => {
  const bar = HTML.slice(HTML.indexOf('<header'), HTML.indexOf('</header>'));
  assert.ok(bar.includes('id="request-code"'));
  assert.ok(bar.indexOf('id="request-code"') < bar.indexOf('<details'), 'visible without opening the details');
  const form = HTML.slice(HTML.indexOf('id="private-login"'), HTML.indexOf('</form>'));
  assert.ok(form.includes('id="credential-code"'));
});

test('malformed login field lists leave the form closed', async () => {
  const v = makeViewer({ private_credentials: true });
  v.ready(); v.active(); await v.frame();
  for (const fields of [[], ['username', 'other'], ['password', 'password'], null]) {
    v.ws.say({t: 'credentials', status: 'offer', request_id: 'c_test', fields});
    assert.equal(v.els['private-login'].hidden, true);
  }
});

test('invalid arming delays never enable the controls', () => {
  for (const arming_ms of [-1, 0.25, null, 60001]) {
    const v = makeViewer();
    v.ready({arming_ms}); v.advance(70000);
    assert.equal(v.els.done.disabled, true);
  }
});
