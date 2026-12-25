// Node-side logic of snapshot v2 with fake frames (no browser). The in-page walker is covered by
// tests/test_snapshot_delta.py against real Chromium (BELLJAR_TEST_DOCKER=1).
const test = require('node:test');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const path = require('node:path');
const sandbox = file => path.join(__dirname, '../sandbox', file);
const v2 = require(sandbox('snapshot_v2.cjs'));
const {snapshotPage} = require(sandbox('snapshot.cjs'));
const {withVisibility, createVisibility} = require(sandbox('visibility.cjs'));

// A frame whose evaluate() answers collect calls from a script and lookup calls from a registry.
function fakeFrame({url = 'https://www.example.com/page', pages}) {
  const frame = {
    current: 0, detached: false, alive: new Set(), probe: null,
    url: () => url, isDetached: () => frame.detached,
    async evaluate(fn, arg) {
      const page = pages[frame.current];
      if (fn.name === 'collectSnapshotV2') {
        page.nodes.forEach(n => frame.alive.add(`${page.token}:${n.lid}`));
        return {url, title: page.title || 'T', omitted: 0, walkLimited: false, ...page};
      }
      throw new Error('unexpected evaluate ' + fn.name);
    },
    async evaluateHandle(fn, arg) {
      const found = frame.alive.has(`${arg.token}:${arg.lid}`) && pages[frame.current].token === arg.token;
      return {asElement: () => found ? {
        evaluate: async (probeFn, probeArg) => frame.probe(arg, probeArg),
        dispose: async () => {}} : null, dispose: async () => {}};
    },
  };
  return frame;
}
const fakePage = frame => ({mainFrame: () => frame, url: () => frame.url()});
const button = (lid, name, extra = {}) => ({lid, kind: 'e', depth: 0, tag: 'button', role: 'button', name, form: null,
  name_matches_payment: false, name_matches_otp: false, sensitive_prefilter: false, submit: false, clickable: false,
  box: [0, 0, 100, 40], ...extra});
const text = (lid, value) => ({lid, kind: 't', depth: 0, tag: 'p', text: value});
const liveNode = node => ({node, visible: true});

test('refs are stable inside a document and never reissued after navigation', async () => {
  const frame = fakeFrame({pages: [
    {token: 'doc-a', nodes: [text(1, 'Hello'), button(2, 'Alpha')]},
    {token: 'doc-a', nodes: [text(1, 'Hello'), button(2, 'Alpha'), button(3, 'Beta')]},
    {token: 'doc-b', nodes: [text(1, 'Hello'), button(2, 'Alpha')]},
  ]});
  const page = fakePage(frame);
  const first = await v2.collectSnapshot(page);
  frame.current = 1;
  const second = await v2.collectSnapshot(page);
  assert.deepEqual(first.nodes.map(n => n.id), ['t1', 'e2']);
  assert.deepEqual(second.nodes.map(n => n.id), ['t1', 'e2', 'e3']);
  assert.equal(first.document_id, second.document_id);
  frame.current = 2;
  const third = await v2.collectSnapshot(page);
  assert.notEqual(third.document_id, second.document_id);
  assert.ok(third.nodes.every(n => Number(n.id.slice(1)) > 3), JSON.stringify(third.nodes.map(n => n.id)));
  const stale = await v2.resolveRef(page, 'e2'); // the first document's Alpha
  assert.deepEqual(stale, {ok: false, error_kind: 'stale_ref'});
});

test('resolveRef failure kinds without a browser', async () => {
  const frame = fakeFrame({pages: [{token: 'doc-a', nodes: [button(2, 'Alpha'), text(3, 'x')]}]});
  const page = fakePage(frame);
  await v2.collectSnapshot(page);
  for (const bad of ['e99', 'e0', 'x1', '', 'e', 'e2; drop', 't3', null, undefined, 5])
    assert.equal((await v2.resolveRef(page, bad)).error_kind, 'unknown_ref', String(bad));
  frame.alive.clear(); // the element vanished from the DOM
  assert.equal((await v2.resolveRef(page, 'e1')).error_kind, 'stale_ref');
});

test('fingerprint mismatch is ref_changed and reports field names only', async () => {
  const frame = fakeFrame({pages: [{token: 'doc-a', nodes: [button(2, 'Continue', {form: 4, form_action: '/search'})]}]});
  const page = fakePage(frame);
  const snapshot = await v2.collectSnapshot(page);
  const ref = snapshot.nodes[0].id;
  frame.probe = () => liveNode(button(2, 'Continue', {form: 4, form_action: '/search'}));
  assert.equal((await v2.resolveRef(page, ref)).ok, true);
  frame.probe = () => liveNode(button(2, 'Pay now SECRET', {form: 4, form_action: '/pay'}));
  const changed = await v2.resolveRef(page, ref);
  assert.deepEqual(changed, {ok: false, error_kind: 'ref_changed', changed: ['name', 'form_action']});
  assert.ok(!JSON.stringify(changed).includes('SECRET'));
});

test('box rule: only strict or submit controls care about moves, threshold is half the size', async () => {
  const frame = fakeFrame({pages: [{token: 'doc-a', nodes: [
    button(1, 'Plain'), button(2, 'Send', {submit: true})]}]});
  const page = fakePage(frame);
  await v2.collectSnapshot(page);
  const moved = (node, dx, dy) => () => liveNode({...node, box: [node.box[0] + dx, node.box[1] + dy, 100, 40]});
  frame.probe = moved(button(1, 'Plain'), 0, 500);
  assert.equal((await v2.resolveRef(page, 'e1')).ok, true);
  assert.deepEqual((await v2.resolveRef(page, 'e1', {strict: true})).changed, ['box']);
  frame.probe = moved(button(2, 'Send', {submit: true}), 0, 19);
  assert.equal((await v2.resolveRef(page, 'e2')).ok, true);
  frame.probe = moved(button(2, 'Send', {submit: true}), 0, 21);
  assert.deepEqual((await v2.resolveRef(page, 'e2')).changed, ['box']);
  frame.probe = moved(button(2, 'Send', {submit: true}), 51, 0);
  assert.deepEqual((await v2.resolveRef(page, 'e2')).changed, ['box']);
});

test('expect from the host is compared with the live element, including document and url', async () => {
  const frame = fakeFrame({pages: [{token: 'doc-a', nodes: [button(1, 'Go')]}]});
  const page = fakePage(frame);
  const snapshot = await v2.collectSnapshot(page);
  frame.probe = () => liveNode(button(1, 'Go'));
  assert.equal((await v2.resolveRef(page, 'e1', {expect: {role: 'button', name: 'Go', url: frame.url() + '#x'}})).ok, true);
  assert.deepEqual((await v2.resolveRef(page, 'e1', {expect: {role: 'link'}})).changed, ['role']);
  assert.deepEqual((await v2.resolveRef(page, 'e1', {expect: {url: 'https://www.example.com/other'}})).changed, ['url']);
  assert.equal((await v2.resolveRef(page, 'e1', {expect: {document_id: snapshot.document_id + 1}})).error_kind, 'stale_ref');
});

test('redaction scrubs every string of the snapshot, short secrets too (review H3: minimum length 1)', async () => {
  const frame = fakeFrame({url: 'https://www.example.com/u/hunter2-long', pages: [{token: 'd', title: 'hunter2-long page',
    nodes: [text(1, 'Hi hunter2-long!'), button(2, 'hunter2-long', {value: 'hunter2-long', href: 'https://x.test/hunter2-long',
      icons: [{name: 'hunter2-long', hint: []}]}), text(3, 'abc stays')]}]});
  const secrets = new Set(['hunter2-long', 'abc']);
  const snapshot = await v2.collectSnapshot(fakePage(frame), {redact: v2.makeRedactor(() => secrets)});
  assert.ok(!JSON.stringify(snapshot).includes('hunter2-long'));
  assert.equal(snapshot.nodes[0].text, 'Hi [redacted]!');
  assert.equal(snapshot.nodes[2].text, '[redacted] stays');
  assert.equal(snapshot.title, '[redacted] page');
  assert.equal(snapshot.url, 'https://www.example.com/u/[redacted]');
});

test('redactor handles overlapping secrets longest first and non-strings', () => {
  const redact = v2.makeRedactor(() => [Buffer.from('pass'), 'password123']);
  assert.equal(redact('my password123 and pass'), 'my [redacted] and [redacted]');
  assert.equal(redact(5), 5);
  assert.equal(redact(''), '');
});

test('node and byte caps drop nodes from the end and report omitted', async () => {
  const many = Array.from({length: 40}, (_, i) => text(i + 1, 'x'.repeat(100)));
  const frame = fakeFrame({pages: [{token: 'd', nodes: many, omitted: 5}]});
  const snapshot = await v2.collectSnapshot(fakePage(frame), {maxBytes: 2500});
  assert.ok(Buffer.byteLength(JSON.stringify(snapshot)) <= 2500);
  assert.equal(snapshot.limited_by, 'bytes');
  assert.equal(snapshot.truncated, true);
  assert.equal(snapshot.nodes.length + snapshot.omitted, 45);
  assert.deepEqual(snapshot.nodes.map(n => n.id), snapshot.nodes.map((_, i) => `t${i + 1}`));
});

test('walker source is self-contained and composes into one evaluable function', () => {
  for (const fn of [snapshotPage, v2.inPage.compose(v2.inPage.pageCollect, 'x')]) {
    assert.equal(typeof fn, 'function');
    const source = fn.toString();
    assert.ok(!/\brequire\s*\(/.test(source) && !/\bmodule\.exports\b/.test(source));
    new vm.Script('(' + source + ')'); // parses as an expression, the way Playwright evaluates it
  }
  assert.equal(snapshotPage.name, 'snapshotPage');
  assert.equal(withVisibility(function (V) {return V;}).name, 'pageFunction');
});

test('visibility helper only touches page globals (runs against a stub document)', () => {
  const context = vm.createContext({
    Node: {prototype: {get parentElement() {return null;}}}, Element: {prototype: {closest() {return {};}, getBoundingClientRect() {return {width: 10, height: 10, left: 0, top: 0, right: 10, bottom: 10};}}},
    getComputedStyle: () => ({opacity: '1', display: 'block', backgroundColor: 'rgba(0, 0, 0, 0)', backgroundImage: 'none',
      textDecorationLine: 'none', clip: 'auto', clipPath: 'none', overflowX: 'visible', overflowY: 'visible',
      color: 'rgb(0, 0, 0)', webkitTextFillColor: 'rgb(0, 0, 0)', textShadow: 'none', webkitTextStrokeWidth: '0px',
      backgroundClip: 'border-box', webkitBackgroundClip: 'border-box', visibility: 'visible', fontSize: '16px'}),
    document: {createRange: () => ({selectNodeContents() {}, getBoundingClientRect: () => ({width: 5, height: 5, left: 0, top: 0, right: 5, bottom: 5})})},
    scrollX: 0, scrollY: 0,
  });
  const V = vm.runInContext('(' + createVisibility.toString() + ')()', context);
  const assessed = V.assess({});
  assert.equal(assessed.removed, false);
  assert.equal(assessed.textHidden({}), false);
});

test('sameSiteFor matches the site and its subdomains only', () => {
  const same = v2.sameSiteFor('ba.co.uk');
  assert.equal(same('ba.co.uk'), true);
  assert.equal(same('www.ba.co.uk'), true);
  assert.equal(same('evilba.co.uk'), false);
  assert.equal(same('ba.co.uk.evil.test'), false);
  assert.equal(same('co.uk'), false);
});

test('H3: redaction covers doubled spaces, case, percent- and form-encoding, and a 300-char secret', () => {
  const secret = 'Hunter  2!secret';  // two spaces
  const redact = v2.makeRedactor(() => [secret]);
  for (const echo of ['Hunter  2!secret', 'hunter 2!secret', 'HUNTER\t2!SECRET', 'Hunter+2%21secret',
    'hunter%202%21SECRET', 'Hunter%20%202%21secret', 'Hunter++2%21secret', encodeURIComponent(secret)]) {
    assert.equal(redact('x=' + echo + '&y=1'), 'x=[redacted]&y=1', echo);
  }
  const long = 'k'.repeat(150) + ' ' + 'Z'.repeat(149);  // 300 chars
  assert.equal(long.length, 300);
  assert.equal(v2.makeRedactor(() => [long])('echo:' + long.toLowerCase()), 'echo:[redacted]');
  assert.equal(v2.makeRedactor(() => ['a'])('banana'), 'b[redacted]n[redacted]n[redacted]', 'minimum length is 1');
  assert.equal(v2.makeRedactor(() => [])('nothing to hide'), 'nothing to hide');
  assert.equal(v2.makeRedactor(() => ['x.y*z'])('x.y*z and xAyBz'), '[redacted] and xAyBz', 'regex characters are literal');
  for (const pattern of v2.secretPatterns([secret])) assert.ok(pattern.flags.includes('i') && pattern.flags.includes('g'));
});

test('H3: a GET login form URL carrying the password is scrubbed from the snapshot URL and title', async () => {
  const secrets = new Set(['alice-test', 'Hunter 2!secret']);
  const frame = fakeFrame({url: 'https://www.example.com/r?username=alice-test&password=Hunter+2%21secret',
    pages: [{token: 'g', title: 'Hello ALICE-TEST', nodes: [text(1, 'ok')]}]});
  const snapshot = await v2.collectSnapshot(fakePage(frame), {secrets: () => secrets});
  const dump = JSON.stringify(snapshot);
  for (const leak of ['alice-test', 'Hunter', '2%21secret', 'ALICE-TEST']) assert.ok(!dump.includes(leak), leak);
  assert.equal(snapshot.url, 'https://www.example.com/r?username=[redacted]&password=[redacted]');
});

test('B4: matching is done on the text as the host will see it (soft hyphen, ZWSP, control for space, fullwidth)', () => {
  const secret = 'Hunter 2!secret';
  const redact = v2.makeRedactor(() => [secret]);
  const shy = [...'Hunter 2!secret'].join('\u00ad');
  const zwsp = [...'Hunter 2!secret'].join('\u200b');
  const joiners = [...'Hunter 2!secret'].join('\u2060');
  const control = 'Hunter\u00012!secret';
  const fullwidth = [...'Hunter 2!secret'].map(c => c === ' ' ? '\u3000' : String.fromCharCode(c.charCodeAt(0) + 0xFEE0)).join('');
  const nbsp = 'Hunter 2!secret';
  for (const echo of [shy, zwsp, joiners, control, fullwidth, nbsp, 'HUNTER\u200b 2!SECRET', 'Hunter%202%21secret'])
    assert.equal(redact('echo: ' + echo + ' end'), 'echo: [redacted] end', JSON.stringify(echo));
  assert.equal(v2.normalizeText('a\u00adb\u200bc\u0001d'), 'abc d');
  assert.equal(redact('nothing here'), 'nothing here');
});

test('S3: redactSnapshotText touches page-text fields only, and keeps a URL\'s scheme and host', () => {
  const redact = v2.makeRedactor(() => ['e', '1', 'example']);
  const snapshot = {title: 'Welcome e', url: 'https://www.example.com/p1/e?x=1', document_id: 1, truncated: false, omitted: 0,
    frames: [{index: 0, origin: 'https://www.example.com', same_site: true, document_id: 1}], limited_by: null,
    nodes: [{id: 'e41', tag: 'a', role: 'link', input_type: 'text', autocomplete: 'email', form: 1, name: 'see example', href: 'https://www.example.com/p1',
      state: {disabled: true}, box: [1, 1, 1, 1], icons: [{name: 'icon-e', hint: ['e']}], depth: 1, frame: 0}]};
  v2.redactSnapshotText(snapshot, redact);
  const node = snapshot.nodes[0];
  assert.deepEqual([node.id, node.tag, node.role, node.input_type, node.autocomplete, node.form], ['e41', 'a', 'link', 'text', 'email', 1]);
  assert.equal(node.name, 's[redacted][redacted] [redacted]');
  assert.equal(node.href, 'https://www.example.com/p[redacted]');
  assert.equal(snapshot.url, 'https://www.example.com/p[redacted]/[redacted]?x=[redacted]');
  assert.equal(snapshot.frames[0].origin, 'https://www.example.com');
  assert.deepEqual(node.icons[0].hint, ['e'], 'hints are a sanitized vocabulary, not page text');
  assert.doesNotThrow(() => new URL(snapshot.url));
});

test('S3: collectSnapshot scrubs page text only: a one-letter secret leaves ids, tags and roles alone', async () => {
  const frame = fakeFrame({url: 'https://www.example.com/p1', pages: [{token: 's', title: 'e', nodes: [text(1, 'see'), button(2, 'select')]}]});
  const snapshot = await v2.collectSnapshot(fakePage(frame), {secrets: () => new Set(['e'])});
  for (const node of snapshot.nodes) {
    assert.match(node.id, /^[et]\d+$/, 'ids are protocol fields');
    if (node.id[0] === 'e') assert.equal(node.tag, 'button');
  }
  assert.ok(snapshot.nodes.some(n => /\[redacted\]/.test(n.text || n.name || '')), 'text was scrubbed');
  assert.equal(snapshot.url, 'https://www.example.com/p1');
});

test('S3: scrubbing is idempotent (a second pass over scrubbed text leaves the marker alone, even for secret `e`)', () => {
  for (const secrets of [['e'], ['e', 'example'], ['redacted'], ['d'], ['[']]) {
    const redact = v2.makeRedactor(() => secrets);
    const once = redact('see example redacted [d]');
    assert.equal(redact(once), once, JSON.stringify(secrets));
    assert.ok(!/\[r\[/.test(once), once);
  }
  const url = v2.redactUrl(v2.makeRedactor(() => ['e']), 'https://www.example.com/fx/getlogin?u=e');
  assert.equal(v2.redactUrl(v2.makeRedactor(() => ['e']), url), url);
});

// ---- the in-page shadow scan and the field gate, against a tiny fake DOM (no browser): these run in the DEFAULT test run -----------------------

function fakeDom() {
  class FNode {
    constructor() { this._children = []; this._parent = null; }
    get childNodes() { return this._children; }
    get parentElement() { return this._parent instanceof FElement ? this._parent : null; }
    get isConnected() { return true; }
    contains(other) { for (let n = other; n; n = n._parent) if (n === this) return true; return false; }
  }
  class FText extends FNode { constructor(data) { super(); this.nodeType = 3; this.data = data; } get textContent() { return this.data; } }
  class FElement extends FNode {
    constructor(tag, attrs = {}, text = '') { super(); this._tag = tag; this._attrs = attrs; this._text = text; this._shadow = null; this.value = attrs.value ?? ''; this.type = attrs.type || ''; this.form = null; this.slotted = []; }
    get localName() { return this._tag; }
    get shadowRoot() { return this._shadow; }
    get textContent() { return this._text + this._children.map(c => c.textContent).join(''); }
    get isContentEditable() { return false; }
    getAttribute(name) { return Object.hasOwn(this._attrs, name) ? String(this._attrs[name]) : null; }
    hasAttribute(name) { return Object.hasOwn(this._attrs, name); }
    matches() { return false; }
    closest(sel) { for (let n = this; n instanceof FElement; n = n.parentElement) if (n._tag === sel) return n; return null; }
    querySelectorAll(sel) { return descendants(this).filter(e => sel === '*' || e._tag === sel); }
    assignedNodes() { return this.slotted; }
    getBoundingClientRect() { return {left: 0, top: 0, width: 10, height: 10}; }
    getClientRects() { return [1]; }
    getRootNode() { let n = this; while (n._parent) n = n._parent; return n; }
  }
  class FFragment extends FNode {
    get textContent() { return this._children.map(c => c.textContent).join(''); }
    getElementById(id) { return descendants(this).find(e => e._attrs.id === id) ?? null; }
    querySelectorAll(sel) { return descendants(this).filter(e => sel === '*' || e._tag === sel || (sel.startsWith('label[for="') && e._tag === 'label' && e._attrs.for === sel.slice(11, -2))); } }
  class FLabel extends FElement { get control() { return this._control ?? null; } }
  class FForm extends FElement { get elements() { return this._elements ?? []; } }
  class FDocument extends FFragment { get URL() { return 'https://shop.example/'; } get baseURI() { return 'https://shop.example/'; } }
  const descendants = node => node._children.flatMap(c => (c instanceof FElement ? [c, ...descendants(c)] : []));
  const add = (parent, child) => { child._parent = parent; parent._children.push(child); return child; };
  const el = (tag, attrs, ...kids) => { const e = new FElement(tag, attrs); kids.forEach(k => add(e, k)); return e; };
  const root = host => { const f = new FFragment(); f._parent = host; host._shadow = f; return f; };
  const document = new FDocument();
  document.title = 't';
  const context = vm.createContext({crypto: require('node:crypto').webcrypto, Node: FNode, Element: FElement, DocumentFragment: FFragment, Document: FDocument, HTMLLabelElement: FLabel, HTMLFormElement: FForm, URL,
    document, getComputedStyle: () => ({}), scrollX: 0, scrollY: 0, console});
  const V = {assess: el => ({rect: {left: 0, top: 0, width: 10, height: 10}, removed: !!el._hidden, struck: false, style: {visibility: 'visible'}, textHidden: () => false})};
  const D = vm.runInContext(`(${v2.inPage.createDescriber.toString()})`, context)(V);
  return {D, V, context, document, el, add, root, FElement, FLabel, FForm, FText};
}

test('scanShadow: a card field in an open shadow root (attribute, wrapping label, slotted label, nested root) makes payment_field true', () => {
  const cases = {
    'aria-label': dom => dom.el('input', {type: 'text', 'aria-label': 'Card number'}),
    'cc autocomplete': dom => dom.el('input', {type: 'tel', autocomplete: 'cc-number'}),
    'camelCase id': dom => dom.el('input', {type: 'text', id: 'creditCardNumber'}),
    'placeholder digits': dom => dom.el('input', {type: 'tel', placeholder: '1234 1234 1234 1234'}),
    'wrapping label': dom => dom.el('label', {}, Object.assign(new dom.FElement('span', {}, 'Expiry date '), {}), dom.el('input', {type: 'text', name: 'x'})),
    'contenteditable plaintext-only': dom => dom.el('div', {contenteditable: 'plaintext-only', 'aria-label': 'Credit card number'}),
    'select': dom => dom.el('select', {name: 'expiry_month'}),
  };
  for (const [name, build] of Object.entries(cases)) {
    const dom = fakeDom();
    const host = dom.add(dom.document, dom.el('div', {}));
    dom.add(dom.root(host), build(dom));
    const out = dom.D.scanShadow();
    assert.equal(out.payment_field, true, name);
    assert.equal(out.roots, 1, name);
  }
  const nested = fakeDom();
  const outer = nested.add(nested.document, nested.el('div', {}));
  const mid = nested.add(nested.root(outer), nested.el('div', {}));
  nested.add(nested.root(mid), nested.el('input', {type: 'text', 'aria-label': 'CVV'}));
  assert.deepEqual(JSON.parse(JSON.stringify(nested.D.scanShadow())), {roots: 2, controls: 1, payment_field: true});
  const slotted = fakeDom();
  const sh = slotted.add(slotted.document, slotted.el('div', {}));
  const lbl = slotted.el('label', {}, slotted.el('slot', {}), slotted.el('input', {type: 'text', name: 'x'}));
  lbl._children[0].slotted = [new slotted.FElement('span', {}, 'Card number')];
  slotted.add(slotted.root(sh), lbl);
  assert.equal(slotted.D.scanShadow().payment_field, true, 'a label supplied through a slot from the light DOM');
});

test('scanShadow: ordinary shadow widgets are counted, never flagged; 300 small roots before a card field do not hide it (no root cap)', () => {
  const plain = fakeDom();
  const host = plain.add(plain.document, plain.el('div', {}));
  const root = plain.root(host);
  plain.add(root, plain.el('label', {}, plain.el('input', {type: 'text', name: 'nick', 'aria-label': 'Nickname'})));
  plain.add(root, plain.el('button', {}));
  plain.add(root, plain.el('input', {type: 'text', placeholder: 'DD/MM/YYYY'}));
  assert.deepEqual(JSON.parse(JSON.stringify(plain.D.scanShadow())), {roots: 1, controls: 3, payment_field: false});
  assert.deepEqual(JSON.parse(JSON.stringify(fakeDom().D.scanShadow())), {roots: 0, controls: 0, payment_field: false});
  const many = fakeDom();
  for (let i = 0; i < 300; i++) many.add(many.root(many.add(many.document, many.el('div', {}))), many.el('span', {}));
  many.add(many.root(many.add(many.document, many.el('div', {}))), many.el('input', {type: 'text', 'aria-label': 'Card number'}));
  const out = many.D.scanShadow();
  assert.equal(out.roots, 301);
  assert.equal(out.payment_field, true, 'a card field after 300 roots still counts');
});

test('describe(): name_matches_payment is a FIELD fact (the gate), computed by the real code path: prose on links and buttons never counts', () => {
  const dom = fakeDom();
  const make = (tag, attrs, text = '') => new dom.FElement(tag, attrs, text);
  const flag = node => dom.D.describe(node, {depth: 0}).name_matches_payment;
  // not fields: the shop-homepage shape and every other place card words can appear as prose
  assert.equal(flag(make('a', {href: '/promo'}, 'מבצע חם, בתוקף עד 1.12.31')), false);
  assert.equal(flag(make('a', {href: '/promo'}, 'Offer valid until 1.12.31, credit available')), false);
  assert.equal(flag(make('button', {}, 'Credit card number and CVV')), false);
  assert.equal(flag(make('a', {href: '/gift'}, 'כרטיס מתנה / תו דיגיטלי')), false);
  assert.equal(flag(make('button', {}, 'עגלת קניות')), false);
  // fields: attribute, id, camelCase, placeholder, select, editable with a non-textbox role
  assert.equal(flag(make('input', {type: 'text', 'aria-label': 'Expiry'})), true);
  assert.equal(flag(make('input', {type: 'text', name: 'iban', value: 'IL62'})), true);
  assert.equal(flag(make('input', {type: 'text', id: 'creditCardNumber'})), true);
  assert.equal(flag(make('input', {type: 'tel', placeholder: '1234 1234 1234 1234'})), true);
  assert.equal(flag(make('select', {name: 'expiry_month'})), true);
  assert.equal(flag(make('input', {type: 'text', name: 'cc_part3'})), true);
  assert.equal(flag(make('div', {contenteditable: 'true', role: 'group', 'aria-label': 'Credit card number'})), true);
  assert.equal(flag(make('input', {type: 'text', 'aria-label': 'חיפוש מוצרים'})), false);
  assert.equal(flag(make('input', {type: 'text', placeholder: 'DD/MM/YYYY'})), false, 'a date is not an expiry date');
  // the contenteditable FACT: emitted for any editable element, including an editable control (the host then judges it as a control)
  const buy = dom.D.describe(make('div', {role: 'button', contenteditable: 'true'}, 'Buy now'), {depth: 0});
  assert.equal(buy.contenteditable, true);
  assert.equal(buy.name_matches_payment, false);
  assert.equal(dom.D.describe(make('div', {role: 'textbox', contenteditable: 'plaintext-only'}), {depth: 0}).contenteditable, true);
  assert.equal('contenteditable' in dom.D.describe(make('div', {role: 'textbox', contenteditable: 'false'}), {depth: 0}), false);
});

test('describe(): a Luhn-valid card number in a field nobody recognised is withheld (only `filled`); an ordinary value is not', () => {
  const dom = fakeDom();
  const secret = dom.D.describe(new dom.FElement('input', {type: 'text', name: 'reference', value: '4242 4242 4242 4242'}), {depth: 0});
  assert.equal(secret.value, undefined);
  assert.equal(secret.filled, true);
  const note = dom.D.describe(new dom.FElement('input', {type: 'text', name: 'reference', value: 'order 12345'}), {depth: 0});
  assert.equal(note.value, 'order 12345');
  const near = dom.D.describe(new dom.FElement('input', {type: 'text', name: 'reference', value: '4242 4242 4242 4241'}), {depth: 0});
  assert.equal(near.value, '4242 4242 4242 4241', 'a long number that fails Luhn is just a number');
});

test('W4: a scan that hits its bound fails CLOSED; aria-labelledby inside a shadow root is read', () => {
  const dom = fakeDom();
  for (let i = 0; i < 50; i++) dom.add(dom.document, dom.el('div', {}));            // light-DOM elements, no shadow root anywhere
  assert.equal(dom.D.scanShadow(1000).payment_field, false, 'under the bound: nothing found, nothing claimed');
  const out = dom.D.scanShadow(20);
  assert.equal(out.payment_field, true, 'the scan stopped before it saw everything: a payment field could be in the unseen part');
  const labelled = fakeDom();
  const host = labelled.add(labelled.document, labelled.el('div', {}));
  const root = labelled.root(host);
  labelled.add(root, labelled.el('span', {id: 'lbl'}));
  root._children[0]._text = 'Card number';
  labelled.add(root, labelled.el('input', {type: 'text', 'aria-labelledby': 'lbl'}));
  assert.equal(labelled.D.scanShadow().payment_field, true, 'sh_labelledby');
  const other = fakeDom();
  const h2 = other.add(other.document, other.el('div', {}));
  const r2 = other.root(h2);
  other.add(r2, other.el('span', {id: 'lbl'}));
  r2._children[0]._text = 'Nickname';
  other.add(r2, other.el('input', {type: 'text', 'aria-labelledby': 'lbl'}));
  assert.equal(other.D.scanShadow().payment_field, false);
});

test('C2: describe() resolves a link and says whether it leaves the document (hash, same_document, script, navigation)', () => {
  const dom = fakeDom();                                   // the fake document is https://shop.example/
  const nav = href => dom.D.describe(new dom.FElement('a', {href}, 'Buy now'), {depth: 0}).href_nav;
  for (const href of ['#', '', '#x', '#buy', ' #x ']) assert.equal(nav(href), 'hash', JSON.stringify(href));
  for (const href of ['?', './', '/', 'https://shop.example/', 'https://shop.example/#top', '/?']) assert.equal(nav(href), 'same_document', href);
  assert.equal(nav('javascript:void(0)'), 'script');
  for (const href of ['/cat/10001', 'https://shop.example/checkout', 'https://other.example/', '/?q=1']) assert.equal(nav(href), 'navigation', href);
});

test('W2: describe() hands the host the control of a <label> (or says it could not find it)', () => {
  const dom = fakeDom();
  const submit = new dom.FElement('button', {type: 'submit', 'aria-label': 'Place order'});
  submit.type = 'submit';
  const label = new dom.FLabel('label', {for: 'hidden'}, 'Continue');
  label._control = submit;
  const withControl = dom.D.describe(label, {depth: 0});
  assert.equal(withControl.label_control.tag, 'button');
  assert.equal(withControl.label_control.submit, false, 'submit needs a form in this fake; the name is what matters here');
  assert.equal(withControl.label_control.name, 'Place order');
  const lost = dom.D.describe(new dom.FLabel('label', {for: 'missing'}, 'Continue'), {depth: 0});
  assert.equal(lost.label_unresolved, true);
  assert.equal(lost.label_control, undefined);
  const free = dom.D.describe(new dom.FLabel('label', {}, 'Your email'), {depth: 0});
  assert.equal(free.label_unresolved, undefined);
});

test('a long consent label keeps every control string within what the host accepts', () => {
  const dom = fakeDom();
  const box = new dom.FElement('button', {'aria-label': 'I agree to the terms. '.repeat(30)});
  const label = new dom.FLabel('label', {for: 'consent'}, 'I agree');
  label._control = box;
  const control = dom.D.describe(label, {depth: 0}).label_control;
  assert.equal(control.name.length, 300);
  for (const value of Object.values(control)) if (typeof value === 'string') assert.ok(value.length <= 300, value);
});


test('round 4: describe() reports what an element SAYS besides its name (visible text, title, shadow-root text) and the words of a read-only / non-editable field', () => {
  const dom = fakeDom();
  const withText = (tag, attrs, text) => { const e = new dom.FElement(tag, attrs); dom.add(e, new dom.FText(text)); return e; };
  const d = el => dom.D.describe(el, {depth: 0});
  // aria-label says Continue, the text says Place order: both are reported
  const mismatch = d(withText('button', {'aria-label': 'Continue'}, 'Place order'));
  assert.equal(mismatch.name, 'Continue');
  assert.equal(mismatch.own_text, 'Place order');
  // the same words: nothing extra is emitted
  assert.equal('own_text' in d(withText('button', {}, 'Search')), false);
  // title joins the union; a text input never gets own_text
  assert.match(d(withText('button', {title: 'Pay now'}, 'Go')).own_text, /Pay now/);
  assert.equal('own_text' in d(new dom.FElement('input', {type: 'text', 'aria-label': 'Buy now'})), false);
  // text that lives in an OPEN shadow root of an unlabelled role=button div
  const host = new dom.FElement('div', {role: 'button'});
  const root = dom.root(host);
  root._children.push(Object.assign(new dom.FElement('b', {}, 'Buy now'), {_parent: root}));
  assert.match(d(host).own_text, /Buy now/);
  // field_text: a read-only input's value, a non-editable div role=textbox|searchbox|combobox|spinbutton's text; never an editable one, never a card number
  assert.equal(d(new dom.FElement('input', {type: 'text', readonly: '', value: 'Buy now'})).field_text, 'Buy now');
  for (const role of ['textbox', 'searchbox', 'combobox', 'spinbutton']) assert.equal(d(withText('div', {role}, 'Buy now')).field_text, 'Buy now', role);
  assert.equal('field_text' in d(withText('div', {role: 'textbox', contenteditable: 'true'}, 'Buy now')), false);
  assert.equal('field_text' in d(new dom.FElement('input', {type: 'text', value: 'Buy now'})), false, 'an ordinary input\'s value is what the user typed');
  assert.equal('field_text' in d(new dom.FElement('input', {type: 'text', readonly: '', value: '4242 4242 4242 4242'})), false);
  assert.equal('field_text' in d(new dom.FElement('input', {type: 'password', readonly: '', value: 'Buy now'})), false);
});

test('round 4: scanForms() reports every submit control of every form, hidden and outside ones included, with what each says', () => {
  const dom = fakeDom();
  const form = new dom.FForm('form', {});
  const input = (attrs, text = '') => { const e = new dom.FElement('button', {type: 'submit', ...attrs}); if (text) dom.add(e, new dom.FText(text)); e.type = 'submit'; return e; };
  const visible = dom.add(form, input({}, 'Search'));
  const hidden = dom.add(form, input({}, 'Place order')); hidden._hidden = true;
  const outside = input({formaction: '/checkout/pay'}, 'Pay');          // attached by form=, not a child of the form
  const field = dom.add(form, new dom.FElement('input', {type: 'text'}));
  const labelled = dom.add(form, input({'aria-label': 'Go'}, '')); labelled._hidden = true;
  form._elements = [field, visible, hidden, outside, labelled];
  dom.add(dom.document, form);
  const [one] = JSON.parse(JSON.stringify(dom.D.scanForms()));   // cross-realm objects: compare as JSON
  assert.equal(one.submits.length, 4);
  assert.deepEqual(one.submits.map(s => s.text), ['Search', 'Place order', 'Pay', 'Go']);
  assert.deepEqual(one.submits.map(s => s.hidden), [false, true, false, true]);
  assert.deepEqual(one.submits.map(s => s.outside), [false, false, true, false]);
  assert.equal(one.submits[2].action, '/checkout/pay');
  assert.equal(one.more, false);
  // bounded: more than 8 submits in one form says so (the host fails closed on it)
  const crowd = new dom.FForm('form', {});
  crowd._elements = Array.from({length: 12}, (_, i) => dom.add(crowd, input({}, 's' + i)));
  dom.add(dom.document, crowd);
  const rows = JSON.parse(JSON.stringify(dom.D.scanForms()));
  assert.equal(rows[1].submits.length, 8);
  assert.equal(rows[1].more, true);
});


test('round 4: pageCollect() carries the per-form submit report next to the shadow facts, and collectSnapshot() merges it with the frame index', async () => {
  const dom = fakeDom();
  const form = new dom.FForm('form', {});
  const hidden = new dom.FElement('button', {type: 'submit'}); hidden.type = 'submit'; hidden._hidden = true;
  dom.add(hidden, new dom.FText('Place order'));
  dom.add(form, hidden); form._elements = [hidden]; dom.add(dom.document, form);
  const collect = vm.runInContext('(' + v2.inPage.pageCollect.toString() + ')', dom.context);
  const raw = JSON.parse(JSON.stringify(collect(dom.V, dom.D, {maxNodes: 10, maxText: 100, redact: []})));
  assert.equal(raw.forms.length, 1);
  assert.equal(raw.forms[0].submits[0].text, 'Place order');
  assert.equal(raw.forms[0].submits[0].hidden, true);
  // the snapshot the host receives: every frame's report, tagged with the frame, and scrubbed like any page text
  const frame = fakeFrame({pages: [{...raw, token: 'tok', nodes: [], omitted: 0, walkLimited: false, shadow: {roots: 0, controls: 0, payment_field: false}}]});
  const snap = await v2.collectSnapshot(fakePage(frame), {secrets: () => ['Place']});
  assert.equal(snap.form_submits.length, 1);
  assert.equal(snap.form_submits[0].frame, 0);
  assert.equal(snap.form_submits[0].submits[0].text, '[redacted] order');
});

test('research card runs preserve the accessible name, exclude hidden nodes and respect explicit labels', () => {
  const {D, el, FText} = fakeDom();
  const span = text => Object.assign(el('span', {}, new FText(text)), {nodeType: 1});
  const hidden = span('never include');
  hidden._hidden = true;
  const parts = ['شركة', '١٢٬٣٤٥', 'شارع الملك', '٣ غرف', '١٠٠ متر مربع'];
  const card = attrs => el('a', {href: '/item', ...attrs}, hidden, ...parts.map(span));
  const link = card({});
  const plain = D.describe(link, {depth: 0});
  const rich = D.describe(link, {depth: 0, cardParts: true});
  assert.equal(rich.name, parts.join(''));
  assert.deepEqual(Array.from(rich.card_runs), parts.map(x => x.replace(/ /g, '').length));
  delete rich.card_runs;
  assert.deepEqual(rich, plain);
  const labelled = D.describe(card({'aria-label': 'Original name'}), {depth: 0, cardParts: true});
  assert.equal(labelled.name, 'Original name');
  assert.equal(labelled.card_runs, undefined);
  const long = el('a', {href: '/item'}, ...Array.from({length: 25}, () => span('A123')));
  assert.equal(D.describe(long, {depth: 0, cardParts: true}).card_runs, undefined);
});

test('numeric-free long story links retain their two visible fragments only in observation mode', () => {
  const {D, el, FText} = fakeDom();
  const parts = ['عنوان المقال في نشرة اليوم', 'هذه فقرة مطولة من ملخص الخبر الذي يظهر في الصفحة الرئيسية للقارئ.'];
  const link = el('a', {href: '/story'}, ...parts.map(text => Object.assign(el('span', {}, new FText(text)), {nodeType: 1})));
  assert.equal(D.describe(link, {depth: 0}).card_runs, undefined);
  assert.deepEqual(Array.from(D.describe(link, {depth: 0, cardParts: true}).card_runs),
    parts.map(s => s.replace(/ /g, '').length));
});
