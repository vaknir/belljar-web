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
  const V = {assess: el => ({rect: {left: 0, top: 0, width: 10, height: 10}, removed: !!el._hidden, struck: !!el._struck,
    style: {visibility: 'visible', display: 'inline', ...el._style}, textHidden: () => !!el._blind})};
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

// ---- whole passages, for reading only -------------------------------------------------------------------------------------------

// h(tag, attrs, ...kids): an element whose string kids are text nodes; `marks` are the visibility flags of fakeDom's V.
function passagePage(build) {
  const dom = fakeDom();
  const h = (tag, attrs, ...kids) => {
    const {marks, ...rest} = attrs || {};
    return Object.assign(dom.el(tag, rest, ...kids.map(kid => (typeof kid === 'string' ? new dom.FText(kid) : kid))), {nodeType: 1}, marks);
  };
  dom.document.body = h('body', {marks: {_style: {display: 'block'}}}, ...build(h));
  const collect = vm.runInContext('(' + v2.inPage.pageCollect.toString() + ')', dom.context);
  return (arg = {}) => JSON.parse(JSON.stringify(collect(dom.V, dom.D, {maxNodes: 100, maxText: 300, maxPassage: 6000,
    maxPassages: 300_000, redact: [], ...arg}))).nodes;
}
const link = (h, words, attrs = {}) => h('a', {href: '/x', ...attrs}, words);

test('a passage holds the words of links and code where the page has them, and `text` stays what guards and deltas read', () => {
  const build = h => [h('p', {}, 'The ', h('b', {}, 'ISS'), ' is the ', link(h, 'political product'), ' of ', link(h, h('i', {}, 'co')),
    link(h, 'operation'), ', see ', h('code', {}, 'foo()'), '.')];
  const nodes = passagePage(build)();
  const [p, ...rest] = nodes;
  assert.equal(p.passage, 'The ISS is the political product of cooperation, see foo().');
  assert.equal(p.text, 'The ISS is the of , see .', 'the words of links stay out of `text`');
  assert.deepEqual(rest.map(n => [n.kind, n.name || n.text, n.within === p.lid]),
    [['e', 'political product', true], ['e', 'co', true], ['e', 'operation', true], ['t', 'foo()', true]]);
  // Without passages the same nodes come out, field for field.
  const bare = passagePage(build)({maxPassages: undefined});
  assert.deepEqual(nodes.map(({passage, within, ...node}) => node), bare);
});

test('a long paragraph is cut in `text`, says so, and is whole in its passage up to the passage limit', () => {
  const long = 'word '.repeat(200) + 'END', huge = 'word '.repeat(2000) + 'END';
  const [a, b, c] = passagePage(h => [h('p', {}, long), h('p', {}, huge), h('p', {}, 'short')])();
  assert.equal(a.text.length, 300);
  assert.equal(a.text_cut, true);
  assert.equal(a.passage, long);
  assert.equal(a.passage_cut, undefined);
  assert.equal(b.passage.length, 6000);
  assert.equal(b.passage_cut, true);
  assert.deepEqual([c.text, c.text_cut, c.passage], ['short', undefined, undefined], 'nothing is sent twice');
  // The page's allowance runs out in reading order, and a paragraph without a passage still says it is cut.
  const [first, second] = passagePage(h => [h('p', {}, long), h('p', {}, long)])({maxPassages: long.length});
  assert.equal(first.passage, long);
  assert.deepEqual([second.passage, second.text_cut], [undefined, true]);
});

test('near the end of the allowance a paragraph has its whole passage or none, and one without says that its text is cut', () => {
  const build = h => [h('p', {}, 'word '.repeat(100) + 'END'), h('p', {}, 'See ', link(h, 'the long guide'), ' first.'), h('p', {}, 'plain')];
  for (const maxPassages of [503, 510, 0]) {
    const [a, b, , c] = passagePage(build)({maxPassages});
    assert.deepEqual([a.passage?.length, a.text_cut], maxPassages ? [503, true] : [undefined, true]);
    assert.deepEqual([b.text, b.passage, b.text_cut], ['See first.', undefined, true], `${maxPassages}: no part of it, and it says so`);
    assert.deepEqual([c.text, c.text_cut], ['plain', undefined]);
    const bold = passagePage(h => [h('p', {}, 'word '.repeat(100) + 'END'), h('p', {}, h('b', {}, '1229'), '. the keeper')])({maxPassages})[1];
    assert.deepEqual([bold.text, bold.text_cut], ['1229 . the keeper', undefined], 'no word is missing');
  }
  const [, b, link_] = passagePage(build)({maxPassages: 503 + 'See the long guide first.'.length});
  assert.deepEqual([b.passage, b.text_cut, link_.within], ['See the long guide first.', undefined, b.lid]);
});

test('a link without words, hidden or not, is no part of a passage; a closed <details> has none', () => {
  const build = h => [h('p', {}, 'Signature ', link(h, 'str'), h('a', {href: '#x', marks: {_blind: true}}, '\u00b6')),
    Object.assign(h('details', {}, h('summary', {}, 'More'), 'loose ', link(h, 'CLOSED-LINK')), {open: false}),
    Object.assign(h('details', {}, h('summary', {}, 'Less'), 'open ', link(h, 'shown')), {open: true})];
  const nodes = passagePage(build)();
  assert.equal(nodes[0].passage, 'Signature str');
  assert.deepEqual(nodes.filter(n => n.within === nodes[0].lid).map(n => n.name), ['str'], 'the permalink points at nothing');
  assert.deepEqual(nodes.filter(n => n.tag === 'details').map(n => n.passage), [undefined, 'open shown']);
  assert.ok(!JSON.stringify(nodes).includes('CLOSED-LINK'));
});

test('where the words of a passage stand is recorded for the layout pass, and never leaves the container', async () => {
  const build = h => [h('p', {}, 'a ', h('b', {}, ' '), ' ', link(h, h('i', {}, 'b'), {}), h('button', {}, 'No'), ' c', h('code', {marks: {_hidden: true}}, 'x'),
    h('a', {href: '#p'}, '\u200b'), h('code', {}, 'd'))];
  const nodes = passagePage(build)({paths: true});
  assert.equal(nodes[0].passage.replace(/\u200b/g, ''), 'a b cd');
  // Text children are counted without blank ones, element children all of them. A zero-width space is no word.
  assert.equal(nodes[0]._w, 't0>1>0t0<<t1>5t0<');
  assert.equal(passagePage(build)()[0]._w, undefined);
  const passagePaths = new Map();
  const sent = await v2.collectSnapshot(fakePage(fakeFrame({pages: [{token: 'a', nodes}]})), {passagePaths});
  assert.deepEqual([...passagePaths], [[sent.nodes[0].id, 't0>1>0t0<<t1>5t0<']]);
  assert.ok(!JSON.stringify(sent).includes('_w'));
});

test('words of an element that gets no node of its own, past the node limit, are in no passage either', async () => {
  const build = h => [h('p', {}, 'one ', link(h, 'kept')), h('p', {}, 'two ', link(h, 'kept too'), ' ', h('code', {}, 'DROPPED'))];
  const nodes = passagePage(build)({maxNodes: 4});
  assert.deepEqual(nodes.filter(n => n.tag === 'p').map(n => [n.passage, n.text_cut]), [['one kept', undefined], [undefined, true]]);
  assert.ok(!JSON.stringify(nodes).includes('DROPPED'));
  assert.equal(passagePage(build)({maxNodes: 5})[2].passage, 'two kept too DROPPED');
  // The same when nodes of another frame have used up the limit on this side.
  const many = [{...text(1, 'one'), passage: 'one DROPPED'}, {...button(2, 'DROPPED'), within: 1}];
  const sent = await v2.collectSnapshot(fakePage(fakeFrame({pages: [{token: 'a', nodes: many}]})), {maxNodes: 1});
  assert.deepEqual([sent.nodes.length, sent.nodes[0].passage, sent.nodes[0].text_cut], [1, undefined, true]);
});

test('nested code is read once, also after its paragraph was refused', () => {
  let node = 'x'.repeat(50);
  const build = h => {for (let i = 0; i < 60; i++) node = h('code', {}, 'w ', node); return [h('p', {}, 'start ', node)];};
  const dom = passagePage(build);
  const nodes = dom({maxPassages: 0, maxNodes: 1000});
  assert.equal(nodes.length, 61);
  assert.ok(nodes.every((n, i) => n.passage === undefined && n.text_cut === (i < 60 || undefined)), 'all but the innermost say that words are missing');
});

test('a typed code that an element with only a space splits is still redacted, in text and passage', () => {
  const redact = v2.secretPatterns(['123456']).map(re => [re.source, re.flags]);
  const gap = h => h('span', {}, '\u00a0');
  const [alone, linked] = passagePage(h => [h('p', {}, 'Code 123', gap(h), '456 on 20', gap(h), 'May'),
    h('p', {}, 'Code 123', gap(h), '456 ', link(h, 'help'))])({redact});
  assert.equal(alone.text, 'Code [redacted] on 20May', 'without the added spaces, so that nothing of the code is left');
  assert.ok(!/123|456/.test(JSON.stringify([alone, linked])));
  const [clean, whole] = passagePage(h => [h('p', {}, 'On 20', gap(h), 'May'), h('p', {}, 'Code 123456 on 20', gap(h), 'May')])({redact});
  assert.equal(clean.text, 'On 20 May', 'other words keep their spaces');
  assert.equal(whole.text, 'Code [redacted] on 20 May', 'also next to a code that is in one piece');
  // Two typed secrets, one of them with a space: what the spaces hide is still found.
  const two = v2.secretPatterns(['123456', 'blue horse']).map(re => [re.source, re.flags]);
  const both = passagePage(h => [h('p', {}, 'Code 123', gap(h), '456 and blue', gap(h), 'horse ', link(h, 'help'))])({redact: two});
  assert.ok(!/123|456/.test(JSON.stringify(both)));
});

test('a split secret is found whatever the space in it is: a text node of its own, nested, or one of several secrets', () => {
  const clean = (secrets, ...inner) => {
    const redact = v2.secretPatterns(secrets).map(re => [re.source, re.flags]);
    return JSON.stringify(passagePage(h => [h('p', {}, ...inner.map(kid => (typeof kid === 'function' ? kid(h) : kid)))])({redact}));
  };
  const gap = h => h('span', {}, '\u00a0'), help = h => link(h, 'help');
  assert.ok(!/123|456/.test(clean(['123456'], 'Code ', '123', ' ', '456', ' ', help)), 'text nodes side by side, as React leaves them');
  assert.ok(!/123|456/.test(clean(['123456'], 'Code 123', h => h('b', {}), ' ', h => h('b', {}), '456 ', help)));
  // Every other secret here is found with its spaces: one more that is not must not count as a tie.
  assert.ok(!/123|456|blue|horse/.test(clean(['123456', 'blue horse'], 'Code 123', gap, '456 and blue', gap, 'horse blue', gap, 'horse ', help)));
  assert.ok(!/cor|rect|horse/.test(clean(['correct horse'], 'Word ', h => h('b', {}, 'cor', h('i', {}, ' '), 'rect'), ' horse ', help)));
});

test('a split secret is found, or the passage left out, where the page\'s allowance ends', () => {
  const redact = v2.secretPatterns(['123456']).map(re => [re.source, re.flags]);
  for (const left of [6, 8, 10, 12]) {
    // Each filler paragraph is read twice because there are secrets; 200,000 children are allowed.
    const fill = [];
    for (let rest = (200_000 - left) / 2; rest > 0; rest -= 3990) fill.push(Math.min(rest, 3990));
    const nodes = passagePage(h => [...fill.map(n => h('p', {}, h('br', {}), ...Array.from({length: n - 2}, () => ' '), 'z')),
      h('p', {}, 'LAST Code 123', h('span', {}, '\u00a0'), '456 ', link(h, 'help'))])({redact});
    const last = nodes.find(n => /LAST/.test(n.text));
    assert.ok(!/123|456/.test(JSON.stringify(last)), `${left}: ${last.passage}`);
  }
});

test('a secret drawn apart, struck in part or with a space of its own in one piece is in no passage, and the text says that it is cut', () => {
  const redact = v2.secretPatterns(['123456', 'hunter2']).map(re => [re.source, re.flags]);
  const spaced = {_style: {display: 'inline', marginRight: '4px'}}, padded = {_style: {display: 'inline', paddingLeft: '1px'}};
  for (const [why, build] of [
    ['a margin', h => [link(h, h('b', {marks: spaced}, '123')), link(h, '456')]],
    ['a box for each digit', h => [h('a', {href: '/x'}, ...[...'123456'].map(digit => h('span', {marks: spaced}, digit)))]],
    ['padding', h => ['hunt', h('em', {marks: padded}, 'er'), '2 ', link(h, 'x')]],
    ['a strike', h => ['123', h('s', {marks: {_struck: true}}, '456'), ' ', link(h, 'x')]],
    ['a space inside one piece', h => ['123 ', h('code', {}, '456'), ' ', link(h, 'x')]],
  ]) {
    const [p] = passagePage(h => [h('p', {}, 'Code ', ...build(h), ' end')])({redact});
    assert.deepEqual([p.passage, p.text_cut], [undefined, true], why);
  }
  // Words that only look a little like one do no harm.
  assert.equal(passagePage(h => [h('p', {}, 'Code 12 ', link(h, '34'), ' 5')])({redact})[0].passage, 'Code 12 34 5');
});

test('a secret with a space at its end, or only spaces, leaves other words alone', () => {
  for (const secret of ['pass ', '  ']) {
    const redact = v2.secretPatterns([secret]).map(re => [re.source, re.flags]);
    const [p] = passagePage(h => [h('p', {}, 'Your ', h('b', {}, 'passport'), h('span', {}, '\u00a0'), 'has ', link(h, 'a stamp'))])({redact});
    assert.equal(p.text.replaceAll('[redacted]', ' ').trim(), 'Your passport has', JSON.stringify(secret));
  }
});

test('where reading stops, the start of a secret is not left at the end of a passage', () => {
  const redact = v2.secretPatterns(['hunter2']).map(re => [re.source, re.flags]);
  for (let blanks = 11_988; blanks < 12_000; blanks++) {
    const [p] = passagePage(h => [h('p', {}, link(h, 'some help about this page'), ...Array.from({length: blanks}, () => ' '), 'Code hun', h('i', {}, 'ter'), '2 and more')])({redact});
    assert.ok(!/hunt/.test(p.passage || ''), `${blanks}: ${p.passage}`);
  }
});

test('a paragraph that ends with one long text says that it is cut, and never ends with the start of a secret', () => {
  for (const build of [h => [h('p', {}, '\n   ' + 'word '.repeat(1300))], h => [h('p', {}, h('b', {}, '\n ' + 'word '.repeat(1300)))],
    h => [h('p', {}, 'Hi ', link(h, 'x'), ' ' + 'w\u00adord '.repeat(1300))]]) {
    for (const redact of [[], v2.secretPatterns(['unrelated']).map(re => [re.source, re.flags])]) {
      const [p] = passagePage(build)({redact});
      assert.deepEqual([p.passage_cut, p.passage.length > 4_800], [true, true], p.passage.slice(-20));
    }
  }
  const redact = v2.secretPatterns(['Tr0ub4dor3horse']).map(re => [re.source, re.flags]);
  for (let fill = 5_900; fill < 6_300; fill += 7) {
    const [p] = passagePage(h => [h('p', {}, link(h, 'x'), ' \u00ad'.repeat(300) + 'Tr0ub4dor3horse '.repeat(20) + 'y'.repeat(fill - 920) + ' Tr0ub4dor3horse')])({redact});
    assert.ok(!/Tr0/.test(p.passage || ''), `${fill}: ${p.passage?.slice(-30)}`);
  }
  // Nor is there a hole where the levels end, with the rest of the secret in it.
  const [deep] = passagePage(h => {
    let inner = 'dor3horse';
    for (let i = 0; i < 155; i++) inner = h('u', {}, inner);
    return [h('p', {}, 'word '.repeat(80), 'say Tr0ub4', inner, ' and ' + 'more '.repeat(200), link(h, 'x'))];
  })({redact});
  assert.ok(!/Tr0/.test(JSON.stringify(deep)), deep.passage);
});

test('with a typed secret that is not on the page, long texts are as long as without one', () => {
  const redact = v2.secretPatterns(['hunter2-xyz']).map(re => [re.source, re.flags]);
  const build = h => [h('pre', {}, ...Array.from({length: 9000}, (_, i) => h('span', {}, `name${i} `))), h('p', {}, 'Closing words with ', link(h, 'a link'), '.')];
  const [plain] = passagePage(build)(), [listing, closing] = passagePage(build)({redact});
  assert.equal(plain.passage.length, 6000);
  assert.ok(plain.passage.startsWith(listing.passage) && listing.passage.length > 5_900 && listing.passage_cut);
  assert.equal(closing.passage, 'Closing words with a link.');
});

test('what stands `within` a passage is really in it, also near the limit, struck, spaced or with a typed secret', () => {
  // The marks and spaces of an element stand before the words inside it.
  const spread = {_struck: true, _style: {display: 'inline', marginLeft: '3px'}};
  for (let length = 5_985; length < 6_000; length++) {
    const [p, , code] = passagePage(h => [h('p', {}, 'Hi', h('s', {marks: spread}, h('code', {}, 'w'.repeat(length - 1) + 'Z'), ' tail'), ' more')])();
    assert.ok(code.within !== p.lid || p.passage.includes('Z'), `${length}`);
  }
  let seed = 7;
  const random = n => (seed = (seed * 48271) % 2147483647) % n;
  const marks = [{}, {_struck: true}, {_style: {display: 'inline', marginLeft: '3px'}}, {_style: {display: 'inline-block'}}];
  for (let round = 0; round < 40; round++) {
    const tags = ['code', 's', 'cite', 'a', 'span', 'font'], count = 300 + random(900), secret = ['', 'unrelated', 'q12', 'q7'][round % 4];
    const build = h => [h('p', {}, ...Array.from({length: count}, (_, i) => {
      const name = tags[random(tags.length)], words = `q${i}z`, more = random(6) ? [] : [' ', h('code', {}, `q${i}y`)];
      return random(3) ? h(name, {...(name === 'a' ? {href: '/x'} : {}), marks: marks[random(4)]}, words, ...more) : `plain${i}${random(2) ? ' ' : ''}`;
    }))];
    const redact = secret ? v2.secretPatterns([secret]).map(re => [re.source, re.flags]) : [];
    const [p, ...rest] = passagePage(build)({redact, maxNodes: 9000});
    if (!p.passage) continue;
    for (const node of rest) if (node.within === p.lid) assert.ok(p.passage.includes(node.name || node.text), `${round} ${secret}: ${node.name || node.text}`);
    if (!p.passage_cut) assert.ok(rest.every(node => node.within === p.lid), `${round}: nothing of a whole passage is told twice`);
  }
});

test('when a passage is taken back, the elements inside it that lack words say so too', async () => {
  const build = h => [h('p', {}, 'Price: ', h('q', {}, 'the fee is ', link(h, '12 EUR'), ' per month'), ' and ', h('code', {}, 'plain'), ' ', link(h, 'more'))];
  const marks = nodes => nodes.filter(n => n.tag !== 'a').map(n => [n.tag, n.text_cut]);
  const nodes = passagePage(build)({paths: true});
  const sent = await v2.collectSnapshot(fakePage(fakeFrame({pages: [{token: 'a', nodes}]})), {passagePaths: new Map()});
  assert.ok(!JSON.stringify(sent).includes('_l'));
  assert.deepEqual(marks(sent.nodes), [['p', undefined], ['q', undefined], ['code', undefined]]);
  v2.dropPassage(sent.nodes[0]);
  assert.deepEqual(marks(sent.nodes), [['p', true], ['q', true], ['code', undefined]]);
  // The same in the page, when one of the links gets no node.
  assert.deepEqual(marks(passagePage(build)({maxNodes: 4})), [['p', true], ['q', true], ['code', undefined]]);
});

test('elements nested around a long text do not use up the page\'s allowance, and blanks do not end a passage early', () => {
  const nodes = passagePage(h => {
    let inner = 'word '.repeat(2200);
    for (let i = 0; i < 60; i++) inner = h('font', {}, `w${i} `, inner);
    return [h('div', {}, inner), h('p', {}, 'Then ', link(h, 'the end'), '.')];
  })({maxNodes: 1000});
  assert.equal(nodes.filter(n => n.passage?.length > 5_000).length, 1);
  assert.equal(nodes.at(-2).passage, 'Then the end.');
  const [wide] = passagePage(h => [h('p', {}, link(h, 'Link'), ' '.repeat(70_000) + 'plain words ', link(h, 'after'))])();
  assert.deepEqual([wide.passage, wide.passage_cut], ['Link plain words after', undefined]);
});

test('words past the passage limit are not recorded, and code there keeps a passage of its own', () => {
  const nodes = passagePage(h => [h('p', {}, 'before ', h('code', {}, 'one()'), ' ' + 'word '.repeat(1300), link(h, 'PAST'),
    h('code', {}, 'f(', link(h, 'x'), ')'))])({paths: true});
  const [p, before, past, code] = nodes;
  assert.deepEqual([p.passage.length, p.passage_cut, p._w], [6000, true, 't0>0t0<t1'], 'a hidden word past the cut takes nothing away');
  assert.deepEqual([before.within, past.within, code.within], [p.lid, undefined, undefined]);
  assert.equal(code.passage, 'f(x)');
});

test('nested code around a very long text is not read to its end at every level', () => {
  const words = 'word '.repeat(400_000);
  for (const maxPassages of [300_000, 0]) {
    const read = passagePage(h => {
      let node = words;
      for (let i = 0; i < 140; i++) node = h('code', {}, 'w ', node);
      return [h('p', {}, node, 'END')];
    });
    const started = Date.now(), nodes = read({maxPassages, maxNodes: 1000});
    assert.ok(Date.now() - started < 1_500, `${Date.now() - started} ms`);
    assert.ok(nodes.every(n => (n.passage ? n.passage_cut : n.text_cut)), 'and every level says that it is cut');
  }
});

test('a paragraph without a passage says that it is cut only when its text leaves something out', () => {
  const nodes = passagePage(h => [h('p', {}, 'See ', h('code', {}, 'zip(', h('b', {}, 'x'), ')'), ' and ', h('code', {}, 'f(', link(h, 'y'), ')'))])({maxPassages: 0});
  assert.deepEqual(nodes.filter(n => n.kind === 't').map(n => [n.tag, n.text, n.text_cut]),
    [['p', 'See and', true], ['code', 'zip( x )', undefined], ['code', 'f()', true]]);
});

test('a coloured listing of some thousand pieces is whole; one that is too deep or too long is never shorter than its text', () => {
  const [listing] = passagePage(h => [h('pre', {}, ...Array.from({length: 5000}, () => h('span', {}, 'x')))])();
  assert.deepEqual([listing.passage, listing.passage_cut], ['x'.repeat(5000), undefined]);
  const [deep] = passagePage(h => {
    let inner = 'deep words';
    for (let i = 0; i < 200; i++) inner = h('b', {}, inner);
    return [h('p', {}, 'Seen ', inner, ' end')];
  })();
  assert.deepEqual([deep.text, deep.passage, deep.text_cut], ['Seen deep words end', undefined, true]);
});

test('a passage never says what the page hides, what is typed into it, or what a control says', () => {
  const [p] = passagePage(h => [h('p', {}, 'Visible ', link(h, 'HIDDEN-LINK', {marks: {_hidden: true}}), link(h, 'BLIND-LINK', {marks: {_blind: true}}),
    h('code', {marks: {_hidden: true}}, 'HIDDEN-CODE'), link(h, 'TYPED', {contenteditable: 'true'}), h('button', {}, 'Pay now'),
    link(h, 'LABELLED', {'aria-label': 'NOT-SHOWN'}), h('span', {marks: {_struck: true}}, '$20'), ' $15')])();
  assert.equal(p.passage, 'Visible LABELLED ~~$20~~ $15');
});

test('pieces drawn apart stay apart, and a space in an element of its own is kept in text and passage', () => {
  const apart = {_style: {display: 'inline', marginLeft: '4px'}}, box = {_style: {display: 'inline-block'}};
  const [a, , b] = passagePage(h => [h('p', {}, 'Price', h('span', {marks: apart}, '$12'), h('span', {marks: box}, 'sale'), link(h, 'more')),
    h('td', {}, '20', h('span', {}, '\u00a0'), 'November 1998')])();
  assert.equal(a.passage, 'Price $12 sale more');
  assert.equal(b.text, '20 November 1998');
  assert.equal(b.passage, undefined);
});

test('a secret that a link splits is redacted in the passage, and a passage where it is drawn apart is not sent', () => {
  const redact = v2.secretPatterns(['hunter2']).map(re => [re.source, re.flags]);
  const marks = {_style: {display: 'inline', marginLeft: '4px'}};
  const [joined, apart] = passagePage(h => [h('p', {}, 'pw hun', link(h, 'ter2'), ' end'), h('p', {}, 'pw hun', link(h, 'ter2', {marks}), ' end')])({redact});
  assert.equal(joined.passage, 'pw [redacted] end');
  assert.equal(apart.passage, undefined);
});

test('a heading that is only a link tells its level on the link; a heading with words of its own does not', () => {
  const nodes = passagePage(h => [h('h2', {}, link(h, 'Linked title')), h('h3', {}, 'Own words ', link(h, '#')), h('p', {}, link(h, 'plain'))])();
  assert.deepEqual(nodes.map(n => [n.name || n.text, n.title_level]), [['Linked title', 2], ['Own words', undefined], ['#', undefined], ['plain', undefined]]);
});

test('passages are scrubbed on this side too, go before any node when the snapshot is too big, and point at refs', async () => {
  const nodes = Array.from({length: 40}, (_, i) => [{...text(2 * i + 1, 'short ' + i), passage: 'hunter2 ' + 'p'.repeat(900)},
    {...button(2 * i + 2, 'Link ' + i), within: 2 * i + 1}]).flat();
  const page = () => fakePage(fakeFrame({pages: [{token: 'a', nodes: structuredClone(nodes)}]}));
  const whole = await v2.collectSnapshot(page(), {secrets: () => ['hunter2']});
  assert.ok(!JSON.stringify(whole).includes('hunter2') && whole.nodes[0].passage.startsWith('[redacted] '));
  assert.equal(whole.nodes[1].within, whole.nodes[0].id);
  const small = await v2.collectSnapshot(page(), {maxBytes: 40_000});
  assert.ok(small.nodes.filter(n => n.id[0] === 't').every(n => !!n.passage !== !!n.text_cut),
    'a paragraph that lost its passage says that its text is cut');
  assert.equal(small.nodes.length, 80, 'every node is still there');
  assert.deepEqual([small.truncated, small.omitted, small.limited_by], [false, 0, null], 'the guards do not see a cut page');
  const kept = small.nodes.filter(n => n.passage).length;
  assert.ok(kept > 0 && kept < 40 && small.nodes[0].passage, 'the first ones are kept');
  assert.ok(Buffer.byteLength(JSON.stringify(small)) <= 40_000);
});
