'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const { discover, fillTargets, PrivateLogin } = require('../sandbox/private_login.cjs');

function documentRig() {
  const context = vm.createContext({});
  vm.runInContext(`
    class HTMLInputElement {
      constructor(type, autocomplete) {
        this.type = type; this.autocomplete = autocomplete; this.name = ''; this.id = '';
        this.disabled = false; this.readOnly = false; this.isConnected = true;
        this.form = null; this.events = []; this._value = '';
      }
      get value() { return this._value; } set value(v) { this._value = v; }
      getBoundingClientRect() { return {width: 200, height: 40}; }
      dispatchEvent(e) { this.events.push(e.type); }
    }
    class Event { constructor(type) { this.type = type; } }
    const location = {origin: 'https://example.com'};
    const getComputedStyle = () => ({visibility:'visible', display:'block'});
    const user = new HTMLInputElement('email', 'username');
    const pass = new HTMLInputElement('password', 'current-password');
    const document = {querySelectorAll: () => [user, pass]};
    user.ownerDocument = pass.ownerDocument = document;
  `, context);
  return {
    context,
    run(source) { return vm.runInContext(source, context); },
    discover() { return vm.runInContext(`(${discover.toString()})()`, context); },
    fill(state, values) { context.binding = state; context.payload = {origin: 'https://example.com', values};
      return vm.runInContext(`(${fillTargets.toString()})(binding, payload)`, context); },
  };
}

test('private fill rechecks the original document, exact fields and form action before setting anything', () => {
  const rig = documentRig();
  const state = rig.discover();
  assert.deepEqual(Array.from(state.fields), ['username', 'password']);
  rig.run("pass.type = 'text'");
  assert.equal(rig.fill(state, {username:'u', password:'p'}), false);
  assert.equal(rig.run('user.value'), '');
  rig.run("pass.type = 'password'; pass.form = {action:'https://evil.test/steal'}");
  assert.equal(rig.fill(state, {username:'u', password:'p'}), false);
  rig.run("pass.form = null; location.origin = 'https://evil.test'");
  assert.equal(rig.fill(state, {username:'u', password:'p'}), false);
});

test('private fill preserves exact values, dispatches events and never submits the login', () => {
  const rig = documentRig();
  const state = rig.discover();
  assert.equal(rig.fill(state, {username:' u ', password:' p '}), true);
  assert.equal(rig.run('user.value'), ' u ');
  assert.equal(rig.run('pass.value'), ' p ');
  assert.deepEqual(Array.from(rig.run('pass.events')), ['input', 'change']);
});

test('the broker consumes offers once, refuses target changes and registers secrets before filling', async () => {
  const values = {username:'u', password:'p'};
  const state = {origin:'https://example.com', fields:['username','password']};
  let filled = 0;
  const handle = {evaluate: async (fn, args) => {
    if (!args) return state;
    assert.ok(h.session.secrets.has('p'));
    filled++; return true;
  }, dispose: async () => {}};
  const page = {url: () => 'https://example.com/login', evaluateHandle: async () => handle};
  const messages = [];
  const h = {active:true, reason:'login', targetPage:page, siteOrigin:'https://example.com',
    session:{secrets:new Set()}, secretsAdded:0, stats:{sensitive_typed:false},
    emit: m => messages.push(m), isApprovedMain: () => false};
  const broker = new PrivateLogin(h);
  await broker.request();
  const offer = messages.at(-1);
  assert.equal(offer.status, 'offer');
  await broker.fill({request_id:offer.request_id, values});
  await broker.fill({request_id:offer.request_id, values});
  assert.equal(filled, 1);
  assert.deepEqual(messages.slice(-2).map(m => m.status), ['filled','refused']);
  await broker.request();
  h.targetPage = {};
  await broker.fill({request_id:messages.at(-1).request_id, values});
  assert.equal(filled, 1);
  assert.ok(!JSON.stringify(messages).includes('"values"'));
});
