'use strict';
// Human-only, ephemeral credential filling. No values or page-authored text leave this module.
const { randomBytes } = require('node:crypto');

function discover() {
  const nodes = {}, forms = {};
  for (const node of document.querySelectorAll('input')) {
    const style = getComputedStyle(node), box = node.getBoundingClientRect();
    if (node.disabled || node.readOnly || box.width <= 0 || box.height <= 0 || style.display === 'none' ||
        style.visibility !== 'visible' || style.opacity === '0') continue;
    const ac = (node.autocomplete || '').toLowerCase().split(/\s+/);
    let role = null;
    if (node.type === 'password' && !ac.includes('new-password')) role = 'password';
    else if (['text', 'email'].includes(node.type) && !ac.includes('one-time-code') &&
        (ac.includes('username') || ac.includes('email') || node.type === 'email' ||
          /^(username|user|email|login|identifier)$/i.test(node.name || node.id || ''))) role = 'username';
    if (!role) continue;
    if (nodes[role]) return null; // ambiguous forms never get filled
    const action = node.form ? node.form.action : null;
    if (action && new URL(action, location.href).origin !== location.origin) return null;
    nodes[role] = node;
    forms[role] = {form: node.form, action};
  }
  const fields = ['username', 'password'].filter(role => nodes[role]);
  if (!fields.length || !location.origin.startsWith('https://')) return null;
  if (fields.length === 2 && nodes.username.form !== nodes.password.form) return null;
  return {document, origin: location.origin, fields, nodes, forms};
}

function fillTargets(state, payload) {
  if (!state || state.document !== document || state.origin !== location.origin || payload.origin !== location.origin ||
      Object.keys(payload.values).length !== state.fields.length) return false;
  for (const role of state.fields) {
    const node = state.nodes[role], form = state.forms[role];
    if (!Object.hasOwn(payload.values, role) || !node.isConnected || node.ownerDocument !== document || node.disabled || node.readOnly ||
        (role === 'password' ? node.type !== 'password' : !['text', 'email'].includes(node.type)) ||
        (node.autocomplete || '').split(/\s+/).includes('new-password') || node.form !== form.form) return false;
    const style = getComputedStyle(node), box = node.getBoundingClientRect();
    if (box.width <= 0 || box.height <= 0 || style.visibility !== 'visible' || style.display === 'none' || style.opacity === '0') return false;
    const action = node.form ? node.form.action : null;
    if (action !== form.action || (action && new URL(action, location.href).origin !== location.origin)) return false;
  }
  // Validate ALL destinations before touching a value, then set both before invoking any page event handler.
  const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
  for (const role of state.fields) setter.call(state.nodes[role], payload.values[role]);
  for (const role of state.fields) {
    state.nodes[role].dispatchEvent(new Event('input', {bubbles: true}));
    state.nodes[role].dispatchEvent(new Event('change', {bubbles: true}));
  }
  return true; // never submit: the human reviews the page and presses its sign-in button
}

class PrivateLogin {
  constructor(handoff) { this.h = handoff; this.offer = null; this.epoch = 0; }
  invalidate() {
    this.epoch++;
    const offer = this.offer; this.offer = null;
    if (offer) offer.handle.dispose().catch(() => {});
  }
  allowed(page, origin) {
    try {
      const url = new URL(page.url());
      return this.h.active && !this.h.stopping && ['login', 'sso'].includes(this.h.reason) && page === this.h.targetPage &&
        url.protocol === 'https:' && !url.username && !url.password && !url.port && url.origin === origin &&
        (origin === this.h.siteOrigin || this.h.isApprovedMain(url.href));
    } catch { return false; }
  }
  result(status, extra = {}) { if (this.h.active) this.h.emit({op: 'hv_credentials', status, ...extra}); }
  async request() {
    this.invalidate();
    const epoch = this.epoch, page = this.h.targetPage;
    let handle = null;
    try {
      if (!page || !this.allowed(page, new URL(page.url()).origin)) return this.result('refused');
      handle = await page.evaluateHandle(discover);
      const metadata = await handle.evaluate(s => s ? {origin: s.origin, fields: s.fields} : null);
      if (!metadata || epoch !== this.epoch || !this.allowed(page, metadata.origin)) return this.result('refused');
      const request_id = 'c_' + randomBytes(24).toString('base64url');
      this.offer = {handle, page, request_id, ...metadata, until: Date.now() + 60000};
      handle = null;
      this.result('offer', {request_id, ...metadata});
    } catch { this.result('refused'); }
    finally { if (handle) await handle.dispose().catch(() => {}); }
  }
  async fill(message) {
    const offer = this.offer; this.offer = null; // single use before the first await
    try {
      const values = message.values;
      if (!offer || message.request_id !== offer.request_id || Date.now() > offer.until || !this.allowed(offer.page, offer.origin) ||
          !values || typeof values !== 'object' || Array.isArray(values) || Object.keys(values).length !== offer.fields.length ||
          !offer.fields.every(f => Object.hasOwn(values, f) && typeof values[f] === 'string' && values[f].length >= 1 &&
            values[f].length <= 1024 && !/[\p{Cc}\p{Cs}]/u.test(values[f])) || this.h.secretsAdded + offer.fields.length > 20) {
        return this.result('refused');
      }
      // Register for redaction BEFORE any page script can echo a value, including a rejected/partially handled fill.
      for (const value of Object.values(values)) {
        if (!this.h.session.secrets.has(value)) { this.h.session.secrets.add(value); this.h.secretsAdded++; }
      }
      this.h.stats.sensitive_typed = true;
      this.h.gestureAt = -Infinity; // filling never authorizes a submission or a background POST
      const filled = await offer.handle.evaluate(fillTargets, {origin: offer.origin, values});
      this.result(filled ? 'filled' : 'refused');
    } catch { this.result('refused'); }
    finally { if (offer) await offer.handle.dispose().catch(() => {}); }
  }
}
module.exports = {PrivateLogin, discover, fillTargets};
