// The container-side `act` dispatcher (spec 3.3, 3.4, 5.3.1, 5.4): executes ONE primitive.
//
// The host decides, the container executes (spec 2). By the time a frame arrives here the host has
// validated the action, classified the target against the snapshot it holds and set `commit_guard`
// and `strict` where needed. This file therefore does only what must happen next to the browser:
//   * resolve the ref through snapshot_v2.resolveRef with the host's fingerprint expectations
//     (a stale or changed element fails with stale_ref / ref_changed and NOTHING is executed);
//   * perform the primitive with Playwright actionability checks (obscured, not_visible, ...);
//   * settle (spec 3.4) and report.
//
// Rules this file keeps:
//   * Page-controlled strings are never selectors, scripts or evaluate arguments. Refs are WeakMap
//     handles. Option labels and wait text are passed as DATA arguments to fixed functions.
//   * Every failure is a fixed error_kind. Exception messages are only ever pattern-matched here,
//     never forwarded (a Playwright message can contain the typed value).
//   * type_secret: the secret arrives base64 in the act frame, is registered for redaction BEFORE it
//     is typed, goes in through fill() only, the decoded buffer is zeroed, and nothing about it (value,
//     length, timing, error text) appears in the result.
'use strict';
const v2 = require('./snapshot_v2.cjs');
const {domainToUnicode} = require('node:url');
const {hostOf, sameSite, navVerdict, armCommitGuard, settleAbortedNavigation, recoverOwedErrorPage, isErrorPage, sleep} = require('./session_guards.cjs');

const SETTLE = {
  grace_ms: 300,
  navigation: {domcontentloaded_ms: 15000, networkidle_ms: 8000, readable_ms: 3000},
  quiet_window_ms: 500,
  type_quiet_window_ms: 300,
  quiet_cap_ms: {click: 5000, press: 5000, type: 2000, type_secret: 2000, select: 3000, scroll: 1500},
};
const KEYS = new Set(['Enter', 'Tab', 'Escape', 'ArrowUp', 'ArrowDown', 'ArrowLeft', 'ArrowRight', 'PageUp',
  'PageDown', 'Home', 'End', 'Backspace', 'Space']);
const NAV_KEYS = new Set(['Enter', 'Space']);
const TYPING_KEYS = new Set(['Space', 'Backspace']);
const ACTION_CAP_MS = 25_000;
// Everything an action does (primitive + settle) fits under ONE deadline, with room to report.
const ACTION_BUDGET_MS = ACTION_CAP_MS - 1500;
const CLICK_TIMEOUT_MS = 8000;
const OBSCURED_PROBE_MS = 2000;  // an overlay is reported fast; only a slow-to-settle target gets the long wait
const FIELD_TIMEOUT_MS = 6000;

const fail = error_kind => ({outcome: 'failed', error_kind});
const norm = value => String(value ?? '').replace(/\s+/g, ' ').trim().toLowerCase();

// Playwright messages are matched, never forwarded.
function kindOf(error) {
  const message = String(error && error.message);
  if (/intercepts pointer events/.test(message)) return 'obscured';
  if (/element is not visible|Element is not visible/.test(message)) return 'not_visible';
  if (/element is not enabled|Element is not enabled/.test(message)) return 'not_enabled';
  if (/not an <input>|not editable|readonly|read-only/i.test(message)) return 'not_editable';
  if (/did not find some options/i.test(message)) return 'option_not_found';
  if (/Execution context was destroyed|Element is not attached|detached|Target closed/.test(message)) return 'stale_ref';
  if (error && error.name === 'TimeoutError') return 'timeout';
  return 'browser_failure';
}

const EXPECT_FIELDS = ['role', 'name', 'tag', 'input_type', 'label', 'form', 'form_action', 'form_action_host',
  'document_id', 'url'];
function cleanExpect(expect) {
  const out = {};
  if (expect && typeof expect === 'object') for (const key of EXPECT_FIELDS) if (key in expect) out[key] = expect[key];
  return out;
}

// ---- settle (spec 3.4) --------------------------------------------------------------------------

const DOM_KEY = 'belljar.act.dom';  // a NAME: Symbol arguments do not survive evaluate() serialization
// A MutationObserver in the isolated world: invisible to the page, writes nothing into it.
const armDomWatch = page => page.evaluate(name => {
  const key = Symbol.for(name);
  const w = globalThis[key] ??= {last: 0, observer: null};
  if (!w.observer && document.documentElement) {
    w.observer = new MutationObserver(() => {w.last = performance.now();});
    w.observer.observe(document.documentElement, {subtree: true, childList: true, characterData: true,
      attributes: true, attributeFilter: ['aria-expanded', 'aria-selected', 'aria-hidden', 'aria-checked',
        'hidden', 'disabled', 'value', 'checked', 'open']});
  }
  w.last = performance.now();
}, DOM_KEY).catch(() => {});
const domIdleMs = page => page.evaluate(name => {
  const w = globalThis[Symbol.for(name)];
  return w && w.observer ? performance.now() - w.last : 0;
}, DOM_KEY).catch(() => 0);

const remaining = session => Math.max(0, session.actionDeadline - Date.now());

async function settleNavigation(page, session, startCommits) {
  const nav = SETTLE.navigation;
  const deadline = Math.min(Date.now() + nav.domcontentloaded_ms, session.actionDeadline);
  // A navigation that has started but not committed would let waitForLoadState return for the OLD
  // document, so wait for the commit (or for the request to end without one, e.g. 204 or aborted).
  while (Date.now() < deadline) {
    if (session.navCommits > startCommits) break;
    if (session.navEndedAt && Date.now() - session.navEndedAt > 500) return;
    await sleep(25);
  }
  if (session.navCommits <= startCommits) return;
  if (remaining(session) < 200) return;
  await page.waitForLoadState('domcontentloaded', {timeout: Math.max(Math.min(deadline - Date.now(), remaining(session)), 200)}).catch(() => {});
  if (remaining(session) < 200) return;
  await settleLoaded(page, session.params.adaptive_ready, session.network, () => session.netInflight.size > 0,
    Math.min(nav.networkidle_ms, remaining(session)),
    () => (remaining(session) < 200 ? null : Math.min(nav.readable_ms, remaining(session))));
}

// After a load: network idle (or the adaptive readiness signal), then some readable text. `readableMs` is asked only after
// the first wait, and returns null to skip the second. Returns what waitReady said.
async function settleLoaded(page, adaptive, network, inflight, idleMs, readableMs) {
  let settled = false;
  if (adaptive) {
    settled = await require('./readiness.cjs').waitReady(page, network, idleMs, inflight);
  } else {
    try {await page.waitForLoadState('networkidle', {timeout: idleMs});}
    catch {network.wait_limit_reached = true;}
  }
  const timeout = readableMs();
  if (timeout === null) return settled;
  try {
    await page.waitForFunction(() => document.body && document.body.innerText.trim().length > 40, null, {timeout});
  } catch {network.readable_wait_limit_reached = true;}
  return settled;
}

// No shortcuts for sign-in, submissions, consent, payments, or a human-controlled browser.
function canSettleEarly(session, kind) {
  const guard = session.commit;
  return kind === 'click' && session.params.adaptive_ready === true && !session.params.connectionCookies &&
    !session.hadHandoff && !session.handoff && guard?.postOnly === true && guard.backgroundOk === true &&
    !guard.consent && !guard.loginMode;
}

async function settleQuiet(page, session, kind, startNav, startCommits) {
  const cap = SETTLE.quiet_cap_ms[kind] ?? 0;
  if (!cap) return;
  const windowMs = kind === 'type' || kind === 'type_secret' ? SETTLE.type_quiet_window_ms : SETTLE.quiet_window_ms;
  const started = Date.now();
  const deadline = Math.min(started + cap, session.actionDeadline);
  let checked = false;
  while (Date.now() < deadline) {
    if (session.navSeq !== startNav) return settleNavigation(page, session, startCommits);
    const net = session.netInflight.size === 0 ? Date.now() - session.lastNetAt : 0;
    if (!checked && Date.now() - started >= 900 && canSettleEarly(session, kind) &&
        await domIdleMs(page) >= windowMs) {
      checked = true;
      const budget = Math.min(900, deadline - Date.now());
      if (budget > 0) {
        const sample = {};
        await require('./readiness.cjs').waitReady(page, sample, budget, () => session.netInflight.size > 0);
        if (session.navSeq !== startNav) return settleNavigation(page, session, startCommits);
        if (sample.ready_early && await domIdleMs(page) >= windowMs) {
          if (session.navSeq !== startNav) return settleNavigation(page, session, startCommits);
          if (!sample.content_may_be_incomplete && !session.netInflight.size) return;
        }
        // The sample can outlast a request or start a navigation. Recompute quiet time.
        continue;
      }
    }
    if (net >= windowMs) {
      const dom = await domIdleMs(page);
      if (session.navSeq !== startNav) return settleNavigation(page, session, startCommits);
      if (dom >= windowMs && !session.netInflight.size && Date.now() - session.lastNetAt >= windowMs) return;
    }
    await sleep(50);
  }
}

async function settle(page, session, action, startNav, startCommits) {
  const kind = action.type;
  const navigationType = kind === 'click' || kind === 'back' || kind === 'navigate' || (kind === 'press' && NAV_KEYS.has(action.key)) ||
    (kind === 'type' && action.submit === true);
  if (navigationType && session.navSeq === startNav) {
    const t0 = Date.now();
    while (Date.now() - t0 < SETTLE.grace_ms && session.navSeq === startNav) await sleep(25);
  }
  if (session.navSeq !== startNav) return settleNavigation(page, session, startCommits);
  return settleQuiet(page, session, kind, startNav, startCommits);
}

// ---- primitives ---------------------------------------------------------------------------------

async function resolve(page, frame, session) {
  const action = frame.action;
  // The host's expect.url is the scrubbed URL it was shown, so compare against the scrubbed live URL.
  const redact = v2.makeRedactor(() => session.secrets);
  return v2.resolveRef(page, action.ref, {expect: cleanExpect(frame.expect), strict: frame.strict === true,
    normalizeUrl: session.secrets.size ? url => v2.redactUrl(redact, url) : undefined});
}

const forbiddenTyping = node => node.input_type === 'password' || node.sensitive_prefilter !== false;

// What covers the target, as a fixed vocabulary plus a short escaped-by-the-host name (page-controlled
// text, capped; the container scrubs typed secrets from it).
async function coverOf(session, handle) {
  try {
    const found = await handle.evaluate(el => {
      const attr = (node, name) => Element.prototype.getAttribute.call(node, name) || '';
      const rect = el.getBoundingClientRect();
      const top = document.elementFromPoint(rect.left + rect.width / 2, rect.top + rect.height / 2);
      if (!top || top === el || el.contains(top)) return null;
      let role = 'overlay', name = '';
      for (let node = top, depth = 0; node && depth < 12; node = node.parentElement, depth++) {
        const explicit = attr(node, 'role').toLowerCase();
        if (explicit === 'dialog' || explicit === 'alertdialog' || attr(node, 'aria-modal') === 'true' ||
            node.localName === 'dialog') {
          role = explicit === 'alertdialog' ? 'alertdialog' : 'dialog';
          name = attr(node, 'aria-label') || (node.querySelector('h1,h2,h3,[role=heading]') || {}).textContent || '';
          break;
        }
      }
      if (!name) name = attr(top, 'aria-label') || top.textContent || '';
      // How many controls the covering dialog (or the covering element) holds in the LIGHT DOM, and whether it holds an open shadow root:
      // the host tells the agent whether it can dismiss the cover itself or must ask the user (limitation).
      const dialogOf = node => { for (; node; node = node.parentElement) {
        const explicit = attr(node, 'role').toLowerCase();
        if (explicit === 'dialog' || explicit === 'alertdialog' || attr(node, 'aria-modal') === 'true' || node.localName === 'dialog') return node;
      } return null; };
      // A scrim (backdrop) that CONTAINS the dialog is the common shape: the point under the target hits the scrim, the dialog is inside it.
      const innerDialog = role === 'overlay' ? Element.prototype.querySelector.call(top, '[role=dialog],[role=alertdialog],[aria-modal=true],dialog') : null;
      if (innerDialog) {
        role = attr(innerDialog, 'role').toLowerCase() === 'alertdialog' ? 'alertdialog' : 'dialog';
        name = attr(innerDialog, 'aria-label') || (Element.prototype.querySelector.call(innerDialog, 'h1,h2,h3,[role=heading]') || {}).textContent || name;
      }
      const scope = innerDialog || (role === 'overlay' ? null : dialogOf(top)) || top;
      let controls = 0;
      const all = sel => Element.prototype.querySelectorAll.call(scope, sel);
      for (const control of all('button,a[href],input:not([type=hidden]),select,textarea,[role=button],[role=link],[role=radio],[role=checkbox],[role=switch]'))
        if (control.getClientRects().length) controls++;
      let shadow = false;
      const shadowOf = Object.getOwnPropertyDescriptor(Element.prototype, 'shadowRoot').get;
      for (const host of [scope, ...all('*')]) if (shadowOf.call(host)) { shadow = true; break; }
      return {role, name: String(name).replace(/\s+/g, ' ').trim().slice(0, 80), controls: Math.min(controls, 99), shadow};
    });
    if (!found) return null;
    return {role: found.role, name: v2.makeRedactor(() => session.secrets)(found.name),
      ...(Number.isInteger(found.controls) ? {controls: found.controls} : {}), ...(typeof found.shadow === 'boolean' ? {shadow: found.shadow} : {})};
  } catch { return null; }
}

async function doClick(page, session, frame, handles) {
  const r = await resolve(page, frame, session);
  if (!r.ok) return fail(r.error_kind);
  handles.push(r.handle);
  if (r.node.input_type === 'file') return fail('field_forbidden');
  try {
    await r.handle.click({timeout: Math.min(OBSCURED_PROBE_MS, remaining(session)), noWaitAfter: true});
  } catch (error) {
    if (kindOf(error) === 'obscured') {
      const covered = await coverOf(session, r.handle);
      return {...fail('obscured'), ...(covered ? {covered_by: covered} : {})};
    }
    if (kindOf(error) !== 'timeout') throw error;
    // Slow to settle (animating, still loading): give it the long wait before giving up.
    await r.handle.click({timeout: Math.min(CLICK_TIMEOUT_MS, remaining(session)), noWaitAfter: true});
  }
  return {outcome: 'done'};
}

// Fingerprinted facts of the target: a text input, a textarea, or an editable element that is not itself a control.
const TYPABLE_INPUT_TYPES = new Set(['', 'text', 'email', 'tel', 'password', 'search', 'url', 'number', 'date', 'month', 'week', 'time', 'datetime-local']);
const CONTROL_ROLES = new Set(['button', 'link', 'clickable', 'menuitem', 'menuitemcheckbox', 'menuitemradio', 'tab', 'checkbox', 'radio', 'switch', 'option']);
function typableNode(node) {
  const tag = String(node.tag || '').toLowerCase();
  if (tag === 'input') return TYPABLE_INPUT_TYPES.has(String(node.input_type || '').toLowerCase());
  if (tag === 'textarea') return true;
  if (['button', 'a', 'summary', 'select', 'label'].includes(tag)) return false;
  return node.contenteditable === true && !CONTROL_ROLES.has(String(node.role || '').toLowerCase());
}
// The same judgement on the live element (runs in the page; stringified, so no closures).
function typableInPage(el) {
  const tag = el.localName, role = (Element.prototype.getAttribute.call(el, 'role') || '').toLowerCase();
  const types = ['', 'text', 'email', 'tel', 'password', 'search', 'url', 'number', 'date', 'month', 'week', 'time', 'datetime-local'];
  if (tag === 'input') return types.includes(String(el.type || '').toLowerCase());
  if (tag === 'textarea') return true;
  if (['button', 'a', 'summary', 'select', 'label'].includes(tag)) return false;
  const controls = ['button', 'link', 'clickable', 'menuitem', 'menuitemcheckbox', 'menuitemradio', 'tab', 'checkbox', 'radio', 'switch', 'option'];
  const editable = Element.prototype.hasAttribute.call(el, 'contenteditable') && (Element.prototype.getAttribute.call(el, 'contenteditable') || '').toLowerCase() !== 'false';
  return editable && !controls.includes(role);
}

// Does the keyboard really reach the element the host judged? The page's own onfocus handler can move the focus (an input whose onfocus focuses a
// Buy-now button turns the next Space or Enter into a click on that button). Runs in the page (stringified: no closures). Allowed: the element
// itself, nothing focused (body), or a text field INSIDE it (a widget that hands the focus to its own inner input).
function focusOkInPage(el) {
  const root = el.getRootNode(), active = root && root.activeElement;
  if (!active || active === el) return true;
  const name = active.localName;
  if (name === 'body' || name === 'html') return true;
  if (!el.contains(active)) return false;
  const types = ['', 'text', 'email', 'tel', 'password', 'search', 'url', 'number', 'date', 'month', 'week', 'time', 'datetime-local'];
  if (name === 'input') return types.includes(String(active.type || '').toLowerCase());
  return name === 'textarea';
}
const hasFocus = handle => handle.evaluate(focusOkInPage).catch(() => false);

// Enter and Space ACTIVATE what has focus (a button click, an implicit form submit). A global keyboard press is one indivisible browser call, so a
// keydown handler that moves the focus to a Buy-now button would hand it the keypress too. These two keys go out as the browser's own three events
// (rawKeyDown, char, keyUp) with the focus re-checked after the keydown handlers ran and BEFORE the char event that activates. Returns false (and
// sends nothing more) when the focus moved. Without a CDP session (unit tests) it is the plain press, already checked once before the key.
const ACTIVATION_KEYS = {Enter: {key: 'Enter', code: 'Enter', vk: 13, text: '\r'}, Space: {key: ' ', code: 'Space', vk: 32, text: ' '}};
async function pressChecked(page, session, handle, key) {
  const def = Object.hasOwn(ACTIVATION_KEYS, key) ? ACTIVATION_KEYS[key] : null;
  let cdp = null;
  if (def && session && typeof session.cdp === 'function') cdp = await session.cdp().catch(() => null);
  if (!cdp) { await page.keyboard.press(key); return true; }
  const base = {key: def.key, code: def.code, windowsVirtualKeyCode: def.vk, nativeVirtualKeyCode: def.vk};
  await cdp.send('Input.dispatchKeyEvent', {type: 'rawKeyDown', ...base});
  if (!(await hasFocus(handle))) {
    await cdp.send('Input.dispatchKeyEvent', {type: 'keyUp', ...base}).catch(() => {});
    return false;
  }
  await cdp.send('Input.dispatchKeyEvent', {type: 'char', text: def.text, unmodifiedText: def.text, ...base});
  await cdp.send('Input.dispatchKeyEvent', {type: 'keyUp', ...base});
  return true;
}

// Would a pointer land on the field? `fill()` and `selectOption()` only check visible/enabled/editable, so a field under a modal, a date
// picker or a cookie layer was "typed" (the page never saw it). Probed like a click: across the middle of the field, the first point that
// hits the field (or its own content, an ancestor, or a <label> of it) is enough. Runs in the page; stringified, so no closures.
function hitInPage(el) {
  const rect = el.getBoundingClientRect();
  if (!rect.width || !rect.height) return true;            // nothing to aim at: fill()'s own visibility check speaks
  const root = el.getRootNode();
  const at = root && typeof root.elementFromPoint === 'function' ? root : document;
  const labelOf = Object.getOwnPropertyDescriptor(HTMLLabelElement.prototype, 'control').get;
  let probed = false;
  for (const fx of [0.5, 0.25, 0.75]) {
    const top = at.elementFromPoint(rect.left + rect.width * fx, rect.top + rect.height / 2);
    if (!top) continue;                                    // outside the viewport
    probed = true;
    if (top === el || el.contains(top) || top.contains(el)) return true;
    const label = top.closest('label');
    if (label && labelOf.call(label) === el) return true;
  }
  return !probed;
}
async function obscuredField(session, handle) {
  try { await handle.scrollIntoViewIfNeeded({timeout: FIELD_TIMEOUT_MS}); } catch { /* not scrollable: probe where it is */ }
  if (await handle.evaluate(hitInPage).catch(() => true)) return null;
  // A sticky header or a floating bar can sit over a field the browser calls visible: centred, it is usually free.
  await handle.evaluate(el => el.scrollIntoView({block: 'center', inline: 'center'})).catch(() => {});
  if (await handle.evaluate(hitInPage).catch(() => true)) return null;
  const covered = await coverOf(session, handle);
  return {...fail('obscured'), ...(covered ? {covered_by: covered} : {})};
}
const VALUE_SETTLE_MS = 150;   // a page that resets the field on input does it in its own handler or the next frame
function valueInPage(el) { return String(('value' in el ? el.value : el.textContent) ?? ''); }
const valueOf = handle => handle.evaluate(valueInPage).catch(() => null);
// The field's own value did not change: did the page move the typing somewhere else? A combobox trigger whose focus handler opens a popover and
// focuses the popover's own input (Google Flights' "Where to?" -> "Where else?") receives nothing itself; the text is in the popover input.
// True only when the focused element is ANOTHER visible text field (input, textarea or contenteditable, never a password field) that now holds
// the typed text. Runs in the page (stringified: no closures); only a boolean leaves it.
function focusShiftedInPage(el, typed) {
  const want = String(typed).trim().toLowerCase();
  if (!want) return false;
  let active = document.activeElement;
  for (let depth = 0; active && active.shadowRoot && active.shadowRoot.activeElement && depth < 8; depth++) active = active.shadowRoot.activeElement;
  if (!active || active === el || active === document.body || el.contains(active)) return false;
  const tag = active.localName;
  const types = ['', 'text', 'email', 'tel', 'search', 'url', 'number', 'date', 'month', 'week', 'time', 'datetime-local'];
  const editable = Element.prototype.hasAttribute.call(active, 'contenteditable')
    && (Element.prototype.getAttribute.call(active, 'contenteditable') || '').toLowerCase() !== 'false';
  if (!((tag === 'input' && types.includes(String(active.type || '').toLowerCase())) || tag === 'textarea' || editable)) return false;
  // Never a field for a card, a one-time code or a password, nor one that masks what is typed: the agent must not be told such a field
  // took its text.
  const auto = String(Element.prototype.getAttribute.call(active, 'autocomplete') || '').toLowerCase();
  if (/(^|\s)(cc-|one-time-code|current-password|new-password)/.test(auto)) return false;
  const rect = active.getBoundingClientRect(), style = getComputedStyle(active);
  if (!rect.width || !rect.height || style.visibility === 'hidden' || style.display === 'none') return false;
  const masked = style.webkitTextSecurity || style.getPropertyValue && style.getPropertyValue('-webkit-text-security');
  if (masked && masked !== 'none') return false;
  const held = String((tag === 'input' || tag === 'textarea' ? active.value : active.textContent) ?? '').toLowerCase();
  return held.includes(want);
}

async function doType(page, session, frame, handles) {
  const action = frame.action;
  const text = action.text;
  if (typeof text !== 'string' || !text.length || text.length > 256) return fail('browser_failure');
  // Defence in depth (the host refuses these too): a line break typed with `keys` is an Enter key and a tab moves the focus.
  if (/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/.test(text)) return fail('browser_failure');
  const r = await resolve(page, frame, session);
  if (!r.ok) return fail(r.error_kind);
  handles.push(r.handle);
  if (forbiddenTyping(r.node)) return fail('field_forbidden'); // defence in depth; the host refuses first
  // Only text fields take typed text. Typed with `keys`, a button, a link, a summary or a submit input is ACTIVATED by the space or the Enter
  // that follows its focus (the default `clear` used to hide that: fill('') fails on a control). Judged on the fingerprinted facts AND on the live
  // element right before the keys go in (the page could have swapped it between the snapshot and now).
  if (!typableNode(r.node)) return fail('not_editable');
  if (!(await r.handle.evaluate(typableInPage).catch(() => false))) return fail('not_editable');
  const covered = await obscuredField(session, r.handle);
  if (covered) return covered;
  const before = await valueOf(r.handle);
  const clear = action.clear !== false;
  if (action.keys === true) {
    if (clear) await r.handle.fill('', {timeout: FIELD_TIMEOUT_MS});
    await r.handle.focus({timeout: FIELD_TIMEOUT_MS});
    if (!(await r.handle.evaluate(typableInPage).catch(() => false))) return fail('not_editable'); // re-checked AFTER the focus, before any key
    // One character at a time, the focus checked before EACH: an onfocus/onkeydown handler that moves the focus to a button must not receive
    // the next key. (ElementHandle.type() would send the whole text after one check.)
    for (const char of Array.from(text)) {
      if (!(await hasFocus(r.handle))) return fail('focus_changed');
      await page.keyboard.type(char);
      await sleep(40);
    }
  } else if (clear) {
    await r.handle.fill(text, {timeout: FIELD_TIMEOUT_MS});
  } else {
    const current = await r.handle.evaluate(el => ('value' in el ? el.value : el.textContent) ?? '');
    await r.handle.fill(String(current) + text, {timeout: FIELD_TIMEOUT_MS});
  }
  // The page must have kept something of it: unchanged and not what was typed means it threw the text away (a field it resets, an input
  // a widget re-renders). A page that reformats the value (a phone mask, a date) changed it, which counts.
  await sleep(VALUE_SETTLE_MS);
  const after = await valueOf(r.handle);
  const wanted = clear ? text : String(before ?? '') + text;
  let shifted = false;
  if (before !== null && after !== null && after === before && norm(after) !== norm(wanted)) {
    shifted = (await r.handle.evaluate(focusShiftedInPage, text).catch(() => false)) === true;
    if (!shifted) return fail('value_unchanged');
  }
  if (shifted) {
    // The typing went to another field. It is reported, and a submit is NOT sent: Enter would go to an element the host never judged.
    if (action.submit === true) return fail('focus_changed');
    return {outcome: 'done', focus_shifted: true};
  }
  if (action.submit === true) {
    await r.handle.focus({timeout: FIELD_TIMEOUT_MS});
    if (!(await hasFocus(r.handle))) return fail('focus_changed');  // Enter goes to the focused element: it must be the one the host judged
    if (!(await pressChecked(page, session, r.handle, 'Enter'))) return fail('focus_changed');  // ... and again after the keydown handlers ran
  }
  return {outcome: 'done'};
}

async function doSelect(page, session, frame, handles) {
  const action = frame.action;
  if (typeof action.option !== 'string' || !action.option || action.option.length > 200) return fail('browser_failure');
  const r = await resolve(page, frame, session);
  if (!r.ok) return fail(r.error_kind);
  handles.push(r.handle);
  if (r.node.tag !== 'select') return fail('not_editable'); // custom listboxes need click actions
  const covered = await obscuredField(session, r.handle);
  if (covered) return covered;
  const options = await r.handle.evaluate(el =>
    Array.from(el.options, (o, i) => ({i, label: o.label || o.textContent, value: o.value, disabled: o.disabled})));
  const want = norm(action.option);
  const hit = options.find(o => !o.disabled && norm(o.label) === want) ??
    options.find(o => !o.disabled && norm(o.value) === want);
  if (!hit) return fail('option_not_found');
  await r.handle.selectOption({index: hit.i}, {timeout: FIELD_TIMEOUT_MS});
  return {outcome: 'done'};
}

async function doPress(page, session, frame, handles) {
  const action = frame.action;
  if (!KEYS.has(action.key)) return fail('browser_failure');
  if (action.ref === undefined || action.ref === null) {
    await page.keyboard.press(action.key);
    return {outcome: 'done'};
  }
  const r = await resolve(page, frame, session);
  if (!r.ok) return fail(r.error_kind);
  handles.push(r.handle);
  if (TYPING_KEYS.has(action.key) && forbiddenTyping(r.node)) return fail('field_forbidden');
  await r.handle.focus({timeout: FIELD_TIMEOUT_MS});
  if (!(await hasFocus(r.handle))) return fail('focus_changed');  // the key goes to the focused element: it must be the one the host judged
  if (!(await pressChecked(page, session, r.handle, action.key))) return fail('focus_changed');
  return {outcome: 'done'};
}

async function doScroll(page, session, frame, handles) {
  const action = frame.action;
  const arg = {sign: action.direction === 'up' ? -1 : 1, amount: action.amount === 'half' ? 0.5 : 0.9};
  if (action.ref === undefined || action.ref === null) {
    await page.evaluate(a => window.scrollBy(0, a.sign * a.amount * window.innerHeight), arg);
    return {outcome: 'done'};
  }
  const r = await resolve(page, frame, session);
  if (!r.ok) return fail(r.error_kind);
  handles.push(r.handle);
  await r.handle.evaluate((el, a) => {
    const style = getComputedStyle(el);
    const scrollable = el.scrollHeight > el.clientHeight + 1 && /(auto|scroll)/.test(style.overflowY);
    if (scrollable) el.scrollBy(0, a.sign * a.amount * el.clientHeight);
    else el.scrollIntoView({block: 'center'});
  }, arg);
  return {outcome: 'done'};
}

async function doWaitForText(page, session, frame) {
  const action = frame.action;
  const needle = norm(action.text);
  if (!needle || needle.length > 200) return fail('browser_failure');
  const timeout = Math.min(Math.max(Number(action.timeout_ms) || 10000, 100), 20000);
  const deadline = Date.now() + timeout;
  const site = session.params.site;
  const sameSiteFrame = f => f === page.mainFrame() || (site && sameSite(hostOf(f.url()), site, session.params.site_suffixes));
  for (;;) {
    for (const f of page.frames()) {
      if (f.isDetached() || !sameSiteFrame(f)) continue;
      try {
        const found = await f.evaluate(n => {
          const text = (document.body ? document.body.innerText : '').replace(/\s+/g, ' ').toLowerCase();
          return text.includes(n);
        }, needle);
        if (found) return {outcome: 'done'};
      } catch { /* frame navigating: try again */ }
    }
    if (Date.now() >= deadline) return fail('text_not_found');
    await sleep(200);
  }
}

async function doBack(page, session) {
  let known = null;
  try {known = await session.navigationHistory();} catch { /* fall back to the heuristic below */ }
  if (known) {
    const previous = known.entries[known.currentIndex - 1];
    if (!previous || previous.url === 'about:blank') return fail('no_history');
  }
  const url = page.url(), commits = session.navCommits;
  const response = await page.goBack({waitUntil: 'commit', timeout: 15000});
  // goBack() resolves null both for "no history" and for a same-document step: compare state.
  if (!known && response === null && page.url() === url && session.navCommits === commits) return fail('no_history');
  return {outcome: 'done'};
}

// Does `url` carry one of `secrets` in any spelling the scrubber knows (as typed, collapsed whitespace, percent- or form-encoded,
// any case), as written, after one or two rounds of percent-decoding (`+` as a space too), with %uXXXX escapes read, or in a
// punycode host? Splitting or re-encoding a value (base64) is not caught: that is a documented limit.
// Only values of at least URL_SECRET_MIN characters, and never a connection's cookie values (the site already holds those; a `1` or
// `en` would refuse half the addresses of a site).
const URL_SECRET_MIN = 4;
function urlCarriesSecret(url, secrets, exclude = new Set()) {
  const values = Array.from(secrets, String).filter(v => !exclude.has(v) && v.trim().length >= URL_SECRET_MIN);
  const sources = v2.secretSources(values);
  if (!sources.size) return false;
  const test = new RegExp([...sources].sort((a, b) => b.length - a.length).map(src => `(?:${src})`).join('|'), 'i');
  const forms = new Set([url]);
  let current = url;
  for (let i = 0; i < 2; i++) {
    try { current = decodeURIComponent(current); } catch { current = unescape(current); }
    forms.add(current); forms.add(current.replace(/\+/g, ' '));
  }
  for (const form of [...forms]) forms.add(form.replace(/%u([0-9a-f]{4})/gi, (m, hex) => String.fromCharCode(parseInt(hex, 16))));
  try { forms.add(domainToUnicode(new URL(url).hostname)); } catch { /* unparsable: judged as written */ }
  for (const form of forms) if (test.test(v2.normalizeText(form)) || test.test(form)) return true;
  return false;
}

// Same-site navigate (BELLJAR_SITE_NAVIGATE; capability "navigate"). A plain GET of an address the host already judged (shape,
// host category, the exact registrable domain, the link rules). The request and every redirect hop go through the same route
// guard and redirect gate as a link click, with the same site test: an off-site or payment/sign-in/consent hop is never sent.
async function doNavigate(page, session, frame) {
  if (!(session.params.capabilities || []).includes('navigate')) return fail('browser_failure');
  const url = frame.action.url;
  if (typeof url !== 'string' || !url || url.length > 2048) return fail('browser_failure');
  let u;
  try { u = new URL(url); } catch { return fail('browser_failure'); }
  if (u.protocol !== 'https:' || u.username || u.password || (u.port && u.port !== '443')) return fail('browser_failure');
  // The host sends the canonical address it judged (guards.canonical_navigate_url): Chromium must load exactly that host and path.
  // A dot segment, an escaped letter or a host spelling it would rewrite means the address is not the one judged.
  const written = /^https:\/\/([^/?#]*)([^?#]*)/.exec(url);
  if (!written || written[1] !== u.hostname || u.hostname.endsWith('.') || written[2] !== u.pathname) return fail('browser_failure');
  // Defence in depth: the host judged the target, and the route guard and the redirect gate judge it again on the way out.
  if (!navVerdict(url, session.params, session).allowed) return fail('navigation_blocked');
  // A value typed in this session never leaves in an address. The host checks what IT knows; only the container holds what the
  // user typed in a handoff (session.secrets, never sent to the host).
  if (session.secrets && session.secrets.size && urlCarriesSecret(url, session.secrets, session.cookieValues)) return fail('secret_in_url');
  try {
    // No explicit referer: Chromium applies the current page's Referrer-Policy, as for a link click.
    await page.goto(url, {waitUntil: 'commit', timeout: 15000});
  } catch (error) {
    if (session.blockedNavigation) return fail('navigation_blocked');
    throw error;
  }
  return session.blockedNavigation ? fail('navigation_blocked') : {outcome: 'done'};
}

async function doTypeSecret(page, session, frame, handles) {
  const action = frame.action;
  let buffer = null;
  try {
    if (typeof action.secret_b64 !== 'string' || action.secret_b64.length > 2048) return fail('invalid_secret_file');
    buffer = Buffer.from(action.secret_b64, 'base64');
    const secret = buffer.toString('utf8');
    if (!secret.length || secret.length > 512) return fail('invalid_secret_file');
    const r = await resolve(page, frame, session);
    if (!r.ok) return fail(r.error_kind);
    handles.push(r.handle);
    if (!['input', 'textarea'].includes(r.node.tag) || r.node.input_type === 'file') return fail('secret_not_allowed');
    // Registered before it is typed: from this moment every string the container emits is scrubbed.
    session.secrets.add(secret);
    await v2.markSecretElement(r.handle);  // its value is never read again, whatever happens next
    await r.handle.fill(secret, {timeout: FIELD_TIMEOUT_MS});
    return {outcome: 'done'};
  } finally {
    if (buffer) buffer.fill(0);
    action.secret_b64 = '';  // the frame's copy; the host keeps no other
  }
}

const PRIMITIVES = {click: doClick, type: doType, select: doSelect, press: doPress, scroll: doScroll,
  wait_for_text: doWaitForText, back: doBack, type_secret: doTypeSecret, navigate: doNavigate};

// ---- entry point (hooks.act) -------------------------------------------------------------------

async function act(page, session, frame) {
  const action = frame.action;
  const primitive = action && typeof action.type === 'string' && Object.hasOwn(PRIMITIVES, action.type)
    ? PRIMITIVES[action.type] : null;
  if (!primitive) return fail('browser_failure');
  // This action's window. A timed-out action keeps running in the background; session.cjs refuses the next
  // act until it settles. The result's extras (blocked requests, blocked navigation, popup) are READ by
  // session.cjs when the frame is built, never here, so a late finish cannot swallow them.
  await recoverOwedErrorPage(session);  // an error page owed by the PREVIOUS act that arrived late
  session.actionDeadline = Date.now() + ACTION_BUDGET_MS;
  session.blockedNavigation = null;
  session.popup = null;
  // Chromium's own error page is not the site: a certificate warning has controls that load the page anyway. Only
  // leaving it is allowed. Refused here, not only hidden in the result: Tab and Enter reach a control without a ref.
  if (action.type !== 'back' && isErrorPage(page)) return fail('error_page');
  // Commit-click guard (5.3.1): see session_guards.cjs for the lifetime rules (fresh guard per flagged act,
  // login/OTP submit runs unguarded).
  armCommitGuard(session, frame.commit_guard === true, {loginSubmit: frame.login_submit === true, postOnly: frame.post_guard === true || session.params.researchOnly === true, consentClick: frame.consent_click === true,
    backgroundOk: frame.background_ok === true});
  session.abortedNavigation = false;
  const startNav = session.navSeq, startCommits = session.navCommits;
  const handles = [];
  let result;
  try {
    if (action.type !== 'wait_for_text') await armDomWatch(page);
    result = await primitive(page, session, frame, handles);
    if (result.outcome === 'done') await settle(page, session, action, startNav, startCommits);
  } catch (error) {
    result = fail(kindOf(error));
  } finally {
    for (const handle of handles) await handle.dispose().catch(() => {});
  }
  if (session.popupWork) await Promise.race([session.popupWork, sleep(Math.min(2500, remaining(session) + 500))]);
  // A blocked navigation can leave Chromium's error page as the page. Wait (briefly) for it to show up and go
  // back BEFORE the snapshot is taken, so the agent never sees chrome-error://chromewebdata/.
  if (session.blockedNavigation || session.abortedNavigation || session.errorDebt)
    await settleAbortedNavigation(page, session, remaining(session));
  if (session.recoveryWork) await Promise.race([session.recoveryWork, sleep(Math.min(10000, remaining(session) + 500))]);
  session.recoveryWork = null;
  return {...result};
}

module.exports = {settleLoaded, canSettleEarly, act, kindOf, cleanExpect, SETTLE, KEYS, settle, PRIMITIVES, ACTION_CAP_MS, ACTION_BUDGET_MS, typableInPage, typableNode, focusOkInPage, focusShiftedInPage};
