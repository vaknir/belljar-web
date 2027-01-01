// Session snapshot v2 (spec docs/design/session-mode-design.md section 4.1). See docs/design/snapshot-api.md.
//
// Two halves in one file:
//   * createDescriber / pageCollect / pageLookup / pageProbe run INSIDE the page, in Patchright's
//     isolated (utility) world. They are stringified into the page, so they must not close over
//     module scope. The only state they keep is a WeakMap<Element, id> inside that world; page
//     scripts cannot see it and nothing is ever written into the page DOM (no attributes, no
//     expandos, no listeners).
//   * collectSnapshot / resolveRef run in Node. They map (frame, document, local id) to a global
//     ref (e12 / t40) with a per-session monotonic counter. A ref is never reissued, so a ref
//     from an old document can only fail with stale_ref, never land on another element.
//
// Facts only: nothing here decides policy. Sensitive-field VALUES are never emitted (only
// `filled`), and the caller passes a redact() that scrubs typed secrets from every string.
const {createVisibility} = require('./visibility.cjs');

const MAX_NODES = 1500;
const MAX_TEXT = 300;
const MAX_PASSAGE = 6000;          // the whole paragraph behind a `text`, for reading only (see passageText)
const MAX_PASSAGES = 300_000;      // ... and all of them in one snapshot
const MAX_FRAMES = 6;
const MAX_FRAME_DEPTH = 3;
const MAX_FRAME_BYTES = 1_900_000; // headroom under the 2,000,000-byte frame cap
const OPTION_LIMIT = 25;           // options kept per large listbox/menu before collapsing

// ---------------------------------------------------------------------------------------------
// In-page code
// ---------------------------------------------------------------------------------------------

function createDescriber(V) {
  const getter = (proto, property) => Object.getOwnPropertyDescriptor(proto, property).get;
  const localNameOf = getter(Element.prototype, 'localName');
  const childNodesOf = getter(Node.prototype, 'childNodes');
  const parentOf = getter(Node.prototype, 'parentElement');
  const isConnectedOf = getter(Node.prototype, 'isConnected');
  const shadowRootOf = getter(Element.prototype, 'shadowRoot');       // OPEN roots only: a closed root answers null
  const queryAllInRoot = DocumentFragment.prototype.querySelectorAll;
  const rootById = DocumentFragment.prototype.getElementById;
  const labelControlOf = typeof HTMLLabelElement === 'undefined' ? null : getter(HTMLLabelElement.prototype, 'control');
  const getAttr = Element.prototype.getAttribute, hasAttr = Element.prototype.hasAttribute;
  const matchesSel = Element.prototype.matches, closestOf = Element.prototype.closest;
  const queryAll = Element.prototype.querySelectorAll;
  const getById = Document.prototype.getElementById;
  // Forms shadow their own methods/properties with named controls (LegacyOverrideBuiltIns), so
  // every access to a possibly-hostile element goes through the native accessors.
  const attr = (el, name) => getAttr.call(el, name);
  const has = (el, name) => hasAttr.call(el, name);
  const tag = el => localNameOf.call(el);
  const kids = node => Array.from(childNodesOf.call(node));
  // Typed secrets are scrubbed from the RAW text, before whitespace collapsing and before the length caps
  // (a secret with doubled spaces, or one straddling a cap, would otherwise survive). The patterns come
  // from the host side of this module for every collect call; the marks (elements that received a typed
  // secret) come from session_act.cjs. Both live in the isolated world, invisible to the page.
  // The host cleans text again after us (soft hyphens, zero-width characters and controls vanish, whitespace
  // collapses), which could REBUILD a secret we left in pieces. So matching is done on the text as the host
  // will see it: NFKC (fullwidth letters become ASCII), invisible characters removed, controls and every
  // Unicode space become one space. The output is that normalized text.
  // The host's one list (outbound.INVISIBLE): Default_Ignorable_Code_Point, U+FFF9 to U+FFFC and the Egyptian layout
  // controls. A variation selector or a filler between the letters of a secret must not stop the match.
  const INVISIBLE = /[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u202a-\u202e\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff0-\ufffc\u{13430}-\u{1343f}\u{1bca0}-\u{1bca3}\u{1d173}-\u{1d17a}\u{e0000}-\u{e0fff}]/gu;
  const CONTROL = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g;
  const scrub = (value, patterns = world().redact) => {
    if (!patterns.length || !value) return value;
    let out = String(value).normalize('NFKC').replace(INVISIBLE, '').replace(CONTROL, ' ').replace(/\s/g, ' ');
    // The marker itself is part of the alternation (first), so scrubbing is IDEMPOTENT: a second pass over
    // already scrubbed text leaves "[redacted]" alone even when the secret is a letter the marker contains.
    for (const re of patterns) out = out.replace(re, m => (m === '[redacted]' ? m : '[redacted]'));
    return out;
  };
  // URLs keep scheme and host (a rewritten host would be unparseable and never carries typed data).
  const scrubUrl = value => {
    const match = /^([a-z][a-z0-9+.-]*:\/\/[^/?#]*)([\s\S]*)$/i.exec(String(value));
    return match ? match[1] + scrub(match[2]) : scrub(value);
  };
  const keep = (value, n) => value.length > n ? value.slice(0, n) : value;  // truncation without scrubbing
  const norm = value => scrub(String(value ?? '')).replace(/\s+/g, ' ').trim();
  const cap = (value, n) => { value = scrub(value); return value.length > n ? value.slice(0, n) : value; };

  const SKIP = new Set(['script','style','noscript','template','head','meta','link','title','base',
    'datalist','canvas','audio','video','object','embed','source','track','map','area']);
  // With scripting disabled, the browser parses noscript as ordinary visible
  // markup. Keep the usual visibility, redaction and reference checks.
  if (globalThis.matchMedia?.('(scripting: none)').matches) SKIP.delete('noscript');
  const INLINE = new Set(['span','b','strong','em','small','sup','sub','abbr','time','i','u','mark','bdi','bdo']);
  const ROLES = new Set(['alert','alertdialog','application','article','banner','button','cell','checkbox',
    'columnheader','combobox','complementary','contentinfo','definition','dialog','directory','document',
    'feed','figure','form','grid','gridcell','group','heading','img','link','list','listbox','listitem',
    'log','main','marquee','math','menu','menubar','menuitem','menuitemcheckbox','menuitemradio',
    'navigation','none','note','option','presentation','progressbar','radio','radiogroup','region','row',
    'rowgroup','rowheader','scrollbar','search','searchbox','separator','slider','spinbutton','status',
    'switch','tab','table','tablist','tabpanel','term','textbox','timer','toolbar','tooltip','tree',
    'treegrid','treeitem']);
  const WIDGET_ROLES = new Set(['button','link','tab','option','menuitem','menuitemcheckbox',
    'menuitemradio','switch','checkbox','radio','combobox','listbox','slider','spinbutton','treeitem',
    'textbox','searchbox']);
  const CONTENT_ROLES = new Set(['button','link','tab','option','menuitem','menuitemcheckbox',
    'menuitemradio','heading','cell','gridcell','checkbox','radio','switch','treeitem','clickable']);
  const STATE_VOCAB = ['not-included','available','unavailable','disabled','included','excluded',
    'selected','sold-out','error','warning','success'];
  // Payment-field vocabulary. It is applied to FIELD-LIKE elements only (see describe), so a link, button, heading or sentence that merely
  // mentions a card or a validity date ("בתוקף עד 1.12.31", "credit available") is never a payment field; as a FIELD'S name, id,
  // label or placeholder the words below fail closed, bare ones included (a field labelled just "Expiry", "IBAN" or "תוקף" is a card
  // or bank field). Mirrored in src/belljar_web/guards.py (_CARD_FIELD): tests/test_guards.py pins the two against one table.
  const PAYMENT_NAME = new RegExp('\\b(card ?(number|no|num)|cardnum|(credit|debit)( card)?( number)?|cvv2?|cvc2?|cvn|csc|cryptogramme|' +
    'security code|expiry( date)?|expiration( date)?|expires|valid (thru|through)|exp ?(month|year|date|mm|yy)|expmonth|expyear|' +
    'iban|account number|cc ?(num|number|exp|csc|part ?\\d)|card ?part ?\\d|ccnumber|' +
    'n[ºo°]\\.? ?de tarjeta|vencimiento|c[oó]digo de seguridad|validade|n[ºo°]\\.? ?do cart[aã]o|kreditkarten ?nummer|pr[uü]fnummer|' +
    'sicherheitscode|codice di sicurezza|' +
    'n[uú]mero de tarjeta|tarjeta de cr[eé]dito|caducidad|num[eé]ro de carte|carte bancaire|' +
    'kartennummer|kreditkarte(nnummer)?|g[uü]ltig bis|ablaufdatum|numero di carta|carta di credito|scadenza|' +
    'n[uú]mero do cart[aã]o|cart[aã]o de cr[eé]dito)\\b|' +
    // (an alternative ending in an accented letter cannot use \\b in JS)
    '(?<![a-z])(date de )?validit[eé](?![a-z])|' +
    'מספר כרטיס|מס[\'\u05f3]? ?כרטיס|מספר אשראי|כרטיס אשראי|תוקף|שלוש ספרות|\\d ספרות|קוד אבטחה|מספר חשבון|' +
    // mm/yy but NOT dd/mm/yyyy, jj/mm/aaaa, gg/mm/aaaa, tt.mm.jjjj (a date of birth or a flight date is not an expiry date)
    '(?<![dgjt]{2}/)(?<![dgjt]{2} )(?<![dgjt]{2} / )mm ?[/ ] ?(yy|yyyy|aa|jj)', 'i');
  // A placeholder that is only digit groups or bullets ("1234 1234 1234 1234", "•••• ••••") is a card-number signal on its own.
  const CARD_PLACEHOLDER = /^\s*(?:(?:\d{4}[ -]){2,3}\d{1,4}|(?:[•*]{4}[ -]){1,3}[\d•*]{1,4})\s*$/;
  // camelCase ids (`creditCardNumber`) are split before matching; the haystack is then lowercased with `_ - . [ ]` turned into spaces.
  const hay = parts => parts.join(' ').replace(/([a-z0-9])([A-Z])/g, '$1 $2').toLowerCase().replace(/[_\-.\[\]]+/g, ' ');
  // Luhn check: a 13-19 digit value (spaces and dashes allowed) that passes it is a card number, whatever the field is called.
  const looksLikeCardNumber = value => {
    const digits = String(value).replace(/[ -]/g, '');
    if (!/^\d{13,19}$/.test(digits) || /[^\d -]/.test(String(value))) return false;
    let sum = 0;
    for (let i = 0; i < digits.length; i++) {
      let d = Number(digits[digits.length - 1 - i]);
      if (i % 2) {d *= 2; if (d > 9) d -= 9;}
      sum += d;
    }
    return sum % 10 === 0;
  };
  const FIELD_TYPES = new Set(['', 'text', 'email', 'tel', 'password', 'search', 'url', 'number', 'date', 'month', 'week', 'time', 'datetime-local']);
  const FIELD_ROLES = new Set(['textbox', 'searchbox', 'combobox', 'spinbutton']);
  const FIELD_SENSITIVE_TYPES = new Set(['password', 'hidden', 'file']);
  const OTP_NAME = /\b(otp|one ?time|verification code|security code|passcode|2fa|authenticat(or|ion) code|sms code|pin code)\b/i;
  const CONSENT_HINT = /cookie|consent|gdpr|onetrust|cmp|privacy/i;
  const HEX_RUN = /[0-9a-f]{8,}/;

  const KEY = Symbol.for('belljar.snapshot.v2');
  function world() {
    let w = globalThis[KEY];
    if (!w) {
      const bytes = new Uint8Array(12); crypto.getRandomValues(bytes);
      w = globalThis[KEY] = {token: Array.from(bytes, b => b.toString(16).padStart(2, '0')).join(''),
        next: 1, ids: new WeakMap(), byId: new Map(), redact: [], secretEls: new WeakSet()};
    }
    return w;
  }
  function lidOf(el) {
    const w = world();
    let id = w.ids.get(el);
    if (!id) {id = w.next++; w.ids.set(el, id); w.byId.set(id, new WeakRef(el));}
    return id;
  }
  const byId = id => getById.call(document, id);
  // Resolved src of a frame element (native getter; a relative src still names its host).
  const frameSrcGetters = ['HTMLIFrameElement', 'HTMLFrameElement'].map(n => {
    try {return Object.getOwnPropertyDescriptor(window[n].prototype, 'src').get;} catch {return null;}
  });
  const frameSrc = el => {
    for (const get of frameSrcGetters) {try {if (get) {const v = get.call(el); if (v) return String(v);}} catch {}}
    return attr(el, 'src') || '';
  };

  // ---- text helpers ----
  function svgTitle(svg) {
    for (const child of kids(svg)) if (child.nodeType === 1 && tag(child) === 'title') return norm(child.textContent);
    for (const use of Array.from(queryAll.call(svg, 'use'))) {
      const href = attr(use, 'href') || attr(use, 'xlink:href') || '';
      if (href.startsWith('#')) {
        const symbol = byId(href.slice(1));
        if (symbol) for (const child of kids(symbol))
          if (child.nodeType === 1 && tag(child) === 'title') return norm(child.textContent);
      }
    }
    return '';
  }
  // Text of the subtree for name-from-content and labels. Hidden descendants are skipped unless
  // includeHidden (aria-labelledby targets are read even when hidden, as the spec requires). With `drawn`, text a page hides from
  // the accessibility tree only (aria-hidden) but DRAWS on screen counts too: what the element visibly says.
  function contentText(root, includeHidden, budget = {n: 400}, drawn = false) {
    let out = '';
    const rootAssessment = includeHidden ? null : V.assess(root);
    for (const node of kids(root)) {
      if (budget.n-- <= 0) break;
      if (node.nodeType === 3) {
        // Whitespace-only nodes are separators between inline siblings.
        if (includeHidden || !node.data.trim() || !rootAssessment.textHidden(node)) {
          out += node.data;
          if (budget.parts && budget.parts.length <= 24 && node.data.trim()) budget.parts.push(node.data);
        }
      } else if (node.nodeType === 1) {
        const t = tag(node);
        if (SKIP.has(t) || t === 'select' || t === 'textarea' || t === 'input' || t === 'option') continue;
        if (!includeHidden && V.assess(node).removed) continue;
        if (!includeHidden && !drawn && attr(node, 'aria-hidden') === 'true') continue;
        const label = norm(attr(node, 'aria-label'));
        let piece;
        if (label) piece = label;
        else if (t === 'img') piece = attr(node, 'alt') || '';
        else if (t === 'svg') piece = svgTitle(node);
        else piece = contentText(node, includeHidden, budget, drawn);
        if (budget.parts && budget.parts.length <= 24 && (label || t === 'img' || t === 'svg') && piece.trim()) budget.parts.push(piece);
        const inline = INLINE.has(t) || t === 'a';
        out += inline ? piece : ' ' + piece + ' ';
      }
    }
    return out;
  }
  const referencedText = node => norm(attr(node, 'aria-label')) || norm(contentText(node, true));
  function idrefText(value) {
    if (!value) return '';
    return norm(value.split(/\s+/).map(id => {const node = byId(id); return node ? referencedText(node) : '';}).join(' '));
  }

  // ---- roles ----
  function explicitRole(el) {
    const role = attr(el, 'role');
    if (!role) return '';
    for (const token of role.toLowerCase().split(/\s+/)) if (ROLES.has(token)) return token;
    return '';
  }
  function inputType(el) {return String(el.type || 'text').toLowerCase();}
  function implicitRole(el, t) {
    if (t === 'a' || t === 'area') return has(el, 'href') ? 'link' : '';
    if (t === 'button' || t === 'summary') return 'button';
    if (t === 'select') return (el.multiple || el.size > 1) ? 'listbox' : 'combobox';
    if (t === 'textarea') return 'textbox';
    if (/^h[1-6]$/.test(t)) return 'heading';
    if (t === 'input') {
      const type = inputType(el);
      if (['button','submit','reset','image','file'].includes(type)) return 'button';
      if (type === 'checkbox' || type === 'radio') return type;
      if (type === 'range') return 'slider';
      if (type === 'number') return 'spinbutton';
      if (has(el, 'list')) return 'combobox';
      return type === 'search' ? 'searchbox' : 'textbox';
    }
    if (has(el, 'contenteditable') && attr(el, 'contenteditable').toLowerCase() !== 'false') return 'textbox';
    return '';
  }
  function roleOf(el) {
    const explicit = explicitRole(el);
    return explicit && explicit !== 'presentation' && explicit !== 'none' ? explicit : implicitRole(el, tag(el));
  }
  // null when the element is not interactive by structure.
  function structuralRole(el) {
    const t = tag(el), explicit = explicitRole(el);
    let native = false;
    if (t === 'a') native = has(el, 'href');
    else if (['button','select','textarea','summary'].includes(t)) native = true;
    else if (t === 'input') native = String(attr(el, 'type') || '').toLowerCase() !== 'hidden';
    else if (has(el, 'contenteditable') && attr(el, 'contenteditable').toLowerCase() !== 'false') native = true;
    const widget = WIDGET_ROLES.has(explicit) || (explicit === 'gridcell' && has(el, 'tabindex'));
    return native || widget ? roleOf(el) || explicit : null;
  }
  function isClickable(el, assessment) {
    const t = tag(el);
    if (t === 'body' || t === 'html' || assessment.style.cursor !== 'pointer') return false;
    const parent = parentOf.call(el);
    return !(parent && V.assess(parent).style.cursor === 'pointer');
  }

  // ---- icons ----
  const classTokens = el => String(attr(el, 'class') || '').toLowerCase().split(/\s+/).filter(Boolean);
  const iconClass = token => /^(icon|ico|fa|glyph|svg)[-_]/.test(token);
  function hintToken(raw) {
    const lowered = String(raw ?? '').toLowerCase();
    if (HEX_RUN.test(lowered)) return '';
    const token = lowered.replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 32).replace(/-+$/, '');
    return token && !HEX_RUN.test(token) ? token : '';
  }
  function baseName(url) {
    if (!url || /^data:/i.test(url)) return '';
    let name = url.split(/[?#]/)[0].split('/').pop() || '';
    try {name = decodeURIComponent(name);} catch {}
    return name.replace(/\.[a-z0-9]{2,5}$/i, '');
  }
  function classState(el) {
    const found = [];
    for (const token of classTokens(el)) {
      const padded = '-' + token.replace(/_/g, '-') + '-';
      for (const word of STATE_VOCAB) if (padded.includes('-' + word + '-') && !found.includes(word)) found.push(word);
    }
    // not-included implies included/excluded are noise
    return (found.includes('not-included') ? found.filter(w => w !== 'included') : found).slice(0, 3);
  }
  // A text node's own element rarely carries the row's state: Etihad's fare features put
  // `unavailable-characteristic` on the <li> while the text lives two <div>s down (the red-cross icon
  // is a sibling). When the own element has no state class, use the nearest enclosing row/list item.
  const ROW = 'li, tr, [role="listitem"], [role="row"], [role="option"], [role="menuitem"], [role="treeitem"]';
  function classStateOrRow(el) {
    const own = classState(el);
    if (own.length) return own;
    const row = typeof el.closest === 'function' ? el.closest(ROW) : null;
    return row && row !== el ? classState(row) : [];
  }
  function maskUrl(style) {
    for (const value of [style.maskImage, style.webkitMaskImage, style.backgroundImage]) {
      const match = /url\(\s*["']?([^"')]+)/.exec(value || '');
      if (match) {const base = baseName(match[1]); if (base) return base;}
    }
    return '';
  }
  function isIconCandidate(el) {
    const t = tag(el);
    if (t === 'img' || t === 'svg') return true;
    if (t !== 'i' && t !== 'span') return false;
    if (ownText(el)) return false;
    return classTokens(el).some(iconClass) || !!maskUrl(V.assess(el).style);
  }
  function iconInfo(el) {
    const t = tag(el), hints = [];
    const add = raw => {const token = hintToken(raw); if (token && !hints.includes(token) && hints.length < 3) hints.push(token);};
    let name = '';
    if (t === 'img') {
      add(baseName(attr(el, 'src') || ''));
      name = attr(el, 'alt') || attr(el, 'title') || '';
    } else if (t === 'svg') {
      for (const use of Array.from(queryAll.call(el, 'use'))) {
        const href = attr(use, 'href') || attr(use, 'xlink:href') || '';
        if (href.includes('#')) add(href.split('#').pop());
      }
      classTokens(el).filter(iconClass).forEach(add);
      name = svgTitle(el) || attr(el, 'aria-label') || '';
    } else {
      classTokens(el).filter(iconClass).forEach(add);
      add(maskUrl(V.assess(el).style));
      name = attr(el, 'aria-label') || attr(el, 'title') || '';
    }
    name = cap(norm(name), 60);
    return hints.length || name ? {name, hint: hints} : null;
  }
  // Icons inside a node. Nested interactive nodes keep their own; with !deep, descendants that own
  // text are separate nodes too. Found icon elements are marked absorbed (not emitted again).
  function collectIcons(root, absorbed, deep) {
    const icons = [], stack = kids(root).reverse();
    let steps = 0;
    while (stack.length && steps++ < 400 && icons.length < 3) {
      const node = stack.pop();
      if (node.nodeType !== 1) continue;
      const t = tag(node);
      if (SKIP.has(t) || t === 'iframe' || V.assess(node).removed) continue;
      if (isIconCandidate(node)) {
        absorbed.add(node);
        const info = iconInfo(node);
        if (info) icons.push(info);
        continue;
      }
      if (structuralRole(node)) continue;
      if (!deep && !INLINE.has(t) && ownText(node)) continue;
      stack.push(...kids(node).reverse());
    }
    return icons;
  }

  // ---- directly owned text; inline children merge in ----
  const ownCache = new Map();
  const spaceOnly = el => kids(el).some(node => node.nodeType === 3 && node.data !== '' && !node.data.trim());
  let gaps = 0;   // how many such spaces ownText has added
  // A typed code shown in two groups ("123<span>&nbsp;</span>456") is still that code. `close` are the words of `value` without such
  // added spaces. It is searched as if the spaces inside a secret were optional, so it finds all that was found in `value`. When it finds
  // more, this is the redacted text, else `value`.
  const withoutSplitSecret = (value, close) => {
    const found = scrub(close, world().redactClose), squash = text => text.replace(/\s/g, '');
    return found.includes('[redacted]') && squash(found) !== squash(value) ? found.replace(/\s+/g, ' ').trim() : value;
  };
  function ownText(el, ancestorStruck, close = false) {
    if (ancestorStruck === undefined && !close && ownCache.has(el)) return ownCache.get(el);
    const assessment = V.assess(el);
    const struckHere = ancestorStruck || assessment.struck, had = gaps;
    let out = '';
    for (const node of kids(el)) {
      if (node.nodeType === 3) {
        if (node.data.trim() && !assessment.textHidden(node)) out += node.data;
      } else if (node.nodeType === 1) {
        const t = tag(node);
        if (t === 'br') {out += ' '; continue;}
        if (!INLINE.has(t) || SKIP.has(t) || structuralRole(node)) continue;
        const child = V.assess(node);
        if (child.removed || isIconCandidate(node)) continue;
        const inner = norm(ownText(node, struckHere, close));
        // An element that holds only the space between two words ("20<span>&nbsp;</span>November") is that space.
        if (inner) out += child.struck && !struckHere ? ' ~~' + inner + '~~ ' : ' ' + inner + ' ';
        else if (!close && spaceOnly(node)) {out += ' '; gaps++;}
      }
    }
    if (ancestorStruck !== undefined || close) return close ? out : norm(out);
    let text = norm(out);
    if (gaps > had && world().redact.length) text = withoutSplitSecret(text, ownText(el, undefined, true));
    ownCache.set(el, text);
    return text;
  }
  const isMerged = el => INLINE.has(tag(el)) && !structuralRole(el) && !isIconCandidate(el);

  // ---- the whole passage, for reading ----
  // ownText leaves out what has a node of its own: a link, and phrasing outside INLINE (<code>). A sentence then reads "The station
  // combines the American and the Soviet .". The passage is every visible word in reading order, spaced as the page spaces it. It
  // is a second field: guards, deltas and refs keep reading `text`.
  const PHRASING = new Set([...INLINE, 'code','kbd','samp','var','q','cite','dfn','s','del','ins','data','tt','font','a']);
  const PASSAGE_CHILDREN = 12_000;
  const edge = value => parseFloat(value) > 0;
  const inPassage = node => {
    const role = structuralRole(node);
    return role ? role === 'link' && !has(node, 'contenteditable') : PHRASING.has(tag(node));   // typed text in a link is not page text
  };
  // Does an element hold words that its `text` leaves out? After a look at its first children it is assumed to.
  const leavesOut = (el, look = {n: 50}) => kids(el).some(node => node.nodeType === 1 && inPassage(node) &&
    (look.n-- <= 0 || !INLINE.has(tag(node)) || structuralRole(node) || leavesOut(node, look)));
  // A text node's words, null when they are hidden. Measured once: every element around it can ask.
  const wordsIn = new WeakMap();
  const visibleWords = (node, assessment) => {
    if (!wordsIn.has(node)) wordsIn.set(node, assessment.textHidden(node) ? null : node.data.replace(/\s+/g, ' '));
    return wordsIn.get(node);
  };
  // `read` is one reading of one passage. It stops for good at read.max characters (`full`), or after read.n children or 150 levels (`cut`).
  //   said    never more than the characters read so far take in the passage
  //   spent   never less, so what ends at `spent` <= the passage's length stands in it
  //   inside  element -> [spent at its start, at its end] of those whose words were read
  //   trace   where the words stand, for the layout pass (snapshot_v3.cjs wordsHidden): ">2" goes into the element's child element 2,
  //           "t0" is its text child 0 (blank ones are not counted), "<" goes back
  function passageText(el, read, ancestorStruck = false, depth = 0) {
    if (depth > 150) {read.cut = true; return '';}   // as deep as the page is walked
    const assessment = V.assess(el), struckHere = ancestorStruck || assessment.struck, {trace} = read;
    let out = '', elements = 0, texts = 0;
    const add = (piece, extra = 0) => {out += piece; read.spent += extra;};
    for (const node of kids(el)) {
      if (read.said > read.max) read.full = true;
      if (read.full || read.cut) break;
      if (read.n-- <= 0) {read.cut = true; break;}
      if (node.nodeType === 3) {
        // The space between two inline pieces can be a text node of its own, which has no visible box to judge.
        if (!node.data.trim()) {add(' ', 1); continue;}
        const at = texts++, words = visibleWords(node, assessment);
        if (words === null) continue;
        // A lone zero-width space has no box and no word.
        if (words.replace(INVISIBLE, '').trim()) trace.push('t' + at);
        add(words.slice(0, read.max + 1), words.length);
        if (words.length > read.max + 1) read.full = true;
        read.said += words.trim().length;
      } else if (node.nodeType === 1) {
        const at = elements++, t = tag(node);
        if (t === 'br') {add(' ', 1); continue;}
        if (SKIP.has(t) || !inPassage(node)) continue;
        const child = V.assess(node);
        if (child.removed || isIconCandidate(node)) continue;
        const {style} = child, inline = style.display === 'inline' && (!style.cssFloat || style.cssFloat === 'none');
        const struck = child.struck && !struckHere ? ' ~~' : '';
        const before = (inline && !edge(style.marginLeft) && !edge(style.paddingLeft) ? '' : ' ') + struck;
        const after = (struck && '~~ ') + (inline && !edge(style.marginRight) && !edge(style.paddingRight) ? '' : ' ');
        const from = trace.length, start = read.spent;
        trace.push('>' + at);
        read.spent += before.length;   // it stands before the words of the elements inside, too
        const inner = passageText(node, read, struckHere, depth + 1);
        if (trace.length > from + 1) trace.push('<'); else trace.length = from;   // no word in it
        if (!inner.trim()) {if (inner) add(' ', 1); continue;}
        add(before + (struck ? inner.trim() : inner) + after, after.length);
        read.inside.set(node, [start, read.cut || read.full ? Infinity : read.spent]);
      }
    }
    return out;
  }
  // Does a typed secret stand in redacted text with spaces or strike marks between its letters, however the page draws them apart?
  const splitSecretIn = text => [text, text.replace(/~~/g, '')].some(words => {
    const bare = words.replace(/\s+/g, '');
    return world().redactBare.some(re => (bare.match(re) || []).some(found => found.toLowerCase() !== '[redacted]'));
  });
  // {text, cut, words, trace} of an element whose `text` is not the whole story, {refused} when it has no passage although its `text`
  // leaves words out, else null. `page`: the characters and children the page's passages have left, and the elements refused before.
  function passageOf(el, text, maxText, max, page) {
    if (text.length <= maxText && !kids(el).some(node => node.nodeType === 1)) return null;
    if (tag(el) === 'details' && !el.open) return null;   // closed: only its summary shows, which has its own node
    const none = () => (leavesOut(el) ? {refused: true} : null);
    if (page.refused.has(el) || page.children <= 0) return none();
    // With typed secrets a little more is read than is kept: where reading stops, the last characters can be the start of one.
    const {longest = 0} = world(), n = Math.min(PASSAGE_CHILDREN, page.children);
    const read = {n, max: max + longest, said: 0, spent: 0, cut: false, full: false, inside: new Map(), trace: []};
    const raw = passageText(el, read), stopped = read.cut || read.full;
    page.children -= n - Math.max(read.n, 0);
    if (read.cut && n < PASSAGE_CHILDREN) return none();   // the page's allowance ended in the middle
    let whole = norm(raw);
    const changed = longest > 0 && whole !== raw.replace(/\s+/g, ' ').trim();
    if (longest && splitSecretIn(whole)) return none();
    if (longest && stopped) {
      let end = whole.length;
      for (let left = longest; end > 0 && left > 0; end--) if (!/[\s~]/.test(whole[end - 1])) left--;
      whole = whole.slice(0, end).trim();
    }
    if (stopped && whole.length <= Math.min(text.length, maxText)) return none();   // it says no more than `text` does
    if (!whole || (whole === text && text.length <= maxText)) return null;
    const said = whole.slice(0, max), cut = stopped || whole.length > max, words = new Set();
    const fits = said.length <= page.chars;
    for (const [node, [start, end]] of read.inside) {
      // Only what stands in the passage to its last word needs no node of its own for reading. Redaction moves words: then nothing is sure.
      if (fits && (!cut || (!changed && end <= said.length))) words.add(node);
      else if (!fits || start <= said.length) page.refused.add(node);   // what was read once is not read again at every level
    }
    if (!fits) return none();
    page.chars -= said.length;
    return {text: said, cut, words, trace: read.trace.join('')};
  }

  // ---- accessible name (simplified accname 1.2; first non-empty wins) ----
  function labelText(el) {
    const labels = el.labels;
    if (!labels || !labels.length) return '';
    return norm(Array.from(labels).map(label => contentText(label, false)).join(' '));
  }
  // An accessible name can BE the content: a result row whose aria-label reads out the whole itinerary (Google Flights: price, airline,
  // both times, duration, every layover) runs to 300-450 characters. The host decides how much of it a line shows.
  const NAME_CHARS = 500;
  function accName(el, role, label, parts) {
    const t = tag(el);
    let value = idrefText(attr(el, 'aria-labelledby'));
    if (value) return cap(value, NAME_CHARS);
    value = norm(attr(el, 'aria-label'));
    if (value) return cap(value, NAME_CHARS);
    if (t === 'input') {
      const type = inputType(el);
      if (['button','submit','reset'].includes(type)) {
        value = norm(attr(el, 'value')) || (type === 'submit' ? 'Submit' : type === 'reset' ? 'Reset' : '');
        if (value) return cap(value, NAME_CHARS);
      } else if (type === 'image') {
        value = norm(attr(el, 'alt')) || norm(attr(el, 'value')) || 'Submit';
        return cap(value, NAME_CHARS);
      }
    }
    if (label) return cap(label, NAME_CHARS);
    if (t === 'img') {value = norm(attr(el, 'alt')); if (value) return cap(value, NAME_CHARS);}
    if (t === 'svg') {value = svgTitle(el); if (value) return cap(value, NAME_CHARS);}
    if (t === 'fieldset' || t === 'table') {
      const wanted = t === 'fieldset' ? 'legend' : 'caption';
      for (const child of kids(el)) if (child.nodeType === 1 && tag(child) === wanted) {
        value = norm(contentText(child, false)); if (value) return cap(value, NAME_CHARS);
      }
    }
    if (CONTENT_ROLES.has(role) || t === 'a' || t === 'button' || t === 'summary') {
      value = norm(contentText(el, false, {n: 400, parts}));
      if (value) return cap(value, NAME_CHARS);
    }
    value = norm(attr(el, 'title'));
    if (value) return cap(value, NAME_CHARS);
    value = norm(attr(el, 'placeholder'));
    return cap(value, NAME_CHARS);
  }

  // ---- misc facts ----
  function pageUrl(raw, base) {
    try {return new URL(raw, base);} catch {return null;}
  }
  function formFacts(el, formEl, submit) {
    let raw = submit && has(el, 'formaction') ? attr(el, 'formaction') : formEl ? attr(formEl, 'action') : null;
    if (raw === null || raw === undefined || raw === '') raw = formEl ? document.URL : null;
    if (raw === null) return {};
    const url = pageUrl(raw, document.baseURI);
    return url ? {form_action: cap(url.pathname, 300), form_action_host: keep(url.hostname.toLowerCase(), 253)} : {};
  }
  function consentBanner(el) {
    let node = parentOf.call(el);
    for (let i = 0; node && i < 8; i++, node = parentOf.call(node)) {
      const hint = [attr(node, 'id'), attr(node, 'class'), attr(node, 'aria-label')].join(' ');
      if (CONSENT_HINT.test(hint)) return true;
      const role = (attr(node, 'role') || '').toLowerCase();
      if ((role === 'dialog' || role === 'alertdialog' || attr(node, 'aria-modal') === 'true') &&
          /cookie|consent/i.test(String(node.textContent || '').slice(0, 600))) return true;
    }
    return false;
  }
  function stateOf(el, t, role, struck) {
    const state = {};
    if (matchesSel.call(el, ':disabled') || attr(el, 'aria-disabled') === 'true') state.disabled = true;
    const type = t === 'input' ? inputType(el) : '';
    if (type === 'checkbox' || type === 'radio') state.checked = el.indeterminate ? 'mixed' : !!el.checked;
    else if (attr(el, 'aria-checked')) {
      const checked = attr(el, 'aria-checked');
      state.checked = checked === 'mixed' ? 'mixed' : checked === 'true';
    }
    if ((t === 'option' && el.selected) || attr(el, 'aria-selected') === 'true') state.selected = true;
    const expanded = attr(el, 'aria-expanded');
    if (expanded === 'true' || expanded === 'false') state.expanded = expanded === 'true';
    else if (t === 'summary') {const details = parentOf.call(el); if (details && tag(details) === 'details') state.expanded = !!details.open;}
    const pressed = attr(el, 'aria-pressed');
    if (pressed) state.pressed = pressed === 'mixed' ? 'mixed' : pressed === 'true';
    if (has(el, 'required') || attr(el, 'aria-required') === 'true') state.required = true;
    if (attr(el, 'aria-invalid') === 'true') state.invalid = true;
    if ((has(el, 'readonly') && ['input','textarea'].includes(t)) || attr(el, 'aria-readonly') === 'true') state.readonly = true;
    if (document.activeElement === el) state.focused = true;
    if (/^h[1-6]$/.test(t)) state.level = Number(t[1]);
    else if (role === 'heading' && Number(attr(el, 'aria-level')) > 0) state.level = Math.min(Number(attr(el, 'aria-level')), 9);
    if (struck) state.struck = true;
    return state;
  }
  function describeLabelAndValue(el, t, role, sensitive) {
    const facts = {};
    const type = t === 'input' ? inputType(el) : '';
    const textual = (t === 'input' && !['checkbox','radio','button','submit','reset','image','file','range'].includes(type)) ||
      t === 'textarea' || t === 'select' || type === 'range' || (t !== 'input' && role === 'textbox');
    if (!textual) return facts;
    if (sensitive || world().secretEls.has(el)) {
      // The value is read only to learn whether it is empty. It is never returned. This also holds for ANY
      // element that ever received a typed secret (a username field is not "sensitive" by itself).
      facts.filled = String(el.value ?? '').length > 0;
    } else if (t === 'select') {
      facts.value = cap(norm(Array.from(el.selectedOptions || []).map(o => o.label || o.textContent).join(', ')), 200);
    } else if (t === 'input' || t === 'textarea') {
      // A card number in a field nobody recognised as a card field is still withheld: only that it is filled.
      if (looksLikeCardNumber(el.value)) facts.filled = true; else facts.value = cap(norm(el.value), 200);
    } else {
      facts.value = cap(norm(contentText(el, false)), 200);
    }
    return facts;
  }

  // Text that lives in OPEN shadow roots inside an element (the walker's contentText is light-DOM only): `<div role=button>` hosting a shadow
  // root that says "Buy now" is a Buy-now button. Bounded; closed roots stay invisible (a documented residual).
  function shadowWords(el) {
    let out = '', visited = 0;
    const visit = node => {
      if (visited++ > 300 || out.length > 400) return;
      const root = shadowRootOf.call(node);
      if (root) out += ' ' + String(root.textContent || '').slice(0, 300);
      for (const child of kids(node)) if (child.nodeType === 1) visit(child);
    };
    visit(el);
    return out;
  }
  const NATIVE_FIELDS = new Set(['input', 'textarea', 'select']);
  const LABELLED_ROLES = new Set(['button', 'link', 'clickable', 'menuitem', 'menuitemcheckbox', 'menuitemradio', 'tab', 'checkbox', 'radio', 'switch', 'option']);

  // ---- label fusion ----
  // An interactive element with NO accessible name whose words the name rules cannot see. Common shapes: the visible text is aria-hidden and
  // the name lives on a transparent native control the click actually lands on (Amazon's buy box: `<span class=a-button>` over
  // `<input type=submit formaction=/checkout/entry/buynow aria-labelledby=...>` at opacity .01, next to `<span aria-hidden>Buy Now</span>`);
  // a styled checkbox (a visual span in a <label> whose real <input> is hidden); a control whose words sit in its wrapper. The fused name is
  // what a click here does, so the host judges it like the control's own (labels only ever add danger). Bounded walks, no layout reads.
  const COVERABLE_TYPES = new Set(['submit', 'button', 'image', 'reset', 'checkbox', 'radio']);
  // {control, viaLabel}: viaLabel when the browser itself forwards a click here to the control (a <label> and its control); otherwise the
  // first native button/toggle inside, which a click may or may not reach, so it lends its name and submit facts (danger) but never a role.
  function coveredControl(el) {
    const t = tag(el);
    if (t === 'label' && labelControlOf) {
      let control = null;
      try { control = labelControlOf.call(el); } catch { control = null; }
      if (control && control !== el) return {control, viaLabel: true};
    }
    const stack = kids(el).reverse();
    let steps = 0;
    while (stack.length && steps++ < 200) {
      const node = stack.pop();
      if (node.nodeType !== 1) continue;
      const nt = tag(node);
      if (SKIP.has(nt) || nt === 'iframe') continue;
      if (nt === 'button' || (nt === 'input' && COVERABLE_TYPES.has(inputType(node)))) return {control: node, viaLabel: false};
      stack.push(...kids(node).reverse());
    }
    const label = closestOf.call(el, 'label');
    if (label && label !== el && labelControlOf) {
      let control = null;
      try { control = labelControlOf.call(label); } catch { control = null; }
      if (control && control !== el && !el.contains(control)) return {control, viaLabel: true};
    }
    return null;
  }
  // Interactive elements under `root` besides `self` and what is inside it, counted up to `limit`.
  function othersInteractive(root, self, limit) {
    let found = 0, steps = 0;
    const stack = kids(root).reverse();
    while (stack.length && steps++ < 300) {
      const node = stack.pop();
      if (node.nodeType !== 1 || node === self) continue;
      const nt = tag(node);
      if (SKIP.has(nt)) continue;
      const assessment = V.assess(node);
      if (assessment.removed) continue;
      if (structuralRole(node) || isClickable(node, assessment)) { if (++found >= limit) return found; continue; }
      stack.push(...kids(node).reverse());
    }
    return stack.length ? limit : found;   // not looked at everything: never "alone"
  }
  const FUSED_WRAPPER_CHARS = 120;
  // A wrapper that holds a heading, a list, a table or its own sections is a card or a page section (an expanded booking card with its
  // itinerary), not the frame of one control: its words are never a control's name.
  const MULTI_SECTION = 'h1,h2,h3,h4,h5,h6,[role=heading],ul,ol,dl,table,section,article,hr,fieldset,form';
  const multiSection = wrapper => queryAll.call(wrapper, MULTI_SECTION).length > 0;
  // Containers (a list of options, a group of controls): never named by fusion. A nested control's name is that control's, not the
  // container's (Google Flights' airport listbox was "Toggle nearby airports for Much Wenlock", its first row's toggle button). Their only
  // fallback is a heading, legend or caption of their own that sits OUTSIDE every interactive descendant.
  const CONTAINER_ROLES = new Set(['listbox', 'list', 'region', 'group', 'menu', 'menubar', 'tree', 'treegrid', 'grid', 'tablist',
    'radiogroup', 'toolbar']);
  const CAPTION_CHARS = 120;
  function captionName(el) {
    const stack = kids(el).reverse();
    let steps = 0;
    while (stack.length && steps++ < 200) {
      const node = stack.pop();
      if (node.nodeType !== 1) continue;
      const nt = tag(node);
      if (SKIP.has(nt) || nt === 'iframe') continue;
      const assessment = V.assess(node);
      if (assessment.removed) continue;
      if (structuralRole(node) || isClickable(node, assessment)) continue;     // nothing inside a nested control
      if (/^h[1-6]$/.test(nt) || nt === 'legend' || nt === 'caption' || explicitRole(node) === 'heading') {
        const words = norm(contentText(node, false));
        if (words && words.length <= CAPTION_CHARS) return words;
        continue;
      }
      stack.push(...kids(node).reverse());
    }
    return '';
  }
  function fusedName(el, t, role) {
    if (NATIVE_FIELDS.has(t)) return null;
    // The control a click here lands on is looked for whatever the role (a nameless gridcell over a hidden submit IS that submit: its
    // facts add danger). Only the NAME depends on the role.
    const found = coveredControl(el);
    const covered = found ? found.control : null, viaLabel = !!(found && found.viaLabel);
    if (CONTAINER_ROLES.has(role)) {
      const caption = captionName(el);
      return caption || covered ? {name: caption, covered, viaLabel} : null;
    }
    if (!LABELLED_ROLES.has(role)) return covered ? {name: '', covered, viaLabel} : null;   // a name only for a control that acts by itself
    if (covered) {
      const name = accName(covered, roleOf(covered), labelText(covered));
      if (name) return {name, covered, viaLabel};
    }
    let words = norm(contentText(el, false, {n: 400}, true));
    if (words) return {name: words, covered, viaLabel};
    const label = closestOf.call(el, 'label');
    if (label && label !== el) {
      words = norm(contentText(label, false, {n: 400}, true));
      if (words) return {name: words, covered, viaLabel};
    }
    // The wrapper's words, while this element is the only interactive thing in it (never a neighbour's label).
    let node = el;
    for (let level = 0; level < 2; level++) {
      const parent = parentOf.call(node);
      if (!parent || ['body', 'html', 'form', 'main'].includes(tag(parent))) break;
      if (othersInteractive(parent, el, 1) > 0 || multiSection(parent)) break;
      words = norm(contentText(parent, false, {n: 400}, true));
      if (words && words.length <= FUSED_WRAPPER_CHARS) return {name: words, covered, viaLabel};
      if (words) break;
      node = parent;
    }
    return covered ? {name: '', covered, viaLabel} : null;
  }

  // Everything the host needs about one interactive element.
  function describe(el, o) {
    const t = tag(el), assessment = V.assess(el);
    const role = o.clickable ? 'clickable' : roleOf(el) || explicitRole(el);
    const node = {lid: lidOf(el), kind: 'e', depth: Math.min(o.depth || 0, 6), tag: t, role};
    const type = (t === 'input' || t === 'button') ? inputTypeOrButton(el, t) : '';
    if (type) node.input_type = type;
    let submit = (t === 'button' && type === 'submit' && !!el.form) ||
      (t === 'input' && (type === 'submit' || type === 'image')) ||
      (role === 'button' && t !== 'button' && t !== 'input' && !!closestOf.call(el, 'form'));
    const formEl = ('form' in el) ? el.form : closestOf.call(el, 'form');
    node.form = formEl ? lidOf(formEl) : null;
    Object.assign(node, formFacts(el, formEl, submit));
    const label = (t === 'input' || t === 'select' || t === 'textarea' || t === 'button') ? labelText(el) : '';
    // Retain boundaries only, never a second copy of page text. The accessible
    // name, action fingerprint and all policy inputs remain byte-for-byte intact.
    const parts = o.cardParts && role === 'link' && !world().redact.length ? [] : null;
    node.name = accName(el, role, label, parts);
    if (parts && parts.length >= 2 && parts.length <= 24 && node.name.length >= 32 &&
        node.name.length < NAME_CHARS && (node.name.length >= 80 || (parts.length >= 3 && /\p{N}/u.test(node.name)))) {
      const runs = parts.map(part => part.replace(/\s+/g, ''));
      if (runs.join('') === node.name.replace(/\s+/g, '')) node.card_runs = runs.map(s => Array.from(s).length);
    }
    let covered = null, viaLabel = false;
    if (!node.name) {
      const fused = fusedName(el, t, role);
      if (fused) {
        if (fused.name) {
          node.name = cap(fused.name, NAME_CHARS);
          node.name_fused = true;   // a name the page did not give it: the host never takes it for a real label (fail-closed rules)
        }
        covered = fused.covered;
        viaLabel = fused.viaLabel;
      }
    }
    if (covered) {
      // The click lands on the covered control: its submit and form facts are this element's (a nameless span over a hidden
      // "Buy Now" submit IS that submit), and a styled checkbox's visual takes the checkbox's role.
      const ct = tag(covered), ctype = ct === 'input' ? inputType(covered) : ct === 'button' ? inputTypeOrButton(covered, ct) : '';
      const cform = ('form' in covered) ? covered.form : closestOf.call(covered, 'form');
      const csubmit = (ct === 'button' && ctype === 'submit' && !!cform) || (ct === 'input' && (ctype === 'submit' || ctype === 'image'));
      if (csubmit && !submit) {
        submit = true;
        // The action it would send counts (a checkout action makes it a payment form). Membership of the form does not, unless the
        // browser itself forwards the click (a <label>): a wrapper merely CONTAINING a submit of a login form is not that form's submit.
        Object.assign(node, formFacts(covered, cform, true));
        if (viaLabel && cform) node.form = lidOf(cform);
      }
      if ((ctype === 'checkbox' || ctype === 'radio') && role === 'clickable' && viaLabel) node.role = ctype;
    }
    if (label) node.label = cap(label, 200);
    // What the element SAYS besides its accessible name: `<button aria-label="Continue">Place order</button>` is named "Continue" and says "Place
    // order". The host judges the union (labels only ever add danger). Only when it differs from the name, so ordinary controls cost nothing.
    const buttonInput = t === 'input' && ['button', 'submit', 'reset', 'image'].includes(type);
    if ((!NATIVE_FIELDS.has(t) && (t === 'a' || t === 'button' || t === 'summary' || t === 'area' || o.clickable || LABELLED_ROLES.has(role))) || buttonInput) {
      const said = norm((buttonInput ? String(attr(el, 'value') || '') + ' ' + String(attr(el, 'alt') || '')
        : contentText(el, false, {n: 400}, true) + ' ' + shadowWords(el)) + ' ' + String(attr(el, 'title') || ''));
      if (said && said.toLowerCase() !== String(node.name || '').toLowerCase()) node.own_text = cap(said, 200);
    }
    // The words of a field that is not a typing target: a read-only input's value and the text of a `div role=textbox|searchbox|combobox|spinbutton`.
    // `<input readonly value="Buy now" onclick=buy()>` and `<div role=textbox tabindex=0 onclick=buy()>Buy now</div>` are buttons by what they say.
    const editableEl = has(el, 'contenteditable') && attr(el, 'contenteditable').toLowerCase() !== 'false';
    if (!editableEl) {
      let said = '';
      if ((t === 'input' || t === 'textarea') && has(el, 'readonly') && !FIELD_SENSITIVE_TYPES.has(type)) said = String(el.value || '');
      else if (!NATIVE_FIELDS.has(t) && FIELD_ROLES.has(role)) said = contentText(el, false) + ' ' + shadowWords(el);
      said = norm(said);
      if (said && !looksLikeCardNumber(said)) node.field_text = cap(said, 200);
    }
    // The fingerprint must not depend on which secrets are being scrubbed at the moment: with a one-letter
    // secret the name "User" is "Us[redacted]r" in one snapshot and "User" in an older one, and every ref
    // would read as changed. When scrubbing is active, record the RAW name and label separately (never emitted).
    const patterns = world().redact;
    if (patterns.length) {
      world().redact = [];
      try {
        const rawLabel = (t === 'input' || t === 'select' || t === 'textarea' || t === 'button') ? labelText(el) : '';
        let rawName = accName(el, role, rawLabel);
        if (!rawName) { const fused = fusedName(el, t, role); rawName = fused && fused.name ? cap(fused.name, NAME_CHARS) : ''; }
        node.fp = {name: rawName, label: rawLabel ? cap(rawLabel, 200) : ''};
      } finally { world().redact = patterns; }
    }
    const desc = cap(idrefText(attr(el, 'aria-describedby')), 150);
    if (desc) node.desc = desc;
    const autocomplete = cap(String(attr(el, 'autocomplete') || '').toLowerCase().trim(), 100);
    if (autocomplete) node.autocomplete = autocomplete;
    const maxlength = parseInt(attr(el, 'maxlength'), 10);
    if (maxlength >= 0 && maxlength <= 1000000) node.maxlength = maxlength;
    const inputmode = cap(String(attr(el, 'inputmode') || '').toLowerCase().trim(), 20);
    if (inputmode) node.inputmode = inputmode;
    const haystack = hay([attr(el, 'name'), attr(el, 'id'), node.name, label, attr(el, 'placeholder'), attr(el, 'aria-label')].map(part => part || ''));
    // Only a FIELD can be a payment field: a link, button, heading or plain text that mentions a card is judged by the control
    // rules (payment labels), never by this fact (it used to turn a whole shop homepage into a payment page).
    // `contenteditable` is a FACT of its own: a div with an explicit non-textbox role (role=group) is still an editable field.
    if (editableEl) node.contenteditable = true;
    const fieldLike = t === 'textarea' || t === 'select' || (t === 'input' && FIELD_TYPES.has(type)) || FIELD_ROLES.has(role) || editableEl;
    node.name_matches_payment = fieldLike && (PAYMENT_NAME.test(haystack) || CARD_PLACEHOLDER.test(attr(el, 'placeholder') || ''));
    node.name_matches_otp = OTP_NAME.test(haystack);
    const tokens = autocomplete.split(/\s+/);
    node.sensitive_prefilter = type === 'password' || node.name_matches_payment || node.name_matches_otp ||
      tokens.some(token => token.startsWith('cc-') || ['one-time-code','new-password','current-password'].includes(token));
    node.submit = !!submit;
    node.clickable = !!o.clickable;
    if (consentBanner(el)) node.consent_banner = true;
    if (t === 'a' && has(el, 'href')) {
      const raw = attr(el, 'href'), url = pageUrl(raw, document.baseURI);
      node.href = keep(scrubUrl(url ? url.href : raw), 2000);
      // Does the link leave the document? The address is resolved here, so the host sees `href="#"`, `href=""`, `href="?"` and a link to the
      // page's own address as what they are: a script action (an onclick handler can do anything), not a same-site GET.
      const trimmed = String(raw).trim(), here = pageUrl(document.URL, document.baseURI);
      node.href_nav = trimmed === '' || trimmed[0] === '#' ? 'hash' : /^javascript:/i.test(trimmed) ? 'script'
        : url && here && url.origin + url.pathname + url.search === here.origin + here.pathname + here.search ? 'same_document' : 'navigation';
    }
    if (t === 'label' && labelControlOf) {
      // A click on a <label> clicks its control (a hidden "Place order" button included): hand the host the control's facts so it judges THAT.
      let control = null;
      try { control = labelControlOf.call(el); } catch { control = null; }
      if (control && control !== el) {
        const inner = describe(control, {depth: 0});
        // The host rejects the whole snapshot when one of these strings is over 300 characters, and a long consent label is ordinary.
        const short = value => String(value || '').slice(0, 300);
        node.label_control = {tag: inner.tag, role: inner.role, name: short(inner.name), label: short(inner.label), input_type: short(inner.input_type),
          autocomplete: short(inner.autocomplete), form: inner.form, form_action: short(inner.form_action), submit: !!inner.submit,
          name_matches_payment: !!inner.name_matches_payment, name_matches_otp: !!inner.name_matches_otp, name_fused: !!inner.name_fused,
          // The control's OWN words (its value / text / title), which a label can hide: a button named "Continue" by its label is still
          // a "Place order" button if that is what it says itself, visible or not.
          own_text: cap(norm(String(control.value || '') + ' ' + String(control.textContent || '') + ' ' + String(attr(control, 'title') || '') + ' ' + String(attr(control, 'aria-label') || '')), 200)};
      } else if (has(el, 'for')) node.label_unresolved = true;
    }
    const state = stateOf(el, t, role, o.struck || assessment.struck);
    if (covered && (node.role === 'checkbox' || node.role === 'radio') && state.checked === undefined)
      state.checked = covered.indeterminate ? 'mixed' : !!covered.checked;
    if (Object.keys(state).length) node.state = state;
    Object.assign(node, describeLabelAndValue(el, t, role, node.sensitive_prefilter));
    const cls = classState(el);
    if (cls.length) node.cls_state = cls;
    const rect = assessment.rect;
    node.box = [Math.round(rect.left + scrollX), Math.round(rect.top + scrollY), Math.round(rect.width), Math.round(rect.height)];
    return node;
  }
  function inputTypeOrButton(el, t) {
    if (t === 'input') return inputType(el);
    const type = String(el.type || 'submit').toLowerCase();
    return ['submit','reset','button'].includes(type) ? type : 'submit';
  }

  // What the walker does NOT see: content inside OPEN shadow roots (the walker is light-DOM only). Nothing from inside is described or
  // given a ref; only counts and ONE security fact come out: is there a payment FIELD in a shadow root (then the page is a payment
  // page, fail closed), and how many controls live there (so the host can say "limitation" instead of letting the agent loop).
  const SHADOW_SCAN_LIMIT = 300000;
  function scanShadow(limit = SHADOW_SCAN_LIMIT) {
    const out = {roots: 0, controls: 0, payment_field: false};
    const queue = [];
    let seen = 0, bounded = false;
    const hostsIn = list => { for (const el of list) { if (++seen > limit) { bounded = true; return; } const sr = shadowRootOf.call(el); if (sr) queue.push(sr); } };
    hostsIn(Document.prototype.querySelectorAll.call(document, '*'));
    for (let i = 0; i < queue.length && !bounded; i++) {
      out.roots++;
      const inside = Array.from(queryAllInRoot.call(queue[i], '*'));
      hostsIn(inside);                                       // nested roots are queued, never entered here
      for (const el of inside) {
        const t = tag(el), role = (attr(el, 'role') || '').toLowerCase();
        const type = (attr(el, 'type') || '').toLowerCase();
        const field = t === 'textarea' || t === 'select' || (t === 'input' && FIELD_TYPES.has(type)) || FIELD_ROLES.has(role) ||
          (has(el, 'contenteditable') && attr(el, 'contenteditable').toLowerCase() !== 'false');   // as describe(): "", true, plaintext-only
        const control = field || t === 'button' || (t === 'a' && has(el, 'href')) || (t === 'input' && type !== 'hidden') ||
          ['button', 'link', 'checkbox', 'radio', 'switch', 'tab', 'menuitem', 'option'].includes(role);
        if (control) out.controls++;
        if (field && !out.payment_field) {
          const ac = String(attr(el, 'autocomplete') || '').toLowerCase().split(/\s+/);
          // The label text matters as much as the attributes: `<label>Card number <input name=pan></label>` has no card word in any attribute.
          let labelled = '';
          try {
            const wrap = closestOf.call(el, 'label');
            const byFor = attr(el, 'id') ? el.getRootNode().querySelector('label[for="' + attr(el, 'id').replace(/["\\]/g, '') + '"]') : null;
            const label = wrap || byFor;
            labelled = String((label && label.textContent) || '');
            // A label whose text is supplied through a <slot> from the light DOM: take what the slots receive.
            if (label) for (const slot of Array.from(queryAll.call(label, 'slot')))
              for (const node of (slot.assignedNodes ? slot.assignedNodes({flatten: true}) : [])) labelled += ' ' + String(node.textContent || '');
            // aria-labelledby inside the same shadow root.
            for (const id of String(attr(el, 'aria-labelledby') || '').split(/\s+/).filter(Boolean).slice(0, 4)) {
              const target = rootById.call(queue[i], id);
              if (target) labelled += ' ' + String(target.textContent || '');
            }
            labelled = labelled.slice(0, 400);
          } catch { /* no label */ }
          const text = hay([attr(el, 'name'), attr(el, 'id'), attr(el, 'aria-label'), attr(el, 'placeholder'), attr(el, 'title'), labelled].map(part => part || ''));
          if (ac.some(token => token.startsWith('cc-')) || PAYMENT_NAME.test(text) || CARD_PLACEHOLDER.test(attr(el, 'placeholder') || ''))
            out.payment_field = true;
        }
      }
    }
    // A scan that hit its bound did not see everything: a payment field could be in the part it never reached. Fail closed.
    if (bounded) out.payment_field = true;
    return out;
  }

  // Every submit control of every form, visible or not (the walker only emits what is visible and interactive). A form that carries a hidden or
  // outside (`form=`) submit can be submitted by Enter, by `requestSubmit()` or by a script, and WHAT that submit says ("Place order") decides
  // whether the agent may press Enter in the form. `form.elements` includes controls that belong to the form through `form=`. Bounded.
  const formElementsOf = typeof HTMLFormElement === 'undefined' ? null : getter(HTMLFormElement.prototype, 'elements');
  const containsNode = Node.prototype.contains;
  function scanForms() {
    const out = [];
    let seen = 0;
    for (const form of Array.from(Document.prototype.querySelectorAll.call(document, 'form'))) {
      if (out.length >= 40 || seen++ >= 400) break;
      let controls = [];
      try { controls = formElementsOf ? Array.from(formElementsOf.call(form)) : []; } catch { controls = []; }
      const submits = [];
      let more = false;
      for (const el of controls) {
        const t = tag(el), type = String(el.type || '').toLowerCase();
        if (!((t === 'button' && type === 'submit') || (t === 'input' && (type === 'submit' || type === 'image')))) continue;
        if (submits.length >= 8) { more = true; continue; }
        const a = V.assess(el), r = a.rect;
        const hidden = a.removed || r.width <= 1 || r.height <= 1 || a.style.visibility !== 'visible' ||
          r.right + scrollX < 0 || r.bottom + scrollY < 0 || r.left + scrollX < -999 || r.top + scrollY < -999;
        const said = norm([String(attr(el, 'value') || ''), String(attr(el, 'alt') || ''), t === 'button' ? contentText(el, true) : '',
          shadowWords(el), String(attr(el, 'aria-label') || ''), idrefText(attr(el, 'aria-labelledby')), String(attr(el, 'title') || '')].join(' '));
        const entry = {text: cap(said, 120), hidden, outside: !containsNode.call(form, el)};
        if (has(el, 'formaction')) { const u = pageUrl(attr(el, 'formaction'), document.baseURI); if (u) entry.action = cap(u.pathname, 200); }
        submits.push(entry);
      }
      out.push({form: lidOf(form), submits, more});
    }
    return out;
  }

  const setRedaction = patterns => {
    world().redact = (patterns || []).map(([source, flags]) => new RegExp(source, flags));
    // The same secrets with the spaces inside them optional (withoutSplitSecret), and without any space (splitSecretIn).
    world().redactClose = (patterns || []).map(([source, flags]) => new RegExp(source.replace(/(?<!\(\?:)\\s\+(?!\))/g, '\\s*'), flags));
    world().redactBare = (patterns || []).map(([source, flags]) => new RegExp(source.replace(/\\s\+/g, '').replaceAll('|(?:)', ''), flags));
    world().longest = (patterns || []).reduce((sum, [source]) => sum + source.length, 0);   // no secret is longer than its pattern
  };
  return {world, setRedaction, scrub, scrubUrl, keep, lidOf, tag, kids, attr, has, frameSrc, parentOf, isConnectedOf, SKIP, INLINE, norm, cap,
    structuralRole, isClickable, ownText, leavesOut, passageOf, isMerged, isIconCandidate, iconInfo, collectIcons, scanShadow,
    classState, classStateOrRow, describe, hintToken, roleOf, scanForms};
}

// pageCollect(V, D, {maxNodes, maxText, maxPassage, maxPassages}) -> {token, url, title, nodes, omitted, walkLimited}
// Without maxPassages there are no passages; 0 means the page's allowance for them is used up.
function pageCollect(V, D, arg) {
  const {maxNodes, maxText} = arg;
  const paths = arg.paths === true;
  D.setRedaction(arg.redact);
  const optionLimit = arg.optionLimit ?? 25;
  const world = D.world();
  const out = [], absorbed = new WeakSet();
  let omitted = 0, visited = 0, walkLimited = false;
  // Reading only: what this page may still spend on passages, and for each element whose words one holds the node it belongs to.
  const page = arg.maxPassages === undefined ? null : {chars: arg.maxPassages, children: 200_000, refused: new WeakSet()};
  const told = new Map();
  // Words of an element that gets no node of its own are in no passage either: nothing else would say where they come from.
  const untell = el => {
    const holder = told.get(el);
    if (holder?.passage === undefined) return;
    delete holder.passage; delete holder.passage_cut; delete holder._w;
    for (const node of out) if (node === holder || node.within === holder.lid && node._l) node.text_cut = true;
  };
  const push = node => {if (out.length < maxNodes) out.push(node); else omitted++;};
  // Very large listboxes (Etihad's origin typeahead lists 1,532 airports): keep the first
  // `optionLimit` options plus any selected one, collapse the rest into one text node with the
  // count. Groups are the nearest listbox/menu/tree ancestor, else the option's parent element.
  const OPTION_ROLES = new Set(['option','menuitem','menuitemcheckbox','menuitemradio','treeitem']);
  const GROUP_ROLES = new Set(['listbox','menu','menubar','tree']);
  const groups = [], orphanGroups = new Map();
  const newGroup = () => {const g = {kept: 0, skipped: 0, placeholder: null}; groups.push(g); return g;};
  const groupFor = (el, ctx) => {
    if (ctx.group) return ctx.group;
    const parent = D.parentOf.call(el);
    let g = orphanGroups.get(parent);
    if (!g) {g = newGroup(); orphanGroups.set(parent, g);}
    return g;
  };
  const isSelectedOption = el => D.attr(el, 'aria-selected') === 'true' || D.attr(el, 'aria-checked') === 'true';
  function walk(el, ctx) {
    // With `paths` (snapshot v3 only) every emitted node carries its element-child path from <body> ("0.3.1"), the key
    // snapshot_v3.cjs joins on with the CDP DOM snapshot. It never leaves the container.
    const emit = node => {
      if (paths) node._p = ctx.path;
      if (told.has(el)) node.within = told.get(el).lid;
      if (out.length >= maxNodes) untell(el);
      push(node);
    };
    if (++visited > 60000) {walkLimited = true; untell(el); return;}
    if (ctx.level > 150) {omitted++; untell(el); return;}
    const t = D.tag(el);
    if (D.SKIP.has(t)) return;
    const assessment = V.assess(el);
    if (assessment.removed) return;
    if (t === 'iframe' || t === 'frame') {
      // clientWidth/Height exclude the border: a 1x1 tracking frame is not a visible surface.
      if (el.clientWidth >= 2 && el.clientHeight >= 2)
        emit({lid: D.lidOf(el), kind: 'frame', depth: Math.min(ctx.depth, 6), src: D.keep(D.frameSrc(el), 500)});
      return;
    }
    const struck = ctx.struck || assessment.struck;
    const role = D.structuralRole(el);
    if (role && OPTION_ROLES.has(role)) {
      const group = groupFor(el, ctx);
      if (group.kept >= optionLimit && !isSelectedOption(el)) {
        group.skipped++;
        if (!group.placeholder) {
          group.placeholder = {lid: D.lidOf(el), kind: 't', depth: Math.min(ctx.depth, 6), tag: t, text: ''};
          emit(group.placeholder);
        }
        return; // collapsed: neither the option nor anything inside it is described
      }
      group.kept++;
    }
    const clickable = !role && !ctx.inInteractive && D.isClickable(el, assessment);
    let next = ctx;
    let title = ctx.title;  // the level of the heading this element sits in, when the heading has no words outside its link
    if (role || clickable) {
      const node = D.describe(el, {depth: ctx.depth, clickable, struck, cardParts: arg.cardParts});
      if (title && role === 'link') node.title_level = title;
      node.icons = D.collectIcons(el, absorbed, true);
      if (D.isIconCandidate(el)) {const own = D.iconInfo(el); if (own) node.icons.unshift(own); node.icons.length = Math.min(node.icons.length, 3);}
      if (!node.icons.length) delete node.icons;
      emit(node);
      next = {depth: ctx.depth + 1, level: ctx.level + 1, inInteractive: true, struck,
        group: GROUP_ROLES.has(role) ? newGroup() : ctx.group};
    } else if (!ctx.inInteractive && !D.isMerged(el)) {
      const text = D.ownText(el);
      if (text) {
        const node = {lid: D.lidOf(el), kind: 't', depth: Math.min(ctx.depth, 6), tag: t, text: D.cap(text, maxText)};
        if (text.length > maxText) node.text_cut = true;
        const passage = !page || told.has(el) ? null : D.passageOf(el, text, maxText, arg.maxPassage, page);
        // Inside a passage its `text` can lack words that the passage has: see dropPassage.
        if (told.has(el) && D.leavesOut(el)) node[told.get(el).passage === undefined ? 'text_cut' : '_l'] = true;
        if (passage?.refused) node.text_cut = true;
        else if (passage) {
          node.passage = passage.text;
          if (passage.cut) node.passage_cut = true;
          if (paths) node._w = passage.trace;
          for (const word of passage.words) told.set(word, node);
        }
        const heading = D.roleOf(el);
        if (heading === 'heading') node.role = 'heading';
        const state = {};
        if (struck) state.struck = true;
        if (/^h[1-6]$/.test(t)) state.level = Number(t[1]);
        if (Object.keys(state).length) node.state = state;
        const icons = D.collectIcons(el, absorbed, false);
        if (icons.length) node.icons = icons;
        const cls = D.classStateOrRow(el);
        if (cls.length) node.cls_state = cls;
        emit(node);
        next = {depth: ctx.depth + 1, level: ctx.level + 1, inInteractive: false, struck, group: ctx.group};
      } else if (D.isIconCandidate(el)) {
        if (!absorbed.has(el)) {
          const info = D.iconInfo(el);
          if (info && info.hint.length) {
            const node = {lid: D.lidOf(el), kind: 't', depth: Math.min(ctx.depth, 6), tag: t, text: '', icons: [info]};
            const cls = D.classStateOrRow(el);
            if (cls.length) node.cls_state = cls;
            emit(node);
          }
        }
        return;
      } else next = {depth: ctx.depth, level: ctx.level + 1, inInteractive: false, struck, group: ctx.group};
    } else next = {depth: ctx.depth, level: ctx.level + 1, inInteractive: ctx.inInteractive, struck, group: ctx.group};
    if (t === 'svg') return;
    if (!title && !ctx.inInteractive && !(role || clickable) && D.roleOf(el) === 'heading' && !D.ownText(el))
      title = /^h[1-6]$/.test(t) ? Number(t[1]) : 2;
    if (title && next.title !== title) next = {...next, title};
    // A closed <details> hides everything but its <summary>.
    const closedDetails = t === 'details' && !el.open;
    let index = 0;
    for (const child of D.kids(el)) {
      if (child.nodeType !== 1) continue;
      const position = index++;  // counted over EVERY element child, as the DOM snapshot counts them
      if (closedDetails && D.tag(child) !== 'summary') continue;
      walk(child, paths ? {...next, path: ctx.path === '' ? String(position) : `${ctx.path}.${position}`} : next);
    }
  }
  const body = document.body;
  if (body) walk(body, {depth: 0, level: 0, inInteractive: false, struck: false, group: null, path: ''});
  for (const g of groups) if (g.placeholder)
    g.placeholder.text = `[${g.skipped} more options not shown; type or search to narrow the list]`;
  return {token: world.token, url: D.scrubUrl(document.URL), title: D.cap(D.norm(document.title), 300),
    nodes: out, omitted, walkLimited, shadow: D.scanShadow(), forms: D.scanForms()};
}

// Element handle for (lid, token), or null when the document or element is gone.
function pageLookup(V, D, arg) {
  const w = D.world();
  if (w.token !== arg.token) return null;
  const el = w.byId.get(arg.lid)?.deref();
  return el && D.isConnectedOf.call(el) ? el : null;
}

// Re-describe a live element for the fingerprint check.
function pageProbe(V, D, el, arg) {
  const node = D.describe(el, {depth: 0, clickable: !!arg.clickable, struck: false});
  return {node, visible: !V.assess(el).removed};
}

// Evaluable function = createVisibility + createDescriber + body.
function compose(body, name) {
  const source = `return function ${name}(...args) {
    const V = (${createVisibility.toString()})();
    const D = (${createDescriber.toString()})(V);
    return (${body.toString()})(V, D, ...args);
  };`;
  return new Function(source)();
}
const collectInPage = compose(pageCollect, 'collectSnapshotV2');
const lookupInPage = compose(pageLookup, 'lookupRefV2');
const probeInPage = compose(pageProbe, 'probeRefV2');

// ---------------------------------------------------------------------------------------------
// Node side
// ---------------------------------------------------------------------------------------------

const states = new WeakMap();
function stateFor(page) {
  let state = states.get(page);
  if (!state) {
    state = {counter: 0, docCounter: 0, frameIds: new WeakMap(), nextFrameId: 1, docs: new WeakMap(),
      keyToRef: new Map(), refs: new Map()};
    states.set(page, state);
  }
  return state;
}

function frameId(state, frame) {
  let id = state.frameIds.get(frame);
  if (!id) {id = state.nextFrameId++; state.frameIds.set(frame, id);}
  return id;
}

// A new in-world token means a new document (the utility world dies with the document).
function documentFor(state, frame, token) {
  const known = state.docs.get(frame);
  if (known && known.token === token) return known;
  const doc = {token, id: ++state.docCounter};
  state.docs.set(frame, doc);
  if (known) { // records of the previous document of this frame can only be stale now
    const fid = frameId(state, frame);
    for (const [ref, rec] of state.refs) if (rec.fid === fid && rec.docId !== doc.id) state.refs.delete(ref);
  }
  return doc;
}

function issueRef(state, frame, doc, kind, lid, extra) {
  const fid = frameId(state, frame);
  const key = `${kind}:${fid}:${doc.id}:${lid}`;
  let ref = state.keyToRef.get(key);
  if (!ref) {
    ref = `${kind}${++state.counter}`;
    state.keyToRef.set(key, ref);
  }
  if (kind === 'e') {
    state.refs.set(ref, {frame, fid, docId: doc.id, token: doc.token, lid, ...extra});
    if (state.refs.size > 20000) state.refs.delete(state.refs.keys().next().value);
  }
  return ref;
}

const hostOf = url => {try {return new URL(url).hostname.toLowerCase();} catch {return '';}};
const originOf = url => {try {const o = new URL(url).origin; return o === 'null' ? '' : o;} catch {return '';}};
const FINGERPRINT_FIELDS = ['tag', 'input_type', 'role', 'name', 'label', 'form', 'form_action', 'form_action_host'];
const fingerprintOf = node => ({
  ...Object.fromEntries(FINGERPRINT_FIELDS.map(field => [field, node[field] ?? null])),
  // raw (unscrubbed) name and label when the page was described under redaction
  ...(node.fp ? {name: node.fp.name || null, label: node.fp.label || null} : {}), box: node.box || null});

const TRANSIENT = /Execution context was destroyed|Cannot find context|navigating|Target closed|Frame was detached/i;
async function evaluateWithRetry(frame, fn, arg) {
  for (let attempt = 0;; attempt++) {
    try {return await frame.evaluate(fn, arg);}
    catch (error) {
      if (attempt >= 2 || !TRANSIENT.test(String(error && error.message))) throw error;
      await new Promise(resolve => setTimeout(resolve, 150));
    }
  }
}

// Collect the snapshot of the main frame plus same-site iframes.
//   opts.sameSite(host) -> bool   same-site test for iframe hosts (default: same hostname only)
//   opts.redact(string) -> string scrubs typed secrets from every emitted string
//   opts.maxNodes / opts.maxBytes
async function collectSnapshot(page, opts = {}) {
  const state = stateFor(page);
  const maxNodes = opts.maxNodes ?? MAX_NODES;
  const maxBytes = opts.maxBytes ?? MAX_FRAME_BYTES;
  const mainHost = hostOf(page.url());
  const sameSite = opts.sameSite || (host => host === mainHost);
  const redact = opts.secrets ? makeRedactor(opts.secrets) : (opts.redact || (value => value));
  const patterns = opts.secrets ? secretPatterns(Array.from(opts.secrets(), item => String(item))) : [];
  const redactArg = patterns.map(re => [re.source, re.flags]);
  const nodes = [], frames = [];
  let omitted = 0, walkLimited = false, title = '';
  const shadow = {roots: 0, controls: 0, payment_field: false};
  const formSubmits = [];
  let passagesLeft = opts.maxPassages ?? MAX_PASSAGES;

  async function visit(frame, level, baseDepth, parentOrigin) {
    const fidx = frames.length;
    const raw = await evaluateWithRetry(frame, collectInPage, {maxNodes: Math.max(maxNodes - nodes.length, 0), maxText: MAX_TEXT,
      maxPassage: MAX_PASSAGE, maxPassages: passagesLeft, optionLimit: opts.optionLimit ?? OPTION_LIMIT,
      redact: redactArg, cardParts: opts.cardParts === true && !patterns.length, paths: !!opts.paths && fidx === 0});
    const doc = documentFor(state, frame, raw.token);
    const url = raw.url;
    const origin = /^(about:blank|about:srcdoc)/.test(url) ? parentOrigin : originOf(url);
    frames.push({index: fidx, origin, same_site: true, document_id: doc.id});
    if (fidx === 0) title = raw.title;
    omitted += raw.omitted;
    walkLimited = walkLimited || raw.walkLimited;
    if (Array.isArray(raw.forms)) for (const form of raw.forms) if (formSubmits.length < 60) formSubmits.push({...form, frame: fidx});
    const holders = new Map();  // this frame's elements with a passage: lid -> node
    if (raw.shadow) {shadow.roots += raw.shadow.roots; shadow.controls += raw.shadow.controls; shadow.payment_field = shadow.payment_field || raw.shadow.payment_field;}
    for (const item of raw.nodes) {
      if (item.kind === 'frame') {
        // snapshot v3: the path of the MAIN-frame <iframe> this frame sits in, for the overlay test of what it holds.
        const rootPath = fidx === 0 ? item._p : opts.framePaths?.get(fidx);
        const placeholder = await resolveFrameNode(frame, doc, item, level, baseDepth, origin, fidx, rootPath);
        if (placeholder) nodes.push(placeholder);
        continue;
      }
      const holder = holders.get(item.within);
      if (nodes.length >= maxNodes) {omitted++; if (holder) dropPassage(holder); continue;}
      const {lid, fp, _p, _w, _l, within, ...rest} = item;  // `fp` (raw fingerprint text) is recorded below and never emitted
      // `clickable`: found by its pointer cursor, which is how it must be described again (label fusion can give it another role).
      const ref = issueRef(state, frame, doc, item.kind, lid, {fingerprint: fingerprintOf(item), submit: !!item.submit,
        role: item.role, clickable: item.clickable === true});
      if (opts.paths && typeof _p === 'string') opts.paths.set(ref, _p);  // snapshot v3's join key, main frame only
      const node = {id: ref, ...rest, depth: Math.min(item.depth + baseDepth, 6), frame: fidx};
      if (item.passage) {
        passagesLeft -= item.passage.length;
        holders.set(lid, node);
        lacking.set(node, []);
        if (typeof _w === 'string') opts.passagePaths?.set(ref, _w);
      }
      if (holder) node.within = holder.id;
      if (holder && _l) lacking.get(holder).push(node);
      nodes.push(node);
    }
  }

  // Same-site frames are inlined at the iframe's position; anything else is one marker node.
  async function resolveFrameNode(parent, parentDoc, item, level, baseDepth, parentOrigin, parentIndex, rootPath) {
    let child = null;
    try {
      const handle = await parent.evaluateHandle(lookupInPage, {lid: item.lid, token: parentDoc.token});
      const element = handle.asElement();
      if (element) {child = await element.contentFrame(); await element.dispose();} else await handle.dispose();
    } catch {child = null;}
    // A frame whose load our own route aborted shows chrome-error://chromewebdata: judge it by the src.
    const childUrl = child && !/^chrome-error:/.test(child.url()) ? child.url() : item.src;
    const host = hostOf(childUrl);
    const inherits = /^(about:blank|about:srcdoc)/.test(childUrl);
    const allowed = child && level < MAX_FRAME_DEPTH && frames.length < MAX_FRAMES && (inherits || (host && sameSite(host)));
    if (allowed) {
      if (opts.framePaths && typeof rootPath === 'string') opts.framePaths.set(frames.length, rootPath);
      await visit(child, level + 1, Math.min(item.depth + baseDepth, 6), parentOrigin);
      return null;
    }
    if (nodes.length >= maxNodes) {omitted++; return null;}
    const ref = issueRef(state, parent, parentDoc, 't', item.lid, {});
    if (opts.markerPaths && typeof rootPath === 'string') opts.markerPaths.set(ref, rootPath);
    return {id: ref, depth: Math.min(item.depth + baseDepth, 6), text: '', frame: parentIndex,
      frame_host: host || (childUrl.split(':')[0] || 'unknown').slice(0, 20)};
  }

  await visit(page.mainFrame(), 0, 0, originOf(page.url()));
  const mainDoc = state.docs.get(page.mainFrame());
  let limitedBy = walkLimited || omitted > 0 ? 'nodes' : null;
  const snapshot = {title, url: page.url(), document_id: mainDoc.id, nodes, truncated: false, omitted, frames, limited_by: limitedBy, shadow, form_submits: formSubmits};
  redactSnapshotText(snapshot, redact);
  // 2,000,000-byte frame cap: drop passages from the end, then nodes from the end (document order), until it fits.
  let size = Buffer.byteLength(JSON.stringify(snapshot));
  for (let i = nodes.length - 1; i >= 0 && size > maxBytes; i--) {
    if (nodes[i].passage === undefined) continue;
    size -= Buffer.byteLength(JSON.stringify(nodes[i]));
    dropPassage(nodes[i]);
    size += Buffer.byteLength(JSON.stringify(nodes[i]));
  }
  if (size > maxBytes) {
    const base = size - snapshot.nodes.reduce((sum, node) => sum + Buffer.byteLength(JSON.stringify(node)) + 1, 0);
    let used = base, keep = 0;
    for (; keep < snapshot.nodes.length; keep++) {
      const next = Buffer.byteLength(JSON.stringify(snapshot.nodes[keep])) + 1;
      if (used + next > maxBytes - 200) break;
      used += next;
    }
    snapshot.omitted += snapshot.nodes.length - keep;
    snapshot.nodes.length = keep;
    snapshot.limited_by = 'bytes';
  }
  snapshot.truncated = snapshot.omitted > 0;
  return snapshot;
}

// The `text` that stays lacks the words of links, so it says that it is cut. So does the text of an element inside that lacks some too.
const lacking = new WeakMap();   // node with a passage -> those elements' nodes
const dropPassage = node => {
  if (node.passage === undefined) return;
  delete node.passage; delete node.passage_cut;
  for (const one of [node, ...lacking.get(node) || []]) one.text_cut = true;
};

const escapeRe = text => text.replace(/[.*+?^${}()|[\]\\\/-]/g, '\\$&');
// application/x-www-form-urlencoded: everything but [A-Za-z0-9*-._] is %XX (UTF-8), a space is '+'.
const formEncode = text => Array.from(Buffer.from(text, 'utf8'), byte => {
  const ch = String.fromCharCode(byte);
  return /[A-Za-z0-9*\-._]/.test(ch) ? ch : byte === 32 ? '+' : '%' + byte.toString(16).toUpperCase().padStart(2, '0');
}).join('');

// Same normalization as the in-page scrub (INVISIBLE in createDescriber) and as the host's scrubber (secret_scrub.normalize):
// the host's one list, outbound.INVISIBLE. tests/test_publication_review.py pins all three to it.
const INVISIBLE_RE = /[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u202a-\u202e\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff0-\ufffc\u{13430}-\u{1343f}\u{1bca0}-\u{1bca3}\u{1d173}-\u{1d17a}\u{e0000}-\u{e0fff}]/gu;
const CONTROL_RE = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g;
const normalizeText = text => String(text).normalize('NFKC').replace(INVISIBLE_RE, '').replace(CONTROL_RE, ' ').replace(/\s/g, ' ');

// Every spelling in which a typed secret can come back out of a page: as typed (whitespace runs match any
// whitespace, because the snapshot collapses them), in any case (a site that lowercases an echo), in its
// NFKC form (fullwidth letters), and percent- or form-encoded (a GET login form puts it in the URL:
// password=Hunter+2%21secret). The minimum length is 1: a short secret is still a secret. Returns RegExp
// objects (global, case-insensitive) to be applied to normalizeText(text).
function secretSources(secrets) {
  const sources = new Set();
  const spaced = text => escapeRe(text).replace(/\s+/g, '\\s+');
  const loose = text => escapeRe(text).replace(/(?:%20|\\\+)+/g, '(?:%20|\\+|\\s)+');
  for (const raw of secrets) {
    const original = String(raw);
    if (!original) continue;
    for (const secret of new Set([original, normalizeText(original)])) {
      if (!secret) continue;
      sources.add(spaced(secret));
      sources.add(loose(encodeURIComponent(secret)));
      sources.add(loose(formEncode(secret)));
    }
  }
  return sources;
}

function secretPatterns(secrets) {
  const sources = secretSources(secrets);
  // ONE alternation, longest first, applied in a single pass: a second pass would rewrite the letters of the
  // "[redacted]" marker a first pass left behind when the secret is a single character like `e`.
  if (!sources.size) return [];
  // The marker is the FIRST alternative so that scrubbing already scrubbed text is a no-op (idempotent).
  return [new RegExp(['\\[redacted\\]', ...Array.from(sources).sort((a, b) => b.length - a.length)].map(src => `(?:${src})`).join('|'), 'gi')];
}

// getSecrets() -> iterable of strings. Returns text -> text. With secrets present the result is the
// normalized text with every spelling replaced (see secretPatterns); with none, the text is untouched.
function makeRedactor(getSecrets) {
  let key = '', patterns = [];
  return text => {
    if (typeof text !== 'string' || !text) return text;
    const secrets = Array.from(getSecrets(), item => String(item));
    const signature = secrets.join('\u0000');
    if (signature !== key) {key = signature; patterns = secretPatterns(secrets);}
    if (!patterns.length) return text;
    let result = normalizeText(text);
    for (const re of patterns) result = result.replace(re, m => (m === '[redacted]' ? m : '[redacted]'));
    return result;
  };
}

// A URL keeps its scheme and host (a secret never legitimately lives there, and rewriting it would make the
// URL unparseable); only the path, query and fragment are scrubbed.
function redactUrl(redact, url) {
  if (typeof url !== 'string') return url;
  const match = /^([a-z][a-z0-9+.-]*:\/\/[^/?#]*)([\s\S]*)$/i.exec(url);
  return match ? match[1] + redact(match[2]) : redact(url);
}

// Scrub ONLY the fields that carry page text (names, text, values, title, URLs). Protocol and structural
// fields (ids, refs, tags, roles, input types, document ids, frame indexes) are never touched: a one-letter
// secret must not turn `e41` or `op` into garbage.
// (frame_host is a hostname the payment-context rule reads: never rewritten.)
const TEXT_FIELDS = ['name', 'desc', 'text', 'passage', 'label', 'value', 'own_text', 'field_text'];
const URL_FIELDS = ['href'];
function redactSnapshotText(snapshot, redact) {
  snapshot.title = redact(snapshot.title);
  snapshot.url = redactUrl(redact, snapshot.url);
  for (const node of snapshot.nodes) {
    for (const field of TEXT_FIELDS) if (typeof node[field] === 'string') node[field] = redact(node[field]);
    for (const field of URL_FIELDS) if (typeof node[field] === 'string') node[field] = redactUrl(redact, node[field]);
    if (Array.isArray(node.icons)) for (const icon of node.icons) if (icon && typeof icon.name === 'string') icon.name = redact(icon.name);
  }
  for (const form of snapshot.form_submits || []) for (const submit of form.submits || []) if (typeof submit.text === 'string') submit.text = redact(submit.text);
  return snapshot;
}

// Remember that this element received a typed secret: its value is never read again (only `filled`).
// The symbol's NAME crosses into the page: a Symbol argument does not survive evaluate() serialization.
const SECRET_KEY = 'belljar.snapshot.v2';
const markSecretElement = handle => handle.evaluate((el, name) => {
  const world = globalThis[Symbol.for(name)];
  if (!world) throw new Error('no snapshot world');
  world.secretEls.add(el);
}, SECRET_KEY);

const stripFragment = url => String(url).split('#')[0];

// Locate the live element behind a ref and re-check its fingerprint. On success the caller owns
// result.handle (an ElementHandle in the isolated world; call dispose() when done). Failure kinds:
// unknown_ref | stale_ref | ref_changed. Playwright's own actionability checks (obscured, not
// visible, not enabled) are still the caller's to map when it acts on the handle.
//   opts.expect  fields the host classified (role, name, tag, input_type, label, form, form_action,
//                form_action_host, document_id, url): compared against the LIVE element
//   opts.strict  true for payment_control / commit_like controls: moving > 50% of the element's
//                size is ref_changed (submit controls are always strict)
async function resolveRef(page, ref, opts = {}) {
  const state = stateFor(page);
  const match = /^e(\d+)$/.exec(String(ref));
  if (!match || Number(match[1]) > state.counter || Number(match[1]) < 1) return {ok: false, error_kind: 'unknown_ref'};
  const rec = state.refs.get(ref);
  if (!rec) return {ok: false, error_kind: 'stale_ref'};
  const expect = opts.expect || {};
  if (expect.document_id !== undefined && expect.document_id !== null && rec.frame === page.mainFrame() &&
      expect.document_id !== rec.docId) return {ok: false, error_kind: 'stale_ref'};
  const current = state.docs.get(rec.frame);
  if (rec.frame.isDetached() || !current || current.id !== rec.docId) return {ok: false, error_kind: 'stale_ref'};
  let handle;
  try {handle = await rec.frame.evaluateHandle(lookupInPage, {lid: rec.lid, token: rec.token});}
  catch {return {ok: false, error_kind: 'stale_ref'};}
  const element = handle.asElement();
  if (!element) {await handle.dispose(); return {ok: false, error_kind: 'stale_ref'};}
  let probe;
  try {probe = await element.evaluate(probeInPage, {clickable: rec.clickable === true || rec.role === 'clickable'});}
  catch {await element.dispose(); return {ok: false, error_kind: 'stale_ref'};}
  const live = fingerprintOf(probe.node);
  const changed = FINGERPRINT_FIELDS.filter(field => live[field] !== rec.fingerprint[field]);
  for (const field of FINGERPRINT_FIELDS)
    if (expect[field] !== undefined && expect[field] !== null && expect[field] !== live[field] && !changed.includes(field)) changed.push(field);
  const currentUrl = opts.normalizeUrl ? opts.normalizeUrl(page.url()) : page.url();
  if (expect.url !== undefined && expect.url !== null && stripFragment(expect.url) !== stripFragment(currentUrl)) changed.push('url');
  if (opts.strict || rec.submit) {
    const [x, y, w, h] = rec.fingerprint.box || [0, 0, 0, 0];
    const [lx, ly] = live.box || [0, 0];
    if (Math.abs(lx - x) > 0.5 * Math.max(w, 1) || Math.abs(ly - y) > 0.5 * Math.max(h, 1)) changed.push('box');
  }
  if (changed.length) {
    await element.dispose();
    return {ok: false, error_kind: 'ref_changed', changed}; // field names only, never page text
  }
  return {ok: true, ref, handle: element, node: probe.node, visible: probe.visible, document_id: rec.docId};
}

module.exports = {collectSnapshot, resolveRef, makeRedactor, secretPatterns, secretSources, normalizeText, redactUrl, redactSnapshotText,
  markSecretElement, stateFor, dropPassage,
  LIMITS: {MAX_NODES, MAX_TEXT, MAX_PASSAGE, MAX_PASSAGES, MAX_FRAMES, MAX_FRAME_DEPTH, MAX_FRAME_BYTES, OPTION_LIMIT},
  inPage: {createDescriber, pageCollect, pageLookup, pageProbe, compose}};
