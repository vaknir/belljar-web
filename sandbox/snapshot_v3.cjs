// Session snapshot v3 (opt-in, BELLJAR_SNAPSHOT_V3=1). See docs/design/snapshot-api.md, "Snapshot v3".
//
// v3 is snapshot v2 plus a layout pass, never instead of it:
//   * snapshot_v2.cjs still walks the page in Patchright's isolated world and is the ONLY source of refs, element and
//     document identity and every fact the host's guards read (resolveRef, session_act.cjs and the guards are unchanged).
//   * This file asks Blink for its own layout and accessibility trees over the session's CDP connection
//     (DOMSnapshot.captureSnapshot, then Accessibility.queryAXTree for dialogs only, time-capped), joins them to the v2
//     nodes of the MAIN frame by element path from <body> (checked by tag), and then:
//       1. drops text nodes the layout shows are invisible (zero-area text, transparent text, off the document,
//          clipped by an `overflow: hidden|clip` ancestor): hidden text never leaves the container;
//       2. finds the active overlay (a modal dialog, or the listbox of an expanded combobox) that is on top in paint
//          order at its own centre, and marks the nodes inside it (`ov`);
//       3. finds repeated cards (>= 3 sibling elements with the same structural skeleton and similar width) and marks
//          each node with its card (`cg: [group, item]`);
//       4. marks interactive nodes the layout shows are invisible (`lh`);
//       5. takes back a paragraph's `passage` (reading only) when it says words the layout shows nowhere.
//   Interactive nodes are only ever MARKED, never dropped: the host's payment and login guards must keep seeing every
//   control and frame. Modal focus, card folding and row text are drawn by the host renderer (snapshot.py) from these
//   marks.
// Same-site frames are still inlined by v2 (a same-site payment or login iframe must stay visible to the guards), and
// cross-site frames are still one marker node. v3 annotates the main frame only.
// Anything that goes wrong (no CDP, timeout, a too-large document, the page changing between the two captures) leaves
// the v2 snapshot as it is, with `layout.degraded` saying why.
const v2 = require('./snapshot_v2.cjs');

const CAPTURE_MS = 3000;          // both CDP calls together; the action cap is 25 s
const MAX_DOM_NODES = 250_000;    // a larger main document is not analysed
const MAX_GROUPS = 40;
const MAX_TABLE_COLS = 64;
const MIN_ITEMS = 3;
const MAX_DRIFT = 0.1;            // more than 10% of joined nodes with another tag: the page changed, analyse nothing
const MAX_ANCESTORS = 40;
const STYLES = ['display', 'visibility', 'opacity', 'overflow', 'position'];
// v2's ownText merges these inline children into the parent's text (snapshot_v2.cjs INLINE): the text boxes judged for a
// text node are the ones of its own text and of these, never deeper.
const INLINE = new Set(['span', 'b', 'strong', 'em', 'small', 'sup', 'sub', 'abbr', 'time', 'i', 'u', 'mark', 'bdi', 'bdo']);
// v2's structuralRole (snapshot_v2.cjs): an inline child with one of these roles, or an editable one, is a control of its
// own and NOT merged into its parent's text. Any other role (role="text", "presentation"...) is merged.
const WIDGET_ROLES = new Set(['button', 'link', 'tab', 'option', 'menuitem', 'menuitemcheckbox', 'menuitemradio', 'switch',
  'checkbox', 'radio', 'combobox', 'listbox', 'slider', 'spinbutton', 'treeitem', 'textbox', 'searchbox']);
const MAX_DOM_COUNTER_NODES = 150_000;  // Memory.getDOMCounters: every node of the renderer (text, shadow trees, frames)
const MAX_OVERLAY_CANDIDATES = 20;      // the highest in paint order; each costs a pass over the layout
const S = Object.fromEntries(STYLES.map((name, i) => [name, i]));

class Degraded extends Error {
  constructor(kind) {super(kind); this.kind = kind;}
}

// ---------------------------------------------------------------------------------------------
// The DOM snapshot of one document, indexed
// ---------------------------------------------------------------------------------------------

function indexDocument(dom, docIndex = 0) {
  const doc = dom && Array.isArray(dom.documents) ? dom.documents[docIndex] : null;
  if (!doc || !doc.nodes || !Array.isArray(doc.nodes.parentIndex)) throw new Degraded('no_document');
  const strings = Array.isArray(dom.strings) ? dom.strings : [];
  const str = i => (Number.isInteger(i) && i >= 0 && i < strings.length ? strings[i] : '');
  const n = doc.nodes.parentIndex.length;
  if (n > MAX_DOM_NODES) throw new Degraded('size');
  const parent = doc.nodes.parentIndex, type = doc.nodes.nodeType || [], nameIdx = doc.nodes.nodeName || [];
  const valueIdx = doc.nodes.nodeValue || [];
  const backend = doc.nodes.backendNodeId || [];
  const pseudo = new Set(doc.nodes.pseudoType?.index || []);
  const attrsRaw = doc.nodes.attributes || [];
  const attrs = i => {
    const list = attrsRaw[i] || [], out = {};
    for (let k = 0; k + 1 < list.length; k += 2) out[str(list[k]).toLowerCase()] = str(list[k + 1]);
    return out;
  };
  const tagOf = i => (type[i] === 1 ? str(nameIdx[i]).toLowerCase() : '');
  const valueOf = i => str(valueIdx[i]);
  const isElement = i => type[i] === 1 && !pseudo.has(i);
  const children = Array.from({length: n}, () => []);
  for (let i = 0; i < n; i++) if (parent[i] >= 0 && parent[i] < n) children[parent[i]].push(i);
  // Chromium lists no shadow root. It marks the nodes that stand in one, and their host is the first node above them that does not.
  const inShadow = new Set(doc.nodes.shadowRootType?.index || []);
  const isHost = i => inShadow.size > 0 && !inShadow.has(i) && children[i].some(c => inShadow.has(c));
  // The layout object of each node, and the layout objects of its direct text children.
  const layout = doc.layout || {};
  const layoutOf = new Map();
  (layout.nodeIndex || []).forEach((nodeIdx, l) => layoutOf.set(nodeIdx, l));
  // <body>: the element child of the document's <html> that v2 walks from. A script can put another pair of them elsewhere.
  // It can also put an element called "body" in front of the real one: with two, nothing here says which of them v2 walks.
  const bodies = [];
  for (let i = 0; i < n; i++) if (tagOf(i) === 'body' && tagOf(parent[i]) === 'html' && type[parent[parent[i]]] === 9) bodies.push(i);
  const body = bodies.length ? bodies[0] : -1;
  // Element-child paths from <body>, exactly as snapshot_v2.cjs counts them (element children only: no text, comment,
  // pseudo-element or shadow-root node). Shadow content is under a shadow root, so it gets no path. A SHADOW HOST is a join
  // barrier: Blink lists its children in composed order (shadow content first, light children under their <slot>), so
  // v2's light-DOM paths below it cannot be matched. Its path is kept in `barriers`; nothing below it is joined.
  const walk = isBarrier => {
    const pathOf = new Map(), path = new Array(n).fill(null), barriers = new Set();
    if (body < 0) return {path, pathOf, barriers};
    path[body] = '';
    pathOf.set('', body);
    const stack = [body];
    while (stack.length) {
      const at = stack.pop();
      if (isBarrier(at)) {barriers.add(path[at]); continue;}
      let k = 0;
      for (const child of children[at]) {
        if (!isElement(child)) continue;
        const p = path[at] === '' ? String(k) : `${path[at]}.${k}`;
        k++;
        path[child] = p;
        pathOf.set(p, child);
        stack.push(child);
      }
    }
    return {path, pathOf, barriers};
  };
  const {path, pathOf, barriers} = walk(i => children[i].some(c => type[c] === 11));
  const bounds = l => (l === undefined ? null : (layout.bounds || [])[l] || null);
  const style = (l, name) => (l === undefined ? '' : str(((layout.styles || [])[l] || [])[S[name]]));
  const paint = l => (l === undefined ? -1 : (layout.paintOrders || [])[l] ?? -1);
  const textOpacity = l => (layout.textColorOpacities || [])[l];
  return {n, parent, type, backend, children, isHost, attrs, tagOf, valueOf, isElement, layoutOf, path, pathOf, body, bodies, barriers, walk,
    bounds, style, paint, textOpacity, layoutCount: (layout.nodeIndex || []).length, layout,
    contentWidth: doc.contentWidth, contentHeight: doc.contentHeight};
}

// ---------------------------------------------------------------------------------------------
// Visibility from layout
// ---------------------------------------------------------------------------------------------

const area = box => (box ? Math.max(0, box[2]) * Math.max(0, box[3]) : 0);
const overlaps = (a, b, axis) => (axis === 'x' ? a[0] < b[0] + b[2] && b[0] < a[0] + a[2] : a[1] < b[1] + b[3] && b[1] < a[1] + a[3]);

function effectiveOpacity(D, i) {
  let alpha = 1;
  for (let at = i, hops = 0; at >= 0 && hops < MAX_ANCESTORS; at = D.parent[at], hops++) {
    const value = parseFloat(D.style(D.layoutOf.get(at), 'opacity'));
    if (Number.isFinite(value)) alpha *= value;
  }
  return alpha;
}

function inScroller(D, i) {
  for (let at = D.parent[i], hops = 0; at >= 0 && hops < MAX_ANCESTORS && at !== D.body; at = D.parent[at], hops++) {
    const [ox, oy = ox] = D.style(D.layoutOf.get(at), 'overflow').split(/\s+/);
    if ([ox, oy].some(v => v === 'auto' || v === 'scroll')) return true;
  }
  return false;
}

// Is this box hidden by its own style, the opacity of its ancestors, the edges of the document or an ancestor that
// clips its overflow? `i` is the element that owns the box.
function boxHidden(D, i, box) {
  const l = D.layoutOf.get(i);
  if (D.style(l, 'display') === 'none' || ['hidden', 'collapse'].includes(D.style(l, 'visibility'))) return 'style';
  if (effectiveOpacity(D, i) < 0.05) return 'opacity';
  // Off the document: only for a box no ancestor can scroll into view. Inside a scroll container (an app shell's main
  // area, a carousel) a box past the edge is content the user scrolls to, never "hidden".
  if (!inScroller(D, i)) {
    if (box[0] + box[2] <= 0 || box[1] + box[3] <= 0) return 'off_document';
    if (Number.isFinite(D.contentWidth) && D.contentWidth > 0 && box[0] >= D.contentWidth + 1) return 'off_document';
    if (Number.isFinite(D.contentHeight) && D.contentHeight > 0 && box[1] >= D.contentHeight + 1) return 'off_document';
  }
  // Clipped by an ancestor, up to the first ancestor that scrolls (its content can be scrolled into view, an app shell's
  // main area included). A fixed-position element (a top-layer modal <dialog> or popover among them) is never clipped by
  // its ancestors. An absolutely positioned one escapes the ancestors between it and its containing block (the nearest
  // positioned ancestor): those are skipped, and the containing block and what is above it still clip it.
  // `escaping`: the nearest out-of-flow box so far (the element or an ancestor) is absolutely positioned and its
  // containing block has not been reached yet.
  let escaping = false;
  for (let at = i, hops = 0; at >= 0 && hops < MAX_ANCESTORS && at !== D.body; at = D.parent[at], hops++) {
    const position = D.style(D.layoutOf.get(at), 'position');
    if (position === 'fixed') return null;
    if (at === i) {escaping = position === 'absolute'; continue;}
    if (escaping && (!position || position === 'static')) continue;   // between an absolute box and its containing block
    escaping = position === 'absolute';                                // this box clips; an absolute one escapes further up
    const al = D.layoutOf.get(at);
    const outer = D.bounds(al);
    if (!outer) continue;
    const [ox, oy = ox] = D.style(al, 'overflow').split(/\s+/);
    if ([ox, oy].some(v => v === 'auto' || v === 'scroll')) return null;
    const clipX = ['hidden', 'clip'].includes(ox), clipY = ['hidden', 'clip'].includes(oy);
    if ((clipX && !overlaps(box, outer, 'x')) || (clipY && !overlaps(box, outer, 'y'))) return 'clipped';
  }
  return null;
}

function structural(D, i) {
  const a = D.attrs(i);
  if ('contenteditable' in a && String(a.contenteditable).toLowerCase() !== 'false') return true;
  const roles = String(a.role || '').toLowerCase().split(/\s+/);
  return roles.some(r => WIDGET_ROLES.has(r)) || (roles.includes('gridcell') && 'tabindex' in a);
}

// The text boxes behind a v2 text node: its own non-blank text and that of the inline children v2's ownText merges.
function textBoxes(D, i, depth = 0, out = []) {
  for (const c of D.children[i]) {
    if (D.type[c] === 3) {
      if (D.valueOf(c).trim()) out.push({owner: i, l: D.layoutOf.get(c)});
    } else if (depth < 6 && D.isElement(c) && INLINE.has(D.tagOf(c)) && !structural(D, c)) {
      textBoxes(D, c, depth + 1, out);
    }
  }
  return out;
}

// Why a laid-out text box cannot be read, or null. `owner` is the element that holds the text.
function textBoxHidden(D, owner, l) {
  const box = D.bounds(l), opacity = D.textOpacity(l);
  if (!box || box[2] <= 1 || box[3] <= 1) return 'zero_area';
  return Number.isFinite(opacity) && opacity < 0.05 ? 'transparent' : boxHidden(D, owner, box);
}

// A v2 text node (an element with its own text): hidden only on POSITIVE evidence, i.e. every non-blank text box it shows
// is laid out and unreadable (empty, transparent, off the document, clipped). No laid-out text box at all is "unknown":
// kept (v2's own checks already removed what is not rendered).
function textHidden(D, i) {
  const boxes = textBoxes(D, i).filter(b => b.l !== undefined);
  if (!boxes.length) return null;
  let reason = null;
  for (const {owner, l} of boxes) {
    const why = textBoxHidden(D, owner, l);
    if (!why) return null;  // one readable box is enough
    reason = reason || why;
  }
  return reason;
}

// Does a passage hold words that the layout shows nowhere? `trace` says which text nodes v2 took them from (snapshot_v2.cjs passageText),
// and exactly those are judged. One that is not where v2 found it counts as hidden.
function wordsHidden(D, i, trace) {
  if (typeof trace !== 'string') return true;
  // `around`: the boxes of the paragraph's own elements that can clip the words, from the inside out. boxHidden stops at a fixed or
  // scrolling ancestor and after MAX_ANCESTORS, and a small icon link can be any of these.
  const enter = (at, above) => {
    const kids = D.children[at], l = D.layoutOf.get(at), position = D.style(l, 'position');
    const [x, y = x] = D.style(l, 'overflow').split(/\s+/), own = parseFloat(D.style(l, 'opacity'));
    let around = position === 'fixed' ? null : above?.around ?? null;
    if (position === 'absolute') while (around && !around.positioned) around = around.next;   // it escapes up to its containing block
    return {at, alpha: (above ? above.alpha : effectiveOpacity(D, D.parent[at])) * (Number.isFinite(own) ? own : 1),
      around: {box: D.bounds(l), x, y, positioned: !!position && position !== 'static', next: around},
      // Below a shadow host Blink lists the children in another order: nothing there can be looked up.
      shadow: D.isHost(at), elements: kids.filter(D.isElement), texts: kids.filter(c => D.type[c] === 3 && D.valueOf(c).trim())};
  };
  const clips = value => value === 'hidden' || value === 'clip', scrolls = value => value === 'auto' || value === 'scroll';
  const clipped = (box, around) => {
    let x = true, y = true;   // until an element that scrolls that way: its words can be scrolled into view
    for (let by = around; by && (x || y); by = by.next) {
      if (by.box && (x && clips(by.x) && !overlaps(box, by.box, 'x') || y && clips(by.y) && !overlaps(box, by.box, 'y'))) return true;
      x = x && !scrolls(by.x);
      y = y && !scrolls(by.y);
    }
    return false;
  };
  const stack = [enter(i)];
  for (const [, move, n] of trace.matchAll(/([>t<])(\d*)/g)) {
    if (move === '<') {stack.pop(); continue;}
    const here = stack.at(-1), c = (move === 't' ? here.texts : here.elements)[n];
    if (c === undefined || here.shadow) return true;
    if (move === '>') {stack.push(enter(c, here)); continue;}
    const l = D.layoutOf.get(c);
    if (l === undefined || here.alpha < 0.05 || textBoxHidden(D, here.at, l) || clipped(D.bounds(l), here.around)) return true;
  }
  return false;
}

// Takes back every passage that holds hidden words, and every one whose element is not where the layout has it. The plain text stays.
// This has its own look at where the elements are, apart from the join in annotate(): a web component on the page can end that one.
function judgePassages(snapshot, paths, D, passagePaths) {
  const {pathOf, barriers} = D.walk(D.isHost), held = [];
  let known = 0, lost = 0;
  for (const node of snapshot.nodes) {
    const path = paths.get(node.id);
    if (node.frame !== 0 || node.frame_host || typeof path !== 'string') continue;
    // Below a shadow host Blink lists the elements in another order. Its paragraphs stay as they are, unjudged.
    if (barriers.size && path !== '') {
      let below = barriers.has('');
      for (let dot = path.indexOf('.'); dot > 0 && !below; dot = path.indexOf('.', dot + 1)) below = barriers.has(path.slice(0, dot));
      if (below) continue;
    }
    const i = pathOf.get(path), found = i !== undefined && D.tagOf(i) === node.tag.toLowerCase();
    if (found) known++; else lost++;
    if (node.passage) held.push([node, found ? i : -1]);
  }
  const unsure = D.bodies.length > 1;
  if (!unsure && lost > MAX_DRIFT * (known + lost)) return;   // the page changed in between: nothing here is about these words
  for (const [node, i] of held) if (unsure || i < 0 || wordsHidden(D, i, passagePaths.get(node.id))) v2.dropPassage(node);
}

// An interactive v2 node: only strong evidence marks it (an inline element can have a zero-area box of its own while its
// content shows, so area alone never does).
function controlHidden(D, i) {
  const box = D.bounds(D.layoutOf.get(i));
  if (!box || area(box) === 0) return null;
  return boxHidden(D, i, box);
}

// ---------------------------------------------------------------------------------------------
// Overlay: a modal dialog, or the listbox of an expanded combobox, that is on top where it stands
// ---------------------------------------------------------------------------------------------

function axIndex(ax) {
  const byBackend = new Map();
  for (const node of (ax && Array.isArray(ax.nodes) ? ax.nodes : [])) {
    if (!node || node.ignored || !Number.isInteger(node.backendDOMNodeId)) continue;
    const props = {};
    for (const p of node.properties || []) if (p && p.name) props[p.name] = p.value?.value;
    byBackend.set(node.backendDOMNodeId, {role: String(node.role?.value || ''), name: String(node.name?.value || ''), props});
  }
  return byBackend;
}

// The element that owns the topmost painted box at (x, y), document coordinates; -1 when nothing is painted there.
function topmostAt(D, x, y) {
  let best = -1, owner = -1;
  for (let l = 0; l < D.layoutCount; l++) {
    const b = D.bounds(l);
    if (!b || x < b[0] || x > b[0] + b[2] || y < b[1] || y > b[1] + b[3]) continue;
    const order = D.paint(l);
    if (order > best) {best = order; owner = D.layout.nodeIndex[l];}
  }
  if (owner < 0) return -1;
  return D.isElement(owner) ? owner : D.parent[owner];
}

const underPath = (path, prefix) => path === prefix || path.startsWith(prefix === '' ? '' : prefix + '.');
const within = (D, i, root) => {
  const p = D.path[i], prefix = D.path[root];
  return p !== null && prefix !== null && underPath(p, prefix);
};

// Is the topmost painted box at the centre of `i`'s box part of `i`'s subtree?
function onTop(D, i) {
  const box = D.bounds(D.layoutOf.get(i));
  if (!box || box[2] < 20 || box[3] < 20) return false;
  const owner = topmostAt(D, box[0] + box[2] / 2, box[1] + box[3] / 2);
  return owner >= 0 && within(D, owner, i);
}

// Does the dialog keep the page behind it from being used? Probed just OUTSIDE its box: what is on top there must be the
// dialog itself (a ::backdrop), or a positioned layer that is not one of its ancestors (a scrim). A cookie bar marked
// aria-modal that leaves the page usable is not an overlay.
function blocksPage(D, i) {
  const box = D.bounds(D.layoutOf.get(i));
  // Four probes, one on each side. At least two sides must have something painted, and every side that does must agree
  // the page is covered: one stray layer next to a cookie bar is not a modal.
  const probes = [[box[0] - 24, box[1] + box[3] / 2], [box[0] + box[2] / 2, box[1] - 24],
    [box[0] + box[2] + 24, box[1] + box[3] / 2], [box[0] + box[2] / 2, box[1] + box[3] + 24]];
  const html = D.bounds(D.layoutOf.get(D.parent[D.body]));
  const pageWidth = html ? html[2] : 0;
  const covers = (outer, inner) => outer && inner[0] >= outer[0] && inner[1] >= outer[1] &&
    inner[0] + inner[2] <= outer[0] + outer[2] && inner[1] + inner[3] <= outer[1] + outer[3];
  let judged = 0, largeScrim = false;
  for (const [x, y] of probes) {
    if (x < 0 || y < 0) continue;
    const owner = topmostAt(D, x, y);
    // Nothing painted, or only the page's own background (<html>, <body>: often a spot past the viewport): no evidence.
    if (owner < 0 || owner === D.body || owner === D.parent[D.body]) continue;
    judged++;
    if (within(D, owner, i)) continue;
    let scrim = false;
    for (let at = owner, hops = 0; at >= 0 && hops < 3 && !scrim; at = D.parent[at], hops++) {
      if (at === D.body || within(D, i, at)) break;   // the body, or an ancestor of the dialog: page content
      scrim = ['absolute', 'fixed'].includes(D.style(D.layoutOf.get(at), 'position'));
      const layer = D.bounds(D.layoutOf.get(at));
      // A full-width fixed layer that covers the dialog's own box: the dimmed page behind a bottom sheet.
      if (scrim && D.style(D.layoutOf.get(at), 'position') === 'fixed' && layer && pageWidth &&
          layer[2] >= 0.9 * pageWidth && covers(layer, box)) largeScrim = true;
    }
    if (!scrim) return false;
  }
  // Two sides agreeing, or one side covered by a full-width fixed scrim under the whole dialog (a bottom sheet).
  return judged >= 2 || (judged === 1 && largeScrim);
}

function findOverlay(D, axByBackend) {
  const candidates = [];
  const controlled = new Map();  // listbox id -> the expanded elements that control it (the combobox being typed into)
  for (let i = 0; i < D.n; i++) {
    if (!D.isElement(i)) continue;
    const a = D.attrs(i);
    if (a['aria-expanded'] !== 'true') continue;
    for (const id of `${a['aria-controls'] || ''} ${a['aria-owns'] || ''}`.split(/\s+/)) {
      if (!id) continue;
      if (!controlled.has(id)) controlled.set(id, []);
      controlled.get(id).push(i);
    }
  }
  for (let i = 0; i < D.n; i++) {
    if (!D.isElement(i) || D.path[i] === null) continue;
    const a = D.attrs(i);
    const node = axByBackend.get(D.backend[i]);
    // An open <dialog> has the dialog role; one opened with showModal() sits in the top layer with the user agent's
    // `position: fixed`, which a dialog opened with show() does not have. Both facts come from Blink, not the page's words.
    const topLayerDialog = D.tagOf(i) === 'dialog' && 'open' in a && D.style(D.layoutOf.get(i), 'position') === 'fixed';
    const role = node?.role || a.role || (D.tagOf(i) === 'dialog' && 'open' in a ? 'dialog' : '');
    // Modal per the accessibility tree or the top layer (the rest of the page is inert), or an author's aria-modal that
    // really blocks the page (blocksPage, judged below).
    // The accessibility tree's `modal` is also set by an author's aria-modal: only the top layer is trusted as inert.
    const inert = topLayerDialog || (node?.props?.modal === true && a['aria-modal'] !== 'true');
    const modal = inert || a['aria-modal'] === 'true';
    let kind = null;
    if ((role === 'dialog' || role === 'alertdialog') && modal) kind = role;
    else if (role === 'listbox' && a.id && controlled.has(a.id)) kind = 'listbox';
    if (!kind) continue;
    const box = D.bounds(D.layoutOf.get(i));
    if (!box || area(box) === 0 || boxHidden(D, i, box)) continue;
    candidates.push({i, kind, name: node?.name || a['aria-label'] || '', paint: D.paint(D.layoutOf.get(i)),
      also: kind === 'listbox' ? controlled.get(a.id) : [], authorOnly: kind !== 'listbox' && !inert});
  }
  candidates.sort((x, y) => y.paint - x.paint);
  // Each candidate costs passes over the whole layout: only the highest few in paint order are judged.
  for (const c of candidates.slice(0, MAX_OVERLAY_CANDIDATES)) if (onTop(D, c.i) && (!c.authorOnly || blocksPage(D, c.i))) return c;
  return null;
}

// ---------------------------------------------------------------------------------------------
// Repeated cards
// ---------------------------------------------------------------------------------------------

const CELL_ROLES = new Set(['cell', 'gridcell']);
const HEADER_CELL_ROLES = new Set(['columnheader', 'rowheader']);
const TABLE_ROLES = new Set(['table', 'grid', 'treegrid']);
const ROWGROUP_ROLES = new Set(['rowgroup']);

function isTableRow(D, i) {
  const tag = D.tagOf(i);
  if (tag === 'tr') return true;
  const role = String(D.attrs(i).role || '').toLowerCase().trim();
  return role === 'row';
}

// ARIA grids may put layout wrappers between a table, its rows and its cells. role=presentation (or none) says the wrapper
// itself means nothing, so what it holds belongs to the element around it. No other wrapper is looked through.
const MAX_WRAPPERS = 3;
function isWrapper(D, i) {
  return ['presentation', 'none'].includes(String(D.attrs(i).role || '').toLowerCase().trim());
}

function rowKids(D, i, level = 0) {
  return D.children[i].filter(D.isElement).flatMap(k =>
    level < MAX_WRAPPERS && !['td', 'th'].includes(D.tagOf(k)) && isWrapper(D, k) ? rowKids(D, k, level + 1) : [k]);
}

function rowCells(D, i) {
  const kids = rowKids(D, i);
  const cells = [], headers = [], all = [];
  for (const k of kids) {
    const tag = D.tagOf(k);
    const role = String(D.attrs(k).role || '').toLowerCase().trim();
    if (tag === 'td' || CELL_ROLES.has(role)) cells.push(k);
    else if (tag === 'th' || HEADER_CELL_ROLES.has(role)) headers.push(k);
    else continue;
    all.push(k);
  }
  return {cells, headers, all};
}

// Text under these attributes is not evidence.
const unreadable = attrs => 'hidden' in attrs || 'inert' in attrs ||
  String(attrs['aria-hidden']).toLowerCase() === 'true' || 'contenteditable' in attrs;

function elementText(D, root) {
  for (let i = D.parent[root], depth = 0; i >= 0 && D.isElement(i); i = D.parent[i]) {
    const attrs = D.attrs(i);
    if (++depth > MAX_ANCESTORS || unreadable(attrs)) return '';
  }
  const out = [];
  const stack = [root];
  let steps = 0;
  while (stack.length && steps < 200) {
    steps++;
    const i = stack.pop();
    if (D.type[i] === 3) {
      // Only painted text is evidence. Never fall back to attributes or hidden labels.
      const l = D.layoutOf.get(i);
      const box = D.bounds(l);
      if (l === undefined || !box || box[2] <= 1 || box[3] <= 1 ||
          D.textOpacity(l) < 0.05 || boxHidden(D, D.parent[i], box)) continue;
      const s = D.valueOf(i).replace(/\s+/g, ' ').trim();
      if (s) out.push(s);
      continue;
    }
    if (!D.isElement(i)) continue;
    const tag = D.tagOf(i);
    const attrs = D.attrs(i);
    if (['script','style','noscript','textarea','select','input','template'].includes(tag) ||
        unreadable(attrs) || effectiveOpacity(D, i) < 0.05) continue;
    const kids = D.children[i];
    for (let k = kids.length - 1; k >= 0; k--) stack.push(kids[k]);
  }
  return out.join(' ').replace(/\s+/g, ' ').trim();
}

function tableAncestor(D, rowEl) {
  let p = D.parent[rowEl];
  for (let hops = 0, wrappers = 0; hops < 2 && p >= 0; p = D.parent[p]) {
    if (D.tagOf(p) !== 'table' && isWrapper(D, p)) {
      if (++wrappers > MAX_WRAPPERS) break;
      continue;
    }
    hops++;
    const tag = D.tagOf(p);
    const role = String(D.attrs(p).role || '').toLowerCase().trim();
    if (tag === 'table' || TABLE_ROLES.has(role)) return p;
    if (tag !== 'tbody' && tag !== 'thead' && tag !== 'tfoot' && !ROWGROUP_ROLES.has(role)) break;
  }
  return -1;
}

function simpleCells(D, cells) {
  return cells.length <= MAX_TABLE_COLS && cells.every((cell, i) => {
    const a = D.attrs(cell);
    return ['colspan','rowspan','aria-colspan','aria-rowspan'].every(k => !(k in a) || a[k] === '1') &&
      (!('aria-colindex' in a) || Number(a['aria-colindex']) === i + 1);
  });
}

// A header names a column only where it stands above it. In a native table the browser guarantees that. In a grid built from
// blocks, one table can hold several panes that each number their columns from the start, so position on screen decides.
function headersFit(D, tableEl, headerCells, cells) {
  if (D.tagOf(tableEl) === 'table') return true;
  return cells.every((cell, i) => {
    const a = D.bounds(D.layoutOf.get(headerCells[i])), b = D.bounds(D.layoutOf.get(cell));
    if (!a || !b || a[2] <= 1 || b[2] <= 1) return false;
    return Math.min(a[0] + a[2], b[0] + b[2]) - Math.max(a[0], b[0]) >= 0.5 * Math.min(a[2], b[2]);
  });
}

function tableHeaders(D, tableEl, redact) {
  const none = {labels: [], cells: []};
  if (tableEl < 0) return none;
  // Several header rows in a grid built from blocks mean several sections or panes, and nothing says which data each one names.
  const native = D.tagOf(tableEl) === 'table';
  const queue = [tableEl];
  let steps = 0, found = null;
  while (queue.length && steps < 80) {
    steps++;
    const cur = queue.shift();
    for (const k of D.children[cur]) {
      if (!D.isElement(k)) continue;
      const tag = D.tagOf(k);
      const role = String(D.attrs(k).role || '').toLowerCase().trim();
      if (isTableRow(D, k)) {
        const {cells, headers} = rowCells(D, k);
        if (headers.length && !cells.length) {
          if (!simpleCells(D, headers)) return none;
          if (found) return none;
          found = {cells: headers, labels: headers.map(h => {
            const label = elementText(D, h);
            return String(redact(label)).replace(/\s+/g, ' ').trim().slice(0, 60);
          })};
          if (native) return found;
        }
        continue;
      }
      if (tag === 'thead' || tag === 'tbody' || ROWGROUP_ROLES.has(role) || isWrapper(D, k)) queue.push(k);
    }
  }
  return found && !queue.length ? found : none;
}

function skeleton(D, i) {
  const a = D.attrs(i);
  if (isTableRow(D, i)) {
    const {cells, headers} = rowCells(D, i);
    if (cells.length) return `row|${D.tagOf(i)}|${a.role || ''}|data:${cells.length + headers.length}`;
    if (headers.length) return `row|${D.tagOf(i)}|${a.role || ''}|hdr:${headers.length}`;
  }
  const kids = D.children[i].filter(D.isElement);
  const level1 = new Set(kids.map(D.tagOf));
  const level2 = new Set();
  for (const k of kids) for (const g of D.children[k]) if (D.isElement(g)) level2.add(D.tagOf(g));
  return `${D.tagOf(i)}|${a.role || ''}|${[...level1].sort().join(',')}|${[...level2].sort().join(',')}`;
}

// A page laid out with a table: one cell to a row, such as the header, everything else and the footer. One of its rows holds nearly
// the whole group, with the page's real rows in a table of their own inside it. Those are the list, not the three parts of the page.
// A result list with one row opened up looks alike, but there the big row still begins as its neighbours do.
const LAYOUT_ROW_SHARE = 0.8;
function isPageLayout(D, group, candidates, nodePaths) {
  if (!group.items.every(i => isTableRow(D, i) && rowCells(D, i).all.length === 1)) return false;
  const held = new Array(group.items.length).fill(0);
  for (const item of group.members.values()) held[item]++;
  const main = held.indexOf(Math.max(...held));
  if (held[main] <= LAYOUT_ROW_SHARE * group.coverage) return false;
  const inside = D.path[group.items[main]] + '.';
  const inner = candidates.find(c => c.parentPath.startsWith(inside) && c.coverage * 4 >= held[main] && c.items.every(i => isTableRow(D, i)));
  if (!inner) return false;
  let table = D.pathOf.get(inner.parentPath);
  while (D.tagOf(table) !== 'table' && D.path[table].startsWith(inside)) table = D.parent[table];
  const cut = D.tagOf(table) === 'table' ? D.path[table] : inner.parentPath;
  const said = group.items.map(() => '');
  for (const {index, path} of nodePaths) {
    const item = group.members.get(index);
    if (item !== undefined && !underPath(path, cut)) said[item] += D.tagOf(D.pathOf.get(path)) + ' ';
  }
  const start = tags => tags.split(' ').slice(0, 2).join(' ');
  const alike = said.filter((tags, item) => item !== main && start(tags) === start(said[main])).length;
  // Three at least: a header and a footer can begin alike by chance.
  return said[main] === '' || alike < 3 || alike * 2 < group.items.length - 1;
}

// `nodePaths`: the main-frame v2 nodes as [{index, path}]. Returns [{parent, items: [elementIndex...], members: Map(v2
// index -> item number)}], outermost-first, never nested.
function findGroups(D, nodePaths) {
  const ancestors = new Set();
  for (const {path} of nodePaths) {
    const parts = path === '' ? [] : path.split('.');
    for (let k = 0; k <= parts.length; k++) ancestors.add(parts.slice(0, k).join('.'));
  }
  const candidates = [];
  for (const parentPath of ancestors) {
    const parent = D.pathOf.get(parentPath);
    if (parent === undefined) continue;
    const kids = D.children[parent].filter(D.isElement);
    if (kids.length < MIN_ITEMS) continue;
    const bySignature = new Map();
    for (const kid of kids) {
      const box = D.bounds(D.layoutOf.get(kid));
      if (!box || area(box) === 0 || boxHidden(D, kid, box)) continue;
      const sig = skeleton(D, kid);
      if (!bySignature.has(sig)) bySignature.set(sig, []);
      bySignature.get(sig).push(kid);
    }
    for (const members of bySignature.values()) {
      if (members.length < MIN_ITEMS) continue;
      const widths = members.map(k => D.bounds(D.layoutOf.get(k))[2]).sort((x, y) => x - y);
      const median = widths[Math.floor(widths.length / 2)];
      const items = members.filter(k => Math.abs(D.bounds(D.layoutOf.get(k))[2] - median) <= 0.2 * Math.max(median, 1));
      if (items.length < MIN_ITEMS) continue;
      // Which v2 node falls in which item: the path segment just below the parent.
      const itemOf = new Map(items.map((k, number) => [D.path[k], number]));
      const members2 = new Map();
      const depth = parentPath === '' ? 0 : parentPath.split('.').length;
      for (const {index, path} of nodePaths) {
        const parts = path === '' ? [] : path.split('.');
        if (parts.length <= depth || parts.slice(0, depth).join('.') !== parentPath) continue;
        const itemPath = parts.slice(0, depth + 1).join('.');
        if (itemOf.has(itemPath)) members2.set(index, itemOf.get(itemPath));
      }
      const used = new Set(members2.values());
      if (used.size < MIN_ITEMS) continue;
      candidates.push({parentPath, items, members: members2, coverage: members2.size, depth});
    }
  }
  candidates.sort((x, y) => y.coverage - x.coverage || x.depth - y.depth);
  const chosen = [], taken = new Set();
  for (const c of candidates) {
    if (chosen.length >= MAX_GROUPS) break;
    if (isPageLayout(D, c, candidates, nodePaths)) continue;
    if ([...c.members.keys()].some(index => taken.has(index))) continue;  // nested in (or overlapping) a chosen group
    chosen.push(c);
    for (const index of c.members.keys()) taken.add(index);
  }
  return chosen;
}

// ---------------------------------------------------------------------------------------------
// Joining and annotating
// ---------------------------------------------------------------------------------------------

// Mutates `snapshot` (a v2 snapshot) and returns its `layout`. `paths`: Map(ref -> path) from collectSnapshot, `passagePaths`: Map(ref
// -> where the words of its passage stand).
function annotate(snapshot, paths, dom, ax, {redact = value => value, framePaths = new Map(), markerPaths = new Map(),
  passagePaths = new Map()} = {}) {
  const D = indexDocument(dom, 0);
  if (D.body < 0) throw new Degraded('no_body');
  judgePassages(snapshot, paths, D, passagePaths);
  const joined = [];
  let mismatched = 0;
  snapshot.nodes.forEach((node, index) => {
    if (node.frame !== 0 || node.frame_host) return;
    const path = paths.get(node.id);
    if (typeof path !== 'string') return;
    // Below a shadow host the two trees are ordered differently: not joinable, and not drift either.
    for (const barrier of D.barriers) if (barrier === '' || path.startsWith(barrier + '.')) return;
    const i = D.pathOf.get(path);
    if (i === undefined || D.tagOf(i) !== node.tag.toLowerCase()) {mismatched++; return;}
    joined.push({index, path, i});
  });
  if (joined.length + mismatched > 0 && mismatched / (joined.length + mismatched) > MAX_DRIFT) throw new Degraded('drift');
  // 1. Hidden text out, hidden controls marked.
  const drop = new Set();
  for (const {index, i} of joined) {
    const node = snapshot.nodes[index];
    if (node.id[0] === 't') {
      if (node.text && textHidden(D, i)) {drop.add(index);}
    } else if (controlHidden(D, i)) node.lh = true;
  }
  // 2. Overlay.
  const overlay = findOverlay(D, axIndex(ax));
  let overlayOut = null;
  if (overlay) {
    // The overlay's subtree, plus (for a listbox) the combobox that opened it: the agent keeps seeing what it types into.
    // An overlay that stands in or below a shadow host has no path that v2 knows: the same path is another element there. Then
    // nothing is marked, and the agent sees the whole page.
    const light = D.walk(D.isHost);
    const prefixes = light.path[overlay.i] === null ? [] : [overlay.i, ...overlay.also].map(i => light.path[i]).filter(p => p !== null);
    const within = path => prefixes.some(prefix => underPath(path, prefix));
    // What a web component in the overlay holds counts too, although it cannot be joined.
    const all = [...light.barriers], hosts = all.filter(within), held = new Set(joined.map(j => j.index));
    const below = (path, some) => some.some(host => host === '' || path.startsWith(host + '.'));
    // A node or frame outside every component that is not where v2 saw it: the page changed in between, and no path proves anything.
    // Then nothing is marked either, and the agent sees the whole page.
    const moved = snapshot.nodes.some((node, index) => node.frame === 0 && !node.frame_host && !held.has(index) &&
      typeof paths.get(node.id) === 'string' && !below(paths.get(node.id), all)) ||
      [...framePaths.values(), ...markerPaths.values()].some(path => typeof path === 'string' && !below(path, all) &&
        !['iframe', 'frame'].includes(D.tagOf(light.pathOf.get(path))));
    const known = (index, path) => held.has(index) || below(path, hosts);
    let inside = 0;
    // What a frame inside the overlay holds (a sign-in form in a same-site iframe, a CAPTCHA's frame marker) belongs to
    // it too: judged by the path of the main-frame <iframe> it sits in. Never for a cross-site frame's content (v2 does
    // not inline it), only for its one marker node.
    snapshot.nodes.forEach((node, index) => {
      if (drop.has(index)) return;
      const own = node.frame === 0 && !node.frame_host;
      const path = own ? paths.get(node.id) : node.frame_host ? markerPaths.get(node.id) : framePaths.get(node.frame);
      if (!moved && typeof path === 'string' && within(path) && (!own || known(index, path))) {node.ov = true; inside++;}
    });
    // A node marked `ov` without an overlay makes the host reject the snapshot, so a frame's content counts too.
    if (inside) overlayOut = {role: overlay.kind, name: String(redact(String(overlay.name))).slice(0, 200)};
  }
  // 3. Cards & semantic tables.
  const domOfIndex = new Map(joined.map(({index, i}) => [index, i]));
  const groups = findGroups(D, joined.filter(j => !drop.has(j.index)).map(({index, path}) => ({index, path})));
  const tableGroups = new Map();
  const groupsOut = groups.map((g, id) => {
    for (const [index, item] of g.members) snapshot.nodes[index].cg = [id, item];
    const isTable = g.items.every(i => isTableRow(D, i) && rowCells(D, i).cells.length > 0);
    const out = {id, items: Math.min(g.items.length, 100_000)};
    if (isTable) {
      out.table = true;
      const cellIndexByRow = g.items.map(rowEl => {
        const list = rowCells(D, rowEl).all.slice(0, MAX_TABLE_COLS);
        return new Map(list.map((cellEl, col) => [cellEl, col]));
      });
      for (const [index, item] of g.members) {
        const cellMap = cellIndexByRow[item];
        const rowEl = g.items[item];
        let at = domOfIndex.get(index);
        for (let hops = 0; hops < MAX_ANCESTORS && at !== undefined && at >= 0 && at !== rowEl; hops++) {
          if (cellMap.has(at)) {snapshot.nodes[index].cell = cellMap.get(at); break;}
          at = D.parent[at];
        }
      }
      const tbl = tableAncestor(D, g.items[0]);
      if (tbl >= 0) {
        tableGroups.set(tbl, tableGroups.has(tbl) ? null : id);
        const {labels: hdrs, cells: headerCells} = tableHeaders(D, tbl, redact);
        if (hdrs.some(Boolean) && g.items.every(i => {
          const all = rowCells(D, i).all;
          return all.length === hdrs.length && simpleCells(D, all) && headersFit(D, tbl, headerCells, all);
        })) out.headers = hdrs;
      }
    }
    return out;
  });
  // A visible irregular row or another rowgroup can fall outside the
  // repeated pattern. Count it even when none of its cells were captured.
  if (tableGroups.size) {
    const counts = new Map();
    for (let i = 0; i < D.n; i++) {
      if (!D.isElement(i) || !isTableRow(D, i)) continue;
      const id = tableGroups.get(tableAncestor(D, i));
      if (id == null || !rowCells(D, i).cells.length) continue;
      const box = D.bounds(D.layoutOf.get(i));
      if (box && area(box) > 0 && !boxHidden(D, i, box)) counts.set(id, (counts.get(id) || 0) + 1);
    }
    for (const [id, count] of counts) groupsOut[id].items = Math.max(groupsOut[id].items, Math.min(count, 100_000));
  }
  // Only expose a pager association, never the DOM id itself. Duplicate ids or
  // multiple groups under one table leave the association unknown.
  if (tableGroups.size) {
    const ids = new Map();
    for (let i = 0; i < D.n; i++) {
      if (!D.isElement(i)) continue;
      const key = D.attrs(i).id;
      if (key) ids.set(key, ids.has(key) ? null : i);
    }
    for (const {index, i} of joined) {
      const node = snapshot.nodes[index];
      if (!node.id.startsWith('e') || !/^(next|previous)$/i.test(node.name)) continue;
      const target = D.attrs(i)['aria-controls'];
      if (!target || /\s/.test(target)) continue;
      const group = tableGroups.get(ids.get(target));
      if (Number.isInteger(group)) node.page_group = group;
    }
  }
  if (drop.size) snapshot.nodes = snapshot.nodes.filter((_, index) => !drop.has(index));
  return {engine: 'v3', overlay: overlayOut, groups: groupsOut, pruned: drop.size, degraded: null};
}

const withTimeout = (promise, ms) => new Promise((resolve, reject) => {
  const timer = setTimeout(() => reject(new Degraded('timeout')), ms);
  promise.then(value => {clearTimeout(timer); resolve(value);}, error => {clearTimeout(timer); reject(error);});
});

// The DOM snapshot, then the accessibility tree asked only about the document's dialogs (Accessibility.queryAXTree): the full
// tree of a large page is hundreds of MB and only the dialogs' role, name and `modal` are needed. A query that fails
// leaves the author's aria-modal, judged by blocksPage.
async function capture(cdp, ms = CAPTURE_MS) {
  return withTimeout((async () => {
    const dom = await cdp.send('DOMSnapshot.captureSnapshot', {computedStyles: STYLES, includePaintOrder: true,
      includeDOMRects: true, includeTextColorOpacities: true});
    const ax = {nodes: []};
    try {
      const D = indexDocument(dom, 0);
      const root = D.backend[0];   // the document: a top-layer dialog is not under <body> in the accessibility tree
      if (Number.isInteger(root)) {
        for (const role of ['dialog', 'alertdialog']) {
          const found = await cdp.send('Accessibility.queryAXTree', {backendNodeId: root, role}).catch(() => ({nodes: []}));
          for (const node of found.nodes || []) if (ax.nodes.length < 50) ax.nodes.push(node);
        }
      }
    } catch { /* annotate() reports the document problem itself */ }
    return [dom, ax];
  })(), ms);
}

// GlassView: the semantic (v3) snapshot, what the agent sees through the glass.
// Drop-in for hooks.snapshot when the session asked for v3. `opts` are collectSnapshot's (sameSite, secrets).
async function collectGlassView(page, session, opts = {}) {
  const paths = new Map(), framePaths = new Map(), markerPaths = new Map(), passagePaths = new Map();
  const snapshot = await v2.collectSnapshot(page, {...opts, paths, framePaths, markerPaths, passagePaths});
  try {
    // A node-clipped table can still be annotated within the same CDP limits.
    // Never extend the captured node set or clear its truncation flags.
    if ((snapshot.limited_by || snapshot.omitted) &&
        !(snapshot.limited_by === 'nodes' && snapshot.truncated &&
          snapshot.nodes.some(n => n.tag === 'td' || n.role === 'cell' || n.role === 'gridcell')))
      throw new Degraded('size');
    const cdp = session && typeof session.cdp === 'function' ? await session.cdp() : null;
    if (!cdp) throw new Degraded('no_cdp');
    // Every node the renderer holds (text, closed shadow trees and other frames included): counted by Blink, out of the
    // page's reach. A count that cannot be read is no green light (fail closed).
    const counters = await withTimeout(cdp.send('Memory.getDOMCounters'), 1000).catch(() => null);
    if (!counters || !Number.isFinite(counters.nodes) || counters.nodes > MAX_DOM_COUNTER_NODES) throw new Degraded('size');
    const [dom, ax] = await capture(cdp, opts.captureMs ?? CAPTURE_MS);
    const redact = opts.secrets ? v2.makeRedactor(opts.secrets) : (value => value);
    snapshot.layout = annotate(snapshot, paths, dom, ax, {redact, framePaths, markerPaths, passagePaths});
  } catch (error) {
    // Undo whatever annotate() had marked on the nodes before it threw: the v2 snapshot stands as it was.
    for (const node of snapshot.nodes) {delete node.lh; delete node.ov; delete node.cg; delete node.cell; delete node.page_group;}
    snapshot.layout = {engine: 'v3', overlay: null, groups: [], pruned: 0,
      degraded: error instanceof Degraded ? error.kind : 'error'};
  }
  return snapshot;
}

module.exports = {collectGlassView, annotate, indexDocument, STYLES, LIMITS: {CAPTURE_MS, MAX_DOM_NODES,
  MAX_DOM_COUNTER_NODES, MAX_OVERLAY_CANDIDATES, MAX_GROUPS, MIN_ITEMS, MAX_DRIFT}};
