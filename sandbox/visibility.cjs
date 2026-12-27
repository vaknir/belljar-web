// Shared visibility rules for snapshot.cjs (fetch, HTML snapshot), snapshot_v2.cjs (session
// snapshot) and readiness.cjs. Everything the page evaluates has to be self-contained source, so the logic lives in
// ONE function (createVisibility) that is stringified into the page, and withVisibility() builds
// the evaluable function. Nothing here may close over module scope.
//
// Changing a rule here changes `fetch` output: tests/test_snapshot_delta.py pins the fetch
// snapshot byte-for-byte against the baseline implementation (8fd5e05).

// Runs inside the page. Returns a per-document helper; call V.assess(el) for any element.
function createVisibility() {
  // Page-defined shadowing is real: <form><input name="parentElement"> makes form.parentElement
  // the input. Native getters/methods are captured once, up front.
  const getter = (proto, property) => Object.getOwnPropertyDescriptor(proto, property).get;
  const parentElementOf = getter(Node.prototype, 'parentElement');
  const closest = Element.prototype.closest;
  const rectOf = Element.prototype.getBoundingClientRect;
  const opacity = new Map(), backgrounds = new Map(), cache = new Map();
  const rgba = value => {
    if (!/^rgba?\(/.test(value)) return null;
    const parts = value.match(/[\d.]+/g).map(Number);
    return [...parts.slice(0,3), parts[3] ?? 1];
  };
  const inBody = element => !!closest.call(element, 'body');
  function assess(element) {
    const known = cache.get(element);
    if (known) return known;
    const parent = parentElementOf.call(element);
    // Parents are always assessed first (opacity and background are inherited from them).
    if (parent && !cache.has(parent) && inBody(parent)) assess(parent);
    const style = getComputedStyle(element);
    const alpha = (opacity.get(parent) ?? 1) * Number(style.opacity);
    opacity.set(element, alpha);
    const ownBackground = rgba(style.backgroundColor);
    const background = ownBackground?.[3] === 1 ? ownBackground :
      style.backgroundImage !== 'none' ? null : backgrounds.get(parent);
    backgrounds.set(element, background);
    const struck = style.textDecorationLine.includes('line-through');
    const rect = rectOf.call(element);
    const clipped = (/^rect\(\s*0(?:px)?\s*,\s*0(?:px)?\s*,\s*0(?:px)?\s*,\s*0(?:px)?\s*\)$/.test(style.clip) ||
      /^inset\(50%/.test(style.clipPath) ||
      ((rect.width <= 1 || rect.height <= 1) &&
       [style.overflowX,style.overflowY].some(value => ['hidden','clip'].includes(value))));
    const removed = style.display === 'none' || alpha < .05 || clipped;
    let textHidden = () => true;
    if (!removed) {
      // A zero-size/zero-font/hidden container may have visible children with
      // overrides or display:contents. Assess its own text without deleting them.
      const foreground = rgba(style.webkitTextFillColor || style.color);
      const decorated = style.textShadow !== 'none' || parseFloat(style.webkitTextStrokeWidth) > 0 ||
        [style.backgroundClip,style.webkitBackgroundClip].includes('text');
      const unreadableColor = !decorated && foreground && (foreground[3] < .05 ||
        (foreground[3] === 1 && background && foreground.slice(0,3).every((c,i) => c === background[i])));
      textHidden = text => {
        const range = document.createRange(); range.selectNodeContents(text);
        const bounds = range.getBoundingClientRect();
        const offCanvas = (bounds.left + scrollX < -999 && bounds.right + scrollX < 0) ||
          (bounds.top + scrollY < -999 && bounds.bottom + scrollY < 0);
        return ['hidden','collapse'].includes(style.visibility) || parseFloat(style.fontSize) === 0 ||
          unreadableColor || bounds.width <= 1 || bounds.height <= 1 || offCanvas;
      };
    }
    const result = {removed, struck, style, rect, textHidden};
    cache.set(element, result);
    return result;
  }
  return {assess, inBody};
}

// Build a function that the browser can evaluate: `body(V, ...args)` where V is a fresh
// createVisibility() instance. `body` must itself be self-contained (no module-scope reads).
function withVisibility(body, name = 'pageFunction') {
  const source = `return function ${name}(...args) {
    const V = (${createVisibility.toString()})();
    return (${body.toString()})(V, ...args);
  };`;
  return new Function(source)();
}

module.exports = {createVisibility, withVisibility};
