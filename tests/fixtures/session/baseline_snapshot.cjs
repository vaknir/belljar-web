// Executed by page.evaluate in an isolated browser execution context. This is
// best-effort visual-text extraction, not a prompt-injection security boundary.
function snapshotPage() {
  const clone = document.documentElement.cloneNode(true);
  const originals = document.documentElement.querySelectorAll('*');
  const copies = clone.querySelectorAll('*');
  const opacity = new Map(), backgrounds = new Map(), struck = [];
  const rgba = value => {
    if (!/^rgba?\(/.test(value)) return null;
    const parts = value.match(/[\d.]+/g).map(Number);
    return [...parts.slice(0,3), parts[3] ?? 1];
  };
  originals.forEach((element, index) => {
    if (!element.closest('body')) return;
    const style = getComputedStyle(element), copy = copies[index];
    const alpha = (opacity.get(element.parentElement) ?? 1) * Number(style.opacity);
    opacity.set(element, alpha);
    const ownBackground = rgba(style.backgroundColor);
    const background = ownBackground?.[3] === 1 ? ownBackground :
      style.backgroundImage !== 'none' ? null : backgrounds.get(element.parentElement);
    backgrounds.set(element, background);
    if (style.textDecorationLine.includes('line-through')) struck.push(copy);
    const rect = element.getBoundingClientRect();
    const clipped = (/^rect\(\s*0(?:px)?\s*,\s*0(?:px)?\s*,\s*0(?:px)?\s*,\s*0(?:px)?\s*\)$/.test(style.clip) ||
      /^inset\(50%/.test(style.clipPath) ||
      ((rect.width <= 1 || rect.height <= 1) &&
       [style.overflowX,style.overflowY].some(value => ['hidden','clip'].includes(value))));
    if (style.display === 'none' || alpha < .05 || clipped) {copy.remove(); return;}
    // A zero-size/zero-font/hidden container may have visible children with
    // overrides or display:contents. Assess its own text without deleting them.
    const foreground = rgba(style.webkitTextFillColor || style.color);
    const decorated = style.textShadow !== 'none' || parseFloat(style.webkitTextStrokeWidth) > 0 ||
      [style.backgroundClip,style.webkitBackgroundClip].includes('text');
    const unreadableColor = !decorated && foreground && (foreground[3] < .05 ||
      (foreground[3] === 1 && background && foreground.slice(0,3).every((c,i) => c === background[i])));
    const sourceNodes = Array.from(element.childNodes), cloneNodes = Array.from(copy.childNodes);
    sourceNodes.forEach((text, textIndex) => {
      if (text.nodeType !== Node.TEXT_NODE || !text.textContent.trim()) return;
      const range = document.createRange(); range.selectNodeContents(text);
      const bounds = range.getBoundingClientRect();
      const offCanvas = (bounds.left + scrollX < -999 && bounds.right + scrollX < 0) ||
        (bounds.top + scrollY < -999 && bounds.bottom + scrollY < 0);
      if (['hidden','collapse'].includes(style.visibility) || parseFloat(style.fontSize) === 0 ||
          unreadableColor || bounds.width <= 1 || bounds.height <= 1 || offCanvas)
        cloneNodes[textIndex]?.remove();
    });
  });
  for (const copy of struck) {
    if (copy.closest('del,s,strike')) continue;
    const del = document.createElement('del');
    del.append(...copy.childNodes); copy.append(del);
  }
  clone.querySelectorAll('script,style,noscript,template,img,svg,link,meta,iframe,object,embed')
    .forEach(node => node.remove());
  // Keep visible control labels as inert text (for example date buttons),
  // while exposing no interactive controls and extracting no input values.
  clone.querySelectorAll('button').forEach(button => button.replaceWith(document.createTextNode(button.textContent)));
  clone.querySelectorAll('form').forEach(form => form.replaceWith(...form.childNodes));
  clone.querySelectorAll('*').forEach(node => {
    for (const attribute of Array.from(node.attributes))
      if (attribute.name !== 'href') node.removeAttribute(attribute.name);
  });
  return '<!DOCTYPE html>' + clone.outerHTML;
}
module.exports = {snapshotPage};
