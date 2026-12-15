// Executed by page.evaluate in an isolated browser execution context. This is
// best-effort visual-text extraction, not a prompt-injection security boundary.
// The visibility rules are shared with the session snapshot (visibility.cjs); the
// output must stay byte-identical to the original implementation (tests pin it).
const {withVisibility} = require('./visibility.cjs');

const snapshotPage = withVisibility(function (V) {
  const clone = document.documentElement.cloneNode(true);
  const originals = document.documentElement.querySelectorAll('*');
  const copies = clone.querySelectorAll('*');
  const struck = [];
  originals.forEach((element, index) => {
    if (!V.inBody(element)) return;
    const copy = copies[index];
    const assessment = V.assess(element);
    if (assessment.struck) struck.push(copy);
    if (assessment.removed) {copy.remove(); return;}
    const sourceNodes = Array.from(element.childNodes), cloneNodes = Array.from(copy.childNodes);
    sourceNodes.forEach((text, textIndex) => {
      if (text.nodeType !== Node.TEXT_NODE || !text.textContent.trim()) return;
      if (assessment.textHidden(text)) cloneNodes[textIndex]?.remove();
    });
  });
  for (const copy of struck) {
    if (copy.closest('del,s,strike')) continue;
    const del = document.createElement('del');
    del.append(...copy.childNodes); copy.append(del);
  }
  if (globalThis.matchMedia?.('(scripting: none)').matches) {
    for (const fallback of clone.querySelectorAll('body noscript')) fallback.replaceWith(...fallback.childNodes);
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
}, 'snapshotPage');
module.exports = {snapshotPage};
