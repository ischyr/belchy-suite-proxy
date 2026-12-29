// "Light up the same value": while an ID or token is selected in a request, a response or the
// Inspector, every other place it appears on screen gets a soft background.
import { store, save } from './util.js';
import { sameSpec, findSame } from './samematch.js';

/** Editor element → { set(spec | null, skip) }: each editor paints its own places (editor.js). */
export const sameTargets = new WeakMap();

const VALUES = '.insp-val, .insp-decoded';
const SOURCES = '.ed-ta, .insp-ta';

let on = store('same.on', true);
let source = null; // the text field or value box the selection is in
let spec = null;
let lit = new Set(); // editors with something painted
let marked = []; // Inspector values marked by class (where the browser has no text highlights)
let timer = 0;
const paint = window.Highlight && window.CSS && CSS.highlights ? new Highlight() : null;
if (paint) {
  paint.priority = -1; // the privacy screen is painted over it
  CSS.highlights.set('same', paint);
}

export const sameOn = () => on;
export function setSameOn(v) {
  on = v;
  save('same.on', v);
  update();
}

/** Something on screen has new text (a response arrived, the Inspector was drawn again). */
export function sameChanged() {
  if (spec || source) later(60);
}

function later(ms) {
  clearTimeout(timer);
  timer = setTimeout(update, ms);
}

const shown = (el) => el.isConnected && el.getClientRects().length > 0 && (!el.checkVisibility || el.checkVisibility());

/** What is selected now: { spec, el, start } or null. */
function selected() {
  if (source && !source.isConnected) source = null;
  if (!on || !source || !shown(source)) return null;
  if (source.matches(SOURCES)) {
    const { selectionStart: a, selectionEnd: b } = source;
    const s = b - a >= 2 && sameSpec(source.value, a, b);
    return s ? { spec: s, el: source, start: a, end: b } : null;
  }
  const sel = getSelection();
  if (sel.isCollapsed || !source.contains(sel.anchorNode) || !source.contains(sel.focusNode)) return null;
  const text = sel.toString();
  const s = sameSpec(text, 0, text.length);
  return s ? { spec: s, el: source, start: -1, end: -1 } : null;
}

function update() {
  clearTimeout(timer);
  const now = selected();
  spec = now ? now.spec : null;
  const next = new Set();
  if (now) {
    for (const el of document.querySelectorAll('.ed')) {
      const t = sameTargets.get(el);
      if (!t || !shown(el)) continue;
      t.set(spec, el.contains(now.el) ? [now.start, now.end] : null);
      next.add(el);
    }
  }
  for (const el of lit) if (!next.has(el)) sameTargets.get(el)?.set(null);
  lit = next;
  values(now);
}

function values(now) {
  if (paint) paint.clear();
  for (const el of marked) el.classList.remove('same-el');
  marked = [];
  if (!now) return;
  for (const el of document.querySelectorAll(VALUES)) {
    // the "Selected text" box repeats the selection itself
    if (el === now.el || el.closest('.insp-selection') || !shown(el)) continue;
    const text = el.textContent;
    const hits = findSame(text, spec, 200);
    if (!hits.length && text.length > 200 && text.endsWith('…')) {
      // a long value is cut off with "…": it is the same one when it runs on like it up to there
      for (const n of spec.needles) {
        const at = n.length > 24 ? text.indexOf(n.slice(0, 24)) : -1;
        if (at >= 0 && n.startsWith(text.slice(at, -1))) { hits.push([at, text.length - at]); break; }
      }
    }
    if (!hits.length) continue;
    const node = el.firstChild;
    if (paint && node && node.nodeType === 3 && !node.nextSibling) {
      for (const [p, l] of hits) paint.add(new StaticRange({ startContainer: node, startOffset: p, endContainer: node, endOffset: p + l }));
    } else {
      el.classList.add('same-el');
      marked.push(el);
    }
  }
}

document.addEventListener('selectionchange', () => {
  const a = document.activeElement;
  const field = a && a.matches(SOURCES) ? a : null;
  const node = field ? null : getSelection().anchorNode;
  const box = node && (node.nodeType === 1 ? node : node.parentElement)?.closest('.insp-decoded');
  if (!field && !box && !source) return;
  source = field || box || null;
  later(source ? 90 : 0);
});
