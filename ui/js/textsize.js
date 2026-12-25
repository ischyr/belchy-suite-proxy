// Text size of requests and responses: Ctrl + mouse wheel over a message, Ctrl + "+" / "-", the
// search bar's settings menu, Settings › Appearance. One size for every editor and viewer, remembered.
import { h, store, save } from './util.js';

const STEPS = [9, 10, 11, 12, 12.5, 13, 14, 15, 16, 18, 20, 22, 24, 28];
export const NORMAL = 12.5;
const KEY = 'text.size';
const valid = (v) => (STEPS.includes(v) ? v : NORMAL);
let size = valid(store(KEY, NORMAL));

/** Line height in whole pixels, so the text layers of the editor stay aligned. */
const lineOf = (px) => Math.round(px * 1.52);
export const textSize = () => size;
export const textLine = () => lineOf(size);
export const textSizes = () => STEPS;

// A rule of its own rather than a variable on the page: only the messages are restyled.
const sheet = new CSSStyleSheet();
sheet.insertRule('.ed, .diff { }');
document.adoptedStyleSheets = [...document.adoptedStyleSheets, sheet];
function paint() {
  const st = sheet.cssRules[0].style;
  st.fontSize = size === NORMAL ? '' : `${size}px`;
  st.lineHeight = size === NORMAL ? '' : `${lineOf(size)}px`;
}
paint();

// Editors: { visible(), top(), resized(top) }. The first line on screen stays the first line.
const editors = new Set();
export const trackEditor = (e) => editors.add(e);
const listeners = new Set();
export const onTextSize = (fn) => listeners.add(fn);
let later = 0;

export function setTextSize(px, { tip = null, store: keep = true } = {}) {
  const v = valid(px);
  if (v !== size) {
    for (const e of [...editors]) if (e.gone()) editors.delete(e);
    const shown = [...editors].filter((e) => e.visible()).map((e) => [e, e.top()]);
    size = v;
    paint();
    for (const [e, top] of shown) e.resized(top);
    // editors on other pages follow once the wheel has stopped
    clearTimeout(later);
    later = setTimeout(() => { for (const e of editors) e.resized(null); }, 300);
    if (keep) save(KEY, size);
    for (const fn of listeners) fn(size);
  }
  if (tip) showTip(tip);
}

export function stepTextSize(dir, opts) {
  setTextSize(STEPS[Math.max(0, Math.min(STEPS.length - 1, STEPS.indexOf(size) + dir))], opts);
}

// the size, shown for a moment while it changes, with a way back to normal
let tipEl = null;
let tipTimer = 0;
function showTip(at) {
  const hide = (ms) => { clearTimeout(tipTimer); tipTimer = setTimeout(() => tipEl && (tipEl.hidden = true), ms); };
  if (!tipEl) {
    tipEl = h('div', { class: 'ts-tip', role: 'status' });
    tipEl.addEventListener('mouseenter', () => clearTimeout(tipTimer));
    tipEl.addEventListener('mouseleave', () => hide(700));
    document.body.append(tipEl);
  }
  tipEl.replaceChildren(h('span', { class: 'mono' }, `Text ${size} px`),
    size === NORMAL ? h('span', { class: 'faint' }, 'normal') : h('button', { class: 'linkish', onclick: () => setTextSize(NORMAL, { tip: at }) }, 'Normal size'));
  tipEl.hidden = false;
  const r = at.getBoundingClientRect();
  const w = tipEl.offsetWidth;
  tipEl.style.left = `${Math.round(Math.max(8, Math.min(innerWidth - w - 8, r.left + (r.width - w) / 2)))}px`;
  tipEl.style.top = `${Math.round(Math.max(8, r.top + 12))}px`;
  hide(1500);
}

// one step per wheel notch; a touchpad sends many small moves, so those add up first
let sum = 0;
let sumAt = 0;
addEventListener('wheel', (e) => {
  if (!e.ctrlKey || e.altKey) return;
  const box = e.target.closest?.('.ed, .diff');
  if (!box) return;
  e.preventDefault();
  const now = Date.now();
  if (now - sumAt > 300 || Math.sign(sum) !== Math.sign(e.deltaY)) sum = 0;
  sumAt = now;
  sum += e.deltaMode ? e.deltaY * 40 : e.deltaY;
  if (Math.abs(sum) < 50) return;
  stepTextSize(sum < 0 ? 1 : -1, { tip: box });
  sum = 0;
}, { passive: false });

addEventListener('keydown', (e) => {
  if (!(e.ctrlKey || e.metaKey) || e.altKey || !['+', '=', '-', '_'].includes(e.key)) return;
  e.preventDefault();
  const box = document.activeElement?.closest?.('.ed') || [...document.querySelectorAll('.ed')].find((x) => x.checkVisibility?.() && x.offsetWidth);
  stepTextSize(e.key === '+' || e.key === '=' ? 1 : -1, { tip: box || document.body });
});

// the Intruder results window follows the main window, and the other way round
addEventListener('storage', (e) => { if (e.key === `belchy.${KEY}`) setTextSize(store(KEY, NORMAL), { store: false }); });

/** Menu rows for the size (search settings menu). */
export function textSizeItems(box) {
  return [
    { header: `Text size · ${size} px` },
    { label: 'Larger text', hint: 'Ctrl + wheel up', disabled: size === STEPS[STEPS.length - 1], action: () => stepTextSize(1, { tip: box }) },
    { label: 'Smaller text', hint: 'Ctrl + wheel down', disabled: size === STEPS[0], action: () => stepTextSize(-1, { tip: box }) },
    { label: 'Normal size', disabled: size === NORMAL, action: () => setTextSize(NORMAL, { tip: box }) },
  ];
}
