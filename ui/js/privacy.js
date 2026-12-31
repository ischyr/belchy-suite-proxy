// The privacy screen: F8 blurs client addresses, names, cookies, tokens and personal details in
// every window, for screen sharing and screenshots. Nothing changes in the data: copying, sending
// and exporting work as always.
//
// Text is looked at as it appears (a MutationObserver runs before the page is painted, so a value
// is never visible for a moment) and the sensitive part is painted blurred with the CSS highlight
// API; input fields, pictures and whole-value cells are blurred as elements. It stays on after a
// restart until F8 is pressed again.
import { invoke, listen } from './api.js';
import { h, store, save, toast } from './util.js';
import { iconEl } from './icons.js';
import { createRules } from './privacyrules.js';

const KEY = 'privacy';
const INLINE = new Set(['SPAN', 'B', 'I', 'EM', 'STRONG', 'A', 'CODE', 'MARK', 'SMALL', 'KBD', 'U', 'S', 'SUB', 'SUP', 'LABEL', 'BDI']);
const SKIP = 'script, style, textarea, option, svg';
const FIELD = 'input:not([type=checkbox], [type=radio], [type=range], [type=color], [type=file], [type=password]), textarea, select';
/** Text in these runs on across elements: a header line of coloured parts is still one line. */
const JOINED = 'pre, code, .mono';

const rules = createRules();
let on = false;
let sources = () => ({});
let paint = null; // the Highlight, or null where the engine has none (whole blocks are blurred then)
const ranges = new Map(); // text node → its ranges
let watcher = null;
let rescan = 0;

export const privacyOn = () => on;

// ---------------------------------------------------------------- text

function blockOf(node) {
  let el = node.nodeType === 1 ? node : node.parentElement;
  while (el && INLINE.has(el.tagName)) el = el.parentElement;
  return el;
}

function forget(root) {
  if (root.nodeType === 3) return drop(root);
  if (root.nodeType !== 1) return;
  const w = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
  while (w.nextNode()) drop(w.currentNode);
}

function drop(node) {
  const r = ranges.get(node);
  if (!r) return;
  for (const x of r) paint.delete(x);
  ranges.delete(node);
}

/** Looks at everything below `root` (an element). */
function scan(root) {
  if (root.closest(SKIP)) return;
  const w = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
  let block = null;
  let nodes = [];
  while (w.nextNode()) {
    const n = w.currentNode;
    const b = blockOf(n);
    if (b !== block) {
      if (nodes.length) check(block, nodes);
      block = b;
      nodes = [];
    }
    nodes.push(n);
  }
  if (nodes.length) check(block, nodes);
  if (root.matches(FIELD)) field(root);
  for (const f of root.querySelectorAll(FIELD)) field(f);
}

/** The text nodes of one block: `text` with where each node starts in it. */
function check(block, nodes) {
  if (!block || block.closest(SKIP)) return;
  // parts of the same code run on, everything else stands on its own
  const whole = !!block.closest(JOINED);
  let run = whole ? null : nodes[0].parentElement.closest(JOINED);
  let text = '';
  const starts = nodes.map((n, i) => {
    if (i && !whole) {
      const r = n.parentElement.closest(JOINED);
      if (!r || r !== run) text += '\n';
      run = r;
    }
    const s = text.length;
    text += n.data;
    return s;
  });
  const hits = rules.find(text);
  if (!paint) {
    block.classList.toggle('pv-block', hits.length > 0);
    return;
  }
  for (const n of nodes) drop(n);
  let i = 0;
  for (const [s, e] of hits) {
    while (i + 1 < nodes.length && starts[i + 1] <= s) i++;
    for (let k = i; k < nodes.length && starts[k] < e; k++) {
      const len = nodes[k].length;
      const a = Math.max(0, s - starts[k]);
      const b = Math.min(len, e - starts[k]);
      if (b <= a) continue;
      const r = new StaticRange({ startContainer: nodes[k], startOffset: a, endContainer: nodes[k], endOffset: b });
      paint.add(r);
      if (ranges.has(nodes[k])) ranges.get(nodes[k]).push(r);
      else ranges.set(nodes[k], [r]);
    }
  }
}

/** An input shows its own text, so it is blurred as a whole when any of it is sensitive. */
function field(el) {
  // the message editor's textarea is transparent: its text is painted by the layer below
  if (el.classList.contains('ed-ta') && !el.closest('.ed.plain')) return el.classList.remove('pv-field');
  const v = el.tagName === 'SELECT' ? el.selectedOptions[0]?.textContent || '' : el.value;
  el.classList.toggle('pv-field', v.length > 2e6 || rules.find(v).length > 0);
}

/** Values set by code don't fire events, so the setter tells us. */
function watchFields() {
  for (const C of [HTMLInputElement, HTMLTextAreaElement]) {
    const d = Object.getOwnPropertyDescriptor(C.prototype, 'value');
    Object.defineProperty(C.prototype, 'value', { ...d, set(v) { d.set.call(this, v); if (on && this.isConnected && this.matches(FIELD)) field(this); } });
  }
  addEventListener('input', (e) => { if (on && e.target.matches?.(FIELD)) field(e.target); }, true);
  addEventListener('change', (e) => { if (on && e.target.matches?.('select')) field(e.target); }, true);
  // a tooltip would show the value in full
  addEventListener('pointerover', (e) => {
    if (!on) return;
    for (let el = e.target; el?.getAttribute; el = el.parentElement) {
      const t = el.getAttribute('title');
      if (t && (el.closest(WHOLE) || rules.find(t).length)) { el.dataset.pvTitle = t; el.removeAttribute('title'); }
    }
  }, true);
}

function changed(list) {
  const blocks = new Set();
  for (const m of list) {
    if (m.type === 'characterData') { const b = blockOf(m.target); if (b) blocks.add(b); continue; }
    for (const n of m.removedNodes) forget(n);
    for (const n of m.addedNodes) {
      if (!n.isConnected) continue;
      // text and inline parts are read together with what stands next to them
      if (n.nodeType === 3 || (n.nodeType === 1 && INLINE.has(n.tagName))) { const b = blockOf(n); if (b) blocks.add(b); } else if (n.nodeType === 1) blocks.add(n);
    }
  }
  learn();
  // a block inside another one that is looked at anyway
  for (const b of blocks) {
    let p = b.parentElement;
    while (p && !blocks.has(p)) p = p.parentElement;
    if (!p && b.isConnected) scan(b);
  }
}

// ---------------------------------------------------------------- what to look for

let seenRows = 0;
let lastRow = null;
/** New hosts and names since the last time; what is on screen already is looked at again. */
function learn() {
  const s = sources();
  const rows = s.rows || [];
  if (rows[seenRows - 1] !== lastRow) seenRows = 0; // rows were deleted or replaced
  const hosts = [...(s.hosts || [])];
  let prev = '';
  for (; seenRows < rows.length; seenRows++) { const x = rows[seenRows].host; if (x !== prev) hosts.push((prev = x)); }
  lastRow = rows[seenRows - 1];
  const a = rules.addHosts(hosts);
  const b = rules.setNames(s.names || []);
  if ((a || b) && !rescan) rescan = requestAnimationFrame(() => { rescan = 0; if (on) scan(document.body); });
}

/** Cells and pictures that are always a value, whatever it looks like. */
const WHOLE = '.pv-v, .tj-value, :is(.insp-val, .insp-ta, .insp-decoded):not(.insp-row.attr *), .pi-sample, .claim-val, .act-val, .act-var-val, .av-vals, .iw-val, .va-label, .va-row-sub, .pc-name, .pc-client, .ape-in .input, .ape-secret, .fnd-val, .tcs-chg, .fcm-v, .fcm-text, .fnd-img, .snap-img, .snap-frame, .sc-shot, .sc-zoom img, .cap-img';

// ---------------------------------------------------------------- on and off

function apply(v, tell) {
  if (v === on) return;
  on = v;
  document.documentElement.classList.toggle('privacy', on);
  if (on) {
    paint = window.Highlight && CSS.highlights ? new Highlight() : null;
    if (paint) CSS.highlights.set('privacy', paint);
    seenRows = 0;
    lastRow = null;
    learn();
    scan(document.body);
    watcher = new MutationObserver(changed);
    watcher.observe(document.body, { childList: true, characterData: true, subtree: true });
  } else {
    watcher?.disconnect();
    if (paint) CSS.highlights.delete('privacy');
    ranges.clear();
    paint = null;
    document.querySelectorAll('.pv-field, .pv-block').forEach((x) => x.classList.remove('pv-field', 'pv-block'));
    document.querySelectorAll('[data-pv-title]').forEach((x) => { x.title = x.dataset.pvTitle; x.removeAttribute('data-pv-title'); });
  }
  badge();
  if (tell) toast(on ? 'Privacy screen on: addresses, names, cookies and tokens are blurred. F8 shows them again.' : 'Privacy screen off', on ? 'ok' : 'info', on ? 4500 : 2000);
}

export function setPrivacy(v = !on) {
  save(KEY, v);
  apply(v, true);
  invoke('privacy_set', { on: v }).catch(() => {});
}

function badge() {
  const el = document.getElementById('sb-privacy');
  if (!el) return;
  el.hidden = !on;
  if (on && !el.firstChild) el.append(iconEl('eyeoff'), h('span', {}, 'Privacy screen on'), h('kbd', {}, 'F8'));
}

/**
 * Every window calls this first. `from()` returns what this window knows, read again as it changes:
 * { rows: [{ host }], hosts: [string], names: [string] }.
 */
export function initPrivacy(from, { quiet = false } = {}) {
  sources = from;
  watchFields();
  addEventListener('keydown', (e) => {
    if (e.key !== 'F8' || e.ctrlKey || e.altKey || e.shiftKey || e.metaKey) return;
    e.preventDefault();
    e.stopPropagation();
    if (!e.repeat) setPrivacy();
  }, true);
  listen('privacy:changed', (v) => apply(!!v, false));
  document.getElementById('sb-privacy')?.addEventListener('click', () => setPrivacy(false));
  if (store(KEY, false)) {
    apply(true, false);
    if (!quiet) invoke('privacy_set', { on: true }).catch(() => {});
  }
}
