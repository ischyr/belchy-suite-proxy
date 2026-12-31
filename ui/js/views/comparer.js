// Comparer. Line by line: two items, the diff from the backend enriched with intra-line (word/char)
// highlighting, side by side or unified. Field by field: up to 20, one column each (fieldcompare.js).
import { h, toast, split, store, save, toEditorText } from '../util.js';
import * as es from '../emptystate.js';
import { iconEl } from '../icons.js';
import { invoke } from '../api.js';
import { on } from '../store.js';
import { listen } from '../api.js';
import { tokenDiff } from '../worddiff.js';
import { createFieldCompare } from '../fieldcompare.js';
import { fromText, readable } from '../comparewith.js';
import { answeredTabs } from './repeater.js';

let a, b, out, summary, labelA, labelB;
let mode = 'side'; // 'side' | 'unified'
let gran = 'words'; // 'words' | 'chars'
let lastDiff = null;
let view = 'lines'; // 'lines' | 'fields'
let fields, setView;

function sideFrag(ops, keep) {
  const frag = document.createDocumentFragment();
  if (!ops) { frag.append(h('span', { class: 'di-' + keep }, keep === 'del' ? 'a' : 'b')); return frag; }
  for (const op of ops) {
    if (op.t === 'eq') frag.append(document.createTextNode(op.v));
    else if (op.t === keep) frag.append(h('span', { class: 'di-' + keep }, op.v));
  }
  return frag;
}

// Group the backend's per-line tags into eq lines, del/ins pairs (changed), and pure add/remove.
function groupRows(lines) {
  const rows = [];
  let i = 0;
  while (i < lines.length) {
    if (lines[i].tag === 'eq') { rows.push({ type: 'eq', l: lines[i] }); i++; continue; }
    const dels = [], inss = [];
    while (i < lines.length && lines[i].tag !== 'eq') { (lines[i].tag === 'del' ? dels : inss).push(lines[i]); i++; }
    const pairs = Math.min(dels.length, inss.length);
    for (let k = 0; k < pairs; k++) rows.push({ type: 'pair', a: dels[k], b: inss[k] });
    for (let k = pairs; k < dels.length; k++) rows.push({ type: 'del', l: dels[k] });
    for (let k = pairs; k < inss.length; k++) rows.push({ type: 'ins', l: inss[k] });
  }
  return rows;
}

function ln(v) { return h('span', { class: 'cmp-ln' }, v == null ? '' : String(v)); }

const blankNote = () => es.note(es.idle('Nothing compared yet', 'Right-click two requests or responses › Send to Comparer, or paste them above, then press Compare. For more than two, switch to Field by field.', 'comparer'));

function renderDiff() {
  out.textContent = '';
  if (!lastDiff) return void out.append(blankNote());
  const rows = groupRows(lastDiff.lines);
  let wordChanges = 0;
  const grid = h('div', { class: 'cmp-diff ' + (mode === 'side' ? 'cmp-side' : 'cmp-unified') });
  for (const r of rows) {
    if (r.type === 'eq') {
      grid.append(row('eq', r.l.a, r.l.b, r.l.text, r.l.text));
    } else if (r.type === 'pair') {
      const ops = tokenDiff(r.a.text, r.b.text, gran);
      if (ops) wordChanges += ops.filter((o) => o.t !== 'eq').length;
      grid.append(row('chg', r.a.a, r.b.b, sideFrag(ops, 'del'), sideFrag(ops, 'ins')));
    } else if (r.type === 'del') {
      grid.append(row('del', r.l.a, null, markWhole(r.l.text, 'del'), ''));
    } else {
      grid.append(row('ins', null, r.l.b, '', markWhole(r.l.text, 'ins')));
    }
  }
  out.append(grid);
  renderSummary(wordChanges);
}

function markWhole(text, side) { return h('span', { class: 'di-' + side + ' di-whole' }, text); }

function row(kind, na, nb, aContent, bContent) {
  const appendTo = (el, c) => { if (typeof c === 'string') el.append(document.createTextNode(c)); else el.append(c); };
  if (mode === 'unified') {
    const frag = h('div', { class: 'cmp-ug' });
    if (kind === 'eq') { const r = h('div', { class: 'cmp-row eq' }, ln(na), h('span', { class: 'cmp-sg' }, ' ')); appendTo(r, aContent); frag.append(r); }
    else {
      if (kind === 'del' || kind === 'chg') { const r = h('div', { class: 'cmp-row del' }, ln(na), h('span', { class: 'cmp-sg' }, '−')); appendTo(r, aContent); frag.append(r); }
      if (kind === 'ins' || kind === 'chg') { const r = h('div', { class: 'cmp-row ins' }, ln(nb), h('span', { class: 'cmp-sg' }, '+')); appendTo(r, bContent); frag.append(r); }
    }
    return frag;
  }
  // side-by-side
  const left = h('div', { class: 'cmp-cell ' + (kind === 'ins' ? 'blank' : kind === 'eq' ? 'eq' : 'del') }, ln(na));
  const right = h('div', { class: 'cmp-cell ' + (kind === 'del' ? 'blank' : kind === 'eq' ? 'eq' : 'ins') }, ln(nb));
  const la = h('span', { class: 'cmp-txt' }); appendTo(la, aContent); left.append(la);
  const rb = h('span', { class: 'cmp-txt' }); appendTo(rb, bContent); right.append(rb);
  return h('div', { class: 'cmp-pair ' + kind }, left, right);
}

function renderSummary(wordChanges) {
  summary.textContent = '';
  if (!lastDiff) return;
  if (!lastDiff.added && !lastDiff.removed) { summary.append(h('span', { class: 'tag green' }, 'Identical')); return; }
  summary.append(...[
    h('span', { class: 'tag green' }, `+${lastDiff.added} lines`), ' ',
    h('span', { class: 'tag red' }, `−${lastDiff.removed} lines`),
    wordChanges ? h('span', { class: 'tag', style: { marginLeft: '6px' } }, `${wordChanges} ${gran === 'chars' ? 'char' : 'word'} edits`) : null].filter(Boolean));
}

async function compare() {
  if (!a.value && !b.value) return toast('Paste or send two items first', 'warn');
  lastDiff = await invoke('diff_text', { a: a.value, b: b.value });
  renderDiff();
}

/** Puts these two into the line-by-line view. */
function setPair(x, y) {
  [[a, labelA, x], [b, labelB, y]].forEach(([ta, l, it]) => { ta.value = it.text; l.textContent = it.label; });
  compare();
}
const asText = (it, part) => ({ text: readable(it[part]), label: `${it.label} ${it.sub}`.trim() });

export function init(root) {
  a = h('textarea', { class: 'textarea mono', spellcheck: 'false', placeholder: 'Item 1' });
  b = h('textarea', { class: 'textarea mono', spellcheck: 'false', placeholder: 'Item 2' });
  labelA = h('span', { class: 'dim', style: { fontSize: '12px' } });
  labelB = h('span', { class: 'dim', style: { fontSize: '12px' } });
  out = h('div', { class: 'diff cmp-out' }, blankNote());
  summary = h('span', { class: 'row', style: { gap: '4px' } });

  const seg = (opts, get, set) => {
    const s = h('div', { class: 'seg' }, opts.map(([v, l]) => h('button', { 'data-v': v, onclick: () => { set(v); s.querySelectorAll('button').forEach((x) => x.classList.toggle('on', x.dataset.v === get())); if (lastDiff) renderDiff(); } }, l)));
    s.querySelectorAll('button').forEach((x) => x.classList.toggle('on', x.dataset.v === get()));
    return s;
  };
  const modeSeg = seg([['side', 'Side by side'], ['unified', 'Unified']], () => mode, (v) => (mode = v));
  const granSeg = seg([['words', 'Words'], ['chars', 'Chars']], () => gran, (v) => (gran = v));

  const lineTools = [
    h('button', { class: 'btn primary', onclick: compare }, iconEl('comparer'), 'Compare'),
    h('button', { class: 'btn', onclick: () => { [a.value, b.value] = [b.value, a.value]; [labelA.textContent, labelB.textContent] = [labelB.textContent, labelA.textContent]; if (lastDiff) compare(); } }, iconEl('swap'), 'Swap'),
    h('button', { class: 'btn ghost', onclick: () => { a.value = b.value = ''; labelA.textContent = labelB.textContent = ''; summary.textContent = ''; lastDiff = null; renderDiff(); } }, iconEl('trash'), 'Clear'),
    h('div', { class: 'sep' }), modeSeg, granSeg,
    h('div', { class: 'spacer' }), summary];

  const card = (title, label, ta) => h('div', { class: 'card cmp-inputs' }, h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, title), label), ta);
  const inputs = split([card('Item 1', labelA, a), card('Item 2', labelB, b)], { dir: 'h', key: 'cmp-h' });
  const result = h('div', { class: 'card cmp-result' }, h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Differences')), out);
  const lines = split([inputs, result], { dir: 'v', key: 'cmp-v', initial: 0.4 });

  fields = createFieldCompare({ tabs: answeredTabs, toLines: (x, y, part) => { setView('lines'); setPair(asText(x, part), asText(y, part)); } });
  const viewSeg = h('div', { class: 'seg', role: 'group', 'aria-label': 'How to compare' }, [['lines', 'Line by line', 'Two items, with every changed word marked'], ['fields', 'Field by field', 'Up to 20 items: one row per field that differs, one column per item']].map(([v, l, t]) => h('button', { 'data-v': v, title: t, onclick: () => switchTo(v) }, l)));
  setView = (v) => {
    view = v;
    save('cmp.view', v);
    viewSeg.querySelectorAll('button').forEach((x) => x.classList.toggle('on', x.dataset.v === v));
    for (const [els, on] of [[[...lineTools, lines], v === 'lines'], [[...fields.tools, fields.el], v === 'fields']]) for (const el of els) el.hidden = !on;
    if (v === 'fields') fields.resized();
  };
  // the pair on screen goes along to the other view
  const switchTo = (v) => {
    if (v === view) return;
    setView(v);
    if (v === 'fields' && !fields.count() && a.value && b.value) fields.set([fromText(a.value, labelA.textContent || 'Item 1'), fromText(b.value, labelB.textContent || 'Item 2')], /^HTTP\/\d/.test(a.value) || !/^[A-Z]{3,10} \S+/.test(a.value) ? 'response' : 'request');
  };
  root.append(h('div', { class: 'toolbar cmp-tools' }, viewSeg, h('div', { class: 'sep' }), lineTools, fields.tools), lines, fields.el);
  setView(store('cmp.view', 'lines'));

  // several at once, from a menu elsewhere: two open in the view used last
  on('compare:items', ({ items, part }) => {
    fields.set(items, part);
    const pair = items.length === 2 && items.every((x) => x[part]);
    if (pair) setPair(...items.map((x) => asText(x, part)));
    if (!pair) setView('fields');
  });
  // the numbers belong to the project that was open
  listen('project:changed', () => fields.forget());

  on('send:comparer', ({ text, label }) => {
    if (view === 'fields') return fields.add([fromText(toEditorText(text), label || 'Item')]);
    if (!a.value) { a.value = text; labelA.textContent = label; }
    else if (!b.value) { b.value = text; labelB.textContent = label; compare(); }
    else { a.value = b.value; labelA.textContent = labelB.textContent; b.value = text; labelB.textContent = label; compare(); }
  });
}

export function show() { if (view === 'fields') fields.resized(); }

export function paletteActions() {
  return [{ label: view === 'lines' ? 'Compare field by field' : 'Compare line by line', keywords: 'comparer view several columns diff', action: () => document.querySelector(`#view-comparer .cmp-tools [data-v="${view === 'lines' ? 'fields' : 'lines'}"]`).click() }];
}
