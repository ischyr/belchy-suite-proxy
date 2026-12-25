// Comparer: line diff from the backend, enriched in the UI with intra-line (word/char)
// highlighting, a side-by-side or unified view, and change stats.
import { h, toast, split } from '../util.js';
import * as es from '../emptystate.js';
import { iconEl } from '../icons.js';
import { invoke } from '../api.js';
import { on } from '../store.js';

let a, b, out, summary, labelA, labelB;
let mode = 'side'; // 'side' | 'unified'
let gran = 'words'; // 'words' | 'chars'
let lastDiff = null;

const tokenize = (s, g) => (g === 'chars' ? [...s] : (s.match(/(\s+|\w+|[^\w\s])/g) || []));

// Classic LCS token diff → [{t:'eq'|'del'|'ins', v}] (capped so pathological lines stay fast).
function tokenDiff(aStr, bStr) {
  const A = tokenize(aStr, gran), B = tokenize(bStr, gran);
  if (A.length * B.length > 60000) return null; // too big: fall back to whole-line highlight
  const n = A.length, m = B.length;
  const dp = Array.from({ length: n + 1 }, () => new Int32Array(m + 1));
  for (let i = n - 1; i >= 0; i--) for (let j = m - 1; j >= 0; j--) dp[i][j] = A[i] === B[j] ? dp[i + 1][j + 1] + 1 : Math.max(dp[i + 1][j], dp[i][j + 1]);
  const ops = [];
  let i = 0, j = 0;
  while (i < n && j < m) {
    if (A[i] === B[j]) { ops.push({ t: 'eq', v: A[i] }); i++; j++; }
    else if (dp[i + 1][j] >= dp[i][j + 1]) { ops.push({ t: 'del', v: A[i++] }); }
    else { ops.push({ t: 'ins', v: B[j++] }); }
  }
  while (i < n) ops.push({ t: 'del', v: A[i++] });
  while (j < m) ops.push({ t: 'ins', v: B[j++] });
  return ops;
}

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

const blankNote = () => es.note(es.idle('Nothing compared yet', 'Right-click two requests or responses › Send to Comparer, or paste them above, then press Compare.', 'comparer'));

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
      const ops = tokenDiff(r.a.text, r.b.text);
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

  const toolbar = h('div', { class: 'toolbar' },
    h('button', { class: 'btn primary', onclick: compare }, iconEl('comparer'), 'Compare'),
    h('button', { class: 'btn', onclick: () => { [a.value, b.value] = [b.value, a.value]; [labelA.textContent, labelB.textContent] = [labelB.textContent, labelA.textContent]; if (lastDiff) compare(); } }, iconEl('swap'), 'Swap'),
    h('button', { class: 'btn ghost', onclick: () => { a.value = b.value = ''; labelA.textContent = labelB.textContent = ''; summary.textContent = ''; lastDiff = null; renderDiff(); } }, iconEl('trash'), 'Clear'),
    h('div', { class: 'sep' }), modeSeg, granSeg,
    h('div', { class: 'spacer' }), summary);

  const card = (title, label, ta) => h('div', { class: 'card cmp-inputs' }, h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, title), label), ta);
  const inputs = split([card('Item 1', labelA, a), card('Item 2', labelB, b)], { dir: 'h', key: 'cmp-h' });
  const result = h('div', { class: 'card cmp-result' }, h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Differences')), out);
  root.append(toolbar, split([inputs, result], { dir: 'v', key: 'cmp-v', initial: 0.4 }));

  on('send:comparer', ({ text, label }) => {
    if (!a.value) { a.value = text; labelA.textContent = label; }
    else if (!b.value) { b.value = text; labelB.textContent = label; compare(); }
    else { a.value = b.value; labelA.textContent = labelB.textContent; b.value = text; labelB.textContent = label; compare(); }
  });
}
