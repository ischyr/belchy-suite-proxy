// Comparer › field by field: one row per field that differs, one column per answer. The fields come
// from fieldcompare.rs; this file shows them, and the selected row below with every value in full.
import { h, esc, toast, save, store, split, debounce, contextMenu, copyText, formDialog, modal, statusClass, fmtBytes, toEditorText } from './util.js';
import * as es from './emptystate.js';
import { iconEl } from './icons.js';
import { invoke } from './api.js';
import { on, emit, rowById } from './store.js';
import { VTable } from './vtable.js';
import { sendRequestToRepeater } from './actions.js';
import { plural } from './apictx.js';
import { MAX_COMPARE, entryItems, fromText, readable } from './comparewith.js';
import { tokenDiff } from './worddiff.js';

const GROUP = { answer: 'Answer', params: 'Parameter', headers: 'Header', cookies: 'Cookie', body: 'Body' };
const letter = (i) => String.fromCharCode(65 + i);
const B64_MAX = 1024 * 1024; // MessageView.b64 is cut there

/** `toLines(a, b)` opens two of them in the line-by-line view. `tabs()` lists the Repeater tabs with an answer. */
export function createFieldCompare({ toLines, tabs, onChange }) {
  let items = [];
  let cols = []; // the items that `result` compares, with their letters: always changed together with it
  let part = 'response';
  let result = null; // the answer of compare_fields
  let error = '';
  let query = '';
  let group = 'all';
  let equal = store('cmp.equal', false);
  let noisy = store('cmp.noisy', false);
  const hidden = new Set(); // field names, or ".leaf" for a name anywhere

  const word = () => (part === 'response' ? 'answer' : 'request');
  const columnName = (i) => `${letter(i)} · ${items[i].label}`;
  const colName = (c) => `${c.l} · ${c.it.label}`;

  // ---------------------------------------------------------------- comparing

  const partOf = (it) => {
    const v = it[part];
    if (!v) return null;
    if (v.typed || v.b64 == null) return { text: v.raw };
    return v.size <= B64_MAX ? { b64: v.b64 } : { text: v.pretty };
  };

  let token = 0;
  async function run() {
    const my = ++token;
    const now = items.map((it, i) => ({ it, l: letter(i) })).filter((c) => c.it[part]);
    let [r, bad] = [null, ''];
    if (now.length > 1) {
      try {
        r = await invoke('compare_fields', { items: now.map(({ it }) => ({ ...partOf(it), request: part === 'request', ms: part === 'response' ? it.ms : null })) });
      } catch (e) { bad = String(e); }
      if (my !== token) return;
    }
    [cols, result, error] = [now, r, bad];
    draw();
  }

  function setItems(list, p = part) {
    items = list.slice(0, MAX_COMPARE);
    [cols, result, error] = [[], null, ''];
    part = p;
    hidden.clear();
    query = searchIn.value = '';
    group = groupSel.value = 'all';
    groupSel.dispatchEvent(new Event('change'));
    table.sort = null;
    table.sig = null;
    table.select(null);
    run();
  }

  function add(list) {
    const room = MAX_COMPARE - items.length;
    if (list.length > room) toast(`Up to ${MAX_COMPARE} can be compared at once`, 'warn');
    if (!items.length && list.length && !list.some((x) => x[part])) part = part === 'response' ? 'request' : 'response';
    items.push(...list.slice(0, Math.max(0, room)));
    run();
  }

  // ---------------------------------------------------------------- the rows on screen

  const leaf = (name) => name.replace(/^.*[.\]](?=[^.\]]+$)/, '');
  const isHidden = (r) => hidden.has(r.name) || hidden.has('.' + leaf(r.name));
  const usual = (r) => r.noise && !noisy;
  function passes(r) {
    if ((r.same && !equal) || usual(r) || isHidden(r)) return false;
    if (group !== 'all' && r.group !== group) return false;
    return !query || r.name.toLowerCase().includes(query) || r.cells.some((c) => c.v && c.v.toLowerCase().includes(query));
  }
  const cellOf = (r, k) => (r.same ? r.cells[0] : r.cells[k]);
  const plain = (c) => (!c || c.na ? '' : c.v == null ? '(not there)' : c.v);
  const NA = () => `This ${word()} has another kind of body`;

  function cellHtml(r, k) {
    const c = cellOf(r, k);
    if (!c || c.na) return '<span class="fcm-no">–</span>';
    if (c.v == null) return `<span class="fcm-no fcm-c${Math.min(c.c, 4)}">not there</span>`;
    if (c.v === '') return '<span class="fcm-no">empty</span>';
    return `<span class="fcm-v fcm-c${Math.min(c.c, 4)}">${esc(c.v.slice(0, 300))}</span>`;
  }

  function buildColumns() {
    table.setColumns([
      { key: 'name', label: 'Field', width: 230, cls: 'mono', get: (r) => r.name, title: (r) => r.name + (r.noise ? `\nExpected to change every time (${r.noise})` : '') },
      { key: 'group', label: 'Part', width: 84, get: (r) => GROUP[r.group], sortGet: (r) => Object.keys(GROUP).indexOf(r.group) },
      { key: 'kinds', label: 'Values', width: 62, align: 'right', get: (r) => (r.same ? '1' : String(r.kinds)), sortGet: (r) => r.kinds, title: () => 'How many different values there are' },
      ...cols.map((col, k) => ({ key: 'v' + k, label: colName(col), width: 170, cls: 'mono', html: (r) => cellHtml(r, k), sortGet: (r) => plain(cellOf(r, k)), title: (r) => { const c = cellOf(r, k); return !c || c.na ? NA() : plain(c).slice(0, 600); } })),
    ]);
  }

  // ---------------------------------------------------------------- drawing

  /** "A, C and D" */
  const names = (l) => (l.length > 1 ? `${l.slice(0, -1).join(', ')} and ${l.at(-1)}` : l[0] || '');

  function verdict() {
    if (!result) return '';
    const by = new Map();
    result.columns.forEach((c, k) => by.set(c.class, [...(by.get(c.class) || []), cols[k].l]));
    const sets = [...by.values()].sort((a, b) => b.length - a.length);
    if (sets.length === 1) return `${cols.length === 2 ? 'Both' : `All ${cols.length}`} are the same${result.rows.some((r) => r.noise) ? ', apart from dates and one-time values' : ''}`;
    if (sets.length === cols.length) return cols.length === 2 ? 'They differ' : 'Every one is different';
    const [same, single] = [sets.filter((s) => s.length > 1), sets.filter((s) => s.length === 1).flat()];
    return [...same.map((s) => `${names(s)} are the same`), single.length ? `${names(single)} ${single.length === 1 ? 'is' : 'are'} different` : ''].filter(Boolean).join(' · ');
  }

  function draw() {
    partSeg.querySelectorAll('button').forEach((b) => b.classList.toggle('on', b.dataset.p === part));
    chipsEl.replaceChildren(...items.map((it, i) => {
      const c = result?.columns[cols.findIndex((x) => x.it === it)];
      const el = h('button', { class: 'fcm-chip' + (it[part] ? '' : ' off'), title: `${it.label}  ${it.sub}\nClick for more`, onclick: () => chipMenu(i, el) },
        h('b', { class: 'fcm-l' }, letter(i)), h('span', { class: 'fcm-lab' }, it.label), it.sub ? h('span', { class: 'fcm-sub mono' }, it.sub) : null,
        !it[part] ? h('span', { class: 'faint' }, part === 'response' ? 'no answer' : 'no request') : it.status && part === 'response' ? h('span', { class: 'mono ' + statusClass(it.status) }, String(it.status)) : null,
        c ? h('span', { class: 'faint' }, `${c.kind === 'Empty' ? 'no body' : `${c.kind}, ${fmtBytes(c.size)}`}`) : null);
      return el;
    }));
    chipsEl.hidden = !items.length;
    verdictEl.textContent = verdict();
    verdictEl.title = verdictEl.textContent;
    clearBtn.disabled = !items.length;
    // new columns only when they changed: widths that were dragged stay
    const sig = cols.map(colName).join('\n');
    if (table.sig !== sig) { table.sig = sig; buildColumns(); }
    drawRows();
    onChange?.();
  }

  function drawRows() {
    const all = result?.rows || [];
    const rows = all.filter(passes);
    table.setData(rows);
    table.refreshEmpty();
    const noise = all.filter((r) => r.noise).length;
    const off = all.filter((r) => isHidden(r) && !(r.same && !equal)).length;
    equalBtn.classList.toggle('on', equal);
    noisyBtn.classList.toggle('on', noisy);
    noisyBtn.hidden = !noise;
    noisyBtn.textContent = `Dates and one-time values (${noise})`;
    hiddenBtn.hidden = !hidden.size;
    hiddenBtn.textContent = `Show ${off || ''} hidden`.replace('  ', ' ');
    copyBtn.disabled = !rows.length;
    const listed = rows.filter((r) => !r.same).length;
    countEl.textContent = !result ? '' : `${listed.toLocaleString()} of ${plural(result.differ + result.equal, 'field')} differ${listed === 1 && result.differ + result.equal !== 1 ? 's' : ''}`;
    countEl.title = result?.cut ? 'The text is too long to compare to the end, so some differences may be missing.' : '';
    countEl.classList.toggle('bad', !!result?.cut || (result?.differ ?? 0) > all.filter((r) => !r.same).length);
    if (countEl.classList.contains('bad')) countEl.textContent += result.cut ? ' · not compared to the end' : ' · only the first 5,000 are listed';
    if (rows.length && !rows.some((r) => r.id === table.selectedId)) table.select(rows[0].id);
    showDetail(rows.length ? table.selected() : null);
  }

  const emptyNote = () => {
    if (error) return es.done('These could not be compared', error, 'alert');
    if (items.length < 2) {
      return { ...es.idle(items.length ? 'One more is needed' : 'Nothing to compare yet', `Select up to ${MAX_COMPARE} requests in History (Ctrl or Shift + click), then right-click › Compare the responses. It also works on Intruder results, on a group of Repeater tabs, and on a row of the Auth matrix.`, 'comparer'),
        actions: [h('button', { class: 'btn sm', onclick: () => emit('navigate', 'history') }, iconEl('history'), 'Open History'), h('button', { class: 'btn sm', onclick: paste }, iconEl('edit'), 'Paste one…')] };
    }
    if (items.filter((it) => it[part]).length < 2) return es.idle(part === 'response' ? 'Fewer than two have an answer' : 'Fewer than two have a request', part === 'response' ? 'Switch to Requests to compare what was sent.' : 'Switch to Answers to compare what came back.', 'comparer');
    if (!result) return es.busy('', 'Comparing…');
    if (query || group !== 'all') return es.noMatch();
    if (hidden.size) return es.done('Everything that differs is hidden', 'Press “Show hidden” above to bring it back.');
    if (result.differ) return es.done(`The ${word()}s are the same`, 'Only dates, request IDs and one-time tokens differ. Switch them on above to see them.', 'check');
    return es.done(`The ${word()}s are the same`, 'Every field has the same value everywhere.', 'check');
  };

  // ---------------------------------------------------------------- the selected field, in full

  function showDetail(r) {
    detail.hidden = !r;
    if (!r) return;
    const where = new Map(); // value -> its columns
    cols.forEach((col, k) => {
      const c = cellOf(r, k);
      if (!c || c.na) return;
      const key = c.v == null ? 'none' : 'v' + c.c;
      if (!where.has(key)) where.set(key, { c, at: [] });
      where.get(key).at.push(col);
    });
    const list = [...where.values()].sort((a, b) => a.c.c - b.c.c);
    const base = list.find((x) => x.c.v != null)?.c.v;
    detailHead.replaceChildren(...[h('b', { class: 'mono' }, r.name), h('span', { class: 'faint' }, GROUP[r.group]),
      r.noise ? h('span', { class: 'faint' }, `expected to change every time (${r.noise})`) : null].filter(Boolean));
    detailBody.replaceChildren(...list.map(({ c, at }) => {
      const ops = c.v != null && c.v !== base && base != null && !r.noise ? tokenDiff(base, c.v, 'words') : null;
      const kept = ops ? ops.filter((o) => o.t === 'eq').reduce((n, o) => n + o.v.trim().length, 0) : 0;
      // words are only marked when a good part of the value is shared; otherwise everything would be marked
      const marked = ops && kept * 3 > c.v.length ? ops.filter((o) => o.t !== 'del').map((o) => (o.t === 'eq' ? o.v : h('mark', { class: 'fcm-mark' }, o.v))) : c.v;
      return h('div', { class: 'fcm-val' },
        h('div', { class: 'fcm-at', title: at.map(colName).join('\n') }, at.map((x) => h('b', { class: `fcm-l fcm-lc${Math.min(c.c, 4)}` }, x.l))),
        c.v == null ? h('div', { class: 'fcm-full faint' }, 'not there') : h('div', { class: 'fcm-full mono fcm-text' }, c.v === '' ? '(empty)' : marked, c.cut ? h('div', { class: 'faint fcm-cut' }, `The first 4,000 of ${c.cut.toLocaleString()} characters`) : null),
        c.v ? h('button', { class: 'btn ghost sm icon', title: 'Copy this value', 'aria-label': 'Copy this value', onclick: () => copyText(c.v) }, iconEl('copy')) : null);
    }));
    detailBody.scrollTop = 0;
  }

  // ---------------------------------------------------------------- copying

  const tidy = (s) => s.replace(/\s+/g, ' ').trim();
  function asTable(rows, md) {
    const head = ['Field', ...cols.map(({ it }) => `${it.label}${it.sub ? ` ${it.sub}` : ''}`)];
    const lines = rows.map((r) => [r.name, ...cols.map((_, k) => plain(cellOf(r, k)))]);
    if (!md) return [head, ...lines].map((l) => l.map(tidy).join('\t')).join('\n');
    const row = (l) => `| ${l.map((x) => tidy(x).replace(/\\/g, '\\\\').replace(/\|/g, '\\|')).join(' | ')} |`;
    return [row(head), row(head.map(() => '---')), ...lines.map(row)].join('\n');
  }
  const copyMenu = (x, y, rows) => contextMenu(x, y, [
    { header: plural(rows.length, 'field') },
    { label: 'Copy for a spreadsheet', action: () => copyText(asTable(rows, false)) },
    { label: 'Copy as a Markdown table', action: () => copyText(asTable(rows, true)) },
  ]);

  // ---------------------------------------------------------------- menus

  function rowMenu(r, e) {
    const ids = table.shownPicks().length > 1 ? table.shownPicks() : [r.id];
    const rows = table.view.filter((x) => ids.includes(x.id));
    const hide = (list) => { list.forEach((n) => hidden.add(n)); drawRows(); };
    const end = leaf(r.name);
    contextMenu(e.clientX, e.clientY, [
      { header: rows.length > 1 ? plural(rows.length, 'field') : r.name },
      rows.length === 1 && { label: 'Copy the value of', submenu: cols.map((col, k) => ({ label: colName(col), disabled: !cellOf(r, k)?.v, action: () => copyText(cellOf(r, k).v) })) },
      rows.length === 1 && { label: 'Copy the field name', action: () => copyText(r.name) },
      { label: 'Copy for a spreadsheet', action: () => copyText(asTable(rows, false)) },
      { label: 'Copy as a Markdown table', action: () => copyText(asTable(rows, true)) },
      { sep: true },
      { label: rows.length > 1 ? 'Hide these fields' : 'Hide this field', action: () => hide(rows.map((x) => x.name)) },
      rows.length === 1 && r.group === 'body' && end !== r.name && !end.startsWith('<') && { label: `Hide every “${end}”`, action: () => hide(['.' + end]) },
    ]);
  }

  function chipMenu(i, el) {
    const it = items[i];
    const b = el.getBoundingClientRect();
    const move = (d) => { [items[i], items[i + d]] = [items[i + d], items[i]]; run(); };
    const others = items.map((x, k) => k).filter((k) => k !== i && items[k][part]);
    contextMenu(b.left, b.bottom + 4, [
      { header: `${columnName(i)}  ${it.sub}`.slice(0, 90) },
      { label: 'Line by line with', disabled: !it[part] || !others.length, submenu: others.map((k) => ({ label: columnName(k), action: () => toLines(it, items[k], part) })) },
      { label: 'Open the request in Repeater', disabled: !it.request || !it.target, action: () => sendRequestToRepeater(it.target, toEditorText(it.request.raw), it.sub.slice(0, 40) || it.label) },
      it.entry != null && { label: 'Show in History', disabled: !rowById(it.entry), action: () => { emit('navigate', 'history'); emit('history:reveal', it.entry); } },
      { label: `Copy the ${word()}`, disabled: !it[part], action: () => copyText(readable(it[part])) },
      { sep: true },
      { label: 'Rename…', action: async () => { const f = await formDialog('Name of this column', [{ key: 'n', label: 'For example the account it was sent as', value: it.label }], { ok: 'Rename' }); if (f?.n.trim()) { it.label = f.n.trim().slice(0, 40); draw(); } } },
      { label: 'Move left', disabled: !i, action: () => move(-1) },
      { label: 'Move right', disabled: i === items.length - 1, action: () => move(1) },
      { label: 'Remove', danger: true, action: () => { items.splice(i, 1); run(); } },
    ]);
  }

  function paste() {
    const ta = h('textarea', { class: 'textarea mono fcm-paste', spellcheck: 'false', placeholder: 'HTTP/1.1 200 OK\nContent-Type: application/json\n\n{"id": 1}\n\nor only the JSON' });
    const name = h('input', { class: 'input', spellcheck: 'false', placeholder: 'For example: as admin', maxlength: '40' });
    modal({ title: 'Paste an answer or a request', width: 640, body: h('div', { class: 'form-grid' }, h('div', { class: 'field' }, h('label', {}, 'Name'), name), h('div', { class: 'field' }, h('label', {}, 'Text'), ta)),
      actions: [{ label: 'Cancel', action: (c) => c() }, { label: 'Add', cls: 'primary', action: (c) => { if (!ta.value.trim()) return toast('Paste something first', 'warn'); add([fromText(toEditorText(ta.value), name.value.trim() || 'Pasted')]); c(); } }] });
    setTimeout(() => ta.focus(), 40);
  }

  async function byNumber() {
    const f = await formDialog('Add from History', [{ key: 'n', label: 'Numbers, for example: 12, 15, 20-23', value: '' }], { ok: 'Add' });
    if (!f) return;
    const ids = new Set();
    for (const m of f.n.matchAll(/(\d+)(?:\s*-\s*(\d+))?/g)) for (let i = +m[1], end = Math.min(+(m[2] || m[1]), +m[1] + MAX_COMPARE); i <= end; i++) if (rowById(i)) ids.add(i);
    if (!ids.size) return toast('History has no request with these numbers', 'warn');
    add(await entryItems(ids));
  }

  function addMenu(e) {
    const b = e.currentTarget.getBoundingClientRect();
    const open = tabs();
    contextMenu(b.left, b.bottom + 4, [
      { label: 'From History, by number…', action: byNumber },
      { label: 'A Repeater tab', disabled: !open.length, hint: open.length ? '' : 'none has an answer', submenu: open.slice(0, 30).map((t) => ({ label: `${t.label}${t.status ? `  ${t.status}` : ''}`.slice(0, 70), action: () => add([t]) })) },
      { label: 'Paste one…', action: paste },
    ]);
  }

  // ---------------------------------------------------------------- the elements

  const partSeg = h('div', { class: 'seg', role: 'group', 'aria-label': 'What to compare' }, [['response', 'Answers'], ['request', 'Requests']].map(([p, l]) => h('button', { 'data-p': p, onclick: () => { if (part !== p) { part = p; run(); } } }, l)));
  const clearBtn = h('button', { class: 'btn ghost', onclick: () => setItems([], 'response') }, iconEl('trash'), 'Clear');
  const verdictEl = h('span', { class: 'fcm-verdict' });
  const tools = [partSeg, h('button', { class: 'btn', onclick: addMenu }, iconEl('plus'), 'Add'), clearBtn, verdictEl];

  const chipsEl = h('div', { class: 'fcm-chips', hidden: true });
  const searchIn = h('input', { class: 'input sm fcm-search', placeholder: 'Search fields and values', spellcheck: 'false' });
  searchIn.addEventListener('input', debounce(() => { query = searchIn.value.trim().toLowerCase(); drawRows(); }, 150));
  const groupSel = h('select', { class: 'select sm', 'aria-label': 'Part', onchange: () => { group = groupSel.value; drawRows(); } }, [['all', 'Every part'], ['answer', 'Status, size and time'], ['params', 'Parameters'], ['headers', 'Headers'], ['cookies', 'Cookies'], ['body', 'Body']].map(([v, l]) => h('option', { value: v }, l)));
  const equalBtn = h('button', { class: 'chip-toggle sm', title: 'Also list the fields that have the same value everywhere', onclick: () => { equal = !equal; save('cmp.equal', equal); drawRows(); } }, 'Equal fields too');
  const noisyBtn = h('button', { class: 'chip-toggle sm', title: 'Dates, request IDs, CSRF tokens and the like: they differ in every answer', onclick: () => { noisy = !noisy; save('cmp.noisy', noisy); drawRows(); } });
  const hiddenBtn = h('button', { class: 'btn ghost sm', onclick: () => { hidden.clear(); drawRows(); } });
  const countEl = h('span', { class: 'filter-summary' });
  const copyBtn = h('button', { class: 'btn ghost sm', title: 'Copy what is listed', onclick: (e) => { const b = e.currentTarget.getBoundingClientRect(); copyMenu(b.left, b.bottom + 4, table.view); } }, iconEl('copy'), 'Copy table');
  const table = new VTable({ columns: [], multi: true, empty: emptyNote, onSelect: (r) => showDetail(r), onContext: rowMenu, rowClass: (r) => (r.same ? 'fcm-same' : r.noise ? 'fcm-noise' : '') });
  const detailHead = h('div', { class: 'fcm-dh' });
  const detailBody = h('div', { class: 'fcm-db' });
  const detail = h('div', { class: 'fcm-detail', hidden: true }, detailHead, detailBody);
  const el = h('div', { class: 'card fcm' }, chipsEl,
    h('div', { class: 'fnd-bar fcm-bar' }, searchIn, groupSel, equalBtn, noisyBtn, hiddenBtn, h('div', { class: 'spacer' }), countEl, copyBtn),
    h('div', { class: 'fcm-main' }, split([table.el, detail], { dir: 'v', key: 'cmp-fields', initial: 0.68 })));
  draw();

  return { el, tools, set: setItems, add, count: () => items.length, items: () => items, paste, resized: () => table.schedule(),
    /** The numbers of History belong to another project now. */
    forget: () => { items.forEach((it) => { it.entry = null; }); } };
}
