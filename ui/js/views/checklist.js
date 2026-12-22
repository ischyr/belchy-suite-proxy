// Testing checklist: the OWASP WSTG catalogue + headers / HTTP methods / exposures / TLS / API Top 10
// sections, ticked MANUALLY per project (status + notes), with Top 10 coverage, links to the Belchy
// tool for each test, related Issues found so far, and Markdown / CSV / JSON export.
import { h, toast, debounce, contextMenu, confirmDialog, formDialog } from '../util.js';
import { iconEl } from '../icons.js';
import { invoke, listen } from '../api.js';
import { emit } from '../store.js';
import { pget, pset } from '../pstore.js';
import { saveText } from '../actions.js';
import { CATEGORIES, TOP10, TOOL_LABEL } from '../checklist-data.js';

const STATUS = {
  u: { label: 'Untested', short: '' },
  w: { label: 'In progress', short: '◐' },
  p: { label: 'Pass', short: '✓' },
  f: { label: 'Vulnerable', short: '✗' },
  n: { label: 'N/A', short: '–' },
};
const KEYS = { p: 'p', v: 'f', f: 'f', n: 'n', w: 'w', i: 'w', u: 'u', 0: 'u' };
const FILTERS = [['all', 'All'], ['u', 'Untested'], ['w', 'In progress'], ['p', 'Pass'], ['f', 'Vulnerable'], ['n', 'N/A']];

let root, listEl, sideEl, searchIn, top10Sel, filterSeg, summaryEl;
let data = { v: 1, items: {}, custom: [] };
let filter = 'all';
let q = '';
let top10 = '';
let collapsed = new Set();
let issues = [];
const rowEls = new Map();
const sectionEls = new Map();

// ---------------------------------------------------------------------------- data

function cats() {
  // built-in categories + the project's custom items appended to their category
  return CATEGORIES.map((c) => ({ ...c, items: [...c.items, ...data.custom.filter((x) => x.cat === c.id).map((x) => [x.id, x.title, x.how || '', x.top10 || '', '', '', true])] }));
}
const st = (id) => (data.items[id] && data.items[id].s) || 'u';
const save = () => pset('checklist', data);

function setStatus(id, s) {
  const cur = data.items[id] || {};
  if (s === 'u' && !cur.note) delete data.items[id];
  else data.items[id] = { ...cur, s, t: Date.now() };
  save();
  updateRow(id);
  renderSidebar();
  updateSectionHeads();
}

function counts(items) {
  const c = { total: items.length, u: 0, w: 0, p: 0, f: 0, n: 0 };
  for (const it of items) c[st(it[0])]++;
  c.done = c.p + c.f + c.n;
  return c;
}

function matches(it) {
  const s = st(it[0]);
  if (filter !== 'all' && s !== filter) return false;
  if (top10 && !(it[3] || '').split(' ').includes(top10)) return false;
  if (q) {
    const hay = `${it[0]} ${it[1]} ${it[2]} ${(data.items[it[0]] || {}).note || ''}`.toLowerCase();
    if (!q.split(/\s+/).every((w) => hay.includes(w))) return false;
  }
  return true;
}

function relatedIssues(it) {
  if (!it[5] || !issues.length) return [];
  let re;
  try { re = new RegExp(it[5], 'i'); } catch { return []; }
  return issues.filter((i) => re.test(i.name));
}

// ---------------------------------------------------------------------------- rows

function statusButtons(id) {
  const wrap = h('div', { class: 'cl-status', role: 'group' });
  for (const s of ['p', 'f', 'n', 'w']) {
    wrap.append(h('button', {
      class: `cl-st cl-st-${s}`, 'data-s': s, tabindex: '-1',
      title: `${STATUS[s].label} (${s === 'f' ? 'v' : s === 'w' ? 'w' : s}) · click again to clear`,
      onclick: (e) => { e.stopPropagation(); setStatus(id, st(id) === s ? 'u' : s); },
    }, STATUS[s].short));
  }
  return wrap;
}

function issueChip(rel) {
  if (!rel.length) return null;
  return h('button', {
    class: 'cl-issues',
    title: rel.slice(0, 8).map((i) => `${i.severity} · ${i.name}`).join('\n'),
    onclick: (e) => { e.stopPropagation(); emit('navigate', 'checks'); emit('show-issues'); },
  }, `${rel.length} issue${rel.length === 1 ? '' : 's'}`);
}

/** Updates the related-issue chips in place (keeps open details, notes being typed and focus). */
const refreshIssueChips = debounce(() => {
  for (const row of rowEls.values()) {
    const old = row.querySelector('.cl-issues');
    const chip = issueChip(relatedIssues(row._it));
    if (old && chip) old.replaceWith(chip);
    else if (old) old.remove();
    else if (chip) row.querySelector('.cl-aux').prepend(chip);
  }
}, 300);

function rowFor(it, cat) {
  const [id, title, how, tags, tool, , custom] = it;
  const rel = relatedIssues(it);
  const note = (data.items[id] || {}).note || '';
  const row = h('div', { class: 'cl-row', tabindex: '0', 'data-id': id },
    h('div', { class: 'cl-main' },
      statusButtons(id),
      h('span', { class: 'cl-id' }, id),
      h('span', { class: 'cl-title' }, title, custom ? h('span', { class: 'cl-custom' }, 'custom') : null),
      h('span', { class: 'cl-hint', title: how || null }, how || ''),
      h('span', { class: 'cl-tags' }, (tags || '').split(' ').filter(Boolean).map((t) => h('span', { class: 'cl-tag', title: TOP10[t] }, t))),
      h('span', { class: 'cl-aux' },
        issueChip(rel),
        tool ? h('button', { class: 'cl-tool', title: `Open ${TOOL_LABEL[tool] || tool}`, onclick: (e) => { e.stopPropagation(); emit('navigate', tool); } }, TOOL_LABEL[tool] || tool) : null,
        h('span', { class: 'cl-note-ind', title: note || 'No notes', hidden: !note }, iconEl('edit')))),
    h('div', { class: 'cl-detail' }));
  row._it = it;
  row._cat = cat;
  row.addEventListener('click', () => toggleDetail(row));
  row.addEventListener('contextmenu', (e) => { e.preventDefault(); rowMenu(e, row); });
  row.addEventListener('keydown', (e) => rowKey(e, row));
  rowEls.set(id, row);
  updateRow(id);
  return row;
}

function updateRow(id) {
  const row = rowEls.get(id);
  if (!row) return;
  const s = st(id);
  row.dataset.s = s;
  for (const b of row.querySelectorAll('.cl-st')) b.classList.toggle('on', b.dataset.s === s);
  const note = (data.items[id] || {}).note || '';
  const ind = row.querySelector('.cl-note-ind');
  ind.hidden = !note;
  ind.title = note;
  if (row.classList.contains('open')) fillDetail(row);
}

function fillDetail(row) {
  const [id, , how, tags] = row._it;
  const d = row.querySelector('.cl-detail');
  const rec = data.items[id] || {};
  d.textContent = '';
  const ta = h('textarea', { class: 'textarea cl-note', rows: '3', spellcheck: 'false', placeholder: 'Notes / evidence: what you tried, where, history ids, result…' });
  ta.value = rec.note || '';
  ta.addEventListener('click', (e) => e.stopPropagation());
  ta.addEventListener('keydown', (e) => e.stopPropagation());
  ta.addEventListener('input', debounce(() => {
    const cur = data.items[id] || { s: 'u' };
    const note = ta.value;
    if (!note && (cur.s || 'u') === 'u') delete data.items[id];
    else data.items[id] = { ...cur, s: cur.s || 'u', note, t: Date.now() };
    save();
    const ind = row.querySelector('.cl-note-ind');
    ind.hidden = !note;
    ind.title = note;
  }, 300));
  const rel = relatedIssues(row._it);
  d.append(...[
    h('div', { class: 'cl-how' }, how || 'No description.'),
    (tags || '').trim() ? h('div', { class: 'cl-owasp' }, (tags || '').split(' ').filter(Boolean).map((t) => `${t} ${TOP10[t]}`).join(' · ')) : null,
    rel.length ? h('div', { class: 'cl-rel' }, h('b', {}, 'Related issues: '), rel.slice(0, 6).map((i) => `${i.name} (${i.url})`).join(' · ')) : null,
    ta,
    h('div', { class: 'cl-meta' }, rec.t ? `Updated ${new Date(rec.t).toLocaleString()}` : 'Not touched yet', h('span', { class: 'cl-keys' }, 'Keys: P pass · V vulnerable · N n/a · W in progress · U clear · ↑↓ move · Enter details'))].filter(Boolean));
}

function toggleDetail(row, force) {
  const open = force ?? !row.classList.contains('open');
  row.classList.toggle('open', open);
  if (open) fillDetail(row);
}

function rowKey(e, row) {
  if (e.target !== row) return;
  const id = row.dataset.id;
  const k = e.key.toLowerCase();
  if (KEYS[k] && !e.ctrlKey && !e.metaKey && !e.altKey) {
    e.preventDefault();
    setStatus(id, KEYS[k] === st(id) && KEYS[k] !== 'u' ? 'u' : KEYS[k]);
    return;
  }
  if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); toggleDetail(row); return; }
  if (e.key === 'ArrowDown' || e.key === 'ArrowUp' || k === 'j' || k === 'k') {
    e.preventDefault();
    const all = [...listEl.querySelectorAll('.cl-row')].filter((r) => r.offsetParent);
    const i = all.indexOf(row);
    const next = all[i + (e.key === 'ArrowDown' || k === 'j' ? 1 : -1)];
    if (next) { next.focus(); next.scrollIntoView({ block: 'nearest' }); }
  }
}

function rowMenu(e, row) {
  const [id, title, , , , , custom] = row._it;
  contextMenu(e.clientX, e.clientY, [
    { header: `${id} · ${title}` },
    ...['p', 'f', 'n', 'w', 'u'].map((s) => ({ label: STATUS[s].label, checked: st(id) === s, action: () => setStatus(id, s) })),
    { sep: true },
    { label: 'Copy as Markdown line', action: () => navigator.clipboard?.writeText(`- [${st(id) === 'u' ? ' ' : 'x'}] **${id}** ${title}: ${STATUS[st(id)].label}${(data.items[id] || {}).note ? ` (${data.items[id].note})` : ''}`) },
    custom ? { label: 'Delete custom item', danger: true, action: () => { data.custom = data.custom.filter((x) => x.id !== id); delete data.items[id]; save(); renderList(); renderSidebar(); } } : null,
  ].filter(Boolean));
}

// ---------------------------------------------------------------------------- list

function sectionHead(c, cnt) {
  const pct = cnt.total ? Math.round((cnt.done / cnt.total) * 100) : 0;
  return h('div', { class: 'cl-sec-head', onclick: () => { collapsed.has(c.id) ? collapsed.delete(c.id) : collapsed.add(c.id); renderList(); } },
    iconEl('chevron', 'cl-caret'),
    h('span', { class: 'cl-sec-name' }, c.name),
    h('span', { class: 'cl-sec-count' }, `${cnt.done} / ${cnt.total}`),
    cnt.f ? h('span', { class: 'cl-sec-vuln' }, `${cnt.f} vulnerable`) : null,
    h('div', { class: 'cl-bar' }, h('div', { class: 'cl-bar-p', style: { width: `${cnt.total ? (cnt.p / cnt.total) * 100 : 0}%` } }), h('div', { class: 'cl-bar-f', style: { width: `${cnt.total ? (cnt.f / cnt.total) * 100 : 0}%` } }), h('div', { class: 'cl-bar-n', style: { width: `${cnt.total ? (cnt.n / cnt.total) * 100 : 0}%` } })),
    h('span', { class: 'cl-sec-pct' }, `${pct}%`),
    h('button', { class: 'btn ghost sm icon', title: 'Category actions', onclick: (e) => { e.stopPropagation(); categoryMenu(e, c); } }, iconEl('list')));
}

function renderList() {
  const top = listEl.scrollTop;
  listEl.textContent = '';
  rowEls.clear();
  sectionEls.clear();
  let shown = 0;
  for (const c of cats()) {
    const items = c.items.filter(matches);
    if (!items.length && (filter !== 'all' || q || top10)) continue;
    const sec = h('section', { class: 'cl-sec' + (collapsed.has(c.id) ? ' collapsed' : ''), 'data-cat': c.id });
    sec.append(sectionHead(c, counts(c.items)));
    const body = h('div', { class: 'cl-sec-body' });
    if (!collapsed.has(c.id)) for (const it of items) { body.append(rowFor(it, c)); shown++; }
    sec.append(body);
    sectionEls.set(c.id, sec);
    listEl.append(sec);
  }
  if (!listEl.childNodes.length) listEl.append(h('div', { class: 'mac-empty' }, 'Nothing matches the filters.'));
  listEl.scrollTop = top;
  return shown;
}

function updateSectionHeads() {
  for (const c of cats()) {
    const sec = sectionEls.get(c.id);
    if (!sec) continue;
    sec.querySelector('.cl-sec-head').replaceWith(sectionHead(c, counts(c.items)));
  }
}

async function categoryMenu(e, c) {
  const ids = c.items.map((it) => it[0]);
  contextMenu(e.clientX, e.clientY, [
    { header: c.name },
    { label: 'Mark untested items N/A', action: () => { for (const id of ids) if (st(id) === 'u') data.items[id] = { ...(data.items[id] || {}), s: 'n', t: Date.now() }; save(); renderList(); renderSidebar(); } },
    { label: 'Add custom item…', action: () => addCustom(c) },
    { label: collapsed.has(c.id) ? 'Expand' : 'Collapse', action: () => { collapsed.has(c.id) ? collapsed.delete(c.id) : collapsed.add(c.id); renderList(); } },
    { sep: true },
    { label: 'Reset this category', danger: true, action: async () => {
      if (!(await confirmDialog('Reset category?', `Clear the status and notes of all ${ids.length} items in “${c.name}”.`, { ok: 'Reset', danger: true }))) return;
      for (const id of ids) delete data.items[id];
      save(); renderList(); renderSidebar();
    } },
  ]);
}

async function addCustom(c) {
  const r = await formDialog(`Add a test to “${c.name}”`, [
    { key: 'title', label: 'Test' },
    { key: 'how', label: 'How to test (optional)' },
    { key: 'top10', label: 'OWASP Top 10 tags, e.g. A01 A05 (optional)' },
  ], { ok: 'Add' });
  if (!r || !r.title.trim()) return;
  const n = data.custom.length + 1;
  const tags = r.top10.toUpperCase().split(/[\s,]+/).filter((t) => TOP10[t]).join(' ');
  data.custom.push({ cat: c.id, id: `CUSTOM-${String(n).padStart(2, '0')}-${Date.now().toString(36).slice(-3)}`, title: r.title.trim(), how: r.how.trim(), top10: tags });
  save();
  renderList();
  renderSidebar();
}

// ---------------------------------------------------------------------------- sidebar

function renderSidebar() {
  const all = cats().flatMap((c) => c.items);
  const t = counts(all);
  summaryEl.textContent = '';
  const pct = t.total ? Math.round((t.done / t.total) * 100) : 0;
  summaryEl.append(
    h('div', { class: 'cl-sum-top' }, h('span', { class: 'cl-sum-pct' }, `${pct}%`), h('span', { class: 'faint' }, `${t.done} of ${t.total} tested`)),
    h('div', { class: 'cl-bar big' }, h('div', { class: 'cl-bar-p', style: { width: `${(t.p / t.total) * 100}%` } }), h('div', { class: 'cl-bar-f', style: { width: `${(t.f / t.total) * 100}%` } }), h('div', { class: 'cl-bar-n', style: { width: `${(t.n / t.total) * 100}%` } })),
    h('div', { class: 'cl-sum-counts' },
      ...[['p', 'Pass'], ['f', 'Vulnerable'], ['n', 'N/A'], ['w', 'In progress'], ['u', 'Untested']].map(([s, l]) =>
        h('button', { class: `cl-sum-c cl-c-${s}` + (filter === s ? ' on' : ''), onclick: () => setFilter(filter === s ? 'all' : s) }, h('b', {}, String(t[s])), l))));

  sideEl.textContent = '';
  sideEl.append(h('div', { class: 'cl-side-title' }, 'Categories'));
  for (const c of cats()) {
    const cc = counts(c.items);
    sideEl.append(h('button', { class: 'cl-side-cat', onclick: () => { collapsed.delete(c.id); renderList(); sectionEls.get(c.id)?.scrollIntoView({ block: 'start' }); } },
      h('span', { class: 'cl-side-name' }, c.name),
      cc.f ? h('span', { class: 'cl-side-vuln' }, String(cc.f)) : null,
      h('span', { class: 'cl-side-n' }, `${cc.done}/${cc.total}`),
      h('div', { class: 'cl-bar thin' }, h('div', { class: 'cl-bar-p', style: { width: `${(cc.p / cc.total) * 100}%` } }), h('div', { class: 'cl-bar-f', style: { width: `${(cc.f / cc.total) * 100}%` } }), h('div', { class: 'cl-bar-n', style: { width: `${(cc.n / cc.total) * 100}%` } }))));
  }
  sideEl.append(h('div', { class: 'cl-side-title' }, 'OWASP Top 10 (2021) coverage'));
  for (const [tag, name] of Object.entries(TOP10)) {
    const items = all.filter((it) => (it[3] || '').split(' ').includes(tag));
    const cc = counts(items);
    sideEl.append(h('button', { class: 'cl-side-cat cl-top' + (top10 === tag ? ' on' : ''), title: `Filter by ${tag} ${name}`, onclick: () => { top10 = top10 === tag ? '' : tag; top10Sel.value = top10; renderList(); renderSidebar(); } },
      h('span', { class: 'cl-side-name' }, h('b', {}, tag), ' ', name),
      cc.f ? h('span', { class: 'cl-side-vuln' }, String(cc.f)) : null,
      h('span', { class: 'cl-side-n' }, `${cc.done}/${cc.total}`),
      h('div', { class: 'cl-bar thin' }, h('div', { class: 'cl-bar-p', style: { width: `${(cc.p / cc.total) * 100}%` } }), h('div', { class: 'cl-bar-f', style: { width: `${(cc.f / cc.total) * 100}%` } }), h('div', { class: 'cl-bar-n', style: { width: `${(cc.n / cc.total) * 100}%` } }))));
  }
}

function setFilter(f) {
  filter = f;
  for (const b of filterSeg.querySelectorAll('button')) b.classList.toggle('on', b.dataset.f === f);
  renderList();
  renderSidebar();
}

// ---------------------------------------------------------------------------- export / import

function projectName() {
  return (document.getElementById('project-name')?.textContent || 'project').trim();
}

export function exportMarkdown() {
  const all = cats();
  const t = counts(all.flatMap((c) => c.items));
  const md = [`# Testing checklist: ${projectName()}`, '', `Generated by Belchy on ${new Date().toLocaleString()}. Methodology: OWASP Web Security Testing Guide (WSTG) and OWASP Top 10 (2021), extended with security headers, HTTP methods, exposed files, TLS and the OWASP API Security Top 10 (2023).`, '',
    `**${t.done} of ${t.total} tests performed** · ${t.p} passed · ${t.f} vulnerable · ${t.n} not applicable · ${t.w} in progress · ${t.u} not tested`, '',
    '| Category | Tested | Vulnerable | N/A | Total |', '|---|---:|---:|---:|---:|',
    ...all.map((c) => { const k = counts(c.items); return `| ${c.name} | ${k.done} | ${k.f} | ${k.n} | ${k.total} |`; }), ''];
  md.push('## OWASP Top 10 (2021) coverage', '', '| Category | Tested | Vulnerable | Total |', '|---|---:|---:|---:|');
  for (const [tag, name] of Object.entries(TOP10)) {
    const k = counts(all.flatMap((c) => c.items).filter((it) => (it[3] || '').split(' ').includes(tag)));
    md.push(`| ${tag} ${name} | ${k.done} | ${k.f} | ${k.total} |`);
  }
  for (const c of all) {
    md.push('', `## ${c.name}`, '', '| ID | Test | OWASP | Status | Notes |', '|---|---|---|---|---|');
    for (const it of c.items) {
      const rec = data.items[it[0]] || {};
      const esc = (s) => String(s || '').replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
      md.push(`| ${it[0]} | ${esc(it[1])} | ${it[3] || ''} | ${STATUS[st(it[0])].label} | ${esc(rec.note)} |`);
    }
  }
  return md.join('\n') + '\n';
}

export function exportCsv() {
  const q_ = (s) => `"${String(s ?? '').replace(/"/g, '""')}"`;
  const rows = [['ID', 'Category', 'Test', 'How to test', 'OWASP Top 10', 'Status', 'Notes', 'Updated'].map(q_).join(',')];
  for (const c of cats()) for (const it of c.items) {
    const rec = data.items[it[0]] || {};
    rows.push([it[0], c.name, it[1], it[2], it[3], STATUS[st(it[0])].label, rec.note, rec.t ? new Date(rec.t).toISOString() : ''].map(q_).join(','));
  }
  return rows.join('\r\n') + '\r\n';
}

function exportMenu(e) {
  const r = e.currentTarget.getBoundingClientRect();
  const base = `checklist-${projectName().replace(/[^\w.-]+/g, '_')}`;
  contextMenu(r.left, r.bottom + 4, [
    { label: 'Markdown report (methodology appendix)', action: () => saveText(`${base}.md`, exportMarkdown()) },
    { label: 'CSV spreadsheet', action: () => saveText(`${base}.csv`, exportCsv()) },
    { label: 'JSON (re-importable)', action: () => saveText(`${base}.json`, JSON.stringify(data, null, 2)) },
    { sep: true },
    { label: 'Import JSON…', action: importJson },
    { label: 'Reset the whole checklist', danger: true, action: async () => {
      if (!(await confirmDialog('Reset the checklist?', 'All statuses, notes and custom items of this project are cleared.', { ok: 'Reset', danger: true }))) return;
      data = { v: 1, items: {}, custom: [] };
      save(); renderList(); renderSidebar();
    } },
  ]);
}

function importJson() {
  const input = h('input', { type: 'file', accept: '.json' });
  input.addEventListener('change', async () => {
    try {
      const d = JSON.parse(await input.files[0].text());
      if (!d || typeof d.items !== 'object') throw new Error('not a Belchy checklist export');
      data = { v: 1, items: d.items || {}, custom: Array.isArray(d.custom) ? d.custom : [] };
      save(); renderList(); renderSidebar();
      toast('Checklist imported', 'ok');
    } catch (e) {
      toast('Import failed: ' + (e.message || e), 'error');
    }
  });
  input.click();
}

// ---------------------------------------------------------------------------- init

async function loadIssues() {
  try { issues = await invoke('issues_list'); } catch { issues = []; }
}

export function init(el) {
  root = el;
  data = pget('checklist', { v: 1, items: {}, custom: [] });
  data.items = data.items || {};
  data.custom = data.custom || [];

  searchIn = h('input', { class: 'input cl-search', placeholder: 'Search tests, IDs and notes…', spellcheck: 'false' });
  searchIn.addEventListener('input', debounce(() => { q = searchIn.value.trim().toLowerCase(); renderList(); }, 120));
  filterSeg = h('div', { class: 'seg' }, FILTERS.map(([f, l]) => h('button', { 'data-f': f, class: f === filter ? 'on' : '', onclick: () => setFilter(f) }, l)));
  top10Sel = h('select', { class: 'select cl-top10', onchange: () => { top10 = top10Sel.value; renderList(); renderSidebar(); } },
    h('option', { value: '' }, 'All OWASP Top 10'), Object.entries(TOP10).map(([k, v]) => h('option', { value: k }, `${k} ${v}`)));
  const toolbar = h('div', { class: 'toolbar cl-toolbar' }, searchIn, filterSeg, top10Sel, h('div', { class: 'spacer' }),
    h('button', { class: 'btn sm ghost', title: 'Collapse every category', onclick: () => { for (const c of cats()) collapsed.add(c.id); renderList(); } }, 'Collapse all'),
    h('button', { class: 'btn sm ghost', onclick: () => { collapsed.clear(); renderList(); } }, 'Expand all'),
    h('button', { class: 'btn sm', onclick: exportMenu }, iconEl('download'), 'Export'));

  summaryEl = h('div', { class: 'cl-summary' });
  sideEl = h('div', { class: 'cl-side-list' });
  listEl = h('div', { class: 'cl-list' });
  root.append(toolbar, h('div', { class: 'cl-body' }, h('aside', { class: 'cl-side' }, summaryEl, sideEl), listEl));
  renderList();
  renderSidebar();
  // findings arriving while the checklist is open (or before it was first shown) update the chips live
  listen('issues:new', (list) => { issues.push(...list); refreshIssueChips(); });
  loadIssues().then(refreshIssueChips);
}

export async function show() {
  await loadIssues();
  refreshIssueChips();
  renderSidebar();
}
