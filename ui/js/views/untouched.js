// Never touched: links, buttons and forms on the pages in HTTP History that nobody opened or sent
// (untouched.rs works it out from the HTML and the requests; nothing is sent to the target).
// The list follows the browser: open a link there and its row leaves "Never".
import { h, toast, split, debounce, contextMenu, copyText, esc, store, save, toEditorText } from '../util.js';
import * as es from '../emptystate.js';
import { iconEl } from '../icons.js';
import { invoke, listen } from '../api.js';
import { emit, on, state } from '../store.js';
import { VTable } from '../vtable.js';
import { createMessagePane } from '../editor.js';
import { viewerMenu } from '../menus.js';
import { sendRequestToRepeater, sentTo, saveText, MANY_TABS } from '../actions.js';

const STATUS = {
  never: ['Never', 'Nobody opened, clicked or sent these'],
  partly: ['Not like this', 'The address was requested, but with other parameters or another method'],
  hand: ['Check by hand', 'Buttons and forms that only the page’s script understands. Traffic does not show whether they were clicked, so tick them off yourself'],
  done: ['Done', 'Requested, or ticked off by you'],
  ignored: ['Ignored', 'You marked these as not interesting'],
};
const KIND = { link: 'Link', form: 'Form', button: 'Button' };
const TAG = {
  admin: ['hot', 'Admin, staff or internal area'],
  'commented out': ['hot', 'Sits in an HTML comment: the page does not show it'],
  hidden: ['hot', 'On the page, but not visible'],
  disabled: ['hot', 'Switched off on the page. The server may still accept it'],
  uploads: ['hot', 'Has a file field'],
  deletes: ['warn', 'Sounds like it removes something. Use test data'],
  'logs you out': ['warn', 'Ends your session'],
  money: ['', 'Payments, refunds, vouchers'],
  account: ['', 'Password, roles, invites, keys'],
  password: ['', 'Has a password field'],
  export: ['', 'Exports or downloads'],
};

let root, table, searchIn, statusSeg, scopeChip, infoEl, detailEl, pane, paneSeg, moreBtn;
const statusBtns = {};
const kindBtns = {};
let data = null; // the last answer of the backend
let status = 'never';
let q = '';
let row = null; // the open row
let side = 'page'; // what the message pane shows: "page" | "request"
let pageId = null; // the page shown, one of row.pages
let loading = false;
let again = false;
let stale = true;
let seq = 0;
const f = Object.assign({ scope: true, link: true, form: true, button: true }, store('untouched.filter', {}));

const shown = () => !!root?.closest('.view')?.classList.contains('active');
const plural = (n, one, many = one + 's') => `${n.toLocaleString('en-US')} ${n === 1 ? one : many}`;
const name = (r) => r.label || r.path || KIND[r.kind];
const pathHtml = (p) => esc(p).replace(/\{([^}]+)\}/g, '<span class="as-param">{$1}</span>');
const methodHtml = (r) => (r.method ? `<span class="as-m m-${esc(r.method.toLowerCase())}">${esc(r.method)}</span>` : '<span class="faint">?</span>');
const tagHtml = (t) => `<span class="nv-tag ${TAG[t]?.[0] || ''}" title="${esc(TAG[t]?.[1] || t)}">${esc(t)}</span>`;

// ---------------------------------------------------------------------------- the list

async function load() {
  if (loading) { again = true; return; }
  loading = true;
  stale = false;
  if (!data) table.refreshEmpty();
  try {
    data = await invoke('untouched_view', { inScopeOnly: f.scope });
  } catch (e) {
    toast(String(e?.message || e), 'error');
  } finally {
    loading = false;
  }
  render();
  if (again) { again = false; soon(); }
}
const soon = debounce(() => { if (shown()) load(); else stale = true; }, 1200);

function matches(r) {
  if (!f[r.kind]) return false;
  const l = q.toLowerCase();
  return !l || `${r.label} ${r.method} ${r.host}${r.path} ${r.url} ${r.tags.join(' ')} ${KIND[r.kind]} ${r.pages.map((p) => p.url + ' ' + p.title).join(' ')} ${r.fields.map((x) => x.name).join(' ')}`.toLowerCase().includes(l);
}

function render() {
  const all = data?.rows || [];
  const fit = all.filter(matches);
  const count = Object.fromEntries(Object.keys(STATUS).map((s) => [s, 0]));
  for (const r of fit) count[r.status]++;
  for (const [s, b] of Object.entries(statusBtns)) {
    b.classList.toggle('on', s === status);
    b.querySelector('.seg-badge').textContent = String(count[s]);
  }
  for (const [k, b] of Object.entries(kindBtns)) b.classList.toggle('on', f[k]);
  scopeChip.classList.toggle('on', f.scope);
  table.setData(fit.filter((r) => r.status === status));
  renderInfo();
  const keep = row && table.data.find((r) => r.id === row.id);
  if (keep) {
    const same = JSON.stringify(keep) === JSON.stringify(row);
    row = keep;
    if (!same) renderDetail();
  } else if (row) {
    // it was opened meanwhile, or ticked off: say so, and let the user go on from here
    row = all.find((r) => r.id === row.id) || null;
    if (!row) showRow(null); else renderDetail();
  }
}

function renderInfo() {
  if (!data) return infoEl.replaceChildren();
  const bits = [`${plural(data.pages, 'page')} read${data.truncated ? ' (the newest)' : ''}`];
  if (data.more) bits.push(`${plural(data.more, 'more row')} not shown`);
  if (data.elsewhere) bits.push(`${plural(data.elsewhere, 'link')} to other sites left out`);
  infoEl.replaceChildren(h('span', { class: 'nv-info-t' }, bits.join(' · ')),
    data.scripts ? h('button', { class: 'nv-lnk', title: 'Addresses the scripts of these pages know, but nobody requested', onclick: () => emit('navigate', 'jsrecon') }, `${plural(data.scripts, 'unused call')} in scripts`) : '');
}

async function mark(ids, s) {
  if (!ids.length) return;
  try { await invoke('untouched_mark', { ids, status: s }); } catch (e) { return toast(String(e?.message || e), 'error'); }
  // the next row of the list opens, so a list can be worked through from the keyboard
  const i = table.view.findIndex((r) => ids.includes(r.id));
  const set = new Set(ids);
  const next = table.view.slice(i + 1).find((r) => !set.has(r.id)) || table.view.slice(0, Math.max(0, i)).reverse().find((r) => !set.has(r.id));
  for (const r of data.rows) if (set.has(r.id)) { r.status = s || r.auto; r.marked = !!s; }
  const leaves = row && set.has(row.id) && row.status !== status;
  render();
  if (leaves) { if (next) table.select(next.id, true); else showRow(null); }
}

// ---------------------------------------------------------------------------- one row

const built = (r, url = null) => invoke('untouched_request', { id: r.id, url });

async function toRepeater(rows) {
  const can = rows.filter((r) => r.url);
  if (!can.length) return toast('Only the page’s script knows where this goes. Open the page and click it.', 'info', 4000);
  if (can.length > MANY_TABS) return toast(`That would open ${can.length} Repeater tabs. Select at most ${MANY_TABS}.`, 'warn', 4000);
  try {
    if (can.length === 1) { const b = await built(can[0]); return sendRequestToRepeater(b.target, b.text, name(can[0]).slice(0, 28)); }
    for (const r of can) { const b = await built(r); emit('send:repeater', { target: b.target, text: toEditorText(b.text), name: name(r).slice(0, 28) }); }
    sentTo('repeater', `${can.length} requests`);
  } catch (e) { toast(String(e?.message || e), 'error'); }
}

const isPlainLink = (r) => r.method === 'GET' && r.kind !== 'form' && r.url;
function openInBrowser(r) {
  const url = isPlainLink(r) ? r.url : (r.pages.find((p) => p.id === pageId) || r.pages[0])?.url;
  if (!url) return;
  invoke('launch_browser', { url }).then(() => toast(isPlainLink(r) ? 'Opened in the browser' : `Opened the page. Look for “${name(r)}”.`, 'ok', 3500)).catch((e) => toast(String(e?.message || e), 'error', 6000));
}

function showRow(r) {
  if (r && row?.id === r.id && pageId != null) { row = r; return renderDetail(); }
  row = r;
  pageId = r?.pages[0]?.id ?? null;
  renderDetail();
  renderPane();
}

const viewOf = (text) => ({ raw: text, pretty: text, b64: '', size: text.length, truncated: false, notes: [] });

async function renderPane() {
  const n = ++seq;
  for (const b of paneSeg.children) b.classList.toggle('on', b.dataset.s === side);
  paneSeg.hidden = !row;
  if (!row) return pane.setEmpty(data?.rows.length ? 'Select a row' : '');
  if (side === 'request') {
    if (!row.url) return pane.setEmpty('Only the page’s script knows where this goes.');
    try {
      const b = await built(row);
      if (n === seq) pane.setMessage(viewOf(b.text), { title: 'Request, ready for Repeater' });
      if (n === seq) pane.setSearch('');
    } catch (e) { if (n === seq) pane.setEmpty(String(e?.message || e)); }
    return;
  }
  const e = await invoke('history_get', { id: pageId }).catch(() => null);
  if (n !== seq) return;
  if (!e?.response) return pane.setEmpty('This page is no longer in History');
  const p = row.pages.find((x) => x.id === pageId);
  pane.setMessage(e.response, { title: `#${pageId} ${p?.title || p?.url || ''}` });
  // the start tag as written, up to its first line break
  pane.setSearch(row.html.split(/[\r\n]/)[0].slice(0, 160).trimEnd());
}

function renderDetail() {
  const r = row;
  if (!r) {
    detailEl.replaceChildren(es.note(data?.rows.length ? 'Select a row' : es.idle('Nothing to show yet')));
    return;
  }
  const btn = (ic, label, fn, title, extra = {}) => h('button', { class: 'btn sm', title, onclick: fn, ...extra }, iconEl(ic), label);
  const sec = (label, ...kids) => h('div', { class: 'nv-sec' }, h('div', { class: 'nv-sec-h' }, label), ...kids);
  const plain = isPlainLink(r);
  const why = r.marked ? (r.status === 'done' ? 'Ticked off by you.' : 'Ignored by you.')
    : r.why || (r.status === 'never' ? (r.kind === 'form' ? 'No request with these fields was ever sent here.' : 'No request like this in HTTP History.') : 'Requested.');
  detailEl.replaceChildren(...[
    h('div', { class: 'nv-head' },
      h('span', { class: 'nv-kind' }, KIND[r.kind]),
      h('span', { class: 'nv-name' }, name(r)),
      ...r.tags.map((t) => h('span', { class: `nv-tag ${TAG[t]?.[0] || ''}`, title: TAG[t]?.[1] || t }, t))),
    r.url ? h('div', { class: 'nv-url mono' }, h('span', { html: methodHtml(r) }), h('span', { class: 'nv-url-t' }, r.url)) : null,
    h('div', { class: 'nv-why' }, h('span', {}, why), r.opened ? h('button', { class: 'nv-lnk', title: 'Show this request in History', onclick: () => { emit('navigate', 'history'); emit('history:reveal', r.opened); } }, `#${r.opened}`) : null),
    h('div', { class: 'nv-acts' },
      btn('repeater', 'Repeater', () => toRepeater([r]), 'The request the browser would send, with your current session. Nothing is sent yet.', { disabled: !r.url }),
      btn('globe', plain ? 'Open in browser' : 'Open the page', () => openInBrowser(r), plain ? 'Open it in the browser that goes through Belchy' : 'Open the page it is on in the browser that goes through Belchy'),
      h('span', { class: 'nv-gap' }),
      r.marked ? btn('refresh', 'Undo', () => mark([r.id], ''), 'Let Belchy decide again')
        : [btn('check', 'Done', () => mark([r.id], 'done'), 'Tick it off (Space)', { disabled: r.status === 'done' }), btn('eyeoff', 'Ignore', () => mark([r.id], 'ignored'), 'Not interesting (Delete)')]),
    r.fields.length ? sec(`Fields · ${r.fields.length}`, h('div', { class: 'nv-fields' }, ...r.fields.map((x) => h('div', { class: 'nv-field' },
      h('span', { class: 'mono nv-f-n', title: x.name }, x.name), h('span', { class: 'faint' }, x.kind + (x.required ? ', required' : '')), h('span', { class: 'mono nv-f-v pv-v', title: x.value }, x.value || ''))))) : null,
    r.submits.length > 1 ? sec(`Buttons of this form · ${r.submits.length}`, h('div', { class: 'nv-subs' }, ...r.submits.map((s) => h('span', { class: 'nv-sub' }, s.label || s.value || 'Send', s.name ? h('span', { class: 'mono faint' }, ` ${s.name}=${s.value}`) : null)))) : null,
    r.variants > 1 ? sec(`Same kind of address · ${r.variants.toLocaleString('en-US')}, ${r.variants_opened.toLocaleString('en-US')} opened`, h('div', { class: 'nv-list' }, ...r.examples.map((u) => h('button', { class: 'nv-item mono', title: 'Send this one to Repeater', onclick: async () => { try { const b = await built(r, u); sendRequestToRepeater(b.target, b.text, name(r).slice(0, 28)); } catch (e) { toast(String(e?.message || e), 'error'); } } }, u)),
      r.variants > r.examples.length ? h('div', { class: 'faint nv-more' }, `and ${(r.variants - r.examples.length).toLocaleString('en-US')} more`) : null)) : null,
    sec(`On ${plural(r.page_count, 'page')}`, h('div', { class: 'nv-list' }, ...r.pages.map((p) => h('button', { class: 'nv-item' + (p.id === pageId ? ' on' : ''), title: 'Show it in this page', onclick: () => { pageId = p.id; side = 'page'; renderDetail(); renderPane(); } }, h('span', { class: 'mono' }, p.url), p.title ? h('span', { class: 'faint' }, p.title) : null)),
      r.page_count > r.pages.length ? h('div', { class: 'faint nv-more' }, `and ${(r.page_count - r.pages.length).toLocaleString('en-US')} more`) : null)),
  ].flat().filter(Boolean));
}

// ---------------------------------------------------------------------------- menus

function rowMenu(r, ev) {
  const ids = table.picked.size > 1 && table.picked.has(r.id) ? table.shownPicks() : [r.id];
  const rows = ids.map((id) => table.data.find((x) => x.id === id)).filter(Boolean);
  const many = rows.length > 1;
  const urls = rows.map((x) => x.url).filter(Boolean);
  contextMenu(ev.clientX, ev.clientY, [
    { header: many ? `${rows.length} selected` : name(r).slice(0, 60) },
    { label: many ? `Send ${urls.length} to Repeater` : 'Send to Repeater', disabled: !urls.length, action: () => toRepeater(rows) },
    many ? null : { label: isPlainLink(r) ? 'Open in browser' : 'Open the page in browser', action: () => openInBrowser(r) },
    { sep: true },
    { label: 'Mark as done', hint: 'Space', action: () => mark(ids, 'done') },
    { label: 'Ignore', hint: 'Del', action: () => mark(ids, 'ignored') },
    rows.some((x) => x.marked) ? { label: 'Undo the mark', action: () => mark(ids, '') } : null,
    { sep: true },
    { label: many ? `Copy ${urls.length} addresses` : 'Copy address', disabled: !urls.length, action: () => copyText(urls.join('\n')) },
    many ? null : { label: 'Copy the HTML tag', action: () => copyText(r.html) },
    many ? null : { label: 'Show the page in History', action: () => { emit('navigate', 'history'); emit('history:reveal', r.pages[0].id); } },
  ].filter(Boolean));
}

function exportCsv() {
  const c = (s) => `"${String(s ?? '').replace(/"/g, '""').replace(/^([=+\-@])/, "'$1")}"`;
  const lines = [['Status', 'Kind', 'Label', 'Method', 'Address', 'Tags', 'Fields', 'Pages', 'First page', 'Reason'].map(c).join(',')];
  for (const r of (data?.rows || []).filter(matches)) lines.push([STATUS[r.status][0], KIND[r.kind], r.label, r.method, r.url, r.tags.join(', '), r.fields.map((x) => x.name).join(', '), r.page_count, r.pages[0]?.url, r.why].map(c).join(','));
  saveText('never-touched.csv', lines.join('\r\n'));
}

function more(e) {
  const b = e.currentTarget.getBoundingClientRect();
  const rows = table.view;
  contextMenu(b.right, b.bottom + 4, [
    { header: `${plural(rows.length, 'row')} shown` },
    { label: 'Mark all shown as done', disabled: !rows.length || status === 'done', action: () => mark(rows.map((r) => r.id), 'done') },
    { label: 'Ignore all shown', disabled: !rows.length || status === 'ignored', action: () => mark(rows.map((r) => r.id), 'ignored') },
    rows.some((r) => r.marked) ? { label: 'Undo your marks on all shown', action: () => mark(rows.filter((r) => r.marked).map((r) => r.id), '') } : null,
    { sep: true },
    { label: 'Copy addresses', disabled: !rows.some((r) => r.url), action: () => { copyText(rows.map((r) => r.url).filter(Boolean).join('\n')); toast('Copied', 'ok', 1000); } },
    { label: 'Export as CSV…', disabled: !data?.rows.length, action: exportCsv },
  ].filter(Boolean));
}

// ---------------------------------------------------------------------------- page

function emptyNote() {
  if (!data) return loading ? es.busy('Pages are read once; after that only new ones.', 'Reading the pages in History…') : es.idle();
  if (!data.pages) {
    return state.rows.length && f.scope && data.has_scope
      ? { ...es.idle('No pages in scope yet', 'HTTP History has no HTML page of an in-scope host.', 'eye'), actions: h('button', { class: 'btn sm', onclick: () => { f.scope = false; keep(); load(); } }, 'Look at all hosts') }
      : es.idle('No pages yet', 'Browse the site through Belchy. Links, buttons and forms you did not use are listed here.', 'eye');
  }
  if (q || !(f.link && f.form && f.button)) return es.noMatch();
  if (status === 'never') return es.done('Nothing left', 'Every link, button and form on the pages you visited was used.', 'check');
  return es.done(status === 'ignored' ? 'Nothing ignored' : status === 'hand' ? 'Nothing to check by hand' : 'Nothing here');
}

const keep = () => save('untouched.filter', f);

export function init(el) {
  root = el;
  searchIn = h('input', { class: 'input sm nv-search', placeholder: 'Filter by text, address, page or field', spellcheck: 'false', oninput: debounce(() => { q = searchIn.value.trim(); render(); }, 120) });
  statusSeg = h('div', { class: 'seg nv-seg' }, ...Object.entries(STATUS).map(([s, [label, title]]) => (statusBtns[s] = h('button', { 'data-s': s, title, onclick: () => { status = s; render(); if (!table.data.some((r) => r.id === row?.id)) showRow(null); } }, label, h('span', { class: 'seg-badge' }, '0')))));
  const kind = (k, label) => (kindBtns[k] = h('button', { class: 'chip-toggle sm', title: `Show ${label.toLowerCase()}`, onclick: () => { f[k] = !f[k]; keep(); render(); } }, label));
  scopeChip = h('button', { class: 'chip-toggle sm', title: 'Only pages of in-scope hosts', onclick: () => { f.scope = !f.scope; keep(); load(); } }, 'In scope');
  moreBtn = h('button', { class: 'btn ghost sm icon', title: 'More', 'aria-label': 'More', onclick: more }, iconEl('more'));
  infoEl = h('div', { class: 'nv-info' });
  const bar = h('div', { class: 'toolbar nv-bar' }, statusSeg, kind('link', 'Links'), kind('form', 'Forms'), kind('button', 'Buttons'), scopeChip, searchIn, h('div', { class: 'spacer' }), infoEl,
    h('button', { class: 'btn ghost sm icon', title: 'Read History again', 'aria-label': 'Refresh', onclick: load }, iconEl('refresh')), moreBtn);

  table = new VTable({
    storeKey: 'untouched',
    multi: true,
    empty: emptyNote,
    onSelect: showRow,
    onActivate: (r) => toRepeater([r]),
    onContext: rowMenu,
    columns: [
      { key: 'kind', label: 'Kind', width: 60, get: (r) => KIND[r.kind] },
      { key: 'label', label: 'Text on the page', width: 190, get: (r) => r.label || '–', title: (r) => r.label },
      { key: 'method', label: 'Method', width: 72, html: methodHtml },
      { key: 'path', label: 'Address', width: 260, fill: true, cls: 'mono', html: (r) => (r.path ? pathHtml(r.path) : '<span class="faint">set by the script</span>'), title: (r) => r.url },
      { key: 'tags', label: 'Look at', width: 170, html: (r) => r.tags.map(tagHtml).join(''), title: (r) => r.tags.map((t) => TAG[t]?.[1] || t).join('\n'), sortGet: (r) => r.score },
      { key: 'variants', label: 'Similar', width: 74, align: 'right', get: (r) => (r.variants > 1 ? r.variants : ''), sortGet: (r) => r.variants, title: (r) => (r.variants > 1 ? `${r.variants} addresses of this kind` : '') },
      { key: 'page_count', label: 'Pages', width: 58, align: 'right', title: (r) => `On ${plural(r.page_count, 'page')}` },
      { key: 'host', label: 'Host', width: 130 },
    ],
  });
  table.el.addEventListener('keydown', (e) => {
    if (e.ctrlKey || e.altKey || e.metaKey) return;
    const s = e.key === ' ' ? 'done' : e.key === 'Delete' ? 'ignored' : null;
    if (!s || !table.view.length) return;
    e.preventDefault();
    e.stopPropagation();
    const ids = table.shownPicks();
    if (ids.length) mark(ids, s);
  }, true);

  detailEl = h('div', { class: 'nv-detail' });
  pane = createMessagePane({ title: 'Page', empty: 'Select a row', waiting: 'No page to show yet', storeKey: 'untouched', menu: (e) => viewerMenu(e, { pane, kind: side === 'page' ? 'response' : 'request', target: () => null }) });
  paneSeg = h('div', { class: 'seg nv-pane-seg', hidden: true },
    h('button', { 'data-s': 'page', class: 'on', title: 'The page with this element marked', onclick: () => { side = 'page'; renderPane(); } }, 'On the page'),
    h('button', { 'data-s': 'request', title: 'The request the browser would send', onclick: () => { side = 'request'; renderPane(); } }, 'Request'));
  pane.el.querySelector('.pane-title')?.before(paneSeg);
  table.link(pane, () => { if (!row) renderDetail(); });
  const right = split([h('div', { class: 'card nv-card' }, detailEl), pane.el], { dir: 'v', key: 'untouched-v', initial: 0.5, min: 120 });
  root.append(h('div', { class: 'nv-page' }, bar, split([h('div', { class: 'card nv-card' }, table.el), right], { dir: 'h', key: 'untouched-h', initial: 0.6, min: 300 })));
  render();
  renderDetail();

  on('history', soon);
  on('history-deleted', soon);
  on('history-cleared', soon);
  on('settings', () => { stale = true; if (shown()) soon(); });
  listen('project:changed', () => { data = null; row = null; pageId = null; table.setData([]); showRow(null); stale = true; if (shown()) load(); });
}

export function show() {
  if (stale || !data) load();
}

export function paletteActions() {
  return [
    { label: 'Read History again for unused links and forms', keywords: 'never touched refresh', action: load },
    { label: 'Export unused links, buttons and forms as CSV…', keywords: 'never touched report', action: exportCsv },
  ];
}
