import { h, throttle, store, save, statusClass, hostLabel, esc, fmtBytes, split, confirmDialog, toEditorText, modal, toast, contextMenu, formDialog } from '../util.js';
import * as es from '../emptystate.js';
import { compile, suggest, KEYS } from '../hfilter.js';
import { openTrash } from '../trash.js';
import { createInspector, inspectorToggle, withInspector } from '../inspector.js';
import { iconEl, icon } from '../icons.js';
import { VTable } from '../vtable.js';
import { createMessagePane } from '../editor.js';
import { invoke, listen } from '../api.js';

/** Import dialog: Burp "Save items" XML or HAR → History, optionally analysed like live traffic. */
function importDialog() {
  const analyze = h('input', { type: 'checkbox' });
  analyze.checked = true;
  const bar = h('div');
  const prog = h('div', { class: 'progress imp-progress', hidden: true }, bar);
  const status = h('div', { class: 'faint imp-status' });
  let busy = false;
  let unlisten = null;
  const run = async (close) => {
    if (busy) return;
    busy = true;
    status.className = 'imp-status';
    status.textContent = 'Choose a file…';
    unlisten = await listen('import:progress', ({ done, total }) => {
      prog.hidden = false;
      bar.style.width = `${total ? Math.round((done / total) * 100) : 0}%`;
      status.textContent = `Importing ${done.toLocaleString()} / ${total.toLocaleString()}…`;
    });
    try {
      const r = await invoke('history_import', { analyze: analyze.checked });
      if (!r) { status.className = 'faint imp-status'; status.textContent = 'No file chosen.'; return; }
      close();
      toast(`Imported ${r.imported.toLocaleString()} request${r.imported === 1 ? '' : 's'} from ${r.format}${r.skipped ? ` (${r.skipped} skipped)` : ''}${r.analyzed ? ` · ${r.analyzed.toLocaleString()} analysed` : ''}`, 'ok', 6000);
    } catch (e) {
      status.className = 'imp-status err';
      status.textContent = String(e);
    } finally {
      busy = false;
      if (unlisten) unlisten();
    }
  };
  modal({
    title: 'Import traffic',
    width: 520,
    body: h('div', { class: 'imp-body' },
      h('div', {}, 'Load an existing engagement into History:'),
      h('ul', { class: 'imp-list' },
        h('li', {}, h('b', {}, 'Burp Suite XML'), ': Proxy history or Target, select items, right-click → Save items (base64 on or off).'),
        h('li', {}, h('b', {}, 'HAR'), ': browser DevTools "Save all as HAR", ZAP, Charles, Fiddler.')),
      h('label', { class: 'row', style: { gap: '8px', alignItems: 'center' } }, analyze, h('span', {}, 'Run passive checks and JS recon on the imported traffic (respects the in-scope setting)')),
      prog, status),
    actions: [
      { label: 'Cancel', action: (c) => c() },
      { label: 'Choose file…', cls: 'primary', action: run },
    ],
  });
}
import { state, on, emit, rowById } from '../store.js';
import { inScope } from '../scopematch.js';
import { entryShortcuts, getEntry, annotateMany, deleteEntries, sendManyToRepeater, togglePins } from '../actions.js';
import { entryMenu, rowsMenu, entriesItems, editComments, highlightItems, viewerMenu } from '../menus.js';
import { pinnedIds, isPinned, togglePin, setPinned, movePin, clearPins, restorePins } from '../pins.js';
import { pget, pset } from '../pstore.js';
import { noteView, registerKind, registerSource, reqBadge } from '../recent.js';

const STATIC_EXT = new Set(['png', 'jpg', 'jpeg', 'gif', 'svg', 'ico', 'webp', 'avif', 'bmp', 'css', 'woff', 'woff2', 'ttf', 'otf', 'eot', 'mp4', 'webm', 'mp3', 'map']);

export function statusHtml(r) {
  if (r.state === 'intercepted') return '<span class="st-held">held</span>';
  if (r.state === 'pending') return '<span class="st-pending">…</span>';
  if (r.state === 'dropped') return '<span class="st-pending">dropped</span>';
  if (r.state === 'error') return '<span class="st-5" title="' + esc(r.error || '') + '">ERR</span>';
  return `<span class="${statusClass(r.status)}">${r.status ?? ''}</span>`;
}

export function historyColumns() {
  return [
    { key: 'id', label: 'ID', width: 64, cls: 'num' },
    { key: 'method', label: 'Method', width: 80, cls: (r) => 'm-' + r.method.toLowerCase() },
    { key: 'host', label: 'Host', width: 240, html: (r) => `<span class="faint">${r.tls ? 'https://' : 'http://'}</span>${esc(hostLabel(r))}`, sortGet: (r) => r.host },
    { key: 'path', label: 'Path', width: 330, html: (r) => esc(r.path) + (r.edited ? '<span class="edited-mark" title="Edited in Intercept">✎</span>' : '') },
    { key: 'query', label: 'Query', width: 220 },
    // live Assistant commentary (Assistant page → Live notes): hidden until the first note exists
    { key: 'ai_note', label: 'AI note', width: 280, hidden: true, cls: 'c-ainote', get: (r) => r.ai_note || '', title: (r) => r.ai_note || '' },
    { key: 'status', label: 'Status', width: 66, html: statusHtml, cls: 'c-status' },
    { key: 'length', label: 'Length', width: 84, align: 'right', get: (r) => r.length ?? '' },
    { key: 'mime', label: 'MIME', width: 76 },
    { key: 'duration_ms', label: 'Time', width: 76, align: 'right', get: (r) => (r.duration_ms != null ? r.duration_ms + ' ms' : '') },
    { key: 'time_ms', label: 'When', width: 112, get: (r) => new Date(r.time_ms).toLocaleTimeString() },
    { key: 'comment', label: 'Comment', width: 200, cls: 'c-comment' },
  ];
}

/** Shows the "AI note" column the first time a note exists, unless the user chose to hide it. */
let aiNoteChecked = false;
function revealAiNotes() {
  if (aiNoteChecked || !table) return;
  const col = table.columns.find((c) => c.key === 'ai_note');
  if (!col || !col.hidden) { aiNoteChecked = true; return; }
  let userChoice = false;
  try { userChoice = 'ai_note' in JSON.parse(localStorage.getItem('belchy.colvis.history') || '{}'); } catch { /* ignore */ }
  if (userChoice) { aiNoteChecked = true; return; }
  if (!state.rows.some((r) => r.ai_note)) return;
  aiNoteChecked = true;
  col.hidden = false;
  table.buildHead();
}

/** The star column of the History table (click to pin / unpin). */
function pinColumn() {
  return {
    key: 'pin', label: '★', width: 30, cls: 'c-pin',
    html: (r) => `<span class="pin-btn${isPinned(r.id) ? ' on' : ''}" title="${isPinned(r.id) ? 'Unpin' : 'Pin to the top of History'} (Ctrl+B)">${icon('star')}</span>`,
    sortGet: (r) => (isPinned(r.id) ? 0 : 1),
  };
}

export function rowClass(r) {
  let c = r.highlight ? 'hl-' + r.highlight : '';
  if (r.state === 'intercepted') c += ' held';
  else if (r.state === 'dropped') c += ' muted';
  else if (r.state === 'error') c += ' err';
  return c;
}

/**
 * Message panes for a history entry, with right-click menus. Returns
 * { reqPane, respPane, load(id) } where load ignores stale responses.
 */
export function entryPanes(prefix) {
  let entry = null;
  const target = () => (entry ? entry.target : null);
  const reqPane = createMessagePane({
    title: 'Request',
    empty: 'Select a request',
    waiting: 'No request yet',
    storeKey: prefix + '-req',
    menu: (e) => viewerMenu(e, { pane: reqPane, kind: 'request', target }),
  });
  const respPane = createMessagePane({
    title: 'Response',
    empty: 'No response',
    storeKey: prefix + '-resp',
    renderable: true,
    menu: (e) => viewerMenu(e, { pane: respPane, kind: 'response', target, entryId: () => (entry ? entry.summary.id : null) }),
  });
  const load = entryLoader(reqPane, respPane, (e) => (entry = e));
  return { reqPane, respPane, load };
}

/** Loads an entry into request/response panes, ignoring stale responses. */
export function entryLoader(reqPane, respPane, onLoaded = () => {}) {
  let token = 0;
  let lastId = null;
  return async function load(id) {
    const my = ++token;
    const animate = id !== lastId; // fade only when switching items, not on live refresh
    lastId = id;
    if (id == null) {
      onLoaded(null);
      reqPane.setEmpty('Select a request');
      respPane.setEmpty('No response');
      return;
    }
    const e = await getEntry(id);
    if (my !== token) return;
    onLoaded(e);
    if (!e) {
      reqPane.setEmpty('Entry no longer available');
      respPane.setEmpty('No response');
      return;
    }
    reqPane.setMessage(e.request, { title: e.url, meta: fmtBytes(e.request.size), animate });
    if (e.response) {
      const s = e.summary;
      respPane.setMessage(e.response, {
        animate,
        url: e.url,
        title: 'Response',
        meta: `${s.status} · ${fmtBytes(e.response.size)}${s.duration_ms != null ? ' · ' + s.duration_ms + ' ms' : ''}`,
        reflectFrom: e.request ? e.request.raw : null,
      });
    } else if (e.error) respPane.setEmpty(e.error, true);
    else if (e.summary.state === 'intercepted') respPane.setEmpty('Held in Intercept…');
    else if (e.summary.state === 'dropped') respPane.setEmpty('Dropped');
    else respPane.setEmpty('Waiting for response…');
  };
}

let table;
let visible = false;
let dirty = true;
let refresh;
let selectedRefresh;
let views = null;      // saved views (all projects): [{ name, q, status: [2..5], scope, hideStatic }]
let viewApi = null;    // { apply(i), saveAs() } for keys and the palette

// Starting views: an engagement usually wants these slices; edit or delete them freely.
const DEFAULT_VIEWS = [
  { name: 'Errors', q: 'status:5xx,err' },
  { name: 'Auth flow', q: 'path:/login|logout|sign.?(in|out|up)|auth|token|session|oauth|sso|password|reset|forgot|verify|register|2fa|mfa|otp/ -static' },
  { name: 'Uploads', q: 'has:upload' },
  { name: 'API', q: 'mime:json -static' },
  { name: 'Slow', q: 'time:>1s' },
];

export function init(root) {
  // rule: a filter from a Ctrl+K AI plan ({ label, match(row) }), shown as a removable chip
  // the filter in use belongs to the project (a new project starts on All); saved views are global
  const fsaved = pget('history.filter', null) || {};
  const saveFilter = (patch) => { Object.assign(fsaved, patch); pset('history.filter', { q: fsaved.q || '', view: fsaved.view || null }); };
  const f = { query: typeof fsaved.q === 'string' ? fsaved.q : '', compiled: compile(''), scope: store('h.scope', false), hideStatic: store('h.static', false), status: new Set(store('h.status', [])), rule: null };

  const search = h('input', { class: 'input search-wide hf-input', placeholder: 'Filter — text, or status:5xx host:api method:POST param:id after:10:00 -static   (? for help)', spellcheck: 'false', autocomplete: 'off' });
  search.value = f.query;
  const count = h('span', { class: 'count' });
  const chip = (label, on, onClick) => {
    const b = h('button', { class: 'chip-toggle' + (on ? ' on' : ''), onclick: () => b.classList.toggle('on', onClick()) }, label);
    return b;
  };
  const scopeChip = chip('In scope', f.scope, () => { f.scope = !f.scope; save('h.scope', f.scope); refresh(); return f.scope; });
  const staticChip = chip('Hide static', f.hideStatic, () => { f.hideStatic = !f.hideStatic; save('h.static', f.hideStatic); refresh(); return f.hideStatic; });
  const statusChips = [2, 3, 4, 5].map((c) =>
    chip(`${c}xx`, f.status.has(c), () => {
      f.status.has(c) ? f.status.delete(c) : f.status.add(c);
      save('h.status', [...f.status]);
      refresh();
      return f.status.has(c);
    }),
  );
  const clearBtn = h('button', {
    class: 'btn ghost',
    title: 'Clear history',
    onclick: async () => {
      if (await confirmDialog('Clear HTTP history?', 'All captured requests and responses move to the trash — restore them with Ctrl+Z or from Trash.', { ok: 'Clear', danger: true })) invoke('history_clear');
    },
  }, iconEl('trash'), 'Clear');
  const ruleText = h('span', { class: 'rule-chip-text' });
  const ruleChip = h('span', { class: 'rule-chip', hidden: true, title: 'Filter from an AI plan (Ctrl+K) — click × to remove' },
    h('span', { class: 'rule-chip-ic', html: icon('spark') }), ruleText,
    h('button', { class: 'rule-chip-x', title: 'Remove this filter', onclick: () => setRule(null) }, '×'));
  const setRule = (rule, { quiet = false } = {}) => {
    f.rule = rule;
    ruleChip.hidden = !rule;
    ruleText.textContent = rule ? rule.label : '';
    ruleChip.title = rule ? `AI plan filter: ${rule.label} — click × to remove` : '';
    if (!quiet) refresh();
  };
  // ---- the filter language: compile on input, report bad terms, autocomplete, cheat sheet
  const setQuery = (q, { quiet = false } = {}) => {
    if (search.value !== q) search.value = q;
    f.query = q;
    f.compiled = compile(q);
    const errs = f.compiled.errors;
    search.classList.toggle('err', errs.length > 0);
    search.title = errs.length ? `Ignored:\n${errs.join('\n')}` : 'History filter — click ? for the syntax';
    saveFilter({ q });
    if (!quiet) refresh();
  };
  search.addEventListener('input', () => { setQuery(search.value); showSuggest(); });

  let facts = null;
  let factsAt = -1;
  const getFacts = () => {
    if (facts && factsAt === state.rows.length) return facts;
    const tally = (fn) => { const m = new Map(); for (const r of state.rows) for (const v of [].concat(fn(r) || [])) if (v) m.set(v, (m.get(v) || 0) + 1); return [...m.entries()].sort((a, b) => b[1] - a[1]).map((x) => x[0]); };
    facts = {
      hosts: tally((r) => r.host).slice(0, 40),
      methods: tally((r) => r.method),
      statuses: tally((r) => (r.status ? String(r.status) : null)).slice(0, 12),
      params: tally((r) => [...(r.query ? r.query.split('&').map((p) => p.split('=')[0]) : []), ...(r.body_params || [])]).slice(0, 80),
      mimes: tally((r) => r.mime).slice(0, 20),
      exts: tally((r) => r.ext).slice(0, 20),
      colors: tally((r) => r.highlight),
    };
    factsAt = state.rows.length;
    return facts;
  };
  const ac = h('div', { class: 'hf-ac', hidden: true });
  let sugg = [];
  let sel = -1;
  const closeSuggest = () => { ac.hidden = true; sugg = []; sel = -1; };
  const accept = (sg) => {
    const q = search.value;
    let after = q.slice(sg.end);
    let ins = sg.insert;
    if (ins.endsWith(' ') && /^\s/.test(after)) ins = ins.slice(0, -1);
    const v = q.slice(0, sg.start) + ins + after;
    search.value = v;
    const caret = sg.start + ins.length;
    search.setSelectionRange(caret, caret);
    setQuery(v);
    if (sg.keepOpen) showSuggest(); else closeSuggest();
  };
  function showSuggest() {
    sugg = suggest(search.value, search.selectionStart ?? search.value.length, getFacts());
    sel = -1;
    if (!sugg.length || document.activeElement !== search) return closeSuggest();
    ac.replaceChildren(...sugg.map((sg, i) => {
      const it = h('div', { class: 'hf-ac-item', 'data-i': i }, h('span', { class: 'hf-ac-l mono' }, sg.label), sg.hint ? h('span', { class: 'hf-ac-h' }, sg.hint) : null);
      it.addEventListener('mousedown', (e) => { e.preventDefault(); accept(sg); });
      return it;
    }));
    ac.hidden = false;
  }
  const markSel = () => ac.querySelectorAll('.hf-ac-item').forEach((x, i) => x.classList.toggle('on', i === sel));
  search.addEventListener('keydown', (e) => {
    if (ac.hidden) {
      if (e.key === 'Escape' && search.value) { e.stopPropagation(); setQuery(''); }
      return;
    }
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      sel = (sel + (e.key === 'ArrowDown' ? 1 : -1) + sugg.length) % sugg.length;
      markSel();
    } else if (e.key === 'Tab' || (e.key === 'Enter' && sel >= 0)) {
      e.preventDefault();
      accept(sugg[Math.max(0, sel)]);
    } else if (e.key === 'Escape') {
      e.stopPropagation();
      closeSuggest();
    }
  });
  search.addEventListener('click', showSuggest);
  search.addEventListener('blur', () => setTimeout(closeSuggest, 120));

  const helpBtn = h('button', { class: 'hf-help-btn', title: 'Filter syntax', onclick: () => openSyntax(helpBtn) }, '?');
  const openSyntax = (anchor) => {
    const r = anchor.getBoundingClientRect();
    const box = h('div', { class: 'hf-help' },
      h('div', { class: 'hf-help-top' }, h('b', {}, 'History filter'), h('span', { class: 'faint' }, 'Terms are ANDed · -term negates · a,b = either · "quotes" keep spaces · /regex/ · text without a key searches the URL, status, type and comment')),
      h('div', { class: 'hf-help-grid' }, ...KEYS.map(([k, desc, ex]) => [
        h('span', { class: 'hf-help-k mono' }, k + ':'),
        h('span', { class: 'hf-help-d' }, desc),
        h('span', { class: 'hf-help-ex' }, ...ex.split(/\s{2,}/).map((x) => h('button', { class: 'hf-ex mono', title: 'Add to the filter', onclick: () => { setQuery((search.value.trim() + ' ' + x).trim()); search.focus(); } }, x))),
      ]).flat()),
      h('div', { class: 'hf-help-foot faint' }, 'Tab completes keys and the hosts, methods and parameters in this history · Esc clears · Ctrl+1…9 switch saved views, Ctrl+0 shows everything'));
    const wrap = h('div', { class: 'hf-help-overlay' }, box);
    wrap.addEventListener('mousedown', (e) => { if (e.target === wrap) wrap.remove(); });
    const onKey = (e) => { if (e.key === 'Escape') { e.stopPropagation(); wrap.remove(); removeEventListener('keydown', onKey, true); } };
    addEventListener('keydown', onKey, true);
    box.style.left = Math.max(8, Math.min(r.left - 420, innerWidth - 760)) + 'px';
    box.style.top = r.bottom + 6 + 'px';
    document.body.append(wrap);
  };
  const searchWrap = h('div', { class: 'hf-wrap' }, search, helpBtn, ac);

  // ---- saved views: named filters (query + status chips + scope + static), shared by all projects
  views = store('h.views', null) || DEFAULT_VIEWS.map((v) => ({ ...v }));
  const viewBar = h('div', { class: 'hv-bar' });
  const stateNow = () => ({ q: search.value.trim(), status: [...f.status].sort(), scope: !!f.scope, hideStatic: !!f.hideStatic });
  const norm = (v) => ({ q: (v.q || '').trim(), status: (v.status || []).slice().sort(), scope: !!v.scope, hideStatic: !!v.hideStatic });
  const same = (a, b) => JSON.stringify(norm(a)) === JSON.stringify(norm(b));
  let activeName = fsaved.view || null;
  let counts = new Map();
  const saveViews = () => { save('h.views', views); recount(); };
  const setChips = () => {
    scopeChip.classList.toggle('on', f.scope);
    staticChip.classList.toggle('on', f.hideStatic);
    statusChips.forEach((b, i) => b.classList.toggle('on', f.status.has(i + 2)));
    save('h.scope', f.scope);
    save('h.static', f.hideStatic);
    save('h.status', [...f.status]);
  };
  const applyView = (v) => {
    setRule(null, { quiet: true }); // one refresh, below — not one with the old query first
    if (v) {
      f.status = new Set(v.status || []);
      f.scope = !!v.scope;
      f.hideStatic = !!v.hideStatic;
    } else f.status = new Set();
    setChips();
    activeName = v ? v.name : null;
    saveFilter({ view: activeName });
    setQuery(v ? v.q || '' : '');
  };
  const saveAs = async () => {
    const r = await formDialog('Save filter as a view', [{ key: 'name', label: 'Name', value: '', placeholder: 'e.g. auth flow' }], { ok: 'Save view' });
    const name = r && r.name && r.name.trim();
    if (!name) return;
    const v = { name, ...stateNow() };
    const i = views.findIndex((x) => x.name.toLowerCase() === name.toLowerCase());
    if (i >= 0) views[i] = v; else views.push(v);
    activeName = name;
    saveFilter({ view: name });
    saveViews();
    renderViews();
    toast(`Saved view “${name}” — Ctrl+${Math.min(9, views.indexOf(v) + 1)} switches to it`, 'ok', 2500);
  };
  const viewMenu = (v, e) => {
    const i = views.indexOf(v);
    contextMenu(e.clientX, e.clientY, [
      { header: v.q || '(no query)' },
      { label: 'Update with the current filter', disabled: same(v, stateNow()), action: () => { Object.assign(v, stateNow()); activeName = v.name; saveViews(); renderViews(); } },
      { label: 'Rename…', action: async () => { const r = await formDialog('Rename view', [{ key: 'name', label: 'Name', value: v.name }], { ok: 'Rename' }); if (r && r.name && r.name.trim()) { if (activeName === v.name) activeName = r.name.trim(); v.name = r.name.trim(); saveViews(); renderViews(); } } },
      { label: 'Move left', disabled: i === 0, action: () => { views.splice(i, 1); views.splice(i - 1, 0, v); saveViews(); renderViews(); } },
      { label: 'Move right', disabled: i === views.length - 1, action: () => { views.splice(i, 1); views.splice(i + 1, 0, v); saveViews(); renderViews(); } },
      { sep: true },
      { label: 'Delete view', danger: true, action: () => { const old = views.slice(); views.splice(i, 1); saveViews(); renderViews(); toast(`Deleted view “${v.name}”`, 'info', 6000, { label: 'Undo', onClick: () => { views = old; saveViews(); renderViews(); } }); } },
      { label: 'Restore the starting views', action: () => { const have = new Set(views.map((x) => x.name.toLowerCase())); views.push(...DEFAULT_VIEWS.filter((d) => !have.has(d.name.toLowerCase())).map((d) => ({ ...d }))); saveViews(); renderViews(); } },
    ]);
  };
  function renderViews() {
    const now = stateNow();
    // the view the current filter equals is the active one; otherwise the last one chosen, marked as edited
    const match = views.find((v) => same(v, now));
    const isAll = !now.q && !now.status.length && !f.rule;
    const current = match ? match.name : activeName;
    const edited = !match && !isAll && current && views.some((v) => v.name === current);
    const chipFor = (label, on, n, onClick, title, extra = null) => {
      const b = h('button', { class: 'hv-chip' + (on ? ' on' : '') + (edited && on ? ' edited' : ''), title, onclick: onClick },
        h('span', {}, label), n != null ? h('span', { class: 'hv-n' }, n > 9999 ? '9999+' : String(n)) : null);
      if (extra) b.addEventListener('contextmenu', (e) => { e.preventDefault(); extra(e); });
      return b;
    };
    const items = [chipFor('All', isAll, state.rows.length, () => applyView(null), 'Everything (Ctrl+0) — keeps In scope / Hide static')];
    views.forEach((v, i) => {
      items.push(chipFor(v.name, current === v.name && !isAll, counts.get(v.name), () => applyView(v), `${v.q || '(no query)'}${v.status && v.status.length ? `  + status chips ${v.status.map((s) => s + 'xx').join(',')}` : ''}${v.scope ? '  + in scope' : ''}${v.hideStatic ? '  + hide static' : ''}${i < 9 ? `\nCtrl+${i + 1}` : ''} · right-click to edit`, (e) => viewMenu(v, e)));
    });
    const cur = views.find((v) => v.name === current);
    if (edited && cur) items.push(h('button', { class: 'btn ghost sm hv-upd', title: `Save the current filter into “${cur.name}”`, onclick: () => { Object.assign(cur, stateNow()); saveViews(); renderViews(); } }, `Update “${cur.name}”`));
    items.push(h('button', { class: 'btn ghost sm hv-save', title: 'Save the current filter as a named view', onclick: saveAs, disabled: isAll }, iconEl('plus'), 'Save view'));
    viewBar.replaceChildren(h('span', { class: 'hv-label' }, 'Views'), ...items);
  }
  // match counts per view (cheap terms only; a view with req:/resp: terms shows no count)
  const recount = throttle(() => {
    if (!visible) return;
    const ctx = filterCtx();
    counts = new Map();
    for (const v of views) {
      const c = compile(v.q || '');
      if (c.body.length) continue;
      const st = new Set(v.status || []);
      let n = 0;
      for (const r of state.rows) {
        if (v.scope && !inScope(state.settings.scope, r.host)) continue;
        if (v.hideStatic && STATIC_EXT.has(r.ext)) continue;
        if (st.size && !st.has(r.status ? Math.floor(r.status / 100) : 0)) continue;
        if (c.test(r, ctx)) n++;
      }
      counts.set(v.name, n);
    }
    renderViews();
  }, 1000);
  // ---- several rows selected: their actions take the place of the views, so no row moves
  const selCount = h('b', {});
  const menuAt = (el, items) => { const r = el.getBoundingClientRect(); contextMenu(r.left, r.bottom + 4, items); };
  const selBtn = (label, ic, title, run) => h('button', { class: 'btn ghost sm', title, onclick: (e) => run(table.selectedIds(), e.currentTarget) }, iconEl(ic), label);
  const selBar = h('div', { class: 'hv-sel', hidden: true, role: 'toolbar', 'aria-label': 'Selected requests' },
    h('span', { class: 'hv-sel-n' }, selCount, ' selected'),
    selBtn('Repeater', 'repeater', 'One Repeater tab for each (Ctrl+R)', (ids) => sendManyToRepeater(ids)),
    selBtn('Highlight', 'edit', 'Give them all a colour', (ids, el) => menuAt(el, highlightItems(null, (name) => annotateMany(ids, 'highlight', name)))),
    selBtn('Comment…', 'file', 'One comment for all of them', (ids) => editComments(ids)),
    selBtn('Pin', 'star', 'Pin them to the top of History, or unpin them (Ctrl+B)', (ids) => togglePins(ids)),
    selBtn('Delete', 'trash', 'Move them to the trash (Del)', (ids) => deleteEntries(ids)),
    selBtn('More', 'more', 'Everything else you can do with them', (ids, el) => menuAt(el, entriesItems(ids))),
    h('span', { class: 'spacer' }),
    h('button', { class: 'btn ghost sm', title: 'Back to one row (Esc)', onclick: () => { table.select(table.selectedId); table.el.focus({ preventScroll: true }); } }, iconEl('x'), 'Clear selection'));
  const showSelection = (n) => {
    selBar.hidden = !(n > 1);
    viewBar.classList.toggle('covered', n > 1);
    if (n > 1) selCount.textContent = n.toLocaleString();
  };
  viewApi = { apply: (i) => applyView(i < 0 ? null : views[i] || null), saveAs, list: () => views };

  const { reqPane, respPane, load } = entryPanes('h');
  let inspBtn;
  const insp = createInspector({
    storeKey: 'history',
    onToggle: () => inspBtn && inspBtn.sync(),
    parts: [
      { key: 'req', label: 'Request', getText: () => { const c = reqPane.current(); return c ? toEditorText(c.pretty) : ''; }, editor: reqPane.editor, editable: false },
      { key: 'resp', label: 'Response', getText: () => { const c = respPane.current(); return c ? toEditorText(c.pretty) : ''; }, editor: respPane.editor, editable: false },
    ],
  });
  inspBtn = inspectorToggle(insp);

  const importBtn = h('button', { class: 'btn ghost', title: 'Import a Burp Suite XML export or a HAR file', onclick: importDialog }, iconEl('upload'), 'Import');
  const trashBtn = h('button', { class: 'btn ghost', title: 'Deleted requests and cleared histories — restore them (Ctrl+Z restores the latest)', onclick: openTrash }, iconEl('repeat'), 'Trash');
  const toolbar = h('div', { class: 'toolbar' }, searchWrap, ruleChip, scopeChip, staticChip, h('div', { class: 'sep' }), statusChips, count, h('div', { class: 'spacer' }), importBtn, inspBtn, trashBtn, clearBtn);

  table = new VTable({
    columns: [pinColumn(), ...historyColumns()],
    sort: { key: 'id', dir: -1 },
    storeKey: 'history',
    empty: () => (state.rows.length ? es.noMatch() : es.idle('No requests yet', 'Press Browser at the top, or point your own browser at the proxy. Every request is listed here.', 'history')),
    onSelect: (r) => { load(r.id); markPinned(); noteView('history', recentReq(r)); },
    onContext: (r, e) => rowsMenu(table.selectedIds(), e),
    rowClass,
    multi: true,
    onMulti: (n) => showSelection(n),
  });
  table.link(reqPane, respPane);
  table.rowsEl.addEventListener('click', (e) => {
    const b = e.target.closest('.pin-btn');
    const row = b && e.target.closest('.vt-row');
    if (row) togglePin(table.view[+row.dataset.i].id);
  });

  // ---- pinned requests: a strip above the table that ignores the filters
  let pinOpen = store('h.pins.open', true);
  let dragPin = null;
  const pinRows = h('div', { class: 'pin-rows' });
  const pinCount = h('span', { class: 'pin-count' });
  const pinMissing = h('span', { class: 'pin-missing' });
  const pinCaret = h('span', { class: 'pin-caret', html: icon('chevronDown') });
  const unpinAll = h('button', {
    class: 'btn ghost sm', title: 'Unpin every request',
    onclick: (e) => {
      e.stopPropagation();
      const old = clearPins();
      toast(`Unpinned ${old.length} request${old.length === 1 ? '' : 's'}`, 'info', 6000, { label: 'Undo', onClick: () => restorePins(old) });
    },
  }, 'Unpin all');
  const pinHead = h('div', { class: 'pin-head', title: 'Pinned requests stay here whatever the filters — click to fold' },
    pinCaret, h('span', { class: 'pin-ic', html: icon('star') }), h('span', { class: 'pin-title' }, 'Pinned'), pinCount, pinMissing, h('span', { class: 'spacer' }), unpinAll);
  pinHead.addEventListener('click', () => {
    pinOpen = !pinOpen;
    save('h.pins.open', pinOpen);
    renderPins();
  });
  const pinStrip = h('div', { class: 'pin-strip', hidden: true }, pinHead, pinRows);

  const selectPinned = (id) => {
    table.select(id);
    load(id);
    const i = table.view.findIndex((x) => x.id === id);
    if (i >= 0) table.scrollTo(i);
    markPinned();
  };
  function markPinned() {
    pinRows.querySelectorAll('.pin-row').forEach((x) => x.classList.toggle('sel', +x.dataset.id === table.selectedId));
  }
  function pinRow(r) {
    const star = h('span', { class: 'pin-btn on', title: 'Unpin', html: icon('star') });
    star.addEventListener('click', (e) => { e.stopPropagation(); togglePin(r.id); });
    const el = h('div', { class: `pin-row ${rowClass(r)}`, 'data-id': r.id, draggable: 'true', title: 'Click to open · right-click for actions · drag to reorder' },
      star,
      h('span', { class: 'pin-id' }, String(r.id)),
      h('span', { class: 'pin-m m-' + r.method.toLowerCase() }, r.method),
      h('span', { class: 'pin-url', html: `<span class="faint">${r.tls ? 'https://' : 'http://'}</span>${esc(hostLabel(r))}${esc(r.path)}${r.query ? `<span class="faint">?${esc(r.query)}</span>` : ''}` }),
      h('span', { class: 'pin-st', html: statusHtml(r) }),
      h('span', { class: 'pin-len' }, r.length != null ? fmtBytes(r.length) : ''),
      h('span', { class: 'pin-note', title: r.comment || '' }, r.comment || ''));
    el.addEventListener('click', () => selectPinned(r.id));
    el.addEventListener('contextmenu', (e) => { e.preventDefault(); selectPinned(r.id); entryMenu(r.id, e); });
    el.addEventListener('dragstart', (e) => { dragPin = r.id; el.classList.add('dragging'); e.dataTransfer.effectAllowed = 'move'; });
    el.addEventListener('dragend', () => { dragPin = null; el.classList.remove('dragging'); });
    el.addEventListener('dragover', (e) => { if (dragPin != null) e.preventDefault(); });
    el.addEventListener('drop', (e) => { e.preventDefault(); if (dragPin != null) movePin(dragPin, r.id); });
    return el;
  }
  function renderPins() {
    const ids = pinnedIds();
    const rows = ids.map(rowById).filter(Boolean);
    const missing = ids.filter((id) => !rowById(id));
    pinStrip.hidden = !ids.length;
    pinStrip.classList.toggle('folded', !pinOpen);
    pinCount.textContent = String(rows.length);
    pinMissing.replaceChildren();
    if (missing.length) {
      pinMissing.append(`${missing.length} no longer in the history `,
        h('button', { class: 'linkish', title: 'Unpin the requests that were deleted or cleared (Trash can restore them)', onclick: (e) => { e.stopPropagation(); setPinned(missing, false); } }, 'forget'));
    }
    pinRows.replaceChildren(...(pinOpen ? rows.map(pinRow) : []));
    markPinned();
  }
  const renderPinsSoon = throttle(renderPins, 250);

  const passes = (r) => {
    if (f.rule && !f.rule.match(r)) return false;
    if (f.scope && !inScope(state.settings.scope, r.host)) return false;
    if (f.hideStatic && STATIC_EXT.has(r.ext)) return false;
    if (f.status.size && !f.status.has(r.status ? Math.floor(r.status / 100) : 0)) return false;
    return f.compiled.test(r, fctx);
  };
  function filterCtx() {
    return { now: Date.now(), hostLabel, inScope: (host) => inScope(state.settings.scope, host), isPinned };
  }
  let fctx = filterCtx();

  // req: / resp: / body: terms search the stored bodies in the backend; answers for finished
  // requests are cached per term, so live traffic only searches the new rows
  const grepCache = new Map();
  let grepSeq = 0;
  const grepTerm = async (b, rows) => {
    const key = `${b.part}|${b.regex}|${b.needle}`;
    if (!grepCache.has(key)) {
      grepCache.set(key, new Map());
      while (grepCache.size > 8) grepCache.delete(grepCache.keys().next().value);
    }
    const cache = grepCache.get(key);
    const need = rows.filter((r) => !cache.has(r.id)).map((r) => r.id);
    const fresh = new Map();
    if (need.length) {
      const hits = new Set(await invoke('history_grep', { ids: need, needle: b.needle, regex: b.regex, part: b.part }));
      for (const id of need) {
        const r = rowById(id);
        const done = r && r.state !== 'pending' && r.state !== 'intercepted';
        (done ? cache : fresh).set(id, hits.has(id));
      }
    }
    return rows.filter((r) => (cache.has(r.id) ? cache.get(r.id) : fresh.get(r.id)) !== b.neg);
  };

  refresh = throttle(async () => {
    if (!visible) {
      dirty = true;
      return;
    }
    dirty = false;
    fctx = filterCtx();
    let rows = state.rows.filter(passes);
    const errs = f.compiled.errors.length ? ` · ${f.compiled.errors.length} term${f.compiled.errors.length === 1 ? '' : 's'} ignored` : '';
    count.classList.toggle('err', !!errs);
    count.title = f.compiled.errors.join('\n');
    if (f.compiled.body.length) {
      const my = ++grepSeq;
      count.textContent = `searching ${rows.length.toLocaleString()} bodies…`;
      try {
        for (const b of f.compiled.body) rows = await grepTerm(b, rows);
      } catch (e) {
        count.textContent = String(e);
        return;
      }
      if (my !== grepSeq) return;
    }
    revealAiNotes();
    table.setData(rows);
    count.textContent = `${rows.length.toLocaleString()} of ${state.rows.length.toLocaleString()} items${errs}`;
    renderViews();
    recount();
  }, 200);

  selectedRefresh = throttle(() => table.selectedId != null && load(table.selectedId), 250);

  const card = h('div', { class: 'card' }, pinStrip, table.el);
  renderPins();
  on('pins', () => { renderPins(); table.schedule(); });
  const bottom = split([reqPane.el, respPane.el], { dir: 'h', key: 'history-h' });
  root.append(toolbar, h('div', { class: 'hv-wrap' }, viewBar, selBar), split([card, withInspector(bottom, insp)], { dir: 'v', key: 'history-v', initial: 0.45 }));
  setQuery(f.query, { quiet: true });
  renderViews();

  on('history', (ids) => {
    refresh();
    // [] = the whole history was (re)loaded; a pin shown as missing may have come back (Undo, Trash)
    if (!ids.length || ids.some(isPinned) || pinMissing.childNodes.length) renderPinsSoon();
    if (table.selectedId != null && ids.includes(table.selectedId)) selectedRefresh();
  });
  on('history-cleared', () => {
    table.select(null);
    load(null);
    refresh();
    renderPins();
  });
  on('history-deleted', (ids) => {
    if (ids.includes(table.selectedId)) load(null);
    table.forget(ids);
    refresh();
    renderPins();
  });
  on('settings', () => f.scope && refresh());
  // other pages (Dashboard…) open History pre-filtered: { q, status: [2..5] | null, select: id }
  // …or with a Ctrl+K AI plan's rule: { rule: { label, match } } — the other filters are cleared so they can't hide matches
  on('history:filter', ({ q = '', status = null, select = null, rule = null } = {}) => {
    if (rule) {
      f.scope = false;
      f.hideStatic = false;
      status = [];
      scopeChip.classList.remove('on');
      staticChip.classList.remove('on');
      save('h.scope', false);
      save('h.static', false);
    }
    setRule(rule);
    setQuery(q, { quiet: true });
    if (status) {
      f.status = new Set(status);
      statusChips.forEach((b, i) => b.classList.toggle('on', f.status.has(i + 2)));
      save('h.status', [...f.status]);
    }
    refresh();
    if (select != null) setTimeout(() => table.select(select, true), 260);
  });
  // Ctrl+E recently viewed: requests open here, wherever you looked at them
  registerSource('history', () => { const r = table.selected(); return r ? recentReq(r) : null; });
  registerKind('req', {
    view: 'history',
    resolve: (it) => { const r = rowById(it.x.id); return r ? recentReq(r).s : { gone: 'deleted' }; },
    open: (it) => emit('history:reveal', it.x.id),
  });
  // the Ctrl+K palette jumps to one request: drop only the filters that would hide it
  on('history:reveal', (id) => {
    const r = rowById(id);
    if (!r) return toast('That request is no longer in the history', 'info');
    if (!passes(r) || f.compiled.body.length) {
      setQuery('', { quiet: true });
      f.scope = false;
      f.hideStatic = false;
      f.status = new Set();
      setRule(null);
      scopeChip.classList.remove('on');
      staticChip.classList.remove('on');
      statusChips.forEach((b) => b.classList.remove('on'));
      save('h.scope', false);
      save('h.static', false);
      save('h.status', []);
      toast('Filters cleared to show that request', 'info', 2200);
    }
    refresh();
    setTimeout(() => {
      table.select(id, true);
      const i = table.view.findIndex((x) => x.id === id);
      if (i >= 0) table.scrollTo(i);
    }, 260);
  });
}

export function show() {
  visible = true;
  if (dirty) refresh();
  table.schedule();
}

/** Ctrl+E recently viewed: a history request (also used by the Sitemap). */
export function recentReq(r) {
  return { key: 'req:' + r.id, k: 'req', s: { label: `${r.method} ${r.path}${r.query ? '?' + r.query : ''}`, sub: `${r.tls ? 'https' : 'http'}://${hostLabel(r)}`, mono: true, badge: reqBadge(r.status) }, x: { id: r.id } };
}

export function hide() {
  visible = false;
}

/** Ctrl+K palette: the selected history entry. */
export function paletteContext() {
  if (!table || table.selectedId == null) return null;
  const ids = table.selectedIds();
  return ids.length > 1 ? { label: `${ids.length.toLocaleString()} selected requests`, where: 'History', items: () => entriesItems(ids) } : { entryId: table.selectedId };
}

export function onKey(e) {
  // Ctrl+1…9: saved views, Ctrl+0: everything (Alt+digits switch pages)
  if ((e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey && /^Digit[0-9]$/.test(e.code) && viewApi) {
    e.preventDefault();
    const n = +e.code.slice(5);
    viewApi.apply(n === 0 ? -1 : n - 1);
    return;
  }
  entryShortcuts(e, table.selectedIds());
}

/** Ctrl+K: the saved views, and saving the current filter as one. */
export function paletteActions() {
  if (!viewApi) return [];
  return [
    { label: 'History: show everything', hint: 'Ctrl+0', keywords: 'view all filter clear', action: () => viewApi.apply(-1) },
    ...viewApi.list().map((v, i) => ({ label: `History view: ${v.name}`, hint: i < 9 ? `Ctrl+${i + 1}` : '', keywords: `view filter ${v.q}`, action: () => viewApi.apply(i) })),
    { label: 'Save the History filter as a view…', keywords: 'view filter save', action: () => viewApi.saveAs() },
  ];
}
