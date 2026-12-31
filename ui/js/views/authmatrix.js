// Auth matrix: replay the in-scope history as every chosen test account (sessions from the Accounts
// vault) and anonymously, in one run, and read the result as a table — request × identity. A
// low-privilege identity that gets the original session's answer is flagged (broken access control).
import { h, toast, split, debounce, statusClass, esc, fmtBytes, toggleSwitch, confirmDialog, contextMenu, copyText } from '../util.js';
import * as es from '../emptystate.js';
import { iconEl, icon } from '../icons.js';
import { createMessagePane } from '../editor.js';
import { VTable } from '../vtable.js';
import { invoke, listen } from '../api.js';
import { emit } from '../store.js';
import { sendRequestToRepeater, sendTextToComparer, saveText } from '../actions.js';
import { compareItem, openCompare } from '../comparewith.js';
import { viewerMenu } from '../menus.js';
import { vaultAccounts, vaultStatus, refreshVault } from '../vault.js';

const VERDICT = {
  bypassed: ['Bypassed', 'av-bypassed', 'Same answer as the original session — this identity reaches the resource'],
  unclear: ['Check', 'av-unclear', 'Same status, different body — look by hand'],
  enforced: ['Enforced', 'av-enforced', 'Denied or clearly different — access control works'],
  skipped: ['—', 'av-skipped', 'Not tested'],
};
const DENIED = new Set([401, 403, 301, 302, 303, 307, 308]);

let cfg = { identities: [], unauth: true, filter: '', include_unsafe: false, skip_static: true, enforced_indicator: '', max_requests: 300, concurrency: 4 };
let columns = [];
let rows = [];
let progress = { running: false, done: 0, total: 0 };
let filter = new Set();
let query = '';
let sel = { row: null, col: null }; // col: null = original, else column index
let clickedCol = null;

let table, identEl, setupStatus, runBtn, stopBtn, progEl, progBar, countEl, flagCounts, hintEl, reqPane, respPane, segEl, detailMeta;
let filterIn, unsafeSw, staticSw, unauthSw, indicatorIn, maxIn, concIn;

const saveCfg = debounce(async () => {
  try { await invoke('authmatrix_set', { config: cfg }); } catch (e) { toast(String(e), 'error'); }
}, 300);

// ---------------------------------------------------------------- setup

function identityOf(id) {
  return cfg.identities.find((x) => x.account === id);
}

function ago(ms) {
  if (!ms) return '';
  const s = Math.max(0, Math.round((Date.now() - ms) / 1000));
  if (s < 60) return 'just now';
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < 86400) return `${Math.round(s / 3600)} h ago`;
  return `${Math.round(s / 86400)} d ago`;
}

function renderIdentities() {
  identEl.replaceChildren();
  const st = vaultStatus();
  const accounts = [...vaultAccounts()].sort((a, b) => a.label.localeCompare(b.label));
  if (st?.locked) {
    identEl.append(h('div', { class: 'am-empty' }, 'The Accounts vault is locked. ', h('a', { href: '#', onclick: (e) => { e.preventDefault(); emit('navigate', 'accounts'); } }, 'Unlock it'), ' to pick accounts.'));
  } else if (!accounts.length) {
    identEl.append(h('div', { class: 'am-empty' }, 'No test accounts yet. ', h('a', { href: '#', onclick: (e) => { e.preventDefault(); emit('navigate', 'accounts'); } }, 'Add them on the Accounts page'), ' (label, role, username, password), then log in as each one through the proxy.'));
  }
  for (const a of accounts) {
    const ident = identityOf(a.id);
    const on = !!ident;
    const cb = h('input', { type: 'checkbox' });
    cb.checked = on;
    cb.addEventListener('change', () => {
      if (cb.checked) cfg.identities.push({ account: a.id, level: /admin|owner|root|super|manager/i.test(a.role) ? 'high' : 'low' });
      else cfg.identities = cfg.identities.filter((x) => x.account !== a.id);
      saveCfg();
      renderIdentities();
    });
    const level = ident?.level || 'low';
    const seg = h('div', { class: 'seg sm am-level' + (on ? '' : ' off') }, ['high', 'low'].map((lv) =>
      h('button', { class: level === lv ? 'on' : '', title: lv === 'high' ? 'Should reach what the original session reached: shown, never flagged' : 'Should NOT reach it: a matching reply is flagged', onclick: () => { if (!ident) return; ident.level = lv; saveCfg(); renderIdentities(); } }, lv === 'high' ? 'High' : 'Low')));
    const has = a.session && a.session.length;
    const sess = has
      ? h('span', { class: 'am-sess ok', title: `${a.session_source}` }, `${a.session.join(' + ')} · ${ago(a.session_at)}`)
      : h('span', { class: 'am-sess warn', title: 'Log in as this account through the proxy (Belchy captures the session), or right-click one of its requests in History › Use session for account' }, 'no session — log in as it through the proxy');
    identEl.append(h('label', { class: 'am-ident' + (on ? ' on' : '') },
      cb,
      h('span', { class: 'am-ident-name' }, h('b', {}, a.label), a.role ? h('span', { class: 'va-role' }, a.role) : null),
      seg,
      sess));
  }
  identEl.append(h('label', { class: 'am-ident' + (cfg.unauth ? ' on' : '') },
    (() => { const cb = h('input', { type: 'checkbox' }); cb.checked = cfg.unauth; cb.addEventListener('change', () => { cfg.unauth = cb.checked; saveCfg(); renderIdentities(); }); return cb; })(),
    h('span', { class: 'am-ident-name' }, h('b', {}, 'Unauthenticated')),
    h('span', { class: 'faint' }, 'no Cookie / Authorization')));
  const chosen = cfg.identities.filter((x) => accounts.some((a) => a.id === x.account));
  const missing = chosen.filter((x) => !accounts.find((a) => a.id === x.account)?.session?.length).length;
  setupStatus.textContent = '';
  setupStatus.append(`${chosen.length} account${chosen.length === 1 ? '' : 's'}${cfg.unauth ? ' + unauthenticated' : ''}`);
  if (missing) setupStatus.append(h('span', { class: 'am-warn' }, ` · ${missing} without a session`));
}

// ---------------------------------------------------------------- table

function chip(cell, col) {
  if (!cell) return '';
  const meta = cell.status != null ? ` ${cell.status}` : ' error';
  const tip = cell.error ? esc(cell.error) : cell.length != null ? `${cell.status} · ${fmtBytes(cell.length)}` : '';
  if (cell.allowed) return `<span class="av-chip am-allowed" title="Marked as allowed · ${tip}">Allowed${meta}</span>`;
  if (col.level === 'high') return `<span class="av-chip am-high" title="High privilege (not flagged) · ${tip}"><span class="${statusClass(cell.status || 0)}">${cell.status ?? 'error'}</span> <span class="faint">${cell.length != null ? fmtBytes(cell.length) : ''}</span></span>`;
  const [label, cls, title] = VERDICT[cell.verdict] || VERDICT.skipped;
  return `<span class="av-chip ${cls}" title="${esc(title)} · ${tip}">${label}${meta}</span>`;
}

function buildColumns() {
  const cols = [
    { key: 'flag', label: '', width: 6, cls: (r) => 'av-flag av-' + r.flag, html: () => '' },
    { key: 'method', label: 'Method', width: 70 },
    { key: 'url', label: 'URL', width: 380, title: (r) => r.url },
    { key: 'orig', label: 'Original', width: 110, html: (r) => `<span data-col="-1"><span class="${statusClass(r.orig_status)}">${r.orig_status}</span> <span class="faint">${fmtBytes(r.orig_length)}</span></span>`, sortGet: (r) => r.orig_status },
  ];
  columns.forEach((c, i) => {
    cols.push({
      key: 'c:' + c.key,
      label: `${c.label}${c.role ? ` (${c.role})` : ''}${c.level === 'high' ? ' ▲' : ''}`,
      width: 150,
      cls: () => 'am-cellwrap',
      html: (r) => `<span class="am-cell" data-col="${i}">${chip(r.cells[i], c)}</span>`,
      sortGet: (r) => (r.cells[i] ? r.cells[i].verdict + (r.cells[i].status || 0) : ''),
    });
  });
  table.setColumns(cols);
}

function passes(r) {
  if (filter.size && !filter.has(r.flag)) return false;
  if (query && !`${r.method} ${r.url}`.toLowerCase().includes(query)) return false;
  return true;
}

const renderRows = debounce(() => {
  table.setData(rows.filter(passes));
  const c = { bypassed: 0, unclear: 0, enforced: 0 };
  for (const r of rows) if (c[r.flag] != null) c[r.flag]++;
  flagCounts.forEach((b) => (b.querySelector('.n').textContent = c[b.dataset.v] || 0));
  countEl.textContent = rows.length ? `${rows.length} request${rows.length === 1 ? '' : 's'} × ${columns.length} identit${columns.length === 1 ? 'y' : 'ies'}` : '';
  renderHints();
}, 60);

/** An identity denied / redirected on every request usually means its session expired. */
function renderHints() {
  hintEl.replaceChildren();
  if (rows.length < 5) return;
  columns.forEach((c, i) => {
    if (c.key === 'unauth') return;
    const all = rows.every((r) => { const x = r.cells[i]; return !x || x.status == null || DENIED.has(x.status); });
    if (all) hintEl.append(h('div', { class: 'am-hint' }, iconEl('alert'), `“${c.label}” was denied or redirected on every request — its session has probably expired. Log in as ${c.label} through the proxy again, then re-run.`));
  });
}

function renderProgress() {
  const p = progress || {};
  runBtn.hidden = !!p.running;
  stopBtn.hidden = !p.running;
  const pct = p.total ? Math.round((p.done / p.total) * 100) : 0;
  progBar.style.width = (p.running || p.done ? pct : 0) + '%';
  progEl.classList.toggle('on', !!p.running);
  table?.refreshEmpty();
  progEl.querySelector('.am-prog-t').textContent = p.running ? `Replaying ${p.done} / ${p.total}` : p.total ? `Done · ${p.done} / ${p.total}${p.finished && p.started ? ` in ${Math.max(1, Math.round((p.finished - p.started) / 1000))} s` : ''}` : 'Not run yet';
}

// ---------------------------------------------------------------- detail

let token = 0;
async function showCell() {
  const my = ++token;
  segEl.querySelectorAll('button').forEach((b) => b.classList.toggle('on', String(sel.col ?? -1) === b.dataset.col));
  if (sel.row == null) { reqPane.setEmpty('Select a request'); respPane.setEmpty(''); detailMeta.textContent = ''; return; }
  const v = await invoke('authmatrix_cell', { row: sel.row, col: sel.col }).catch(() => null);
  if (my !== token) return;
  if (!v) { reqPane.setEmpty('This result is gone'); respPane.setEmpty('No response'); return; }
  const row = v.row;
  detailMeta.innerHTML = '';
  if (sel.col == null) detailMeta.innerHTML = `Original · <span class="${statusClass(row.orig_status)}">${row.orig_status}</span> · ${fmtBytes(row.orig_length)}`;
  else if (row.cells[sel.col]) detailMeta.innerHTML = chip(row.cells[sel.col], columns[sel.col]) + (row.cells[sel.col].error ? ` <span class="am-err">${esc(row.cells[sel.col].error)}</span>` : '');
  if (v.request && v.request.size) reqPane.setMessage(v.request, { title: 'Request', meta: fmtBytes(v.request.size) });
  else reqPane.setEmpty('Not sent');
  if (v.response && v.response.size) respPane.setMessage(v.response, { title: 'Response', meta: sel.col == null ? '' : `${row.cells[sel.col]?.status ?? ''}`, url: row.url });
  else respPane.setEmpty(sel.col != null && row.cells[sel.col]?.error ? row.cells[sel.col].error : 'No response');
}

function renderSeg() {
  segEl.replaceChildren(
    h('button', { 'data-col': '-1', onclick: () => { sel.col = null; showCell(); } }, 'Original'),
    ...columns.map((c, i) => h('button', { 'data-col': String(i), title: c.role || '', onclick: () => { sel.col = i; showCell(); } }, c.label)));
}

function targetOf(row) {
  return row.target;
}

async function rowMenu(row, e) {
  const cellEl = e.target.closest('[data-col]');
  const col = cellEl ? +cellEl.dataset.col : -1;
  const c = col >= 0 ? columns[col] : null;
  const cell = c ? row.cells[col] : null;
  const get = async (i) => invoke('authmatrix_cell', { row: row.id, col: i < 0 ? null : i });
  const items = [{ header: `${row.method} ${row.url}` }];
  if (c && cell) {
    items.push(
      cell.allowed
        ? { label: `Unmark — “${c.label}” should not reach this`, action: () => allow(row, col, false) }
        : { label: `Mark as allowed for “${c.label}”`, disabled: c.level === 'high', action: () => allow(row, col, true) },
      { label: `Send ${c.label}’s request to Repeater`, action: async () => { const v = await get(col); v && sendRequestToRepeater(targetOf(row), v.request.raw, `${row.method} as ${c.label}`); } },
      { label: `Compare original ↔ ${c.label} (responses)`, action: async () => {
        const [o, x] = await Promise.all([get(-1), get(col)]);
        if (o?.response) sendTextToComparer(o.response.raw, `Original · ${row.url}`);
        if (x?.response) sendTextToComparer(x.response.raw, `${c.label} · ${row.url}`);
      } },
      { sep: true });
  }
  items.push(
    { label: 'Compare every identity’s answer', disabled: row.cells.filter((x) => x?.status != null).length < 1, action: async () => {
      const all = [-1, ...columns.map((_, i) => i).filter((i) => row.cells[i]?.status != null)];
      const got = await Promise.all(all.map(get));
      openCompare(got.map((v, k) => v && compareItem(all[k] < 0 ? 'Original' : columns[all[k]].label, { sub: `${row.method} ${row.url.replace(/^[a-z]+:\/\/[^/]+/i, '')}`, status: all[k] < 0 ? row.orig_status : row.cells[all[k]].status, target: targetOf(row), entry: all[k] < 0 ? row.history_id : null, request: v.request?.size ? v.request : null, response: v.response?.size ? v.response : null })));
    } },
    { label: 'Send original to Repeater', action: async () => { const v = await get(-1); v && sendRequestToRepeater(targetOf(row), v.request.raw, row.method); } },
    { label: 'Re-run the matrix on this request', action: () => runOn([row.history_id]) },
    { label: 'Copy URL', action: () => copyText(row.url) });
  contextMenu(e.clientX, e.clientY, items);
}

async function allow(row, col, allowed) {
  try {
    const updated = await invoke('authmatrix_allow', { row: row.id, col, allowed });
    if (!updated) return;
    // the mark covers the endpoint: refresh every row for it
    const st = await invoke('authmatrix_state');
    rows = st.rows;
    renderRows();
    if (sel.row === row.id) showCell();
  } catch (e) { toast(String(e), 'error'); }
}

// ---------------------------------------------------------------- run

export async function runOn(ids) {
  try {
    const n = await invoke('authmatrix_start', { ids: ids || null });
    toast(`Auth matrix: replaying ${n} request${n === 1 ? '' : 's'}`, 'ok', 2500);
  } catch (e) {
    toast(String(e), 'error', 9000);
  }
}

function adopt(st) {
  columns = st.columns || [];
  rows = st.rows || [];
  progress = st.progress || progress;
  buildColumns();
  renderSeg();
  renderRows();
  renderProgress();
}

// ---------------------------------------------------------------- init

export function init(root) {
  // ---- setup
  identEl = h('div', { class: 'am-idents' });
  setupStatus = h('span', { class: 'av-status' });
  filterIn = h('input', { class: 'input sm', spellcheck: 'false', placeholder: 'e.g. /api/ (optional)' });
  filterIn.addEventListener('input', () => { cfg.filter = filterIn.value; saveCfg(); });
  indicatorIn = h('input', { class: 'input sm', spellcheck: 'false', placeholder: 'e.g. Access denied (optional)' });
  indicatorIn.addEventListener('input', () => { cfg.enforced_indicator = indicatorIn.value; saveCfg(); });
  maxIn = h('input', { class: 'input sm', type: 'number', min: '1', max: '5000', style: { width: '80px' } });
  maxIn.addEventListener('input', () => { cfg.max_requests = Math.max(1, +maxIn.value || 300); saveCfg(); });
  concIn = h('input', { class: 'input sm', type: 'number', min: '1', max: '16', style: { width: '64px' } });
  concIn.addEventListener('input', () => { cfg.concurrency = Math.min(16, Math.max(1, +concIn.value || 4)); saveCfg(); });
  unsafeSw = toggleSwitch('Include state-changing requests (POST / PUT / PATCH / DELETE)', cfg.include_unsafe, (v) => { cfg.include_unsafe = v; saveCfg(); });
  staticSw = toggleSwitch('Skip static files', cfg.skip_static, (v) => { cfg.skip_static = v; saveCfg(); });

  const setup = h('div', { class: 'card am-setup' },
    h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Identities'), h('div', { class: 'spacer' }), setupStatus,
      h('button', { class: 'btn ghost sm', title: 'Reload the accounts and their sessions', onclick: async () => { await refreshVault(); renderIdentities(); } }, iconEl('refresh'))),
    h('div', { class: 'card-body am-setup-body' },
      identEl,
      h('div', { class: 'am-opts' },
        h('label', { class: 'am-opt' }, h('span', {}, 'Only URLs containing'), filterIn),
        h('label', { class: 'am-opt' }, h('span', {}, 'Enforced if the reply contains'), indicatorIn),
        h('div', { class: 'am-opt-row' }, h('label', { class: 'am-opt' }, h('span', {}, 'Max requests'), maxIn), h('label', { class: 'am-opt' }, h('span', {}, 'Parallel'), concIn)),
        staticSw, unsafeSw,
        h('div', { class: 'av-hint' }, 'Browse the app as your high-privilege user first; the matrix replays the in-scope history (one request per endpoint) with each account’s session in place of yours.'))));

  // ---- results
  runBtn = h('button', { class: 'btn primary sm', onclick: () => runOn(null) }, iconEl('play'), 'Run matrix');
  stopBtn = h('button', { class: 'btn sm danger', hidden: true, onclick: () => invoke('authmatrix_stop') }, iconEl('stop'), 'Stop');
  progBar = h('div', { class: 'am-prog-bar' });
  progEl = h('div', { class: 'am-prog' }, h('div', { class: 'am-prog-track' }, progBar), h('span', { class: 'am-prog-t' }));
  flagCounts = ['bypassed', 'unclear', 'enforced'].map((v) => {
    const b = h('button', { class: `chip-toggle sm av-${v}-chip`, 'data-v': v }, VERDICT[v][0], ' ', h('span', { class: 'n' }, '0'));
    b.addEventListener('click', () => { filter.has(v) ? filter.delete(v) : filter.add(v); b.classList.toggle('on', filter.has(v)); renderRows(); });
    return b;
  });
  const searchIn = h('input', { class: 'input sm', placeholder: 'Filter by method or URL', spellcheck: 'false', style: { width: '220px' } });
  searchIn.addEventListener('input', debounce(() => { query = searchIn.value.trim().toLowerCase(); renderRows(); }, 150));
  countEl = h('span', { class: 'filter-summary' });
  hintEl = h('div', { class: 'am-hints' });
  const exportBtn = h('button', { class: 'btn ghost sm', title: 'Save the matrix as CSV', onclick: async () => {
    try { saveText('belchy-auth-matrix.csv', await invoke('authmatrix_csv')); } catch (e) { toast(String(e), 'error'); }
  } }, iconEl('download'), 'CSV');
  const clearBtn = h('button', { class: 'btn ghost sm', onclick: async () => {
    if (!(await confirmDialog('Clear the matrix?', 'The results are removed. Your identities, options and “allowed” marks stay.', { ok: 'Clear', danger: true }))) return;
    await invoke('authmatrix_clear');
    adopt(await invoke('authmatrix_state'));
    sel = { row: null, col: null };
    showCell();
  } }, iconEl('trash'), 'Clear');

  table = new VTable({
    columns: [],
    sort: { key: 'id', dir: 1 },
    storeKey: 'authmatrix',
    empty: () => (rows.length ? es.noMatch() : progress?.running ? es.busy()
      : es.idle('Not started yet', 'Pick the accounts above (each needs a session), then press Run matrix.', 'matrix')),
    onSelect: (r) => { sel.row = r.id; sel.col = clickedCol != null && clickedCol >= 0 ? clickedCol : sel.col; showCell(); },
    onContext: rowMenu,
    rowClass: (r) => 'av-row-' + r.flag,
  });
  // which identity cell was clicked: select that identity in the detail
  table.el.addEventListener('mousedown', (e) => {
    const c = e.target.closest('[data-col]');
    clickedCol = c ? +c.dataset.col : null;
    if (clickedCol === -1) sel.col = null;
  }, true);

  const results = h('div', { class: 'card' },
    h('div', { class: 'card-head results-head' }, runBtn, stopBtn, progEl, h('div', { class: 'spacer' }), countEl, exportBtn, clearBtn),
    h('div', { class: 'filter-bar' }, h('span', { class: 'filter-icon', html: icon('scope') }), searchIn, h('div', { class: 'sep' }), flagCounts),
    hintEl,
    table.el);

  // ---- detail
  segEl = h('div', { class: 'seg am-seg' });
  detailMeta = h('span', { class: 'av-detail-meta' });
  const tgt = () => { const r = rows.find((x) => x.id === sel.row); return r ? r.target : null; };
  reqPane = createMessagePane({ title: 'Request', empty: 'Select a request', storeKey: 'am-req', menu: (e) => viewerMenu(e, { pane: reqPane, kind: 'request', pair: () => respPane, target: tgt }) });
  respPane = createMessagePane({ title: 'Response', empty: 'Select a request', storeKey: 'am-resp', renderable: true, menu: (e) => viewerMenu(e, { pane: respPane, kind: 'response', pair: () => reqPane, target: tgt, request: () => reqPane.text() }) });
  table.link(reqPane, respPane);
  const detail = h('div', { class: 'card av-detail' }, h('div', { class: 'card-head' }, segEl, detailMeta), split([reqPane.el, respPane.el], { dir: 'h', key: 'am-msg' }));

  root.append(h('div', { class: 'am-page' }, setup, split([results, detail], { dir: 'v', key: 'am-v', initial: 0.55 })));

  invoke('authmatrix_config').then((c) => { cfg = { ...cfg, ...c }; applyConfig(); }).catch(() => {});
  invoke('authmatrix_state').then(adopt).catch(() => {});
  renderIdentities();
  renderProgress();
  showCell();

  listen('vault:changed', async () => { await refreshVault(); renderIdentities(); });
  listen('authmatrix:start', (st) => { sel = { row: null, col: null }; adopt(st); showCell(); });
  listen('authmatrix:row', ({ row, progress: p }) => { rows.push(row); progress = p; renderRows(); renderProgress(); });
  listen('authmatrix:done', (p) => { progress = p; renderProgress(); renderRows(); });
  listen('project:changed', async () => { cfg = { ...cfg, ...(await invoke('authmatrix_config').catch(() => ({}))) }; applyConfig(); adopt(await invoke('authmatrix_state')); });
}

function applyConfig() {
  filterIn.value = cfg.filter || '';
  indicatorIn.value = cfg.enforced_indicator || '';
  maxIn.value = cfg.max_requests || 300;
  concIn.value = cfg.concurrency || 4;
  unsafeSw.set(!!cfg.include_unsafe);
  staticSw.set(cfg.skip_static !== false);
  renderIdentities();
}

export function show() {
  refreshVault().then(renderIdentities);
  if (table) table.schedule();
}
