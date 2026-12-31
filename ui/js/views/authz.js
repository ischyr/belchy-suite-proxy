// Access control (Autorize-style): every proxied request is replayed as a second user and as an
// anonymous user; a reply that matches the original means that identity can reach the resource.
// Browse the app once as a high-privilege user and read off what a low-privilege user can also hit.
import { h, toast, split, debounce, statusClass, esc, fmtBytes, toggleSwitch, confirmDialog, contextMenu, copyText } from '../util.js';
import * as es from '../emptystate.js';
import { iconEl, icon } from '../icons.js';
import { createMessagePane } from '../editor.js';
import { VTable } from '../vtable.js';
import { invoke, listen } from '../api.js';
import { sendRequestToRepeater } from '../actions.js';
import { viewerMenu } from '../menus.js';

const VERDICT = {
  bypassed: ['Bypassed', 'av-bypassed', 'Reachable by this identity — access control is missing'],
  unclear: ['Check', 'av-unclear', 'Same status, different body — look by hand'],
  enforced: ['Enforced', 'av-enforced', 'Blocked — access control is working'],
  skipped: ['—', 'av-skipped', 'Not tested'],
};

let cfg = { enabled: false, low_headers: [], test_unauth: true, in_scope_only: true, enforced_indicator: '', skip_static: true };
let rows = [];
let filter = new Set();
let query = '';
let identity = 'low';

let table, enableSw, headersTa, unauthSw, scopeSw, staticSw, indicatorIn, statusEl, countEl, reqPane, respPane, identSeg, detailMeta, flagCounts;

const save = debounce(async () => {
  cfg.low_headers = headersTa.value.split('\n').map((l) => l.trim()).filter(Boolean);
  try {
    await invoke('authz_set', { config: cfg });
  } catch (e) {
    toast(String(e), 'error');
  }
  renderStatus();
}, 350);

function renderStatus() {
  const on = cfg.enabled;
  statusEl.textContent = '';
  statusEl.append(h('span', { class: 'tag ' + (on ? 'green' : '') }, on ? 'On' : 'Off'));
  table?.refreshEmpty();
  if (on && !cfg.low_headers.length && !cfg.test_unauth) statusEl.append(h('span', { class: 'av-warn' }, 'Add the low-privilege user’s Cookie, or enable the unauthenticated test.'));
}

function verdictChip(rep) {
  const [label, cls, title] = VERDICT[rep.verdict] || VERDICT.skipped;
  const meta = rep.status != null ? ` ${rep.status}` : '';
  return `<span class="av-chip ${cls}" title="${esc(title)}">${label}${meta}</span>`;
}

function passes(r) {
  if (filter.size && !filter.has(r.flag)) return false;
  if (query && !`${r.method} ${r.url}`.toLowerCase().includes(query)) return false;
  return true;
}

function renderRows() {
  table.setData(rows.filter(passes));
  const c = { bypassed: 0, unclear: 0, enforced: 0 };
  for (const r of rows) if (c[r.flag] != null) c[r.flag]++;
  flagCounts.forEach((b) => (b.querySelector('.n').textContent = c[b.dataset.v] || 0));
  countEl.textContent = rows.length ? `${rows.length} request${rows.length === 1 ? '' : 's'} tested` : '';
}

let token = 0;
async function showRow(row) {
  const my = ++token;
  const v = await invoke('authz_get', { id: row.id });
  if (my !== token || !v) return;
  identSeg._row = v;
  renderIdentity();
}

function renderIdentity() {
  const v = identSeg._row;
  if (!v) return;
  identSeg.querySelectorAll('button').forEach((b) => b.classList.toggle('on', b.dataset.id === identity));
  let req;
  let resp;
  let meta;
  if (identity === 'original') {
    req = v.original_request;
    resp = v.original_response;
    meta = `${v.row.orig_status} · ${fmtBytes(v.row.orig_length)}`;
  } else if (identity === 'low') {
    req = v.low_request;
    resp = v.low_response;
    meta = v.row.low.status != null ? `${v.row.low.status} · ${fmtBytes(v.row.low.length)}` : 'not tested';
  } else {
    req = v.unauth_request;
    resp = v.unauth_response;
    meta = v.row.unauth.status != null ? `${v.row.unauth.status} · ${fmtBytes(v.row.unauth.length)}` : 'not tested';
  }
  detailMeta.textContent = '';
  const rep = identity === 'low' ? v.row.low : identity === 'unauth' ? v.row.unauth : null;
  if (rep) detailMeta.innerHTML = verdictChip(rep);
  if (req) reqPane.setMessage(req, { title: 'Request', meta: fmtBytes(req.size) });
  else reqPane.setEmpty(identity === 'original' ? '' : 'This identity was not tested for this request');
  if (resp) respPane.setMessage(resp, { title: 'Response', meta, url: v.row.url });
  else respPane.setEmpty('No response');
}

function rowMenu(row, e) {
  contextMenu(e.clientX, e.clientY, [
    { header: `${row.method} ${row.url}` },
    { label: 'Send original to Repeater', action: async () => { const v = await invoke('authz_get', { id: row.id }); v && sendRequestToRepeater(v.row.target || hostTarget(row), v.original_request.raw, row.method); } },
    { label: 'Send low-priv request to Repeater', disabled: !row.low || row.low.status == null, action: async () => { const v = await invoke('authz_get', { id: row.id }); v && v.low_request && sendRequestToRepeater(hostTarget(row), v.low_request.raw, row.method); } },
    { label: 'Copy URL', action: () => copyText(row.url) },
  ]);
}

function hostTarget(row) {
  try {
    const u = new URL(row.url);
    return { host: u.hostname, port: +u.port || (u.protocol === 'https:' ? 443 : 80), tls: u.protocol === 'https:' };
  } catch {
    return { host: '', port: 80, tls: false };
  }
}

export function init(root) {
  // ---- config bar
  enableSw = toggleSwitch('Enable access-control testing', cfg.enabled, (v) => { cfg.enabled = v; save(); });
  unauthSw = toggleSwitch('Also test unauthenticated', cfg.test_unauth, (v) => { cfg.test_unauth = v; save(); });
  scopeSw = toggleSwitch('In-scope only', cfg.in_scope_only, (v) => { cfg.in_scope_only = v; save(); });
  staticSw = toggleSwitch('Skip static files', cfg.skip_static, (v) => { cfg.skip_static = v; save(); });
  headersTa = h('textarea', { class: 'textarea mono av-headers', spellcheck: 'false', rows: 3, placeholder: "Low-privilege user — one header per line, e.g.\nCookie: session=THE_OTHER_USERS_SESSION\nAuthorization: Bearer ..." });
  headersTa.addEventListener('input', save);
  indicatorIn = h('input', { class: 'input sm', spellcheck: 'false', placeholder: 'e.g. Access denied (optional)' });
  indicatorIn.addEventListener('input', () => { cfg.enforced_indicator = indicatorIn.value; save(); });
  statusEl = h('span', { class: 'av-status' });

  const configCard = h('div', { class: 'card av-config' },
    h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Setup'), h('div', { class: 'spacer' }), statusEl),
    h('div', { class: 'card-body av-config-body' },
      h('div', { class: 'av-config-grid' },
        h('div', { class: 'av-field' },
          h('label', {}, 'Low-privilege user'),
          headersTa,
          h('div', { class: 'av-hint' }, 'Browse the app as the high-privilege user; Belchy replays each request with these headers (and once with none) and flags anything that still works.')),
        h('div', { class: 'av-field av-opts' },
          enableSw, unauthSw, scopeSw, staticSw,
          h('label', { class: 'av-ind' }, 'Enforced if the reply contains', indicatorIn))),
      ));

  // ---- results toolbar + table
  flagCounts = ['bypassed', 'unclear', 'enforced'].map((v) => {
    const [label] = VERDICT[v];
    const b = h('button', { class: `chip-toggle sm av-${v}-chip`, 'data-v': v }, label, ' ', h('span', { class: 'n' }, '0'));
    b.addEventListener('click', () => { filter.has(v) ? filter.delete(v) : filter.add(v); b.classList.toggle('on', filter.has(v)); renderRows(); });
    return b;
  });
  const searchIn = h('input', { class: 'input sm', placeholder: 'Filter by method or URL', spellcheck: 'false', style: { width: '240px' } });
  searchIn.addEventListener('input', debounce(() => { query = searchIn.value.trim().toLowerCase(); renderRows(); }, 150));
  countEl = h('span', { class: 'filter-summary' });
  const clearBtn = h('button', { class: 'btn ghost sm', onclick: async () => { if (await confirmDialog('Clear results?', 'The tested requests are removed. Your setup stays.', { ok: 'Clear', danger: true })) { await invoke('authz_clear'); rows = []; renderRows(); identSeg._row = null; reqPane.setEmpty('Select a request'); respPane.setEmpty(''); } } }, iconEl('trash'), 'Clear');

  table = new VTable({
    columns: [
      { key: 'flag', label: '', width: 6, cls: (r) => 'av-flag av-' + r.flag, html: () => '' },
      { key: 'method', label: 'Method', width: 74 },
      { key: 'url', label: 'URL', width: 440, title: (r) => r.url },
      { key: 'orig', label: 'Original', width: 120, html: (r) => `<span class="${statusClass(r.orig_status)}">${r.orig_status}</span> <span class="faint">${fmtBytes(r.orig_length)}</span>`, sortGet: (r) => r.orig_status },
      { key: 'low', label: 'Another user', width: 150, html: (r) => verdictChip(r.low), sortGet: (r) => r.low.verdict },
      { key: 'unauth', label: 'Unauthenticated', width: 150, html: (r) => verdictChip(r.unauth), sortGet: (r) => r.unauth.verdict },
      { key: 'time', label: 'Time', width: 92, get: (r) => new Date(r.time).toLocaleTimeString(), sortGet: (r) => r.time },
    ],
    sort: { key: 'id', dir: 1 },
    storeKey: 'authz',
    empty: () => (rows.length ? es.noMatch()
      : cfg.enabled ? es.idle('Waiting for traffic', 'Browse as the high-privilege user: each request is replayed as the other user and listed here.', 'key')
        : es.idle('Not started yet', 'Turn on access-control testing, add the low-privilege user’s headers, then browse as the high-privilege user.', 'key')),
    onSelect: showRow,
    onContext: rowMenu,
    rowClass: (r) => 'av-row-' + r.flag,
  });
  const tableCard = h('div', { class: 'card' },
    h('div', { class: 'card-head results-head' }, h('span', { class: 'card-title' }, 'Results'), h('div', { class: 'spacer' }), countEl, clearBtn),
    h('div', { class: 'filter-bar' }, h('span', { class: 'filter-icon', html: icon('scope') }), searchIn, h('div', { class: 'sep' }), flagCounts),
    table.el);

  // ---- detail: identity switch + request/response
  identSeg = h('div', { class: 'seg' }, ['original', 'low', 'unauth'].map((id) =>
    h('button', { 'data-id': id, onclick: () => { identity = id; renderIdentity(); } }, id === 'original' ? 'Original' : id === 'low' ? 'Another user' : 'Unauthenticated')));
  detailMeta = h('span', { class: 'av-detail-meta' });
  reqPane = createMessagePane({ title: 'Request', empty: 'Select a request', storeKey: 'authz-req', menu: (e) => viewerMenu(e, { pane: reqPane, kind: 'request', pair: () => respPane, target: () => (table.selected() ? hostTarget(table.selected()) : null) }) });
  respPane = createMessagePane({ title: 'Response', empty: 'Select a request', storeKey: 'authz-resp', renderable: true, menu: (e) => viewerMenu(e, { pane: respPane, kind: 'response', pair: () => reqPane, request: () => reqPane.text(), target: () => (table.selected() ? hostTarget(table.selected()) : null) }) });
  const detail = h('div', { class: 'card av-detail' },
    h('div', { class: 'card-head' }, identSeg, detailMeta),
    split([reqPane.el, respPane.el], { dir: 'h', key: 'authz-msg' }));
  table.link(reqPane, respPane);

  const bottom = split([tableCard, detail], { dir: 'v', key: 'authz-v', initial: 0.5 });
  root.append(h('div', { class: 'av-page' }, configCard, bottom));

  invoke('authz_config').then((c) => { cfg = { ...cfg, ...c }; applyConfig(); }).catch(() => {});
  invoke('authz_list').then((list) => { rows = list; renderRows(); }).catch(() => {});
  renderStatus();
  renderIdentity();

  listen('authz:row', (row) => { rows.push(row); renderRows(); });
}

function applyConfig() {
  enableSw.set(cfg.enabled);
  unauthSw.set(cfg.test_unauth);
  scopeSw.set(cfg.in_scope_only);
  staticSw.set(cfg.skip_static);
  headersTa.value = (cfg.low_headers || []).join('\n');
  indicatorIn.value = cfg.enforced_indicator || '';
  renderStatus();
}

export function show() {
  if (table) table.schedule();
}
