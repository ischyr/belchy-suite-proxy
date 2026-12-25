// JS analyzer (the Recon page): what the app's JavaScript can do, matched against what was
// actually requested. API calls (method, body / query / header keys, role checks), SPA routes and
// their guards, GraphQL operations, feature flags, secrets and the files they came from — source
// maps and lazy chunks included. "Never requested" is what the UI hides; probe it, or send it on.
import { h, toast, debounce, contextMenu, confirmDialog, modal, esc, copyText, split, store, save, fmtBytes } from '../util.js';
import * as es from '../emptystate.js';
import { iconEl } from '../icons.js';
import { invoke, listen } from '../api.js';
import { VTable } from '../vtable.js';
import { createMessagePane } from '../editor.js';
import { viewerMenu } from '../menus.js';
import { sendRequestToRepeater, sendRequestToIntruder, sendRequestToFuzzer, sendRequestToParamMiner, addToScope } from '../actions.js';

const TABS = [
  ['endpoints', 'API calls'],
  ['routes', 'Routes'],
  ['gql', 'GraphQL'],
  ['flags', 'Flags'],
  ['secrets', 'Secrets'],
  ['files', 'Files'],
];
const TAG_TITLE = {
  admin: 'Admin / internal / staff name',
  gated: 'A role or permission check guards it in the code',
  debug: 'Debug / ops / docs endpoint',
  sensitive: 'Touches roles, tokens, passwords, billing, exports …',
  write: 'Changes data (POST / PUT / PATCH / DELETE / mutation)',
  lazy: 'Only in a lazy chunk the browser never loaded',
  'other-host': 'Another host than the page',
  websocket: 'WebSocket',
  sse: 'Server-sent events',
  off: 'Off by default',
};
const STATUS = {
  never: ['never requested', 'ja-st-never'],
  'other-method': ['other method seen', 'ja-st-other'],
  requested: ['requested', 'ja-st-ok'],
  loaded: ['loaded', 'ja-st-ok'],
  unknown: ['—', 'ja-st-ok'],
};
const PROBE_CLASS = { open: 'ja-p-open', error: 'ja-p-error', auth: 'ja-p-auth', exists: 'ja-p-exists', redirect: 'ja-p-redirect', missing: 'ja-p-missing', same: 'ja-p-missing', skipped: 'ja-p-skip', failed: 'ja-p-skip' };
const PROBE_SHORT = { open: 'open', error: '5xx', auth: 'needs role', exists: 'exists', redirect: 'redirect', missing: 'not there', same: 'not there', skipped: 'skipped', failed: 'failed' };

let root, data = null, tab = store('ja-tab', 'endpoints');
if (!TABS.some(([k]) => k === tab)) tab = 'endpoints';
let filter = '', host = '', onlyNever = store('ja-never', false), onlyPriv = store('ja-priv', false);
const tables = {};
const segBtns = {};
let summaryEl, progressEl, progressText, hostSel, neverChip, privChip, fetchBtn, probeBtn, rescanBtn;
let detailEl, factsEl, codeEl, actsEl, msgSeg, reqPane, selected = null, detail = null, side = 'request';
let loading = false;

const tagHtml = (tags) => (tags || []).map((t) => `<span class="ja-tag ja-t-${esc(t)}" title="${esc(TAG_TITLE[t] || t)}">${esc(t)}</span>`).join('');
const pathHtml = (p) => esc(p).replace(/\{([^}]+)\}/g, '<span class="as-param">{$1}</span>').replace(/(^|\/):([A-Za-z_]\w*)/g, '$1<span class="as-param">:$2</span>');
const statusHtml = (s, route = false) => { const [t, c] = STATUS[s] || [s, '']; return `<span class="ja-st ${c}">${esc(route && s === 'never' ? 'never loaded' : t)}</span>`; };
const probeHtml = (p) => (p ? `<span class="ja-probe ${PROBE_CLASS[p.kind] || ''}" title="${esc(p.verdict)}">${p.status ? p.status + ' · ' : ''}${esc(PROBE_SHORT[p.kind] || p.kind)}</span>` : '');
const fileShort = (f, line) => { let s = f || ''; try { if (/^https?:/.test(s)) s = new URL(s).pathname; } catch { /* keep */ } return s.split('/').slice(-2).join('/') + (line ? `:${line}` : ''); };
const privileged = (r) => (r.tags || []).some((t) => t === 'admin' || t === 'gated');

function rowsFor(t) {
  if (!data) return [];
  const f = filter;
  const m = (...xs) => !f || xs.some((x) => String(x ?? '').toLowerCase().includes(f));
  const hostOk = (r) => !host || r.host === host;
  switch (t) {
    case 'endpoints':
      return data.endpoints.filter((r) => hostOk(r) && (!onlyNever || r.status !== 'requested') && (!onlyPriv || privileged(r)) && m(r.method, r.value, r.host, r.file, r.tags.join(' '), r.query.join(' '), r.body.join(' '), r.via, r.probe && r.probe.verdict));
    case 'routes':
      return data.routes.filter((r) => hostOk(r) && (!onlyNever || r.status === 'never') && (!onlyPriv || privileged(r)) && m(r.path, r.host, r.guards.join(' '), r.meta, r.component, r.file, r.tags.join(' ')));
    case 'gql':
      return data.gql.filter((r) => hostOk(r) && (!onlyNever || r.status === 'never') && (!onlyPriv || privileged(r)) && m(r.kind, r.name, r.fields.join(' '), r.vars.join(' '), r.file, r.tags.join(' ')));
    case 'flags':
      return data.flags.filter((r) => hostOk(r) && (!onlyPriv || privileged(r)) && m(r.name, r.provider, r.near.join(' '), r.file));
    case 'secrets':
      return data.secrets.filter((r) => hostOk(r) && m(r.kind, r.value, r.host, r.source));
    case 'files':
      return data.files.map((r, i) => ({ ...r, id: r.url || i })).filter((r) => hostOk(r) && m(r.url, r.kind, r.state, r.map));
    default:
      return [];
  }
}

/** The note of an empty tab: nothing captured yet / nothing found / all filtered out. */
function none(k, title, hint, icon) {
  if (data && data[k].length) return es.noMatch();
  if (rescanning || busy.fetching) return es.busy('', 'Analysing…');
  return data && data.files.length ? es.done(title, hint, icon) : es.idle('Nothing analysed yet', 'Browse the target: its JavaScript is analysed as it loads. Already have traffic? Press Analyze History.', 'search');
}

function makeTables() {
  const common = { rowHeight: 26, onSelect: (r) => select(r), onContext: (r, e) => rowMenu(r, e) };
  tables.endpoints = new VTable({
    ...common,
    storeKey: 'ja-endpoints',
    empty: () => none('endpoints', 'No API calls found', 'The scripts seen so far make no calls Belchy recognises.', 'search'),
    onActivate: (r) => send(r, 'repeater'),
    sort: { key: 'score', dir: -1 },
    rowClass: (r) => (r.status === 'never' ? 'ja-row-never' : ''),
    columns: [
      { key: 'status', label: 'Status', width: 112, html: (r) => statusHtml(r.status), sortGet: (r) => (r.status === 'never' ? 0 : r.status === 'other-method' ? 1 : 2) },
      { key: 'method', label: 'Method', width: 62, html: (r) => (r.method ? `<span class="ja-m ja-m-${esc(r.method)}">${esc(r.method)}</span>` : '<span class="faint" title="Only a URL string — the method is not in the code">?</span>') },
      { key: 'value', label: 'Endpoint', width: 280, html: (r) => `<span class="mono">${pathHtml(r.value)}</span>`, title: (r) => r.origin + r.path },
      { key: 'tags', label: 'Tags', width: 170, html: (r) => tagHtml(r.tags), sortGet: (r) => r.score, title: (r) => r.tags.map((t) => `${t}: ${TAG_TITLE[t] || ''}`).join('\n') },
      { key: 'probe', label: 'Probe', width: 116, html: (r) => probeHtml(r.probe), sortGet: (r) => (r.probe ? { open: 6, error: 5, auth: 4, exists: 3, redirect: 2 }[r.probe.kind] || 1 : 0) },
      { key: 'params', label: 'Params', width: 120, html: (r) => paramsHtml(r), sortGet: (r) => r.query.length + r.body.length + r.headers.length, title: (r) => [r.query.length ? 'query: ' + r.query.join(', ') : '', r.body.length ? 'body: ' + r.body.join(', ') : '', r.headers.length ? 'headers: ' + r.headers.join(', ') : ''].filter(Boolean).join('\n') },
      { key: 'host', label: 'Host', width: 130 },
      { key: 'file', label: 'Found in', width: 200, get: (r) => fileShort(r.file, r.line), title: (r) => `${r.file}${r.line ? ':' + r.line : ''}${r.count > 1 ? `\n${r.count} places in the code` : ''}` },
      { key: 'score', label: 'Score', width: 56, align: 'right', hidden: true },
    ],
  });
  tables.routes = new VTable({
    ...common,
    storeKey: 'ja-routes',
    empty: () => none('routes', 'No client-side routes found', 'React Router, Vue Router, Angular and Next.js routes are listed here.', 'search'),
    onActivate: (r) => openRoute(r),
    sort: { key: 'score', dir: -1 },
    columns: [
      { key: 'status', label: 'Status', width: 104, html: (r) => statusHtml(r.status, true) },
      { key: 'path', label: 'Route', width: 300, html: (r) => `<span class="mono">${pathHtml(r.path)}</span>` },
      { key: 'host', label: 'Host', width: 150 },
      { key: 'guards', label: 'Guards / meta', width: 240, get: (r) => [r.guards.join(', '), r.meta].filter(Boolean).join(' · '), title: (r) => [r.guards.join(', '), r.meta].filter(Boolean).join('\n') },
      { key: 'component', label: 'Component', width: 220, get: (r) => r.component, title: (r) => r.component },
      { key: 'tags', label: 'Tags', width: 150, html: (r) => tagHtml(r.tags) },
      { key: 'file', label: 'Found in', width: 200, get: (r) => fileShort(r.file, r.line), title: (r) => r.file },
      { key: 'score', label: 'Score', width: 56, align: 'right', hidden: true },
    ],
  });
  tables.gql = new VTable({
    ...common,
    storeKey: 'ja-gql',
    empty: () => none('gql', 'No GraphQL operations found', 'Queries and mutations written in the JavaScript are listed here.', 'search'),
    onActivate: (r) => send(r, 'repeater'),
    sort: { key: 'score', dir: -1 },
    columns: [
      { key: 'status', label: 'Status', width: 118, html: (r) => statusHtml(r.status) },
      { key: 'kind', label: 'Type', width: 84, html: (r) => `<span class="ja-gk ja-gk-${esc(r.kind)}">${esc(r.kind)}</span>` },
      { key: 'name', label: 'Operation', width: 230, html: (r) => `<span class="mono">${esc(r.name)}</span>${r.has_text ? '' : ` <span class="faint" title="${r.hash ? 'Persisted query id only: ' + esc(r.hash) : 'Only the name / AST is in the bundle'}">${r.hash ? 'persisted' : 'no text'}</span>`}` },
      { key: 'fields', label: 'Root fields', width: 220, get: (r) => r.fields.join(', '), title: (r) => r.fields.join(', ') },
      { key: 'vars', label: 'Variables', width: 200, get: (r) => r.vars.join(', '), title: (r) => r.vars.join('\n') },
      { key: 'tags', label: 'Tags', width: 150, html: (r) => tagHtml(r.tags) },
      { key: 'probe', label: 'Probe', width: 120, html: (r) => probeHtml(r.probe) },
      { key: 'endpoint', label: 'Endpoint', width: 140, get: (r) => r.endpoint },
      { key: 'file', label: 'Found in', width: 200, get: (r) => fileShort(r.file, r.line), title: (r) => r.file },
      { key: 'score', label: 'Score', width: 56, align: 'right', hidden: true },
    ],
  });
  tables.flags = new VTable({
    ...common,
    storeKey: 'ja-flags',
    empty: () => none('flags', 'No feature flags found', '', 'search'),
    sort: { key: 'name', dir: 1 },
    columns: [
      { key: 'name', label: 'Flag', width: 260, html: (r) => `<span class="mono">${esc(r.name)}</span>` },
      { key: 'default', label: 'Default', width: 74, html: (r) => (r.default === 'false' ? '<span class="ja-off">off</span>' : r.default === 'true' ? '<span class="ja-on">on</span>' : esc(r.default || '—')) },
      { key: 'provider', label: 'Provider', width: 110, get: (r) => r.provider || '—' },
      { key: 'near', label: 'Unlocks (code right after the check)', width: 380, get: (r) => r.near.join(' · '), title: (r) => r.near.join('\n') },
      { key: 'tags', label: 'Tags', width: 130, html: (r) => tagHtml(r.tags) },
      { key: 'file', label: 'Found in', width: 200, get: (r) => fileShort(r.file, r.line), title: (r) => r.file },
    ],
  });
  tables.secrets = new VTable({
    ...common,
    storeKey: 'ja-secrets',
    empty: () => none('secrets', 'No secrets found', 'API keys and tokens written in the JavaScript are listed here.', 'search'),
    columns: [
      { key: 'kind', label: 'Kind', width: 170 },
      { key: 'value', label: 'Value', width: 420, html: (r) => `<span class="mono ja-secret">${esc(r.value)}</span>`, title: (r) => r.value },
      { key: 'host', label: 'Host', width: 150 },
      { key: 'source', label: 'Found in', width: 320, get: (r) => fileShort(r.source), title: (r) => r.source },
    ],
  });
  tables.files = new VTable({
    ...common,
    storeKey: 'ja-files',
    empty: () => none('files', 'No files yet', '', 'search'),
    sort: { key: 'found', dir: -1 },
    columns: [
      { key: 'state', label: 'State', width: 110, html: (r) => `<span class="ja-fs ${r.state === 'analysed' || r.state === 'fetched' ? 'ja-fs-ok' : r.state === 'not fetched' || r.state === 'fetching' ? 'ja-fs-todo' : ''}" title="${esc(r.state)}">${esc(r.state)}</span>` },
      { key: 'kind', label: 'Kind', width: 86, get: (r) => ({ script: 'script', inline: 'inline', chunk: r.loaded_by === 'analyzer' ? 'lazy chunk' : 'chunk', map: 'source map' })[r.kind] || r.kind },
      { key: 'url', label: 'File', width: 420, get: (r) => { try { return new URL(r.url).pathname; } catch { return r.url; } }, title: (r) => r.url },
      { key: 'host', label: 'Host', width: 140 },
      { key: 'found', label: 'Found', width: 210, get: (r) => [r.calls && `${r.calls} calls`, r.routes && `${r.routes} routes`, r.gql && `${r.gql} gql`, r.flags && `${r.flags} flags`].filter(Boolean).join(' · '), sortGet: (r) => r.calls + r.routes + r.gql + r.flags },
      { key: 'sources', label: 'Original files', width: 110, get: (r) => (r.kind === 'map' ? `${r.sources}${r.skipped ? ` (+${r.skipped} libs)` : ''}` : r.map ? (r.map === 'inline' ? 'inline map' : 'has map') : ''), sortGet: (r) => r.sources },
      { key: 'size', label: 'Size', width: 80, align: 'right', get: (r) => (r.size ? fmtBytes(r.size) : ''), sortGet: (r) => r.size },
      { key: 'loaded_by', label: 'Loaded by', width: 90, get: (r) => r.loaded_by || '—' },
    ],
  });
}

function paramsHtml(r) {
  const bits = [];
  if (r.query.length) bits.push(`<span class="ja-pc">q ${r.query.length}</span>`);
  if (r.body.length) bits.push(`<span class="ja-pc">body ${r.body.length}</span>`);
  if (r.headers.length) bits.push(`<span class="ja-pc">hdr ${r.headers.length}</span>`);
  const path = (r.path.match(/\{[^}]+\}/g) || []).length;
  if (path) bits.push(`<span class="ja-pc">path ${path}</span>`);
  return bits.join('');
}

// ---- data ------------------------------------------------------------------------------------

async function reload() {
  if (loading) return;
  loading = true;
  try {
    data = await invoke('jsrecon_list');
  } catch (e) {
    data = null;
  } finally {
    loading = false;
  }
  render();
}

function render() {
  const s = data ? data.summary : null;
  const counts = { endpoints: data ? data.endpoints.length : 0, routes: data ? data.routes.length : 0, gql: data ? data.gql.length : 0, flags: data ? data.flags.length : 0, secrets: data ? data.secrets.length : 0, files: data ? data.files.length : 0 };
  for (const [k] of TABS) {
    const b = segBtns[k];
    b.classList.toggle('on', tab === k);
    const badge = b.querySelector('.seg-badge');
    badge.textContent = String(counts[k]);
    badge.hidden = !counts[k];
    const hot = k === 'endpoints' ? s && s.hidden_privileged : k === 'secrets' ? counts.secrets : 0;
    badge.classList.toggle('hot', !!hot);
  }
  for (const [k] of TABS) tables[k].el.hidden = k !== tab;
  // host list
  const hosts = new Set();
  if (data) for (const k of ['endpoints', 'routes', 'gql', 'flags']) for (const r of data[k]) if (r.host) hosts.add(r.host);
  const cur = hostSel.value;
  hostSel.textContent = '';
  hostSel.append(h('option', { value: '' }, 'All hosts'));
  for (const x of [...hosts].sort()) hostSel.append(h('option', { value: x }, x));
  hostSel.value = hosts.has(cur) ? cur : '';
  host = hostSel.value;
  neverChip.classList.toggle('on', onlyNever);
  privChip.classList.toggle('on', onlyPriv);
  neverChip.hidden = tab === 'flags' || tab === 'secrets' || tab === 'files';
  privChip.hidden = tab === 'secrets' || tab === 'files';

  const rows = rowsFor(tab);
  tables[tab].setData(rows);
  if (s) {
    const bits = [
      `<b>${s.endpoints}</b> API calls`,
      `<b class="${s.never ? 'ja-hl' : ''}">${s.never}</b> never requested`,
      `<b class="${s.hidden_privileged ? 'ja-hot' : ''}">${s.hidden_privileged}</b> privileged &amp; never requested`,
      `<b>${s.routes}</b> routes (${s.routes_never} never loaded)`,
      `<b>${s.gql}</b> GraphQL ops (${s.gql_never} never sent)`,
      `<b>${s.flags}</b> flags`,
      `<b>${s.files}</b> scripts · <b>${s.maps}</b> source maps (${s.sources} original files) · <b>${s.lazy_files}</b> lazy chunks fetched`,
    ];
    summaryEl.innerHTML = bits.map((x) => `<span>${x}</span>`).join('<span class="ja-sep">·</span>');
    fetchBtn.querySelector('.seg-badge').textContent = String(s.pending);
    fetchBtn.querySelector('.seg-badge').hidden = !s.pending;
    setBusy(s.fetching, s.probing);
  }
  if (selected) {
    const again = rows.find((r) => r.id === selected.id);
    if (again) {
      tables[tab].select(again.id);
      selected = again;
      refreshDetailHead();
    }
  }
}

function setBusy(fetching, probing) {
  busy = { fetching, probing };
  fetchBtn.disabled = fetching || probing;
  probeBtn.disabled = fetching || probing;
  rescanBtn.disabled = fetching || probing;
  if (!fetching && !probing && !rescanning) progressEl.hidden = true;
}
let busy = {};
let rescanning = false;

// ---- detail ----------------------------------------------------------------------------------

async function select(r) {
  selected = r;
  detail = null;
  refreshDetailHead();
  if (tab === 'secrets' || tab === 'files') {
    renderFileOrSecret(r);
    return;
  }
  try {
    detail = await invoke('jsrecon_detail', { id: r.id });
  } catch (e) {
    detail = null;
  }
  if (selected !== r) return;
  refreshDetailHead();
}

const addFacts = (...xs) => factsEl.append(...xs.filter(Boolean));

function fact(k, v) {
  return v == null || v === '' || (Array.isArray(v) && !v.length) ? null : h('div', { class: 'ja-fact' }, h('span', { class: 'ja-fk' }, k), h('span', { class: 'ja-fv' }, v));
}

function refreshDetailHead() {
  const r = selected;
  factsEl.textContent = '';
  codeEl.textContent = '';
  actsEl.textContent = '';
  detailEl.classList.toggle('empty', !r);
  if (!r) {
    codeEl.hidden = true;
    msgSeg.hidden = true;
    side = 'request';
    reqPane.setTitle('Request');
    reqPane.setEmpty('Select an item to see the code it came from and the request it makes');
    return;
  }
  if (tab === 'secrets' || tab === 'files') return;
  const d = detail;
  const title = tab === 'endpoints' ? h('span', {}, r.method ? h('span', { class: `ja-m ja-m-${r.method}` }, r.method) : null, ' ', h('span', { class: 'mono', html: pathHtml(r.value) }))
    : tab === 'routes' ? h('span', { class: 'mono', html: 'route ' + pathHtml(r.path) })
      : tab === 'gql' ? h('span', {}, h('span', { class: `ja-gk ja-gk-${r.kind}` }, r.kind), ' ', h('span', { class: 'mono' }, r.name))
        : h('span', { class: 'mono' }, 'flag ', r.name);
  addFacts(h('div', { class: 'ja-dtitle' }, title, h('span', { class: 'ja-dtags', html: (r.status ? statusHtml(r.status, tab === 'routes') : '') + tagHtml(r.tags) })));
  const ev = d ? d.ev : null;
  const where = ev ? (ev.file ? `${ev.file}:${ev.line}` : `${ev.source}:${ev.line}`) : `${r.file}${r.line ? ':' + r.line : ''}`;
  addFacts(
    fact('Found in', h('span', { class: 'mono', title: ev ? ev.source : '' }, where, ev && ev.file ? h('span', { class: 'faint' }, '  (from source map)') : null)),
    fact('Role check', ev && ev.gate ? h('span', { class: 'mono ja-gate' }, ev.gate) : null),
  );
  if (tab === 'endpoints') {
    addFacts(
      fact('Called via', `${r.via}${r.count > 1 ? ` · ${r.count} places` : ''}${r.prefix ? ` · prefix ${r.prefix} learnt from History` : ''}${d && d.extra.base ? ` · base {${d.extra.base}} unknown` : ''}`),
      fact('Query', r.query.join(', ')),
      fact('Body', r.body.length ? `${(d && d.extra.body_kind) || ''} ${r.body.join(', ')}`.trim() : null),
      fact('Headers', r.headers.join(', ')),
      fact('Probe', r.probe ? h('span', { class: `ja-probe ${PROBE_CLASS[r.probe.kind] || ''}` }, r.probe.verdict) : null),
    );
  } else if (tab === 'routes') {
    addFacts(fact('Guards', r.guards.join(', ')), fact('Meta', r.meta), fact('Component', r.component));
  } else if (tab === 'gql') {
    addFacts(fact('Variables', r.vars.join(', ')), fact('Root fields', r.fields.join(', ')), fact('Endpoint', r.endpoint), fact('Persisted id', r.hash), fact('Probe', r.probe ? h('span', { class: `ja-probe ${PROBE_CLASS[r.probe.kind] || ''}` }, r.probe.verdict) : null));
  } else if (tab === 'flags') {
    addFacts(fact('Default', r.default), fact('Provider', r.provider), fact('Unlocks', r.near.join(' · ')), fact('Try', 'Flip it client-side: Match & Replace the flag in the response that delivers it (e.g. "' + r.name + '":false → true), or set it in the browser’s storage, then reload and look for new UI and calls.'));
  }
  if (ev && ev.snippet) {
    const a = ev.hl[0], b = ev.hl[1];
    codeEl.append(document.createTextNode(ev.snippet.slice(0, a)), h('mark', {}, ev.snippet.slice(a, b)), document.createTextNode(ev.snippet.slice(b)));
    if (ev.gate) {
      // mark the role check too
      const i = codeEl.textContent.indexOf(ev.gate);
      if (i >= 0 && (i + ev.gate.length <= a || i >= b)) {
        codeEl.textContent = '';
        const parts = i < a
          ? [ev.snippet.slice(0, i), ['gate', ev.gate], ev.snippet.slice(i + ev.gate.length, a), ['hl', ev.snippet.slice(a, b)], ev.snippet.slice(b)]
          : [ev.snippet.slice(0, a), ['hl', ev.snippet.slice(a, b)], ev.snippet.slice(b, i), ['gate', ev.gate], ev.snippet.slice(i + ev.gate.length)];
        for (const p of parts) codeEl.append(Array.isArray(p) ? h('mark', { class: p[0] === 'gate' ? 'ja-mgate' : '' }, p[1]) : document.createTextNode(p));
      }
    }
    requestAnimationFrame(() => { const m = codeEl.querySelector('mark:not(.ja-mgate)'); if (m) codeEl.scrollTop = Math.max(0, m.offsetTop - 40); });
  }
  codeEl.hidden = !(ev && ev.snippet);
  // actions
  const btn = (label, ic, fn, title) => h('button', { class: 'btn sm', title, onclick: fn }, ic ? iconEl(ic) : null, h('span', {}, label));
  if (tab === 'endpoints' || tab === 'gql') {
    actsEl.append(...[
      btn('Repeater', 'repeater', () => send(r, 'repeater'), 'Send the request the code would make to Repeater'),
      btn('Intruder', 'intruder', () => send(r, 'intruder')),
      tab === 'endpoints' ? btn('Discover params', 'search', () => send(r, 'miner'), 'Guess hidden parameters on it (Params › Discover)') : null,
      btn('Probe', 'crosshair', () => probe([r.id]), 'Send it once (safe methods only) and record whether it exists'),
      tab === 'endpoints' ? btn('Copy URL', 'copy', () => { copyText(r.origin + r.path); toast('Copied', 'ok', 1200); }) : null,
    ].filter(Boolean));
  } else if (tab === 'routes') {
    actsEl.append(
      btn('Open in browser', 'external', () => openRoute(r), 'Open this route in the proxied browser'),
      btn('Repeater', 'repeater', () => send(r, 'repeater'), 'GET the route'),
    );
  }
  showSide();
}

function showSide() {
  const d = detail;
  msgSeg.hidden = !(d && d.probe && d.probe.response);
  for (const b of msgSeg.querySelectorAll('button')) b.classList.toggle('on', b.dataset.m === side);
  if (!d) {
    reqPane.setEmpty(selected ? 'Loading…' : '');
    return;
  }
  if (!d.request) {
    reqPane.setEmpty('No request for a feature flag — see “Try” above.');
    return;
  }
  if (side === 'probe' && d.probe && d.probe.response) reqPane.setMessage(plainView(d.probe.response), { title: `Probe response · ${d.probe.status} · ${d.probe.ms} ms`, reflectFrom: d.probe.request, animate: false });
  else reqPane.setMessage(plainView(d.request), { title: `Request the code makes · ${originOf(d.target)}`, animate: false });
}

const plainView = (s) => ({ raw: s, pretty: s, b64: '', size: s.length, truncated: false, notes: [] });
const originOf = (t) => `${t.tls ? 'https' : 'http'}://${t.host}${(t.tls && t.port === 443) || (!t.tls && t.port === 80) ? '' : ':' + t.port}`;

async function renderFileOrSecret(r) {
  factsEl.textContent = '';
  codeEl.textContent = '';
  actsEl.textContent = '';
  msgSeg.hidden = true;
  reqPane.setTitle(tab === 'secrets' ? 'Secret' : 'File');
  if (tab === 'secrets') {
    addFacts(h('div', { class: 'ja-dtitle' }, h('span', {}, r.kind)), fact('Value', h('span', { class: 'mono ja-secret' }, r.value)), fact('Host', r.host), fact('Found in', h('span', { class: 'mono' }, r.source)));
    actsEl.append(h('button', { class: 'btn sm', onclick: () => { copyText(r.value); toast('Copied', 'ok', 1200); } }, iconEl('copy'), h('span', {}, 'Copy')));
    codeEl.hidden = true;
    reqPane.setEmpty('Confirm the key is live with a read-only call before reporting it.');
    return;
  }
  addFacts(h('div', { class: 'ja-dtitle' }, h('span', { class: 'mono' }, r.url)),
    fact('State', r.state), fact('Kind', r.kind), fact('Loaded by', r.loaded_by || 'not yet'), fact('Source map', r.map), fact('Referenced by', r.parent));
  if (r.kind === 'map') {
    const list = await invoke('jsrecon_sources', { url: r.url }).catch(() => []);
    codeEl.hidden = !list.length;
    codeEl.textContent = list.join('\n');
    addFacts(fact('Original files', `${list.length}${r.skipped ? ` analysed · ${r.skipped} library files skipped` : ''}`));
  } else codeEl.hidden = true;
  reqPane.setEmpty(r.kind === 'map' ? 'The original files are listed above' : 'No request to show for a file');
}

// ---- actions ---------------------------------------------------------------------------------

async function send(r, where) {
  try {
    const d = detail && selected && selected.id === r.id ? detail : await invoke('jsrecon_detail', { id: r.id });
    if (!d.request) return;
    const name = tab === 'gql' ? r.name : (r.method || 'GET') + ' ' + (r.path || r.value);
    if (where === 'intruder') sendRequestToIntruder(d.target, d.request);
    else if (where === 'fuzzer') sendRequestToFuzzer(d.target, d.request);
    else if (where === 'miner') sendRequestToParamMiner(d.target, d.request);
    else sendRequestToRepeater(d.target, d.request, name);
  } catch (e) {
    toast(String(e), 'error');
  }
}

function openRoute(r) {
  invoke('launch_browser', { url: r.origin + r.path.replace(/:([A-Za-z_]\w*)\??/g, '1') }).then((m) => m && toast(m, 'ok', 2500)).catch((e) => toast(String(e), 'error'));
}

function rowMenu(r, e) {
  const items = [];
  if (tab === 'endpoints' || tab === 'gql') {
    items.push(
      { label: 'Send to Repeater', action: () => send(r, 'repeater') },
      { label: 'Send to Intruder', action: () => send(r, 'intruder') },
      { label: 'Send to Fuzzer', action: () => send(r, 'fuzzer') },
    );
    if (tab === 'endpoints') items.push({ label: 'Discover hidden parameters…', action: () => send(r, 'miner') });
    items.push({ sep: true }, { label: 'Probe', action: () => probe([r.id]) });
    const sel = rowsFor(tab).filter((x) => x.status !== 'requested');
    if (sel.length > 1) items.push({ label: `Probe all ${sel.length} not requested in this list…`, action: () => probeDialog(sel.map((x) => x.id)) });
  }
  if (tab === 'routes') items.push({ label: 'Open in browser (through Belchy)', action: () => openRoute(r) }, { label: 'Send GET to Repeater', action: () => send(r, 'repeater') });
  if (tab === 'secrets') items.push({ label: 'Copy secret', action: () => { copyText(r.value); toast('Copied', 'ok', 1200); } });
  if (tab === 'files') items.push({ label: 'Copy URL', action: () => { copyText(r.url); toast('Copied', 'ok', 1200); } });
  if (r.origin || r.url) items.push({ sep: true }, { label: 'Copy URL', action: () => { copyText(r.origin ? r.origin + (r.path || '') : r.url); toast('Copied', 'ok', 1200); } });
  if (r.host) items.push({ label: `Add ${r.host} to scope`, action: () => addToScope(r.host) });
  contextMenu(e.clientX, e.clientY, items.filter(Boolean));
}

function probeDialog(ids) {
  const writes = h('input', { type: 'checkbox' });
  const n = ids.length;
  modal({
    title: `Probe ${n} ${n === 1 ? 'item' : 'items'}`,
    width: 560,
    body: h('div', { class: 'ja-probe-dlg' },
      h('p', {}, 'Each one is sent once with your session (the latest Cookie / Authorization for that host in History), next to a made-up sibling path as a baseline, so a catch-all 200 or a blanket 401 doesn’t look like a hit.'),
      h('label', { class: 'ja-check' }, writes, h('span', {}, 'Include POST / PUT / PATCH and GraphQL mutations (may change data)')),
      h('p', { class: 'faint' }, 'DELETE is never sent automatically. Only hosts in scope are contacted.')),
    actions: [
      { label: 'Cancel', action: (c) => c() },
      { label: `Probe ${n}`, cls: 'primary', action: (c) => { c(); probe(ids, writes.checked); } },
    ],
  });
}

async function probe(ids, writes = false) {
  if (!ids.length) return;
  progressEl.hidden = false;
  progressText.textContent = `Probing… 0 / ${ids.length}`;
  setBusy(false, true);
  try {
    const s = await invoke('jsrecon_probe', { ids, writes });
    const bits = [s.open && `${s.open} answered`, s.exists && `${s.exists} exist (auth / input / errors)`, s.missing && `${s.missing} not there`, s.skipped && `${s.skipped} skipped`, s.failed && `${s.failed} failed`].filter(Boolean);
    toast(`Probe done — ${bits.join(', ') || 'nothing to do'}${s.stopped ? ' (stopped)' : ''}`, s.open || s.exists ? 'ok' : 'info', 6000);
  } catch (e) {
    toast(String(e), 'error');
  }
  progressEl.hidden = true;
  await reload();
  if (selected) select(selected);
}

async function fetchRefs() {
  const pending = data ? data.summary.pending : 0;
  const ok = await confirmDialog('Fetch source maps and lazy chunks?',
    `Belchy GETs the ${pending} source maps and JavaScript chunks the scripts reference but the browser never loaded, and tries <script>.map next to every script. Each one is analysed (lazy chunks often hold the admin screens). Only hosts in scope are contacted — with an empty scope, only the hosts the app’s own pages and scripts came from.`,
    { ok: 'Fetch' });
  if (!ok) return;
  progressEl.hidden = false;
  progressText.textContent = 'Fetching…';
  setBusy(true, false);
  try {
    const s = await invoke('jsrecon_fetch', { guessMaps: true });
    toast(`Fetched ${s.chunks} chunk${s.chunks === 1 ? '' : 's'} and ${s.maps} source map${s.maps === 1 ? '' : 's'} (${s.sources} original files)${s.endpoints ? ` — ${s.endpoints} new API calls` : ''}${s.out_of_scope ? ` · ${s.out_of_scope} out of scope` : ''}${s.stopped ? ' (stopped)' : ''}`, 'ok', 7000);
  } catch (e) {
    toast(String(e), 'error');
  }
  progressEl.hidden = true;
  reload();
}

async function rescan() {
  rescanning = true;
  progressEl.hidden = false;
  progressText.textContent = 'Analysing History…';
  rescanBtn.disabled = true;
  try {
    const n = await invoke('jsrecon_rescan');
    toast(`Analysed ${n} HTML / JavaScript response${n === 1 ? '' : 's'} from History`, 'ok', 4000);
  } catch (e) {
    toast(String(e), 'error');
  }
  rescanning = false;
  rescanBtn.disabled = false;
  progressEl.hidden = true;
  reload();
}

function exportRows(fmt) {
  const rows = rowsFor(tab);
  const cols = tables[tab].columns.filter((c) => !c.hidden && c.key !== 'score');
  const val = (c, r) => {
    if (c.key === 'tags') return (r.tags || []).join(' ');
    if (c.key === 'probe') return r.probe ? r.probe.verdict : '';
    if (c.key === 'params') return [r.query.length && 'query: ' + r.query.join(' '), r.body.length && 'body: ' + r.body.join(' '), r.headers.length && 'headers: ' + r.headers.join(' ')].filter(Boolean).join('; ');
    if (c.key === 'value') return r.origin ? r.origin + r.path : r.value;
    if (c.get) return String(c.get(r) ?? '');
    const v = r[c.key];
    return Array.isArray(v) ? v.join(', ') : String(v ?? '');
  };
  let out;
  if (fmt === 'csv') {
    const q = (s) => { s = String(s); if (/^[=+\-@]/.test(s)) s = "'" + s; return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s; };
    out = [cols.map((c) => q(c.label)).join(','), ...rows.map((r) => cols.map((c) => q(val(c, r))).join(','))].join('\n');
  } else {
    const cell = (s) => String(s).replace(/\|/g, '\\|').replace(/\n/g, ' ');
    out = `| ${cols.map((c) => c.label).join(' | ')} |\n|${cols.map(() => '---').join('|')}|\n` + rows.map((r) => `| ${cols.map((c) => cell(val(c, r))).join(' | ')} |`).join('\n');
  }
  copyText(out);
  toast(`Copied ${rows.length} row${rows.length === 1 ? '' : 's'} as ${fmt === 'csv' ? 'CSV' : 'Markdown'}`, 'ok', 2000);
}

// ---- page ------------------------------------------------------------------------------------

export function init(el) {
  root = el;
  makeTables();
  const seg = h('div', { class: 'seg seg-lg ja-tabs' });
  for (const [k, label] of TABS) {
    segBtns[k] = h('button', { 'data-t': k, onclick: () => { tab = k; save('ja-tab', k); selected = null; detail = null; refreshDetailHead(); render(); } }, label, h('span', { class: 'seg-badge', hidden: true }));
    seg.append(segBtns[k]);
  }
  hostSel = h('select', { class: 'input sm ja-host', title: 'Host' });
  hostSel.addEventListener('change', () => { host = hostSel.value; render(); });
  const filterIn = h('input', { class: 'input sm ja-filter', placeholder: 'Filter (path, tag, file, body key…)', spellcheck: 'false' });
  filterIn.addEventListener('input', debounce(() => { filter = filterIn.value.trim().toLowerCase(); render(); }, 150));
  neverChip = h('button', { class: 'chip-toggle sm', title: 'Only what the code can call but nobody requested yet', onclick: () => { onlyNever = !onlyNever; save('ja-never', onlyNever); render(); } }, 'Never requested');
  privChip = h('button', { class: 'chip-toggle sm', title: 'Only admin-named or role-gated items', onclick: () => { onlyPriv = !onlyPriv; save('ja-priv', onlyPriv); render(); } }, 'Privileged');
  rescanBtn = h('button', { class: 'btn sm', title: 'Analyse every HTML / JavaScript response already in History', onclick: rescan }, iconEl('refresh'), h('span', {}, 'Analyze History'));
  fetchBtn = h('button', { class: 'btn sm', title: 'GET the source maps and lazy chunks the scripts reference (in scope only)', onclick: fetchRefs }, iconEl('download'), h('span', {}, 'Fetch maps & chunks'), h('span', { class: 'seg-badge', hidden: true }));
  probeBtn = h('button', { class: 'btn sm', title: 'Send each never-requested item in this list once and record whether it exists', onclick: () => { const ids = rowsFor(tab).filter((r) => r.status && r.status !== 'requested' && r.status !== 'loaded').map((r) => r.id); if (!ids.length || !(tab === 'endpoints' || tab === 'gql')) { toast(tab === 'endpoints' || tab === 'gql' ? 'Nothing un-requested in this list' : 'Probing works on API calls and GraphQL', 'info'); return; } probeDialog(ids); } }, iconEl('crosshair'), h('span', {}, 'Probe…'));
  const exportBtn = h('button', { class: 'btn ghost sm', title: 'Copy this list', onclick: (e) => { const r = e.currentTarget.getBoundingClientRect(); contextMenu(r.left, r.bottom + 4, [{ label: 'Copy as CSV', action: () => exportRows('csv') }, { label: 'Copy as Markdown table', action: () => exportRows('md') }]); } }, iconEl('copy'), h('span', {}, 'Export'));
  const clearBtn = h('button', { class: 'btn ghost sm', onclick: async () => { if (await confirmDialog('Clear JS analyzer results?', 'Everything found in JavaScript is removed. It comes back as you browse, or with Analyze History.', { ok: 'Clear', danger: true })) { await invoke('jsrecon_clear'); selected = null; refreshDetailHead(); reload(); } } }, 'Clear');
  const toolbar = h('div', { class: 'toolbar ja-toolbar' }, seg, h('div', { class: 'spacer' }), rescanBtn, fetchBtn, probeBtn, exportBtn, clearBtn);
  summaryEl = h('div', { class: 'ja-summary' });
  const filterBar = h('div', { class: 'toolbar ja-filterbar' }, hostSel, filterIn, neverChip, privChip, summaryEl);
  progressText = h('span', {});
  progressEl = h('div', { class: 'ja-progress', hidden: true }, h('span', { class: 'ja-spin' }), progressText, h('button', { class: 'btn ghost sm', onclick: () => invoke('jsrecon_stop') }, 'Stop'));

  // detail
  factsEl = h('div', { class: 'ja-facts' });
  codeEl = h('pre', { class: 'ja-code', hidden: true });
  actsEl = h('div', { class: 'ja-acts' });
  reqPane = createMessagePane({ title: 'Request', waiting: 'Nothing to show yet', empty: 'Select an item to see the code it came from and the request it makes', storeKey: 'ja-req', renderable: true, menu: (e) => viewerMenu(e, { pane: reqPane, kind: side === 'probe' ? 'response' : 'request', target: () => (detail ? detail.target : null) }) });
  msgSeg = h('div', { class: 'seg ja-side', hidden: true },
    h('button', { 'data-m': 'request', class: 'on', onclick: () => { side = 'request'; showSide(); } }, 'Request'),
    h('button', { 'data-m': 'probe', onclick: () => { side = 'probe'; showSide(); } }, 'Probe response'));
  for (const t of Object.values(tables)) t.link((s) => { if (tables[tab] === t) reqPane.setWaiting(s === 'busy' ? 'idle' : s); });
  const ph = reqPane.el.querySelector('.pane-head');
  if (ph) ph.append(msgSeg);
  detailEl = h('div', { class: 'card ja-detail empty' }, factsEl, codeEl, actsEl, reqPane.el);

  const tablesEl = h('div', { class: 'card ja-tables' }, ...TABS.map(([k]) => tables[k].el));
  root.append(h('div', { class: 'ja-page' }, toolbar, filterBar, progressEl, split([tablesEl, detailEl], { dir: 'h', key: 'ja-main', initial: 0.58, min: 320 })));

  listen('jsrecon:changed', debounce(() => { if (root.closest('.view.active')) reload(); }, 700));
  listen('jsrecon:progress', (p) => {
    progressEl.hidden = false;
    if (p.phase === 'fetch') progressText.textContent = `Fetching maps & chunks… ${p.done} fetched, ${p.left} left — ${p.url ? p.url.replace(/^https?:\/\/[^/]+/, '') : ''}`;
    else if (p.phase === 'probe') progressText.textContent = `Probing… ${p.done} / ${p.total}`;
    else if (p.phase === 'rescan') progressText.textContent = `Analysing History… ${p.done} / ${p.total}`;
    if (p.done >= (p.total || Infinity)) setTimeout(() => { if (!busy.fetching && !busy.probing && !rescanning) progressEl.hidden = true; }, 400);
  });
  render();
}

export function show() {
  reload();
}

// for tests
export const _state = () => ({ data, tab, selected, detail });
