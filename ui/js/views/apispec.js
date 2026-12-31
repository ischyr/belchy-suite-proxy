// API. Endpoints (apiendpoints.js: import an API file, try and test what is in it), Compare
// (apicompare.js), Crawl (apicrawl.js), Missing squares (apigrid.js), Right order
// (apiorder.js), Learn an endpoint (apilearn.js) and
// From traffic, below: an OpenAPI 3 document built from what you browsed — templated paths, parameters with
// inferred types, JSON schemas, auth schemes and (masked) examples. Export it for the report, or
// send an endpoint's real request to Repeater / Fuzzer, or run the Auth matrix on endpoints.
import { h, toast, split, debounce, esc, toggleSwitch, contextMenu, copyText } from '../util.js';
import * as es from '../emptystate.js';
import { iconEl, icon } from '../icons.js';
import { VTable } from '../vtable.js';
import { invoke } from '../api.js';
import { state } from '../store.js';
import { sendToRepeater, sendToFuzzer, sendToApiLearn, runAuthMatrix, saveText } from '../actions.js';
import { on, emit } from '../store.js';
import { ctx, onCtx, sourceBar, loadDoc, openSeen } from '../apictx.js';
import { createEndpointsView } from '../apiendpoints.js';
import { createCompareView } from '../apicompare.js';
import { createOrderView } from '../apiorder.js';
import { createLearnView } from '../apilearn.js';
import { createCrawlView } from '../apicrawl.js';
import { createGridView } from '../apigrid.js';

let opts = { hosts: [], in_scope_only: true, include_pages: false, title: '' };
let result = null;
let selected = null;
let query = '';
let fmt = 'yaml';
let table, hostsEl, statsEl, detailEl, specEl, tabSeg, genBtn, scopeSw, pagesSw;
let tab = 'operation';
let setMode = () => {};
let showing = () => {};

const METHOD_CLS = { GET: 'm-get', POST: 'm-post', PUT: 'm-put', PATCH: 'm-patch', DELETE: 'm-delete' };

function hostCounts() {
  const m = new Map();
  for (const r of state.rows || []) m.set(r.host, (m.get(r.host) || 0) + 1);
  return [...m.entries()].sort((a, b) => b[1] - a[1]);
}

function renderHosts() {
  hostsEl.textContent = '';
  const hosts = hostCounts().slice(0, 40);
  if (!hosts.length) { hostsEl.append(h('span', { class: 'faint' }, 'No traffic yet — browse the target through Belchy first.')); return; }
  hostsEl.append(h('span', { class: 'as-hosts-l' }, opts.hosts.length ? 'Hosts:' : (opts.in_scope_only ? 'All in-scope hosts, or pick:' : 'All hosts, or pick:')));
  for (const [host, n] of hosts) {
    const on = opts.hosts.includes(host);
    const b = h('button', { class: 'chip-toggle sm' + (on ? ' on' : ''), title: `${n} requests` }, host, h('span', { class: 'as-n' }, ` ${n}`));
    b.addEventListener('click', () => { opts.hosts = on ? opts.hosts.filter((x) => x !== host) : [...opts.hosts, host]; renderHosts(); });
    hostsEl.append(b);
  }
}

async function generate() {
  genBtn.disabled = true;
  statsEl.textContent = 'Building…';
  try {
    result = await invoke('apispec_build', { options: opts });
    selected = null;
    const n = result.endpoints.length;
    statsEl.textContent = n ? `${n} endpoint${n === 1 ? '' : 's'} on ${result.servers.length} server${result.servers.length === 1 ? '' : 's'} · from ${result.entries_used.toLocaleString()} requests` : 'No API endpoints found (only JSON / XML / form traffic and non-GET requests count — turn on “Include pages” for everything).';
    renderTable();
    renderDetail();
  } catch (e) {
    statsEl.textContent = '';
    toast(String(e), 'error', 6000);
  } finally {
    genBtn.disabled = false;
  }
}

function renderTable() {
  const rows = (result?.endpoints || []).filter((e) => !query || `${e.method} ${e.server}${e.path}`.toLowerCase().includes(query)).map((e, i) => ({ ...e, id: e.key, _i: i }));
  table.setData(rows);
}

function schemaText(s, depth = 0) {
  if (!s || typeof s !== 'object') return '';
  const pad = '  '.repeat(depth);
  if (s.type === 'object' && s.properties) {
    const req = new Set(s.required || []);
    return Object.entries(s.properties).map(([k, v]) => {
      const t = v.type || (v.oneOf ? v.oneOf.map((x) => x.type).join(' | ') : 'any');
      const extra = [v.format, v.nullable ? 'nullable' : null].filter(Boolean).join(', ');
      const line = `${pad}${k}${req.has(k) ? '' : '?'}: ${t}${t === 'array' && v.items?.type ? `<${v.items.type}>` : ''}${extra ? `  (${extra})` : ''}`;
      const child = v.type === 'object' ? schemaText(v, depth + 1) : v.type === 'array' && v.items?.type === 'object' ? schemaText(v.items, depth + 1) : '';
      return child ? `${line}\n${child}` : line;
    }).join('\n');
  }
  return `${pad}${s.type || 'any'}${s.format ? ` (${s.format})` : ''}`;
}

function renderDetail() {
  tabSeg.querySelectorAll('button').forEach((b) => b.classList.toggle('on', b.dataset.t === tab));
  detailEl.hidden = tab !== 'operation';
  specEl.hidden = tab !== 'spec';
  if (tab === 'spec') {
    specEl.value = result ? (fmt === 'yaml' ? result.yaml : result.json) : '';
    return;
  }
  detailEl.textContent = '';
  const e = selected;
  if (!e) { detailEl.append(es.note(result?.endpoints.length ? 'Select an endpoint' : es.idle('Nothing to show yet'))); return; }
  const op = e.operation || {};
  const params = op.parameters || [];
  detailEl.append(
    h('div', { class: 'as-op-h' }, h('span', { class: 'as-m ' + (METHOD_CLS[e.method] || '') }, e.method), h('span', { class: 'mono as-op-path' }, e.path), h('span', { class: 'faint mono' }, e.server)),
    h('div', { class: 'as-meta faint' }, `${e.samples} sample${e.samples === 1 ? '' : 's'} · statuses ${e.statuses.join(', ') || '—'} · auth: ${e.auth.length ? e.auth.join(', ') : 'none seen'}`),
    h('div', { class: 'row as-acts' },
      h('button', { class: 'btn sm', onclick: () => sendToRepeater(e.history_ids[e.history_ids.length - 1]) }, iconEl('repeater'), 'Repeater'),
      h('button', { class: 'btn sm', onclick: () => sendToFuzzer(e.history_ids[e.history_ids.length - 1]) }, iconEl('crosshair'), 'Fuzzer'),
      h('button', { class: 'btn sm', onclick: () => runAuthMatrix([e.history_ids[e.history_ids.length - 1]]) }, iconEl('matrix'), 'Auth matrix'),
      h('button', { class: 'btn ghost sm', onclick: () => { copyText(JSON.stringify({ [e.path]: { [e.method.toLowerCase()]: op } }, null, 2)); toast('Operation copied', 'ok', 1000); } }, iconEl('copy'), 'Copy operation')),
  );
  if (params.length) {
    detailEl.append(h('div', { class: 'as-sec-h' }, 'Parameters'), h('div', { class: 'as-params' },
      h('div', { class: 'as-prow as-phead' }, h('span', {}, 'Name'), h('span', {}, 'In'), h('span', {}, 'Type'), h('span', {}, 'Required'), h('span', {}, 'Example')),
      ...params.map((p) => h('div', { class: 'as-prow' }, h('span', { class: 'mono' }, p.name), h('span', { class: 'faint' }, p.in), h('span', { class: 'mono' }, `${p.schema?.type || ''}${p.schema?.format ? ` (${p.schema.format})` : ''}`), h('span', {}, p.required ? 'yes' : ''), h('span', { class: 'mono faint as-ex', title: String(p.example ?? '') }, String(p.example ?? ''))))));
  }
  if (op.requestBody) {
    for (const [mime, c] of Object.entries(op.requestBody.content || {})) {
      detailEl.append(h('div', { class: 'as-sec-h' }, 'Request body ', h('span', { class: 'faint mono' }, mime)),
        h('pre', { class: 'as-pre mono' }, schemaText(c.schema) || '(no schema)'),
        c.example !== undefined ? h('details', { class: 'as-ex-box' }, h('summary', {}, 'Example (secrets masked)'), h('pre', { class: 'as-pre mono' }, typeof c.example === 'string' ? c.example : JSON.stringify(c.example, null, 2))) : null);
    }
  }
  detailEl.append(h('div', { class: 'as-sec-h' }, 'Responses'));
  for (const [status, r] of Object.entries(op.responses || {})) {
    const content = Object.entries(r.content || {});
    detailEl.append(h('div', { class: 'as-resp' },
      h('div', {}, h('span', { class: 'mono as-status s' + String(status)[0] }, status), ` ${r.description || ''}`, content.length ? h('span', { class: 'faint mono' }, `  ${content.map(([m]) => m).join(', ')}`) : null),
      ...content.filter(([, c]) => c.schema && c.schema.type === 'object' || c.schema?.type === 'array').map(([, c]) => h('pre', { class: 'as-pre mono' }, c.schema.type === 'array' ? `array of\n${schemaText(c.schema.items || {}, 1)}` : schemaText(c.schema)))));
  }
}

function rowMenu(e, ev) {
  const last = e.history_ids[e.history_ids.length - 1];
  contextMenu(ev.clientX, ev.clientY, [
    { header: `${e.method} ${e.path}` },
    { label: 'Send to Repeater', action: () => sendToRepeater(last) },
    { label: 'Send to Fuzzer', action: () => sendToFuzzer(last) },
    { label: 'Run Auth matrix on this endpoint', action: () => runAuthMatrix([last]) },
    { label: 'Learn what this endpoint needs', action: () => sendToApiLearn(last) },
    { label: 'Copy path', action: () => copyText(e.path) },
  ]);
}

export function init(root) {
  hostsEl = h('div', { class: 'as-hosts' });
  statsEl = h('span', { class: 'faint as-stats' });
  genBtn = h('button', { class: 'btn primary sm', onclick: generate }, iconEl('play'), 'Generate spec');
  scopeSw = toggleSwitch('In-scope only', opts.in_scope_only, (v) => { opts.in_scope_only = v; renderHosts(); });
  pagesSw = toggleSwitch('Include pages (not only API calls)', opts.include_pages, (v) => { opts.include_pages = v; });
  const titleIn = h('input', { class: 'input sm', placeholder: 'Title (optional)', spellcheck: 'false', style: { width: '220px' } });
  titleIn.addEventListener('input', () => { opts.title = titleIn.value; });
  const exportBtn = (label, f) => h('button', { class: 'btn ghost sm', disabled: false, onclick: () => {
    if (!result?.endpoints.length) return toast('Generate the spec first', 'warn');
    saveText(f === 'yaml' ? 'openapi.yaml' : 'openapi.json', f === 'yaml' ? result.yaml : result.json);
  } }, iconEl('download'), label);

  const top = h('div', { class: 'card as-top' },
    h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Source'), h('div', { class: 'spacer' }), statsEl, exportBtn('YAML', 'yaml'), exportBtn('JSON', 'json'),
      h('button', { class: 'btn ghost sm', title: 'Run the Auth matrix on one request per endpoint', onclick: () => {
        const ids = (result?.endpoints || []).map((e) => e.history_ids[e.history_ids.length - 1]);
        if (!ids.length) return toast('Generate the spec first', 'warn');
        runAuthMatrix(ids);
      } }, iconEl('matrix'), 'Auth matrix on all')),
    h('div', { class: 'card-body as-top-body' }, h('div', { class: 'row as-ctl' }, genBtn, scopeSw, pagesSw, titleIn), hostsEl));

  const searchIn = h('input', { class: 'input sm', placeholder: 'Filter endpoints', spellcheck: 'false', style: { width: '240px' } });
  searchIn.addEventListener('input', debounce(() => { query = searchIn.value.trim().toLowerCase(); renderTable(); }, 120));
  table = new VTable({
    columns: [
      { key: 'method', label: 'Method', width: 70, html: (r) => `<span class="as-m ${METHOD_CLS[r.method] || ''}">${esc(r.method)}</span>` },
      { key: 'path', label: 'Path', width: 360, html: (r) => esc(r.path).replace(/\{([^}]+)\}/g, '<span class="as-param">{$1}</span>'), title: (r) => r.server + r.path },
      { key: 'server', label: 'Server', width: 200 },
      { key: 'samples', label: 'Samples', width: 70, align: 'right' },
      { key: 'statuses', label: 'Statuses', width: 110, get: (r) => r.statuses.join(', ') },
      { key: 'params', label: 'Params', width: 64, align: 'right' },
      { key: 'auth', label: 'Auth', width: 160, get: (r) => r.auth.join(', ') },
    ],
    sort: { key: 'path', dir: 1 },
    storeKey: 'apispec',
    empty: () => (!result ? es.idle('Not generated yet', 'Press Generate spec to build an OpenAPI document from the traffic in History.', 'file')
      : result.endpoints.length ? es.noMatch() : es.done('No API endpoints found', 'Only JSON, XML and form traffic counts. Browse the app, then generate again.', 'file')),
    onSelect: (r) => { selected = result.endpoints.find((e) => e.key === r.key); tab = 'operation'; renderDetail(); },
    onContext: (r, ev) => rowMenu(result.endpoints.find((e) => e.key === r.key), ev),
  });
  const list = h('div', { class: 'card' }, h('div', { class: 'filter-bar' }, h('span', { class: 'filter-icon', html: icon('scope') }), searchIn), table.el);

  tabSeg = h('div', { class: 'seg' },
    h('button', { 'data-t': 'operation', onclick: () => { tab = 'operation'; renderDetail(); } }, 'Endpoint'),
    h('button', { 'data-t': 'spec', onclick: () => { tab = 'spec'; renderDetail(); } }, 'Full spec'));
  const fmtSeg = h('div', { class: 'seg' }, ['yaml', 'json'].map((f) => h('button', { class: f === fmt ? 'on' : '', onclick: (ev) => { fmt = f; fmtSeg.querySelectorAll('button').forEach((b) => b.classList.toggle('on', b === ev.currentTarget)); tab = 'spec'; renderDetail(); } }, f.toUpperCase())));
  detailEl = h('div', { class: 'as-detail' });
  specEl = h('textarea', { class: 'textarea as-spec', readonly: true, spellcheck: 'false', hidden: true, placeholder: 'Not generated yet' });
  const right = h('div', { class: 'card as-right' }, h('div', { class: 'card-head' }, tabSeg, h('div', { class: 'spacer' }), fmtSeg), h('div', { class: 'card-body as-right-body' }, detailEl, specEl));

  const spec = h('div', { class: 'as-page' }, top, split([list, right], { dir: 'h', key: 'apispec-h', initial: 0.55 }));
  renderHosts();
  renderDetail();

  const learn = createLearnView();
  const go = {
    learn: (target, text) => { setMode('learn'); learn.load(target, text); },
    order: (keys) => { setMode('order'); order.choose(keys); },
    view: (v) => emit('navigate', v),
    source: () => bar.refresh(),
  };
  const endpoints = createEndpointsView(go);
  const compare = createCompareView(go);
  const order = createOrderView(go);
  const crawl = createCrawlView();
  const squares = createGridView();
  const bar = sourceBar();
  const MODES = [['endpoints', 'list', 'Endpoints', endpoints.el, endpoints], ['spec', 'file', 'From traffic', spec], ['compare', 'comparer', 'Compare with a file', compare.el, compare], ['crawl', 'radar', 'Crawl', crawl.el, crawl], ['squares', 'matrix', 'Missing squares', squares.el, squares], ['order', 'swap', 'Right order', order.el, order], ['learn', 'spark', 'Learn an endpoint', learn.el, learn]];
  const subs = MODES.map(([m, , , el]) => h('div', { class: 'subview', 'data-m': m }, el));
  const seg = h('div', { class: 'seg seg-lg' }, MODES.map(([m, ic, label]) => h('button', { 'data-m': m, onclick: () => setMode(m) }, iconEl(ic), label)));
  let mode = 'endpoints';
  setMode = (m) => {
    mode = m;
    seg.querySelectorAll('button').forEach((b) => b.classList.toggle('on', b.dataset.m === m));
    subs.forEach((s) => s.classList.toggle('active', s.dataset.m === m));
    showBar();
    showing();
  };
  const showBar = () => { bar.el.hidden = mode === 'spec' || mode === 'learn' || (mode === 'endpoints' && !ctx.doc); };
  onCtx(showBar);
  showing = () => {
    if (!bar.el.hidden) bar.refresh();
    MODES.find((x) => x[0] === mode)[4]?.show();
  };
  root.append(h('div', { class: 'toolbar' }, seg), bar.el, h('div', { class: 'subviews' }, ...subs));
  seg.firstChild.classList.add('on');
  subs[0].classList.add('active');
  showBar();
  on('send:api-learn', ({ target, text }) => { emit('navigate', 'apispec'); go.learn(target, text); });
  on('api:mode', (m) => { emit('navigate', 'apispec'); setMode(m); });
  on('api:import', ({ id }) => { emit('navigate', 'apispec'); setMode('endpoints'); openSeen(id); });
}

export function paletteActions() {
  return [
    { label: 'API: endpoints', keywords: 'openapi swagger postman insomnia har import file try send test', action: () => setMode('endpoints') },
    { label: 'API: from traffic', keywords: 'openapi swagger generate spec', action: () => setMode('spec') },
    { label: 'API: compare with a file', keywords: 'openapi swagger postman undocumented never called', action: () => setMode('compare') },
    { label: 'API: crawl', keywords: 'crawler spider follow ids links discover endpoints new', action: () => setMode('crawl') },
    { label: 'API: missing squares', keywords: 'methods grid resources get post put patch delete options allow', action: () => setMode('squares') },
    { label: 'API: right order', keywords: 'ids chain sequence create fresh', action: () => setMode('order') },
    { label: 'API: learn an endpoint', keywords: 'errors required fields unknown', action: () => setMode('learn') },
  ];
}

export function show() {
  renderHosts();
  if (table) table.schedule();
  loadDoc();
  showing();
}
