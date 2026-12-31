// Bypasser — 403/401 forbidden-bypass tester, laid out like Intruder: a request to test and a
// table of every path/header/method variant, with each result streaming in live as it is tried.
import { h, toast, split, statusClass, fmtBytes, contextMenu, copyText } from '../util.js';
import * as es from '../emptystate.js';
import { iconEl } from '../icons.js';
import { createEditor, createMessagePane } from '../editor.js';
import { VTable } from '../vtable.js';
import { invoke, listen } from '../api.js';
import { on, emit } from '../store.js';
import { sendRequestToRepeater } from '../actions.js';
import { viewerMenu } from '../menus.js';

let reqEd, hostIn, runBtn, stopBtn, statusEl, progressBar, table, reqPane, respPane;
let target = { host: '', port: 80, tls: false };
let rows = [];
let currentRun = 0;
let total = 0;
let running = false;

function parseTarget(url) {
  try {
    const u = new URL(url.includes('://') ? url : 'http://' + url);
    return { host: u.hostname, port: +u.port || (u.protocol === 'https:' ? 443 : 80), tls: u.protocol === 'https:' };
  } catch {
    return null;
  }
}

function hostUrl(t) {
  const def = t.tls ? 443 : 80;
  return `${t.tls ? 'https' : 'http'}://${t.host}${t.port && t.port !== def ? ':' + t.port : ''}`;
}

function setRunning(on) {
  running = on;
  runBtn.disabled = on;
  stopBtn.hidden = !on;
  table?.refreshEmpty();
}

function renderStatus(done) {
  const base = rows.find((r) => r.technique === 'Original request');
  const hits = rows.filter((r) => r.bypassed).length;
  const pct = total ? Math.min(100, Math.round((rows.length / total) * 100)) : 0;
  progressBar.style.width = pct + '%';
  progressBar.parentElement.classList.toggle('done', done || !running);
  progressBar.parentElement.style.visibility = total ? '' : 'hidden';
  statusEl.textContent = '';
  if (running && !done) {
    statusEl.append(
      h('span', {}, `Trying ${rows.length} / ${total}`),
      h('span', { class: 'byp-sep' }, '·'),
      h('span', { class: hits ? 'byp-hits' : 'faint' }, `${hits} bypass${hits === 1 ? '' : 'es'}`));
  } else {
    statusEl.append(
      h('span', {}, 'Baseline'),
      h('span', { class: 'byp-status ' + statusClass(base && base.status) }, base && base.status != null ? String(base.status) : 'error'),
      h('span', { class: 'byp-sep' }, '·'),
      h('span', { class: hits ? 'byp-hits' : 'faint' }, `${hits} possible bypass${hits === 1 ? '' : 'es'}`),
      h('span', { class: 'byp-sep' }, '·'),
      h('span', { class: 'faint' }, `${Math.max(0, rows.length - 1)} techniques`));
  }
}

async function run() {
  const t = parseTarget(hostIn.value.trim());
  if (!t || !t.host) return toast('Enter a target like http://host:port', 'warn');
  const req = reqEd.value.trim();
  if (!req) return toast('Paste the 403/401 request first', 'warn');
  target = t;
  try {
    const start = await invoke('bypass_run', { target, request: req });
    currentRun = start.id;
    total = start.total || 0;
    rows = [];
    table.setData([]);
    reqPane.setEmpty('Select a result');
    respPane.setEmpty('Select a result');
    setRunning(true);
    renderStatus(false);
  } catch (e) {
    toast(String(e), 'error', 6000);
  }
}

async function stop() {
  await invoke('bypass_stop').catch(() => {});
  setRunning(false);
  renderStatus(true);
}

// each variant streams in as a bypass:row event
function onRow(p) {
  if (p.id !== currentRun) return;
  if (p.total) total = p.total;
  if (p.done) {
    setRunning(false);
    renderStatus(true);
    return;
  }
  if (!p.row) return;
  rows.push({ ...p.row, id: p.row.idx });
  table.setData(rows);
  if (p.row.idx === 0) table.select(0, true); // show the baseline the moment it lands
  renderStatus(false);
}

let token = 0;
async function showRow(row) {
  const my = ++token;
  const v = await invoke('bypass_get', { idx: row.idx });
  if (my !== token || !v) return;
  reqPane.setMessage(v.request, { title: 'Request', meta: fmtBytes(v.request.size) });
  if (v.response) respPane.setMessage(v.response, { title: 'Response', meta: `${v.row.status ?? ''} · ${fmtBytes(v.response.size)}` });
  else respPane.setEmpty(v.row.error || 'No response');
}

function rowMenu(row, e) {
  contextMenu(e.clientX, e.clientY, [
    { header: row.technique },
    { label: 'Send to Repeater', action: async () => { const v = await invoke('bypass_get', { idx: row.idx }); v && sendRequestToRepeater(target, v.request.raw, row.technique.slice(0, 40)); } },
    { label: 'Copy request', action: async () => { const v = await invoke('bypass_get', { idx: row.idx }); v && copyText(v.request.raw); } },
  ]);
}

export function init(root) {
  hostIn = h('input', { class: 'input sm', placeholder: 'http://host:port', spellcheck: 'false', style: { width: '240px' } });
  reqEd = createEditor({ mode: 'http', placeholder: 'Paste the forbidden (403/401) request here, then Run bypass…' });
  runBtn = h('button', { class: 'btn primary', onclick: run }, iconEl('crosshair'), 'Run bypass');
  stopBtn = h('button', { class: 'btn danger', hidden: true, onclick: stop }, iconEl('stop'), 'Stop');
  statusEl = h('span', { class: 'byp-status-line' });
  progressBar = h('div');

  const configCard = h('div', { class: 'card byp-config' },
    h('div', { class: 'card-head' },
      h('span', { class: 'card-title' }, 'Request to test'),
      h('div', { class: 'spacer' }),
      h('label', { class: 'byp-target' }, 'Target', hostIn),
      stopBtn, runBtn),
    h('div', { class: 'byp-req' }, reqEd.el));

  table = new VTable({
    columns: [
      { key: 'flag', label: '', width: 6, cls: (r) => 'byp-flag ' + (r.bypassed ? 'hit' : r.technique === 'Original request' ? 'base' : ''), html: () => '' },
      { key: 'technique', label: 'Technique', width: 460, title: (r) => r.technique },
      { key: 'status', label: 'Status', width: 80, html: (r) => (r.error ? '<span class="dim">err</span>' : `<span class="${statusClass(r.status)}">${r.status ?? ''}</span>`), sortGet: (r) => r.status || 0 },
      { key: 'length', label: 'Length', width: 100, get: (r) => (r.length != null ? fmtBytes(r.length) : ''), sortGet: (r) => r.length || 0 },
    ],
    sort: { key: 'idx', dir: 1 },
    storeKey: 'bypass',
    empty: () => (running ? es.busy() : es.idle('Not started yet', 'Load a forbidden (403 / 401) request above, then press Run bypass.', 'bypass')),
    onSelect: showRow,
    onContext: rowMenu,
    rowClass: (r) => (r.bypassed ? 'byp-row-hit' : ''),
  });
  const tableCard = h('div', { class: 'card' },
    h('div', { class: 'card-head results-head' }, h('span', { class: 'card-title' }, 'Results'), h('div', { class: 'progress byp-progress' }, progressBar), statusEl),
    table.el);

  reqPane = createMessagePane({ title: 'Request', empty: 'Select a result', storeKey: 'byp-req', menu: (e) => viewerMenu(e, { pane: reqPane, kind: 'request', pair: () => respPane, target: () => target }) });
  respPane = createMessagePane({ title: 'Response', empty: 'Select a result', storeKey: 'byp-resp', renderable: true, menu: (e) => viewerMenu(e, { pane: respPane, kind: 'response', pair: () => reqPane, request: () => reqPane.text(), target: () => target }) });
  table.link(reqPane, respPane);
  const detail = h('div', { class: 'card byp-detail' }, split([reqPane.el, respPane.el], { dir: 'h', key: 'byp-msg' }));

  const bottom = split([tableCard, detail], { dir: 'v', key: 'byp-v', initial: 0.46 });
  root.append(h('div', { class: 'byp-page' }, configCard, bottom));

  listen('bypass:row', onRow);
  on('send:bypasser', ({ target: t, text }) => {
    target = t;
    hostIn.value = hostUrl(t);
    reqEd.value = text;
    emit('navigate', 'bypasser');
    // loaded, not run — the user starts it with the Run bypass button
  });
}

export function show() {
  if (table) table.schedule?.();
}
