// Files: every file and endpoint seen across proxied traffic, de-duplicated — and, for any path,
// the likely absolute filesystem paths (web-root layouts + hostname). When you find a path
// traversal / LFI that wants an absolute path, select the file and you get a ready candidate list
// to copy, save as a wordlist, or send to Intruder as the payload set for the vulnerable parameter.
import { h, split, debounce, statusClass, fmtBytes, copyText, toast, store, save, contextMenu, esc } from '../util.js';
import * as es from '../emptystate.js';
import { iconEl } from '../icons.js';
import { invoke, listen } from '../api.js';
import { emit } from '../store.js';
import { VTable } from '../vtable.js';
import { addToScope } from '../actions.js';

let root, table, hostSel, filterIn, dirsSw, countEl, panelEl;
let rows = [], selected = null;
let os = store('files-os', 'both');
let appendVal = '';
let curPaths = [];

function filtered() {
  const f = filterIn.value.trim().toLowerCase();
  const host = hostSel.value;
  const dirs = dirsSw.checked;
  return rows.filter((r) => (!host || r.host === host) && (dirs || !r.dir) && (!f || `${r.path} ${r.host} ${r.mime}`.toLowerCase().includes(f)));
}

async function reload() {
  try { rows = await invoke('files_list'); } catch { rows = []; }
  // host dropdown
  const hosts = [...new Set(rows.map((r) => r.host))].sort();
  const cur = hostSel.value;
  hostSel.textContent = '';
  hostSel.append(h('option', { value: '' }, 'All hosts'));
  for (const x of hosts) hostSel.append(h('option', { value: x }, x));
  hostSel.value = hosts.includes(cur) ? cur : '';
  render();
}

function render() {
  const data = filtered();
  table.setData(data);
  countEl.textContent = `${data.length} of ${rows.length}`;
  if (selected && !data.some((r) => r.url === selected.url)) { /* keep selection panel */ }
}

function selectFile(r) { selected = r; renderPanel(); }

async function renderPanel() {
  panelEl.textContent = '';
  if (!selected) {
    panelEl.append(es.note(es.idle(rows.length ? 'Select a file or directory' : 'Nothing to show yet', ['Pick a file on the left to get its likely ', h('b', {}, 'absolute filesystem paths'), ' (from the common web-root layouts and the site hostname) to try against a path-traversal / LFI parameter.'])));
    return;
  }
  const sep = ''; // computed per-path below
  const osSeg = h('div', { class: 'seg flog-os' },
    ...[['both', 'Both'], ['linux', 'Linux'], ['windows', 'Windows']].map(([k, label]) =>
      h('button', { class: os === k ? 'on' : '', onclick: () => { os = k; save('files-os', k); renderPanel(); } }, label)));
  const appendIn = h('input', { class: 'input sm', placeholder: 'append, e.g. shell.php', value: appendVal, spellcheck: 'false' });
  appendIn.addEventListener('input', debounce(() => { appendVal = appendIn.value.trim(); fillList(); }, 150));

  const header = h('div', { class: 'flog-ph' },
    h('div', { class: 'flog-ph-top' }, h('span', { class: 'flog-ph-title' }, 'Filesystem path candidates'), h('div', { class: 'spacer' }), osSeg),
    h('div', { class: 'flog-ph-url mono', title: selected.url }, selected.url),
    h('div', { class: 'flog-ph-ctl' }, h('span', { class: 'flog-lbl' }, 'Append'), appendIn,
      h('div', { class: 'spacer' }),
      h('button', { class: 'btn sm', onclick: copyAll }, iconEl('copy'), 'Copy all'),
      h('button', { class: 'btn sm', onclick: saveWordlist }, iconEl('download'), 'Save as wordlist'),
      h('button', { class: 'btn primary sm', title: 'Load these as the Intruder payload set for your LFI parameter', onclick: toIntruder }, iconEl('intruder'), 'Send to Intruder')));
  const list = h('div', { class: 'flog-cands' });
  panelEl.append(header, list);

  async function fillList() {
    let cands = [];
    try { cands = await invoke('files_candidates', { path: selected.path, host: selected.host, os }); } catch { cands = []; }
    curPaths = cands.map((c) => {
      let p = c.path;
      if (appendVal) p += (p.includes('\\') ? '\\' : '/') + appendVal.replace(/^[\\/]+/, '');
      return p;
    });
    list.textContent = '';
    if (!curPaths.length) { list.append(h('div', { class: 'flog-empty-sm' }, 'No candidates.')); return; }
    cands.forEach((c, i) => {
      const p = curPaths[i];
      const row = h('div', { class: 'flog-cand', title: 'Click to copy', onclick: () => { copyText(p); toast('Copied', 'ok', 1000); } },
        h('span', { class: 'flog-cand-p mono' }, p), h('span', { class: 'flog-cand-n' }, c.note));
      list.append(row);
    });
    countBadge();
  }
  let badge;
  function countBadge() {
    if (!badge) { badge = h('span', { class: 'flog-cand-count' }); header.querySelector('.flog-ph-title').after(badge); }
    badge.textContent = `${curPaths.length}`;
  }
  fillList();
}

function copyAll() { if (curPaths.length) { copyText(curPaths.join('\n')); toast(`Copied ${curPaths.length} paths`, 'ok', 1600); } }
async function saveWordlist() {
  if (!curPaths.length) return;
  const name = `lfi-${(selected.host || 'host').replace(/[^a-z0-9.-]/gi, '_')}-${(selected.name || 'root')}`.slice(0, 60);
  try { await invoke('wordlist_add', { category: 'discovery', name, content: curPaths.join('\n') }); toast(`Saved wordlist “${name}” (${curPaths.length} lines)`, 'ok', 2600); }
  catch (e) { toast(String(e), 'error'); }
}
function toIntruder() {
  if (!curPaths.length) return;
  emit('navigate', 'intruder');
  emit('intruder:payloads', curPaths);
  toast(`${curPaths.length} path candidates sent to Intruder — mark your LFI parameter as the payload position`, 'ok', 5000);
}

function rowMenu(r, e) {
  contextMenu(e.clientX, e.clientY, [
    { label: 'Path candidates for this file', action: () => selectFile(r) },
    { sep: true },
    { label: 'Copy URL', action: () => { copyText(r.url); toast('Copied', 'ok', 1000); } },
    { label: 'Copy path', action: () => { copyText(r.path); toast('Copied', 'ok', 1000); } },
    { label: 'Open in browser (through Belchy)', action: () => invoke('launch_browser', { url: r.url }).catch((x) => toast(String(x), 'error')) },
    { label: `Add ${r.host} to scope`, action: () => addToScope(r.host) },
  ]);
}

export function init(el) {
  root = el;
  hostSel = h('select', { class: 'input sm', title: 'Host' });
  hostSel.addEventListener('change', render);
  filterIn = h('input', { class: 'input sm', placeholder: 'Filter path / host / type', spellcheck: 'false', style: { width: '240px' } });
  filterIn.addEventListener('input', debounce(render, 150));
  dirsSw = h('input', { type: 'checkbox', checked: true });
  dirsSw.addEventListener('change', render);
  countEl = h('span', { class: 'filter-summary' });
  const refresh = h('button', { class: 'btn ghost sm', title: 'Reload from History', onclick: reload }, iconEl('refresh'), 'Refresh');
  const toolbar = h('div', { class: 'toolbar' }, hostSel, filterIn,
    h('label', { class: 'switch sm', title: 'Include directories, not just files' }, dirsSw, h('span', { class: 'track' }), 'Dirs'),
    h('div', { class: 'spacer' }), countEl, refresh);

  table = new VTable({
    storeKey: 'files',
    empty: () => (rows.length ? es.noMatch() : es.idle('No files yet', 'Browse or crawl the target: every file and endpoint is listed here.', 'file')),
    rowHeight: 26,
    onSelect: selectFile,
    onContext: rowMenu,
    sort: { key: 'path', dir: 1 },
    rowClass: (r) => (r.dir ? 'flog-dir' : ''),
    columns: [
      { key: 'status', label: 'Status', width: 68, html: (r) => (r.status != null ? `<span class="${statusClass(r.status)}">${r.status}</span>` : '<span class="faint">—</span>'), sortGet: (r) => r.status || 0 },
      { key: 'path', label: 'Path', width: 380, cls: 'mono', html: (r) => (r.dir ? `<span class="flog-dir-i">${esc(r.path)}</span>` : esc(r.path)), title: (r) => r.url },
      { key: 'ext', label: 'Type', width: 66, get: (r) => (r.dir ? 'dir' : r.ext || '—') },
      { key: 'mime', label: 'MIME', width: 150, get: (r) => r.mime || '' },
      { key: 'size', label: 'Size', width: 78, align: 'right', get: (r) => (r.size != null ? fmtBytes(r.size) : ''), sortGet: (r) => r.size || 0 },
      { key: 'seen', label: 'Seen', width: 54, align: 'right' },
      { key: 'host', label: 'Host', width: 160 },
    ],
  });
  const tableWrap = h('div', { class: 'card flog-list' }, table.el);
  panelEl = h('div', { class: 'card flog-panel' });
  table.link(() => { if (!selected) renderPanel(); });
  root.append(h('div', { class: 'flog-page' }, toolbar, split([tableWrap, panelEl], { dir: 'h', key: 'files-h', initial: 0.58, min: 360 })));
  renderPanel();
  reload();
  listen('history:batch', debounce(() => { if (root.closest('.view.active')) reload(); }, 1500));
}

export function show() { reload(); }
