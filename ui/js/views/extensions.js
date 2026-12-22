// Extensions page. Three tabs:
//   Installed: write / enable / inspect extensions, and "Try it" (run an action on a History request)
//   Store:     the bundled catalog (ext-catalog.js), one-click install / update / uninstall
//   API:       the extension API reference with copyable snippets (ext-docs.js)
// Each enabled extension runs in its own Web Worker (see ../extensions.js) with the `belchy` API.
import { h, toast, split, confirmDialog, contextMenu, modal, store, save as remember, toEditorText } from '../util.js';
import { iconEl, icon } from '../icons.js';
import { createEditor } from '../editor.js';
import { invoke } from '../api.js';
import { emit, on } from '../store.js';
import { stop, restart, logOf, isRunning, onLog, actionsOf, reportsOf, runMenuItem, runTransform, passiveOf, replayHistory } from '../extensions.js';
import { showExtReport, codeBlock } from '../extreport.js';
import { CATALOG, CATEGORIES } from '../ext-catalog.js';
import { API_SECTIONS, CAPABILITIES, scaffold, slug } from '../ext-docs.js';
import { highlightCode } from '../highlight.js';

let list = [];
let selected = null; // id in the editor
let dirty = false;
let tab = store('ext.tab', 'installed');
const catState = new Map(); // catalog id → { info, modified, update }
let listEl, editor, edTitle, saveBtn, delBtn, statusEl, logEl, runningDot, tabSeg, subviews, tabTools;
let tryBody, reqSel, installedBadge;
let storeBody, storeDetail, storeQuery = '', storeCat = '', storeSel = store('ext.storeSel', CATALOG[0].id), storeSort = { key: 'name', dir: 1 };

const EXAMPLES = [
  [
    'Reflected-marker fuzz category',
    `// ==BelchyExtension==
// @id          marker-fuzz
// @name        Marker fuzz category
// @version     1.0.0
// @description Adds a Fuzzer category that probes for raw reflection
// ==/BelchyExtension==
belchy.addFuzzCategory({
  id: 'reflection',
  name: 'Reflection probe',
  description: 'Unique markers to spot where input is echoed',
  payloads: ['blchyMARKER1', '"blchyMARKER2"', '<blchyMARKER3>', "'blchyMARKER4'"],
});
belchy.log('category added');
`,
  ],
  [
    'Security-header auditor',
    `// ==BelchyExtension==
// @id          header-audit
// @name        Security header auditor
// @version     1.0.0
// @description Right-click a request: lists missing security headers
// ==/BelchyExtension==
belchy.addMenuItem('Audit security headers', (ctx) => {
  const want = ['content-security-policy', 'x-frame-options', 'x-content-type-options', 'strict-transport-security', 'referrer-policy'];
  const missing = want.filter((name) => !belchy.http.responseHeader(ctx.response || '', name));
  belchy.report({
    title: 'Security headers',
    subtitle: ctx.url,
    sections: [missing.length ? { heading: 'Missing', list: missing } : { text: 'All checked headers are present.' }],
  });
});
`,
  ],
];

const ADDS_INFO = {
  'Right-click action': (n) => `Items under Extensions ▸ ${n} in the right-click menu of History, Repeater, Proxy and every other request view.`,
  'Request transform': (n) => `Items under Extensions ▸ ${n} in editable request editors (Repeater, Intruder, Fuzzer) that rewrite the request in place.`,
  'Passive scanner': () => 'Receives every request / response that passes through the proxy while it is enabled.',
  'Sends requests': () => 'Sends HTTP requests (through Belchy) to the target of the request you run it on.',
  'Reports issues': () => 'Raises issues on Checks ▸ Issues.',
  'Results window': () => 'Shows its results in a window with Copy / Send to Repeater buttons.',
  Clipboard: () => 'Writes to the clipboard when you run it.',
  Storage: () => 'Remembers small settings between runs.',
};
const SHORT_ADDS = { 'Right-click action': 'action', 'Request transform': 'transform', 'Passive scanner': 'passive', 'Sends requests': 'active', 'Reports issues': 'issues' };

function cmpVersion(a, b) {
  const x = String(a).split('.').map((n) => parseInt(n, 10) || 0);
  const y = String(b).split('.').map((n) => parseInt(n, 10) || 0);
  for (let i = 0; i < Math.max(x.length, y.length); i++) if ((x[i] || 0) !== (y[i] || 0)) return (x[i] || 0) - (y[i] || 0);
  return 0;
}

// ============================================================================ data

async function load(keepSel = true) {
  try {
    list = await invoke('ext_list');
  } catch (e) {
    toast(String(e), 'error');
    list = [];
  }
  catState.clear();
  await Promise.all(CATALOG.map(async (c) => {
    const info = list.find((e) => e.id === c.id);
    if (!info) return;
    let src = '';
    try { src = await invoke('ext_source', { id: c.id }); } catch { /* unreadable */ }
    const newer = cmpVersion(c.version, info.version) > 0;
    catState.set(c.id, { info, update: newer, modified: !newer && toEditorText(src).trim() !== c.source.trim() });
  }));
  if (!keepSel || !list.some((e) => e.id === selected)) selected = list.length ? list[0].id : null;
  installedBadge.textContent = String(list.length);
  renderList();
  if (!dirty) openExt(selected);
  renderStore();
}

const infoOf = (id) => list.find((e) => e.id === id);

// ============================================================================ installed tab

function renderList() {
  listEl.textContent = '';
  if (!list.length) {
    listEl.append(h('div', { class: 'mac-empty' }, h('div', { class: 'mac-empty-title' }, 'No extensions installed'),
      'Get one from the ', h('a', { href: '#', onclick: (e) => { e.preventDefault(); setTab('store'); } }, 'Store'), ' or click New ▸ New extension…'));
  }
  for (const e of list) {
    const on = h('input', { type: 'checkbox', title: 'Enabled' });
    on.checked = e.enabled;
    on.addEventListener('click', (ev) => ev.stopPropagation());
    on.addEventListener('change', async () => {
      await invoke('ext_set_enabled', { id: e.id, enabled: on.checked });
      e.enabled = on.checked;
      row.classList.toggle('off', !on.checked);
      await restart(e);
      if (!on.checked) emit('checks-changed');
      setTimeout(() => { renderList(); renderStatus(); renderTry(); }, 300);
    });
    const cs = catState.get(e.id);
    const row = h('div', { class: 'chk-row' + (e.id === selected ? ' sel' : '') + (e.enabled ? '' : ' off'), title: e.description, 'data-id': e.id },
      on,
      h('div', { class: 'chk-text' },
        h('div', { class: 'chk-name' }, h('span', { class: 'chk-name-t', title: e.name }, e.name), isRunning(e.id) ? h('span', { class: 'ext-dot', title: 'Running' }) : null,
          cs ? h('span', { class: 'tag' + (cs.update ? ' accent' : ''), title: cs.update ? 'A newer version is in the Store' : cs.modified ? 'Installed from the Store and edited locally' : 'Installed from the Store' }, cs.update ? 'update' : cs.modified ? 'store · edited' : 'store') : null),
        h('div', { class: 'chk-sub' }, `${e.id} · v${e.version}${e.author ? ' · ' + e.author : ''}`)));
    row.addEventListener('click', () => select(e.id));
    listEl.append(row);
  }
}

async function select(id) {
  if (id === selected) return;
  if (dirty && !(await confirmDialog('Discard changes?', 'The extension in the editor has unsaved changes.', { ok: 'Discard', danger: true }))) return;
  dirty = false;
  selected = id;
  renderList();
  openExt(id);
}

async function openExt(id) {
  if (!id) {
    editor.value = '';
    edTitle.textContent = 'No extension selected';
    saveBtn.disabled = delBtn.disabled = true;
    renderStatus();
    renderLog();
    renderTry();
    return;
  }
  try {
    editor.value = await invoke('ext_source', { id });
  } catch (e) {
    editor.value = '';
    toast(String(e), 'error');
  }
  const info = infoOf(id);
  edTitle.textContent = info ? info.name : id;
  saveBtn.disabled = false;
  delBtn.disabled = false;
  dirty = false;
  renderStatus();
  renderLog();
  renderTry();
}

function renderStatus() {
  const info = infoOf(selected);
  if (!info) {
    statusEl.textContent = '';
    runningDot.hidden = true;
    return;
  }
  runningDot.hidden = !isRunning(info.id);
  statusEl.textContent = `${info.file} · ${(info.size / 1024).toFixed(1)} KB · ${!info.enabled ? 'disabled' : isRunning(info.id) ? 'running' : 'starting…'}`;
}

function renderLog() {
  const lines = selected ? logOf(selected) : [];
  logEl.textContent = '';
  if (!lines.length) {
    logEl.append(h('div', { class: 'faint', style: { padding: '8px' } }, selected ? 'No output yet. belchy.log() and errors appear here.' : ''));
    return;
  }
  for (const l of lines) logEl.append(h('div', { class: 'ext-log-line' + (/^(Error|Uncaught|Worker error)/.test(l.line) ? ' err' : '') }, h('span', { class: 'ext-log-t' }, new Date(l.t).toLocaleTimeString()), l.line));
  logEl.scrollTop = logEl.scrollHeight;
}

async function save() {
  try {
    const prev = selected;
    const info = await invoke('ext_install', { source: editor.value, previousId: prev });
    if (prev && prev !== info.id) stop(prev);
    dirty = false;
    selected = info.id;
    await restart(info);
    toast(`Saved ${info.name}`, 'ok', 1600);
    await load();
    setTimeout(() => { renderStatus(); renderTry(); renderList(); }, 400);
  } catch (e) {
    toast(String(e), 'error', 6000);
  }
}

async function newExt(source) {
  if (dirty && !(await confirmDialog('Discard changes?', 'The editor has unsaved changes.', { ok: 'Discard', danger: true }))) return;
  setTab('installed');
  selected = null;
  renderList();
  editor.value = source;
  edTitle.textContent = 'New extension (unsaved)';
  saveBtn.disabled = false;
  delBtn.disabled = true;
  dirty = true;
  renderStatus();
  renderLog();
  renderTry();
  editor.focus();
}

function newMenu(e) {
  const r = e.currentTarget.getBoundingClientRect();
  contextMenu(r.left, r.bottom + 4, [
    { label: 'New extension…', hint: 'pick what it does', action: wizard },
    { label: 'Blank extension', action: () => newExt(scaffold({ name: 'My extension' }, [])) },
    { sep: true },
    { header: 'Start from an example' },
    ...EXAMPLES.map(([name, src]) => ({ label: name, action: () => newExt(src) })),
    { label: 'Copy a Store extension…', submenu: CATALOG.map((c) => ({ label: c.name, action: () => newExt(c.source.replace(/^(\/\/ @id\s+)(.+)$/m, '$1$2-custom').replace(/^(\/\/ @name\s+)(.+)$/m, '$1$2 (custom)')) })) },
  ]);
}

function wizard() {
  const f = {
    name: h('input', { class: 'input', value: '', placeholder: 'IDOR helper', spellcheck: 'false' }),
    id: h('input', { class: 'input mono', value: '', placeholder: 'idor-helper', spellcheck: 'false' }),
    author: h('input', { class: 'input', value: store('ext.author', ''), placeholder: 'you', spellcheck: 'false' }),
    description: h('input', { class: 'input', value: '', placeholder: 'One line: what it does', spellcheck: 'false' }),
  };
  let idTouched = false;
  f.id.addEventListener('input', () => (idTouched = true));
  f.name.addEventListener('input', () => { if (!idTouched) f.id.value = slug(f.name.value); });
  const caps = new Set(['menu']);
  const capEls = CAPABILITIES.map(([k, label, desc]) => {
    const cb = h('input', { type: 'checkbox' });
    cb.checked = caps.has(k);
    cb.addEventListener('change', () => (cb.checked ? caps.add(k) : caps.delete(k)));
    return h('label', { class: 'xw-cap' }, cb, h('span', {}, h('b', {}, label), h('span', { class: 'faint' }, desc)));
  });
  const field = (label, el) => h('div', { class: 'field' }, h('label', {}, label), el);
  const body = h('div', { class: 'xw' },
    h('div', { class: 'xw-grid' }, field('Name', f.name), field('Id (file name)', f.id), field('Author', f.author), field('Description', f.description)),
    h('div', { class: 'xw-caps-title' }, 'What should it do?'),
    h('div', { class: 'xw-caps' }, capEls),
    h('div', { class: 'faint xw-note' }, 'You get a working skeleton for each choice, with comments. Edit it, then Save & load (Ctrl+S) and use Try it.'));
  modal({
    title: 'New extension',
    width: 640,
    body,
    actions: [
      { label: 'Cancel', action: (c) => c() },
      {
        label: 'Create', cls: 'primary', action: (c) => {
          const name = f.name.value.trim();
          if (!name) { f.name.focus(); return toast('Give the extension a name', 'warn'); }
          remember('ext.author', f.author.value.trim());
          c();
          newExt(scaffold({ name, id: f.id.value.trim() || name, author: f.author.value.trim(), description: f.description.value.trim() }, CAPABILITIES.map(([k]) => k).filter((k) => caps.has(k))));
        },
      },
    ],
  });
  setTimeout(() => f.name.focus(), 30);
}

function installFile() {
  const input = h('input', { type: 'file', accept: '.js', multiple: true });
  input.addEventListener('change', async () => {
    let last = null;
    for (const file of input.files) {
      try {
        last = await invoke('ext_install', { source: await file.text(), previousId: null });
        await restart(last);
      } catch (err) {
        toast(`${file.name}: ${err}`, 'error', 6000);
      }
    }
    if (last) {
      toast(`Installed ${input.files.length > 1 ? input.files.length + ' extensions' : last.name}`, 'ok');
      if (!dirty) selected = last.id;
      load();
    }
  });
  input.click();
}

async function uninstall(id) {
  const info = infoOf(id);
  if (!info || !(await confirmDialog(`Uninstall “${info.name}”?`, `${info.file} is deleted from the extensions folder.`, { ok: 'Uninstall', danger: true }))) return false;
  stop(info.id);
  try {
    await invoke('ext_remove', { id: info.id });
    try { Object.keys(localStorage).filter((k) => k.startsWith(`belchy.ext.${info.id}.`)).forEach((k) => localStorage.removeItem(k)); } catch { /* ignore */ }
    if (selected === info.id) { dirty = false; selected = null; }
    emit('checks-changed');
    await load(false);
    toast(`Uninstalled ${info.name}`, 'ok', 1600);
    return true;
  } catch (e) {
    toast(String(e), 'error');
    return false;
  }
}

// ---------------------------------------------------------------------------- try it

let historyRows = [];
let tryReq = null; // history id

async function loadRequests() {
  try {
    historyRows = (await invoke('history_list')).filter((r) => r.status != null).slice(-300).reverse();
  } catch {
    historyRows = [];
  }
  const keep = tryReq;
  reqSel.textContent = '';
  if (!historyRows.length) {
    reqSel.append(h('option', { value: '' }, 'History is empty: browse through the proxy first'));
    tryReq = null;
  } else {
    for (const r of historyRows) {
      const origin = `${r.tls ? 'https' : 'http'}://${r.host}${(r.tls && r.port !== 443) || (!r.tls && r.port !== 80) ? ':' + r.port : ''}`;
      const label = `#${r.id}  ${r.method} ${origin}${r.path}${r.query ? '?' + r.query : ''}`;
      reqSel.append(h('option', { value: String(r.id) }, `${label.length > 110 ? label.slice(0, 109) + '…' : label}  · ${r.status}`));
    }
    tryReq = historyRows.some((r) => r.id === keep) ? keep : historyRows[0].id;
    reqSel.value = String(tryReq);
  }
  reqSel.disabled = !historyRows.length;
}

async function tryCtx() {
  if (tryReq == null) { toast('Pick a request (History is empty)', 'warn'); return null; }
  const e = await invoke('history_get', { id: tryReq }).catch(() => null);
  if (!e) { toast('That History entry no longer exists', 'warn'); loadRequests(); return null; }
  return { target: e.target, request: toEditorText(e.request.raw), response: e.response ? toEditorText(e.response.raw) : null, url: e.url };
}

function renderTry() {
  if (!tryBody) return;
  tryBody.textContent = '';
  const info = infoOf(selected);
  if (!info) {
    tryBody.append(h('div', { class: 'mac-empty' }, dirty ? 'Save & load the extension to try it.' : 'Select an extension.'));
    return;
  }
  if (!info.enabled) {
    tryBody.append(h('div', { class: 'mac-empty' }, 'This extension is disabled. Tick it in the list to run it.'));
    return;
  }
  if (!isRunning(info.id)) {
    tryBody.append(h('div', { class: 'mac-empty' }, 'Starting…'));
    return;
  }
  const { menu, transforms } = actionsOf(info.id);
  const passive = passiveOf(info.id);
  const rows = [];
  for (const [mid, label] of menu) {
    rows.push(h('div', { class: 'xt-row' }, h('span', { class: 'xt-kind' }, 'action'), h('span', { class: 'xt-label' }, label),
      h('button', { class: 'btn sm', onclick: async () => { const c = await tryCtx(); if (c) runMenuItem(info.id, mid, c); } }, iconEl('play'), 'Run')));
  }
  for (const [tid, label] of transforms) {
    rows.push(h('div', { class: 'xt-row' }, h('span', { class: 'xt-kind' }, 'transform'), h('span', { class: 'xt-label' }, label),
      h('button', {
        class: 'btn sm',
        onclick: async () => {
          const c = await tryCtx();
          if (!c) return;
          try {
            const out = await runTransform(info.id, tid, c);
            if (out == null || out === c.request) return toast('The transform left the request unchanged', 'info', 2500);
            showExtReport(info, {
              title: label,
              subtitle: c.url,
              sections: [{ heading: 'Transformed request', code: out, lang: 'http' }, { heading: 'Original', code: c.request, lang: 'http' }],
              actions: [{ label: 'Send to Repeater', kind: 'repeater', target: c.target, request: out, primary: true }, { label: 'Copy', kind: 'copy', text: out }],
            });
          } catch (err) {
            toast(`${info.name}: ${err.message || err}`, 'error', 6000);
          }
        },
      }, iconEl('play'), 'Run')));
  }
  if (passive.response || passive.request) {
    rows.push(h('div', { class: 'xt-row' }, h('span', { class: 'xt-kind' }, 'passive'),
      h('span', { class: 'xt-label' }, `Watches proxied ${passive.request && passive.response ? 'requests and responses' : passive.response ? 'responses' : 'requests'}`),
      h('button', {
        class: 'btn sm', title: 'Feed the last 200 History entries to this extension',
        onclick: async (ev) => {
          const b = ev.currentTarget;
          b.disabled = true;
          try {
            const ids = (await invoke('history_list')).slice(-200).map((r) => r.id);
            const n = await replayHistory(info.id, ids);
            toast(`${info.name}: replayed ${n} History entr${n === 1 ? 'y' : 'ies'}`, 'ok', 2500);
          } finally { b.disabled = false; }
        },
      }, iconEl('repeat'), 'Replay History')));
  }
  if (!rows.length) rows.push(h('div', { class: 'mac-empty' }, 'This extension registers no actions (it may only add Fuzzer categories or checks). See the Output.'));
  tryBody.append(h('div', { class: 'xt-list' }, rows));
  const reports = reportsOf(info.id);
  if (reports.length) {
    tryBody.append(h('div', { class: 'xt-sub' }, 'Recent results'),
      h('div', { class: 'xt-list' }, reports.slice(0, 8).map((r) => h('div', { class: 'xt-row xt-result', onclick: () => showExtReport(info, r.report) },
        h('span', { class: 'xt-kind' }, new Date(r.t).toLocaleTimeString()),
        h('span', { class: 'xt-label' }, String(r.report.title || 'Result'), r.report.subtitle ? h('span', { class: 'faint mono' }, '  ' + String(r.report.subtitle)) : null),
        h('span', { class: 'faint', html: icon('external') })))));
  }
}

// ============================================================================ store tab

function storeRows() {
  const q = storeQuery.toLowerCase();
  const rows = CATALOG.filter((c) => (!storeCat || c.category === storeCat) && (!q || `${c.name} ${c.summary} ${c.category} ${c.description}`.toLowerCase().includes(q)));
  const key = storeSort.key;
  const val = (c) => (key === 'installed' ? (catState.get(c.id) ? (catState.get(c.id).update ? 1 : 2) : 0) : key === 'adds' ? c.adds.length : String(c[key] || '').toLowerCase());
  return rows.sort((a, b) => (val(a) > val(b) ? 1 : val(a) < val(b) ? -1 : 0) * storeSort.dir);
}

function renderStore() {
  if (!storeBody) return;
  const cols = [['name', 'Name'], ['installed', 'Installed'], ['category', 'Category'], ['adds', 'Adds'], ['version', 'Version'], ['updated', 'Updated']];
  const rows = storeRows();
  const table = h('table', { class: 'xs-table' },
    h('thead', {}, h('tr', {}, cols.map(([k, l]) => h('th', { class: storeSort.key === k ? 'sorted' : '', onclick: () => { storeSort = { key: k, dir: storeSort.key === k ? -storeSort.dir : 1 }; renderStore(); } }, l, storeSort.key === k ? (storeSort.dir > 0 ? ' ▲' : ' ▼') : '')))),
    h('tbody', {}, rows.map((c) => {
      const cs = catState.get(c.id);
      const tr = h('tr', { class: c.id === storeSel ? 'sel' : '', 'data-id': c.id },
        h('td', {}, h('div', { class: 'xs-name' }, c.name), h('div', { class: 'xs-sum' }, c.summary)),
        h('td', {}, cs ? (cs.update ? h('span', { class: 'xs-state upd' }, `Update ${cs.info.version} → ${c.version}`) : h('span', { class: 'xs-state ok' }, iconEl('check'), cs.modified ? 'Installed · edited' : 'Installed')) : h('span', { class: 'faint' }, '—')),
        h('td', {}, c.category),
        h('td', {}, h('div', { class: 'xs-adds' }, c.adds.filter((a) => SHORT_ADDS[a]).map((a) => h('span', { class: 'tag' }, SHORT_ADDS[a])))),
        h('td', { class: 'mono' }, c.version),
        h('td', { class: 'mono faint' }, c.updated));
      tr.addEventListener('click', () => { storeSel = c.id; remember('ext.storeSel', c.id); storeBody.querySelectorAll('tr.sel').forEach((x) => x.classList.remove('sel')); tr.classList.add('sel'); renderStoreDetail(); });
      tr.addEventListener('dblclick', () => { if (!catState.get(c.id)) installCatalog(c); });
      return tr;
    })));
  storeBody.textContent = '';
  storeBody.append(rows.length ? table : h('div', { class: 'mac-empty' }, 'No extension matches the filter.'));
  renderStoreDetail();
}

async function installCatalog(c, { reinstall = false } = {}) {
  const cs = catState.get(c.id);
  if (reinstall && cs && cs.modified && !(await confirmDialog(`Reinstall “${c.name}”?`, 'Your local edits to this extension are replaced with the Store version.', { ok: 'Reinstall', danger: true }))) return;
  try {
    const info = await invoke('ext_install', { source: c.source, previousId: null });
    await restart(info);
    toast(`${cs ? (cs.update ? 'Updated' : 'Reinstalled') : 'Installed'} ${c.name}${info.enabled ? '' : ' (disabled)'}`, 'ok', 2200);
    if (selected === info.id && !dirty) openExt(info.id);
    await load();
  } catch (e) {
    toast(String(e), 'error', 6000);
  }
}

function renderStoreDetail() {
  if (!storeDetail) return;
  const c = CATALOG.find((x) => x.id === storeSel) || CATALOG[0];
  const cs = catState.get(c.id);
  storeDetail.textContent = '';
  const btns = [];
  if (!cs) btns.push(h('button', { class: 'btn primary', onclick: () => installCatalog(c) }, iconEl('download'), 'Install'));
  else {
    if (cs.update) btns.push(h('button', { class: 'btn primary', onclick: () => installCatalog(c) }, iconEl('download'), `Update to ${c.version}`));
    btns.push(h('button', { class: 'btn' + (cs.update ? '' : ' primary'), onclick: () => { setTab('installed'); select(c.id).then(() => tryBody && tryBody.scrollIntoView({ block: 'nearest' })); } }, iconEl('play'), 'Try it'));
    btns.push(h('button', { class: 'btn ghost', onclick: () => { setTab('installed'); select(c.id); } }, iconEl('edit'), 'Edit'));
    if (cs.modified) btns.push(h('button', { class: 'btn ghost', onclick: () => installCatalog(c, { reinstall: true }) }, iconEl('refresh'), 'Reinstall original'));
    btns.push(h('button', { class: 'btn ghost danger-text', onclick: () => uninstall(c.id) }, iconEl('trash'), 'Uninstall'));
  }
  const srcPre = h('pre', { class: 'xs-src', hidden: true });
  const srcBtn = h('button', { class: 'btn ghost sm', onclick: () => {
    if (srcPre.hidden && !srcPre.firstChild) srcPre.innerHTML = highlightCode(c.source, 'js');
    srcPre.hidden = !srcPre.hidden;
    srcBtn.lastChild.textContent = srcPre.hidden ? 'View source' : 'Hide source';
  } }, iconEl('braces'), h('span', {}, 'View source'));
  storeDetail.append(
    h('div', { class: 'xs-d-head' },
      h('div', { class: 'xs-d-title' }, c.name),
      h('div', { class: 'xs-d-meta' }, h('span', { class: 'tag accent' }, c.category), h('span', { class: 'mono' }, `v${c.version}`), h('span', {}, `by ${c.author}`), h('span', { class: 'faint' }, `updated ${c.updated}`),
        cs ? h('span', { class: 'xs-state ' + (cs.update ? 'upd' : 'ok') }, cs.update ? `installed ${cs.info.version}` : `installed${cs.info.enabled ? '' : ' · disabled'}${cs.modified ? ' · edited locally' : ''}`) : null),
      h('div', { class: 'xs-d-sum' }, c.summary),
      h('div', { class: 'xs-d-btns' }, btns)),
    h('div', { class: 'xs-d-body' },
      h('div', { class: 'xs-d-sec' }, h('div', { class: 'xs-d-h' }, 'Description'), h('p', {}, c.description)),
      h('div', { class: 'xs-d-sec' }, h('div', { class: 'xs-d-h' }, 'How to use it'), h('p', {}, c.usage)),
      h('div', { class: 'xs-d-sec' }, h('div', { class: 'xs-d-h' }, 'What it adds'),
        h('ul', { class: 'xs-adds-list' }, c.adds.map((a) => h('li', {}, h('b', {}, a), ADDS_INFO[a] ? ' · ' + ADDS_INFO[a](c.name) : '')))),
      h('div', { class: 'xs-d-sec' }, h('div', { class: 'xs-d-h' }, 'Sandbox'),
        h('p', { class: 'faint' }, `Runs in its own Web Worker with no DOM, file system or direct network access${c.adds.includes('Sends requests') ? '; requests go through Belchy\'s HTTP client only when you run an action' : ''}. ${(c.source.length / 1024).toFixed(1)} KB of readable source.`)),
      h('div', { class: 'xs-d-sec' }, h('div', { class: 'xs-d-h' }, 'Source', h('div', { class: 'spacer' }), srcBtn), srcPre)));
}

// ============================================================================ API tab

function apiView() {
  const nav = h('div', { class: 'xa-nav' });
  const doc = h('div', { class: 'xa-doc' });
  for (const s of API_SECTIONS) {
    const sec = h('section', { class: 'xa-sec', id: `xa-${s.id}` },
      h('div', { class: 'xa-text' }, h('h3', {}, s.title),
      (s.text || []).map((t) => h('p', {}, t)),
      s.rows ? h('table', { class: 'xa-table' }, h('tbody', {}, s.rows.map(([a, b]) => h('tr', {}, h('td', { class: 'mono' }, a), h('td', {}, b))))) : null),
      s.code ? codeBlock(s.code, 'js') : null);
    doc.append(sec);
    nav.append(h('button', { class: 'xa-link', 'data-id': s.id, onclick: () => sec.scrollIntoView({ block: 'start', behavior: 'smooth' }) }, s.title));
  }
  nav.append(h('div', { class: 'xa-nav-foot' },
    h('button', { class: 'btn sm primary', onclick: wizard }, iconEl('plus'), 'New extension…')));
  doc.addEventListener('scroll', () => {
    let cur = API_SECTIONS[0].id;
    for (const s of API_SECTIONS) { const el = doc.querySelector(`#xa-${s.id}`); if (el && el.offsetTop - doc.offsetTop <= doc.scrollTop + 24) cur = s.id; }
    nav.querySelectorAll('.xa-link').forEach((b) => b.classList.toggle('on', b.dataset.id === cur));
  });
  nav.querySelector('.xa-link').classList.add('on');
  return h('div', { class: 'card xa' }, nav, doc);
}

// ============================================================================ page

function setTab(t) {
  tab = t;
  remember('ext.tab', t);
  tabSeg.querySelectorAll('button').forEach((b) => b.classList.toggle('on', b.dataset.m === t));
  subviews.querySelectorAll('.subview').forEach((sv) => sv.classList.toggle('active', sv.dataset.m === t));
  tabTools.forEach((el) => (el.hidden = el.dataset.for !== t));
  if (t === 'installed') loadRequests();
}

export function init(root) {
  installedBadge = h('span', { class: 'seg-badge' }, '0');
  tabSeg = h('div', { class: 'seg seg-lg' },
    h('button', { 'data-m': 'installed', onclick: () => setTab('installed') }, iconEl('puzzle'), 'Installed', installedBadge),
    h('button', { 'data-m': 'store', onclick: () => setTab('store') }, iconEl('download'), 'Store', h('span', { class: 'seg-badge' }, String(CATALOG.length))),
    h('button', { 'data-m': 'api', onclick: () => setTab('api') }, iconEl('braces'), 'API'));

  // ---- installed
  const installedTools = h('div', { class: 'xs-tools', 'data-for': 'installed' },
    h('button', { class: 'btn sm', onclick: newMenu }, iconEl('plus'), 'New', h('span', { html: icon('chevronDown') })),
    h('button', { class: 'btn ghost sm', onclick: installFile }, iconEl('upload'), 'Install file…'),
    h('button', { class: 'btn ghost sm', title: 'Open the extensions folder', onclick: () => invoke('ext_open_folder').catch((e) => toast(String(e), 'error')) }, iconEl('folder'), 'Folder'));

  listEl = h('div', { class: 'chk-list' });
  const listCard = h('div', { class: 'card' },
    h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Installed'), h('div', { class: 'spacer' }),
      h('button', { class: 'btn ghost sm icon', title: 'Restart all extensions', html: icon('refresh'), onclick: () => { emit('extensions-reload'); toast('Extensions restarted', 'ok', 1400); setTimeout(() => { renderList(); renderStatus(); renderLog(); renderTry(); }, 500); } })),
    listEl);

  editor = createEditor({ mode: 'code:js', placeholder: 'JavaScript extension', onInput: () => { if (!dirty) { dirty = true; renderTry(); } } });
  edTitle = h('span', { class: 'pane-title' }, 'Extension');
  runningDot = h('span', { class: 'ext-dot', hidden: true, title: 'Running' });
  statusEl = h('span', { class: 'chk-status info' });
  saveBtn = h('button', { class: 'btn primary sm', title: 'Save (Ctrl+S)', onclick: save }, iconEl('check'), 'Save & load');
  delBtn = h('button', { class: 'btn ghost sm icon', title: 'Uninstall', html: icon('trash'), onclick: () => selected && uninstall(selected) });
  const editorCard = h('div', { class: 'pane' },
    h('div', { class: 'pane-head' }, edTitle, runningDot, h('div', { class: 'spacer' }),
      h('button', { class: 'btn ghost sm', onclick: () => setTab('api') }, iconEl('braces'), 'API reference'), delBtn, saveBtn),
    h('div', { class: 'pane-body' }, editor.el),
    h('div', { class: 'chk-foot' }, statusEl));
  editorCard.addEventListener('keydown', (e) => { if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 's') { e.preventDefault(); if (!saveBtn.disabled) save(); } });

  reqSel = h('select', { class: 'select sm xt-req', title: 'The History request the actions run on' });
  reqSel.addEventListener('change', () => (tryReq = reqSel.value ? +reqSel.value : null));
  tryBody = h('div', { class: 'xt-body' });
  const tryCard = h('div', { class: 'card xt' },
    h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Try it'), h('span', { class: 'faint xt-on' }, 'on'), reqSel,
      h('button', { class: 'btn ghost sm icon', title: 'Refresh the request list', html: icon('refresh'), onclick: loadRequests })),
    tryBody);

  logEl = h('div', { class: 'ext-log' });
  const logCard = h('div', { class: 'card' },
    h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Output'), h('div', { class: 'spacer' }),
      h('button', { class: 'btn ghost sm', onclick: () => { const w = logOf(selected); w.length = 0; renderLog(); } }, 'Clear')),
    logEl);
  const right = split([editorCard, split([tryCard, logCard], { dir: 'h', key: 'ext-bottom-h', initial: 0.58 })], { dir: 'v', key: 'ext-right-v2', initial: 0.6 });
  const installedView = h('div', { class: 'subview', 'data-m': 'installed' }, split([listCard, right], { dir: 'h', key: 'ext-h', initial: 0.24 }));

  // ---- store
  const q = h('input', { class: 'input sm', placeholder: 'Search the store', spellcheck: 'false', style: { width: '240px' } });
  q.addEventListener('input', () => { storeQuery = q.value.trim(); renderStore(); });
  const cat = h('select', { class: 'select sm' }, h('option', { value: '' }, 'All categories'), CATEGORIES.map((c) => h('option', { value: c }, c)));
  cat.addEventListener('change', () => { storeCat = cat.value; renderStore(); });
  const storeTools = h('div', { class: 'xs-tools', 'data-for': 'store' }, q, cat);
  storeBody = h('div', { class: 'xs-body' });
  storeDetail = h('div', { class: 'xs-detail' });
  const storeView = h('div', { class: 'subview', 'data-m': 'store' },
    split([h('div', { class: 'card' }, h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Belchy extension store'), h('div', { class: 'spacer' }),
      h('span', { class: 'faint', style: { fontSize: '12px' } }, 'Bundled with Belchy · open source · double-click to install')), storeBody),
    h('div', { class: 'card' }, storeDetail)], { dir: 'h', key: 'ext-store-h', initial: 0.58 }));

  // ---- api
  const apiTools = h('div', { class: 'xs-tools', 'data-for': 'api' },
    h('button', { class: 'btn sm', onclick: wizard }, iconEl('plus'), 'New extension…'));
  const apiViewEl = h('div', { class: 'subview', 'data-m': 'api' }, apiView());

  tabTools = [installedTools, storeTools, apiTools];
  subviews = h('div', { class: 'subviews' }, installedView, storeView, apiViewEl);
  const toolbar = h('div', { class: 'toolbar' }, tabSeg, h('div', { class: 'sep' }), ...tabTools, h('div', { class: 'spacer' }),
    h('span', { class: 'faint', style: { fontSize: '12px' } }, 'Each extension runs sandboxed in its own Web Worker'));
  root.append(toolbar, subviews);

  setTab(['installed', 'store', 'api'].includes(tab) ? tab : 'installed');
  load(false);
  onLog((id) => { if (id === selected) { renderLog(); renderTry(); renderStatus(); } });
  on('extensions-menu', () => { renderTry(); renderList(); renderStatus(); });
}

export function show() {
  if (!dirty) load();
  if (tab === 'installed') loadRequests();
}
