// Nuclei templates: browse / edit the template library (community clone, My templates, added
// folders) and run templates natively against target URLs. Matches stream in as `nuclei:hit`
// and are also raised as Issues (source "Nuclei").
import { h, toast, split, debounce, throttle, contextMenu, confirmDialog, store, save, esc, copyText, originOf } from '../util.js';
import * as es from '../emptystate.js';
import { iconEl, icon } from '../icons.js';
import { createEditor, createMessagePane } from '../editor.js';
import { VTable } from '../vtable.js';
import { invoke, listen } from '../api.js';
import { on, emit, state } from '../store.js';
import { sendRequestToRepeater } from '../actions.js';
import { viewerMenu } from '../menus.js';
import { inScope } from '../scopematch.js';

const SEVS = ['critical', 'high', 'medium', 'low', 'info'];
const SEV_RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
const sevKey = (s) => (SEV_RANK[s] !== undefined ? s : 'info');
const NEW_TEMPLATE = `id: my-template
info:
  name: My template
  author: me
  severity: info
  description: What this template detects
  tags: custom

http:
  - method: GET
    path:
      - "{{BaseURL}}/"
    matchers-condition: and
    matchers:
      - type: word
        part: body
        words:
          - "Welcome"
      - type: status
        status:
          - 200
`;

let root, tabSeg, subviews, tabTools, libBadge, hitsBadge;
let lib = null;
let all = [];
let rows = [];
let loading = false;
let tab = store('nu.tab', 'templates');
const f = Object.assign({ q: '', sev: [], runnable: true, source: '', tags: '', exclude: 'dos,fuzz,intrusive' }, store('nu.filter', {}));
let table, countEl, sevWrap, srcSel, runBtn, dlBtn, emptyCard;
let detailEl, editor, edStatus, saveBtn, delBtn, edTitle, current = null, editingKey = null, dirty = false, drafting = false;
// scan
let targetsIn, tplInfo, cfgEls = {}, startBtn, stopBtn, progEl, progBar, progText, progLabel, deadEl, runningEl, hitTable, reqTable, reqPane, respPane, scanNote, resSeg, matchBadge, reqBadge, resBody;
let reqRows = [];
let resTab = store('nu.res', 'requests');
const MAX_REQ_ROWS = 20000;
let hitTarget = null;
let single = null; // { key, id } when running one template from the detail pane
let progress = null;
let runId = 0;
let hits = [];

const fmt = (n) => (n || 0).toLocaleString();

function saveFilter() { save('nu.filter', f); }

function tagList(s) { return s.split(',').map((x) => x.trim().toLowerCase()).filter(Boolean); }

function matches(m, { ignoreSev = false } = {}) {
  if (f.runnable && !m.supported) return false;
  if (!ignoreSev && f.sev.length && !f.sev.includes(sevKey(m.severity))) return false;
  if (f.source && m.source !== f.source) return false;
  const inc = tagList(f.tags);
  if (inc.length && !inc.some((t) => m.tags.includes(t))) return false;
  const exc = tagList(f.exclude);
  if (exc.length && exc.some((t) => m.tags.includes(t))) return false;
  if (f.q) {
    const hay = m._hay || (m._hay = `${m.tid} ${m.name} ${m.tags.join(' ')} ${m.cve} ${m.key} ${m.author}`.toLowerCase());
    for (const w of f.q.toLowerCase().split(/\s+/)) if (w && !hay.includes(w)) return false;
  }
  return true;
}

function filtered() { return all.filter((m) => matches(m)); }

// ---------------------------------------------------------------------------- library

let queued = null; // a load requested while another was running (the library changed meanwhile)

async function load(reload = false) {
  if (loading) { queued = { reload: reload || !!queued?.reload }; return; }
  loading = true;
  countEl.textContent = reload ? 'Scanning template folders…' : 'Loading library…';
  try {
    lib = await invoke('nuclei_index', { reload });
    all = lib.templates.map((m) => ({ ...m, tid: m.id, id: m.key }));
    renderSources();
    render();
    renderDownload();
  } catch (e) {
    toast(String(e), 'error');
  } finally {
    loading = false;
    if (queued) { const q = queued; queued = null; load(q.reload); }
  }
}

function renderSources() {
  const cur = f.source;
  srcSel.replaceChildren(h('option', { value: '' }, 'All sources'),
    ...lib.sources.filter((s) => s.exists).map((s) => h('option', { value: s.id }, `${s.kind === 'community' ? 'Community' : s.label} (${fmt(s.count)})`)));
  srcSel.value = lib.sources.some((s) => s.id === cur && s.exists) ? cur : '';
  f.source = srcSel.value;
}

function renderDownload() {
  const community = lib?.sources.find((s) => s.kind === 'community');
  dlBtn.replaceChildren(iconEl('download'), lib?.downloading ? 'Downloading…' : community?.exists ? 'Update community' : 'Download community');
  dlBtn.disabled = !!lib?.downloading;
  dlBtn.title = lib?.git ? `git clone of github.com/projectdiscovery/nuclei-templates into\n${lib.community_dir}` : 'Needs Git on PATH. You can also clone the repository yourself and use Add folder.';
}

function render() {
  if (!lib) return;
  rows = filtered();
  table.setData(rows);
  // severity counts with every other filter applied
  const counts = Object.fromEntries(SEVS.map((s) => [s, 0]));
  for (const m of all) if (matches(m, { ignoreSev: true })) counts[sevKey(m.severity)]++;
  sevWrap.querySelectorAll('button').forEach((b) => {
    b.classList.toggle('on', f.sev.includes(b.dataset.s));
    b.querySelector('b').textContent = fmt(counts[b.dataset.s]);
  });
  const runnable = rows.filter((m) => m.supported).length;
  const http = all.filter((m) => m.protocol === 'http');
  countEl.textContent = `${fmt(rows.length)} shown · ${fmt(all.length)} templates · ${fmt(http.filter((m) => m.supported).length)} of ${fmt(http.length)} HTTP templates runnable${lib.ms >= 300 ? ` · indexed in ${(lib.ms / 1000).toFixed(1)} s` : ''}`;
  runBtn.replaceChildren(iconEl('play'), `Run ${fmt(runnable)} template${runnable === 1 ? '' : 's'}…`);
  runBtn.disabled = !runnable;
  libBadge.textContent = fmt(all.length);
  emptyCard.hidden = all.length > 0;
  renderScanInfo();
}

function sevPill(s) { return `<span class="sev sev-${sevKey(s)}">${esc(s || 'info')}</span>`; }

function statusHtml(m) {
  if (!m.supported) return `<span class="nu-why" title="${esc(m.reason || '')}">${esc(m.protocol !== 'http' ? m.protocol : 'unsupported')}</span>`;
  return `<span class="nu-ok">runnable</span>${m.oob ? ' <span class="nu-oob" title="Uses {{interactsh-url}}: needs the OOB listener (Settings)">OOB</span>' : ''}`;
}

async function select(m) {
  if (!m) return;
  if (dirty && !(await confirmDialog('Discard changes?', 'The template you are editing has unsaved changes.', { ok: 'Discard', danger: true }))) {
    if (editingKey) table.select(editingKey);
    return;
  }
  try {
    current = await invoke('nuclei_template', { key: m.key });
    editingKey = m.key;
    drafting = false;
    showDetail();
  } catch (e) {
    toast(String(e), 'error');
  }
}

function kv(label, value) {
  return value ? h('div', { class: 'nu-kv' }, h('span', { class: 'nu-k' }, label), h('span', { class: 'nu-v' }, value)) : null;
}

function showDetail() {
  const t = current;
  const m = t?.meta;
  const editable = drafting || !!m?.custom;
  detailEl.replaceChildren();
  if (!t && !drafting) {
    detailEl.append(es.note(all.length ? es.done('Select a template', 'See what it does, read its YAML, or run it.') : es.idle('Nothing to show yet')));
    editor.value = '';
    edTitle.textContent = 'Template';
    saveBtn.hidden = delBtn.hidden = true;
    return;
  }
  if (m) {
    const cls = t.classification || [];
    const cvss = cls.find(([k]) => k === 'cvss-score')?.[1];
    detailEl.append(...[
      h('div', { class: 'nu-dh' },
        h('span', { html: sevPill(m.severity) }),
        h('span', { class: 'nu-dname', title: m.name }, m.name),
        h('div', { class: 'spacer' }),
        m.supported ? h('button', { class: 'btn primary sm', onclick: () => runSingle(m) }, iconEl('play'), 'Run…') : null,
        !m.custom ? h('button', { class: 'btn ghost sm', title: 'Copy into My templates and edit it', onclick: () => editCopy() }, iconEl('copy'), 'Edit a copy') : null),
      h('div', { class: 'nu-dsub' }, h('span', { class: 'mono' }, m.id), m.author ? ` · by ${m.author}` : '', ` · ${m.requests || 0} request${m.requests === 1 ? '' : 's'}`),
      m.supported ? null : h('div', { class: 'nu-warn' }, iconEl('alert'), `Can't run in Belchy: ${m.reason || 'unsupported'}`),
      m.oob ? h('div', { class: 'nu-note' }, 'Uses {{interactsh-url}}: Belchy points it at your OOB listener (HTTP callbacks only). Turn the listener on in Settings.') : null,
      m.tags.length ? h('div', { class: 'nu-tags' }, m.tags.map((tg) => h('button', { class: 'nu-tag', title: 'Filter by this tag', onclick: () => { f.tags = tg; tagsIn.value = tg; saveFilter(); render(); } }, tg))) : null,
      h('div', { class: 'nu-kvs' },
        kv('CVE', m.cve),
        kv('CVSS', cvss),
        kv('CWE', cls.find(([k]) => k === 'cwe-id')?.[1]),
        kv('File', h('span', { class: 'mono nu-path', title: t.path }, t.path))),
      t.description ? h('p', { class: 'nu-desc' }, t.description) : null,
      t.remediation ? h('p', { class: 'nu-desc' }, h('b', {}, 'Fix: '), t.remediation) : null,
      t.references?.length ? h('div', { class: 'nu-refs' }, t.references.slice(0, 6).map((r) => h('div', { class: 'mono', title: 'Right-click to copy', oncontextmenu: (e) => { e.preventDefault(); copyText(r); toast('Copied', 'ok', 1000); } }, r))) : null].filter(Boolean));
  } else {
    detailEl.append(h('div', { class: 'nu-dh' }, h('span', { class: 'nu-dname' }, 'New template (not saved)')),
      h('div', { class: 'nu-dsub' }, 'Saved into My templates. The editor validates as you type.'));
  }
  edTitle.textContent = drafting ? 'New template' : m.custom ? 'Template (My templates)' : 'Template (read-only)';
  editor.setReadOnly(!editable);
  editor.value = drafting ? editor.value : t.source;
  saveBtn.hidden = !editable;
  delBtn.hidden = !(m && m.custom && !drafting);
  dirty = false;
  edStatus.className = 'chk-status info';
  edStatus.textContent = editable ? 'Ctrl+S saves into My templates' : m.custom ? '' : 'Community and folder templates are read-only here: use "Edit a copy".';
}

const tagsIn = h('input', { class: 'input sm nu-tagsin', placeholder: 'tags: cve,panel', spellcheck: 'false', title: 'Only templates with ANY of these tags' });

function newTemplate(src = NEW_TEMPLATE) {
  drafting = true;
  current = null;
  editingKey = null;
  editor.value = src;
  showDetail();
  editor.setReadOnly(false);
  validate();
  editor.focus();
}

function editCopy() {
  if (!current) return;
  const src = current.source.replace(/^id:\s*(\S+)/m, (_, id) => `id: ${id}-custom`);
  newTemplate(src);
}

const validate = debounce(async () => {
  if (editor.textarea.readOnly) return;
  try {
    const m = await invoke('nuclei_validate', { source: editor.value });
    edStatus.className = 'chk-status ' + (m.supported ? 'ok' : 'err');
    edStatus.textContent = m.supported ? `✓ ${m.id}: runnable, ${m.requests} request${m.requests === 1 ? '' : 's'}${m.oob ? ', uses OOB' : ''}` : `Valid YAML, but Belchy can't run it: ${m.reason}`;
  } catch (e) {
    edStatus.className = 'chk-status err';
    edStatus.textContent = String(e);
  }
}, 250);

async function saveTemplate() {
  if (saveBtn.hidden) return;
  try {
    const m = await invoke('nuclei_save', { source: editor.value, previous: drafting ? null : editingKey });
    dirty = false;
    drafting = false;
    toast(`Saved ${m.id}`, 'ok', 1400);
    await load(false);
    const row = all.find((x) => x.key === m.key);
    if (row) {
      if (!matches(row)) { f.q = ''; f.source = ''; searchIn.value = ''; saveFilter(); render(); }
      table.select(row.key, true);
    }
  } catch (e) {
    edStatus.className = 'chk-status err';
    edStatus.textContent = String(e);
  }
}

async function deleteTemplate() {
  const m = current?.meta;
  if (!m?.custom) return;
  if (!(await confirmDialog('Delete template?', `${m.id} will be removed from My templates.`, { ok: 'Delete', danger: true }))) return;
  try {
    await invoke('nuclei_delete', { key: m.key });
    current = null;
    editingKey = null;
    dirty = false;
    await load(false);
    showDetail();
  } catch (e) { toast(String(e), 'error'); }
}

function importFiles() {
  const input = h('input', { type: 'file', multiple: true, accept: '.yaml,.yml' });
  input.addEventListener('change', async () => {
    const files = await Promise.all([...input.files].map(async (file) => ({ name: file.name, text: await file.text() })));
    if (!files.length) return;
    try {
      const r = await invoke('nuclei_import', { files });
      toast(`Imported ${r.saved} template${r.saved === 1 ? '' : 's'} into My templates${r.errors.length ? ` · ${r.errors.length} skipped` : ''}`, r.errors.length && !r.saved ? 'error' : 'ok', 5000);
      if (r.errors.length) console.warn('Nuclei import:', r.errors);
      await load(false);
    } catch (e) { toast(String(e), 'error'); }
  });
  input.click();
}

async function addFolder() {
  try {
    if (await invoke('nuclei_add_folder', { path: null })) { await load(true); toast('Folder added', 'ok', 1400); }
  } catch (e) { toast(String(e), 'error'); }
}

function sourcesMenu(e) {
  const folders = (lib?.sources || []).filter((s) => s.kind === 'folder');
  const r = e.currentTarget.getBoundingClientRect();
  contextMenu(r.left, r.bottom + 4, [
    { label: 'Import template files…', action: importFiles },
    { label: 'Add a folder of templates…', action: addFolder },
    { label: 'Rescan all folders', action: () => load(true) },
    folders.length ? { header: 'Added folders' } : null,
    ...folders.map((s) => ({ label: `Remove ${s.label} (${fmt(s.count)})`, action: async () => { await invoke('nuclei_remove_folder', { path: s.path }); load(true); } })),
  ].filter(Boolean));
}

async function download() {
  if (lib && !lib.git) return toast('Git was not found on PATH. Install Git, or clone github.com/projectdiscovery/nuclei-templates and use Sources → Add a folder.', 'error', 7000);
  try {
    await invoke('nuclei_download');
    lib.downloading = true;
    renderDownload();
  } catch (e) { toast(String(e), 'error'); }
}

// ---------------------------------------------------------------------------- scan

function targetLines() { return targetsIn.value.split('\n').map((s) => s.trim()).filter((s) => s && !s.startsWith('#')); }

function selectedKeys() {
  if (single) return [single.key];
  return rows.filter((m) => m.supported).map((m) => m.key);
}

function renderScanInfo() {
  if (!tplInfo) return;
  const n = selectedKeys().length;
  const t = targetLines().length;
  tplInfo.replaceChildren(
    single
      ? h('span', {}, 'One template: ', h('b', { class: 'mono' }, single.id), ' ', h('button', { class: 'db-link', onclick: () => { single = null; renderScanInfo(); } }, 'use the filtered list instead'))
      : h('span', {}, h('b', {}, fmt(n)), ` runnable template${n === 1 ? '' : 's'} from the Templates filter`, f.exclude ? h('span', { class: 'faint' }, ` (excluding tags ${f.exclude})`) : null, ' ', h('button', { class: 'db-link', onclick: () => setTab('templates') }, 'change')));
  startBtn.disabled = !n || !t || !!(progress && !progress.finished);
  scanNote.textContent = n && t ? `${fmt(n * t)} template runs: ${fmt(n)} × ${fmt(t)} target${t === 1 ? '' : 's'}` : t ? '' : 'Add at least one target URL';
}

function runSingle(m) {
  single = { key: m.key, id: m.tid || m.id };
  setTab('scan');
  renderScanInfo();
  if (!targetLines().length) targetsIn.focus();
}

function historyOrigins(scopedOnly) {
  const scope = state.settings?.scope || [];
  const seen = new Set();
  for (const r of state.rows || []) {
    if (!r.host) continue;
    if (scopedOnly && !inScope(scope, r.host)) continue;
    seen.add(originOf(r));
    if (seen.size >= 500) break;
  }
  return [...seen];
}

function addTargets(list) {
  const cur = new Set(targetLines());
  const add = list.filter((x) => !cur.has(x));
  if (!add.length) return toast('No new targets to add', 'info', 1600);
  targetsIn.value = [...targetLines(), ...add].join('\n');
  save('nu.targets', targetsIn.value);
  renderScanInfo();
}

function config() {
  const num = (el, d, lo, hi) => Math.max(lo, Math.min(hi, parseInt(el.value, 10) || d));
  return {
    concurrency: num(cfgEls.concurrency, 20, 1, 100),
    timeout_s: num(cfgEls.timeout, 10, 1, 120),
    max_requests: num(cfgEls.max, 300, 1, 20000),
    follow_redirects: cfgEls.redirects.checked,
    report: cfgEls.report.checked,
  };
}

async function start() {
  const targets = targetLines();
  const keys = selectedKeys();
  if (!targets.length || !keys.length) return;
  const scope = state.settings?.scope || [];
  const hasScope = scope.some((s) => !s.startsWith('!'));
  const hostOf = (u) => { try { return new URL(u.includes('://') ? u : 'https://' + u).hostname; } catch { return u; } };
  const outside = hasScope ? targets.filter((t) => !inScope(scope, hostOf(t))) : [];
  const runs = keys.length * targets.length;
  if (outside.length || runs > 3000 || !hasScope) {
    const why = [
      outside.length ? `${outside.length} target${outside.length === 1 ? ' is' : 's are'} not in your scope (${outside.slice(0, 3).join(', ')}${outside.length > 3 ? '…' : ''}).` : null,
      !hasScope ? 'No scope is set for this project.' : null,
      runs > 3000 ? `This is ${fmt(runs)} template runs and will send many thousands of requests.` : null,
    ].filter(Boolean).join('\n');
    if (!(await confirmDialog('Start the Nuclei scan?', `${why}\nOnly scan systems you are authorised to test.`, { ok: 'Start scan', danger: true }))) return;
  }
  clearResults();
  try {
    const r = await invoke('nuclei_run', { targets, keys, config: config() });
    adoptRun(r.id);
    if (!progress || progress.id !== r.id) progress = { id: r.id, done: 0, total: r.total, requests: 0, matched: 0, errors: 0, finished: false, label: 'Starting', elapsed_ms: 0, templates: r.templates, targets: r.targets, dead_hosts: [] };
    const skipped = [r.unsupported ? `${r.unsupported} unsupported` : null, r.need_oob ? `${r.need_oob} need the OOB listener (Settings)` : null].filter(Boolean);
    if (skipped.length) toast(`Skipped ${skipped.join(' and ')}`, 'info', 6000);
    renderProgress();
  } catch (e) { toast(String(e), 'error', 6000); }
}

function renderProgress() {
  const p = progress;
  progEl.hidden = !p;
  if (!p) { renderScanInfo(); return; }
  const pct = p.total ? Math.min(100, (p.done / p.total) * 100) : 0;
  progBar.style.width = pct.toFixed(1) + '%';
  progEl.classList.toggle('live', !p.finished);
  const secs = p.elapsed_ms / 1000;
  const rps = secs > 1 ? p.requests / secs : 0;
  progText.replaceChildren(...[
    h('span', {}, h('b', {}, `${fmt(p.done)} / ${fmt(p.total)}`), ' runs'),
    h('span', {}, h('b', {}, fmt(p.requests)), ' requests'),
    rps ? h('span', {}, h('b', {}, rps.toFixed(rps < 10 ? 1 : 0)), ' req/s') : null,
    h('span', { class: p.matched ? 'nu-hit' : '' }, h('b', {}, fmt(p.matched)), ` match${p.matched === 1 ? '' : 'es'}`),
    p.errors ? h('span', { class: 'faint' }, `${fmt(p.errors)} errors`) : null,
    h('span', { class: 'faint' }, fmtDur(p.elapsed_ms))].filter(Boolean));
  progLabel.textContent = p.finished ? (p.stopped ? 'Stopped' : 'Finished') : p.label || '';
  const running = p.finished ? [] : p.running || [];
  runningEl.hidden = !running.length;
  runningEl.replaceChildren(...(running.length ? [
    h('div', { class: 'nu-label' }, `Running now${p.running_total > running.length ? ` (${fmt(p.running_total)})` : ''}`),
    ...running.map((r) => h('div', { class: 'nu-runrow mono', title: r }, h('span', { class: 'nu-spin' }), r)),
  ] : []));
  deadEl.hidden = !p.dead_hosts?.length;
  deadEl.textContent = p.dead_hosts?.length ? `Skipped after repeated connection errors: ${p.dead_hosts.join(', ')}` : '';
  stopBtn.disabled = p.finished;
  hitTable.refreshEmpty();
  reqTable.refreshEmpty();
  renderBadges();
  renderScanInfo();
}

function renderBadges() {
  hitsBadge.textContent = fmt(hits.length);
  matchBadge.textContent = fmt(hits.length);
  reqBadge.textContent = fmt(reqRows.length);
}

function clearResults() {
  hits = [];
  reqRows = [];
  hitTable.setData([]);
  reqTable.setData([]);
  reqPane.setEmpty('Select a request or a match');
  respPane.setEmpty('Select a request or a match');
  renderBadges();
}

function setResTab(t) {
  resTab = t;
  save('nu.res', t);
  resSeg.querySelectorAll('button').forEach((b) => b.classList.toggle('on', b.dataset.m === t));
  hitTable.el.hidden = t !== 'matches';
  reqTable.el.hidden = t !== 'requests';
  (t === 'matches' ? hitTable : reqTable).refresh?.();
}

const flushReqs = throttle(() => reqTable.setData(reqRows), 250);

async function showReq(r) {
  if (!r) return;
  try {
    const v = await invoke('nuclei_request', { seq: r.seq });
    if (!v) return;
    hitTarget = v.target;
    if (v.request) reqPane.setMessage(v.request, { title: 'Request', url: r.url });
    else reqPane.setEmpty('No longer kept: only the most recent 64 MB of traffic is stored');
    if (v.response) respPane.setMessage(v.response, { title: 'Response', reflectFrom: v.request?.raw });
    else respPane.setEmpty(r.error ? `No response: ${r.error}` : 'No longer kept: only the most recent 64 MB of traffic is stored', !!r.error);
    respPane.setSearch('', { scroll: false });
  } catch (e) { toast(String(e), 'error'); }
}

function reqMenu(r, e) {
  contextMenu(e.clientX, e.clientY, [
    { header: `${r.method} ${r.url}` },
    { label: 'Send to Repeater', action: async () => { const v = await invoke('nuclei_request', { seq: r.seq }); if (v?.request) sendRequestToRepeater(v.target, v.request.raw, r.template); else toast('Request no longer kept', 'error'); } },
    { label: 'Show template', action: () => { const m = all.find((x) => x.tid === r.template); if (m) openTemplate(m.key); } },
    { label: 'Copy URL', action: () => copyText(r.url) },
  ]);
}

/** A newer run started (its events can arrive before nuclei_run returns): start a fresh list. */
function adoptRun(id) {
  if (id <= runId) return;
  runId = id;
  clearResults();
}

function fmtDur(ms) {
  const s = Math.round(ms / 1000);
  return s < 60 ? `${s}s` : `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`;
}

async function showHit(r) {
  if (!r) return;
  try {
    const v = await invoke('nuclei_hit', { idx: r.idx });
    if (!v) return;
    hitTarget = v.target;
    reqPane.setMessage(v.request, { title: 'Request', url: r.url });
    respPane.setMessage(v.response, { title: 'Response', reflectFrom: v.request?.raw });
    const term = r.extracted?.[0];
    respPane.setSearch(term || '', { scroll: false });
  } catch (e) { toast(String(e), 'error'); }
}

async function hitMenu(r, e) {
  const v = await invoke('nuclei_hit', { idx: r.idx }).catch(() => null);
  contextMenu(e.clientX, e.clientY, [
    { header: r.tid },
    v && { label: 'Send to Repeater', action: () => sendRequestToRepeater(v.target, v.request.raw, r.tid) },
    r.issue && { label: 'Open in Issues', action: () => { emit('navigate', 'checks'); emit('show-issues'); } },
    { label: 'Show template', action: () => openTemplate(r.key) },
    { label: 'Copy URL', action: () => copyText(r.url) },
    r.extracted?.length ? { label: 'Copy extracted values', action: () => copyText(r.extracted.join('\n')) } : null,
  ].filter(Boolean));
}

function openTemplate(key) {
  setTab('templates');
  let row = all.find((m) => m.key === key);
  if (row && !matches(row)) { f.q = ''; f.sev = []; f.source = ''; f.tags = ''; f.runnable = false; searchIn.value = ''; tagsIn.value = ''; saveFilter(); syncChips(); render(); }
  row = all.find((m) => m.key === key);
  if (row) table.select(row.key, true);
}

// ---------------------------------------------------------------------------- page

let searchIn, runnableChip;

function syncChips() {
  runnableChip.classList.toggle('on', f.runnable);
  srcSel.value = f.source;
}

function setTab(t) {
  tab = t;
  save('nu.tab', t);
  tabSeg.querySelectorAll('button').forEach((b) => b.classList.toggle('on', b.dataset.m === t));
  subviews.querySelectorAll('.subview').forEach((sv) => sv.classList.toggle('active', sv.dataset.m === t));
  tabTools.forEach((el) => (el.hidden = el.dataset.for !== t));
  if (t === 'scan') renderScanInfo();
}

export function init(el) {
  root = el;
  libBadge = h('span', { class: 'seg-badge' }, '0');
  hitsBadge = h('span', { class: 'seg-badge' }, '0');
  tabSeg = h('div', { class: 'seg seg-lg' },
    h('button', { 'data-m': 'templates', onclick: () => setTab('templates') }, iconEl('list'), 'Templates', libBadge),
    h('button', { 'data-m': 'scan', onclick: () => setTab('scan') }, iconEl('crosshair'), 'Scan', hitsBadge));

  // ---- templates tab
  searchIn = h('input', { class: 'input sm nu-search', placeholder: 'Search id, name, tag, CVE…', spellcheck: 'false', value: f.q });
  searchIn.addEventListener('input', debounce(() => { f.q = searchIn.value.trim(); saveFilter(); render(); }, 140));
  sevWrap = h('div', { class: 'nu-sevs' }, SEVS.map((s) => h('button', { class: `nu-sevchip s-${s}`, 'data-s': s, title: `Only ${s} (click again to clear)`, onclick: () => {
    f.sev = f.sev.includes(s) ? f.sev.filter((x) => x !== s) : [...f.sev, s];
    saveFilter(); render();
  } }, s, h('b', {}, '0'))));
  runnableChip = h('button', { class: 'chip-toggle', title: 'Hide templates Belchy cannot run (other protocols, flow, …)', onclick: () => { f.runnable = !f.runnable; syncChips(); saveFilter(); render(); } }, 'Runnable only');
  srcSel = h('select', { class: 'select sm' });
  srcSel.addEventListener('change', () => { f.source = srcSel.value; saveFilter(); render(); });
  tagsIn.value = f.tags;
  tagsIn.addEventListener('input', debounce(() => { f.tags = tagsIn.value; saveFilter(); render(); }, 200));
  const excludeIn = h('input', { class: 'input sm nu-tagsin', placeholder: 'exclude tags', spellcheck: 'false', value: f.exclude, title: 'Hide templates with ANY of these tags (dos, fuzz and intrusive are hidden by default)' });
  excludeIn.addEventListener('input', debounce(() => { f.exclude = excludeIn.value; saveFilter(); render(); }, 200));
  countEl = h('span', { class: 'nu-count' });
  syncChips();

  table = new VTable({
    columns: [
      { key: 'severity', label: 'Severity', width: 94, html: (m) => sevPill(m.severity), sortGet: (m) => SEV_RANK[sevKey(m.severity)] },
      { key: 'tid', label: 'ID', width: 230, html: (m) => `<span class="mono">${esc(m.tid)}</span>`, title: (m) => m.key },
      { key: 'name', label: 'Name', width: 320, title: (m) => m.name },
      { key: 'tags', label: 'Tags', width: 220, get: (m) => m.tags.join(', ') },
      { key: 'cve', label: 'CVE', width: 120 },
      { key: 'requests', label: 'Req', width: 46, sortGet: (m) => m.requests },
      { key: 'source', label: 'Source', width: 90 },
      { key: 'status', label: 'Status', width: 150, html: statusHtml, sortGet: (m) => (m.supported ? 1 : 0), title: (m) => m.reason || '' },
      { key: 'author', label: 'Author', width: 140, hidden: true },
    ],
    sort: { key: 'severity', dir: -1 },
    storeKey: 'nuclei',
    rowClass: (m) => (m.supported ? '' : 'nu-off'),
    empty: () => (lib ? es.noMatch() : es.busy('', 'Loading the library…')),
    onSelect: (m) => select(m),
    onActivate: (m) => m.supported && runSingle(m),
    onContext: (m, e) => contextMenu(e.clientX, e.clientY, [
      { header: m.tid },
      m.supported && { label: 'Run this template…', action: () => runSingle(m) },
      { label: 'Copy id', action: () => copyText(m.tid) },
      m.tags.length && { label: `Filter by tag “${m.tags[0]}”`, action: () => { f.tags = m.tags[0]; tagsIn.value = f.tags; saveFilter(); render(); } },
    ].filter(Boolean)),
  });
  emptyCard = h('div', { class: 'nu-empty', hidden: true },
    h('div', { class: 'nu-empty-t' }, 'No Nuclei templates yet'),
    h('p', {}, 'Download the community library (around 12,000 HTTP templates, needs Git), add a folder you already have (for example ~/nuclei-templates), or import / write your own.'),
    h('div', { class: 'nu-empty-a' },
      h('button', { class: 'btn primary sm', onclick: download }, iconEl('download'), 'Download community templates'),
      h('button', { class: 'btn sm', onclick: addFolder }, iconEl('folder'), 'Add folder…'),
      h('button', { class: 'btn sm', onclick: importFiles }, iconEl('upload'), 'Import files…'),
      h('button', { class: 'btn ghost sm', onclick: () => newTemplate() }, iconEl('plus'), 'New template')));
  const libCard = h('div', { class: 'card nu-lib' },
    h('div', { class: 'nu-filters' }, searchIn, sevWrap, runnableChip, srcSel, tagsIn, excludeIn),
    h('div', { class: 'nu-tablewrap' }, table.el, emptyCard),
    h('div', { class: 'nu-foot' }, countEl));

  detailEl = h('div', { class: 'nu-detail' });
  editor = createEditor({ mode: 'code:yaml', placeholder: 'Nuclei template (YAML)', onInput: () => { dirty = true; validate(); } });
  edTitle = h('span', { class: 'pane-title' }, 'Template');
  edStatus = h('span', { class: 'chk-status info' });
  saveBtn = h('button', { class: 'btn primary sm', hidden: true, title: 'Save into My templates (Ctrl+S)', onclick: saveTemplate }, iconEl('check'), 'Save');
  delBtn = h('button', { class: 'btn ghost sm icon', hidden: true, title: 'Delete from My templates', html: icon('trash'), onclick: deleteTemplate });
  const edPane = h('div', { class: 'pane' },
    h('div', { class: 'pane-head' }, edTitle, h('div', { class: 'spacer' }), delBtn, saveBtn),
    h('div', { class: 'pane-body' }, editor.el),
    h('div', { class: 'chk-foot' }, edStatus));
  edPane.addEventListener('keydown', (e) => { if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 's') { e.preventDefault(); saveTemplate(); } });
  const right = split([h('div', { class: 'card nu-detail-card' }, detailEl), edPane], { dir: 'v', key: 'nu-right-v', initial: 0.36 });
  const tplView = h('div', { class: 'subview', 'data-m': 'templates' }, split([libCard, right], { dir: 'h', key: 'nu-h', initial: 0.6 }));

  dlBtn = h('button', { class: 'btn ghost sm', onclick: download }, iconEl('download'), 'Download community');
  runBtn = h('button', { class: 'btn primary sm', onclick: () => { single = null; setTab('scan'); } }, iconEl('play'), 'Run…');
  const tplTools = h('div', { class: 'xs-tools', 'data-for': 'templates' },
    h('button', { class: 'btn sm', onclick: () => newTemplate() }, iconEl('plus'), 'New template'),
    h('button', { class: 'btn ghost sm', onclick: sourcesMenu }, iconEl('folder'), 'Sources', h('span', { html: icon('chevronDown') })),
    dlBtn,
    h('button', { class: 'btn ghost sm icon', title: 'Rescan template folders', html: icon('refresh'), onclick: () => load(true) }),
    h('div', { class: 'spacer' }), runBtn);

  // ---- scan tab
  targetsIn = h('textarea', { class: 'input nu-targets', spellcheck: 'false', placeholder: 'https://app.example.com\nhttps://api.example.com/v2\nexample.org:8443' });
  targetsIn.value = store('nu.targets', '');
  targetsIn.addEventListener('input', debounce(() => { save('nu.targets', targetsIn.value); renderScanInfo(); }, 200));
  tplInfo = h('div', { class: 'nu-tplinfo' });
  const numIn = (v, title) => h('input', { class: 'input sm', type: 'number', value: v, title, style: { width: '76px' } });
  cfgEls.concurrency = numIn(20, 'Templates run in parallel');
  cfgEls.timeout = numIn(10, 'Seconds per request');
  cfgEls.max = numIn(300, 'Max requests one template may send per target');
  cfgEls.redirects = h('input', { type: 'checkbox' });
  cfgEls.report = h('input', { type: 'checkbox', checked: true });
  startBtn = h('button', { class: 'btn primary', onclick: start }, iconEl('play'), 'Start scan');
  stopBtn = h('button', { class: 'btn ghost danger', disabled: true, onclick: () => invoke('nuclei_stop').catch(() => {}) }, iconEl('stop'), 'Stop');
  scanNote = h('span', { class: 'faint nu-note2' });
  progBar = h('div', { class: 'dash-bar-fill' });
  progText = h('div', { class: 'nu-progtext' });
  progLabel = h('div', { class: 'nu-proglabel mono' });
  deadEl = h('div', { class: 'nu-warn', hidden: true });
  runningEl = h('div', { class: 'nu-running', hidden: true });
  progEl = h('div', { class: 'nu-prog', hidden: true }, h('div', { class: 'dash-bar' }, progBar), progText, progLabel, runningEl, deadEl);
  const setup = h('div', { class: 'card nu-setup' },
    h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Targets'), h('div', { class: 'spacer' }),
      h('button', { class: 'btn ghost sm', title: 'Origins of in-scope hosts seen in History', onclick: () => addTargets(historyOrigins(true)) }, iconEl('scope'), 'In-scope hosts'),
      h('button', { class: 'btn ghost sm', title: 'Every origin seen in History', onclick: () => addTargets(historyOrigins(false)) }, iconEl('history'), 'History hosts')),
    h('div', { class: 'nu-setup-body' },
      targetsIn,
      h('div', { class: 'nu-label' }, 'Templates'), tplInfo,
      h('div', { class: 'nu-label' }, 'Options'),
      h('div', { class: 'nu-opts' },
        h('label', {}, 'Parallel templates', cfgEls.concurrency),
        h('label', {}, 'Timeout (s)', cfgEls.timeout),
        h('label', {}, 'Max requests / template', cfgEls.max),
        h('label', { class: 'nu-check' }, cfgEls.redirects, 'Follow redirects for every template'),
        h('label', { class: 'nu-check' }, cfgEls.report, 'Add matches to Issues')),
      h('div', { class: 'nu-faint' }, 'Requests honour the per-host throttle in Settings. Templates using {{interactsh-url}} need the OOB listener.'),
      h('div', { class: 'nu-run' }, startBtn, stopBtn, scanNote),
      progEl));

  hitTable = new VTable({
    columns: [
      { key: 'severity', label: 'Severity', width: 94, html: (r) => sevPill(r.severity), sortGet: (r) => SEV_RANK[sevKey(r.severity)] },
      { key: 'tid', label: 'Template', width: 180, html: (r) => `<span class="mono">${esc(r.tid)}</span>`, sortGet: (r) => r.tid },
      { key: 'name', label: 'Name', width: 190, title: (r) => r.name },
      { key: 'matcher', label: 'Matcher', width: 100, get: (r) => r.matcher || '' },
      { key: 'url', label: 'Matched at', width: 290, html: (r) => `<span class="mono">${esc(r.url)}</span>`, title: (r) => r.url },
      { key: 'extracted', label: 'Extracted', width: 150, get: (r) => (r.extracted || []).join(', '), title: (r) => (r.extracted || []).join('\n') },
      { key: 'cve', label: 'CVE', width: 120, hidden: true },
      { key: 'time', label: 'Time', width: 76, hidden: true, get: (r) => new Date(r.time).toLocaleTimeString(), sortGet: (r) => r.time },
    ],
    sort: { key: 'severity', dir: -1 },
    storeKey: 'nuclei-hits',
    empty: () => (!progress ? es.idle('Not started yet', 'Pick templates and targets on the left, then press Start scan. Matches are listed here.', 'nuclei') : progress.finished ? es.done('No matches', 'Nothing in this scan matched.') : es.busy('Matches are listed here as the scan finds them.')),
    onSelect: showHit,
    onContext: hitMenu,
    onActivate: (r) => openTemplate(r.key),
  });
  // hit rows: `id` = idx (VTable's row key), `tid` = the template id
  const stCls = (s) => (s >= 500 ? 's5' : s >= 400 ? 's4' : s >= 300 ? 's3' : s >= 200 ? 's2' : '');
  reqTable = new VTable({
    columns: [
      { key: 'seq', label: '#', width: 56, get: (r) => String(r.seq + 1), sortGet: (r) => r.seq },
      { key: 'template', label: 'Template', width: 190, html: (r) => `<span class="mono">${esc(r.template)}</span>`, title: (r) => r.template },
      { key: 'method', label: 'Method', width: 64, html: (r) => `<span class="db-method m-${esc(r.method.toLowerCase())}">${esc(r.method)}</span>` },
      { key: 'url', label: 'URL', width: 380, html: (r) => `<span class="mono">${esc(r.url)}</span>`, title: (r) => r.url },
      { key: 'status', label: 'Status', width: 62, html: (r) => (r.error ? '<span class="nu-errtxt">error</span>' : `<span class="db-status ${stCls(r.status)}">${r.status}</span>`), sortGet: (r) => r.status },
      { key: 'length', label: 'Length', width: 74, get: (r) => (r.error ? '' : r.length.toLocaleString()), sortGet: (r) => r.length },
      { key: 'ms', label: 'Time', width: 70, get: (r) => `${r.ms} ms`, sortGet: (r) => r.ms },
      { key: 'result', label: 'Result', width: 160, html: (r) => (r.matched ? '<span class="nu-ok">✓ match</span>' : r.error ? `<span class="nu-errtxt">${esc(r.error)}</span>` : ''), title: (r) => r.error || '', sortGet: (r) => (r.matched ? 2 : r.error ? 1 : 0) },
    ],
    sort: { key: 'seq', dir: -1 },
    storeKey: 'nuclei-reqs',
    rowClass: (r) => (r.matched ? 'found' : r.error ? 'nu-errrow' : ''),
    empty: () => (progress && !progress.finished ? es.busy('Every request the scan sends is listed here.') : es.idle('Not started yet', 'Pick templates and targets on the left, then press Start scan. Every request it sends is listed here.', 'nuclei')),
    onSelect: showReq,
    onContext: reqMenu,
  });
  reqPane = createMessagePane({ title: 'Request', empty: 'Select a request or a match', storeKey: 'nu-req', menu: (e) => viewerMenu(e, { pane: reqPane, kind: 'request', pair: () => respPane, target: () => hitTarget }) });
  respPane = createMessagePane({ title: 'Response', empty: 'Select a request or a match', storeKey: 'nu-resp', renderable: true, menu: (e) => viewerMenu(e, { pane: respPane, kind: 'response', pair: () => reqPane, target: () => hitTarget }) });
  reqTable.link(reqPane, respPane);
  matchBadge = h('span', { class: 'seg-badge' }, '0');
  reqBadge = h('span', { class: 'seg-badge' }, '0');
  resSeg = h('div', { class: 'seg' },
    h('button', { 'data-m': 'requests', onclick: () => setResTab('requests') }, 'Requests', reqBadge),
    h('button', { 'data-m': 'matches', onclick: () => setResTab('matches') }, 'Matches', matchBadge));
  resBody = h('div', { class: 'nu-resbody' }, reqTable.el, hitTable.el);
  const results = h('div', { class: 'card nu-results' },
    h('div', { class: 'card-head' }, resSeg, h('div', { class: 'spacer' }),
      h('span', { class: 'faint nu-hint' }, 'Right-click a row for Repeater · double-click a match to open its template')),
    resBody);
  const scanRight = split([results, split([reqPane.el, respPane.el], { dir: 'h', key: 'nu-msg-h', initial: 0.5 })], { dir: 'v', key: 'nu-scan-v', initial: 0.45 });
  const scanView = h('div', { class: 'subview', 'data-m': 'scan' }, split([setup, scanRight], { dir: 'h', key: 'nu-scan-h', initial: 0.3 }));

  const scanTools = h('div', { class: 'xs-tools', 'data-for': 'scan' },
    h('button', { class: 'btn ghost sm', onclick: clearResults }, iconEl('trash'), 'Clear results'));

  tabTools = [tplTools, scanTools];
  subviews = h('div', { class: 'subviews' }, tplView, scanView);
  root.append(h('div', { class: 'toolbar' }, tabSeg, h('div', { class: 'sep' }), ...tabTools), subviews);
  setTab(['templates', 'scan'].includes(tab) ? tab : 'templates');
  setResTab(resTab === 'matches' ? 'matches' : 'requests');
  showDetail();

  listen('nuclei:progress', (p) => {
    if (p.id < runId) return;
    adoptRun(p.id);
    progress = p;
    renderProgress();
  });
  listen('nuclei:hit', (r) => {
    if (r.run < runId) return;
    adoptRun(r.run);
    hits.push({ ...r, tid: r.id, id: r.idx });
    hitTable.setData(hits);
    const q = r.seq != null && reqRows.find((x) => x.seq === r.seq);
    if (q) { q.matched = true; flushReqs(); }
    renderBadges();
  });
  listen('nuclei:reqs', (b) => {
    if (b.run < runId) return;
    adoptRun(b.run);
    for (const row of b.rows) reqRows.push({ ...row, id: row.seq });
    if (reqRows.length > MAX_REQ_ROWS) reqRows.splice(0, reqRows.length - MAX_REQ_ROWS);
    flushReqs();
    renderBadges();
  });
  listen('nuclei:download', (d) => {
    if (!d.done) { toast(d.message, 'info', 4000); return; }
    toast(d.message, d.ok ? 'ok' : 'error', d.ok ? 3000 : 8000);
    load(true);
  });
  on('send:nuclei', async ({ targets = [], template = null } = {}) => {
    if (targets.length) addTargets(targets);
    if (!template) return setTab('scan');
    // one template for this target: show it, ready to run
    if (!lib) await load(false);
    openTemplate(template);
  });
  invoke('nuclei_hits').then((r) => {
    if (r.progress) { progress = r.progress; runId = r.progress.id; }
    hits = r.hits.map((x) => ({ ...x, tid: x.id, id: x.idx }));
    hitTable.setData(hits);
    renderProgress();
  }).catch(() => {});
  invoke('nuclei_requests').then((rows) => {
    reqRows = rows.map((x) => ({ ...x, id: x.seq }));
    reqTable.setData(reqRows);
    renderBadges();
  }).catch(() => {});
}

export async function show() {
  if (!lib) return load(false);
  // reload when templates were added / removed elsewhere (folders, downloads, imports)
  try { if ((await invoke('nuclei_gen')) !== lib.gen) load(false); } catch { /* ignore */ }
}
