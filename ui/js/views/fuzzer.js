// Fuzzer: send a request here, mark where to inject, pick one or more vulnerability classes, and
// fuzz with that class's payloads. Results use the Intruder table (status, length, time, request +
// response) plus Category and Detection columns, so a SQL error, /etc/passwd, a delay, a reflected
// payload or an evaluated template stands out. Built on the Intruder engine.
import { h, toast, split, store, debounce, parseUrlTarget, toggleSwitch, contextMenu, toEditorText, fmtBytes } from '../util.js';
import { iconEl, icon } from '../icons.js';
import { createEditorPane } from '../editor.js';
import { invoke } from '../api.js';
import { on, state } from '../store.js';
import { pget, pset } from '../pstore.js';
import { sendRequestToRepeater, sendTextToComparer, sendToDecoder, sendRequestToIntruder, sendRequestToMacros, saveText } from '../actions.js';
import { saveFinding } from '../findingsave.js';
import { convertSelectionItem, clipboardItems } from '../menus.js';
import { createAttackResults } from '../attackresults.js';
import { compareResults } from '../comparewith.js';
import { explainBlock } from '../explain.js';
import { CATEGORIES } from '../fuzzpayloads.js';

const cfg = {
  target: { host: '', port: 443, tls: true },
  template: 'GET /?q=§test§ HTTP/1.1\nHost: example.com\nUser-Agent: Belchy\nConnection: close\n\n',
  selected: ['sqli'],
  concurrency: 12,
  delay_ms: 0,
  time_threshold_ms: 4000,
  custom_payloads: '',
  custom_regex: '',
  url_encode: true,
  update_cl: true,
  // wordlist files: read from disk by the backend, never loaded or shown here
  files: [], // [{ path, name, size, lines, tag, missing? }]
  findings_only: false,
};
const FINDINGS_ONLY_ABOVE = 200_000; // matches the backend: bigger runs keep only hits
// per-project overrides of a category's payloads (id -> newline text)
let edited = {};
let mode = 'configure';
const attacks = new Map();
let current = null;

let tplPane, schemeSel, hostIn, portIn, posCount, catList, results, modeSeg, subviews, resultsBadge, catPane, payloadTa, countTag, curCat;
let fileList, addFileBtn, findingsSw, runInfo, startBtn;

const persist = debounce(() => pset('fuzzer', { ...cfg, edited }), 400);
function loadConfig() {
  // A temporary project is ephemeral: it never resurrects state from a previous run.
  const saved = pget('fuzzer', {});
  Object.assign(cfg, saved);
  edited = saved.edited || {};
  if (!Array.isArray(cfg.selected)) cfg.selected = ['sqli'];
  if (!Array.isArray(cfg.files)) cfg.files = [];
}

const payloadsFor = (id) => (id in edited ? edited[id] : (CATEGORIES.find((c) => c.id === id) || { payloads: [] }).payloads.join('\n'));
const listOf = (text) => text.split('\n').map((l) => l).filter((l, i, a) => l !== '' || i < a.length - 1).filter((l) => l !== '');

function countPositions(t) {
  return Math.floor((t.match(/§/g) || []).length / 2);
}

function autoMark(text) {
  const sep = text.indexOf('\n\n');
  let head = sep < 0 ? text : text.slice(0, sep);
  let body = sep < 0 ? '' : text.slice(sep + 2);
  const lines = head.split('\n');
  lines[0] = lines[0].replace(/(\?[^ ]*)/, (q) => q.replace(/=([^&\s#]*)/g, '=§$1§'));
  for (let i = 1; i < lines.length; i++) {
    if (/^cookie\s*:/i.test(lines[i])) {
      const c = lines[i].indexOf(':');
      lines[i] = lines[i].slice(0, c + 1) + lines[i].slice(c + 1).replace(/=([^;]*)/g, '=§$1§');
    }
  }
  head = lines.join('\n');
  const tb = body.trim();
  if (tb.startsWith('{')) body = body.replace(/(:\s*)("(?:\\.|[^"\\])*"|-?\d+(?:\.\d+)?)/g, (_, p, v) => (v[0] === '"' ? `${p}"§${v.slice(1, -1)}§"` : `${p}§${v}§`));
  else if (tb && !tb.includes('\n') && tb.includes('=')) body = body.replace(/=([^&]*)/g, '=§$1§');
  return sep < 0 ? head : head + '\n\n' + body;
}

function renderTarget() {
  schemeSel.value = cfg.target.tls ? 'https' : 'http';
  hostIn.value = cfg.target.host;
  portIn.value = cfg.target.port;
}
function readTarget() {
  const parsed = parseUrlTarget(hostIn.value);
  if (parsed) cfg.target = parsed;
  else {
    cfg.target.host = hostIn.value.trim();
    cfg.target.tls = schemeSel.value === 'https';
    cfg.target.port = parseInt(portIn.value, 10) || (cfg.target.tls ? 443 : 80);
  }
  renderTarget();
  persist();
}

function filePayloads() {
  return cfg.files.filter((f) => !f.missing).reduce((n, f) => n + (f.lines || 0), 0);
}

function updateCounts() {
  const n = countPositions(cfg.template);
  posCount.textContent = `${n} position${n === 1 ? '' : 's'}`;
  posCount.className = 'tag ' + (n ? 'accent' : 'red');
  const total = combinedPayloads().length + filePayloads();
  countTag.textContent = `${total.toLocaleString()} payload${total === 1 ? '' : 's'}`;
  const requests = total * Math.max(1, n);
  const forced = requests > FINDINGS_ONLY_ABOVE;
  findingsSw.set(cfg.findings_only || forced);
  findingsSw.classList.toggle('fz-forced', forced);
  runInfo.textContent = `${requests.toLocaleString()} requests` + (forced ? ' · large run: only results with a detection are kept' : '');
  runInfo.classList.toggle('fz-big', forced);
}

const CAT_NAMES = () => CATEGORIES.map((c) => [c.id, c.name]);

function renderFiles() {
  fileList.textContent = '';
  if (!cfg.files.length) {
    fileList.append(h('div', { class: 'fz-files-empty' }, 'Add a wordlist from disk. Big files are fine: they are read during the run and their contents are never loaded here.'));
  }
  cfg.files.forEach((f, i) => {
    const tag = h('select', { class: 'select sm', title: 'Detection applied to every line of this file' }, CAT_NAMES().map(([v, l]) => h('option', { value: v }, l)));
    tag.value = CATEGORIES.some((c) => c.id === f.tag) ? f.tag : 'custom';
    tag.addEventListener('change', () => { f.tag = tag.value; persist(); });
    fileList.append(h('div', { class: 'fz-file' + (f.missing ? ' missing' : ''), title: f.path },
      h('span', { class: 'fz-file-icon', html: icon('file') }),
      h('div', { class: 'fz-file-text' },
        h('div', { class: 'fz-file-name' }, f.name || f.path),
        h('div', { class: 'fz-file-sub' }, f.missing ? `Not found: ${f.path}` : `${fmtBytes(f.size || 0)} · ${(f.lines || 0).toLocaleString()} line${f.lines === 1 ? '' : 's'}`)),
      tag,
      h('button', { class: 'btn ghost sm icon', title: 'Remove', html: icon('x'), onclick: () => { cfg.files.splice(i, 1); renderFiles(); updateCounts(); persist(); } })));
  });
}

async function addFile() {
  addFileBtn.disabled = true;
  const label = addFileBtn.lastChild;
  const old = label.textContent;
  label.textContent = 'Reading…';
  try {
    const info = await invoke('fuzz_pick_file');
    if (!info) return;
    if (!info.lines) return toast(`${info.name} is empty`, 'warn');
    cfg.files = cfg.files.filter((f) => f.path !== info.path);
    cfg.files.push({ ...info, tag: cfg.selected[0] || 'custom' });
    renderFiles();
    updateCounts();
    persist();
  } catch (e) {
    toast(String(e), 'error', 6000);
  } finally {
    addFileBtn.disabled = false;
    label.textContent = old;
  }
}

/** Saved configs point at files that may have changed or moved: refresh their size / line count. */
async function refreshFiles() {
  for (const f of cfg.files) {
    try {
      Object.assign(f, await invoke('fuzz_file_info', { path: f.path }), { missing: false });
    } catch {
      f.missing = true;
    }
  }
  renderFiles();
  updateCounts();
}

/** The combined payload list + the parallel category tag array. */
function combinedPayloads() {
  const out = [];
  for (const id of cfg.selected) {
    const text = id === 'custom' ? cfg.custom_payloads : payloadsFor(id);
    for (const p of listOf(text)) out.push({ payload: p, tag: id });
  }
  return out;
}

function renderCats() {
  catList.textContent = '';
  for (const c of CATEGORIES) {
    const on = h('input', { type: 'checkbox' });
    on.checked = cfg.selected.includes(c.id);
    on.addEventListener('click', (e) => e.stopPropagation());
    on.addEventListener('change', () => {
      cfg.selected = on.checked ? [...new Set([...cfg.selected, c.id])] : cfg.selected.filter((x) => x !== c.id);
      row.classList.toggle('sel-cat', on.checked);
      updateCounts();
      persist();
    });
    const n = (c.id === 'custom' ? listOf(cfg.custom_payloads).length : listOf(payloadsFor(c.id)).length);
    const row = h('div', { class: 'fz-cat-row' + (c.id === curCat ? ' sel' : '') + (on.checked ? ' sel-cat' : ''), title: c.description },
      on,
      h('div', { class: 'fz-cat-text' }, h('div', { class: 'fz-cat-name' }, c.name), h('div', { class: 'fz-cat-sub' }, c.description)),
      h('span', { class: `fz-cat fz-${c.id}` }, String(n)));
    row.addEventListener('click', () => editCategory(c.id));
    catList.append(row);
  }
}

function editCategory(id) {
  curCat = id;
  const c = CATEGORIES.find((x) => x.id === id);
  catPane.querySelector('.fz-edit-title').textContent = `${c.name} payloads`;
  const custom = id === 'custom';
  payloadTa.value = custom ? cfg.custom_payloads : payloadsFor(id);
  payloadTa.placeholder = custom ? 'One payload per line. Set a “found” regex below.' : 'One payload per line';
  catPane.querySelector('.fz-custom-regex').hidden = !custom;
  const resetBtn = catPane.querySelector('.fz-reset');
  resetBtn.hidden = custom || !(id in edited);
  renderCats();
}

function start() {
  readTarget();
  cfg.template = tplPane.editor.value;
  persist();
  if (!cfg.target.host) return toast('Set a target host first', 'warn');
  if (!countPositions(cfg.template)) return toast('Mark where to inject: select text → Add §, or click Auto §', 'warn');
  const combined = combinedPayloads();
  const files = cfg.files.filter((f) => !f.missing);
  if (!combined.length && !files.length) return toast('No payloads: select a category or add a payload file', 'warn');
  startBtn.disabled = true;
  invoke('intruder_start', {
    config: {
      target: cfg.target,
      template: cfg.template,
      attack: 'sniper',
      payloads: [combined.map((x) => x.payload)],
      concurrency: Math.max(1, +cfg.concurrency || 1),
      delay_ms: Math.max(0, +cfg.delay_ms || 0),
      retries: 1,
      url_encode: cfg.url_encode,
      update_cl: cfg.update_cl,
      fuzz: {
        tags: combined.map((x) => x.tag),
        time_threshold_ms: Math.max(1000, +cfg.time_threshold_ms || 4000),
        custom_regex: cfg.selected.includes('custom') || files.some((f) => f.tag === 'custom') ? cfg.custom_regex : null,
        files: files.map((f) => ({ path: f.path, tag: f.tag || 'custom' })),
        findings_only: !!cfg.findings_only,
      },
    },
  }).then((r) => {
    const a = { id: r.id, total: r.total, done: 0, rows: [], finished: false, name: `Fuzz · ${cfg.target.host}`, target: { ...cfg.target } };
    attacks.set(a.id, a);
    current = a.id;
    results.setAttack(a);
    renderBadge();
    setMode('results');
    toast(`Fuzzing: ${r.total.toLocaleString()} requests${r.findings_only ? ' · only results with a detection are kept' : ''}`, 'ok', 4500);
  }).catch((e) => toast(String(e), 'error', 6000)).finally(() => { startBtn.disabled = false; });
}

function renderBadge() {
  const running = [...attacks.values()].filter((a) => !a.finished).length;
  resultsBadge.hidden = !attacks.size;
  resultsBadge.textContent = running ? `${running} running` : attacks.size;
  resultsBadge.classList.toggle('live', running > 0);
}

function setMode(m) {
  mode = m;
  modeSeg.querySelectorAll('button').forEach((b) => b.classList.toggle('on', b.dataset.m === m));
  subviews.forEach((sv) => sv.classList.toggle('active', sv.dataset.m === m));
  if (m === 'results') results.table.schedule();
}

function send(kind, p) {
  if (kind === 'repeater') sendRequestToRepeater(p.target, p.text, p.name);
  else if (kind === 'intruder') sendRequestToIntruder(p.target, p.text);
  else if (kind === 'comparer') sendTextToComparer(p.text, p.label);
  else if (kind === 'compare') compareResults(p);
  else if (kind === 'decoder') sendToDecoder(p.text);
  else if (kind === 'macros') sendRequestToMacros(p.target, p.text, p.name);
  else if (kind === 'finding') saveFinding(p.sources);
  else if (kind === 'explain') explainBlock(p.block, p.anchor);
  else if (kind === 'fuzzer') loadRequest(p.target, p.text);
}

function loadRequest(target, text) {
  cfg.target = { ...target };
  cfg.template = text.includes('§') ? text : autoMark(text);
  tplPane.editor.value = cfg.template;
  renderTarget();
  updateCounts();
  persist();
  setMode('configure');
}

export function init(root) {
  loadConfig();
  schemeSel = h('select', { class: 'select' }, h('option', { value: 'https' }, 'https'), h('option', { value: 'http' }, 'http'));
  hostIn = h('input', { class: 'input host', placeholder: 'host or paste a URL', spellcheck: 'false' });
  portIn = h('input', { class: 'input port', type: 'number', min: '1', max: '65535' });
  schemeSel.addEventListener('change', () => { const wasDefault = +portIn.value === (cfg.target.tls ? 443 : 80); cfg.target.tls = schemeSel.value === 'https'; if (wasDefault) portIn.value = cfg.target.tls ? 443 : 80; readTarget(); });
  hostIn.addEventListener('change', readTarget);
  portIn.addEventListener('change', readTarget);

  resultsBadge = h('span', { class: 'seg-badge', hidden: true });
  modeSeg = h('div', { class: 'seg seg-lg' },
    h('button', { 'data-m': 'configure', onclick: () => setMode('configure') }, iconEl('sliders'), 'Configure'),
    h('button', { 'data-m': 'results', onclick: () => setMode('results') }, iconEl('list'), 'Results', resultsBadge));
  const toolbar = h('div', { class: 'toolbar' }, modeSeg, h('div', { class: 'sep' }),
    h('span', { class: 'label' }, 'Target'), h('div', { class: 'target' }, schemeSel, hostIn, portIn),
    h('div', { class: 'spacer' }), (startBtn = h('button', { class: 'btn primary', title: 'Start fuzzing (Ctrl+Enter)', onclick: start }, iconEl('play'), 'Start fuzzing')));

  // positions editor
  posCount = h('span', { class: 'tag' });
  const addMarker = () => tplPane.editor.wrapSelection('§', '§');
  const clearMarkers = () => tplPane.editor.setValueUndoable(tplPane.editor.value.replace(/§/g, ''));
  const autoMarkers = () => tplPane.editor.setValueUndoable(autoMark(tplPane.editor.value.replace(/§/g, '')));
  tplPane = createEditorPane({
    title: 'Request', mode: 'markers', storeKey: 'fz-req',
    onInput: debounce((v) => { cfg.template = v; updateCounts(); persist(); }, 200),
    menu: (e) => {
      const ed = tplPane.editor;
      const sel = ed.selection().text;
      contextMenu(e.clientX, e.clientY, [
        { label: sel ? 'Add § around selection' : 'Insert §§', action: addMarker },
        { label: 'Clear §', action: clearMarkers },
        { label: 'Auto § (mark parameter values)', action: autoMarkers },
        { sep: true },
        { label: 'Send to Repeater', action: () => sendRequestToRepeater({ ...cfg.target }, ed.value.replace(/§/g, '')) },
        { label: 'Paste from file', action: async () => { const input = h('input', { type: 'file' }); input.addEventListener('change', async () => { if (input.files[0]) ed.setValueUndoable(toEditorText(await input.files[0].text())); }); input.click(); } },
        { sep: true },
        convertSelectionItem(ed),
        { sep: true },
        ...clipboardItems(ed),
      ]);
    },
  });
  tplPane.setMeta(posCount);
  tplPane.footRight.append(
    h('button', { class: 'btn sm', title: 'Wrap the selection in § markers', onclick: addMarker }, 'Add §'),
    h('button', { class: 'btn sm', onclick: clearMarkers }, 'Clear §'),
    h('button', { class: 'btn sm', title: 'Mark query, cookie and body parameter values', onclick: autoMarkers }, iconEl('wand'), 'Auto §'));
  tplPane.editor.value = cfg.template;

  // categories + payload editor
  catList = h('div', { class: 'fz-cats' });
  payloadTa = h('textarea', { class: 'textarea payloads', spellcheck: 'false' });
  payloadTa.addEventListener('input', debounce(() => {
    if (curCat === 'custom') cfg.custom_payloads = payloadTa.value;
    else edited[curCat] = payloadTa.value;
    updateCounts();
    renderCats();
    persist();
  }, 150));
  const regexIn = h('input', { class: 'input sm mono', placeholder: 'found if the response matches this regex (case-insensitive)', spellcheck: 'false' });
  regexIn.value = cfg.custom_regex;
  regexIn.addEventListener('input', debounce(() => { cfg.custom_regex = regexIn.value; persist(); }, 200));
  const resetBtn = h('button', { class: 'btn ghost sm fz-reset', hidden: true, onclick: () => { delete edited[curCat]; editCategory(curCat); updateCounts(); persist(); } }, 'Reset to defaults');
  const numInput = (key, min, max) => { const i = h('input', { class: 'input', type: 'number', min, max, value: cfg[key] }); i.addEventListener('change', () => { cfg[key] = +i.value; persist(); }); return i; };
  countTag = h('span', { class: 'dim', style: { fontSize: '12px' } });
  fileList = h('div', { class: 'fz-files' });
  addFileBtn = h('button', { class: 'btn sm', title: 'Choose a wordlist file (its contents are not loaded into the app)', onclick: addFile }, iconEl('upload'), h('span', {}, 'Add payload file…'));
  findingsSw = toggleSwitch('Keep only findings', cfg.findings_only, (v) => { cfg.findings_only = v; updateCounts(); persist(); });
  findingsSw.title = 'Store and list only results where a detection fired. Always on above 200,000 requests, so big wordlists cannot exhaust memory.';
  runInfo = h('div', { class: 'fz-run-info' });
  catPane = h('div', { class: 'card' },
    h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Vulnerability'), h('div', { class: 'spacer' }), countTag),
    h('div', { class: 'card-body fz-side' },
      catList,
      h('div', { class: 'fz-files-wrap' },
        h('div', { class: 'row' }, h('span', { class: 'card-title' }, 'Payload files'), h('div', { class: 'spacer' }), addFileBtn),
        fileList),
      h('div', { class: 'fz-edit' },
        h('div', { class: 'row' }, h('span', { class: 'fz-edit-title card-title' }, 'Payloads'), h('div', { class: 'spacer' }), resetBtn),
        payloadTa),
      h('div', { class: 'fz-custom-regex', hidden: true }, h('label', { class: 'insp-label' }, 'Custom “found” regex'), regexIn),
      h('div', { class: 'form-grid' },
        h('div', { class: 'field' }, h('label', {}, 'Concurrent requests'), numInput('concurrency', '1', '200')),
        h('div', { class: 'field' }, h('label', {}, 'Delay per worker (ms)'), numInput('delay_ms', '0', '600000')),
        h('div', { class: 'field' }, h('label', { title: 'A time-based payload counts as a hit when it adds at least this many ms over the baseline' }, 'Time-delay threshold (ms)'), numInput('time_threshold_ms', '1000', '60000'))),
      h('div', { class: 'row wrap', style: { gap: '18px' } },
        toggleSwitch('URL-encode payloads', cfg.url_encode, (v) => { cfg.url_encode = v; persist(); }),
        toggleSwitch('Update Content-Length', cfg.update_cl, (v) => { cfg.update_cl = v; persist(); }),
        findingsSw),
      runInfo));

  results = createAttackResults({ send, saveText, storePrefix: 'fz', fuzz: true });

  const configure = h('div', { class: 'subview', 'data-m': 'configure' }, split([tplPane.el, catPane], { dir: 'h', key: 'fuzzer-top', initial: 0.52 }));
  const resultsView = h('div', { class: 'subview', 'data-m': 'results' }, results.el);
  subviews = [configure, resultsView];
  root.append(toolbar, h('div', { class: 'subviews' }, configure, resultsView));

  renderTarget();
  renderCats();
  editCategory(cfg.selected[0] || 'sqli');
  renderFiles();
  updateCounts();
  if (cfg.files.length) refreshFiles();
  results.setAttack(null);
  setMode('configure');

  on('send:fuzzer', ({ target, text }) => loadRequest(target, text));
  // add a wordlist from the library as a payload file
  on('fuzzer:addfile', (info) => {
    if (!info || !info.lines) return;
    cfg.files = cfg.files.filter((f) => f.path !== info.path);
    cfg.files.push({ ...info, tag: cfg.selected[0] || 'custom' });
    renderFiles();
    updateCounts();
    persist();
  });
  on('intruder-progress', (p) => {
    const a = attacks.get(p.id);
    if (!a) return;
    for (const r of p.rows) a.rows.push({ ...r, id: r.idx });
    a.done = p.done;
    a.total = p.total;
    if (p.finished) { a.finished = true; renderBadge(); }
    if (p.id === current) results.refresh();
  });
}

export function onKey(e) {
  const mod = e.ctrlKey || e.metaKey;
  if (mod && e.key === 'Enter') { e.preventDefault(); start(); }
}
