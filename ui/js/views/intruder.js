import { h, toast, split, store, debounce, parseUrlTarget, toggleSwitch, formDialog, contextMenu, toEditorText, readClipboard } from '../util.js';
import { iconEl } from '../icons.js';
import { createEditorPane } from '../editor.js';
import { invoke } from '../api.js';
import { on, state } from '../store.js';
import { pget, pset } from '../pstore.js';
import { sendRequestToRepeater, sendRequestToIntruder, sendTextToComparer, sendToDecoder, saveText, sendRequestToMacros, sendRequestToFuzzer } from '../actions.js';
import { saveFinding } from '../findingsave.js';
import { convertSelectionItem, clipboardItems } from '../menus.js';
import { createAttackResults } from '../attackresults.js';
import { compareResults } from '../comparewith.js';
import { explainBlock } from '../explain.js';
import { openPayloadHelp } from '../payloadhelp.js';
import { allMacros, getMacro, macroDef, macroTotal } from '../macrostore.js';
import { icon } from '../icons.js';
import { featureOn } from '../edition.js';

const ATTACKS = [
  ['sniper', 'Sniper', 'One payload set; each position is attacked in turn.'],
  ['battering', 'Battering ram', 'One payload set; the same payload goes into every position.'],
  ['pitchfork', 'Pitchfork', 'One set per position, iterated in parallel.'],
  ['cluster', 'Cluster bomb', 'One set per position, every combination.'],
];

const cfg = {
  target: { host: '', port: 443, tls: true },
  template: 'GET /?q=§test§ HTTP/1.1\nHost: example.com\nUser-Agent: Belchy\nConnection: close\n\n',
  attack: 'sniper',
  sets: ['admin\nroot\ntest\nguest'],
  concurrency: 10,
  delay_ms: 0,
  retries: 2,
  url_encode: true,
  update_cl: true,
  new_window: false,
  // Session handling: run a macro every N requests (e.g. log in to reset a failed-login counter)
  macro: { id: '', every: 3, before_first: false, update_cookies: true, track_responses: false },
  // human-in-the-loop CAPTCHA: pause on challenges; {{captcha}} asks before every request
  captcha: { pause: true, page_url: '' },
};
const MACRO_DEFAULTS = { ...cfg.macro };
const CAPTCHA_DEFAULTS = { ...cfg.captcha };
let setIdx = 0;
const attacks = new Map();
let currentAttack = null;
let mode = 'configure';

let tplPane, schemeSel, hostIn, portIn, attackSel, setSel, payloadTa, payloadCount, posCount, attackPick, results, modeSeg, resultsBadge, subviews;

// Intruder configuration belongs to the project (temporary projects fall back to the last local config).
const persist = debounce(() => pset('intruder', cfg), 400);
function loadConfig() {
  // A temporary project is ephemeral: it never resurrects state from a previous run.
  Object.assign(cfg, pget('intruder', {}));
  cfg.macro = { ...MACRO_DEFAULTS, ...(cfg.macro || {}) };
  cfg.captcha = { ...CAPTCHA_DEFAULTS, ...(cfg.captcha || {}) };
}

/** Routes "send to …" actions coming from the results panel. */
function send(kind, p) {
  if (kind === 'repeater') sendRequestToRepeater(p.target, p.text, p.name);
  else if (kind === 'intruder') sendRequestToIntruder(p.target, p.text);
  else if (kind === 'comparer') sendTextToComparer(p.text, p.label);
  else if (kind === 'compare') compareResults(p);
  else if (kind === 'decoder') sendToDecoder(p.text);
  else if (kind === 'macros') sendRequestToMacros(p.target, p.text, p.name);
  else if (kind === 'finding') saveFinding(p.sources);
  else if (kind === 'explain') explainBlock(p.block, p.anchor);
  else if (kind === 'fuzzer') sendRequestToFuzzer(p.target, p.text);
}

async function pasteFromFile(ed) {
  const input = h('input', { type: 'file' });
  input.addEventListener('change', async () => {
    if (input.files[0]) ed.setValueUndoable(toEditorText(await input.files[0].text()));
  });
  input.click();
}

function payloadHelp() {
  readTarget();
  // one payload set per position: the helper is told about the place this set goes to
  let n = -1;
  const one = neededSets() > 1;
  const text = tplPane.editor.value.replace(/§([^§]*)§/g, (m, v) => (++n === setIdx || !one ? m : v));
  openPayloadHelp({ intruder: true, target: { ...cfg.target }, request: text });
}

export function paletteActions() {
  return featureOn('assistant') ? [{ label: 'Payload helper for this payload set…', keywords: 'ai filter waf bypass generate payloads', action: () => setTimeout(payloadHelp, 0) }] : [];
}

function countPositions(t) {
  return Math.floor((t.match(/§/g) || []).length / 2);
}

function neededSets() {
  const n = countPositions(cfg.template);
  return cfg.attack === 'sniper' || cfg.attack === 'battering' ? 1 : Math.max(1, n);
}

function parseList(text) {
  const lines = text.split('\n');
  if (lines.length && lines[lines.length - 1] === '') lines.pop();
  return lines;
}

function renderSets() {
  const need = neededSets();
  while (cfg.sets.length < need) cfg.sets.push('');
  if (setIdx >= need) setIdx = 0;
  setSel.textContent = '';
  for (let i = 0; i < need; i++) setSel.append(h('option', { value: i }, `Payload set ${i + 1}`));
  setSel.value = setIdx;
  payloadTa.value = cfg.sets[setIdx] || '';
  updateCounts();
}

function updateCounts() {
  const n = countPositions(cfg.template);
  posCount.textContent = `${n} position${n === 1 ? '' : 's'}`;
  posCount.className = 'tag ' + (n ? 'accent' : 'red');
  const count = parseList(cfg.sets[setIdx] || '').length;
  payloadCount.textContent = `${count.toLocaleString()} payload${count === 1 ? '' : 's'}`;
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

// ---------------------------------------------------------------- mode (Configure / Results)
function setMode(m) {
  mode = m;
  modeSeg.querySelectorAll('button').forEach((b) => b.classList.toggle('on', b.dataset.m === m));
  subviews.forEach((sv) => sv.classList.toggle('active', sv.dataset.m === m));
  if (m === 'results') results.table.schedule();
}

function openWindow(a) {
  invoke('open_attack_window', { id: a.id }).catch((e) => toast('Could not open window: ' + e, 'error'));
}

async function start() {
  readTarget();
  cfg.template = tplPane.editor.value;
  cfg.sets[setIdx] = payloadTa.value;
  persist();
  if (!cfg.target.host) return toast('Set a target host first', 'warn');
  const n = countPositions(cfg.template);
  if (!n) return toast('Add at least one § position (select text → Add §)', 'warn');
  const payloads = [];
  for (let i = 0; i < neededSets(); i++) payloads.push(parseList(cfg.sets[i] || ''));
  let macroHook = null;
  if (cfg.macro.id) {
    const m = getMacro(cfg.macro.id);
    if (!m) return toast('The selected macro no longer exists. Choose another one under Session handling.', 'warn');
    if (!macroTotal(m)) return toast(`Macro “${m.name}” has an empty flow`, 'warn');
    macroHook = {
      macro: macroDef(m),
      every: Math.max(0, Math.floor(+cfg.macro.every || 0)),
      before_first: !!cfg.macro.before_first,
      update_cookies: !!cfg.macro.update_cookies,
      track_responses: !!cfg.macro.track_responses,
    };
  }
  try {
    const r = await invoke('intruder_start', {
      config: {
        target: cfg.target,
        template: cfg.template,
        attack: cfg.attack,
        payloads,
        concurrency: Math.max(1, +cfg.concurrency || 1),
        delay_ms: Math.max(0, +cfg.delay_ms || 0),
        retries: Math.max(0, Math.min(10, +cfg.retries || 0)),
        url_encode: cfg.url_encode,
        update_cl: cfg.update_cl,
        macro_hook: macroHook,
        captcha: { pause: !!cfg.captcha.pause, page_url: (cfg.captcha.page_url || '').trim() || null },
      },
    });
    const a = { id: r.id, total: r.total, done: 0, rows: [], finished: false, name: r.name, target: { ...cfg.target } };
    attacks.set(a.id, a);
    selectAttack(a.id);
    if (cfg.new_window) openWindow(a);
    else setMode('results');
    toast(`Attack started: ${r.total.toLocaleString()} requests`, 'ok');
  } catch (e) {
    toast(String(e), 'error', 6000);
  }
}

function selectAttack(id) {
  currentAttack = id;
  renderAttackPick();
  results.setAttack(attacks.get(id) || null);
}

function renderAttackPick() {
  attackPick.textContent = '';
  if (!attacks.size) attackPick.append(h('option', { value: '' }, 'No attacks yet'));
  for (const a of [...attacks.values()].reverse()) attackPick.append(h('option', { value: a.id }, a.name + (a.finished ? '' : ' (running)')));
  if (currentAttack) attackPick.value = currentAttack;
  const running = [...attacks.values()].filter((a) => !a.finished).length;
  resultsBadge.hidden = !attacks.size;
  resultsBadge.textContent = running ? `${running} running` : attacks.size;
  resultsBadge.classList.toggle('live', running > 0);
}

// ---------------------------------------------------------------- session handling (macro)
function macroSection() {
  const sel = h('select', { class: 'select sm', style: { minWidth: '170px' } });
  const fill = () => {
    sel.textContent = '';
    sel.append(h('option', { value: '' }, 'No macro'));
    for (const m of allMacros()) sel.append(h('option', { value: m.id }, `${m.name} (${macroTotal(m)} req)`));
    if (cfg.macro.id && !getMacro(cfg.macro.id)) cfg.macro.id = '';
    sel.value = cfg.macro.id || '';
    body.classList.toggle('off', !cfg.macro.id);
  };
  const every = h('input', { class: 'input sm', type: 'number', min: '0', max: '1000000', value: cfg.macro.every, style: { width: '70px' }, title: '0 = only before the first request' });
  every.addEventListener('input', () => { cfg.macro.every = Math.max(0, Math.floor(+every.value || 0)); persist(); });
  const body = h('div', { class: 'int-macro-body' },
    h('div', { class: 'row wrap' }, h('span', { class: 'dim' }, 'Run it before every'), every, h('span', { class: 'dim' }, 'attack requests')),
    h('div', { class: 'row wrap', style: { gap: '16px' } },
      toggleSwitch('Also before the first request', cfg.macro.before_first, (v) => { cfg.macro.before_first = v; persist(); }),
      toggleSwitch('Use the macro\'s cookies', cfg.macro.update_cookies, (v) => { cfg.macro.update_cookies = v; persist(); }),
      toggleSwitch('Keep cookies from attack responses', cfg.macro.track_responses, (v) => { cfg.macro.track_responses = v; persist(); })),
    h('div', { class: 'hint' },
      'Requests run one at a time while a macro is attached. Values the macro extracts can be used as {{name}} in the template. ',
      'Example — IP block that resets after a valid login: macro = log in with your own account, run it every 2 requests.'));
  sel.addEventListener('change', () => { cfg.macro.id = sel.value; body.classList.toggle('off', !sel.value); persist(); });
  fill();
  on('macros-changed', fill);
  return h('div', { class: 'int-macro' },
    h('div', { class: 'int-macro-head' }, h('span', { html: icon('macro') }), 'Session handling', h('div', { class: 'spacer' }), sel),
    body);
}

function captchaSection() {
  const page = h('input', { class: 'input sm mono', spellcheck: 'false', placeholder: 'default: the request URL (GET)', value: cfg.captcha.page_url || '', style: { flex: '1', minWidth: '200px' } });
  page.addEventListener('input', () => { cfg.captcha.page_url = page.value; persist(); });
  const sw = toggleSwitch('Pause and ask me', cfg.captcha.pause, (v) => { cfg.captcha.pause = v; persist(); });
  Object.assign(sw.style, { textTransform: 'none', letterSpacing: 'normal', fontWeight: '500' });
  return h('div', { class: 'int-macro' },
    h('div', { class: 'int-macro-head' }, h('span', { html: icon('shield') }), 'CAPTCHA', h('div', { class: 'spacer' }), sw),
    h('div', { class: 'int-macro-body' },
      h('div', { class: 'hint' },
        'When a CAPTCHA or bot challenge (Cloudflare, DataDome, Akamai, AWS WAF, reCAPTCHA, hCaptcha, Turnstile, image) shows up that wasn’t on the first response, every worker pauses and you get a prompt. Continue with the browser’s cookies, or type the answer. ',
        'Put ', h('code', {}, '{{captcha}}'), ' where a CAPTCHA answer goes to be asked before each request:'),
      h('div', { class: 'row wrap' }, h('span', { class: 'dim' }, 'CAPTCHA page'), page)));
}

export function init(root) {
  loadConfig();
  // ---- toolbar
  schemeSel = h('select', { class: 'select' }, h('option', { value: 'https' }, 'https'), h('option', { value: 'http' }, 'http'));
  hostIn = h('input', { class: 'input host', placeholder: 'host or paste a URL', spellcheck: 'false' });
  portIn = h('input', { class: 'input port', type: 'number', min: '1', max: '65535' });
  schemeSel.addEventListener('change', () => {
    const wasDefault = +portIn.value === (cfg.target.tls ? 443 : 80);
    cfg.target.tls = schemeSel.value === 'https';
    if (wasDefault) portIn.value = cfg.target.tls ? 443 : 80;
    readTarget();
  });
  hostIn.addEventListener('change', readTarget);
  portIn.addEventListener('change', readTarget);

  attackSel = h('select', { class: 'select', style: { width: '150px' } }, ATTACKS.map(([v, l, d]) => h('option', { value: v, title: d }, l)));
  attackSel.value = cfg.attack;
  attackSel.addEventListener('change', () => {
    cfg.attack = attackSel.value;
    renderSets();
    persist();
  });

  resultsBadge = h('span', { class: 'seg-badge', hidden: true });
  modeSeg = h(
    'div',
    { class: 'seg seg-lg' },
    h('button', { 'data-m': 'configure', onclick: () => setMode('configure') }, iconEl('sliders'), 'Configure'),
    h('button', { 'data-m': 'results', onclick: () => setMode('results') }, iconEl('list'), 'Results', resultsBadge),
  );

  const toolbar = h(
    'div',
    { class: 'toolbar' },
    modeSeg,
    h('div', { class: 'sep' }),
    h('span', { class: 'label' }, 'Target'),
    h('div', { class: 'target' }, schemeSel, hostIn, portIn),
    h('div', { class: 'sep' }),
    h('span', { class: 'label' }, 'Attack'),
    attackSel,
    h('div', { class: 'spacer' }),
    h('button', { class: 'btn primary', title: 'Start attack (Ctrl+Enter)', onclick: start }, iconEl('play'), 'Start attack'),
  );

  // ---- positions editor
  posCount = h('span', { class: 'tag' });
  const addMarker = () => tplPane.editor.wrapSelection('§', '§');
  const clearMarkers = () => tplPane.editor.setValueUndoable(tplPane.editor.value.replace(/§/g, ''));
  const autoMarkers = () => tplPane.editor.setValueUndoable(autoMark(tplPane.editor.value.replace(/§/g, '')));
  tplPane = createEditorPane({
    title: 'Positions',
    mode: 'markers',
    onInput: debounce((v) => {
      cfg.template = v;
      renderSets();
      persist();
    }, 200),
    menu: (e) => {
      const ed = tplPane.editor;
      const sel = ed.selection().text;
      contextMenu(e.clientX, e.clientY, [
        { label: sel ? 'Add § around selection' : 'Insert §§', action: addMarker },
        { label: 'Clear §', action: clearMarkers },
        { label: 'Auto §', action: autoMarkers },
        { sep: true },
        { label: 'Payload helper…', disabled: !featureOn('assistant'), hint: featureOn('assistant') ? '' : 'Pro', action: payloadHelp },
        { label: 'Send to Repeater', hint: 'Ctrl+R', action: () => sendRequestToRepeater({ ...cfg.target }, ed.value.replace(/§/g, '')) },
        { label: 'Copy to file', action: () => saveText('intruder-template.txt', ed.value) },
        { label: 'Paste from file', action: () => pasteFromFile(ed) },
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
    h('button', { class: 'btn sm', title: 'Mark query, cookie and body parameter values', onclick: autoMarkers }, iconEl('wand'), 'Auto §'),
  );
  tplPane.editor.value = cfg.template;

  // ---- payloads / options
  setSel = h('select', { class: 'select' });
  setSel.addEventListener('change', () => {
    cfg.sets[setIdx] = payloadTa.value;
    setIdx = +setSel.value;
    payloadTa.value = cfg.sets[setIdx] || '';
    updateCounts();
  });
  payloadCount = h('span', { class: 'dim', style: { fontSize: '12px' } });
  payloadTa = h('textarea', { class: 'textarea payloads', spellcheck: 'false', placeholder: 'One payload per line' });
  payloadTa.addEventListener('input', debounce(() => { cfg.sets[setIdx] = payloadTa.value; updateCounts(); persist(); }, 150));
  const fileIn = h('input', { type: 'file', hidden: true });
  fileIn.addEventListener('change', async () => {
    const f = fileIn.files[0];
    if (!f) return;
    payloadTa.value = (await f.text()).replace(/\r\n/g, '\n');
    cfg.sets[setIdx] = payloadTa.value;
    updateCounts();
    persist();
    fileIn.value = '';
    toast(`Loaded ${f.name}`, 'ok');
  });
  const numbers = async () => {
    const r = await formDialog('Generate numbers', [
      { key: 'from', label: 'From', value: '1', type: 'number' },
      { key: 'to', label: 'To', value: '100', type: 'number' },
      { key: 'step', label: 'Step', value: '1', type: 'number' },
      { key: 'pad', label: 'Min digits (zero pad)', value: '0', type: 'number' },
    ], { ok: 'Generate' });
    if (!r) return;
    const [from, to, step, pad] = [+r.from, +r.to, Math.abs(+r.step) || 1, +r.pad || 0];
    const out = [];
    for (let v = from; from <= to ? v <= to : v >= to; v += from <= to ? step : -step) {
      out.push(String(v).padStart(pad, '0'));
      if (out.length > 1_000_000) break;
    }
    payloadTa.value = out.join('\n');
    cfg.sets[setIdx] = payloadTa.value;
    updateCounts();
    persist();
  };
  const numInput = (key, min, max) => {
    const i = h('input', { class: 'input', type: 'number', min, max, value: cfg[key] });
    i.addEventListener('change', () => { cfg[key] = +i.value; persist(); });
    return i;
  };

  const side = h(
    'div',
    { class: 'card' },
    h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Payloads'), setSel, h('div', { class: 'spacer' }), payloadCount),
    h(
      'div',
      { class: 'card-body intruder-side', style: { flex: '1' } },
      h('div', { class: 'row wrap' },
        h('button', { class: 'btn sm', onclick: () => fileIn.click() }, 'Load file…'),
        h('button', { class: 'btn sm', onclick: async () => { try { const t = await readClipboard(); payloadTa.value += (payloadTa.value && !payloadTa.value.endsWith('\n') ? '\n' : '') + t; cfg.sets[setIdx] = payloadTa.value; updateCounts(); persist(); } catch (e) { toast('Clipboard unavailable: ' + e, 'error'); } } }, 'Paste'),
        h('button', { class: 'btn sm', onclick: numbers }, 'Numbers…'),
        featureOn('assistant') ? h('button', { class: 'btn sm', title: 'Describe a filter in words and get payloads that fit it', onclick: payloadHelp }, iconEl('spark'), 'Payload helper…') : null,
        h('button', { class: 'btn sm ghost', onclick: () => { payloadTa.value = ''; cfg.sets[setIdx] = ''; updateCounts(); persist(); } }, 'Clear'),
        fileIn,
      ),
      payloadTa,
      h('div', { class: 'form-grid' },
        h('div', { class: 'field' }, h('label', {}, 'Concurrent requests'), numInput('concurrency', '1', '200')),
        h('div', { class: 'field' }, h('label', {}, 'Delay per worker (ms)'), numInput('delay_ms', '0', '600000')),
        h('div', { class: 'field' }, h('label', { title: 'Re-send a request this many times if it fails at the network/TLS level' }, 'Retries on network failure'), numInput('retries', '0', '10')),
      ),
      h('div', { class: 'row wrap', style: { gap: '18px' } },
        toggleSwitch('URL-encode payloads', cfg.url_encode, (v) => { cfg.url_encode = v; persist(); }),
        toggleSwitch('Update Content-Length', cfg.update_cl, (v) => { cfg.update_cl = v; persist(); }),
        toggleSwitch('Open attacks in a new window', cfg.new_window, (v) => { cfg.new_window = v; persist(); }),
      ),
      macroSection(),
      captchaSection(),
    ),
  );

  // ---- results
  attackPick = h('select', { class: 'select', style: { minWidth: '240px', maxWidth: '380px' } });
  attackPick.addEventListener('change', () => selectAttack(+attackPick.value || null));
  results = createAttackResults({
    send,
    saveText,
    storePrefix: 'int',
    headerLeft: attackPick,
    onOpenWindow: openWindow,
  });

  // ---- sub-views with cross-fade
  const configure = h('div', { class: 'subview', 'data-m': 'configure' }, split([tplPane.el, side], { dir: 'h', key: 'intruder-top', initial: 0.6 }));
  const resultsView = h('div', { class: 'subview', 'data-m': 'results' }, results.el);
  subviews = [configure, resultsView];
  root.append(toolbar, h('div', { class: 'subviews' }, configure, resultsView));

  renderTarget();
  renderSets();
  renderAttackPick();
  results.setAttack(null);
  setMode('configure');

  on('send:intruder', ({ target, text }) => {
    cfg.target = { ...target };
    cfg.template = text;
    tplPane.editor.value = text;
    renderTarget();
    renderSets();
    persist();
    setMode('configure');
  });
  // a confirmed Ctrl+K AI plan: request with § positions, attack type, payload sets, optionally start
  on('intruder:plan', ({ target, text, attack, sets, start: go }) => {
    cfg.target = { ...target };
    cfg.template = text;
    tplPane.editor.value = text;
    if (ATTACKS.some(([v]) => v === attack)) cfg.attack = attack;
    attackSel.value = cfg.attack;
    cfg.sets = sets.length ? [...sets] : [''];
    setIdx = 0;
    renderTarget();
    renderSets();
    persist();
    setMode('configure');
    if (go) start();
  });
  // load a wordlist from the library into the current payload set
  on('intruder:payloads', (lines) => {
    if (!Array.isArray(lines) || !payloadTa) return;
    cfg.sets[setIdx] = lines.join('\n');
    payloadTa.value = cfg.sets[setIdx];
    updateCounts();
    persist();
    setMode('configure');
  });
  // Payload helper: keep what is in the set, add what is new
  on('intruder:payloads-add', (lines) => {
    const have = parseList(payloadTa.value);
    const known = new Set(have);
    cfg.sets[setIdx] = [...have, ...lines.filter((l) => !known.has(l))].join('\n');
    payloadTa.value = cfg.sets[setIdx];
    updateCounts();
    persist();
    setMode('configure');
  });
  on('intruder-progress', (p) => {
    const a = attacks.get(p.id);
    if (!a) return;
    for (const r of p.rows) a.rows.push({ ...r, id: r.idx });
    a.done = p.done;
    a.total = p.total;
    if (p.finished) {
      a.finished = true;
      renderAttackPick();
    }
    if (p.id === currentAttack) results.refresh();
  });
}

export function onKey(e) {
  const mod = e.ctrlKey || e.metaKey;
  if (mod && e.key === 'Enter') {
    e.preventDefault();
    start();
  } else if (mod && !e.shiftKey && e.key.toLowerCase() === 'r' && mode === 'configure') {
    e.preventDefault();
    sendRequestToRepeater({ ...cfg.target }, tplPane.editor.value.replace(/§/g, ''));
  }
}
