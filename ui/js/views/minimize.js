// Request minimizer — strips headers, cookies, query and body parameters until only what the server
// needs is left while the response stays the same. Output: the minimal request (clean repro steps
// for a report) and which cookie is the real session.
//
// The backend (minimize.rs) tries dropping a whole group at once and halves it when the response
// changes, so a page with 30 cookies and one session cookie costs ~10 requests, not 30.
// NOTE: api.js listen(evt, cb) delivers the payload directly; Rust (id, payload) → JS [id, payload].
import { h, toast, split, statusClass, contextMenu, copyText, esc } from '../util.js';
import * as es from '../emptystate.js';
import { iconEl } from '../icons.js';
import { createEditor } from '../editor.js';
import { VTable } from '../vtable.js';
import { invoke, listen } from '../api.js';
import { on, emit } from '../store.js';
import { sendRequestToRepeater, toCurl } from '../actions.js';
import { requestUrl } from '../reqtools.js';

let reqEd, outEd, hostIn, runBtn, statusEl, stepTable, elemTable, summaryEl, outTitle, outBtns, listSeg;
let target = { host: '', port: 80, tls: false };
let steps = [];
let report = null;
let currentRun = 0;
// events that arrive before invoke() has returned the run id (a run that ends at once) — replayed
let early = null;
let running = false;
let listMode = 'steps';
let shownStep = null;

const OPT_KEY = 'belchy.minimize.opts';
let opts = loadOpts();
function loadOpts() {
  const d = { headers: true, cookies: true, query: true, body: true, mode: 'auto', threshold: 0.9, must_contain: '', delay_ms: 0 };
  try { return { ...d, ...JSON.parse(localStorage.getItem(OPT_KEY) || '{}') }; } catch { return d; }
}
function saveOpts() {
  try { localStorage.setItem(OPT_KEY, JSON.stringify(opts)); } catch { /* storage disabled */ }
}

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

function setStatus(t) {
  statusEl.textContent = t;
  statusEl.title = t;
}

function setRunning(on) {
  running = on;
  runBtn.disabled = false;
  runBtn.textContent = '';
  runBtn.className = on ? 'btn danger' : 'btn primary';
  runBtn.append(iconEl(on ? 'stop' : 'scissors'), on ? 'Stop' : 'Minimize');
  stepTable?.refreshEmpty();
  elemTable?.refreshEmpty();
  runBtn.title = on ? 'Stop — keeps the removals confirmed so far' : 'Find the smallest request that still gets the same response';
}

async function run() {
  if (running) {
    invoke('run_cancel', { id: currentRun }).catch(() => {});
    runBtn.disabled = true;
    setStatus('Stopping after the current request…');
    return;
  }
  const t = parseTarget(hostIn.value.trim());
  if (!t || !t.host) return toast('Enter a target like https://host', 'warn');
  const req = reqEd.value.trim();
  if (!req) return toast('Paste or send a request first', 'warn');
  if (!opts.headers && !opts.cookies && !opts.query && !opts.body) return toast('Pick at least one part to strip', 'warn');
  target = t;
  steps = [];
  report = null;
  stepTable.setData([]);
  elemTable.setData([]);
  renderSummary();
  showMinimal();
  setStatus('Sending the original request twice (baseline + stability)…');
  try {
    setRunning(true);
    early = [];
    currentRun = await invoke('minimize_run', { target, request: reqEd.value, opts });
    const held = early;
    early = null;
    for (const [fn, p] of held) fn(p);
  } catch (e) {
    early = null;
    setRunning(false);
    setStatus('');
    toast(String(e), 'error', 7000);
  }
}

// ---- live events ------------------------------------------------------------

function onRow(payload) {
  if (early) return void early.push([onRow, payload]);
  const [id, s] = payload || [];
  if (id !== currentRun || !s) return;
  steps.push({ ...s, id: steps.length });
  stepTable.setData(steps);
  stepTable.selectIndex?.(steps.length - 1);
  setStatus(`${steps.length} requests · ${s.label}: ${s.same ? 'same' : 'changed'}`);
}

function onDone(payload) {
  if (early) return void early.push([onDone, payload]);
  const [id, r] = payload || [];
  if (id !== currentRun || !r) return;
  setRunning(false);
  report = r;
  elemTable.setData(r.elements.map((e, i) => ({ ...e, id: i })));
  renderSummary();
  showMinimal();
  setStatus(r.note);
  if (r.stopped) toast(r.note, 'warn', 4000);
  else if (!r.minimal) toast(r.note, 'error', 7000);
  else toast(r.verified ? `Minimal request found — ${r.removed} element${r.removed === 1 ? '' : 's'} removed` : 'Minimised, but the final check differed — the target may be unstable', r.verified ? 'ok' : 'warn', 4500);
}

// ---- summary ----------------------------------------------------------------

function renderSummary() {
  summaryEl.textContent = '';
  if (!report) {
    if (running) summaryEl.append(h('div', { class: 'mz-empty' }, 'Minimising…'));
    return;
  }
  const r = report;
  const pct = r.original_bytes ? Math.round((1 - r.minimal_bytes / r.original_bytes) * 100) : 0;
  const card = (label, value, cls = '', title = '') => h('div', { class: 'mz-stat ' + cls, title }, h('div', { class: 'mz-stat-l' }, label), h('div', { class: 'mz-stat-v' }, value));
  const req = r.elements.filter((e) => e.state === 'required');
  summaryEl.append(
    card('Size', r.minimal ? `${r.original_bytes} → ${r.minimal_bytes} B` : '—', '', r.minimal ? `${pct}% smaller` : ''),
    card('Removed', `${r.removed} of ${r.elements.length}`, r.removed ? 'ok' : ''),
    card('Requests', String(r.requests), '', `stability ${(r.stability * 100).toFixed(0)}% · threshold ${(r.threshold * 100).toFixed(0)}%`),
    card('Session cookie', r.session_cookies.length ? r.session_cookies.join(', ') : (r.elements.some((e) => e.kind === 'cookie') ? 'none needed' : 'no cookies'), r.session_cookies.length ? 'hot' : '', 'The cookies the response depends on — everything else in the Cookie header was noise'),
    card('Required', req.length ? req.map((e) => `${e.kind} ${e.name}`).join(', ') : 'nothing', req.length ? 'warn' : '', req.map((e) => `${e.kind} ${e.name} = ${e.value}`).join('\n')),
    card('Result', r.stopped ? 'stopped' : r.verified ? 'verified' : r.minimal ? 'unverified' : 'failed', r.verified && !r.stopped ? 'ok' : 'bad', r.note));
}

// ---- right pane: minimal request or a selected step -------------------------

function showMinimal() {
  shownStep = null;
  outTitle.textContent = 'Minimal request';
  outTitle.title = '';
  outEd.value = report?.minimal || '';
  outBtns.hidden = !report?.minimal;
}

function showStep(s) {
  if (!s) return;
  shownStep = s;
  outTitle.textContent = `Step ${s.idx + 1} · ${s.label}`;
  outTitle.title = outTitle.textContent;
  outEd.value = s.request + (s.response_head ? `\n\n---- response (${s.status ?? 'error'} · ${s.length} B · ${(s.similarity * 100).toFixed(0)}% similar) ----\n${s.response_head.replace(/\r\n/g, '\n')}` : '');
  outBtns.hidden = false;
}

function currentRequest() {
  if (shownStep) return shownStep.request;
  return report?.minimal || '';
}

function reproMarkdown() {
  const r = report;
  if (!r?.minimal) return '';
  const req = r.elements.filter((e) => e.state === 'required');
  const lines = ['## Reproduction', '', `Send this request to \`${hostUrl(target)}\`:`, '', '```http', r.minimal.trim(), '```', '', `Expected response: **HTTP ${r.baseline_status}**${opts.must_contain ? ` containing “${opts.must_contain}”` : ''}.`, ''];
  if (r.session_cookies.length) lines.push(`Session cookie(s): ${r.session_cookies.map((c) => '`' + c + '`').join(', ')} — no other cookie is needed.`, '');
  if (req.length) lines.push(`Required elements: ${req.map((e) => `${e.kind} \`${e.name}\``).join(', ')}.`, '');
  lines.push(`_Minimised from ${r.original_bytes} to ${r.minimal_bytes} bytes (${r.removed} of ${r.elements.length} elements removed) with ${r.requests} requests; ${r.verified ? 'the minimal request was re-sent and verified' : 'the final verification differed — re-check manually'}._`);
  return lines.join('\n') + '\n';
}

function stepMenu(s, e) {
  contextMenu(e.clientX, e.clientY, [
    { header: s.label },
    { label: 'Send to Repeater', action: () => sendRequestToRepeater(target, s.request, `min ${s.label}`) },
    { label: 'Copy request', action: () => { copyText(s.request); toast('Copied', 'ok', 1000); } },
  ]);
}

// ---- init -------------------------------------------------------------------

export function init(root) {
  hostIn = h('input', { class: 'input sm wc-host', placeholder: 'https://host', spellcheck: 'false' });
  reqEd = createEditor({ mode: 'http', placeholder: 'Send a request here (right-click › Minimize request) or paste one. It is re-sent many times — avoid requests that change state (orders, password resets) unless that is what you are testing.' });
  runBtn = h('button', { class: 'btn primary', onclick: run });
  statusEl = h('span', { class: 'wc-status' });

  const chk = (key, label, title) => h('label', { class: 'grep-chk', title }, h('input', { type: 'checkbox', checked: !!opts[key], onchange: (e) => { opts[key] = e.target.checked; saveOpts(); } }), label);
  const sel = (key, list, title, conv = (v) => v) => h('select', { class: 'input sm', title, onchange: (e) => { opts[key] = conv(e.target.value); saveOpts(); } },
    ...list.map(([v, l]) => h('option', { value: v, selected: String(opts[key]) === String(v) }, l)));
  const mustIn = h('input', { class: 'input sm mono mz-must', placeholder: 'Must still contain… (optional)', spellcheck: 'false', value: opts.must_contain,
    title: 'The response must still contain this text (case-insensitive) — e.g. the user name on an account page, or your reflected payload',
    oninput: (e) => { opts.must_contain = e.target.value; saveOpts(); } });
  const optsRow = h('div', { class: 'wc-opts' },
    h('span', { class: 'wc-opts-label' }, 'Strip'),
    chk('headers', 'Headers', 'Every header except Host and the body framing (Content-Length is recomputed)'),
    chk('cookies', 'Cookies', 'Each cookie separately — the ones left are the session'),
    chk('query', 'Query', 'Query-string parameters'),
    chk('body', 'Body', 'Form fields / top-level JSON keys (any other body is one element)'),
    h('span', { class: 'wc-opts-label' }, 'Same when'),
    sel('mode', [['auto', 'Status + body similar'], ['status', 'Status only']], 'How a response is judged “the same”. Status + redirect target always have to match.'),
    sel('threshold', [[0.8, '≥ 80%'], [0.85, '≥ 85%'], [0.9, '≥ 90%'], [0.95, '≥ 95%'], [0.99, '≥ 99%']], 'Required body similarity (lowered automatically when the page varies by itself)', Number),
    mustIn,
    sel('delay_ms', [[0, 'No delay'], [100, '100 ms'], [300, '300 ms'], [1000, '1 s']], 'Pause between requests (rate-limited targets)', Number));

  const configCard = h('div', { class: 'card wc-config' },
    h('div', { class: 'card-head wc-head' },
      h('span', { class: 'card-title' }, 'Request to minimize'),
      h('div', { class: 'spacer' }),
      h('label', { class: 'wc-target' }, 'Target', hostIn),
      runBtn),
    optsRow,
    h('div', { class: 'wc-req' }, reqEd.el));

  summaryEl = h('div', { class: 'mz-summary' });
  renderSummary();

  stepTable = new VTable({
    columns: [
      { key: 'idx', label: '#', width: 44, align: 'right', get: (r) => r.idx + 1, sortGet: (r) => r.idx },
      { key: 'action', label: 'Step', width: 82, html: (r) => `<span class="wc-chip ${r.action === 'try' ? (r.same ? 'ctl' : 'test') : 'base'}">${r.action === 'try' ? (r.same ? 'removed' : 'kept') : esc(r.action)}</span>` },
      { key: 'label', label: 'Tried without', width: 220, cls: 'mono', title: (r) => r.names?.join(', ') || r.label },
      { key: 'status', label: 'Status', width: 64, html: (r) => (r.status != null ? `<span class="${statusClass(r.status)}">${r.status}</span>` : '<span class="faint">err</span>'), sortGet: (r) => r.status || 0 },
      { key: 'length', label: 'Length', width: 72, align: 'right' },
      { key: 'similarity', label: 'Similar', width: 70, align: 'right', get: (r) => `${Math.round(r.similarity * 100)}%`, sortGet: (r) => r.similarity },
      { key: 'note', label: 'Outcome', width: 220, fill: true, get: (r) => r.note || '', title: (r) => r.note || '' },
    ],
    sort: { key: 'idx', dir: 1 },
    storeKey: 'minimize-steps',
    empty: () => (running ? es.busy('Each step is listed here as it is tried.') : es.idle('Not started yet', 'Load a request above, pick the parts to strip, then press Minimize. Each step re-sends it without some elements and keeps them out only if the response stays the same.', 'scissors')),
    onSelect: showStep,
    onContext: stepMenu,
    rowClass: (r) => (r.action === 'try' && !r.same && r.names?.length === 1 ? 'mz-row-req' : ''),
  });
  elemTable = new VTable({
    columns: [
      { key: 'state', label: 'Result', width: 88, html: (r) => `<span class="mz-state ${esc(r.state)}">${esc(r.state)}</span>`, sortGet: (r) => ({ required: 0, kept: 1, removed: 2 }[r.state] ?? 3) },
      { key: 'kind', label: 'Kind', width: 70 },
      { key: 'name', label: 'Name', width: 180, cls: 'mono', title: (r) => r.name },
      { key: 'value', label: 'Value', width: 200, fill: true, cls: 'mono', title: (r) => r.value },
    ],
    sort: { key: 'state', dir: 1 },
    storeKey: 'minimize-elems',
    empty: () => (running ? es.busy('The verdict per header, cookie and parameter comes when the run finishes.') : es.idle('Not started yet', 'After a run, every header, cookie and parameter is listed here with its verdict.', 'scissors')),
  });

  listSeg = h('div', { class: 'seg' });
  const stepsWrap = h('div', { class: 'mz-list' }, stepTable.el);
  const elemsWrap = h('div', { class: 'mz-list', hidden: true }, elemTable.el);
  const setList = (m) => {
    listMode = m;
    stepsWrap.hidden = m !== 'steps';
    elemsWrap.hidden = m !== 'elems';
    for (const b of listSeg.children) b.classList.toggle('on', b.dataset.m === m);
    (m === 'steps' ? stepTable : elemTable).schedule?.();
  };
  listSeg.append(h('button', { 'data-m': 'steps', class: 'on', onclick: () => setList('steps') }, 'Steps'), h('button', { 'data-m': 'elems', onclick: () => setList('elems') }, 'Elements'));
  const listCard = h('div', { class: 'card wc-results' },
    h('div', { class: 'card-head results-head' }, listSeg, statusEl),
    stepsWrap, elemsWrap);

  outEd = createEditor({ mode: 'http', readOnly: true, placeholder: 'The minimal request appears here.' });
  outTitle = h('span', { class: 'card-title mz-out-title' }, 'Minimal request');
  outBtns = h('div', { class: 'mz-out-btns', hidden: true },
    h('button', { class: 'btn ghost sm', title: 'Back to the minimal request', onclick: () => { showMinimal(); } }, 'Minimal'),
    h('button', { class: 'btn ghost sm', title: 'Open in Repeater', onclick: () => sendRequestToRepeater(target, currentRequest(), shownStep ? `min step ${shownStep.idx + 1}` : 'minimal') }, iconEl('send'), 'Repeater'),
    h('button', { class: 'btn ghost sm', title: 'Copy as a curl command', onclick: () => { const t = currentRequest(); copyText(toCurl(requestUrl(target, t), t)); toast('curl copied', 'ok', 1200); } }, 'curl'),
    h('button', { class: 'btn ghost sm', title: 'Copy reproduction steps (Markdown) for the report', onclick: () => { copyText(reproMarkdown()); toast('Repro steps copied', 'ok', 1500); } }, iconEl('copy'), 'Repro'));
  const outCard = h('div', { class: 'card mz-out' },
    h('div', { class: 'card-head mz-out-head' }, outTitle, h('div', { class: 'spacer' }), outBtns),
    h('div', { class: 'mz-out-ed' }, outEd.el));

  const bottom = split([listCard, outCard], { dir: 'h', key: 'mz-h', initial: 0.56, min: 300 });
  root.append(h('div', { class: 'mz-page' }, configCard, summaryEl, bottom));

  setRunning(false);
  listen('minimize:row', onRow);
  listen('minimize:done', onDone);
  on('send:minimize', ({ target: t, text }) => {
    target = t;
    hostIn.value = hostUrl(t);
    reqEd.value = text;
    emit('navigate', 'minimize');
  });
}

export function show() {
  stepTable?.schedule?.();
  elemTable?.schedule?.();
}
