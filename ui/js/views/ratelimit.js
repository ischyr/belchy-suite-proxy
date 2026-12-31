// Rate-limit tester: fires N copies of a request (burst / concurrency / fixed rate), detects
// limiting (429, status change, Retry-After, wording, errors, latency) and advertised limits,
// then tries classic bypasses (spoofed client-IP headers, path tricks, cache-buster, UA) between
// control requests. Rows stream in as `ratelimit:row`; the last event carries the summary.
import { h, toast, split, parseUrlTarget, statusClass, confirmDialog, throttle } from '../util.js';
import * as es from '../emptystate.js';
import { iconEl } from '../icons.js';
import { createEditorPane, createMessagePane } from '../editor.js';
import { VTable } from '../vtable.js';
import { invoke, listen } from '../api.js';
import { on, state } from '../store.js';
import { requestEditorMenu, viewerMenu } from '../menus.js';
import { inScope } from '../scopematch.js';

const DEFAULT_REQ = 'POST /api/login HTTP/1.1\nHost: example.com\nContent-Type: application/json\n\n{"username":"victim@example.com","password":"wrong-§0000§"}';
const PRESETS = [
  ['Login brute force', { requests: 100, concurrency: 10, rps: 0, after_limit: 10 }, '100 fast attempts, like a password-guessing attack'],
  ['OTP / code', { requests: 1000, concurrency: 20, rps: 0, after_limit: 10 }, 'Put §0000§ where the code goes: 1000 codes as fast as possible'],
  ['Gentle', { requests: 60, concurrency: 1, rps: 2, after_limit: 5 }, '2 requests/second for 30 s: finds per-minute limits without hammering'],
];
const SEV_LABEL = { high: 'High', medium: 'Medium', low: 'Low', info: 'Info', none: 'OK' };

let reqPane, sentPane, respPane, table, timelineEl, verdictEl, statusEl, runBtn, stopBtn, hostIn, portIn, schemeSel;
let fields = {};
let target = { host: 'example.com', port: 443, tls: true };
let runId = 0;
let total = 0;
let rows = [];
let summary = null;
let running = false;

function readTarget() {
  const parsed = parseUrlTarget(hostIn.value.trim());
  if (parsed) { target = parsed; renderTarget(); }
  else target = { host: hostIn.value.trim(), tls: schemeSel.value === 'https', port: parseInt(portIn.value, 10) || (schemeSel.value === 'https' ? 443 : 80) };
}
function renderTarget() { schemeSel.value = target.tls ? 'https' : 'http'; hostIn.value = target.host; portIn.value = target.port; }

function config() {
  return {
    requests: Math.max(1, Math.min(5000, parseInt(fields.requests.value, 10) || 100)),
    concurrency: Math.max(1, Math.min(100, parseInt(fields.concurrency.value, 10) || 1)),
    rps: Math.max(0, parseFloat(fields.rps.value) || 0),
    after_limit: Math.max(0, parseInt(fields.after_limit.value, 10) || 0),
    bypass: fields.bypass.checked,
    report: fields.report.checked,
  };
}

async function run() {
  readTarget();
  if (!target.host) return toast('Set a target host', 'error');
  const cfg = config();
  const scope = state.settings?.scope || [];
  const outOfScope = scope.some((s) => !s.startsWith('!')) && !inScope(scope, target.host);
  if (outOfScope || cfg.requests >= 500) {
    const why = [outOfScope ? `${target.host} is not in your scope.` : null, cfg.requests >= 500 ? `This sends ${cfg.requests} requests${cfg.rps ? '' : ' as fast as possible'}.` : null].filter(Boolean).join(' ');
    if (!(await confirmDialog('Run the rate-limit test?', `${why}\nOnly test systems you are authorised to load-test.`, { ok: 'Run test', danger: true }))) return;
  }
  rows = [];
  summary = null;
  table.setData([]);
  renderTimeline();
  renderVerdict();
  sentPane.setEmpty('Select a result');
  respPane.setEmpty('Select a result');
  try {
    const r = await invoke('ratelimit_run', { target, request: reqPane.editor.value, config: cfg });
    runId = r.id;
    total = r.total;
    setRunning(true);
  } catch (e) {
    toast(String(e), 'error');
  }
}

function setRunning(on_) {
  running = on_;
  runBtn.hidden = on_;
  stopBtn.hidden = !on_;
  table.refreshEmpty();
  renderStatus();
}

function renderStatus() {
  const probes = rows.filter((r) => r.phase === 'probe');
  const limited = probes.filter((r) => r.limited).length;
  statusEl.textContent = !rows.length && !running ? '' : running
    ? `${probes.length < total ? `Sending ${probes.length} / ${total}` : 'Trying bypasses'} · ${limited} limited`
    : summary ? `${summary.sent} sent in ${(summary.duration_ms / 1000).toFixed(1)} s · ${summary.achieved_rps} req/s` : '';
}

const refreshTable = throttle(() => { table.setData(rows); renderTimeline(); renderStatus(); }, 120);

function onRow(ev) {
  if (ev.id !== runId) return;
  if (ev.row) {
    rows.push({ ...ev.row, id: ev.row.idx });
    refreshTable();
  }
  if (ev.done) {
    summary = ev.summary;
    setRunning(false);
    table.setData(rows);
    renderTimeline();
    renderVerdict();
    // land on the most telling row: the first limited probe, else the first bypass that worked, else the last
    const pick = rows.find((r) => r.phase === 'bypass' && !r.limited && summary?.bypasses?.some((b) => b.result === 'works' && b.technique === r.technique))
      || rows.find((r) => r.phase === 'probe' && r.limited) || rows[rows.length - 1];
    if (pick) { table.select(pick.id, true); }
    if (summary) toast(summary.verdict, summary.severity === 'none' ? 'ok' : 'info', 8000);
  }
}

// ---------------------------------------------------------------------------- verdict + timeline

function renderVerdict() {
  verdictEl.textContent = '';
  verdictEl.className = 'rl-verdict';
  if (!summary) {
    verdictEl.append(h('div', { class: 'faint' }, running ? 'Watching for 429s, status changes, Retry-After, “too many requests” wording, errors and slow-downs…' : 'Run the test: Belchy sends the request repeatedly and reports whether, when and how the server limits it.'));
    return;
  }
  const s = summary;
  verdictEl.classList.add('rl-' + s.severity);
  const chip = (label, value) => value != null && value !== '' ? h('span', { class: 'rl-chip' }, h('b', {}, label), value) : null;
  // (Element.append(null) would insert the text "null": drop absent parts)
  verdictEl.append(...[
    h('div', { class: 'rl-verdict-head' }, h('span', { class: `rl-sev rl-${s.severity}` }, SEV_LABEL[s.severity] || s.severity), h('span', { class: 'rl-verdict-text' }, s.verdict)),
    h('div', { class: 'rl-chips' },
      chip('Sent', String(s.sent)),
      chip('Time', `${(s.duration_ms / 1000).toFixed(1)} s`),
      chip('Rate', `${s.achieved_rps} req/s`),
      chip('Allowed before limit', s.limited_after != null ? String(s.limited_after) : null),
      chip('Retry-After', s.retry_after),
      s.sensitive ? chip('Endpoint', 'sensitive') : null,
      s.stopped ? chip('Run', 'stopped') : null),
    s.signals.length ? h('div', { class: 'rl-line' }, h('b', {}, 'Signals '), s.signals.join(' · ')) : null,
    s.advertised.length ? h('div', { class: 'rl-line mono' }, h('b', {}, 'Advertised '), s.advertised.join('  ·  ')) : null,
    s.latency_note ? h('div', { class: 'rl-line' }, h('b', {}, 'Latency '), s.latency_note) : null,
    s.bypasses.length ? h('div', { class: 'rl-bypasses' }, s.bypasses.map((b) =>
      h('div', { class: `rl-bp ${b.result}`, title: b.detail, onclick: () => { const r = rows.find((x) => x.technique === b.technique); if (r) table.select(r.id, true); } },
        h('span', { class: 'rl-bp-res' }, b.result === 'works' ? 'bypass' : b.result), h('span', {}, b.technique)))) : null,
  ].filter(Boolean));
}

function renderTimeline() {
  timelineEl.textContent = '';
  const probes = rows.filter((r) => r.phase === 'probe').sort((a, b) => a.seq - b.seq);
  if (!probes.length) { timelineEl.hidden = true; return; }
  timelineEl.hidden = false;
  const max = Math.max(50, ...probes.map((r) => r.ms));
  const w = Math.max(2, Math.min(10, Math.floor((timelineEl.clientWidth || 600) / Math.max(probes.length, total || 1)) - 1));
  for (const r of probes) {
    const cls = r.error ? 'err' : r.limited ? 'lim' : 'ok';
    timelineEl.append(h('span', {
      class: `rl-bar ${cls}`,
      style: { width: w + 'px', height: Math.max(3, Math.round((r.ms / max) * 34)) + 'px' },
      title: `#${r.seq + 1} · ${r.status ?? 'ERR'} · ${r.ms} ms${r.signal ? ' · ' + r.signal : ''}`,
      onclick: () => table.select(r.id, true),
    }));
  }
}

// ---------------------------------------------------------------------------- detail

async function showRow(r) {
  let v;
  try { v = await invoke('ratelimit_get', { idx: r.idx }); } catch { v = null; }
  if (!v) return;
  const label = r.phase === 'probe' ? `#${r.seq + 1}` : r.phase === 'control' ? 'Control (original)' : r.technique;
  sentPane.setMessage(v.request, { title: `Request sent · ${label}`, animate: false });
  // highlight what the bypass changed (headers by name; the cache-buster by its parameter)
  const HL = { 'Random User-Agent': 'User-Agent:', 'Cache-buster parameter': '_rl=' };
  const term = r.technique ? HL[r.technique] || (/^[A-Za-z-]+$/.test(r.technique) ? `${r.technique}:` : '') : '';
  sentPane.setSearch?.(term, { scroll: false });
  if (v.response) respPane.setMessage(v.response, { title: `Response · ${r.signal || (r.limited ? 'limited' : 'not limited')}`, animate: false });
  else respPane.setEmpty(r.error || 'No response', true);
}

function applyPreset(p) {
  for (const [k, v] of Object.entries(p)) fields[k].value = v;
}

// ---------------------------------------------------------------------------- init

export function init(root) {
  schemeSel = h('select', { class: 'select' }, h('option', { value: 'https' }, 'https'), h('option', { value: 'http' }, 'http'));
  hostIn = h('input', { class: 'input host', placeholder: 'host or paste a URL', spellcheck: 'false' });
  portIn = h('input', { class: 'input port', type: 'number', min: '1', max: '65535' });
  for (const el of [schemeSel, hostIn, portIn]) el.addEventListener('change', readTarget);
  runBtn = h('button', { class: 'btn primary', onclick: run }, iconEl('gauge'), 'Run test');
  stopBtn = h('button', { class: 'btn danger', hidden: true, onclick: () => invoke('ratelimit_stop').catch(() => {}) }, iconEl('stop'), 'Stop');
  statusEl = h('span', { class: 'rl-status' });
  const toolbar = h('div', { class: 'toolbar' }, runBtn, stopBtn, h('div', { class: 'sep' }),
    h('span', { class: 'label' }, 'Target'), h('div', { class: 'target' }, schemeSel, hostIn, portIn), h('div', { class: 'spacer' }), statusEl);

  reqPane = createEditorPane({ title: 'Request', storeKey: 'rl-req', menu: (e) => requestEditorMenu(e, { editor: reqPane.editor, getTarget: () => { readTarget(); return target; } }) });
  reqPane.editor.value = DEFAULT_REQ;

  const num = (key, val, attrs = {}) => { const el = h('input', { class: 'input', type: 'number', ...attrs }); el.value = val; fields[key] = el; return el; };
  const chk = (key, val) => { const el = h('input', { type: 'checkbox' }); el.checked = val; fields[key] = el; return el; };
  const settings = h('div', { class: 'card rl-settings' },
    h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Test'), h('div', { class: 'spacer' }),
      ...PRESETS.map(([label, p, title]) => h('button', { class: 'btn ghost sm', title, onclick: () => applyPreset(p) }, label))),
    h('div', { class: 'card-body rl-form' },
      h('div', { class: 'rl-grid' },
        h('label', { class: 'field' }, h('span', {}, 'Requests'), num('requests', 100, { min: '1', max: '5000' })),
        h('label', { class: 'field' }, h('span', {}, 'Concurrency'), num('concurrency', 10, { min: '1', max: '100' })),
        h('label', { class: 'field' }, h('span', {}, 'Rate (req/s, 0 = max)'), num('rps', 0, { min: '0', step: '0.5' })),
        h('label', { class: 'field' }, h('span', {}, 'Stop after limit hit (+N)'), num('after_limit', 10, { min: '0' }))),
      h('label', { class: 'rl-check' }, chk('bypass', true), h('span', {}, 'When limited, try bypasses: spoofed client-IP headers (X-Forwarded-For…), path case, trailing slash, encoded char, cache-buster, random User-Agent')),
      h('label', { class: 'rl-check' }, chk('report', true), h('span', {}, 'Raise Issues (missing limit on sensitive endpoints, working bypasses)')),
      h('div', { class: 'mr-hint' }, h('code', {}, '§0000§'), ' in the request becomes a counter (0000, 0001, …), e.g. to simulate an OTP brute force. The per-host throttle is not applied here.')));

  verdictEl = h('div', { class: 'rl-verdict' });
  timelineEl = h('div', { class: 'rl-timeline', hidden: true });
  table = new VTable({
    columns: [
      // probes in send order, then the bypass phase in the order it ran
      { key: 'idx', label: '#', width: 50, get: (r) => (r.phase === 'probe' ? r.seq + 1 : ''), sortGet: (r) => (r.phase === 'probe' ? r.seq : 1e6 + r.idx) },
      { key: 'phase', label: 'Phase', width: 74 },
      { key: 'technique', label: 'Technique', width: 150, get: (r) => r.technique || (r.phase === 'control' ? 'original' : '') },
      { key: 'status', label: 'Status', width: 64, html: (r) => (r.status ? `<span class="${statusClass(r.status)}">${r.status}</span>` : '<span class="st-5">ERR</span>'), sortGet: (r) => r.status || 0 },
      { key: 'length', label: 'Length', width: 74, get: (r) => r.length ?? '', sortGet: (r) => r.length || 0 },
      { key: 'ms', label: 'Time', width: 70, get: (r) => `${r.ms} ms`, sortGet: (r) => r.ms },
      { key: 'remaining', label: 'Remaining', width: 84, get: (r) => r.remaining ?? '' },
      { key: 'signal', label: 'Signal', width: 260, get: (r) => r.signal || r.error || '' },
    ],
    rowClass: (r) => (r.limited ? 'rl-row-lim' : r.phase === 'bypass' ? 'rl-row-bp' : ''),
    sort: { key: 'idx', dir: 1 },
    storeKey: 'ratelimit',
    empty: () => (running ? es.busy() : es.idle('Not started yet', 'Press Run test. Every request it sends is listed here.', 'gauge')),
    onSelect: (r) => showRow(r),
  });
  sentPane = createMessagePane({ title: 'Request sent', empty: 'Select a result', storeKey: 'rl-sent', menu: (e) => viewerMenu(e, { pane: sentPane, kind: 'request', pair: () => respPane, target: () => target }) });
  respPane = createMessagePane({ title: 'Response', empty: 'Select a result', storeKey: 'rl-resp', renderable: true, menu: (e) => viewerMenu(e, { pane: respPane, kind: 'response', pair: () => sentPane, request: () => sentPane.text(), target: () => target }) });

  table.link(sentPane, respPane);
  const results = h('div', { class: 'card rl-results' }, verdictEl, timelineEl, h('div', { class: 'rl-table' }, table.el));
  const top = split([reqPane.el, settings], { dir: 'h', key: 'rl-top', initial: 0.6 });
  const exchange = split([sentPane.el, respPane.el], { dir: 'v', key: 'rl-exchange', initial: 0.45 });
  const bottom = split([results, exchange], { dir: 'h', key: 'rl-bottom', initial: 0.56 });
  root.append(toolbar, split([top, bottom], { dir: 'v', key: 'rl-v', initial: 0.36 }));
  renderTarget();
  renderVerdict();

  listen('ratelimit:row', onRow);
  on('send:ratelimit', ({ target: t, text }) => {
    if (t) { target = { ...t }; renderTarget(); }
    if (text) reqPane.editor.value = text;
  });
}
