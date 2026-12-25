// Request smuggling — guided CL.TE / TE.CL / CL.CL probes using the safe timing-only method.
// Each deliberately mis-framed TEST is paired with a well-framed CONTROL that must stay fast, so a
// delay only one of them shares is a real desync, not jitter. Every probe uses a fresh connection
// that is closed immediately, so nothing can affect another user's traffic.
import { h, toast, split, statusClass, contextMenu, copyText, esc } from '../util.js';
import * as es from '../emptystate.js';
import { iconEl } from '../icons.js';
import { createEditor } from '../editor.js';
import { VTable } from '../vtable.js';
import { invoke, listen } from '../api.js';
import { on, emit } from '../store.js';
import { sendRequestToRepeater } from '../actions.js';

let reqEd, hostIn, runBtn, statusEl, table, verdictEl, evidenceEl, reportBtn;
let lastReport = null;
const OPT_KEY = 'belchy.smuggle.opts';
let opts = (() => {
  try {
    const o = JSON.parse(localStorage.getItem(OPT_KEY) || '{}');
    return { timeout: Math.min(30, Math.max(4, +o.timeout || 10)), extended: !!o.extended };
  } catch {
    return { timeout: 10, extended: false };
  }
})();
function saveOpts() {
  try { localStorage.setItem(OPT_KEY, JSON.stringify(opts)); } catch { /* storage disabled */ }
}
let target = { host: '', port: 80, tls: false };
let rows = [];
let currentRun = 0;
// events that arrive before invoke() has returned the run id (a run that ends at once) — replayed
let early = null;
let running = false;
let threshold = 0;

const FAMILIES = [
  ['CL.TE', 'Front-end Content-Length, back-end Transfer-Encoding'],
  ['TE.CL', 'Front-end Transfer-Encoding, back-end Content-Length'],
  ['CL.CL', 'Two Content-Length headers, servers disagree'],
];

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
  runBtn.disabled = false;
  runBtn.textContent = '';
  runBtn.className = on ? 'btn danger' : 'btn primary';
  runBtn.append(iconEl(on ? 'stop' : 'crosshair'), on ? 'Stop' : 'Run probes');
  runBtn.title = on ? 'Stop after the current probe' : '';
  table?.refreshEmpty();
}

function setStatus(text) {
  statusEl.textContent = text;
  statusEl.title = text;
}

async function run() {
  if (running) {
    invoke('run_cancel', { id: currentRun }).catch(() => {});
    runBtn.disabled = true;
    setStatus('Stopping after the current probe…');
    return;
  }
  const t = parseTarget(hostIn.value.trim());
  if (!t || !t.host) return toast('Enter a target like https://host', 'warn');
  const req = reqEd.value.trim();
  if (!req) return toast('Paste or send a request first — its line and Host set the target endpoint', 'warn');
  target = t;
  rows = [];
  threshold = 0;
  lastReport = null;
  reportBtn.disabled = true;
  table.setData([]);
  renderVerdicts(null);
  showRow(null);
  setStatus('Measuring baseline…');
  try {
    setRunning(true);
    early = [];
    currentRun = await invoke('smuggle_run', { target, request: req, opts: { timeout_s: opts.timeout, extended: opts.extended } });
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
  const [id, row] = payload || [];
  if (id !== currentRun || !row) return;
  if (row.kind === 'baseline') threshold = 0; // recomputed on done
  rows.push({ ...row, id: rows.length });
  table.setData(rows);
  const delayed = row.timed_out || (threshold && row.ms >= threshold) || /delayed/.test(row.note || '');
  setStatus(`${rows.length} probes · ${row.family} ${row.variant}${delayed ? ' · delay seen' : ''}`);
}

function onDone(payload) {
  if (early) return void early.push([onDone, payload]);
  const [id, report] = payload || [];
  if (id !== currentRun) return;
  setRunning(false);
  threshold = report.threshold_ms || 0;
  lastReport = report;
  reportBtn.disabled = false;
  renderVerdicts(report);
  table.schedule?.();
  const vuln = report.verdicts.filter((v) => v.verdict === 'vulnerable').length;
  setStatus(report.threshold_ms ? `${report.stopped ? 'Stopped' : 'Done'} · baseline ${report.baseline_ms} ms · hang threshold ${report.threshold_ms} ms` : report.note);
  if (report.stopped) toast(report.note, 'warn', 4000);
  else if (!report.threshold_ms) toast(report.note, 'error', 6000);
  else if (vuln) toast(`${vuln} request-smuggling desync${vuln === 1 ? '' : 's'} confirmed — raised as High findings`, 'error', 7000);
  else toast('No request-smuggling desync detected (safe timing method)', 'ok', 4000);
}

// ---- verdict cards ----------------------------------------------------------

function verdictClass(v) {
  return { vulnerable: 'bad', inconclusive: 'warn', safe: 'ok', error: 'dim', stopped: 'idle' }[v] || 'dim';
}
function verdictLabel(v) {
  return { vulnerable: 'Vulnerable', inconclusive: 'Inconclusive', safe: 'Not detected', error: 'Error', stopped: 'Not run' }[v] || v;
}

function renderVerdicts(report) {
  verdictEl.textContent = '';
  const byFam = {};
  if (report) for (const v of report.verdicts) byFam[v.family] = v;
  for (const [fam, desc] of FAMILIES) {
    const v = byFam[fam];
    const cls = v ? verdictClass(v.verdict) : 'idle';
    const card = h('div', { class: 'smg-vcard ' + cls },
      h('div', { class: 'smg-vhead' },
        h('span', { class: 'smg-vfam mono' }, fam),
        h('span', { class: 'smg-vbadge ' + cls }, v ? verdictLabel(v.verdict) : '—')),
      h('div', { class: 'smg-vdesc' }, desc),
      v && v.detail ? h('div', { class: 'smg-vdetail' }, v.detail) : null,
      v && v.verdict === 'vulnerable' ? h('div', { class: 'smg-vtiming' }, `TEST ${v.test_ms} ms vs CONTROL ${v.control_ms} ms`) : null);
    verdictEl.append(card);
  }
}

// ---- evidence ---------------------------------------------------------------

function showRow(row) {
  evidenceEl.textContent = '';
  if (!row) {
    evidenceEl.append(es.note(rows.length ? es.done('Select a probe', 'Its exact bytes and timing show here.') : running ? es.busy('', 'Waiting for the first result…') : es.idle('No probe sent yet')));
    return;
  }
  const outcome = row.error ? `error: ${row.error}`
    : row.timed_out ? `hung — no response within the read timeout (${row.ms} ms)`
    : `first response byte after ${row.ms} ms${row.status != null ? ` · status ${row.status}` : ''}`;
  evidenceEl.append(
    h('div', { class: 'smg-ev-head' },
      h('span', { class: 'smg-ev-title' }, `${row.family} · ${row.variant}`),
      h('span', { class: 'smg-chip ' + (row.kind === 'test' ? 'test' : row.kind === 'control' ? 'ctl' : 'base') }, row.kind),
      h('div', { class: 'spacer' }),
      h('button', { class: 'btn ghost sm', title: 'Open these exact bytes in Repeater (it sends them as-is; HTTP/1.1 only)', onclick: () => toRepeater(row) }, iconEl('send'), 'Repeater'),
      h('button', { class: 'btn ghost sm icon', title: 'Copy the exact bytes', onclick: () => { copyText(row.request); toast('Copied', 'ok', 1000); } }, iconEl('copy'))),
    h('div', { class: 'smg-ev-outcome ' + (row.timed_out ? 'bad' : row.error ? 'dim' : 'ok') }, outcome),
    h('pre', { class: 'smg-ev-raw mono' }, visibleCrlf(row.request)));
}

/** Show CRLF and tabs so the deliberately-malformed framing is legible. */
function visibleCrlf(s) {
  return (s || '').replace(/\t/g, '→\t').replace(/\x0b/g, '␋');
}

function toRepeater(row) {
  if (row?.request) sendRequestToRepeater(target, row.request, `smuggle ${row.family} ${row.variant}`);
}

function reportMarkdown() {
  const r = lastReport;
  if (!r) return '';
  const out = [`# HTTP request smuggling (timing method) — ${hostUrl(target)}`, '', `Baseline ${r.baseline_ms} ms · hang threshold ${r.threshold_ms} ms · read timeout ${r.timeout_ms} ms${r.stopped ? ' · stopped early (partial)' : ''}`, '', '| Family | Verdict | Variant | TEST ms | CONTROL ms | Detail |', '|---|---|---|---|---|---|'];
  for (const v of r.verdicts) out.push(`| ${v.family} | ${verdictLabel(v.verdict)}${v.issue != null ? ` (#${v.issue})` : ''} | ${v.variant || ''} | ${v.test_ms || ''} | ${v.control_ms || ''} | ${v.detail.replace(/\|/g, '\\|')} |`);
  for (const v of r.verdicts.filter((x) => x.verdict === 'vulnerable')) {
    const t = rows.find((x) => x.family === v.family && x.kind === 'test' && (!v.variant || x.variant === v.variant));
    const c = rows.find((x) => x.family === v.family && x.kind === 'control');
    out.push('', `## ${v.family} — ${v.variant}`, '', 'TEST (hangs when vulnerable):', '', '```http', (t?.request || '').replace(/\r\n/g, '\n'), '```');
    if (c) out.push('', 'CONTROL (stays fast):', '', '```http', c.request.replace(/\r\n/g, '\n'), '```');
  }
  return out.join('\n') + '\n';
}

function rowMenu(row, e) {
  contextMenu(e.clientX, e.clientY, [
    { header: `${row.family} · ${row.variant}` },
    { label: 'Send to Repeater', action: () => toRepeater(row) },
    { label: 'Copy exact bytes', action: () => { copyText(row.request); toast('Copied', 'ok', 1000); } },
  ]);
}

// ---- init -------------------------------------------------------------------

export function init(root) {
  hostIn = h('input', { class: 'input sm wc-host', placeholder: 'https://host', spellcheck: 'false' });
  reqEd = createEditor({ mode: 'http', placeholder: 'Send a request here (right-click › Test for request smuggling) or paste one — only its request line and Host are used; probes are sent as POST to that path.' });
  runBtn = h('button', { class: 'btn primary', onclick: run });
  statusEl = h('span', { class: 'wc-status' });
  reportBtn = h('button', { class: 'btn ghost sm', disabled: true, title: 'Copy the results as a Markdown report (verdicts + exact TEST/CONTROL bytes for confirmed desyncs)', onclick: () => { copyText(reportMarkdown()); toast('Report copied', 'ok', 1500); } }, iconEl('copy'), 'Report');

  const warnText = 'Sends deliberately mis-framed requests to the target on fresh, immediately-closed connections. It never injects into another user’s request. Only run against systems you are authorised to test.';
  const warn = h('div', { class: 'wc-warn', title: 'Safe timing method. ' + warnText }, iconEl('shield'),
    h('div', { class: 'wc-warn-text' }, h('b', {}, 'Safe timing method. '), warnText));

  const timeoutSel = h('select', { class: 'input sm', title: 'How long to wait for a hung probe. A TEST counts as delayed when it is at least half of this slower than the baseline. Raise it for slow back-ends.', onchange: (e) => { opts.timeout = +e.target.value; saveOpts(); } },
    ...[6, 10, 15, 20, 30].map((n) => h('option', { value: n, selected: n === opts.timeout }, `${n} s`)));
  const optsRow = h('div', { class: 'wc-opts' },
    h('span', { class: 'wc-opts-label' }, 'Hang timeout'), timeoutSel,
    h('label', { class: 'grep-chk', title: 'Also try obs-fold, vertical tab, quoted value, junk-then-chunked, comma list, whitespace-in-name, leading-space line and mixed-case Transfer-Encoding variants (12 total instead of 4)' },
      h('input', { type: 'checkbox', checked: opts.extended, onchange: (e) => { opts.extended = e.target.checked; saveOpts(); } }), 'Extended TE obfuscations'));

  const configCard = h('div', { class: 'card wc-config' },
    h('div', { class: 'card-head wc-head' },
      h('span', { class: 'card-title' }, 'Request to test'),
      h('div', { class: 'spacer' }),
      h('label', { class: 'wc-target' }, 'Target', hostIn),
      runBtn),
    optsRow,
    warn,
    h('div', { class: 'wc-req' }, reqEd.el));

  verdictEl = h('div', { class: 'smg-verdicts' });
  renderVerdicts(null);

  table = new VTable({
    columns: [
      { key: 'family', label: 'Family', width: 74, cls: 'mono', get: (r) => (r.family === 'baseline' ? 'base' : r.family) },
      { key: 'variant', label: 'Variant', width: 210, title: (r) => r.variant },
      { key: 'kind', label: 'Kind', width: 86, html: (r) => `<span class="smg-chip ${r.kind === 'test' ? 'test' : r.kind === 'control' ? 'ctl' : 'base'}">${r.kind === 'baseline' ? 'base' : esc(r.kind)}</span>` },
      { key: 'status', label: 'Status', width: 64, html: (r) => (r.error ? '<span class="dim">err</span>' : r.status != null ? `<span class="${statusClass(r.status)}">${r.status}</span>` : '<span class="faint">—</span>'), sortGet: (r) => r.status || 0 },
      { key: 'ms', label: 'Time', width: 150, html: (r) => timeBar(r), sortGet: (r) => r.ms || 0 },
      { key: 'note', label: 'Outcome', width: 220, fill: true, get: (r) => r.note || r.error || '', title: (r) => r.note || r.error || '' },
    ],
    sort: { key: 'id', dir: 1 },
    storeKey: 'smuggle',
    empty: () => (running ? es.busy() : es.idle('Not started yet', 'Load a request above, then press Run probes.', 'swap')),
    onSelect: showRow,
    onContext: rowMenu,
    rowClass: (r) => (r.timed_out || /confirms desync/.test(r.note || '') ? 'smg-row-hot' : ''),
  });

  const resultsCard = h('div', { class: 'card smg-results' },
    h('div', { class: 'card-head results-head' }, h('span', { class: 'card-title' }, 'Probes'), statusEl, reportBtn),
    table.el);
  evidenceEl = h('div', { class: 'card smg-evidence' });
  table.link(() => { if (table.selectedId == null) showRow(null); });
  showRow(null);

  const bottom = split([resultsCard, evidenceEl], { dir: 'h', key: 'smg-h', initial: 0.6, min: 300 });
  root.append(h('div', { class: 'smg-page' }, configCard, verdictEl, bottom));

  setRunning(false);
  listen('smuggle:row', onRow);
  listen('smuggle:done', onDone);
  on('send:smuggle', ({ target: t, text }) => {
    target = t;
    hostIn.value = hostUrl(t);
    reqEd.value = text;
    emit('navigate', 'smuggle');
    // loaded, not run — the user starts it explicitly
  });
}

function timeBar(r) {
  const cap = Math.max(threshold || 0, 10000);
  const pct = Math.min(100, Math.round(((r.ms || 0) / cap) * 100));
  const hot = r.timed_out || (threshold && r.ms >= threshold);
  return `<div class="smg-bar"><div class="smg-bar-fill ${hot ? 'hot' : ''}" style="width:${pct}%"></div></div><span class="smg-ms ${hot ? 'hot' : ''}">${r.ms}${r.timed_out ? '+' : ''} ms</span>`;
}

export function show() {
  if (table) table.schedule?.();
}
