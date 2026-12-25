// Web cache poisoning & cache deception testers.
//
// Two tabs over one shared cache-detection core:
//  • Poisoning — finds request headers the back-end reflects but the cache does not key on
//    (unkeyed inputs). A reflected value that survives a clean re-request is served to every
//    visitor of the URL.
//  • Deception — path-confusion tricks (/account/x.css, /account;x.css, /account%2fx.css) that
//    make the cache store an authenticated page at a public URL.
//
// Safe by design: every probe uses a unique cache-buster / random filename, so a probe only ever
// touches its own cache entry, and confirmation re-requests that same entry (poisoning: without the
// header; deception: without cookies) — the only private data ever exposed is your own test session.
//
// NOTE: api.js listen(evt, cb) delivers the event *payload* directly to cb. Each backend event is a
// (id, payload) tuple → a JS array [id, payload]; handlers destructure that, never `arg.payload`.
import { h, toast, split, statusClass, contextMenu, copyText, esc } from '../util.js';
import * as es from '../emptystate.js';
import { iconEl } from '../icons.js';
import { createEditor } from '../editor.js';
import { VTable } from '../vtable.js';
import { invoke, listen } from '../api.js';
import { on, emit } from '../store.js';
import { sendRequestToRepeater } from '../actions.js';

let reqEd, hostIn, runBtn, statusEl, table, verdictEl, evidenceEl, cacheBanner, tabsEl, optsEl, reportBtn;
let lastReport = null;
let showSafe = false;
// poisoning input classes + extra header names (persisted)
const OPT_KEY = 'belchy.cache.opts';
let opts = loadOpts();
function loadOpts() {
  try {
    const o = JSON.parse(localStorage.getItem(OPT_KEY) || '{}');
    return { headers: o.headers !== false, params: o.params !== false, cookies: o.cookies !== false, extra: String(o.extra || '') };
  } catch {
    return { headers: true, params: true, cookies: true, extra: '' };
  }
}
function saveOpts() {
  try { localStorage.setItem(OPT_KEY, JSON.stringify(opts)); } catch { /* storage full / disabled */ }
}
let target = { host: '', port: 80, tls: false };
let rows = [];
let currentRun = 0;
// events that arrive before invoke() has returned the run id (a run that ends at once) — replayed
let early = null;
let running = false;
let mode = 'poison'; // 'poison' | 'decept'

const META = {
  poison: {
    title: 'Request to test',
    cmd: 'cache_poison_run',
    rowEvt: 'cachepoison:row',
    doneEvt: 'cachepoison:done',
    placeholder: 'Send a request to a cacheable page here (right-click › Web cache poisoning) or paste one. Its headers are kept; a unique cache-buster is added per probe.',
    warn: ['Safe cache-buster per probe. ', 'Every probe adds a unique query parameter so it only ever touches its own cache entry — never the real URL a visitor would hit. A reflected value is confirmed by re-requesting that same entry without the injected header / parameter / cookie. Only run against systems you are authorised to test.'],
    run: 'Run cache-poisoning probes',
  },
  decept: {
    title: 'Authenticated request to test',
    cmd: 'cache_decept_run',
    rowEvt: 'cachedecept:row',
    doneEvt: 'cachedecept:done',
    placeholder: 'Send an AUTHENTICATED request (your account/dashboard — it must carry your session cookie) here, or paste one. Path-confusion variants are tried at unique random public URLs.',
    warn: ['Only your own session is exposed. ', 'Each probe stores a dynamic page at a unique random public path, then re-requests it with no cookies. A page that still shows your data proves the cache leaked private content — but the only page ever exposed is your own test session’s. Authorised testing only.'],
    run: 'Run cache-deception probes',
  },
};

// ---- target / request helpers ----------------------------------------------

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
  runBtn.append(iconEl(on ? 'stop' : 'crosshair'), on ? 'Stop' : META[mode].run);
  runBtn.title = on ? 'Stop after the current probe — the verdicts cover what already ran' : '';
  table?.refreshEmpty();
}

function setStatus(text) {
  statusEl.textContent = text;
  statusEl.title = text;
}

function setMode(m) {
  if (m === mode) return;
  mode = m;
  rows = [];
  currentRun = 0;
  table.setData([]);
  lastReport = null;
  renderVerdicts(null);
  showRow(null);
  cacheBanner.hidden = true;
  setStatus('');
  reqEd.el.querySelector('.ed-ta')?.setAttribute('placeholder', META[mode].placeholder);
  renderWarn();
  renderTabs();
  renderOpts();
  if (!running) setRunning(false);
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
  if (!req) return toast('Paste or send a request first', 'warn');
  target = t;
  if (mode === 'poison') {
    const bad = extraHeaders().filter((n) => !VALID_HEADER.test(n));
    if (bad.length) toast(`Ignoring invalid header name${bad.length === 1 ? '' : 's'}: ${bad.join(', ')}`, 'warn', 5000);
    if (!opts.headers && !opts.params && !opts.cookies && !extraHeaders().some((n) => VALID_HEADER.test(n))) return toast('Pick at least one input class to probe', 'warn');
  }
  rows = [];
  lastReport = null;
  table.setData([]);
  showRow(null);
  cacheBanner.hidden = true;
  setStatus(mode === 'poison' ? 'Detecting the cache…' : 'Comparing authenticated vs anonymous…');
  try {
    const args = { target, request: req };
    if (mode === 'poison') args.opts = { headers: opts.headers, params: opts.params, cookies: opts.cookies, extra_headers: extraHeaders() };
    setRunning(true);
    renderVerdicts(null);
    early = [];
    currentRun = await invoke(META[mode].cmd, args);
    const held = early;
    early = null;
    for (const [fn, p] of held) fn(p);
  } catch (e) {
    early = null;
    setRunning(false);
    renderVerdicts(null);
    setStatus('');
    toast(String(e), 'error', 7000);
  }
}

// same rule as the backend: an RFC 7230 token of letters, digits, '-', '_' or '.'
const VALID_HEADER = /^[A-Za-z0-9._-]{1,64}$/;
function extraHeaders() {
  return opts.extra.split(/[\s,]+/).map((x) => x.trim().replace(/:$/, '')).filter(Boolean);
}

// ---- live events ------------------------------------------------------------

function onRow(payload) {
  if (early) return void early.push([onRow, payload]);
  const [id, row] = payload || [];
  if (id !== currentRun || !row) return;
  rows.push({ ...row, id: rows.length });
  table.setData(rows);
  setStatus(`${rows.length} steps · ${row.label}`);
}

function onDone(payload) {
  if (early) return void early.push([onDone, payload]);
  const [id, report] = payload || [];
  if (id !== currentRun) return;
  setRunning(false);
  lastReport = report;
  reportBtn.disabled = false;
  renderVerdicts(report);
  renderCacheBanner(report);
  const vuln = report.findings.filter((f) => f.verdict === 'vulnerable').length;
  setStatus(`${report.stopped ? 'Stopped' : 'Done'} · ${report.findings.length} candidates · ${rows.length} requests`);
  if (report.stopped) toast(report.note || 'Stopped', 'warn', 4000);
  else if (vuln) toast(`${vuln} cache ${mode === 'poison' ? 'poisoning' : 'deception'} issue${vuln === 1 ? '' : 's'} confirmed — raised as High findings`, 'error', 7000);
  else if (mode === 'decept' && !report.authenticated) toast('That page is not personalised — send an authenticated page to test', 'warn', 6000);
  else toast(`No cache ${mode === 'poison' ? 'poisoning' : 'deception'} confirmed`, 'ok', 4000);
}

// ---- cache banner -----------------------------------------------------------

function renderCacheBanner(report) {
  cacheBanner.textContent = '';
  cacheBanner.hidden = false;
  if (mode === 'poison') {
    const cls = report.cached ? 'ok' : report.cacheable ? 'warn' : 'dim';
    const label = report.cached ? 'Caching confirmed' : report.cacheable ? 'Looks cacheable' : 'No clear caching';
    cacheBanner.className = 'wc-cache ' + cls;
    cacheBanner.append(
      iconEl('database'),
      h('div', {},
        h('b', {}, label),
        h('div', { class: 'wc-cache-detail' }, report.cache_detail || '')));
  } else {
    const cls = report.authenticated ? 'ok' : 'warn';
    cacheBanner.className = 'wc-cache ' + cls;
    cacheBanner.append(
      iconEl('key'),
      h('div', {},
        h('b', {}, report.authenticated ? `Authenticated page (${report.markers} distinguishing markers)` : 'Page is not personalised'),
        h('div', { class: 'wc-cache-detail' }, report.authenticated ? 'The page differs with and without your cookies, so it has private content a cache could leak.' : 'Send a request to your account / dashboard / profile — a page that looks the same logged out has nothing for a cache to leak.')));
  }
}

// ---- verdict cards ----------------------------------------------------------

function verdictClass(v) {
  return { vulnerable: 'bad', cacheable: 'warn', reflected: 'warn', safe: 'ok', error: 'dim' }[v] || 'dim';
}
const RANK = { vulnerable: 0, cacheable: 1, reflected: 2, error: 3, safe: 4 };
function verdictLabel(v) {
  return { vulnerable: 'Vulnerable', cacheable: 'Cacheable', reflected: 'Reflected', safe: 'Safe', error: 'Error' }[v] || v;
}

function renderVerdicts(report) {
  verdictEl.textContent = '';
  if (!report || !report.findings || !report.findings.length) {
    // before the first run the table below says "Not started yet"
    if (running || report?.note) verdictEl.append(h('div', { class: 'wc-vempty' }, running ? 'Probing…' : report.note));
    return;
  }
  // summary strip: counts per verdict + the safe toggle
  const count = (v) => report.findings.filter((f) => f.verdict === v).length;
  const nSafe = count('safe');
  const sum = h('div', { class: 'wc-vsum' });
  for (const v of ['vulnerable', 'cacheable', 'reflected', 'error', 'safe']) {
    const n = count(v);
    if (n) sum.append(h('span', { class: 'wc-vbadge ' + verdictClass(v) }, `${n} ${verdictLabel(v).toLowerCase()}`));
  }
  if (report.stopped) sum.append(h('span', { class: 'wc-vbadge dim' }, 'stopped early'));
  if (nSafe) sum.append(h('button', { class: 'btn ghost sm', onclick: () => { showSafe = !showSafe; renderVerdicts(report); } }, showSafe ? 'Hide safe' : `Show ${nSafe} safe`));
  verdictEl.append(sum);
  // worst-first ordering; safe candidates only on request (they are usually the long tail)
  const sorted = [...report.findings].filter((f) => showSafe || f.verdict !== 'safe').sort((a, b) => (RANK[a.verdict] ?? 9) - (RANK[b.verdict] ?? 9));
  const grid = h('div', { class: 'wc-vgrid' });
  for (const f of sorted) {
    const cls = verdictClass(f.verdict);
    grid.append(h('div', { class: 'wc-vcard ' + cls, title: 'Click to show its probe rows', onclick: () => focusLabel(f.label) },
      h('div', { class: 'wc-vhead' },
        h('span', { class: 'wc-vfam mono', title: f.label }, f.label),
        h('span', { class: 'wc-vbadge ' + cls }, verdictLabel(f.verdict)),
        f.issue != null ? h('span', { class: 'wc-vissue', title: 'Raised as a finding' }, '#' + f.issue) : null),
      h('div', { class: 'wc-vdesc', title: f.detail }, f.detail)));
  }
  if (sorted.length) verdictEl.append(grid);
  else verdictEl.append(h('div', { class: 'wc-vempty' }, `No ${mode === 'poison' ? 'reflected input' : 'path variant served your page'} — all ${nSafe} candidates look safe.`));
}

/** Selects the most telling row (confirm, else probe) of a candidate. */
function focusLabel(label) {
  const pick = [...rows].reverse().find((r) => r.label === label && r.stage !== 'baseline');
  if (!pick) return;
  const i = table.view.findIndex((r) => r.id === pick.id);
  if (i >= 0) table.selectIndex(i);
  else showRow(pick);
}

// ---- evidence ---------------------------------------------------------------

function showRow(row) {
  evidenceEl.textContent = '';
  if (!row) {
    evidenceEl.append(es.note(rows.length ? es.done('Select a probe', 'Its exact request and response headers show here.') : running ? es.busy('', 'Waiting for the first result…') : es.idle('No probe sent yet')));
    return;
  }
  const chipCls = row.stage === 'confirm' ? 'test' : row.stage === 'probe' ? 'ctl' : 'base';
  evidenceEl.append(
    h('div', { class: 'wc-ev-head' },
      h('span', { class: 'wc-ev-title', title: row.label }, `${row.label}`),
      h('span', { class: 'wc-chip ' + chipCls }, row.stage),
      row.reflected ? h('span', { class: 'wc-chip hit' }, 'reflected') : null,
      row.persisted ? h('span', { class: 'wc-chip bad' }, 'persisted') : null,
      h('div', { class: 'spacer' }),
      row.cache ? h('span', { class: 'wc-cachetag' }, row.cache) : null,
      h('button', { class: 'btn ghost sm', title: 'Open this exact request in Repeater', onclick: () => toRepeater(row) }, iconEl('send'), 'Repeater'),
      h('button', { class: 'btn ghost sm icon', title: 'Copy the request', onclick: () => { copyText(row.request); toast('Copied', 'ok', 1000); } }, iconEl('copy'))),
    h('div', { class: 'wc-ev-note ' + (row.persisted ? 'bad' : row.reflected ? 'warn' : 'dim') }, row.note || ''),
    h('div', { class: 'wc-ev-label' }, 'Request'),
    h('pre', { class: 'wc-ev-raw mono' }, row.request || ''),
    row.response_head ? h('div', { class: 'wc-ev-label' }, 'Response headers') : null,
    row.response_head ? h('pre', { class: 'wc-ev-raw mono dim' }, row.response_head) : null);
}

function toRepeater(row) {
  if (!row?.request) return;
  sendRequestToRepeater(target, row.request, `cache ${row.label}`);
}

function rowMenu(row, e) {
  contextMenu(e.clientX, e.clientY, [
    { header: `${row.label} · ${row.stage}` },
    { label: 'Send to Repeater', action: () => toRepeater(row) },
    { label: 'Copy request', action: () => { copyText(row.request); toast('Copied', 'ok', 1000); } },
    row.response_head && { label: 'Copy response headers', action: () => { copyText(row.response_head); toast('Copied', 'ok', 1000); } },
  ].filter(Boolean));
}

// ---- tabs + warning ---------------------------------------------------------

function renderTabs() {
  tabsEl.textContent = '';
  for (const [m, label] of [['poison', 'Poisoning'], ['decept', 'Deception']]) {
    tabsEl.append(h('button', { class: 'wc-tab' + (mode === m ? ' on' : ''), onclick: () => setMode(m) }, label));
  }
}

let warnEl;
function renderWarn() {
  warnEl.textContent = '';
  warnEl.title = META[mode].warn.join('');
  warnEl.append(iconEl('shield'), h('div', { class: 'wc-warn-text' }, h('b', {}, META[mode].warn[0]), META[mode].warn[1]));
}

// poisoning options: which input classes to probe + extra header names
function renderOpts() {
  optsEl.textContent = '';
  optsEl.hidden = mode !== 'poison';
  if (mode !== 'poison') return;
  const chk = (key, label, title) => h('label', { class: 'grep-chk', title },
    h('input', { type: 'checkbox', checked: opts[key], onchange: (e) => { opts[key] = e.target.checked; saveOpts(); } }), label);
  const extra = h('input', { class: 'input sm mono wc-extra', placeholder: 'Extra headers, e.g. X-Custom-IP, X-Backend-Host', spellcheck: 'false', value: opts.extra,
    title: 'Additional header names to try as unkeyed inputs (comma or space separated)',
    oninput: (e) => { opts.extra = e.target.value; saveOpts(); } });
  optsEl.append(
    h('span', { class: 'wc-opts-label' }, 'Inputs'),
    chk('headers', 'Forwarding headers', 'X-Forwarded-Host / -Scheme / -Port, X-Host, Forwarded, X-Original-URL, X-Rewrite-URL, …'),
    chk('params', 'Tracking params', 'utm_*, fbclid, gclid, msclkid, callback, ref — query parameters caches often leave out of the key'),
    chk('cookies', 'Cookies', 'lang, currency, locale, theme, … plus this request\'s own cookies that do not look like a session/auth cookie'),
    extra);
}

function reportMarkdown() {
  const r = lastReport;
  if (!r) return '';
  const lines = [`# Web cache ${mode === 'poison' ? 'poisoning' : 'deception'} — ${hostUrl(target)}`, ''];
  if (mode === 'poison') lines.push(`Caching: ${r.cached ? 'confirmed' : r.cacheable ? 'looks cacheable' : 'not clear'} (${r.cache_detail})`, '');
  else lines.push(`Authenticated page: ${r.authenticated ? `yes (${r.markers} markers)` : 'no'}`, '');
  if (r.stopped) lines.push('_Run stopped early — results are partial._', '');
  lines.push('| Candidate | Verdict | Finding | Detail |', '|---|---|---|---|');
  for (const f of [...r.findings].sort((a, b) => (RANK[a.verdict] ?? 9) - (RANK[b.verdict] ?? 9))) {
    lines.push(`| \`${f.label.replace(/\|/g, '\\|')}\` | ${verdictLabel(f.verdict)} | ${f.issue != null ? '#' + f.issue : ''} | ${f.detail.replace(/\|/g, '\\|')} |`);
  }
  for (const f of r.findings.filter((x) => x.verdict === 'vulnerable')) {
    const probe = rows.find((x) => x.label === f.label && x.stage === 'probe');
    const conf = rows.find((x) => x.label === f.label && x.stage === 'confirm');
    lines.push('', `## ${f.label}`, '', 'Poisoning / seeding request:', '', '```http', (probe?.request || '').trim(), '```');
    if (conf) lines.push('', 'Clean confirmation request (served the poisoned copy):', '', '```http', conf.request.trim(), '```', '', '```http', (conf.response_head || '').trim(), '```');
  }
  return lines.join('\n') + '\n';
}

// ---- init -------------------------------------------------------------------

export function init(root) {
  hostIn = h('input', { class: 'input sm wc-host', placeholder: 'https://host', spellcheck: 'false' });
  reqEd = createEditor({ mode: 'http', placeholder: META.poison.placeholder });
  runBtn = h('button', { class: 'btn primary', onclick: run });
  statusEl = h('span', { class: 'wc-status' });
  tabsEl = h('div', { class: 'wc-tabs' });
  warnEl = h('div', { class: 'wc-warn' });
  optsEl = h('div', { class: 'wc-opts' });
  reportBtn = h('button', { class: 'btn ghost sm', disabled: true, title: 'Copy the results as a Markdown report (verdicts + exact requests for confirmed issues)', onclick: () => { copyText(reportMarkdown()); toast('Report copied', 'ok', 1500); } }, iconEl('copy'), 'Report');
  renderTabs();
  renderWarn();
  renderOpts();

  const configCard = h('div', { class: 'card wc-config' },
    h('div', { class: 'card-head wc-head' },
      tabsEl,
      h('div', { class: 'spacer' }),
      h('label', { class: 'wc-target' }, 'Target', hostIn),
      runBtn),
    optsEl,
    warnEl,
    h('div', { class: 'wc-req' }, reqEd.el));

  cacheBanner = h('div', { class: 'wc-cache', hidden: true });
  verdictEl = h('div', { class: 'wc-verdicts' });
  renderVerdicts(null);

  table = new VTable({
    columns: [
      { key: 'stage', label: 'Stage', width: 82, html: (r) => `<span class="wc-chip ${r.stage === 'confirm' ? 'test' : r.stage === 'probe' ? 'ctl' : 'base'}">${r.stage === 'baseline' ? 'base' : esc(r.stage)}</span>` },
      { key: 'label', label: 'Candidate / path', width: 230, cls: 'mono', title: (r) => r.label },
      { key: 'status', label: 'Status', width: 68, html: (r) => (r.status != null ? `<span class="${statusClass(r.status)}">${r.status}</span>` : '<span class="faint">—</span>'), sortGet: (r) => r.status || 0 },
      { key: 'cache', label: 'Cache', width: 110, html: (r) => cacheCell(r.cache) },
      { key: 'ms', label: 'Time', width: 70, get: (r) => (r.ms ? r.ms + ' ms' : ''), sortGet: (r) => r.ms || 0 },
      { key: 'note', label: 'Outcome', width: 260, fill: true, get: (r) => r.note || '', title: (r) => r.note || '' },
    ],
    sort: { key: 'id', dir: 1 },
    storeKey: 'cache',
    empty: () => (running ? es.busy() : es.idle('Not started yet', 'Load a cacheable request above, then press ' + META[mode].run + '.', 'layers')),
    onSelect: showRow,
    onContext: rowMenu,
    rowClass: (r) => (r.persisted ? 'wc-row-hot' : r.reflected ? 'wc-row-warm' : ''),
  });

  const resultsCard = h('div', { class: 'card wc-results' },
    h('div', { class: 'card-head results-head' }, h('span', { class: 'card-title' }, 'Probes'), statusEl, reportBtn),
    table.el);
  evidenceEl = h('div', { class: 'card wc-evidence' });
  table.link(() => { if (table.selectedId == null) showRow(null); });
  showRow(null);

  const bottom = split([resultsCard, evidenceEl], { dir: 'h', key: 'wc-h', initial: 0.62, min: 300 });
  root.append(h('div', { class: 'wc-page' }, configCard, cacheBanner, verdictEl, bottom));

  setRunning(false);
  listen('cachepoison:row', onRow);
  listen('cachepoison:done', onDone);
  listen('cachedecept:row', onRow);
  listen('cachedecept:done', onDone);
  on('send:cache', ({ target: t, text, mode: m }) => {
    target = t;
    hostIn.value = hostUrl(t);
    if (m && m !== mode) setMode(m);
    reqEd.value = text;
    emit('navigate', 'cache');
    // loaded, not run — the user starts it explicitly
  });
}

function cacheCell(c) {
  if (!c) return '<span class="faint">—</span>';
  const cls = /hit/i.test(c) ? 'ok' : /cacheable/i.test(c) ? 'warn' : /no-store|private/i.test(c) ? 'bad' : 'dim';
  return `<span class="wc-cachetag ${cls}">${esc(c)}</span>`;
}

export function show() {
  if (table) table.schedule?.();
}
