// Dashboard: the engagement at a glance. Everything here is computed from data Belchy already
// has (History summaries, issues, parameter inventory, JS recon, OOB, checklist, tasks), and
// most rows are links into the page that owns the data (History opens pre-filtered).
//
// Layout: metric tiles · status strip + quick actions · running tasks · activity timeline ·
// findings / traffic / coverage · interesting endpoints / parameters · hosts · recon / OOB / outliers.
//
// History aggregates are cached per data version (bumped on history events), so the 1 s timer
// only redraws cheap parts (task progress, tiles).
import { h, throttle, fmtBytes, toast } from '../util.js';
import { iconEl, icon } from '../icons.js';
import { invoke, listen } from '../api.js';
import { on, emit, state } from '../store.js';
import { saveSettings } from '../actions.js';
import { inScope } from '../scopematch.js';
import { pget } from '../pstore.js';
import { CATEGORIES as CL_CATS } from '../checklist-data.js';
import { isRunning } from '../extensions.js';

const SEVS = ['critical', 'high', 'medium', 'low', 'info'];
const SEV_LABEL = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Info' };
const SEV_RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
const RANGES = [['15m', 15 * 60e3, 30], ['1h', 60 * 60e3, 60], ['6h', 6 * 60 * 60e3, 72], ['24h', 24 * 60 * 60e3, 96], ['All', 0, 90]];

// heuristics for "Interesting endpoints": [id, label, hint, test(row)]
const SEG = (words) => new RegExp(`(^|/)(${words})(/|$|[._-])`, 'i');
const INTERESTING = [
  ['auth', 'Authentication', 'Login, registration, tokens, password reset, MFA: brute force, enumeration, logic flaws', ((re) => (r) => re.test(r.path))(SEG('login|logout|signin|sign-in|signup|sign-up|register|auth|oauth2?|sso|saml|token|tokens|session|sessions|password|passwd|reset|forgot|mfa|2fa|otp|verify|account'))],
  ['admin', 'Admin & internal', 'Privileged or debug surfaces: access control, info disclosure', ((re) => (r) => re.test(r.path))(SEG('admin|administrator|manage|management|internal|debug|actuator|console|staff|backoffice|_debug|phpmyadmin|server-status|metrics|health|env|config'))],
  ['api', 'API docs & schemas', 'Swagger / OpenAPI / GraphQL / WSDL: full endpoint lists and hidden operations', ((re) => (r) => re.test(r.path))(/swagger|openapi|api-docs|graphi?ql|\.wsdl$|wsdl|\/\.well-known\//i)],
  ['files', 'Files & uploads', 'Upload, download, export, import: path traversal, unrestricted upload, IDOR on files', ((re) => (r) => re.test(r.path) || /(^|&)(file|filename|path|doc|document|attachment|download)=/i.test(r.query))(SEG('upload|uploads|download|downloads|file|files|attachment|attachments|export|import|document|documents|media|avatar|images?|pdf|report|reports'))],
  ['redirect', 'URLs in parameters', 'Parameters carrying URLs or paths: open redirect, SSRF', (r) => /(^|&)(url|uri|redirect|redirect_uri|redirect_url|return|returnurl|return_to|next|continue|dest|destination|goto|callback|target|link|feed|host|domain|site)=/i.test(r.query)],
  ['write', 'State-changing methods', 'PUT / PATCH / DELETE: authorization and CSRF on every one', (r) => /^(PUT|PATCH|DELETE)$/.test(r.method)],
  ['errors', 'Server errors (5xx)', 'Unhandled exceptions often mean unsanitised input reached something', (r) => r.status >= 500],
];

const tasks = new Map();
let issues = [];
let oob = null;
let oobHits = [];
let laQueued = 0;
let params = null; // Inventory
let recon = null; // { endpoints, secrets }
let live = null; // assistant live status
let exts = [];
let range = localStorage.getItem('belchy.dash.range') || '1h';
let ver = 0;
let agg = null;
let aggVer = -1;
let visible = false;
let timer = null;
let slowTimer = null;
const els = {};

// ============================================================================ helpers

function fmtDur(ms) {
  const s = Math.max(0, Math.round(ms / 1000));
  const m = Math.floor(s / 60);
  const hr = Math.floor(m / 60);
  if (hr) return `${hr}h ${String(m % 60).padStart(2, '0')}m`;
  return m ? `${m}m ${String(s % 60).padStart(2, '0')}s` : `${s}s`;
}
function ago(t) {
  if (!t) return '';
  const s = Math.max(0, Math.round((Date.now() - t) / 1000));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}
const normPath = (p) => (p || '/')
  .replace(/\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?=\/|$)/gi, '/{uuid}')
  .replace(/\/\d+(?=\/|$)/g, '/{id}')
  .replace(/\/[0-9a-f]{24,}(?=\/|$)/gi, '/{hex}');
const goHistory = (q, select = null, status = null) => { emit('navigate', 'history'); emit('history:filter', { q, select, status }); };
const goIssues = () => { emit('navigate', 'checks'); emit('show-issues'); };
const card = (cls, title, right, ...body) => h('div', { class: 'card dash-card ' + cls },
  h('div', { class: 'dash-card-head' }, h('span', { class: 'card-title' }, title), h('div', { class: 'spacer' }), right), ...body);
const meta = (text) => h('span', { class: 'db-meta' }, text);
const empty = (text) => h('div', { class: 'dash-mini-empty' }, text);
const link = (text, onClick, title = '') => h('button', { class: 'db-link', title, onclick: onClick }, text);

// ============================================================================ aggregation

function aggregate() {
  if (agg && aggVer === ver) return agg;
  const rows = state.rows || [];
  const scope = (state.settings && state.settings.scope) || [];
  const hosts = new Map();
  const endpoints = new Set();
  const scopedEndpoints = new Set();
  const status = { 2: 0, 3: 0, 4: 0, 5: 0, err: 0 };
  const methods = new Map();
  const mimes = new Map();
  const interesting = new Map(INTERESTING.map(([id]) => [id, new Map()]));
  const slow = [];
  const large = [];
  let bytes = 0;
  let inScopeReq = 0;
  let first = 0;
  let last = 0;
  const scopeCache = new Map();
  const isIn = (host) => { if (!scopeCache.has(host)) scopeCache.set(host, scope.length ? inScope(scope, host) : false); return scopeCache.get(host); };
  const keepTop = (arr, item, key, n = 6) => {
    if (arr.length < n || item[key] > arr[arr.length - 1][key]) {
      const i = arr.findIndex((x) => x.ep === item.ep);
      if (i >= 0) { if (arr[i][key] >= item[key]) return; arr.splice(i, 1); }
      arr.push(item);
      arr.sort((a, b) => b[key] - a[key]);
      if (arr.length > n) arr.length = n;
    }
  };
  for (const r of rows) {
    const host = r.host || '?';
    const ep = `${r.method} ${host}${normPath(r.path)}`;
    const scoped = isIn(host);
    let hs = hosts.get(host);
    if (!hs) { hs = { host, n: 0, eps: new Set(), scoped, tls: false, s4: 0, s5: 0, err: 0, dur: 0, durN: 0, bytes: 0, last: 0, ports: new Set() }; hosts.set(host, hs); }
    hs.n++;
    hs.eps.add(ep);
    hs.tls = hs.tls || r.tls;
    hs.ports.add(r.port);
    if (r.time_ms > hs.last) hs.last = r.time_ms;
    if (!first || r.time_ms < first) first = r.time_ms;
    if (r.time_ms > last) last = r.time_ms;
    endpoints.add(ep);
    if (scoped) { inScopeReq++; scopedEndpoints.add(ep); }
    const b = r.status ? Math.floor(r.status / 100) : 0;
    if (status[b] != null) status[b]++; else status.err++;
    if (b === 4) hs.s4++;
    if (b === 5) hs.s5++;
    if (r.error) hs.err++;
    methods.set(r.method, (methods.get(r.method) || 0) + 1);
    if (r.mime) mimes.set(r.mime, (mimes.get(r.mime) || 0) + 1);
    if (r.length) { bytes += r.length; hs.bytes += r.length; }
    if (r.duration_ms != null) {
      hs.dur += r.duration_ms; hs.durN++;
      keepTop(slow, { ep, row: r, ms: r.duration_ms }, 'ms');
    }
    if (r.length) keepTop(large, { ep, row: r, len: r.length }, 'len');
    for (const [id, , , test] of INTERESTING) {
      if (!test(r)) continue;
      const m = interesting.get(id);
      const e = m.get(ep);
      if (e) { e.n++; e.row = r; } else m.set(ep, { ep, row: r, n: 1 });
    }
  }
  agg = {
    requests: rows.length, hosts, endpoints: endpoints.size, scopedEndpoints: scopedEndpoints.size, inScopeReq, status, methods, mimes,
    interesting, slow, large, bytes, first, last, scopeSet: scope.length > 0,
  };
  aggVer = ver;
  return agg;
}

// ============================================================================ tasks

async function stopAll() {
  try { await invoke('checks_scan_stop_all'); } catch { /* ignore */ }
  if (state.settings && state.settings.live_audit) { try { await saveSettings({ live_audit: false }); } catch { /* ignore */ } }
  for (const t of tasks.values()) {
    if (!t.finished && !t.stopped) {
      if (t.kind === 'intruder') invoke('intruder_stop', { id: t.id }).catch(() => {});
      if (t.kind === 'nuclei') invoke('nuclei_stop').catch(() => {});
      t.stopped = true;
      t.endedAt = t.endedAt || Date.now();
    }
  }
  renderAll();
}

function upsertScan(p) {
  let t = tasks.get('scan:' + p.id);
  if (!t) { t = { key: 'scan:' + p.id, kind: 'scan', id: p.id, name: 'Active scan', startedAt: Date.now() }; tasks.set(t.key, t); }
  Object.assign(t, { done: p.done, total: p.total, issues: p.issues, label: p.label, finished: p.finished });
  if (p.finished && !t.endedAt) t.endedAt = Date.now();
  scheduleLight();
}

function upsertNuclei(p) {
  let t = tasks.get('nuc:' + p.id);
  if (!t) { t = { key: 'nuc:' + p.id, kind: 'nuclei', id: p.id, name: 'Nuclei scan', startedAt: Date.now() - (p.elapsed_ms || 0) }; tasks.set(t.key, t); }
  Object.assign(t, { done: p.done, total: p.total, issues: p.matched, label: p.label, finished: p.finished && !p.stopped, stopped: !!p.stopped, requests: p.requests,
    sub: `${p.templates.toLocaleString()} templates × ${p.targets.toLocaleString()} target${p.targets === 1 ? '' : 's'}` });
  if (p.finished && !t.endedAt) t.endedAt = Date.now();
  scheduleLight();
}

async function upsertAttack(p) {
  let t = tasks.get('atk:' + p.id);
  if (!t) {
    t = { key: 'atk:' + p.id, kind: 'intruder', id: p.id, name: 'Attack', startedAt: Date.now(), done: 0, total: p.total };
    tasks.set(t.key, t);
    try { const info = await invoke('intruder_info', { id: p.id }); if (info) { t.name = info.name || 'Attack'; t.target = info.target; } } catch { /* ignore */ }
  }
  t.done = Math.max(t.done || 0, p.done);
  t.total = p.total;
  t.finished = p.finished;
  if (p.finished && !t.endedAt) t.endedAt = Date.now();
  scheduleLight();
}

async function stopTask(t) {
  t.stopping = true;
  scheduleLight();
  try { await invoke(t.kind === 'scan' ? 'checks_scan_stop' : t.kind === 'nuclei' ? 'nuclei_stop' : 'intruder_stop', { id: t.id }); t.stopped = true; } catch { /* ignore */ }
}

function openTask(t) {
  if (t.kind === 'scan') goIssues(); else if (t.kind === 'nuclei') emit('navigate', 'nuclei'); else invoke('open_attack_window', { id: t.id }).catch(() => {});
}

function taskCard(t) {
  const running = !t.finished && !t.stopped;
  // a finished task is complete, whatever its up-front estimate said (scans estimate their total)
  const pct = t.finished && !t.stopped ? 100 : t.total ? Math.min(100, Math.round((t.done / t.total) * 100)) : running ? 0 : 100;
  const cls = t.stopped ? 'stopped' : t.finished ? 'done' : 'running';
  const elapsed = (t.endedAt || Date.now()) - t.startedAt;
  const rate = elapsed > 1500 && t.done ? t.done / (elapsed / 1000) : 0;
  const eta = running && rate && t.total ? (t.total - t.done) / rate : 0;
  return h('div', { class: 'dash-task ' + cls },
    h('div', { class: 'dash-task-head' },
      h('span', { class: 'dash-task-icon', html: icon(t.kind === 'scan' ? 'shieldcheck' : t.kind === 'nuclei' ? 'nuclei' : 'intruder') }),
      h('div', { class: 'dash-task-id' },
        h('div', { class: 'dash-task-name' }, t.name),
        h('div', { class: 'dash-task-sub' }, `${t.kind === 'scan' ? 'Active scan' : t.kind === 'nuclei' ? t.sub || 'Nuclei' : 'Intruder'}${t.target ? ' · ' + t.target.host : ''}${running && t.label ? ' · ' + t.label : ''}`)),
      h('span', { class: 'dash-chip ' + cls }, t.stopped ? 'Stopped' : t.finished ? 'Finished' : 'Running'),
      h('span', { class: 'dash-task-time' }, fmtDur(elapsed))),
    h('div', { class: 'dash-bar' + (running ? ' live' : '') }, h('div', { class: 'dash-bar-fill', style: { width: pct + '%' } })),
    h('div', { class: 'dash-task-foot' },
      h('span', { class: 'dash-task-metric' }, running || t.kind !== 'scan' ? `${(t.done || 0).toLocaleString()} / ${(t.total || 0).toLocaleString()} ${t.kind === 'nuclei' ? 'template runs' : 'requests'} · ${pct}%` : `${(t.done || 0).toLocaleString()} requests`),
      rate ? h('span', { class: 'dash-task-metric' }, t.kind === 'nuclei' ? `${(t.requests || 0).toLocaleString()} requests` : `${rate.toFixed(rate < 10 ? 1 : 0)} req/s`) : null,
      eta ? h('span', { class: 'dash-task-metric' }, `~${fmtDur(eta * 1000)} left`) : null,
      t.kind === 'scan' || t.kind === 'nuclei' ? h('span', { class: 'dash-task-metric accent' }, `${(t.issues || 0).toLocaleString()} ${t.kind === 'nuclei' ? 'match' + (t.issues === 1 ? '' : 'es') : 'issue' + (t.issues === 1 ? '' : 's')}`) : null,
      h('div', { class: 'spacer' }),
      running
        ? h('button', { class: 'btn ghost sm danger', disabled: !!t.stopping, onclick: () => stopTask(t) }, iconEl('stop'), t.stopping ? 'Stopping…' : 'Stop')
        : h('button', { class: 'btn ghost sm', onclick: () => { tasks.delete(t.key); renderTasks(); renderTiles(); } }, iconEl('x'), 'Dismiss'),
      h('button', { class: 'btn sm', onclick: () => openTask(t) }, iconEl(t.kind === 'scan' ? 'shieldcheck' : t.kind === 'nuclei' ? 'nuclei' : 'external'), 'Open')));
}

function renderTasks() {
  const all = [...tasks.values()].sort((a, b) => (Number(b.finished || b.stopped ? 0 : 1) - Number(a.finished || a.stopped ? 0 : 1)) || b.startedAt - a.startedAt);
  const anyRunning = all.some((t) => !t.finished && !t.stopped) || (state.settings && state.settings.live_audit);
  els.tasksWrap.hidden = !all.length && !anyRunning;
  els.clearBtn.style.visibility = all.some((t) => t.finished || t.stopped) ? 'visible' : 'hidden';
  els.stopAllBtn.style.display = anyRunning ? '' : 'none';
  els.tasks.textContent = '';
  if (!all.length) appendAll(els.tasks, empty('Live audit is on: in-scope traffic is scanned as it arrives.'));
  for (const t of all) appendAll(els.tasks, taskCard(t));
}

// ============================================================================ tiles + strip

function tile(label, value, sub, { cls = '', dot = null, onClick = null, title = '' } = {}) {
  const long = String(value).length > 9; // e.g. the proxy address: smaller type so it fits the tile
  const el = h('div', { class: 'dash-tile ' + cls + (onClick ? ' clickable' : ''), title: title || (long ? String(value) : '') },
    // the text sits in its own span: an ellipsis never applies to a flex container's bare text
    h('div', { class: 'dash-tile-value' + (long ? ' long' : '') }, dot ? h('span', { class: 'dash-dot ' + dot }) : null, h('span', { class: 'dash-tile-text' }, value)),
    h('div', { class: 'dash-tile-label' }, label),
    sub ? h('div', { class: 'db-tile-sub' }, sub) : null);
  if (onClick) el.addEventListener('click', onClick);
  return el;
}

function renderTiles() {
  const a = aggregate();
  const st = state.status || {};
  const now = Date.now();
  let recent = 0;
  const rows = state.rows || [];
  for (let i = rows.length - 1; i >= 0 && now - rows[i].time_ms < 5 * 60e3; i--) recent++;
  const running = [...tasks.values()].filter((t) => !t.finished && !t.stopped).length;
  const finished = tasks.size - running;
  const scopedHosts = [...a.hosts.values()].filter((x) => x.scoped).length;
  const highs = issues.filter((i) => SEV_RANK[i.severity] >= 3).length;
  const pl = params ? params.params : [];
  const flagged = pl.filter((p) => p.flags && p.flags.length).length;
  els.tiles.textContent = '';
  appendAll(els.tiles, 
    tile('Proxy', st.listening ? st.addr || 'listening' : 'stopped', a.first ? `session ${fmtDur((a.last || now) - a.first)}` : 'no traffic yet', { cls: 'proxy', dot: st.listening ? 'on' : 'off' }),
    tile('Requests', a.requests.toLocaleString(), recent ? `+${recent.toLocaleString()} in the last 5 min` : 'idle', { onClick: () => emit('navigate', 'history') }),
    tile('Hosts', String(a.hosts.size), a.scopeSet ? `${scopedHosts} in scope` : 'no scope set', { onClick: () => emit('navigate', 'sitemap') }),
    tile('Endpoints', a.endpoints.toLocaleString(), a.scopeSet ? `${a.scopedEndpoints.toLocaleString()} in scope` : 'ids normalised', { onClick: () => emit('navigate', 'sitemap'), title: 'Unique method + host + path, with numeric ids and UUIDs collapsed' }),
    tile('Parameters', params ? pl.length.toLocaleString() : '…', params ? `${flagged} interesting` : '', { onClick: () => emit('navigate', 'params') }),
    tile('Issues', String(issues.length), issues.length ? `${highs} high or critical` : 'none yet', { cls: highs ? 'warn' : '', onClick: goIssues }),
    tile('OOB hits', String(oobHits.length), oob && oob.listening ? 'listener up' : 'listener off', { cls: oobHits.length ? 'accent' : '', dot: oob && oob.listening ? 'on' : 'off', onClick: () => emit('navigate', 'settings') }),
    tile('Tasks', String(running), finished ? `${finished} finished` : running ? 'running' : 'idle', { cls: running ? 'accent' : '' }));
}

function pill(label, value, cls = '', dot = null, onClick = null, title = '') {
  const el = h('div', { class: 'dash-pill ' + cls + (onClick ? ' clickable' : ''), title }, dot ? h('span', { class: 'dash-dot ' + dot }) : null, h('b', {}, label), value);
  if (onClick) el.addEventListener('click', onClick);
  return el;
}

function renderStrip() {
  const scope = (state.settings && state.settings.scope) || [];
  const la = !!(state.settings && state.settings.live_audit);
  const runningExt = exts.filter((e) => isRunning(e.id)).length;
  els.strip.textContent = '';
  appendAll(els.strip, 
    pill('Intercept ', state.intercept ? 'On' : 'Off', '', state.intercept ? 'warn' : 'off', () => emit('navigate', 'intercept')),
    pill('Scope ', scope.length ? `${scope.length} rule${scope.length === 1 ? '' : 's'}` : 'All hosts', 'muted', null, () => emit('navigate', 'scope')),
    pill('Live audit ', la ? (laQueued ? `On · ${laQueued} queued` : 'On') : 'Off', '', la ? 'on' : 'off', async () => {
      await saveSettings({ live_audit: !la });
      if (la) { try { await invoke('checks_scan_stop_all'); } catch { /* ignore */ } }
      renderStrip();
      renderTasks();
    }, 'Toggle live audit (auto-scan in-scope traffic)'),
    pill('OOB ', oob ? (oob.listening ? 'Listening' : oob.enabled ? 'Starting' : 'Off') : 'Off', '', oob && oob.listening ? 'on' : 'off', () => emit('navigate', 'settings')),
    pill('AI notes ', live ? (live.enabled ? `On · ${live.annotated} noted${live.queued ? ` · ${live.queued} queued` : ''}` : 'Off') : 'Off', '', live && live.enabled ? 'on' : 'off', () => emit('navigate', 'assistant')),
    pill('Extensions ', exts.length ? `${runningExt} running` : 'none', 'muted', null, () => emit('navigate', 'extensions')));
}

// ============================================================================ timeline

function renderTimeline() {
  const [, span, nb] = RANGES.find((r) => r[0] === range) || RANGES[1];
  const rows = state.rows || [];
  const now = Date.now();
  const a = aggregate();
  const start = span ? now - span : (a.first || now - 60e3);
  const width = Math.max(60e3, now - start);
  const bucket = width / nb;
  const bins = Array.from({ length: nb }, () => ({ 2: 0, 3: 0, 4: 0, 5: 0, e: 0, n: 0, iss: 0, sev: -1 }));
  for (let i = rows.length - 1; i >= 0; i--) {
    const r = rows[i];
    if (r.time_ms < start) { if (span) break; else continue; }
    const k = Math.min(nb - 1, Math.floor((r.time_ms - start) / bucket));
    const b = bins[k];
    const s = r.status ? Math.floor(r.status / 100) : 0;
    if (b[s] != null) b[s]++; else b.e++;
    b.n++;
  }
  for (const i of issues) {
    if (!i.time || i.time < start) continue;
    const b = bins[Math.min(nb - 1, Math.floor((i.time - start) / bucket))];
    b.iss++;
    b.sev = Math.max(b.sev, SEV_RANK[i.severity] ?? 0);
  }
  const total = bins.reduce((n, b) => n + b.n, 0);
  const peak = Math.max(1, ...bins.map((b) => b.n));
  const errs = bins.reduce((n, b) => n + b[4] + b[5] + b.e, 0);
  const perMin = (n) => n / (bucket / 60e3);
  const W = 1000;
  const H = 110;
  const top = 14;
  const bw = W / nb;
  const svgNS = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(svgNS, 'svg');
  svg.setAttribute('viewBox', `0 0 ${W} ${H}`);
  svg.setAttribute('preserveAspectRatio', 'none');
  svg.setAttribute('class', 'db-tl-svg');
  const el = (tag, attrs) => { const e = document.createElementNS(svgNS, tag); for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v); return e; };
  for (const f of [0.25, 0.5, 0.75]) svg.append(el('line', { x1: 0, x2: W, y1: top + (H - top) * f, y2: top + (H - top) * f, class: 'db-tl-grid' }));
  const fmtT = (t) => new Date(t).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', ...(bucket < 60e3 ? { second: '2-digit' } : {}) });
  bins.forEach((b, i) => {
    const g = el('g', {});
    const x = i * bw + bw * 0.12;
    const w = bw * 0.76;
    let y = H;
    for (const [k, cls] of [[2, 'db-tl-2'], [3, 'db-tl-3'], [4, 'db-tl-4'], [5, 'db-tl-5'], ['e', 'db-tl-e']]) {
      if (!b[k]) continue;
      const hh = Math.max(1.5, (b[k] / peak) * (H - top));
      y -= hh;
      g.append(el('rect', { x, y, width: w, height: hh, class: cls }));
    }
    if (b.iss) g.append(el('rect', { x, y: 2, width: w, height: 6, rx: 1.5, class: 'db-tl-iss db-tl-sev' + b.sev }));
    g.append(el('rect', { x: i * bw, y: 0, width: bw, height: H, class: 'db-tl-hit' }));
    const tt = el('title', {});
    tt.textContent = `${fmtT(start + i * bucket)} – ${fmtT(start + (i + 1) * bucket)}\n${b.n} request${b.n === 1 ? '' : 's'}${b.n ? `  (2xx ${b[2]} · 3xx ${b[3]} · 4xx ${b[4]} · 5xx ${b[5]}${b.e ? ' · no response ' + b.e : ''})` : ''}${b.iss ? `\n${b.iss} issue${b.iss === 1 ? '' : 's'} found` : ''}`;
    g.append(tt);
    svg.append(g);
  });
  const seg = h('div', { class: 'seg db-range' }, RANGES.map(([id]) => h('button', {
    class: id === range ? 'on' : '',
    onclick: () => { range = id; try { localStorage.setItem('belchy.dash.range', id); } catch { /* ignore */ } renderTimeline(); },
  }, id)));
  const legend = h('div', { class: 'db-legend' },
    [['db-tl-2', '2xx'], ['db-tl-3', '3xx'], ['db-tl-4', '4xx'], ['db-tl-5', '5xx'], ['db-tl-e', 'no response'], ['db-tl-iss db-tl-sev3', 'issues']].map(([c, l]) => h('span', {}, h('i', { class: c }), l)));
  els.timeline.textContent = '';
  appendAll(els.timeline, 
    h('div', { class: 'dash-card-head' }, h('span', { class: 'card-title' }, 'Activity'),
      h('div', { class: 'db-tl-stats' },
        meta(`${total.toLocaleString()} requests`),
        meta(`peak ${perMin(peak).toFixed(perMin(peak) < 10 ? 1 : 0)}/min`),
        meta(`now ${perMin(bins[nb - 1].n).toFixed(1)}/min`),
        total ? meta(`${Math.round((errs / total) * 100)}% errors`) : null),
      h('div', { class: 'spacer' }), legend, seg),
    total || issues.length ? svg : h('div', { class: 'db-tl-empty' }, span ? `No traffic in the last ${range}.` : 'No traffic yet.'),
    h('div', { class: 'db-tl-axis' }, h('span', {}, fmtT(start)), h('span', {}, fmtT(start + width / 2)), h('span', {}, 'now')));
}

/** Node.append() would print null / false children as text ("null"): skip them. */
function appendAll(el, ...kids) {
  el.append(...kids.flat().filter((k) => k != null && k !== false));
}

// ============================================================================ findings / traffic / coverage

function renderFindings() {
  const c = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const i of issues) if (c[i.severity] != null) c[i.severity]++;
  const bar = h('div', { class: 'dash-sevbar' + (issues.length ? '' : ' empty') }, SEVS.map((s) => c[s] ? h('div', { class: 'seg sev-fill-' + s, style: { flex: c[s] }, title: `${SEV_LABEL[s]}: ${c[s]}` }) : null));
  const chips = h('div', { class: 'dash-sev-chips' }, SEVS.map((s) => h('button', { class: 'dash-sevchip', onclick: goIssues },
    h('span', { class: 'dash-sevdot sev-fill-' + s }), SEV_LABEL[s], h('b', {}, String(c[s])))));
  // grouped by issue type
  const types = new Map();
  for (const i of issues) {
    const t = types.get(i.name) || { name: i.name, n: 0, sev: i.severity, hosts: new Set() };
    t.n++;
    t.hosts.add(i.host);
    if (SEV_RANK[i.severity] > SEV_RANK[t.sev]) t.sev = i.severity;
    types.set(i.name, t);
  }
  const topTypes = [...types.values()].sort((a, b) => SEV_RANK[b.sev] - SEV_RANK[a.sev] || b.n - a.n).slice(0, 6);
  const sources = new Map();
  for (const i of issues) sources.set(i.source, (sources.get(i.source) || 0) + 1);
  const recent = [...issues].sort((a, b) => (b.time || 0) - (a.time || 0)).slice(0, 4);
  els.findings.textContent = '';
  appendAll(els.findings, 
    h('div', { class: 'dash-card-head' }, h('span', { class: 'card-title' }, 'Findings'), h('div', { class: 'spacer' }), meta(`${issues.length} total · ${types.size} types`)),
    bar, chips,
    h('div', { class: 'dash-sub-title' }, 'Top issue types'),
    topTypes.length ? h('div', { class: 'db-rows' }, topTypes.map((t) => h('div', { class: 'db-row clickable', onclick: goIssues },
      h('span', { class: 'dash-sevdot sev-fill-' + t.sev }), h('span', { class: 'db-row-main' }, t.name),
      h('span', { class: 'db-row-dim' }, `${t.hosts.size} host${t.hosts.size === 1 ? '' : 's'}`), h('span', { class: 'db-count' }, `×${t.n}`))))
      : empty('No issues yet: run checks or browse with passive checks on.'),
    sources.size ? h('div', { class: 'db-chiprow' }, h('span', { class: 'db-chiprow-l' }, 'Found by'),
      [...sources.entries()].sort((a, b) => b[1] - a[1]).map(([s, n]) => h('span', { class: 'db-chip' }, s, h('b', {}, String(n))))) : null,
    recent.length ? h('div', { class: 'dash-sub-title' }, 'Latest') : null,
    recent.length ? h('div', { class: 'dash-recent' }, recent.map((i) => h('div', { class: 'dash-recent-row', onclick: goIssues },
      h('span', { class: 'dash-sevdot sev-fill-' + i.severity, title: SEV_LABEL[i.severity] }),
      h('div', { class: 'dash-recent-text' }, h('div', { class: 'dash-recent-name' }, i.name), h('div', { class: 'dash-recent-url mono' }, i.url || i.host || '')),
      h('span', { class: 'db-row-dim' }, ago(i.time))))) : null);
}

function statBar(label, count, max, cls, onClick = null, right = null) {
  const row = h('div', { class: 'dash-statrow' + (onClick ? ' clickable' : '') },
    h('span', { class: 'dash-statlabel ' + cls }, label),
    h('div', { class: 'dash-statbar' }, h('div', { class: 'dash-statfill ' + cls, style: { width: (max ? (count / max) * 100 : 0) + '%' } })),
    h('span', { class: 'dash-statnum' }, right != null ? right : count.toLocaleString()));
  if (onClick) row.addEventListener('click', onClick);
  return row;
}

function renderTraffic() {
  const a = aggregate();
  const sx = a.status;
  const maxStatus = Math.max(1, sx[2], sx[3], sx[4], sx[5], sx.err);
  const methods = [...a.methods.entries()].sort((x, y) => y[1] - x[1]);
  const mimes = [...a.mimes.entries()].sort((x, y) => y[1] - x[1]).slice(0, 5);
  const maxMime = Math.max(1, ...mimes.map((m) => m[1]));
  els.traffic.textContent = '';
  appendAll(els.traffic, 
    h('div', { class: 'dash-card-head' }, h('span', { class: 'card-title' }, 'Traffic'), h('div', { class: 'spacer' }), meta(`${a.requests.toLocaleString()} requests · ${fmtBytes(a.bytes)}`)),
    h('div', { class: 'dash-sub-title' }, 'Status codes'),
    h('div', { class: 'dash-stats' },
      statBar('2xx', sx[2], maxStatus, 'st-2', () => goHistory('', null, [2])),
      statBar('3xx', sx[3], maxStatus, 'st-3', () => goHistory('', null, [3])),
      statBar('4xx', sx[4], maxStatus, 'st-4', () => goHistory('', null, [4])),
      statBar('5xx', sx[5], maxStatus, 'st-5', () => goHistory('', null, [5])),
      sx.err ? statBar('no response', sx.err, maxStatus, 'st-err') : null),
    h('div', { class: 'dash-sub-title' }, 'Methods'),
    methods.length ? h('div', { class: 'db-chiprow' }, methods.map(([m, n]) => h('button', { class: 'db-chip clickable' + (/^(PUT|PATCH|DELETE)$/.test(m) ? ' warn' : ''), onclick: () => goHistory(m + ' ') }, m, h('b', {}, n.toLocaleString()))))
      : empty('No traffic yet: point a browser at the proxy, or use Repeater.'),
    h('div', { class: 'dash-sub-title' }, 'Content types'),
    mimes.length ? h('div', { class: 'dash-stats' }, mimes.map(([m, n]) => statBar(m, n, maxMime, 'host', () => goHistory(m)))) : empty('—'),
    a.scopeSet ? h('div', { class: 'db-chiprow' }, h('span', { class: 'db-chiprow-l' }, 'In scope'),
      h('span', { class: 'db-chip' }, `${a.inScopeReq.toLocaleString()} requests`, h('b', {}, a.requests ? `${Math.round((a.inScopeReq / a.requests) * 100)}%` : '0%'))) : null);
}

function renderCoverage() {
  const data = pget('checklist', { items: {} }) || { items: {} };
  const st = (id) => (data.items && data.items[id] && data.items[id].s) || 'u';
  const tot = { total: 0, p: 0, f: 0, n: 0, w: 0 };
  const cats = CL_CATS.map((c) => {
    const x = { id: c.id, name: c.name, total: c.items.length, done: 0, f: 0 };
    for (const it of c.items) {
      const s = st(it[0]);
      tot.total++;
      if (s !== 'u') tot[s] = (tot[s] || 0) + 1;
      if (s === 'p' || s === 'f' || s === 'n') x.done++;
      if (s === 'f') x.f++;
    }
    return x;
  });
  const done = tot.p + tot.f + tot.n;
  const pct = tot.total ? Math.round((done / tot.total) * 100) : 0;
  const pl = params ? params.params : [];
  const reflected = pl.filter((p) => p.reflected).length;
  els.coverage.textContent = '';
  appendAll(els.coverage, 
    h('div', { class: 'dash-card-head' }, h('span', { class: 'card-title' }, 'Testing coverage'), h('div', { class: 'spacer' }), link('Open checklist', () => emit('navigate', 'checklist'))),
    h('div', { class: 'db-cov-top' },
      h('div', { class: 'db-cov-pct' }, `${pct}%`, h('span', {}, `${done} / ${tot.total} checklist items`)),
      h('div', { class: 'db-cov-split' },
        h('span', { class: 'db-chip ok' }, 'Pass', h('b', {}, String(tot.p))),
        h('span', { class: 'db-chip bad' }, 'Vulnerable', h('b', {}, String(tot.f))),
        h('span', { class: 'db-chip' }, 'In progress', h('b', {}, String(tot.w))),
        h('span', { class: 'db-chip' }, 'N/A', h('b', {}, String(tot.n))))),
    h('div', { class: 'dash-bar db-cov-bar' }, h('div', { class: 'db-cov-fill p', style: { width: (tot.total ? (tot.p / tot.total) * 100 : 0) + '%' } }), h('div', { class: 'db-cov-fill f', style: { width: (tot.total ? (tot.f / tot.total) * 100 : 0) + '%' } }), h('div', { class: 'db-cov-fill n', style: { width: (tot.total ? (tot.n / tot.total) * 100 : 0) + '%' } })),
    h('div', { class: 'db-cov-grid' }, cats.map((c) => h('div', { class: 'db-cov-cat', title: `${c.name}: ${c.done} of ${c.total} done${c.f ? `, ${c.f} vulnerable` : ''}`, onclick: () => emit('navigate', 'checklist') },
      h('span', { class: 'db-cov-name' }, c.name),
      h('div', { class: 'db-cov-mini' }, h('div', { style: { width: (c.done / c.total) * 100 + '%' }, class: c.f ? 'f' : '' })),
      h('span', { class: 'db-cov-num' }, `${c.done}/${c.total}`)))),
    h('div', { class: 'db-chiprow' }, h('span', { class: 'db-chiprow-l' }, 'Inputs'),
      h('span', { class: 'db-chip' }, 'Parameters', h('b', {}, params ? String(pl.length) : '…')),
      h('span', { class: 'db-chip' }, 'Reflected', h('b', {}, params ? String(reflected) : '…')),
      h('span', { class: 'db-chip' }, 'JS endpoints', h('b', {}, recon ? String(recon.endpoints.length) : '…'))));
}

// ============================================================================ attack surface

function renderInteresting() {
  const a = aggregate();
  const groups = INTERESTING.map(([id, label, hint]) => ({ id, label, hint, list: [...a.interesting.get(id).values()].sort((x, y) => y.n - x.n) })).filter((g) => g.list.length);
  const total = groups.reduce((n, g) => n + g.list.length, 0);
  els.interesting.textContent = '';
  appendAll(els.interesting, h('div', { class: 'dash-card-head' }, h('span', { class: 'card-title' }, 'Interesting endpoints'), h('div', { class: 'spacer' }), meta(`${total} endpoints in ${groups.length} groups`)));
  if (!groups.length) { appendAll(els.interesting, empty('Nothing yet. Login, admin, API schema, file, redirect and error endpoints are grouped here as you browse.')); return; }
  const body = h('div', { class: 'db-groups' });
  for (const g of groups) {
    body.append(h('div', { class: 'db-group-head', title: g.hint }, h('span', {}, g.label), h('span', { class: 'db-count' }, String(g.list.length)), h('span', { class: 'db-group-hint' }, g.hint)));
    for (const e of g.list.slice(0, 4)) {
      const r = e.row;
      body.append(h('div', { class: 'db-row clickable', title: `${r.method} ${r.host}${r.path}${r.query ? '?' + r.query : ''}`, onclick: () => goHistory(`${r.host}${r.path}`, r.id) },
        h('span', { class: 'db-method m-' + r.method.toLowerCase() }, r.method),
        h('span', { class: 'db-row-main mono' }, h('span', { class: 'db-host' }, r.host), normPath(r.path), r.query && g.id === 'redirect' ? h('span', { class: 'db-q' }, '?' + r.query) : null),
        h('span', { class: 'db-status s' + Math.floor((r.status || 0) / 100) }, r.status || '—'),
        e.n > 1 ? h('span', { class: 'db-count' }, `×${e.n}`) : null));
    }
    if (g.list.length > 4) body.append(h('div', { class: 'db-more' }, `+${g.list.length - 4} more`));
  }
  appendAll(els.interesting, body);
}

const FLAG_LABEL = { idor: 'IDOR', redirect: 'redirect', ssrf: 'SSRF', file: 'file', debug: 'debug', privilege: 'privilege', secret: 'secret', pricing: 'pricing', injection: 'injection' };

function renderParams() {
  els.params.textContent = '';
  const pl = params ? params.params : [];
  const flagged = pl.filter((p) => (p.flags && p.flags.length) || p.reflected)
    .sort((a, b) => (b.flags.length + (b.reflected ? 1 : 0)) - (a.flags.length + (a.reflected ? 1 : 0)) || b.endpoint_count - a.endpoint_count);
  const flagCounts = new Map();
  for (const p of pl) for (const f of p.flags || []) flagCounts.set(f, (flagCounts.get(f) || 0) + 1);
  appendAll(els.params, h('div', { class: 'dash-card-head' }, h('span', { class: 'card-title' }, 'Interesting parameters'), h('div', { class: 'spacer' }),
    meta(params ? `${pl.length} total · ${flagged.length} flagged` : 'loading…'), link('Inventory', () => emit('navigate', 'params'))));
  if (!params) return;
  if (flagCounts.size) appendAll(els.params, h('div', { class: 'db-chiprow' }, [...flagCounts.entries()].sort((a, b) => b[1] - a[1]).map(([f, n]) => h('span', { class: 'db-chip flag-' + f }, FLAG_LABEL[f] || f, h('b', {}, String(n))))));
  if (!flagged.length) { appendAll(els.params, empty(pl.length ? 'No parameter looks especially interesting yet.' : 'No parameters seen yet.')); return; }
  appendAll(els.params, h('div', { class: 'db-rows' }, flagged.slice(0, 11).map((p) => h('div', { class: 'db-row clickable', onclick: () => emit('navigate', 'params'), title: `samples: ${(p.samples || []).slice(0, 4).join(', ')}` },
    h('span', { class: 'db-row-main mono' }, p.name),
    h('span', { class: 'db-loc' }, p.location),
    h('span', { class: 'db-flags' }, (p.flags || []).map((f) => h('span', { class: 'db-flag flag-' + f }, FLAG_LABEL[f] || f)), p.reflected ? h('span', { class: 'db-flag flag-reflected' }, 'reflected') : null),
    h('span', { class: 'db-row-dim' }, `${p.endpoint_count} endpoint${p.endpoint_count === 1 ? '' : 's'}`)))));
}

function renderHosts() {
  const a = aggregate();
  const issuesBy = new Map();
  for (const i of issues) {
    const x = issuesBy.get(i.host) || { n: 0, sev: 'info' };
    x.n++;
    if (SEV_RANK[i.severity] > SEV_RANK[x.sev]) x.sev = i.severity;
    issuesBy.set(i.host, x);
  }
  const list = [...a.hosts.values()].sort((x, y) => (Number(y.scoped) - Number(x.scoped)) || y.n - x.n);
  const shown = list.slice(0, 14);
  els.hosts.textContent = '';
  appendAll(els.hosts, h('div', { class: 'dash-card-head' }, h('span', { class: 'card-title' }, 'Hosts'), h('div', { class: 'spacer' }),
    meta(`${a.hosts.size} host${a.hosts.size === 1 ? '' : 's'}${a.scopeSet ? ` · ${list.filter((x) => x.scoped).length} in scope` : ''}`), link('Site map', () => emit('navigate', 'sitemap'))));
  if (!list.length) { appendAll(els.hosts, empty('No hosts yet.')); return; }
  const maxN = Math.max(...shown.map((x) => x.n));
  appendAll(els.hosts, h('div', { class: 'db-table-wrap' }, h('table', { class: 'db-table' },
    h('thead', {}, h('tr', {}, ['Host', 'Scope', 'Requests', '', 'Endpoints', '4xx', '5xx', 'Avg time', 'Data', 'Issues', 'Last seen'].map((c) => h('th', {}, c)))),
    h('tbody', {}, shown.map((x) => {
      const iss = issuesBy.get(x.host);
      return h('tr', { class: 'clickable', onclick: () => goHistory(x.host) },
        h('td', { class: 'mono db-host-cell' }, h('span', { class: 'db-proto' + (x.tls ? ' tls' : '') }, x.tls ? 'https' : 'http'), x.host, [...x.ports].filter((p) => p !== 80 && p !== 443).map((p) => h('span', { class: 'db-port' }, ':' + p))),
        h('td', {}, x.scoped ? h('span', { class: 'db-chip ok' }, 'in scope') : a.scopeSet ? h('span', { class: 'faint' }, 'out') : h('span', { class: 'faint' }, '—')),
        h('td', { class: 'num' }, x.n.toLocaleString()),
        h('td', { class: 'db-spark' }, h('div', { class: 'dash-statbar' }, h('div', { class: 'dash-statfill host', style: { width: (x.n / maxN) * 100 + '%' } }))),
        h('td', { class: 'num' }, x.eps.size.toLocaleString()),
        h('td', { class: 'num' + (x.s4 ? ' w' : ' faint'), title: x.s4 ? `${Math.round((x.s4 / x.n) * 100)}% of this host's requests` : '' }, String(x.s4)),
        h('td', { class: 'num' + (x.s5 ? ' e' : ' faint'), title: x.s5 ? `${Math.round((x.s5 / x.n) * 100)}% of this host's requests` : '' }, String(x.s5)),
        h('td', { class: 'num' }, x.durN ? `${Math.round(x.dur / x.durN)} ms` : '—'),
        h('td', { class: 'num' }, fmtBytes(x.bytes)),
        h('td', {}, iss ? h('span', { class: 'db-iss' }, h('span', { class: 'dash-sevdot sev-fill-' + iss.sev }), String(iss.n)) : h('span', { class: 'faint' }, '—')),
        h('td', { class: 'faint' }, ago(x.last)));
    })))));
  if (list.length > shown.length) appendAll(els.hosts, h('div', { class: 'db-more' }, `+${list.length - shown.length} more hosts in the Site map`));
}

// ============================================================================ recon / OOB / outliers

function renderRecon() {
  els.recon.textContent = '';
  const eps = recon ? recon.endpoints : [];
  const secrets = recon ? recon.secrets : [];
  const sm = recon && recon.summary ? recon.summary : null;
  appendAll(els.recon, h('div', { class: 'dash-card-head' }, h('span', { class: 'card-title' }, 'JS analyzer'), h('div', { class: 'spacer' }), link('Open', () => emit('navigate', 'jsrecon'))),
    h('div', { class: 'db-kpis' },
      h('div', {}, h('b', {}, recon ? eps.length.toLocaleString() : '…'), 'API calls in JS'),
      h('div', {}, h('b', {}, sm ? String(sm.never) : '…'), 'never requested'),
      h('div', { class: sm && sm.hidden_privileged ? 'bad' : '' }, h('b', {}, sm ? String(sm.hidden_privileged) : '…'), 'privileged, untested'),
      h('div', { class: secrets.length ? 'bad' : '' }, h('b', {}, recon ? String(secrets.length) : '…'), 'secrets')));
  if (secrets.length) {
    appendAll(els.recon, h('div', { class: 'dash-sub-title' }, 'Latest secrets'), h('div', { class: 'db-rows' }, [...secrets].sort((a, b) => b.time - a.time).slice(0, 4).map((s) => h('div', { class: 'db-row clickable', onclick: () => emit('navigate', 'jsrecon') },
      h('span', { class: 'db-flag flag-secret' }, s.kind), h('span', { class: 'db-row-main mono' }, s.value.length > 12 ? s.value.slice(0, 6) + '…' + s.value.slice(-4) : '••••'), h('span', { class: 'db-row-dim' }, s.host)))));
  }
  // the untested calls worth a look first (the list comes sorted by score)
  const hidden = eps.filter((e) => e.status === 'never');
  const fresh = (hidden.length ? hidden : [...eps].sort((a, b) => b.time - a.time)).slice(0, secrets.length ? 3 : 6);
  if (fresh.length) {
    appendAll(els.recon, h('div', { class: 'dash-sub-title' }, hidden.length ? 'Never requested — highest risk first' : 'Newest API calls from scripts'), h('div', { class: 'db-rows' }, fresh.map((e) => h('div', { class: 'db-row clickable', onclick: () => emit('navigate', 'jsrecon'), title: `found in ${e.file}${e.line ? ':' + e.line : ''}${e.tags && e.tags.length ? ' · ' + e.tags.join(', ') : ''}` },
      h('span', { class: 'db-row-main mono' }, `${e.method || ''} ${e.path || e.value}`.trim()), h('span', { class: 'db-row-dim' }, (e.tags || []).filter((x) => x === 'admin' || x === 'gated').join(' ') || e.host)))));
  } else if (recon) appendAll(els.recon, empty('No endpoints extracted from JavaScript yet.'));
}

function renderOob() {
  els.oob.textContent = '';
  appendAll(els.oob, h('div', { class: 'dash-card-head' }, h('span', { class: 'card-title' }, 'Out-of-band'), h('div', { class: 'spacer' }),
    h('span', { class: 'db-meta' }, h('span', { class: 'dash-dot ' + (oob && oob.listening ? 'on' : 'off') }), oob && oob.listening ? 'listening' : oob && oob.error ? 'error' : 'off'), link('Settings', () => emit('navigate', 'settings'))));
  if (oob && oob.error) appendAll(els.oob, h('div', { class: 'db-err' }, oob.error));
  if (!oobHits.length) {
    appendAll(els.oob, empty(oob && oob.listening ? 'No callbacks yet. Put {{oob}} in a Repeater request, a Fuzzer payload or a check: any DNS / HTTP callback from the target shows up here.' : 'Enable the out-of-band listener in Settings to catch blind SSRF, XXE and injection.'));
    return;
  }
  const byTool = new Map();
  for (const i of oobHits) byTool.set(i.tool, (byTool.get(i.tool) || 0) + 1);
  appendAll(els.oob, h('div', { class: 'db-chiprow' }, [...byTool.entries()].map(([t, n]) => h('span', { class: 'db-chip' }, t || 'manual', h('b', {}, String(n))))),
    h('div', { class: 'db-rows' }, [...oobHits].sort((a, b) => b.time - a.time).slice(0, 6).map((i) => h('div', { class: 'db-row', title: `planted by ${i.tool} in ${i.source_url}` },
      h('span', { class: 'db-flag flag-ssrf' }, i.protocol.toUpperCase()),
      h('span', { class: 'db-row-main mono' }, i.source_url || i.path || i.token),
      h('span', { class: 'db-row-dim' }, `${i.remote} · ${ago(i.time)}`)))));
}

function renderOutliers() {
  const a = aggregate();
  els.outliers.textContent = '';
  appendAll(els.outliers, h('div', { class: 'dash-card-head' }, h('span', { class: 'card-title' }, 'Outliers'), h('div', { class: 'spacer' }), meta('slowest · largest')));
  if (!a.slow.length && !a.large.length) { appendAll(els.outliers, empty('Slow endpoints (for time-based tests) and the largest responses show up here.')); return; }
  const list = (title, items, val) => [
    h('div', { class: 'dash-sub-title' }, title),
    items.length ? h('div', { class: 'db-rows' }, items.slice(0, 5).map((x) => h('div', { class: 'db-row clickable', onclick: () => goHistory(`${x.row.host}${x.row.path}`, x.row.id), title: x.ep },
      h('span', { class: 'db-method m-' + x.row.method.toLowerCase() }, x.row.method),
      h('span', { class: 'db-row-main mono' }, h('span', { class: 'db-host' }, x.row.host), normPath(x.row.path)),
      h('span', { class: 'db-val' }, val(x))))) : empty('—'),
  ];
  appendAll(els.outliers, ...list('Slowest', a.slow, (x) => (x.ms >= 1000 ? `${(x.ms / 1000).toFixed(1)} s` : `${x.ms} ms`)), ...list('Largest responses', a.large, (x) => fmtBytes(x.len)));
}

// ============================================================================ render + data

let rendered = false;
let shownAt = 0;

function renderAll() {
  if (!els.tiles) return;
  rendered = true;
  renderTiles();
  renderStrip();
  renderTasks();
  renderTimeline();
  renderFindings();
  renderTraffic();
  renderCoverage();
  renderInteresting();
  renderParams();
  renderHosts();
  renderRecon();
  renderOob();
  renderOutliers();
  layoutMasonry();
}

const MASONRY = ['findings', 'traffic', 'coverage', 'interesting', 'params', 'outliers', 'recon', 'oob'];
const COL_MIN = 400;

/** Greedy masonry: cards in a fixed priority order, each into the shortest column so far. */
function layoutMasonry() {
  const w = els.masonry.clientWidth;
  if (!w) return;
  const n = Math.max(1, Math.min(3, Math.floor((w + 12) / (COL_MIN + 12))));
  if (els.cols.length !== n) {
    els.cols = Array.from({ length: n }, () => h('div', { class: 'db-col' }));
    els.masonry.replaceChildren(...els.cols);
  }
  // every card is measured at the column width in ONE layout pass (reading offsetHeight after
  // each move forced a full page layout per card)
  for (const k of MASONRY) if (els[k].parentElement?.parentElement !== els.masonry) els.cols[0].append(els[k]);
  const hs = MASONRY.map((k) => els[k].offsetHeight);
  const heights = new Array(n).fill(0);
  MASONRY.forEach((k, j) => {
    const i = heights.indexOf(Math.min(...heights));
    els.cols[i].append(els[k]); // moves the card (keeps order within the column)
    heights[i] += hs[j] + 12;
  });
}
const scheduleAll = throttle(() => {
  if (!visible) return;
  // coming back to the page: let its entrance animation finish before the full re-render
  const wait = shownAt + 380 - performance.now();
  if (wait > 0) setTimeout(() => { if (visible) renderAll(); }, wait);
  else renderAll();
}, 900);
const scheduleLight = throttle(() => { if (visible) { renderTasks(); renderTiles(); } }, 250);

async function refreshAsync(heavy = true) {
  const jobs = [
    invoke('issues_list').then((l) => { issues = l; }),
    invoke('oob_status').then((s) => { oob = s; }),
    invoke('oob_interactions').then((l) => { oobHits = l; }),
    invoke('live_audit_queued').then((n) => { laQueued = n; }),
    invoke('assistant_live_status').then((s) => { live = s; }),
    invoke('ext_list').then((l) => { exts = l; }),
  ];
  if (heavy) {
    jobs.push(invoke('params_inventory', { scopeOnly: false, host: null }).then((p) => { params = p; }));
    jobs.push(invoke('jsrecon_list').then((r) => { recon = r; }));
  }
  await Promise.all(jobs.map((p) => p.catch(() => {})));
  scheduleAll();
}

export function init(r) {
  els.tiles = h('div', { class: 'dash-tiles db-tiles' });
  els.strip = h('div', { class: 'dash-strip' });
  els.tasks = h('div', { class: 'dash-list' });
  els.clearBtn = h('button', { class: 'btn ghost sm', onclick: () => { for (const [k, t] of tasks) if (t.finished || t.stopped) tasks.delete(k); renderTasks(); renderTiles(); } }, iconEl('trash'), 'Clear finished');
  els.stopAllBtn = h('button', { class: 'btn ghost sm danger', title: 'Stop all running scans & attacks and clear the live-audit queue', onclick: stopAll, style: { display: 'none' } }, iconEl('stop'), 'Stop all');
  els.tasksWrap = h('div', { class: 'db-tasks' },
    h('div', { class: 'dash-section-head' }, h('span', { class: 'card-title' }, 'Tasks'), h('div', { class: 'spacer' }), els.stopAllBtn, els.clearBtn), els.tasks);
  for (const k of ['timeline', 'findings', 'traffic', 'coverage', 'interesting', 'params', 'hosts', 'recon', 'oob', 'outliers']) els[k] = h('div', { class: `card dash-card db-${k}` });
  els.masonry = h('div', { class: 'db-masonry' });
  els.cols = [];

  const actions = h('div', { class: 'db-actions' },
    h('button', { class: 'btn sm', onclick: async () => { try { toast(await invoke('launch_browser'), 'ok', 6000); } catch (e) { toast(String(e), 'error'); } } }, iconEl('globe'), 'Open browser'),
    h('button', { class: 'btn ghost sm', onclick: () => emit('navigate', 'repeater') }, iconEl('repeater'), 'Repeater'),
    h('button', { class: 'btn ghost sm', onclick: () => emit('navigate', 'checklist') }, iconEl('checklist'), 'Checklist'),
    h('button', { class: 'btn ghost sm', onclick: () => emit('navigate', 'assistant') }, iconEl('spark'), 'Assistant'),
    h('button', { class: 'btn ghost sm icon', title: 'Refresh', html: icon('refresh'), onclick: () => { ver++; refreshAsync(true); } }));

  r.append(h('div', { class: 'dash-page db-page' },
    els.tiles,
    h('div', { class: 'db-bar' }, els.strip, h('div', { class: 'spacer' }), actions),
    els.tasksWrap,
    els.timeline,
    // masonry: each card goes into the currently shortest column, so no card leaves a hole
    els.masonry,
    els.hosts));
  let lastW = 0;
  new ResizeObserver(() => { const w = els.masonry.clientWidth; if (w && w !== lastW) { lastW = w; layoutMasonry(); } }).observe(els.masonry);

  listen('checks:progress', upsertScan);
  listen('intruder:progress', upsertAttack);
  listen('nuclei:progress', upsertNuclei);
  listen('issues:new', (list) => { issues.push(...list); scheduleAll(); });
  listen('oob:hit', (i) => { oobHits.push(i); scheduleAll(); });
  const bump = () => { ver++; scheduleAll(); };
  on('history', bump);
  on('history-cleared', bump);
  on('history-deleted', bump);
  on('settings', bump);
  on('status', () => scheduleLight());
  refreshAsync(true);
}

export function show() {
  visible = true;
  shownAt = performance.now();
  // first visit: build everything now. Later visits show the last render at once (it is kept
  // while hidden) and refresh it with fresh data right after the page has appeared.
  if (!rendered) renderAll();
  else { renderTasks(); renderTiles(); }
  refreshAsync(true);
  if (!timer) timer = setInterval(() => { renderTasks(); renderTiles(); }, 1000);
  if (!slowTimer) slowTimer = setInterval(() => { renderTimeline(); refreshAsync(false); }, 10000);
}

export function hide() {
  visible = false;
  if (timer) { clearInterval(timer); timer = null; }
  if (slowTimer) { clearInterval(slowTimer); slowTimer = null; }
}
