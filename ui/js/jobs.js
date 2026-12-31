// Every attack, scan and probe that is running, in one list: the "Jobs" button in the status bar
// opens it (Alt+J) and the Dashboard shows the same rows.
//
// Two kinds of job end up here. Backend tools register with jobs.rs and arrive as `jobs:changed`.
// Tools whose loop runs in this window (upload tester, parameter discovery, CORS, …) call startJob().
import { invoke, listen } from './api.js';
import { h, toast, throttle } from './util.js';
import { iconEl } from './icons.js';
import { emit, state } from './store.js';
import { saveSettings } from './actions.js';

const ICON = {
  intruder: 'intruder', fuzzer: 'crosshair', scan: 'shieldcheck', nuclei: 'nuclei', cve: 'bug', cvelist: 'database', bypass: 'bypass', ratelimit: 'gauge',
  retest: 'proof', cases: 'checklist', apiteach: 'spark', apicrawl: 'radar', apigrid: 'matrix', apichain: 'list', apilogin: 'lock', cachepoison: 'layers', authtest: 'shieldcheck', jwtcrack: 'key', cachedecept: 'layers', smuggle: 'swap', minimize: 'scissors', authmatrix: 'matrix', autopilot: 'pilot',
  aiscan: 'spark', assistant: 'spark', estate: 'radar', urlx: 'radar', macro: 'macro', jsfetch: 'search', jsprobe: 'search',
  soap: 'envelope', soaptest: 'envelope', upload: 'upload', params: 'braces', cors: 'globe', redirect: 'external', headers: 'shield', repeater: 'repeater',
};
/** What `found` counts: [one, many]. */
const FOUND = { cases: ['case', 'cases'], retest: ['still there', 'still there'], scan: ['finding', 'findings'], nuclei: ['match', 'matches'], cve: ['component', 'components'], urlx: ['URL', 'URLs'], estate: ['service', 'services'], params: ['input', 'inputs'], cors: ['issue', 'issues'], apilogin: ['open', 'open'], apicrawl: ['new endpoint', 'new endpoints'], apigrid: ['method', 'methods'], authtest: ['accepted', 'accepted'], jwtcrack: ['secret', 'secrets'] };
const STATE = { running: 'Running', paused: 'Paused', stopping: 'Stopping…', done: 'Finished', stopped: 'Stopped', error: 'Failed' };

let remote = [];
const local = new Map(); // key → { info, stop }
let seq = 0;
const watchers = new Set();
const changed = throttle(() => { for (const fn of watchers) fn(); }, 120);

export const isActive = (j) => j.state === 'running' || j.state === 'paused' || j.state === 'stopping';

/** All jobs: running first (newest first), each followed by the runs it started, then the finished ones. */
export function jobs() {
  const all = [...remote, ...[...local.values()].map((l) => l.info)];
  const keys = new Set(all.map((j) => j.key));
  const order = (a, b) => (isActive(b) - isActive(a)) || (isActive(a) ? b.started - a.started : b.ended - a.ended) || (a.key < b.key ? 1 : -1);
  const out = [];
  for (const j of all.filter((x) => !x.parent || !keys.has(x.parent)).sort(order)) {
    out.push(j, ...all.filter((x) => x.parent === j.key).sort(order));
  }
  return out;
}

/** Calls `fn` whenever the list changes; returns the unsubscribe. */
export function onJobs(fn) {
  watchers.add(fn);
  return () => watchers.delete(fn);
}

/** Counts for tiles and the status bar. pct is null when no running job knows its size. */
export function summary() {
  const all = jobs();
  const act = all.filter(isActive);
  const sized = act.filter((j) => j.total && !j.parent);
  return {
    active: act.length,
    paused: act.filter((j) => j.state === 'paused').length,
    finished: all.length - act.length,
    pct: sized.length ? Math.round(sized.reduce((s, j) => s + Math.min(1, j.done / j.total), 0) / sized.length * 100) : null,
  };
}

// ---------------------------------------------------------------- jobs that run in this window

/**
 * Registers a loop that runs in this window. `onStop` sets the tool's own stop flag, `stopped`
 * reads it. In the loop: `await job.gate()` before each request (waits while paused), then the
 * tool's own stop check.
 */
export function startJob({ kind, title, target = '', view, total = 0, unit = 'requests', noPause = null, onStop = () => {}, stopped = () => false }) {
  const key = `ui-${kind}:${++seq}`;
  const info = {
    key, kind, id: String(seq), title, target, view, label: '', state: 'running', error: null, done: 0, total, unit, found: 0,
    started: Date.now(), ended: 0, paused_ms: 0, paused_at: 0, no_pause: noPause, parent: null, live: false,
  };
  local.set(key, { info, stop: onStop });
  changed();
  const settle = () => { if (info.paused_at) { info.paused_ms += Date.now() - info.paused_at; info.paused_at = 0; } };
  const set = (k, v) => { if (info[k] !== v) { info[k] = v; changed(); } };
  return {
    gate: async () => { while (info.state === 'paused' && !stopped()) await new Promise((r) => setTimeout(r, 120)); },
    progress: (done, all) => { set('done', done); if (all != null) set('total', all); },
    label: (s) => set('label', s || ''),
    found: (n) => set('found', n),
    end: ({ error = null } = {}) => {
      if (!isActive(info)) return;
      settle();
      info.state = error ? 'error' : stopped() ? 'stopped' : 'done';
      info.error = error ? String(error) : null;
      info.ended = Date.now();
      info.label = '';
      const old = [...local.entries()].filter(([, l]) => !isActive(l.info));
      for (const [k] of old.slice(0, Math.max(0, old.length - 30))) local.delete(k);
      changed();
    },
  };
}

// ---------------------------------------------------------------- actions

export async function setPaused(key, on) {
  const l = local.get(key);
  if (!l) { await invoke('job_pause', { key, paused: on }).catch((e) => toast(String(e), 'error')); return; }
  const i = l.info;
  if (on && i.state === 'running' && !i.no_pause) { i.state = 'paused'; i.paused_at = Date.now(); }
  if (!on && i.state === 'paused') { i.state = 'running'; i.paused_ms += Date.now() - i.paused_at; i.paused_at = 0; }
  changed();
}

export async function stopJob(key) {
  const l = local.get(key);
  if (!l) { await invoke('job_stop', { key }).catch((e) => toast(String(e), 'error')); return; }
  if (!isActive(l.info)) return;
  l.stop(); // first: a paused loop must see its stop when it wakes up
  if (l.info.paused_at) { l.info.paused_ms += Date.now() - l.info.paused_at; l.info.paused_at = 0; }
  if (isActive(l.info)) l.info.state = 'stopping';
  changed();
}

export async function pauseAll(on) {
  await invoke('jobs_pause_all', { paused: on }).catch((e) => toast(String(e), 'error'));
  for (const k of local.keys()) setPaused(k, on);
}

/** Stops every job and what is waiting to start (live audit is turned off, or it would start again). */
export async function stopAll() {
  const live = !!state.settings?.live_audit;
  if (live) await saveSettings({ live_audit: false }).catch(() => {});
  await invoke('jobs_stop_all').catch((e) => toast(String(e), 'error'));
  for (const k of local.keys()) stopJob(k);
  if (live) toast('All jobs stopped. Live audit is off, so it doesn’t start new scans', 'ok', 4000);
}

export async function dismiss(keys = []) {
  for (const [k, l] of local) if (!isActive(l.info) && (!keys.length || keys.includes(k))) local.delete(k);
  changed();
  const mine = keys.filter((k) => !k.startsWith('ui-'));
  if (!keys.length || mine.length) await invoke('jobs_dismiss', { keys: mine }).catch(() => {});
}

export function openJob(j) {
  closePanel();
  if (j.kind === 'intruder' || j.kind === 'fuzzer') return invoke('open_attack_window', { id: +j.id }).catch((e) => toast(String(e), 'error'));
  emit('navigate', j.view);
  if (j.kind === 'scan') emit('show-issues');
  if (j.kind === 'autopilot') emit('autopilot:open', +j.id);
  if (j.kind === 'estate' || j.kind === 'urlx') emit('scanning:open', { kind: j.kind, id: j.id });
}

// ---------------------------------------------------------------- rows

function dur(ms) {
  const s = Math.max(0, Math.round(ms / 1000));
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  return m < 60 ? `${m}m ${String(s % 60).padStart(2, '0')}s` : `${Math.floor(m / 60)}h ${String(m % 60).padStart(2, '0')}m`;
}
const num = (n) => (n || 0).toLocaleString();
const workedFor = (j) => (j.ended || Date.now()) - j.started - j.paused_ms - (j.paused_at ? Date.now() - j.paused_at : 0);

/** A row that is updated in place: its buttons are never replaced under the mouse. */
function makeRow(key) {
  let j = null;
  const btn = (ic, title, fn, cls = '') => h('button', { class: `btn ghost icon sm ${cls}`, title, 'aria-label': title, onclick: (e) => { e.stopPropagation(); fn(); } }, iconEl(ic));
  const ic = h('span', { class: 'job-ic' });
  const name = h('span', { class: 'job-name' });
  const chip = h('span', { class: 'job-state' });
  const sub = h('div', { class: 'job-sub' });
  const fill = h('div', { class: 'job-fill' });
  const bar = h('div', { class: 'job-bar' }, fill);
  const meta = h('div', { class: 'job-meta' });
  const open = btn('external', 'Open', () => openJob(j));
  const pause = btn('pause', 'Pause', () => setPaused(key, j.state !== 'paused'));
  const stop = btn('stop', 'Stop', () => stopJob(key), 'danger');
  const drop = btn('x', 'Remove from the list', () => dismiss([key]));
  const el = h('div', { class: 'job-row', 'data-key': key },
    ic, h('div', { class: 'job-id' }, h('div', { class: 'job-l1' }, name, chip), sub),
    h('div', { class: 'job-prog' }, bar, meta), h('div', { class: 'job-btns' }, open, pause, stop, drop));
  el.addEventListener('dblclick', () => openJob(j));
  let lastIc = '';
  let lastPause = null;
  const text = (node, s) => { if (node.textContent !== s) node.textContent = s; };
  const update = (nj) => {
    j = nj;
    const on = isActive(j);
    el.className = `job-row ${j.state}${j.parent ? ' child' : ''}`;
    const want = ICON[j.kind] || 'activity';
    if (want !== lastIc) { ic.replaceChildren(iconEl(want)); lastIc = want; }
    text(name, j.title);
    text(chip, STATE[j.state] || j.state);
    const s = j.state === 'error' && j.error ? j.error : [j.target, on ? j.label : ''].filter(Boolean).join('  ·  ');
    text(sub, s);
    sub.title = s;
    const pct = j.total ? Math.min(100, Math.floor(j.done / j.total * 100)) : null;
    // a finished run is complete, whatever its size was estimated at
    const shown = j.state === 'done' ? 100 : pct ?? 0;
    bar.classList.toggle('unknown', on && pct == null && j.state !== 'paused');
    fill.style.width = shown + '%';
    const t = workedFor(j);
    const rate = t > 1500 && j.done ? j.done / (t / 1000) : 0;
    const unit = j.done === 1 && !j.total ? j.unit.replace(/s$/, '') : j.unit;
    const parts = [
      j.total && j.state !== 'done' ? `${num(j.done)} / ${num(j.total)} ${j.unit} · ${pct}%` : j.done || !on ? `${num(j.done)} ${unit}` : 'starting',
      on && rate && j.state === 'running' ? `${rate.toFixed(rate < 10 ? 1 : 0)}/s` : null,
      j.state === 'running' && rate && j.total > j.done ? `~${dur((j.total - j.done) / rate * 1000)} left` : null,
      dur(t),
    ].filter(Boolean).join('  ·  ');
    const [one, many] = FOUND[j.kind] || ['finding', 'findings'];
    if (meta.dataset.t !== parts || meta.dataset.f !== String(j.found)) {
      meta.dataset.t = parts;
      meta.dataset.f = String(j.found);
      meta.replaceChildren(h('span', {}, parts), ...(j.found ? [h('b', {}, `${num(j.found)} ${j.found === 1 ? one : many}`)] : []));
    }
    pause.hidden = stop.hidden = !on;
    drop.hidden = on;
    const pz = j.state === 'paused';
    if (pz !== lastPause) { pause.replaceChildren(iconEl(pz ? 'play' : 'pause')); lastPause = pz; }
    pause.disabled = !!j.no_pause || j.state === 'stopping';
    pause.title = j.no_pause ? `Can’t be paused: ${j.no_pause[0].toLowerCase()}${j.no_pause.slice(1)}` : pz ? 'Resume' : 'Pause — requests already sent finish, no new one starts';
    pause.setAttribute('aria-label', pz ? 'Resume' : 'Pause');
    stop.disabled = j.state === 'stopping';
  };
  return { el, update };
}

/** The list of rows, for the panel and the Dashboard. `limit`: finished jobs shown at most. */
export function jobList({ limit = 100, emptyText = null } = {}) {
  const rows = new Map();
  const none = h('div', { class: 'job-empty' }, emptyText || 'Nothing is running. Attacks, scans and probes show here while they run, and stay listed when they finish.');
  const el = h('div', { class: 'job-list' });
  const update = () => {
    let fin = 0;
    const list = jobs().filter((j) => isActive(j) || fin++ < limit);
    const keep = new Set(list.map((j) => j.key));
    for (const [k, r] of rows) if (!keep.has(k)) { r.el.remove(); rows.delete(k); }
    if (!list.length) { if (!none.isConnected) el.append(none); } else none.remove();
    let at = el.firstChild;
    for (const j of list) {
      let r = rows.get(j.key);
      if (!r) { r = makeRow(j.key); rows.set(j.key, r); }
      r.update(j);
      if (r.el === at) at = at.nextSibling;
      else el.insertBefore(r.el, at);
    }
  };
  return { el, update };
}

/** Pause all / Stop all / Clear finished; `update()` shows only what applies. */
export function jobButtons() {
  let allPaused = false;
  const b = (ic, label, title, fn, cls = '') => { const t = h('span', {}, label); const x = h('button', { class: `btn ghost sm ${cls}`, title, onclick: fn }, iconEl(ic), t); x.setLabel = (s, i) => { if (t.textContent !== s) { t.textContent = s; x.replaceChild(iconEl(i), x.firstChild); } }; return x; };
  const pause = b('pause', 'Pause all', 'Pause every job that can be paused', () => pauseAll(!allPaused));
  const stop = b('stop', 'Stop all', 'Stop every job, the AI scan queue and live audit', () => stopAll(), 'danger');
  const clear = b('trash', 'Clear finished', 'Remove finished jobs from the list', () => dismiss());
  const el = h('div', { class: 'job-tools' }, pause, stop, clear);
  const update = () => {
    const all = jobs();
    const act = all.filter(isActive);
    const can = act.filter((j) => !j.no_pause && j.state !== 'stopping');
    allPaused = can.length > 0 && can.every((j) => j.state === 'paused');
    pause.hidden = !can.length;
    pause.setLabel(allPaused ? 'Resume all' : 'Pause all', allPaused ? 'play' : 'pause');
    stop.hidden = !act.length && !state.settings?.live_audit;
    clear.hidden = act.length === all.length;
  };
  return { el, update };
}

// ---------------------------------------------------------------- status bar button + panel

let panel = null;

function closePanel() {
  if (!panel) return;
  panel.off();
  removeEventListener('mousedown', panel.onDown, true);
  removeEventListener('keydown', panel.onKey, true);
  clearInterval(panel.timer);
  panel.el.remove();
  panel = null;
  document.getElementById('sb-jobs')?.classList.remove('open');
}

export function toggleJobs() {
  if (panel) return closePanel();
  const list = jobList();
  const tools = jobButtons();
  const count = h('span', { class: 'jobs-count' });
  const el = h('div', { class: 'jobs-panel', id: 'jobs-panel', role: 'dialog', 'aria-label': 'Jobs' },
    h('div', { class: 'jobs-head' }, h('b', {}, 'Jobs'), count, h('div', { class: 'spacer' }), tools.el),
    list.el);
  const update = () => {
    const s = summary();
    count.textContent = [s.active > s.paused ? `${s.active - s.paused} running` : '', s.paused ? `${s.paused} paused` : '', s.finished ? `${s.finished} finished` : ''].filter(Boolean).join(' · ');
    tools.update();
    list.update();
  };
  document.body.append(el);
  const chip = document.getElementById('sb-jobs');
  // above its button, inside the window
  const r = chip.getBoundingClientRect();
  el.style.bottom = `${innerHeight - r.top + 6}px`;
  el.style.left = `${Math.max(8, Math.min(r.left, innerWidth - el.offsetWidth - 8))}px`;
  chip.classList.add('open');
  panel = {
    el,
    off: onJobs(update),
    timer: setInterval(update, 1000), // times and rates
    onDown: (e) => { if (!el.contains(e.target) && !chip.contains(e.target)) closePanel(); },
    onKey: (e) => { if (e.key === 'Escape') { e.stopPropagation(); closePanel(); } },
  };
  addEventListener('mousedown', panel.onDown, true);
  addEventListener('keydown', panel.onKey, true);
  update();
}

function renderChip() {
  const el = document.getElementById('sb-jobs');
  if (!el) return;
  const s = summary();
  const allPaused = s.active > 0 && s.paused === s.active;
  el.classList.toggle('on', s.active > 0);
  el.classList.toggle('paused', allPaused);
  const label = s.active ? `${s.active} job${s.active === 1 ? '' : 's'}${allPaused ? ' · paused' : s.pct != null ? ` · ${s.pct}%` : ''}` : s.finished ? `Jobs · ${s.finished} finished` : 'Jobs';
  el.querySelector('.sb-jobs-t').textContent = label;
  el.querySelector('.sb-jobs-f').style.width = `${s.pct ?? 0}%`;
}

export async function initJobs() {
  const el = document.getElementById('sb-jobs');
  el.append(iconEl('activity'), h('span', { class: 'sb-jobs-t' }, 'Jobs'), h('span', { class: 'sb-jobs-b' }, h('span', { class: 'sb-jobs-f' })));
  el.addEventListener('click', toggleJobs);
  addEventListener('keydown', (e) => {
    if (e.altKey && !e.ctrlKey && !e.metaKey && !e.shiftKey && e.key.toLowerCase() === 'j') { e.preventDefault(); toggleJobs(); }
  });
  watchers.add(renderChip);
  await listen('jobs:changed', (l) => { remote = l; changed(); });
  remote = await invoke('jobs_list').catch(() => []);
  changed();
}
