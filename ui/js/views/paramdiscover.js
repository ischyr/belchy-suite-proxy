// Params → Discover: hidden parameter and header discovery (Param Miner style). Guesses unlinked
// query / form / JSON / cookie names and headers in batches against one request, spots the ones that
// change the response (reflection or attribute diffs, narrowed down by binary splitting) and saves
// confirmed finds per project; the Inventory merges them in, flagged "hidden".
import { h, toast, split, parseUrlTarget, store, save, esc, copyText, statusClass, contextMenu, confirmDialog, originOf } from '../util.js';
import * as es from '../emptystate.js';
import { iconEl } from '../icons.js';
import { createEditorPane, createMessagePane } from '../editor.js';
import { VTable } from '../vtable.js';
import { invoke, listen } from '../api.js';
import { emit } from '../store.js';
import { pget, pset } from '../pstore.js';
import { requestEditorMenu, viewerMenu } from '../menus.js';
import { sendRequestToRepeater, sendRequestToIntruder, getEntry } from '../actions.js';
import { startJob } from '../jobs.js';
import { KINDS, kindsFor, buildCandidates, learnNames, estimate, mine, parseReq } from '../paramminer.js';
import { PARAM_NAMES, HEADER_NAMES } from '../minerwords.js';
import { createQueue } from '../paramqueue.js';
import { whoSelect, methodHtml, pathHtml } from '../apictx.js';

const DEFAULT_REQ = 'GET / HTTP/1.1\nHost: example.com\nUser-Agent: Mozilla/5.0\nAccept: */*\nConnection: close\n\n';
const PURPOSE = { baseline: 'Baseline', calibrate: 'Calibrate', batch: 'Batch', split: 'Split', confirm: 'Confirm', control: 'Control' };
const KEY = 'hiddenParams';
const plainView = (s) => ({ raw: s, pretty: s, b64: '', size: s.length, truncated: false, notes: [] });
const cap = (s, n = 262144) => (s && s.length > n ? s.slice(0, n) + '\n…(truncated)' : s || '');

const DEFAULTS = { kinds: { query: true, form: true, json: true, header: true, cookie: false }, builtin: true, learn: true, wordlist: '', values: 'canary', batch: 64, concurrency: 3, delay: 0, cacheBuster: true, endpoints: 2 };
let opts = { ...DEFAULTS, ...store('pm-opts', {}) };
let target = { host: 'example.com', port: 443, tls: true };
let running = false;
let stopFlag = false;
let reqRows = [];
let notes = [];
let side = 'response';
let shown = null;
let onChange = () => {};
let mode = store('pm-mode', 'one'); // 'one' request or 'all' captured ones
let queue = null;
let who = 'latest'; // whose login the captured requests carry
let epoch = 0; // another project was opened
let reqNo = 0;
let look = 0; // which endpoint of the selected input is shown
let want = null; // … asked for before selecting its row

let reqPane, schemeSel, hostIn, portIn, startBtn, stopBtn, statusEl, kindBox, estEl, notesEl, wlSel, valSeg;
let modeSeg, targetEls, leftTitleNote, allRows, whoSel, epSel, epBox;
let table, reqTable, tableSeg, findBadge, reqBadge, detailReq, detailResp, sideSeg;

let saved = null; // parsed once: with a queue there can be hundreds, each with three messages
export const savedFindings = () => (saved ||= pget(KEY, []) || []);
function keep(list) {
  saved = list;
  pset(KEY, list);
}

// ---------------------------------------------------------------- target / options

function readTarget() {
  const parsed = parseUrlTarget(hostIn.value.trim());
  if (parsed) { target = parsed; renderTarget(); }
  else target = { host: hostIn.value.trim(), tls: schemeSel.value === 'https', port: parseInt(portIn.value, 10) || (schemeSel.value === 'https' ? 443 : 80) };
}
function renderTarget() { schemeSel.value = target.tls ? 'https' : 'http'; hostIn.value = target.host; portIn.value = target.port; }
const persistOpts = () => { save('pm-opts', opts); if (mode === 'all') queue?.refresh(); };

/** In the queue every request has its own body, so every location can be chosen. */
const availKinds = () => (mode === 'all' ? Object.fromEntries(Object.keys(KINDS).map((k) => [k, { ok: true }])) : kindsFor(reqPane.editor.value));

function renderKinds() {
  const avail = availKinds();
  kindBox.textContent = '';
  for (const [k, info] of Object.entries(KINDS)) {
    const a = avail[k];
    const on = a.ok && !!opts.kinds[k];
    kindBox.append(h('button', {
      class: `chip-toggle${on ? ' on' : ''}`, disabled: !a.ok,
      title: a.ok ? `Guess ${k === 'header' ? 'request headers' : `${info.label.toLowerCase()} names`}` : a.why,
      onclick: () => { opts.kinds[k] = !opts.kinds[k]; persistOpts(); renderKinds(); },
    }, info.label));
  }
  renderEstimate();
  queue?.refresh();
}

function activeKinds() {
  const avail = availKinds();
  return Object.keys(KINDS).filter((k) => avail[k].ok && opts.kinds[k]);
}

function renderEstimate() {
  estEl.hidden = mode === 'all'; // the queue shows its own
  if (mode === 'all') return;
  const kinds = activeKinds();
  if (!kinds.length) { estEl.textContent = 'Pick at least one location'; return; }
  const c = buildCandidates(reqPane.editor.value, kinds, { names: opts.builtin ? PARAM_NAMES : [], headers: opts.builtin ? HEADER_NAMES : [] });
  const counts = Object.fromEntries(kinds.map((k) => [k, c[k].length]));
  const sizes = Object.fromEntries(kinds.map((k) => [k, k === 'header' ? Math.min(24, opts.batch) : opts.batch]));
  const extra = [opts.learn && '+ names learnt from the target', opts.wordlist && '+ the wordlist'].filter(Boolean).join(' ');
  estEl.textContent = `${kinds.map((k) => `${counts[k]} ${k === 'header' ? 'headers' : KINDS[k].label.toLowerCase()}`).join(' · ')} ${extra} · ≈ ${estimate(counts, sizes, opts.values)}+ requests`;
}

async function fillWordlists() {
  let lists = [];
  try { lists = await invoke('wordlist_list'); } catch { /* no library */ }
  wlSel.textContent = '';
  wlSel.append(h('option', { value: '' }, 'None'));
  const cats = [...new Set(lists.map((l) => l.category))].sort((a, b) => (a === 'params' ? -1 : b === 'params' ? 1 : a.localeCompare(b)));
  for (const c of cats) {
    const g = h('optgroup', { label: c });
    for (const l of lists.filter((x) => x.category === c)) g.append(h('option', { value: `${l.category}\u0000${l.name}` }, `${l.name} (${l.lines.toLocaleString()})`));
    wlSel.append(g);
  }
  wlSel.value = [...wlSel.options].some((o) => o.value === opts.wordlist) ? opts.wordlist : '';
}

// ---------------------------------------------------------------- run

function setStatus(t) { statusEl.textContent = t; }
function addNote(level, text) {
  notes.push({ level, text });
  notesEl.append(h('div', { class: `pm-note ${level}` }, text));
  notesEl.scrollTop = notesEl.scrollHeight;
}

async function sendText(text, to = target) {
  const r = await invoke('repeater_send', { req: { target: to, text, update_cl: true, tool: 'Param discovery' } });
  const v = r.response;
  // compressed / chunked bodies: compare the decoded text
  return { status: r.status, ms: r.ms, raw: v.notes && v.notes.length ? v.pretty : v.raw };
}

/** Names to guess. Without `page` (the queue) the page's own names are left to the caller. */
async function gatherNames(kinds, host = target.host, page = true) {
  const names = new Set(opts.builtin ? PARAM_NAMES : []);
  let headerExtra = [];
  let learnt = 0;
  if (opts.learn && kinds.some((k) => k !== 'header')) {
    const before = names.size;
    if (page) for (const n of learnNames(reqPane.editor.value)) names.add(n);
    if (page) try {
      const r = await sendText(reqPane.editor.value);
      for (const n of learnNames(r.raw)) names.add(n);
    } catch { /* the baseline will report it */ }
    try {
      const inv = await invoke('params_inventory', { scopeOnly: false, host });
      for (const p of inv.params) { const leaf = p.name.split('.').pop().replace(/\[\]$/, ''); if (leaf && p.location !== 'path') names.add(leaf); }
    } catch { /* no history */ }
    learnt = names.size - before;
  }
  let listed = 0;
  if (opts.wordlist) {
    const [category, name] = opts.wordlist.split('\u0000');
    try {
      const lines = (await invoke('wordlist_preview', { category, name, limit: 20000 })).map((s) => s.trim()).filter((s) => s && !s.startsWith('#'));
      listed = lines.length;
      if (/header/i.test(category + name)) headerExtra = lines;
      else for (const n of lines) names.add(n);
    } catch (e) { toast('Wordlist: ' + e, 'error'); }
  }
  return { names: [...names], headerExtra, learnt, listed };
}

const start = () => (mode === 'all' ? queue.start() : startOne());
function stop() {
  if (queue.running()) return queue.stop();
  stopFlag = true;
  setStatus('Stopping…');
}

function setRunning(on) {
  running = on;
  startBtn.hidden = on;
  stopBtn.hidden = !on;
  modeSeg.querySelectorAll('button').forEach((b) => { b.disabled = on; });
  if (on) {
    reqRows = [];
    reqNo = 0;
    reqTable.setData(reqRows);
    notes = [];
    notesEl.textContent = '';
    updateBadges();
  }
  refreshNotes();
}

function logRequest(ev, ep, to) {
  const n = ++reqNo;
  reqRows.push({ id: n, n, ep, target: to, purpose: ev.purpose, kind: ev.kind, count: ev.count, status: ev.status, ms: ev.ms, len: ev.raw ? ev.raw.length : null, text: ev.text, raw: ev.raw, error: ev.error });
  if (reqRows.length > 400) reqRows[reqRows.length - 401].raw = null; // keep memory bounded
  if (reqRows.length > 3000) reqRows.splice(0, 500);
  if (n % 8 === 0 || ev.purpose !== 'batch') scheduleReqTable();
}

async function startOne() {
  if (running) return;
  readTarget();
  if (!target.host) return toast('Set a target host first', 'warn');
  const text = reqPane.editor.value;
  if (!/^[A-Z]+\s+\S+\s+HTTP\/[\d.]+/i.test(text.trimStart())) return toast('The request needs a request line (GET /path HTTP/1.1)', 'warn');
  const kinds = activeKinds();
  if (!kinds.length) return toast('Pick at least one location to guess in', 'warn');
  stopFlag = false;
  const me = epoch;
  setRunning(true);
  setStatus('Preparing names…');
  const { names, headerExtra, learnt, listed } = await gatherNames(kinds);
  if (learnt) addNote('info', `${learnt} extra names learnt from the page, the request and History for ${target.host}`);
  if (listed) addNote('info', `${listed} names from the wordlist`);
  const candidates = buildCandidates(text, kinds, { names, headers: opts.builtin ? HEADER_NAMES : [], extraHeaders: headerExtra });
  const batch = Object.fromEntries(Object.keys(KINDS).map((k) => [k, k === 'header' ? Math.min(24, opts.batch) : opts.batch]));
  const origin = originOf(target);
  const r0 = parseReq(text);
  const started = Date.now();
  let found = 0;
  const job = startJob({ kind: 'params', title: 'Parameter discovery', target: origin + r0.url.split('?')[0], view: 'params', unit: 'batches', onStop: () => { stopFlag = true; setStatus('Stopping…'); }, stopped: () => stopFlag });

  const res = await mine({
    request: text, candidates, send: sendText, batch, values: opts.values,
    concurrency: opts.concurrency, delay: opts.delay, cacheBuster: opts.cacheBuster,
    stopped: () => stopFlag,
    gate: job.gate,
    emit: (ev) => {
      if (me !== epoch) return;
      if (ev.type === 'request') logRequest(ev, `${r0.method} ${r0.url.split('?')[0]}`, target);
      else if (ev.type === 'note') addNote(ev.level, ev.text);
      else if (ev.type === 'progress') { job.progress(ev.done, ev.batches); setStatus(`${ev.done}/${ev.batches} batches · ${ev.sent} requests · ${ev.found} found${ev.errors ? ` · ${ev.errors} errors` : ''}`); }
      else if (ev.type === 'finding') { found++; job.found(found); storeFinding(ev.finding, { origin, method: r0.method, path: r0.url.split('?')[0] }); }
    },
  });
  job.end({ error: res.error });
  scheduleReqTable();
  setRunning(false);
  if (me !== epoch) return;
  const secs = Math.round((Date.now() - started) / 1000);
  setStatus(`${res.error ? 'Failed' : res.stopped ? 'Stopped' : 'Finished'} · ${res.stats.sent} requests in ${secs}s · ${found} new finding${found === 1 ? '' : 's'}`);
  if (!res.error && !res.stopped) toast(found ? `Discovery found ${found} hidden input${found === 1 ? '' : 's'}: added to the Params inventory` : 'Discovery finished: nothing changed the response', found ? 'ok' : 'info', 5000);
}

const refreshNotes = () => { table.refreshEmpty(); reqTable.refreshEmpty(); };

let reqTimer = 0;
function scheduleReqTable() {
  if (reqTimer) return;
  reqTimer = setTimeout(() => { reqTimer = 0; reqTable.setData(reqRows); updateBadges(); }, 150);
}

async function storeFinding(f, where, to = target, max = 262144, key = '') {
  const me = epoch;
  let flags = [];
  try { [flags] = await invoke('params_flags', { items: [{ name: f.name, location: f.location, reflected: f.reflected }] }); } catch { /* flags are optional */ }
  if (me !== epoch) return;
  const item = {
    id: `${Date.now().toString(36)}${Math.random().toString(36).slice(2, 6)}`,
    name: f.name, location: f.location, kind: f.kind, value: f.value, mode: f.mode, reflected: f.reflected,
    reasons: f.reasons, flags: flags.filter((x) => x !== 'reflected'), status: f.status, baseStatus: f.baseStatus,
    target: { ...to }, origin: where.origin, method: where.method, path: where.path, key,
    request: cap(f.request, max), response: cap(f.response, max), baseline: cap(f.baseline, max), at: f.at,
  };
  const list = savedFindings().filter((x) => !(x.origin === item.origin && x.path === item.path && x.location === item.location && x.name.toLowerCase() === item.name.toLowerCase()));
  list.unshift(item);
  keep(list.slice(0, 2000));
  renderFindings(item.id);
  onChange();
}

// ---------------------------------------------------------------- findings / requests

function updateBadges() {
  const n = grouped().length;
  findBadge.textContent = String(n);
  findBadge.hidden = !n;
  reqBadge.textContent = reqRows.length.toLocaleString();
  reqBadge.hidden = !reqRows.length;
}

const groupKey = (f) => `${f.origin}|${f.location}|${f.location === 'header' ? f.name.toLowerCase() : f.name}`;
/** One row per input and site; the endpoints it was found on are in `all`, the newest first. */
function grouped() {
  const m = new Map();
  for (const f of savedFindings()) {
    const k = groupKey(f);
    const g = m.get(k);
    if (g) { g.all.push(f); g.flags = [...new Set([...g.flags, ...f.flags])]; } else m.set(k, { ...f, id: k, all: [f] });
  }
  return [...m.values()];
}
const endpoint = (f) => `${f.method} ${f.path}`;

function open(g, id) {
  want = Math.max(0, g.all.findIndex((f) => f.id === id));
  table.select(g.id, true);
}
function pickRow(r) {
  look = want ?? (shown?.group === r.id ? look : 0);
  want = null;
  showDetail(r);
}

function renderFindings(selectId) {
  const rows = grouped();
  table.setData(rows);
  updateBadges();
  // while the queue runs, a new find doesn't pull you away from the one you are reading
  if (selectId && queue?.running() && shown) return;
  if (selectId) { const g = rows.find((r) => r.all.some((f) => f.id === selectId)); if (g) open(g, selectId); }
  else if (!shown && rows.length && mode === 'one' && tableSeg.dataset.m === 'findings') table.select(rows[0].id, true);
}

function showTable(m) {
  tableSeg.dataset.m = m;
  tableSeg.querySelectorAll('button').forEach((b) => b.classList.toggle('on', b.dataset.m === m));
  table.el.hidden = m !== 'findings';
  reqTable.el.hidden = m !== 'requests';
  (m === 'findings' ? table : reqTable).schedule();
}

function showSide(s) {
  side = s;
  sideSeg.querySelectorAll('button').forEach((b) => b.classList.toggle('on', b.dataset.m === s));
  showDetail(shown);
}

function showDetail(sel) {
  if (sel?.queue) return showCaptured(sel);
  if (sel?.all) {
    sel = { ...sel.all[Math.min(look, sel.all.length - 1)], group: sel.id, all: sel.all };
  }
  shown = sel;
  epBox.hidden = !(sel?.all?.length > 1);
  if (!epBox.hidden) {
    epSel.replaceChildren(...sel.all.map((f, i) => h('option', { value: i }, endpoint(f))));
    epSel.value = String(sel.all.findIndex((f) => f.id === sel.id));
  }
  sideSeg.hidden = !(sel && sel.kind && sel.baseline != null && sel.reasons);
  if (!sel) { detailReq.setEmpty('Select a finding or a request'); detailResp.setEmpty(''); return; }
  if (sel.reasons) {
    detailReq.setMessage(plainView(sel.request), { title: `Request · ${sel.name} (${sel.location})`, animate: false });
    detailReq.setSearch && detailReq.setSearch(sel.kind === 'header' ? `${sel.name}:` : sel.kind === 'json' ? `"${sel.name}"` : `${sel.name}=`);
    if (side === 'baseline') detailResp.setMessage(plainView(sel.baseline || ''), { title: `Baseline · ${sel.baseStatus || ''} (without ${sel.name})`, animate: false });
    else detailResp.setMessage(plainView(sel.response || ''), { title: `Response · ${sel.status || ''}`, reflectFrom: sel.request, animate: false });
    return;
  }
  detailReq.setMessage(plainView(sel.text), { title: `Request #${sel.n} · ${PURPOSE[sel.purpose] || sel.purpose}${sel.count ? ` · ${sel.count} name${sel.count === 1 ? '' : 's'}` : ''}`, animate: false });
  if (sel.error) detailResp.setEmpty(sel.error, true);
  else if (sel.raw == null) detailResp.setEmpty('Response dropped to save memory (only the latest 400 are kept)');
  else detailResp.setMessage(plainView(sel.raw), { title: `Response · ${sel.status} · ${sel.ms} ms`, reflectFrom: sel.text, animate: false });
}

/** A row of the queue: the request as it was captured. */
async function showCaptured(sel) {
  shown = sel;
  epBox.hidden = true;
  sideSeg.hidden = true;
  const e = await getEntry(sel.id).catch(() => null);
  if (shown !== sel) return;
  if (!e) { detailReq.setEmpty('No longer in History'); detailResp.setEmpty(''); return; }
  detailReq.setMessage(e.request, { title: `Request · captured #${sel.id}`, animate: false });
  if (e.response) detailResp.setMessage(e.response, { title: 'Response · captured', animate: false });
  else detailResp.setEmpty('No response');
}

function issueFor(f) {
  const what = f.kind === 'header' ? `header ${f.name}` : `${KINDS[f.kind].label.toLowerCase()} parameter "${f.name}"`;
  const detail = [
    `${f.method} ${f.origin}${f.path} reacts to the ${what}, which the application's own requests never send.`,
    '', 'Evidence (reproduced twice, baseline re-checked):', ...f.reasons.map((r) => `  - ${r}`),
    f.flags.length ? `\nWhy it matters: ${f.flags.join(', ')}` : '',
    '\nTest it further: hidden inputs often enable debug output, bypass authorization or reach code paths nobody reviews.',
  ].join('\n');
  return { source: 'param-discovery', name: f.kind === 'header' ? `Hidden header: ${f.name}` : `Hidden parameter: ${f.name}`, severity: f.reflected || f.flags.some((x) => ['privilege', 'debug', 'ssrf', 'redirect', 'file'].includes(x)) ? 'low' : 'info', detail, target: f.target, request: f.request, response: f.response || null };
}

async function addIssue(g) {
  try { for (const f of g.all || [g]) await invoke('issue_add', issueFor(f)); toast('Added to Checks & Issues', 'ok', 2200); } catch (e) { toast(String(e), 'error'); }
}

function removeFindings(list) {
  const ids = new Set(list.map((f) => f.id));
  keep(savedFindings().filter((x) => !ids.has(x.id)));
  shown = null;
  renderFindings();
  showDetail(null);
  onChange();
}

function findingMenu(g, e) {
  const f = shown?.group === g.id ? g.all.find((x) => x.id === shown.id) || g.all[0] : g.all[0];
  contextMenu(e.clientX, e.clientY, [
    { header: `${f.name} (${f.location})` },
    { label: 'Send to Repeater', action: () => sendRequestToRepeater(f.target, f.request, f.name) },
    { label: 'Send to Intruder (value marked)', action: () => sendRequestToIntruder(f.target, markValue(f)) },
    { label: g.all.length > 1 ? `Add as issue, with all ${g.all.length} endpoints` : 'Add as issue', action: () => addIssue(g) },
    g.all.length > 1 && { label: `Endpoints (${g.all.length})`, submenu: g.all.slice(0, 40).map((x) => ({ label: endpoint(x), checked: x.id === f.id, action: () => open(g, x.id) })) },
    { label: 'Show in Inventory', action: () => emit('params:show', { name: f.name, location: f.location }) },
    { sep: true },
    { label: 'Copy name', action: () => copyText(f.name) },
    { label: 'Copy evidence', action: () => copyText(`${f.name} (${f.location}) @ ${f.method} ${f.origin}${f.path}\n${f.reasons.join('\n')}`) },
    { sep: true },
    { label: g.all.length > 1 ? `Remove from all ${g.all.length} endpoints` : 'Remove', action: () => removeFindings(g.all) },
    g.all.length > 1 && { label: `Remove only from ${endpoint(f)}`, action: () => removeFindings([f]) },
  ]);
}

/** The finding's request with its guessed value wrapped in §…§ for Intruder. */
export function markValue(f) {
  const v = String(f.value);
  const t = f.request;
  const forms = f.kind === 'json' ? [JSON.stringify(f.value)] : f.kind === 'query' || f.kind === 'form' ? [encodeURIComponent(v).replace(/%20/g, '+'), v] : [v];
  for (const s of forms) {
    const i = f.kind === 'header' ? t.search(new RegExp(`^${f.name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}:\\s*`, 'im')) : t.lastIndexOf(s);
    if (i < 0) continue;
    if (f.kind === 'header') {
      const line = t.slice(i).match(/^[^:\n]+:\s*/)[0];
      const end = t.indexOf('\n', i);
      return t.slice(0, i + line.length) + '§' + t.slice(i + line.length, end < 0 ? t.length : end) + '§' + (end < 0 ? '' : t.slice(end));
    }
    const inner = f.kind === 'json' && s.startsWith('"') ? [i + 1, i + s.length - 1] : [i, i + s.length];
    return t.slice(0, inner[0]) + '§' + t.slice(inner[0], inner[1]) + '§' + t.slice(inner[1]);
  }
  return t;
}

async function clearAll() {
  if (!savedFindings().length) return;
  if (!(await confirmDialog('Clear discovered parameters?', 'Removes every saved finding of this project from Discover and from the Params inventory.', { ok: 'Clear', danger: true }))) return;
  keep([]);
  shown = null;
  renderFindings();
  showDetail(null);
  onChange();
}

// ---------------------------------------------------------------- public

/** Loads a request (from History, Repeater, a finding…) into Discover. */
export function loadRequest(t, text) {
  if (!running) setMode('one');
  if (t) { target = { host: t.host, port: t.port, tls: t.tls }; renderTarget(); }
  if (text) reqPane.editor.value = String(text).replace(/\r\n/g, '\n');
  renderKinds();
}

export const isRunning = () => running;

export function selectFinding(f) {
  showTable('findings');
  const g = grouped().find((x) => x.id === groupKey(f));
  if (g) open(g, f.id);
}

/** The queue: every captured request, or only these History entries. */
export async function discoverMany(ids) {
  if (running) return toast('Discover is running: stop it first', 'warn');
  setMode('all');
  if (ids?.length) await queue.only(ids);
}

function setMode(m) {
  mode = m;
  save('pm-mode', m);
  modeSeg.querySelectorAll('button').forEach((b) => b.classList.toggle('on', b.dataset.m === m));
  const all = m === 'all';
  for (const el of targetEls) el.classList.toggle('pm-hide', all);
  reqPane.el.hidden = all;
  queue.el.hidden = !all;
  allRows.forEach((r) => { r.hidden = !all; });
  startBtn.title = all ? 'Look for hidden inputs on every ticked request (Ctrl+Enter)' : 'Start guessing (Ctrl+Enter)';
  renderKinds();
  refreshNotes();
  if (all) queue.show();
}

/** Toolbar controls (shown while Discover is active) and the sub-view. */
export function createDiscover({ changed }) {
  onChange = changed || (() => {});
  startBtn = h('button', { class: 'btn primary', onclick: start, title: 'Start guessing (Ctrl+Enter)' }, iconEl('play'), h('span', {}, 'Start'));
  stopBtn = h('button', { class: 'btn danger', hidden: true, onclick: stop }, iconEl('stop'), h('span', {}, 'Stop'));
  schemeSel = h('select', { class: 'select', onchange: readTarget }, h('option', { value: 'https' }, 'https'), h('option', { value: 'http' }, 'http'));
  hostIn = h('input', { class: 'input host', placeholder: 'host, or paste a URL', spellcheck: 'false', onchange: readTarget });
  portIn = h('input', { class: 'input port', type: 'number', min: '1', max: '65535', onchange: readTarget });
  statusEl = h('span', { class: 'pm-status' });
  modeSeg = h('div', { class: 'seg pm-mode' },
    h('button', { 'data-m': 'one', title: 'Guess hidden inputs on the request below', onclick: () => setMode('one') }, 'One request'),
    h('button', { 'data-m': 'all', title: 'Guess hidden inputs on every request in History, look-alikes once', onclick: () => setMode('all') }, 'Every captured request'));
  targetEls = [h('span', { class: 'label' }, 'Target'), h('div', { class: 'target' }, schemeSel, hostIn, portIn)];
  const controls = [modeSeg, startBtn, stopBtn, ...targetEls];

  // ---- request + options
  reqPane = createEditorPane({ title: 'Base request', storeKey: 'pm-req', placeholder: 'Paste a request, or right-click one anywhere › Discover hidden parameters…', menu: (e) => requestEditorMenu(e, { editor: reqPane.editor, getTarget: () => { readTarget(); return target; } }) });
  reqPane.editor.value = store('pm-req-text', DEFAULT_REQ);
  let kt = 0;
  reqPane.editor.el.addEventListener('input', () => { clearTimeout(kt); kt = setTimeout(() => { save('pm-req-text', reqPane.editor.value.length < 200000 ? reqPane.editor.value : DEFAULT_REQ); renderKinds(); }, 300); });
  reqPane.setMeta(h('span', { class: 'faint' }, 'guesses are added to this request'));

  kindBox = h('div', { class: 'pm-kinds' });
  const chk = (key, label, title) => h('label', { class: 'grep-chk', title }, h('input', { type: 'checkbox', checked: !!opts[key], onchange: (e) => { opts[key] = e.target.checked; persistOpts(); renderEstimate(); } }), label);
  wlSel = h('select', { class: 'select sm pm-wl', onchange: () => { opts.wordlist = wlSel.value; persistOpts(); renderEstimate(); } });
  valSeg = h('div', { class: 'seg' }, ...[['canary', 'Canary'], ['1', '1'], ['both', 'Both']].map(([v, l]) => h('button', {
    'data-v': v, class: opts.values === v ? 'on' : '',
    title: v === 'canary' ? 'A unique random value per name: reflections pin the parameter at once' : v === '1' ? 'The value 1 (true for JSON): wakes up debug / feature switches that ignore random strings' : 'Both passes: random values first, then 1',
    onclick: () => { opts.values = v; persistOpts(); valSeg.querySelectorAll('button').forEach((b) => b.classList.toggle('on', b.dataset.v === v)); renderEstimate(); },
  }, l)));
  const num = (key, min, max, title, w = 64) => h('input', { class: 'input sm', type: 'number', min: String(min), max: String(max), value: String(opts[key]), title, style: `width:${w}px`, onchange: (e) => { opts[key] = Math.max(min, Math.min(max, parseInt(e.target.value, 10) || min)); e.target.value = opts[key]; persistOpts(); renderEstimate(); } });
  estEl = h('div', { class: 'pm-est' });
  notesEl = h('div', { class: 'pm-notes' });
  whoSel = whoSelect(() => who, (v) => { who = v; }, { asis: true });
  const row = (label, ...els) => h('div', { class: 'pm-row' }, h('span', { class: 'pm-k' }, label), h('div', { class: 'pm-v' }, ...els));
  const optCard = h('div', { class: 'card pm-opts' },
    h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Discovery')),
    h('div', { class: 'pm-form' },
      row('Guess in', kindBox),
      ...(allRows = [row('Send as', whoSel.el, h('span', { class: 'pq-pair' }, h('span', { class: 'pm-k2' }, 'Endpoints at once'), num('endpoints', 1, 6, 'How many endpoints are looked at at the same time', 54)))]),
      row('Names', chk('builtin', `Built-in (${PARAM_NAMES.length} names, ${HEADER_NAMES.length} headers)`, 'Common debug, auth, routing, file and API parameter names, and proxy / override headers'),
        chk('learn', 'Learnt from the target', 'Form fields, URL parameters, JSON keys and JS identifiers from the page, plus every name History has seen on this host')),
      row('Wordlist', wlSel, h('span', { class: 'faint' }, 'lists named “header…” feed the header guesses')),
      row('Values', valSeg, chk('cacheBuster', 'Cache buster', 'A random query parameter on every request, so a cache never answers for the server')),
      row('Batch', num('batch', 1, 500, 'Names per request (lowered automatically if the server objects; headers use at most 24)'),
        h('span', { class: 'pm-k2' }, 'Threads'), num('concurrency', 1, 16, 'Batches in flight at once', 54),
        h('span', { class: 'pm-k2' }, 'Delay'), num('delay', 0, 10000, 'Milliseconds before each request', 70), h('span', { class: 'faint' }, 'ms')),
      estEl),
    h('div', { class: 'pm-subhead' }, 'Run log'),
    notesEl);

  // ---- results
  findBadge = h('span', { class: 'seg-badge', hidden: true });
  reqBadge = h('span', { class: 'seg-badge', hidden: true });
  tableSeg = h('div', { class: 'seg' },
    h('button', { 'data-m': 'findings', class: 'on', onclick: () => showTable('findings') }, 'Findings', findBadge),
    h('button', { 'data-m': 'requests', onclick: () => showTable('requests') }, 'Requests', reqBadge));
  tableSeg.dataset.m = 'findings';
  table = new VTable({
    storeKey: 'pm-findings',
    empty: () => (running ? es.busy('Hidden inputs are listed here as they are confirmed.') : reqRows.length ? es.done('No hidden inputs found', 'Nothing changed the response. Try a bigger wordlist or other locations.') : mode === 'all' ? es.idle('Not started yet', 'Press Start: every ticked request is looked at, and the finds of all of them are listed here.', 'braces') : es.idle('Not started yet', 'Load a request above, then press Start. Hidden inputs that change the response are listed here.', 'braces')),
    onSelect: pickRow,
    onContext: (r, e) => findingMenu(r, e),
    onActivate: (g) => { const r = g.all.find((x) => x.id === shown?.id) || g.all[0]; sendRequestToRepeater(r.target, r.request, r.name); },
    sort: { key: 'at', dir: -1 },
    columns: [
      { key: 'name', label: 'Name', width: 170, html: (r) => `<span class="mono">${esc(r.name)}</span>`, title: (r) => r.name },
      { key: 'location', label: 'Location', width: 80, html: (r) => `<span class="pi-loc">${esc(r.location)}</span>` },
      { key: 'reasons', label: 'Evidence', width: 420, html: (r) => `${r.reflected ? '<span class="tag green">reflected</span> ' : ''}${esc(r.reasons.filter((x) => !/^value reflected/.test(x)).join(' · '))}`, title: (r) => r.reasons.join('\n') },
      { key: 'flags', label: 'Flags', width: 150, html: (r) => r.flags.map((f) => `<span class="pi-flag">${esc(f)}</span>`).join(''), sortGet: (r) => r.flags.length },
      { key: 'status', label: 'Status', width: 84, html: (r) => `<span class="${statusClass(r.baseStatus)}">${r.baseStatus || '—'}</span>${r.baseStatus !== r.status ? ` → <span class="${statusClass(r.status)}">${r.status}</span>` : ''}` },
      { key: 'endpoint', label: 'Endpoints', width: 300, html: (r) => `${r.all.length > 1 ? `<b class="pq-n">${r.all.length}</b>` : ''}${methodHtml(r.method)} ${pathHtml(r.origin + r.path)}`, title: (r) => r.all.slice(0, 30).map((f) => `${f.method} ${f.origin}${f.path}`).join('\n'), sortGet: (r) => r.all.length },
      { key: 'at', label: 'Found', width: 120, get: (r) => new Date(r.at).toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }), sortGet: (r) => r.at },
    ],
  });
  reqTable = new VTable({
    storeKey: 'pm-requests',
    empty: () => (running ? es.busy() : es.idle('Not started yet', 'Every request of the current run is listed here.', 'braces')),
    onSelect: (r) => showDetail(r),
    columns: [
      { key: 'n', label: '#', width: 54, align: 'right' },
      { key: 'purpose', label: 'Step', width: 84, get: (r) => PURPOSE[r.purpose] || r.purpose },
      { key: 'kind', label: 'Location', width: 84, get: (r) => (r.kind ? KINDS[r.kind].location : '—') },
      { key: 'count', label: 'Names', width: 64, align: 'right', get: (r) => r.count || '' },
      { key: 'status', label: 'Status', width: 62, html: (r) => (r.error ? '<span class="st-5">error</span>' : `<span class="${statusClass(r.status)}">${r.status ?? ''}</span>`) },
      { key: 'len', label: 'Length', width: 74, align: 'right', get: (r) => (r.len == null ? '' : r.len) },
      { key: 'ms', label: 'ms', width: 56, align: 'right' },
      { key: 'ep', label: 'Endpoint', width: 220, title: (r) => `${r.target ? originOf(r.target) : ''} ${r.ep}` },
    ],
  });
  reqTable.el.hidden = true;
  const resultsCard = h('div', { class: 'card pm-results' },
    h('div', { class: 'card-head' }, tableSeg, h('div', { class: 'spacer' }),
      h('button', { class: 'btn ghost sm', title: 'Add every finding to Checks & Issues', onclick: async () => { const l = savedFindings(); for (const f of l) await invoke('issue_add', issueFor(f)).catch(() => {}); if (l.length) toast(`Added ${l.length} issue${l.length === 1 ? '' : 's'}`, 'ok'); } }, iconEl('bug'), h('span', {}, 'Add issues')),
      h('button', { class: 'btn ghost sm', title: 'Copy the findings as CSV', onclick: () => { const l = savedFindings(); copyText(['name,location,method,url,status,evidence', ...l.map((f) => [f.name, f.location, f.method, f.origin + f.path, `${f.baseStatus}->${f.status}`, f.reasons.join(' | ')].map((x) => `"${String(x).replace(/"/g, '""')}"`).join(','))].join('\n')); toast('Copied', 'ok', 1200); } }, iconEl('copy'), h('span', {}, 'CSV')),
      h('button', { class: 'btn ghost sm', onclick: clearAll }, 'Clear')),
    table.el, reqTable.el);

  detailReq = createMessagePane({ title: 'Request', empty: 'Select a finding or a request', storeKey: 'pm-dreq', menu: (e) => viewerMenu(e, { pane: detailReq, kind: 'request', pair: () => detailResp, target: () => (shown && shown.target) || target }) });
  detailResp = createMessagePane({ title: 'Response', empty: 'Select a finding or a request', storeKey: 'pm-dresp', renderable: true, menu: (e) => viewerMenu(e, { pane: detailResp, kind: 'response', pair: () => detailReq, target: () => target }) });
  table.link(detailReq, detailResp);
  sideSeg = h('div', { class: 'seg pm-side', title: 'The response with the parameter, or the baseline without it', hidden: true },
    h('button', { 'data-m': 'response', class: 'on', onclick: () => showSide('response') }, 'With'),
    h('button', { 'data-m': 'baseline', onclick: () => showSide('baseline') }, 'Baseline'));
  const respHead = detailResp.el.querySelector('.pane-head');
  respHead.insertBefore(sideSeg, respHead.firstChild);
  epSel = h('select', { class: 'select sm', title: 'The endpoints this input was found on', onchange: () => { look = +epSel.value; const g = grouped().find((x) => x.id === shown?.group); if (g) showDetail(g); } });
  epBox = h('div', { class: 'pq-ep', hidden: true }, epSel); // the box is hidden: the select itself is drawn by select.js
  detailReq.el.querySelector('.pane-head').append(epBox);

  queue = createQueue({
    opts, who: () => who, savedFindings,
    names: (kinds, host) => gatherNames(kinds, host, false),
    store: storeFinding, send: (to, text) => sendText(text, to), request: logRequest,
    say: setStatus, note: addNote, state: setRunning,
    show: (sel) => { table.selectedId = null; table.schedule(); showDetail(sel); },
  });
  listen('project:changed', () => { epoch++; saved = null; stopFlag = true; look = 0; shown = null; whoSel.refresh(); });

  const top = split([h('div', { class: 'pm-left' }, reqPane.el, queue.el), optCard], { dir: 'h', key: 'pm-top', initial: 0.52 });
  const bottom = split([resultsCard, split([detailReq.el, detailResp.el], { dir: 'h', key: 'pm-detail', initial: 0.5 })], { dir: 'v', key: 'pm-bottom', initial: 0.42 });
  const view = h('div', { class: 'subview', 'data-s': 'discover' }, split([top, bottom], { dir: 'v', key: 'pm-main', initial: 0.44 }));
  view.addEventListener('keydown', (e) => { if (e.ctrlKey && e.key === 'Enter' && !running) { e.preventDefault(); start(); } });

  renderTarget();
  setMode(mode);
  fillWordlists();
  renderFindings();
  showDetail(null);
  return { controls, status: statusEl, view, findBadge };
}

/** Called when the project changes or the page is shown. */
export function refreshDiscover() {
  if (!table) return;
  renderFindings();
  fillWordlists();
  if (mode === 'all') { whoSel.refresh(); queue.show(); }
}
