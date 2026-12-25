// IDOR watch: passive detection of one test account receiving or using another account's data,
// from the accounts' own traffic (no request is sent). Accounts + switches on top, findings (or the
// learned ownership) in the middle, and the two exchanges side by side below: the viewer's, and the
// owner's exchange the ownership was learned from.
import { h, toast, split, debounce, statusClass, esc, toggleSwitch, confirmDialog, contextMenu, copyText, toEditorText } from '../util.js';
import * as es from '../emptystate.js';
import { iconEl } from '../icons.js';
import { createMessagePane } from '../editor.js';
import { VTable } from '../vtable.js';
import { invoke, listen } from '../api.js';
import { emit } from '../store.js';
import { getEntry, sendRequestToRepeater, sendTextToComparer } from '../actions.js';
import { viewerMenu } from '../menus.js';

const STATE = {
  issue: ['Issue', 'red', 'Raised as an issue'],
  candidate: ['Candidate', 'orange', 'Weaker evidence — review it, or let the AI double-check it'],
  checking: ['Checking', 'accent', 'The AI is double-checking it'],
  rejected: ['AI: unlikely', '', 'The AI thinks this is shared or public data'],
  dismissed: ['Dismissed', '', 'Marked as expected'],
  retracted: ['Retracted', '', 'Both accounts turned out to have this value'],
};
const HOW = {
  vault: 'vault',
  self_record: 'own profile',
  owner_key: 'owner field',
  created: 'created by it',
  ai: 'AI field',
};
const KIND = { email: 'email', username: 'username', name: 'name', phone: 'phone', address: 'address', user_id: 'user id', object: 'object id' };

let view = null;
let mode = 'findings';
let filter = new Set(['issue', 'candidate', 'checking']);
let query = '';
let owned = [];
let selFinding = null;
let progress = null;

let acctEl, statusEl, hintEl, watchSw, learnSw, confirmSw, table, ownedTable, tableHost, countEl, chipEls, modeSeg, progEl;
let leftPane, rightPane, leftMeta, rightMeta, leftSeg, rightSeg, detailWrap;
let leftPart = 'response';
let rightPart = 'response';

const load = debounce(async () => {
  try {
    view = await invoke('idor_state');
  } catch (e) {
    statusEl.textContent = String(e);
    return;
  }
  render();
  if (mode === 'owned') loadOwned();
}, 120);

async function loadOwned() {
  try { owned = await invoke('idor_owned', { account: null, limit: 5000 }); } catch { owned = []; }
  ownedTable.setData(owned.filter(passOwned));
  countEl.textContent = `${owned.length} value${owned.length === 1 ? '' : 's'}`;
}

async function saveConfig(patch) {
  try {
    view = await invoke('idor_config_set', { config: { ...view.config, ...patch } });
    render();
  } catch (e) { toast(String(e), 'error'); }
}

function ago(ms) {
  const s = Math.max(0, Math.round((Date.now() - ms) / 1000));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  return new Date(ms).toLocaleTimeString();
}

// ---------------------------------------------------------------- top

function renderAccounts() {
  acctEl.replaceChildren();
  const v = view;
  if (v.vault_locked) {
    acctEl.append(h('div', { class: 'mac-empty' }, 'The Accounts vault is locked. ', h('a', { href: '#', onclick: (e) => { e.preventDefault(); emit('navigate', 'accounts'); } }, 'Unlock it'), ' — the watcher needs the accounts’ sessions.'));
    return;
  }
  if (v.accounts.length < 2) {
    acctEl.append(h('div', { class: 'mac-empty' }, 'Add at least two test accounts on the ', h('a', { href: '#', onclick: (e) => { e.preventDefault(); emit('navigate', 'accounts'); } }, 'Accounts page'), ', then log in as each one through the proxy and use the app.'));
    return;
  }
  acctEl.append(h('div', { class: 'iw-arow iw-ahead' }, h('span', {}, 'Account'), h('span', {}, 'Role'), h('span', { title: 'Allowed to see other accounts’ data (admins): never flagged as the viewer' }, 'Sees all'), h('span', {}, 'Session'), h('span', { class: 'right' }, 'Requests'), h('span', { class: 'right' }, 'Owns')));
  for (const a of v.accounts) {
    const cb = h('input', { type: 'checkbox', title: 'Allowed to see other accounts’ data (e.g. an admin): its traffic is never flagged' });
    cb.checked = a.privileged;
    cb.addEventListener('change', () => {
      const cur = v.config.privileged || v.accounts.filter((x) => x.privileged).map((x) => x.id);
      const next = cb.checked ? [...new Set([...cur, a.id])] : cur.filter((x) => x !== a.id);
      saveConfig({ privileged: next });
    });
    acctEl.append(h('div', { class: 'iw-arow' },
      h('span', { class: 'iw-aname' }, a.label),
      h('span', { class: 'faint' }, a.role || '—'),
      h('span', {}, cb),
      a.has_session ? h('span', { class: 'iw-ok' }, 'captured') : h('span', { class: 'iw-warn', title: 'Log in as this account through the proxy so Belchy captures its session' }, 'none yet'),
      h('span', { class: 'mono right' }, String(a.requests)),
      h('span', { class: 'mono right' }, String(a.owned))));
  }
}

function renderStatus() {
  const v = view;
  const s = v.stats || {};
  statusEl.textContent = '';
  const issues = v.findings.filter((f) => f.state === 'issue').length;
  const cand = v.findings.filter((f) => f.state === 'candidate' || f.state === 'checking').length;
  statusEl.append(
    h('span', {}, h('b', {}, String(s.attributed || 0)), ' requests attributed'),
    h('span', { class: 'faint' }, ` · ${s.unattributed || 0} not from a test account`),
    h('span', {}, ' · ', h('b', {}, String(v.owned)), ' values learned'),
    h('span', { class: 'faint' }, ` (${s.learned_rules || 0} by rules, ${s.learned_ai || 0} by AI)`),
    h('span', {}, ' · ', h('b', { class: issues ? 'iw-red' : '' }, String(issues)), ` issue${issues === 1 ? '' : 's'}, ${cand} candidate${cand === 1 ? '' : 's'}`));
  hintEl.replaceChildren();
  if (!v.config.enabled) hintEl.append(h('div', { class: 'iw-hint' }, iconEl('alert'), 'Watching is off: new traffic isn’t checked.'));
  if ((v.config.ai_learn || v.config.ai_confirm) && !v.ai_ready) {
    hintEl.append(h('div', { class: 'iw-hint' }, iconEl('spark'), 'No model is routed for passive AI jobs, so only the rules run. ', h('a', { href: '#', onclick: (e) => { e.preventDefault(); emit('navigate', 'assistant'); } }, 'Set one up on the Assistant page'), ' (a cheap or local model is enough).'));
  } else if (v.ai_ready && (v.config.ai_learn || v.config.ai_confirm)) {
    hintEl.append(h('div', { class: 'iw-hint quiet' }, iconEl('spark'), `Passive AI: ${v.ai_model}${v.ai_queue ? ` · ${v.ai_queue} queued` : ''} · ${s.ai_shapes || 0} endpoint shapes classified, ${s.ai_confirms || 0} double-checks${s.ai_errors ? ` · ${s.ai_errors} errors` : ''}. Only field names and value types are sent, never values.`));
  }
  if (v.last_error) hintEl.append(h('div', { class: 'iw-hint err' }, iconEl('alert'), v.last_error));
  progEl.hidden = !(v.rescanning || (progress && !progress.finished));
  if (!progEl.hidden && progress) progEl.textContent = `Rescanning history ${progress.done} / ${progress.total}…`;
}

function render() {
  if (!view) return;
  watchSw.set(view.config.enabled);
  learnSw.set(view.config.ai_learn);
  confirmSw.set(view.config.ai_confirm);
  renderAccounts();
  renderStatus();
  renderFindings();
}

// ---------------------------------------------------------------- findings

function passes(f) {
  if (filter.size && !filter.has(f.state)) return false;
  if (query && !`${f.viewer_label} ${f.owner_label} ${f.value} ${f.url} ${f.field}`.toLowerCase().includes(query)) return false;
  return true;
}

function passOwned(o) {
  return !query || `${o.owner} ${labelOf(o.owner)} ${o.value} ${o.endpoint} ${o.field}`.toLowerCase().includes(query);
}

function labelOf(id) {
  return view?.accounts.find((a) => a.id === id)?.label || id;
}

function renderFindings() {
  if (!view) return;
  const counts = {};
  for (const f of view.findings) counts[f.state] = (counts[f.state] || 0) + 1;
  chipEls.forEach((b) => {
    const ks = b.dataset.k.split(',');
    b.querySelector('.n').textContent = ks.reduce((n, k) => n + (counts[k] || 0), 0);
    b.classList.toggle('on', ks.every((k) => filter.has(k)));
  });
  if (mode === 'findings') {
    const rows = view.findings.filter(passes);
    table.setData(rows);
    countEl.textContent = `${view.findings.length} finding${view.findings.length === 1 ? '' : 's'}`;
  }
}

function findingColumns() {
  return [
    { key: 'state', label: 'State', width: 96, html: (f) => { const [l, c, t] = STATE[f.state] || [f.state, '', '']; return `<span class="tag ${c}" title="${esc(t)}${f.note ? ' — ' + esc(f.note) : ''}">${esc(l)}</span>`; } },
    { key: 'who', label: 'Viewer → owner', width: 170, html: (f) => `<b>${esc(f.viewer_label)}</b> <span class="faint">→</span> ${esc(f.owner_label)}`, sortGet: (f) => f.viewer_label + f.owner_label },
    { key: 'kind', label: 'What', width: 90, get: (f) => KIND[f.kind] || f.kind },
    { key: 'value', label: 'Value', width: 170, cls: 'mono', title: (f) => f.value },
    { key: 'where', label: 'Where', width: 190, html: (f) => `<span class="faint">${f.side === 'request' ? 'asked for' : 'got back'}</span> <span class="mono">${esc(f.field)}</span>`, title: (f) => `${f.side}: ${f.field}` },
    { key: 'method', label: 'Method', width: 64 },
    { key: 'url', label: 'URL', width: 320, cls: 'mono', title: (f) => f.url },
    { key: 'status', label: 'Status', width: 56, html: (f) => `<span class="${statusClass(f.status)}">${f.status}</span>` },
    { key: 'how', label: 'Owner known by', width: 110, get: (f) => HOW[f.how] || f.how },
    { key: 'confidence', label: 'Conf.', width: 70, html: (f) => `<span class="${f.confidence === 'firm' ? '' : 'faint'}">${f.confidence}</span>` },
    { key: 'issue_id', label: 'Issue', width: 56, html: (f) => (f.issue_id != null ? `<span class="mono">#${f.issue_id}</span>` : '') },
    { key: 'time', label: 'Found', width: 80, get: (f) => ago(f.time), sortGet: (f) => f.time },
  ];
}

function ownedColumns() {
  return [
    { key: 'owner', label: 'Account', width: 120, get: (o) => labelOf(o.owner) },
    { key: 'kind', label: 'Kind', width: 90, get: (o) => KIND[o.kind] || o.kind },
    { key: 'value', label: 'Value', width: 220, cls: 'mono', title: (o) => o.value },
    { key: 'ctx', label: 'Identifies', width: 90 },
    { key: 'how', label: 'Learned from', width: 110, get: (o) => HOW[o.how] || o.how },
    { key: 'field', label: 'Field', width: 170, cls: 'mono' },
    { key: 'endpoint', label: 'Endpoint', width: 360, cls: 'mono', title: (o) => o.endpoint },
    { key: 'entry', label: '#', width: 60, html: (o) => (o.entry ? `<span class="mono">#${o.entry}</span>` : '<span class="faint">vault</span>'), sortGet: (o) => o.entry },
  ];
}

function setMode(m) {
  mode = m;
  modeSeg.querySelectorAll('button').forEach((b) => b.classList.toggle('on', b.dataset.m === m));
  table.el.hidden = m !== 'findings';
  ownedTable.el.hidden = m !== 'owned';
  chipEls.forEach((b) => (b.hidden = m !== 'findings'));
  detailWrap.hidden = m !== 'findings';
  if (m === 'owned') loadOwned(); else renderFindings();
  (m === 'owned' ? ownedTable : table).schedule();
}

// ---------------------------------------------------------------- detail

let token = 0;
async function showFinding(f) {
  selFinding = f;
  const my = ++token;
  if (!f) {
    leftPane.setEmpty('Select a finding');
    rightPane.setEmpty('');
    leftMeta.textContent = '';
    rightMeta.textContent = '';
    return;
  }
  const [a, b] = await Promise.all([getEntry(f.entry).catch(() => null), f.source_entry ? getEntry(f.source_entry).catch(() => null) : null]);
  if (my !== token) return;
  leftMeta.replaceChildren(h('b', {}, f.viewer_label), ` ${f.side === 'request' ? 'asked for' : 'received'} `, h('span', { class: 'mono iw-val' }, f.value), ` · #${f.entry}`);
  if (a) {
    const part = leftPart === 'request' ? a.request : a.response;
    if (part) {
      leftPane.setMessage(part, { title: leftPart === 'request' ? 'Request' : 'Response', url: a.url });
      leftPane.setSearch(f.value);
    } else leftPane.setEmpty('No response');
  } else leftPane.setEmpty('This exchange is no longer in History');
  if (f.source_entry && b) {
    rightMeta.replaceChildren(h('b', {}, f.owner_label), '’s ', h('span', { class: 'faint' }, HOW[f.how] || f.how), ` · #${f.source_entry}`);
    const part = rightPart === 'request' ? b.request : b.response;
    if (part) {
      rightPane.setMessage(part, { title: rightPart === 'request' ? 'Request' : 'Response', url: b.url });
      rightPane.setSearch(f.value);
    } else rightPane.setEmpty('No response');
  } else {
    rightMeta.replaceChildren(h('b', {}, f.owner_label), '’s ', h('span', { class: 'faint' }, f.source_entry ? 'exchange is gone' : 'value comes from the Accounts vault'));
    rightPane.setEmpty(f.source_entry ? 'This exchange is no longer in History' : `${f.owner_label}’s ${KIND[f.kind] || f.kind} is stored in the Accounts vault`);
  }
}

function partSeg(onPick) {
  const seg = h('div', { class: 'seg sm' }, ['response', 'request'].map((p) => h('button', { 'data-p': p, class: p === 'response' ? 'on' : '', onclick: () => { seg.querySelectorAll('button').forEach((b) => b.classList.toggle('on', b.dataset.p === p)); onPick(p); } }, p === 'response' ? 'Response' : 'Request')));
  return seg;
}

async function dismiss(f, scope) {
  try {
    await invoke('idor_dismiss', { id: f.id, scope });
    toast(scope === 'finding' ? 'Dismissed' : scope === 'value' ? `${f.value} is treated as public data from now on` : scope === 'field' ? 'This field of this endpoint is ignored from now on' : 'This endpoint is ignored from now on', 'ok', 2500);
    load();
  } catch (e) { toast(String(e), 'error'); }
}

function findingMenu(f, e) {
  contextMenu(e.clientX, e.clientY, [
    { header: `${f.viewer_label} → ${f.owner_label}: ${f.value}` },
    f.issue_id != null && { label: `Open issue #${f.issue_id}`, action: () => { emit('navigate', 'checks'); emit('checks:open-issue', f.issue_id); } },
    { label: `Send ${f.viewer_label}’s request to Repeater`, action: async () => { const x = await getEntry(f.entry); x && sendRequestToRepeater(x.target, toEditorText(x.request.raw), `IDOR ${f.viewer_label}`); } },
    f.source_entry && { label: `Compare responses (${f.viewer_label} ↔ ${f.owner_label})`, action: async () => {
      const [a, b] = await Promise.all([getEntry(f.entry), getEntry(f.source_entry)]);
      if (a?.response) sendTextToComparer(toEditorText(a.response.raw), `${f.viewer_label} · ${f.url}`);
      if (b?.response) sendTextToComparer(toEditorText(b.response.raw), `${f.owner_label} · ${f.source_endpoint}`);
    } },
    { label: 'Copy value', action: () => copyText(f.value) },
    { sep: true },
    { label: 'Dismiss this finding', action: () => dismiss(f, 'finding') },
    { label: `Expected: ignore ${f.field} on this endpoint`, action: () => dismiss(f, 'field') },
    { label: 'Expected: ignore this endpoint', action: () => dismiss(f, 'endpoint') },
    { label: `“${f.value}” is public data`, action: () => dismiss(f, 'value') },
  ]);
}

function ownedMenu(o, e) {
  contextMenu(e.clientX, e.clientY, [
    { header: `${labelOf(o.owner)}: ${o.value}` },
    { label: 'Not theirs — public / shared data', action: async () => { await invoke('idor_forget', { value: o.value }); toast('Forgotten — it will not be learned again', 'ok', 2000); loadOwned(); load(); } },
    o.entry && { label: `Open #${o.entry} in Repeater`, action: async () => { const x = await getEntry(o.entry); x && sendRequestToRepeater(x.target, toEditorText(x.request.raw), `${labelOf(o.owner)} · ${o.field}`); } },
    { label: 'Copy value', action: () => copyText(o.value) },
  ]);
}

// ---------------------------------------------------------------- init

export function init(root) {
  watchSw = toggleSwitch('Watch traffic', true, (v) => saveConfig({ enabled: v }));
  learnSw = toggleSwitch('Learn private fields with AI', true, (v) => saveConfig({ ai_learn: v }));
  confirmSw = toggleSwitch('AI double-check of weak findings', true, (v) => saveConfig({ ai_confirm: v }));
  statusEl = h('div', { class: 'iw-status' });
  hintEl = h('div', { class: 'iw-hints' });
  progEl = h('div', { class: 'iw-prog', hidden: true });
  acctEl = h('div', { class: 'iw-accts' });

  const rescanBtn = h('button', { class: 'btn sm', title: 'Run the whole History through the watcher again (after adding accounts or changing roles)', onclick: async () => {
    try { const n = await invoke('idor_rescan'); progress = { done: 0, total: n }; toast(`Rescanning ${n} exchanges`, 'ok', 2000); load(); } catch (e) { toast(String(e), 'error'); }
  } }, iconEl('refresh'), 'Rescan history');
  const resetBtn = h('button', { class: 'btn ghost sm', onclick: async () => {
    if (!(await confirmDialog('Reset the IDOR watch?', 'Learned ownership and findings are cleared (issues already raised stay in Checks). Sessions known so far are kept.', { ok: 'Reset', danger: true }))) return;
    await invoke('idor_reset');
    selFinding = null;
    showFinding(null);
    load();
  } }, iconEl('trash'), 'Reset');

  const top = h('div', { class: 'card iw-top' },
    h('div', { class: 'card-head' }, watchSw, learnSw, confirmSw, h('div', { class: 'spacer' }), progEl, rescanBtn, resetBtn),
    h('div', { class: 'card-body iw-top-body' },
      acctEl,
      h('div', { class: 'iw-side' }, statusEl, hintEl,
        h('div', { class: 'av-hint' }, 'Log in as each test account through the proxy (separate browser windows or containers) and use the app normally. Belchy tells the accounts apart by their sessions, learns what belongs to each, and flags one account receiving — or asking for — another account’s data. Nothing is sent.'))));

  // ---- findings / learned values
  modeSeg = h('div', { class: 'seg sm' },
    h('button', { 'data-m': 'findings', class: 'on', onclick: () => setMode('findings') }, 'Findings'),
    h('button', { 'data-m': 'owned', onclick: () => setMode('owned') }, 'Learned ownership'));
  chipEls = [['issue', 'Issues'], ['candidate,checking', 'Candidates'], ['rejected,dismissed,retracted', 'Set aside']].map(([k, label]) => {
    const b = h('button', { class: 'chip-toggle sm', 'data-k': k }, label, ' ', h('span', { class: 'n' }, '0'));
    b.addEventListener('click', () => {
      const ks = k.split(',');
      const on = ks.every((x) => filter.has(x));
      ks.forEach((x) => (on ? filter.delete(x) : filter.add(x)));
      renderFindings();
    });
    return b;
  });
  const searchIn = h('input', { class: 'input sm', placeholder: 'Filter: account, value, URL', spellcheck: 'false', style: { width: '220px' } });
  searchIn.addEventListener('input', debounce(() => { query = searchIn.value.trim().toLowerCase(); renderFindings(); if (mode === 'owned') ownedTable.setData(owned.filter(passOwned)); }, 150));
  countEl = h('span', { class: 'filter-summary' });
  table = new VTable({ columns: findingColumns(), sort: { key: 'time', dir: -1 }, storeKey: 'idor-findings', empty: () => (view?.findings.length ? es.noMatch() : es.idle('No findings yet', 'Browse the app as two or more test accounts. When one receives another’s data, it is listed here.', 'users')), onSelect: (f) => showFinding(f), onContext: findingMenu, rowClass: (f) => 'iw-row-' + f.state });
  ownedTable = new VTable({ columns: ownedColumns(), sort: { key: 'owner', dir: 1 }, storeKey: 'idor-owned', empty: () => (owned.length ? es.noMatch() : es.idle('Nothing learned yet', 'What belongs to which account appears here as you browse.', 'users')), onContext: ownedMenu });
  ownedTable.el.hidden = true;
  tableHost = h('div', { class: 'iw-tables' }, table.el, ownedTable.el);
  const results = h('div', { class: 'card iw-results' },
    h('div', { class: 'card-head' }, modeSeg, h('div', { class: 'sep' }), ...chipEls, h('div', { class: 'spacer' }), countEl, searchIn),
    tableHost);

  // ---- the two exchanges
  leftMeta = h('span', { class: 'iw-meta' });
  rightMeta = h('span', { class: 'iw-meta' });
  leftPane = createMessagePane({ title: 'Response', empty: 'Select a finding', storeKey: 'iw-left', renderable: true, menu: (e) => viewerMenu(e, { pane: leftPane, kind: leftPart, target: () => null }) });
  rightPane = createMessagePane({ title: 'Response', empty: 'Select a finding', storeKey: 'iw-right', renderable: true, menu: (e) => viewerMenu(e, { pane: rightPane, kind: rightPart, target: () => null }) });
  table.link(leftPane, rightPane);
  leftSeg = partSeg((p) => { leftPart = p; showFinding(selFinding); });
  rightSeg = partSeg((p) => { rightPart = p; showFinding(selFinding); });
  const lcol = h('div', { class: 'iw-col' }, h('div', { class: 'iw-colhead' }, h('span', { class: 'iw-coltitle' }, 'Viewer'), leftMeta, h('div', { class: 'spacer' }), leftSeg), leftPane.el);
  const rcol = h('div', { class: 'iw-col' }, h('div', { class: 'iw-colhead' }, h('span', { class: 'iw-coltitle' }, 'Owner'), rightMeta, h('div', { class: 'spacer' }), rightSeg), rightPane.el);
  detailWrap = h('div', { class: 'card iw-detail' }, split([lcol, rcol], { dir: 'h', key: 'iw-pair' }));

  root.append(h('div', { class: 'iw-page' }, top, split([results, detailWrap], { dir: 'v', key: 'iw-v', initial: 0.5 })));
  showFinding(null);
  load();

  listen('idor:changed', () => load());
  listen('idor:finding', () => load());
  listen('idor:progress', (p) => { progress = p; if (view) renderStatus(); if (p.finished) { progress = null; load(); } });
  listen('vault:changed', () => load());
  listen('vault:session', () => load());
  listen('project:changed', () => { selFinding = null; showFinding(null); load(); });
}

export function show() {
  load();
  if (table) (mode === 'owned' ? ownedTable : table).schedule();
}
