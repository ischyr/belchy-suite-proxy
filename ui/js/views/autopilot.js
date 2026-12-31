// Autopilot: an AI agent works one parameter of one request the way you would in Repeater — send,
// read, adapt, repeat — within a request budget and safe mode, and ends with a proven finding (its
// proof replayed once, raised as an issue) or a short account of what it tried. Runs on the left,
// the selected run's verdict + step log in the middle, the selected step's exchange below.
import { h, toast, split, statusClass, esc, toggleSwitch, confirmDialog, contextMenu, copyText, modal, fmtBytes, toEditorText } from '../util.js';
import * as es from '../emptystate.js';
import { iconEl } from '../icons.js';
import { createMessagePane } from '../editor.js';
import { VTable } from '../vtable.js';
import { invoke, listen } from '../api.js';
import { emit, on } from '../store.js';
import { getEntry, sendRequestToRepeater } from '../actions.js';
import { viewerMenu } from '../menus.js';

const GOALS = [
  ['auto', 'Anything (auto)'],
  ['sqli', 'SQL injection'],
  ['xss', 'Cross-site scripting'],
  ['ssti', 'Template injection'],
  ['cmdi', 'Command injection'],
  ['path', 'Path traversal / LFI'],
  ['ssrf', 'SSRF'],
  ['redirect', 'Open redirect'],
  ['idor', 'IDOR (the value is an id)'],
  ['nosqli', 'NoSQL injection'],
  ['xxe', 'XXE'],
];
const OUTCOME = {
  vulnerable: ['Vulnerable', 'red'],
  not_vulnerable: ['Not vulnerable', 'green'],
  inconclusive: ['Inconclusive', ''],
};

let runs = [];
let cur = null;
let selStep = null;
let listEl, headEl, verdictEl, table, reqPane, respPane, stepMeta, emptyEl, mainEl;

function originOf(t) {
  const def = t.tls ? 443 : 80;
  return `${t.tls ? 'https' : 'http'}://${t.host}${t.port !== def ? ':' + t.port : ''}`;
}

function dur(a, b) {
  const s = Math.max(0, Math.round(((b || Date.now()) - a) / 1000));
  return s < 60 ? `${s} s` : `${Math.floor(s / 60)} min ${s % 60} s`;
}

function stateTag(r) {
  if (r.state === 'running') return h('span', { class: 'tag accent ap-pulse' }, 'Running');
  if (r.state === 'error') return h('span', { class: 'tag red', title: r.error || '' }, 'Error');
  const v = r.verdict;
  if (!v) return h('span', { class: 'tag' }, r.state === 'stopped' ? 'Stopped' : '—');
  const [label, cls] = OUTCOME[v.outcome] || [v.outcome, ''];
  return h('span', { class: `tag ${cls}` }, r.state === 'stopped' && v.outcome === 'inconclusive' ? 'Stopped' : label);
}

// ---------------------------------------------------------------- runs list

function renderList() {
  listEl.replaceChildren();
  if (!runs.length) {
    listEl.append(es.note('No runs yet', 'sm'));
    return;
  }
  for (const r of runs) {
    const path = (() => { try { return new URL(r.url).pathname; } catch { return r.url; } })();
    listEl.append(h('div', { class: 'ap-item' + (cur && cur.id === r.id ? ' on' : ''), onclick: () => select(r.id), oncontextmenu: (e) => { e.preventDefault(); runMenu(r, e); } },
      h('div', { class: 'ap-item-top' }, stateTag(r), h('span', { class: 'mono ap-param' }, r.param), h('span', { class: 'faint' }, r.location), h('div', { class: 'spacer' }), h('span', { class: 'faint mono' }, `#${r.id}`)),
      h('div', { class: 'ap-item-url mono faint', title: r.url }, `${r.method} ${r.target.host}${r.target.port !== (r.target.tls ? 443 : 80) ? ':' + r.target.port : ''}${path}`),
      h('div', { class: 'ap-item-meta faint' }, `${r.used}/${r.budget} requests · ${dur(r.started, r.ended || null)}${r.verdict?.class ? ' · ' + r.verdict.class : ''}`, r.scan != null ? h('button', { class: 'linkish ap-scan', title: 'Started by the AI scan', onclick: (e) => { e.stopPropagation(); emit('navigate', 'aiscan'); setTimeout(() => emit('aiscan:open', r.scan), 60); } }, ` · AI scan #${r.scan}`) : null)));
  }
}

function runMenu(r, e) {
  contextMenu(e.clientX, e.clientY, [
    { header: `#${r.id} ${r.param}` },
    r.state === 'running' && { label: 'Stop', action: () => invoke('autopilot_stop', { id: r.id }) },
    { label: 'Run again', action: () => rerun(r.id) },
    { label: 'Delete', danger: true, action: () => remove(r.id) },
  ]);
}

async function remove(id) {
  await invoke('autopilot_delete', { id });
  runs = runs.filter((x) => x.id !== id);
  if (cur && cur.id === id) { cur = null; renderRun(); }
  renderList();
}

async function rerun(id) {
  const r = await invoke('autopilot_run', { id });
  if (!r) return;
  openDialog({ target: r.target, text: r.request, entryId: r.source_entry, preset: { location: r.location, name: r.param, goal: r.goal, budget: r.budget, safe: r.safe, hint: r.hint } });
}

async function select(id) {
  cur = await invoke('autopilot_run', { id }).catch(() => null);
  selStep = null;
  renderList();
  renderRun();
}

// ---------------------------------------------------------------- one run

function renderRun() {
  const r = cur;
  emptyEl.hidden = !!r;
  mainEl.hidden = !r;
  if (!r) return;
  headEl.replaceChildren(
    stateTag(r),
    h('span', { class: 'ap-title' }, h('span', { class: 'mono' }, r.param), h('span', { class: 'faint' }, ` in the ${r.location} · `), h('span', { class: 'mono' }, `${r.method} ${r.url}`)),
    h('div', { class: 'spacer' }),
    h('span', { class: 'ap-meta faint' }, `${r.model} · ${r.used}/${r.budget} requests · ${r.tokens.toLocaleString()} tokens${r.cost != null ? ` · $${r.cost.toFixed(3)}` : ''} · ${r.safe ? 'safe mode' : 'safe mode off'} · ${dur(r.started, r.ended || null)}`),
    r.state === 'running' ? h('button', { class: 'btn sm danger', onclick: () => invoke('autopilot_stop', { id: r.id }) }, iconEl('stop'), 'Stop') : h('button', { class: 'btn sm', onclick: () => rerun(r.id) }, iconEl('repeat'), 'Run again'),
    h('button', { class: 'btn ghost sm icon', title: 'Delete this run', onclick: async () => { if (await confirmDialog('Delete this run?', 'Its log is removed. The requests stay in History and any issue stays in Checks.', { ok: 'Delete', danger: true })) remove(r.id); } }, iconEl('trash')));

  verdictEl.replaceChildren();
  const v = r.verdict;
  if (r.state === 'error') {
    verdictEl.append(h('div', { class: 'ap-verdict err' }, iconEl('alert'), h('span', {}, r.error || 'The run failed.')));
  } else if (!v) {
    const last = r.steps[r.steps.length - 1];
    verdictEl.append(h('div', { class: 'ap-verdict quiet' }, h('span', {}, r.state === 'running' ? `Working… ${last ? `step ${last.n}: ${last.why}` : 'sending the baseline'}` : '—')));
  } else {
    const [label, cls] = OUTCOME[v.outcome] || [v.outcome, ''];
    const poc = r.steps.find((s) => s.n === v.poc_step);
    verdictEl.append(h('div', { class: `ap-verdict ${v.outcome}` },
      h('div', { class: 'ap-vhead' },
        h('span', { class: `tag ${cls}` }, label),
        v.class ? h('b', {}, v.class) : null,
        v.severity && v.outcome === 'vulnerable' ? h('span', { class: `sev sev-${v.severity}` }, v.severity) : null,
        v.reproduced != null ? h('span', { class: `tag ${v.reproduced ? 'green' : 'orange'}`, title: 'The proof of concept was replayed once' }, v.reproduced ? 'Reproduced' : 'Did not reproduce') : null,
        h('div', { class: 'spacer' }),
        v.issue_id != null ? h('button', { class: 'btn sm', onclick: () => { emit('navigate', 'checks'); emit('checks:open-issue', v.issue_id); } }, `Issue #${v.issue_id}`) : null,
        poc && poc.entry != null ? h('button', { class: 'btn sm', onclick: async () => { const x = await getEntry(poc.entry); x && sendRequestToRepeater(x.target, toEditorText(x.request.raw), `PoC ${r.param}`); } }, iconEl('repeater'), 'PoC to Repeater') : null),
      v.title ? h('div', { class: 'ap-vtitle' }, v.title) : null,
      v.summary ? h('p', { class: 'ap-vsum' }, v.summary) : null,
      v.poc_payload ? h('div', { class: 'ap-vkv' }, h('span', { class: 'faint' }, 'Proof of concept '), h('span', { class: 'mono' }, v.poc_payload), v.poc_step ? h('span', { class: 'faint' }, ` (step ${v.poc_step})`) : null) : null,
      v.evidence?.length ? h('div', { class: 'ap-vkv' }, h('span', { class: 'faint' }, 'Evidence '), v.evidence.map((n) => h('button', { class: 'linkish', onclick: () => pickStep(n) }, `step ${n}`))) : null,
      v.tried?.length ? h('div', { class: 'ap-vkv' }, h('span', { class: 'faint' }, 'Tried '), h('span', {}, v.tried.join(' · '))) : null));
  }
  const keep = selStep;
  table.setData(r.steps.map((s) => ({ ...s, id: s.n })));
  if (keep != null) table.select(keep, false);
  else if (r.steps.length) { const last = r.steps[r.steps.length - 1]; if (r.state !== 'running') showStep(null); else showStep(last); }
}

function pickStep(n) {
  const s = cur?.steps.find((x) => x.n === n);
  if (!s) return;
  selStep = n;
  table.select(n, false);
  showStep(s);
}

let token = 0;
async function showStep(s) {
  const my = ++token;
  if (!s) {
    reqPane.setEmpty('Select a step');
    respPane.setEmpty('');
    stepMeta.textContent = '';
    return;
  }
  stepMeta.replaceChildren(h('b', {}, `Step ${s.n}`), ` · ${s.why || s.kind}`);
  if (s.entry == null) {
    reqPane.setEmpty(s.kind === 'blocked' ? `Not sent — ${s.note}` : s.note || 'No request');
    respPane.setEmpty('No response');
    return;
  }
  const e = await getEntry(s.entry).catch(() => null);
  if (my !== token) return;
  if (!e) { reqPane.setEmpty('This request is no longer in History'); respPane.setEmpty('No response'); return; }
  reqPane.setMessage(e.request, { title: 'Request', meta: fmtBytes(e.request.size) });
  if (s.payload) reqPane.setSearch(s.payload);
  if (e.response) {
    respPane.setMessage(e.response, { title: 'Response', meta: `${e.summary.status ?? ''} · ${fmtBytes(e.response.size)}`, url: e.url, reflectFrom: toEditorText(e.request.raw) });
    if (s.payload && s.reflected) respPane.setSearch(s.payload);
  } else respPane.setEmpty(s.error || 'No response', !!s.error);
}

function stepColumns() {
  return [
    { key: 'n', label: '#', width: 40, cls: 'mono' },
    { key: 'kind', label: 'Kind', width: 72, html: (s) => `<span class="ap-kind ap-k-${s.kind}">${esc(s.kind)}</span>` },
    { key: 'why', label: 'Why', width: 300, title: (s) => s.why },
    { key: 'payload', label: 'Payload', width: 260, cls: 'mono', title: (s) => s.payload },
    { key: 'status', label: 'Status', width: 56, html: (s) => (s.status != null ? `<span class="${statusClass(s.status)}">${s.status}</span>` : s.error ? '<span class="red">error</span>' : '') },
    { key: 'delta', label: 'Δ length', width: 72, align: 'right', html: (s) => (s.length == null ? '' : s.delta ? `<span class="${Math.abs(s.delta) > 0 ? 'ap-delta' : ''}">${s.delta > 0 ? '+' : ''}${s.delta}</span>` : '<span class="faint">0</span>'), sortGet: (s) => s.delta },
    { key: 'ms', label: 'Time', width: 64, align: 'right', html: (s) => (s.ms == null ? '' : `${s.ms} ms`) },
    { key: 'note', label: 'What changed', width: 320, html: (s) => {
      const sig = (s.signals || []).map((x) => `<span class="tag red">${esc(x)}</span>`).join(' ');
      const refl = s.reflected ? `<span class="tag orange">reflected ${esc(s.reflected)}</span>` : '';
      const rest = s.kind === 'blocked' ? `<span class="faint">${esc(s.note)}</span>` : s.signals?.length || s.reflected ? '' : `<span class="faint">${esc(s.note)}</span>`;
      return `${sig} ${refl} ${rest}`;
    }, title: (s) => s.note },
  ];
}

// ---------------------------------------------------------------- start dialog

/** Opens the "Autopilot a parameter" dialog for a request. */
async function openDialog({ target, text, entryId = null, selection = '', preset = null }) {
  if (!target || !text) return toast('No request to work on', 'error');
  let pts = [];
  try { pts = await invoke('autopilot_points', { request: text }); } catch (e) { return toast(String(e), 'error'); }
  if (!pts.length) return toast('This request has no parameters to work on', 'info');
  let cfg = null;
  try { cfg = await invoke('assistant_config'); } catch { /* */ }
  const agent = cfg?.resolved?.agent;

  let pick = 0;
  if (preset) {
    const i = pts.findIndex((p) => p.location === preset.location && p.name === preset.name);
    if (i >= 0) pick = i;
  } else if (selection && selection.trim()) {
    const sel = selection.trim();
    const i = pts.findIndex((p) => p.value === sel) >= 0 ? pts.findIndex((p) => p.value === sel) : pts.findIndex((p) => p.name === sel || (p.value && p.value.includes(sel)));
    if (i >= 0) pick = i;
  }
  const rows = pts.map((p, i) => {
    const rb = h('input', { type: 'radio', name: 'ap-point', value: String(i) });
    rb.checked = i === pick;
    rb.addEventListener('change', () => { pick = i; });
    return h('label', { class: 'ap-prow' }, rb, h('span', { class: 'ap-ploc' }, p.location), h('span', { class: 'mono ap-pname' }, p.name), h('span', { class: 'mono ap-pval', title: p.value }, p.value.length > 80 ? p.value.slice(0, 80) + '…' : p.value || '(empty)'));
  });
  const goalSel = h('select', { class: 'select' }, GOALS.map(([v, l]) => h('option', { value: v }, l)));
  goalSel.value = preset?.goal || 'auto';
  const budgetIn = h('input', { class: 'input', type: 'number', min: '5', max: '200', value: String(preset?.budget || 30), style: { width: '90px' } });
  const safeSw = toggleSwitch('Safe mode', preset ? preset.safe : true, () => {});
  const hintIn = h('textarea', { class: 'input ap-hint', rows: '2', spellcheck: 'false', placeholder: 'What you know or suspect (optional), e.g. “MySQL behind it”, “the WAF blocks <script”' });
  hintIn.value = preset?.hint || '';
  const first = (text.split('\n')[0] || '').trim();
  const body = h('div', { class: 'ap-dlg' },
    h('div', { class: 'ap-dlg-req mono' }, `${originOf(target)}  ${first}`),
    h('div', { class: 'ap-dlg-label' }, 'Parameter'),
    h('div', { class: 'ap-points' }, rows),
    h('div', { class: 'ap-dlg-grid' },
      h('label', { class: 'field' }, h('span', {}, 'Look for'), goalSel),
      h('label', { class: 'field' }, h('span', {}, 'Request budget'), budgetIn),
      h('div', { class: 'field' }, h('span', {}, ' '), safeSw)),
    h('div', { class: 'faint ap-dlg-note' }, 'Safe mode refuses payloads that change or destroy data (DROP, DELETE, rm, …) and delays over 10 s. Every request is recorded in History (cyan).'),
    hintIn,
    h('div', { class: 'ap-dlg-model' }, iconEl('spark'), agent && agent[1] ? h('span', {}, 'Agent model: ', h('b', {}, `${agent[0]} · ${agent[1]}`)) : h('span', { class: 'iw-warn' }, 'No model is set for agent jobs.'),
      h('a', { href: '#', onclick: (e) => { e.preventDefault(); close(); emit('navigate', 'assistant'); emit('assistant:panel', 'setup'); } }, 'Model routing')));
  const close = modal({
    title: 'Autopilot a parameter',
    width: 720,
    body,
    actions: [
      { label: 'Cancel', action: (c) => c() },
      { label: 'Start', cls: 'primary', action: async (c) => {
        const spec = { target, request: text, point: pick, goal: goalSel.value, budget: Math.min(200, Math.max(5, +budgetIn.value || 30)), safe: safeSw.get(), hint: hintIn.value, source_entry: entryId };
        try {
          const id = await invoke('autopilot_start', { spec });
          c();
          emit('navigate', 'autopilot');
          setTimeout(() => select(id), 50);
        } catch (e) { toast(String(e), 'error', 9000); }
      } },
    ],
  });
}

// ---------------------------------------------------------------- init

export function init(root) {
  listEl = h('div', { class: 'ap-list' });
  const left = h('div', { class: 'card ap-left' },
    h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Runs'), h('div', { class: 'spacer' })),
    listEl);
  headEl = h('div', { class: 'card-head ap-head' });
  verdictEl = h('div', { class: 'ap-vwrap' });
  table = new VTable({ columns: stepColumns(), sort: { key: 'n', dir: 1 }, storeKey: 'autopilot-steps', empty: () => (cur?.state === 'running' ? es.busy('The first step is on its way.') : es.done('No steps', 'The run ended before its first request.')), onSelect: (s) => { selStep = s.n; showStep(s); }, rowClass: (s) => 'ap-row-' + s.kind + (s.signals?.length ? ' ap-row-sig' : '') });
  stepMeta = h('span', { class: 'iw-meta' });
  reqPane = createMessagePane({ title: 'Request', empty: 'Select a step', storeKey: 'ap-req', menu: (e) => viewerMenu(e, { pane: reqPane, kind: 'request', pair: () => respPane, target: () => cur?.target }) });
  respPane = createMessagePane({ title: 'Response', empty: 'Select a step', storeKey: 'ap-resp', renderable: true, menu: (e) => viewerMenu(e, { pane: respPane, kind: 'response', pair: () => reqPane, target: () => cur?.target }) });
  table.link(reqPane, respPane);
  const steps = h('div', { class: 'card ap-steps' }, h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Steps'), h('div', { class: 'spacer' })), table.el);
  const detail = h('div', { class: 'card ap-detail' }, h('div', { class: 'card-head' }, stepMeta), split([reqPane.el, respPane.el], { dir: 'h', key: 'ap-msg' }));
  mainEl = h('div', { class: 'ap-main' }, h('div', { class: 'card ap-runcard' }, headEl, verdictEl), split([steps, detail], { dir: 'v', key: 'ap-v', initial: 0.5 }));
  emptyEl = h('div', { class: 'card ap-empty' }, es.note(es.idle('Not started yet',
    ['Right-click a request in History, Repeater or any request editor › ', h('b', {}, 'Autopilot a parameter…'), '. The agent works that one parameter within a request budget and ends with a proven finding or what it tried.'], 'pilot')));
  root.append(h('div', { class: 'ap-page' }, split([left, h('div', { class: 'ap-right' }, emptyEl, mainEl)], { dir: 'h', key: 'ap-h', initial: 0.22 })));
  renderRun();
  load();

  listen('autopilot:run', (r) => {
    const i = runs.findIndex((x) => x.id === r.id);
    const slim = { ...r, steps: [], request: '' };
    if (i >= 0) runs[i] = slim; else runs.unshift(slim);
    renderList();
    if (cur && cur.id === r.id) {
      cur = r;
      renderRun();
    }
  });
  listen('project:changed', () => { cur = null; renderRun(); load(); });
  on('autopilot:new', (a) => openDialog(a));
  on('autopilot:open', async (id) => { await load(); select(id); });
}

async function load() {
  try { runs = await invoke('autopilot_runs'); } catch { runs = []; }
  renderList();
}

export function show() {
  load();
  if (table) table.schedule();
}
