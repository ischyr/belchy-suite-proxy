// AI scan: the model looks at each in-scope request, decides what is worth checking (OWASP Top 10
// 2021) and checks it — each planned test runs as an Autopilot run (safe mode, request budget,
// proof replayed, issue raised only when proven). Endpoints arrive automatically while Auto is on
// (new in-scope endpoints seen by the proxy) or by hand: right-click a request › AI scan.
// Left: scanned endpoints. Right: the selected endpoint's plan, results, observations, follow-ups.
import { h, toast, split, esc, toggleSwitch, confirmDialog, contextMenu, toEditorText } from '../util.js';
import * as es from '../emptystate.js';
import { iconEl } from '../icons.js';
import { invoke, listen } from '../api.js';
import { emit, on } from '../store.js';
import { sendRequestToRepeater } from '../actions.js';

const OWASP = {
  A01: 'Broken Access Control',
  A02: 'Cryptographic Failures',
  A03: 'Injection',
  A04: 'Insecure Design',
  A05: 'Security Misconfiguration',
  A06: 'Vulnerable and Outdated Components',
  A07: 'Identification and Authentication Failures',
  A08: 'Software and Data Integrity Failures',
  A09: 'Security Logging and Monitoring Failures',
  A10: 'Server-Side Request Forgery',
};
const GOAL = { auto: 'Anything', sqli: 'SQL injection', xss: 'XSS', ssti: 'Template injection', cmdi: 'Command injection', path: 'Path traversal', ssrf: 'SSRF', redirect: 'Open redirect', idor: 'IDOR', nosqli: 'NoSQL injection', xxe: 'XXE' };
const STATE = {
  queued: ['Queued', ''],
  planning: ['Planning', 'accent as-pulse'],
  testing: ['Testing', 'accent as-pulse'],
  done: ['Done', ''],
  skipped: ['Skipped', 'orange'],
  stopped: ['Stopped', ''],
  error: ['Error', 'red'],
};

let rows = [];
let status = null;
let cur = null;
let filter = '';
let agentModel = null;
const progress = new Map(); // autopilot run id -> { used, budget, state }
let listEl, headEl, bodyEl, emptyEl, mainEl, barEl, statsEl, searchIn;
let autoSw, safeSw, methodsSel, testsIn, budgetIn, modelEl;

function loadModel() {
  return invoke('assistant_config').then((c) => {
    agentModel = c?.resolved?.agent;
    modelEl.textContent = agentModel && agentModel[1] ? `Agent model: ${agentModel[0]} · ${agentModel[1]}` : 'No agent model set';
    modelEl.classList.toggle('iw-warn', !(agentModel && agentModel[1]));
  }).catch(() => {});
}

function pathOf(url) {
  try { const u = new URL(url); return u.pathname + (u.search ? '?…' : ''); } catch { return url; }
}

function owaspTag(id, extra = '') {
  return h('span', { class: 'tag as-owasp ' + extra, title: `OWASP Top 10 2021 — ${id} ${OWASP[id] || ''}` }, id);
}

function stateTag(r) {
  const [label, cls] = STATE[r.state] || [r.state, ''];
  if (r.state === 'done' && r.found) return h('span', { class: 'tag red' }, `${r.found} found`);
  return h('span', { class: 'tag ' + cls, title: r.error || r.skip_reason || '' }, label);
}

// ---------------------------------------------------------------- toolbar

function renderBar() {
  if (!status) return;
  const c = status.config;
  autoSw.set(c.auto);
  safeSw.set(c.safe);
  methodsSel.value = c.all_methods ? 'all' : 'get';
  if (document.activeElement !== testsIn) testsIn.value = String(c.max_tests);
  if (document.activeElement !== budgetIn) budgetIn.value = String(c.test_budget);
  const bits = [];
  if (status.current != null) bits.push(h('span', { class: 'tag accent as-pulse' }, 'Working'));
  bits.push(h('span', {}, h('b', {}, String(status.queued)), ' queued'));
  bits.push(h('span', {}, h('b', {}, String(status.done)), ' done'));
  bits.push(h('span', { class: status.found ? 'as-found' : '' }, h('b', {}, String(status.found)), ' proven'));
  statsEl.replaceChildren(...bits);
  barEl.querySelector('.as-scope-warn').hidden = status.scope_ok;
}

async function saveConfig(patch) {
  if (!status) return;
  const config = { ...status.config, ...patch };
  try {
    status = await invoke('aiscan_config_set', { config });
    renderBar();
  } catch (e) {
    toast(String(e), 'error');
    renderBar();
  }
}

// ---------------------------------------------------------------- list

function renderList() {
  listEl.replaceChildren();
  const q = filter.trim().toLowerCase();
  const shown = q ? rows.filter((r) => `${r.method} ${r.url} ${r.summary} ${r.owasp.join(' ')} ${r.state}`.toLowerCase().includes(q)) : rows;
  if (!shown.length) {
    listEl.append(es.note(rows.length ? es.noMatch('') : 'Nothing scanned yet', 'sm'));
    return;
  }
  for (const r of shown) {
    listEl.append(h('div', { class: 'as-item' + (cur && cur.id === r.id ? ' on' : ''), onclick: () => select(r.id), oncontextmenu: (e) => { e.preventDefault(); itemMenu(r, e); } },
      h('div', { class: 'as-item-top' },
        stateTag(r),
        h('span', { class: 'as-method' }, r.method),
        h('span', { class: 'mono as-path', title: r.url }, pathOf(r.url)),
        h('div', { class: 'spacer' }),
        r.origin === 'manual' ? h('span', { class: 'faint', title: 'Added by hand' }, 'manual') : null),
      h('div', { class: 'as-item-meta' },
        h('span', { class: 'faint as-host' }, r.host),
        r.tests ? h('span', { class: 'faint' }, `${r.tests_done}/${r.tests} tests`) : null,
        r.observations ? h('span', { class: 'faint' }, `${r.observations} obs.`) : null,
        h('div', { class: 'spacer' }),
        ...r.owasp.slice(0, 4).map((o) => owaspTag(o, 'sm')))));
  }
}

function itemMenu(r, e) {
  const running = ['queued', 'planning', 'testing'].includes(r.state);
  contextMenu(e.clientX, e.clientY, [
    { header: `${r.method} ${pathOf(r.url)}` },
    running ? { label: 'Stop', action: () => invoke('aiscan_stop', { id: r.id }) } : { label: 'Scan again', action: () => rescan(r.id) },
    { label: 'Delete', danger: true, disabled: r.state === 'planning' || r.state === 'testing', action: () => remove(r.id) },
  ]);
}

async function rescan(id) {
  try {
    const n = await invoke('aiscan_rescan', { id });
    toast('Queued again', 'ok', 1500);
    await load();
    select(n);
  } catch (e) { toast(String(e), 'error', 8000); }
}

async function remove(id) {
  await invoke('aiscan_delete', { id });
  if (cur && cur.id === id) { cur = null; renderItem(); }
  await load();
}

async function select(id) {
  cur = await invoke('aiscan_get', { id }).catch(() => null);
  renderList();
  renderItem();
}

let refreshTimer = null;
function refreshCur() {
  if (!cur || refreshTimer) return;
  refreshTimer = setTimeout(async () => {
    refreshTimer = null;
    if (!cur) return;
    const x = await invoke('aiscan_get', { id: cur.id }).catch(() => null);
    if (x && cur && x.id === cur.id) { cur = x; renderItem(); }
  }, 250);
}

// ---------------------------------------------------------------- one endpoint

function testResult(t) {
  const p = t.run != null ? progress.get(t.run) : null;
  if (t.state === 'pending') return h('span', { class: 'faint' }, 'waiting');
  if (t.state === 'running') return h('span', { class: 'tag accent as-pulse' }, p ? `running ${p.used}/${p.budget}` : 'running');
  if (t.state === 'error') return h('span', { class: 'tag red', title: t.error || '' }, 'error');
  if (t.state === 'skipped' && !t.outcome) return h('span', { class: 'faint' }, 'skipped');
  if (t.outcome === 'vulnerable') return h('span', { class: 'row as-res' }, h('span', { class: 'tag red' }, 'Vulnerable'), t.severity ? h('span', { class: `sev sev-${t.severity}` }, t.severity) : null, t.reproduced === false ? h('span', { class: 'tag orange', title: 'The proof did not reproduce on replay' }, 'not reproduced') : null);
  if (t.outcome === 'not_vulnerable') return h('span', { class: 'tag green' }, 'Not vulnerable');
  return h('span', { class: 'tag' }, 'Inconclusive');
}

function renderItem() {
  const r = cur;
  emptyEl.hidden = !!r;
  mainEl.hidden = !r;
  if (!r) return;
  const running = ['queued', 'planning', 'testing'].includes(r.state);
  const cost = r.cost != null ? ` · $${r.cost.toFixed(3)}` : '';
  headEl.replaceChildren(
    stateTag({ ...r, found: r.tests.filter((t) => t.outcome === 'vulnerable').length }),
    h('span', { class: 'as-method' }, r.method),
    h('span', { class: 'mono as-url', title: r.url }, r.url),
    h('div', { class: 'spacer' }),
    h('span', { class: 'faint as-meta' }, `${r.model || '—'} · ${r.tokens.toLocaleString()} tokens${cost}`),
    running
      ? h('button', { class: 'btn sm danger', onclick: () => invoke('aiscan_stop', { id: r.id }) }, iconEl('stop'), 'Stop')
      : h('button', { class: 'btn sm', onclick: () => rescan(r.id) }, iconEl('repeat'), 'Scan again'),
    h('button', { class: 'btn ghost sm', title: 'Open the request in Repeater', onclick: () => sendRequestToRepeater(r.target, toEditorText(r.request), `${r.method} ${pathOf(r.url)}`) }, iconEl('repeater'), 'Repeater'),
    h('button', { class: 'btn ghost sm icon', title: 'Delete', disabled: r.state === 'planning' || r.state === 'testing', onclick: async () => { if (await confirmDialog('Delete this scan?', 'Its plan and results are removed. Requests stay in History, issues in Checks, runs on the Autopilot page.', { ok: 'Delete', danger: true })) remove(r.id); } }, iconEl('trash')));

  bodyEl.replaceChildren();
  const lead = [];
  if (r.summary) lead.push(h('div', { class: 'as-summary' }, r.summary));
  if (r.state === 'queued') lead.push(h('div', { class: 'as-note faint' }, 'Waiting in the queue: endpoints are planned one at a time.'));
  if (r.state === 'planning') lead.push(h('div', { class: 'as-note' }, h('span', { class: 'tag accent as-pulse' }, 'Planning'), ' The model is reading the request and choosing what to test…'));
  if (r.skip_reason) lead.push(h('div', { class: 'as-note as-skip' }, iconEl('alert'), h('span', {}, h('b', {}, 'Not replayed: '), r.skip_reason)));
  if (r.error) lead.push(h('div', { class: 'as-note as-err' }, iconEl('alert'), h('span', {}, r.error)));
  if (lead.length) bodyEl.append(h('div', { class: 'as-lead' }, lead));

  // tests
  const tests = h('div', { class: 'as-sec' }, h('div', { class: 'as-sec-head' }, h('b', {}, 'Tests'), h('span', { class: 'faint' }, r.tests.length ? ` ${r.tests.length} planned · each runs as an Autopilot run in ${status?.config.safe === false ? 'normal' : 'safe'} mode` : '')));
  if (!r.tests.length) {
    tests.append(h('div', { class: 'faint as-none' }, r.state === 'queued' || r.state === 'planning' ? '—' : 'No parameter tests: the model found nothing worth probing automatically here.'));
  } else {
    const tb = h('tbody');
    for (const t of r.tests) {
      tb.append(h('tr', { class: t.outcome === 'vulnerable' ? 'as-vuln' : '' },
        h('td', {}, t.owasp ? owaspTag(t.owasp) : h('span', { class: 'faint' }, '—')),
        h('td', { class: 'mono as-param', title: `${t.location} ${t.param}` }, h('span', { class: 'faint' }, t.location + ' '), t.param),
        h('td', {}, GOAL[t.goal] || t.goal),
        h('td', { class: 'as-why' }, t.why, t.summary ? h('div', { class: 'as-tsum faint' }, (t.class ? t.class + ': ' : '') + t.summary) : null),
        h('td', {}, testResult(t)),
        h('td', { class: 'as-acts' },
          t.issue != null ? h('button', { class: 'btn sm', onclick: () => { emit('navigate', 'checks'); emit('checks:open-issue', t.issue); } }, `Issue #${t.issue}`) : null,
          t.run != null ? h('button', { class: 'btn ghost sm', title: 'Open its step log on the Autopilot page', onclick: () => { emit('navigate', 'autopilot'); setTimeout(() => emit('autopilot:open', t.run), 60); } }, `Run #${t.run}`) : null)));
    }
    tests.append(h('table', { class: 'as-table' }, h('thead', {}, h('tr', {}, ['OWASP', 'Parameter', 'Looks for', 'Why', 'Result', ''].map((x) => h('th', {}, x)))), tb));
  }
  bodyEl.append(tests);

  // observations
  if (r.observations.length) {
    const obs = h('div', { class: 'as-sec' }, h('div', { class: 'as-sec-head' }, h('b', {}, 'Observations'), h('span', { class: 'faint' }, ' seen in the captured exchange; not proven by a probe')));
    r.observations.forEach((o, n) => {
      obs.append(h('div', { class: 'as-obs' },
        h('div', { class: 'as-obs-top' },
          o.owasp ? owaspTag(o.owasp) : null,
          h('span', { class: `sev sev-${o.severity}` }, o.severity),
          h('b', {}, o.title),
          h('div', { class: 'spacer' }),
          o.issue != null
            ? h('button', { class: 'btn sm', onclick: () => { emit('navigate', 'checks'); emit('checks:open-issue', o.issue); } }, `Issue #${o.issue}`)
            : h('button', { class: 'btn ghost sm', title: 'Raise it as a tentative issue with this exchange as evidence', onclick: async () => {
              try { await invoke('aiscan_raise', { id: r.id, n }); toast('Issue raised', 'ok', 1500); refreshCur(); } catch (e) { toast(String(e), 'error'); }
            } }, 'Raise issue')),
        o.detail ? h('div', { class: 'as-obs-detail' }, o.detail) : null));
    });
    bodyEl.append(obs);
  }

  // manual follow-ups
  if (r.manual.length) {
    bodyEl.append(h('div', { class: 'as-sec' }, h('div', { class: 'as-sec-head' }, h('b', {}, 'For you to try'), h('span', { class: 'faint' }, ' needs a human, a second account or a flow')),
      h('ul', { class: 'as-manual' }, r.manual.map((m) => h('li', {}, m)))));
  }
}

// ---------------------------------------------------------------- init

export function init(root) {
  autoSw = toggleSwitch('Auto-scan new in-scope endpoints', false, (v) => saveConfig({ auto: v }));
  safeSw = toggleSwitch('Safe mode', true, async (v) => {
    if (!v && !(await confirmDialog('Turn safe mode off?', 'Tests may then send payloads that change or delete data on the target (only when nothing else proves the issue). Keep it on for live systems.', { ok: 'Turn off', danger: true }))) { safeSw.set(true); return; }
    saveConfig({ safe: v });
  });
  methodsSel = h('select', { class: 'select sm', title: 'Which requests Auto scans. Tests replay the request many times: POST / PUT / PATCH / DELETE may create or change data.', onchange: () => saveConfig({ all_methods: methodsSel.value === 'all' }) },
    h('option', { value: 'get' }, 'GET only'), h('option', { value: 'all' }, 'All methods'));
  testsIn = h('input', { class: 'input sm', type: 'number', min: '1', max: '8', style: { width: '54px' }, onchange: () => saveConfig({ max_tests: Math.min(8, Math.max(1, +testsIn.value || 4)) }) });
  budgetIn = h('input', { class: 'input sm', type: 'number', min: '5', max: '60', style: { width: '58px' }, onchange: () => saveConfig({ test_budget: Math.min(60, Math.max(5, +budgetIn.value || 15)) }) });
  statsEl = h('div', { class: 'as-stats' });
  modelEl = h('span', { class: 'faint as-model', title: 'Planning and tests use the model routed for agent jobs (Assistant › Setup › Model routing)' });
  barEl = h('div', { class: 'toolbar as-bar' },
    autoSw,
    h('label', { class: 'as-opt', title: 'Most tests planned per endpoint' }, h('span', { class: 'faint' }, 'Tests'), testsIn),
    h('label', { class: 'as-opt', title: 'Requests each test may send' }, h('span', { class: 'faint' }, 'Requests / test'), budgetIn),
    methodsSel,
    safeSw,
    h('div', { class: 'sep' }),
    statsEl,
    h('span', { class: 'as-scope-warn tag orange', hidden: true, title: 'The AI scan only works on in-scope hosts' }, 'Scope is empty: add targets in Scope'),
    h('div', { class: 'spacer' }),
    modelEl,
    h('button', { class: 'btn ghost sm', title: 'Stop the endpoint being tested, drop the queue and turn Auto off', onclick: () => invoke('aiscan_stop_all').then(load) }, iconEl('stop'), 'Stop all'),
    h('button', { class: 'btn ghost sm', title: 'Remove finished scans from the list', onclick: async () => { if (await confirmDialog('Clear finished scans?', 'Queued and running ones stay. Issues and Autopilot runs are kept.', { ok: 'Clear' })) { await invoke('aiscan_clear'); cur = null; renderItem(); load(); } } }, iconEl('trash'), 'Clear'));

  searchIn = h('input', { class: 'input sm as-search', placeholder: 'Filter: path, OWASP id, state…', oninput: () => { filter = searchIn.value; renderList(); } });
  listEl = h('div', { class: 'as-list' });
  const left = h('div', { class: 'card as-left' }, h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Endpoints'), h('div', { class: 'spacer' }), searchIn), listEl);
  headEl = h('div', { class: 'card-head as-head' });
  bodyEl = h('div', { class: 'as-body' });
  mainEl = h('div', { class: 'card as-main' }, headEl, bodyEl);
  emptyEl = h('div', { class: 'card ap-empty as-empty' },
    es.note(es.idle('Not started yet', [
      h('p', {}, 'The AI scan looks at each in-scope request, decides what is worth checking (OWASP Top 10) and checks it. Each test runs as an Autopilot run in safe mode, within a request budget, and an issue is raised only when the proof replays.'),
      h('p', {}, 'Turn on ', h('b', {}, 'Auto-scan'), ' to scan new in-scope endpoints as you browse (GET only unless you allow more; logout, payment and delete-like paths are skipped), or right-click any request › ', h('b', {}, 'AI scan this request'), '.')], 'spark')));
  root.append(h('div', { class: 'as-page' }, barEl, split([left, h('div', { class: 'as-right' }, emptyEl, mainEl)], { dir: 'h', key: 'as-h', initial: 0.3 })));
  renderItem();

  loadModel();
  load();

  listen('aiscan:item', (r) => {
    const i = rows.findIndex((x) => x.id === r.id);
    if (i >= 0) rows[i] = r; else rows.unshift(r);
    renderList();
    if (cur && cur.id === r.id) refreshCur();
  });
  listen('aiscan:status', (s) => { status = s; renderBar(); });
  listen('aiscan:changed', () => load());
  listen('autopilot:run', (r) => {
    if (r.scan == null) return;
    progress.set(r.id, { used: r.used, budget: r.budget, state: r.state });
    if (cur && cur.id === r.scan) renderItem();
  });
  listen('project:changed', () => { cur = null; renderItem(); load(); });
  on('aiscan:open', (id) => select(id));
}

async function load() {
  try { [rows, status] = await Promise.all([invoke('aiscan_list'), invoke('aiscan_status')]); } catch { rows = []; }
  renderBar();
  renderList();
  if (cur) refreshCur();
}

export function show() {
  load();
  if (modelEl) loadModel();
}
