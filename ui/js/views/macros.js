// Macros (like Burp Pro): collect requests, arrange them into a flow of repeated steps,
// carry cookies and extracted values ({{csrf}}) between them, run the flow and inspect every
// request/response. Intruder can run a macro every N requests (Session handling).
import { sidePanels } from '../inspector.js';
import { h, toast, split, debounce, parseUrlTarget, toggleSwitch, contextMenu, formDialog, confirmDialog, statusClass, fmtBytes, esc, modal, toEditorText } from '../util.js';
import * as es from '../emptystate.js';
import { iconEl, icon } from '../icons.js';
import { createEditorPane, createMessagePane } from '../editor.js';
import { VTable } from '../vtable.js';
import { invoke, listen } from '../api.js';
import { on } from '../store.js';
import { sendRequestToRepeater, sendRequestToIntruder } from '../actions.js';
import { requestEditorMenu, viewerMenu } from '../menus.js';
import { allMacros, getMacro, activeMacroId, setActiveMacro, saveMacros, blankMacro, uid, macroTotal, macroDef } from '../macrostore.js';
import { createActionsPanel, actionsToggle, allActions, actionById, mergeSessionVars } from '../customactions.js';

let macro = null; // the macro being edited
let selReq = null; // id of the request shown in the editor
let mode = 'build';
let run = null; // { id, total, done, rows, finished, error, vars, cookies, macroName }

let macroSel, modeSeg, subviews, runBtn, stopBtn, totalTag, resultsBadge;
let reqList, reqCount, flowList, loopsIn, flowSummary, optsRow;
let edPane, schemeSel, hostIn, portIn, varsList, emptyEditor, editorWrap;
let table, reqView, respView, progressBar, progressText, sessionBtn, runError, hooksRow, actions, autoBtn;

const save = debounce(() => saveMacros(), 300);
const reqById = (id) => macro && macro.requests.find((r) => r.id === id);
const reqLabel = (r) => `R${macro.requests.indexOf(r) + 1}`;
const firstLine = (text) => (text || '').split('\n', 1)[0];
const shortReq = (r) => {
  const [m, p] = firstLine(r.text).split(' ');
  return `${m || ''} ${p || ''}`.trim();
};

// ---------------------------------------------------------------- macro list
function ensureMacro() {
  let list = allMacros();
  if (!list.length) {
    list.push(blankMacro('Macro 1'));
    saveMacros();
    list = allMacros();
  }
  macro = getMacro(activeMacroId()) || list[0];
  setActiveMacro(macro.id);
}

function renderMacroSel() {
  macroSel.textContent = '';
  for (const m of allMacros()) macroSel.append(h('option', { value: m.id }, m.name));
  macroSel.value = macro.id;
}

function selectMacro(id) {
  macro = getMacro(id) || allMacros()[0];
  setActiveMacro(macro.id);
  selReq = macro.requests[0] ? macro.requests[0].id : null;
  renderAll();
}

async function newMacro() {
  const r = await formDialog('New macro', [{ key: 'n', label: 'Name', value: `Macro ${allMacros().length + 1}` }], { ok: 'Create' });
  if (!r) return;
  const m = blankMacro(r.n.trim() || `Macro ${allMacros().length + 1}`);
  allMacros().push(m);
  saveMacros();
  selectMacro(m.id);
}

async function renameMacro() {
  const r = await formDialog('Rename macro', [{ key: 'n', label: 'Name', value: macro.name }], { ok: 'Rename' });
  if (!r || !r.n.trim()) return;
  macro.name = r.n.trim();
  saveMacros();
  renderMacroSel();
}

function duplicateMacro() {
  const copy = JSON.parse(JSON.stringify(macro));
  copy.id = uid('m');
  copy.name = macro.name + ' copy';
  allMacros().push(copy);
  saveMacros();
  selectMacro(copy.id);
}

async function deleteMacro() {
  if (!(await confirmDialog(`Delete “${macro.name}”?`, 'Its requests and flow will be removed from this project.', { ok: 'Delete', danger: true }))) return;
  const list = allMacros();
  list.splice(list.indexOf(macro), 1);
  if (!list.length) list.push(blankMacro('Macro 1'));
  saveMacros();
  selectMacro(list[0].id);
}

// ---------------------------------------------------------------- requests
function addRequest({ target, text, name }, select = true) {
  const r = { id: uid('r'), name: name || '', target: { ...target }, text: toEditorText(text), extract: [] };
  macro.requests.push(r);
  if (select) selReq = r.id;
  save();
  return r;
}

function removeRequest(r) {
  macro.requests.splice(macro.requests.indexOf(r), 1);
  for (const s of macro.steps) s.requests = s.requests.filter((id) => id !== r.id);
  if (selReq === r.id) selReq = macro.requests[0] ? macro.requests[0].id : null;
  save();
  renderAll();
}

function moveRequest(r, dir) {
  const i = macro.requests.indexOf(r);
  const j = i + dir;
  if (j < 0 || j >= macro.requests.length) return;
  [macro.requests[i], macro.requests[j]] = [macro.requests[j], macro.requests[i]];
  save();
  renderAll();
}

async function renameRequest(r) {
  const res = await formDialog('Rename request', [{ key: 'n', label: 'Name', value: r.name || shortReq(r) }], { ok: 'Rename' });
  if (!res) return;
  r.name = res.n.trim();
  save();
  renderAll();
}

function addStepWith(ids) {
  macro.steps.push({ requests: [...ids], repeat: 1 });
  save();
  renderFlow();
}

function requestMenu(e, r) {
  e.preventDefault();
  contextMenu(e.clientX, e.clientY, [
    { header: `${reqLabel(r)} · ${r.name || shortReq(r)}` },
    { label: 'Add to flow as a new step', action: () => addStepWith([r.id]) },
    { label: 'Rename', action: () => renameRequest(r) },
    { label: 'Duplicate', action: () => { const c = addRequest({ target: r.target, text: r.text, name: (r.name || shortReq(r)) + ' copy' }); c.extract = r.extract.map((x) => ({ ...x })); c.before = r.before || null; c.after = r.after || null; renderAll(); } },
    { label: 'Move up', disabled: macro.requests.indexOf(r) === 0, action: () => moveRequest(r, -1) },
    { label: 'Move down', disabled: macro.requests.indexOf(r) === macro.requests.length - 1, action: () => moveRequest(r, 1) },
    { sep: true },
    { label: 'Send to Repeater', action: () => sendRequestToRepeater(r.target, r.text, r.name || shortReq(r)) },
    { label: 'Send to Intruder', action: () => sendRequestToIntruder(r.target, r.text) },
    { sep: true },
    { label: 'Remove from macro', danger: true, action: () => removeRequest(r) },
  ]);
}

function renderRequests() {
  reqList.textContent = '';
  reqCount.textContent = macro.requests.length;
  if (!macro.requests.length) {
    reqList.append(es.note(es.idle('No requests yet', ['Right-click a request in History, Repeater, Intercept or Intruder › ', h('b', {}, 'Send to Macros'), ', or press ', h('b', {}, 'New'), '.'], 'macro'), 'sm'));
    return;
  }
  for (const r of macro.requests) {
    const used = macro.steps.some((s) => s.requests.includes(r.id));
    const row = h('div', { class: 'mac-req' + (r.id === selReq ? ' sel' : ''), title: firstLine(r.text) },
      h('span', { class: 'mac-badge' }, reqLabel(r)),
      h('div', { class: 'mac-req-text' },
        h('div', { class: 'mac-req-name' }, r.name || shortReq(r)),
        h('div', { class: 'mac-req-sub' }, `${r.target.tls ? 'https' : 'http'}://${r.target.host}${(r.target.port !== (r.target.tls ? 443 : 80)) ? ':' + r.target.port : ''} · ${shortReq(r)}`)),
      r.extract.some((x) => x.var) ? h('span', { class: 'tag accent', title: 'Extracts variables from its response' }, `{{${r.extract.filter((x) => x.var).map((x) => x.var).join('}} {{')}}}`) : null,
      r.before || r.after ? h('span', { class: 'tag', title: hookTitle(r) }, 'script') : null,
      used ? null : h('span', { class: 'tag', title: 'Not used in the flow yet' }, 'unused'),
      h('button', { class: 'btn ghost sm icon', title: 'Add to flow as a new step', html: icon('plus'), onclick: (e) => { e.stopPropagation(); addStepWith([r.id]); } }));
    row.addEventListener('click', () => { selReq = r.id; renderRequests(); renderEditor(); });
    row.addEventListener('dblclick', () => renameRequest(r));
    row.addEventListener('contextmenu', (e) => requestMenu(e, r));
    reqList.append(row);
  }
}

// ---------------------------------------------------------------- flow
function stepMenu(e, i) {
  e.preventDefault();
  const s = macro.steps[i];
  contextMenu(e.clientX, e.clientY, [
    { header: `Step ${i + 1}` },
    { label: 'Duplicate step', action: () => { macro.steps.splice(i + 1, 0, { requests: [...s.requests], repeat: s.repeat }); save(); renderFlow(); } },
    { label: 'Move up', disabled: i === 0, action: () => moveStep(i, -1) },
    { label: 'Move down', disabled: i === macro.steps.length - 1, action: () => moveStep(i, 1) },
    { sep: true },
    { label: 'Delete step', danger: true, action: () => { macro.steps.splice(i, 1); save(); renderFlow(); } },
  ]);
}

function moveStep(i, dir) {
  const j = i + dir;
  if (j < 0 || j >= macro.steps.length) return;
  [macro.steps[i], macro.steps[j]] = [macro.steps[j], macro.steps[i]];
  save();
  renderFlow();
}

function renderFlow() {
  flowList.textContent = '';
  if (!macro.steps.length) {
    flowList.append(es.note(es.idle('The flow is empty', 'Each step sends one or more requests in order and can repeat. Example: step 1 = wrong login × 3, step 2 = valid login × 1, step 3 = wrong login × 3.'), 'sm'));
  }
  macro.steps.forEach((s, i) => {
    const chips = h('div', { class: 'mac-chips' });
    s.requests.forEach((rid, k) => {
      const r = reqById(rid);
      if (!r) return;
      chips.append(h('span', { class: 'mac-chip', title: firstLine(r.text) },
        h('b', {}, reqLabel(r)), ' ', r.name || shortReq(r),
        h('button', { class: 'mac-chip-x', title: 'Remove from this step', html: icon('x'), onclick: () => { s.requests.splice(k, 1); save(); renderFlow(); } })));
    });
    const add = h('select', { class: 'select sm mac-add', title: 'Add a request to this step' },
      h('option', { value: '' }, '+ Add request'),
      macro.requests.map((r) => h('option', { value: r.id }, `${reqLabel(r)} · ${r.name || shortReq(r)}`)));
    add.addEventListener('change', () => {
      if (add.value) {
        s.requests.push(add.value);
        save();
        renderFlow();
      }
    });
    chips.append(add);
    const rep = h('input', { class: 'input sm mac-repeat', type: 'number', min: '0', max: '100000', value: s.repeat, title: 'How many times this step runs' });
    rep.addEventListener('input', () => { s.repeat = Math.max(0, Math.floor(+rep.value || 0)); save(); updateSummary(); });
    const step = h('div', { class: 'mac-step' },
      h('div', { class: 'mac-step-num' }, String(i + 1)),
      h('div', { class: 'mac-step-body' }, chips),
      h('label', { class: 'mac-times', title: 'How many times this step runs' }, h('span', { html: icon('repeat') }), rep, 'times'),
      h('div', { class: 'mac-step-tools' },
        h('button', { class: 'btn ghost sm icon', title: 'Move up', html: icon('up'), disabled: i === 0, onclick: () => moveStep(i, -1) }),
        h('button', { class: 'btn ghost sm icon', title: 'Move down', html: icon('down'), disabled: i === macro.steps.length - 1, onclick: () => moveStep(i, 1) }),
        h('button', { class: 'btn ghost sm icon', title: 'Delete step', html: icon('trash'), onclick: () => { macro.steps.splice(i, 1); save(); renderFlow(); } })));
    step.addEventListener('contextmenu', (e) => { if (!e.target.closest('input, select, .sel-btn')) stepMenu(e, i); });
    flowList.append(step);
  });
  loopsIn.value = macro.loops;
  updateSummary();
  renderRequests(); // "unused" tags
}

function updateSummary() {
  const n = macroTotal(macro);
  const text = n ? `${n.toLocaleString()} request${n === 1 ? '' : 's'} per run` : 'Nothing to run';
  flowSummary.textContent = text;
  totalTag.textContent = text;
  totalTag.className = 'tag ' + (n ? 'accent' : '');
}

function renderOptions() {
  optsRow.textContent = '';
  const delay = h('input', { class: 'input sm', type: 'number', min: '0', max: '600000', value: macro.delay_ms, style: { width: '84px' } });
  delay.addEventListener('input', () => { macro.delay_ms = Math.max(0, +delay.value || 0); save(); });
  optsRow.append(
    toggleSwitch('Cookie jar', macro.cookie_jar, (v) => { macro.cookie_jar = v; save(); }),
    toggleSwitch('Update Content-Length', macro.update_cl !== false, (v) => { macro.update_cl = v; save(); }),
    toggleSwitch('Stop on error', macro.stop_on_error, (v) => { macro.stop_on_error = v; save(); }),
    h('label', { class: 'mac-delay' }, 'Delay', delay, 'ms'),
  );
  optsRow.firstChild.title = 'Set-Cookie from responses updates the Cookie header of later requests (e.g. stay logged in)';
}

// ---------------------------------------------------------------- request editor + variables
function readTarget() {
  const r = reqById(selReq);
  if (!r) return;
  const parsed = parseUrlTarget(hostIn.value);
  if (parsed) r.target = parsed;
  else {
    r.target.host = hostIn.value.trim();
    r.target.tls = schemeSel.value === 'https';
    r.target.port = parseInt(portIn.value, 10) || (r.target.tls ? 443 : 80);
  }
  renderTargetInputs();
  save();
  renderRequests();
}

function renderTargetInputs() {
  const r = reqById(selReq);
  if (!r) return;
  schemeSel.value = r.target.tls ? 'https' : 'http';
  hostIn.value = r.target.host;
  portIn.value = r.target.port;
}

function hookTitle(r) {
  const n = (id) => (actionById(id) ? actionById(id).name : 'deleted action');
  return [r.before ? `Before sending: ${n(r.before)}` : '', r.after ? `After the response: ${n(r.after)}` : ''].filter(Boolean).join('\n');
}

/** “Before sending” / “After the response” custom actions of the selected request. */
function renderHooks() {
  const r = reqById(selReq);
  hooksRow.textContent = '';
  if (!r) return;
  const pick = (key, label, tip) => {
    const sel = h('select', { class: 'select sm', title: tip },
      h('option', { value: '' }, 'None'),
      allActions().map((a) => h('option', { value: a.id }, a.name)),
      r[key] && !actionById(r[key]) ? h('option', { value: r[key] }, '(deleted action)') : null);
    sel.value = r[key] || '';
    sel.addEventListener('change', () => { r[key] = sel.value || null; save(); renderRequests(); });
    return h('label', { class: 'mac-hook' + (r[key] ? ' on' : '') }, h('span', {}, label), sel);
  };
  hooksRow.append(
    h('span', { class: 'mac-hook-title', html: icon('braces') }),
    pick('before', 'Before sending', 'Custom action run just before this request is sent: it can change the request (setRequest) or set variables'),
    pick('after', 'After the response', 'Custom action run on this request\'s response: it can set variables (setVar) or stop the run (fail)'));
}

function renderVars() {
  const r = reqById(selReq);
  renderHooks();
  varsList.textContent = '';
  if (!r) return void varsList.append(es.note('No request selected', 'sm'));
  if (!r.extract.length) {
    varsList.append(h('div', { class: 'faint mac-vars-empty' },
      'No variables. Extract a value from this request\'s response (e.g. a CSRF token) and use it as ',
      h('code', {}, '{{name}}'), ' in later requests.'));
  }
  r.extract.forEach((x, i) => {
    const name = h('input', { class: 'input sm mono', value: x.var, placeholder: 'name', spellcheck: 'false', style: { width: '120px' } });
    name.addEventListener('input', () => { x.var = name.value.trim().replace(/[{}\s]/g, ''); save(); });
    name.addEventListener('change', renderRequests);
    const pat = h('input', { class: 'input sm mono', value: x.pattern, placeholder: 'regex with a (capture group), e.g. name="csrf" value="([^"]+)"', spellcheck: 'false' });
    pat.addEventListener('input', () => { x.pattern = pat.value; save(); });
    const scope = h('select', { class: 'select sm' }, [['response', 'Response'], ['body', 'Body'], ['headers', 'Headers']].map(([v, l]) => h('option', { value: v }, l)));
    scope.value = x.scope || 'response';
    scope.addEventListener('change', () => { x.scope = scope.value; save(); });
    varsList.append(h('div', { class: 'mac-var' }, h('span', { class: 'mac-var-brace' }, '{{'), name, h('span', { class: 'mac-var-brace' }, '}}'), h('span', { class: 'faint' }, '←'), pat, scope,
      h('button', { class: 'btn ghost sm icon', title: 'Remove', html: icon('x'), onclick: () => { r.extract.splice(i, 1); save(); renderVars(); renderRequests(); } })));
  });
}

function renderEditor() {
  const r = reqById(selReq);
  emptyEditor.hidden = !!r;
  editorWrap.classList.toggle('mac-disabled', !r);
  if (!r) {
    edPane.setTitle('Request');
    edPane.editor.value = '';
    varsList.textContent = '';
    return;
  }
  edPane.setTitle(`${reqLabel(r)} · ${r.name || shortReq(r)}`);
  if (edPane.editor.value !== r.text) edPane.editor.value = r.text;
  renderTargetInputs();
  renderVars();
}

function renderAll() {
  if (!macro.requests.some((r) => r.id === selReq)) selReq = macro.requests[0] ? macro.requests[0].id : null;
  renderMacroSel();
  renderOptions();
  renderFlow();
  renderEditor();
}

// ---------------------------------------------------------------- running
function setMode(m) {
  mode = m;
  modeSeg.querySelectorAll('button').forEach((b) => b.classList.toggle('on', b.dataset.m === m));
  subviews.forEach((sv) => sv.classList.toggle('active', sv.dataset.m === m));
  if (m === 'results') table.schedule();
}

async function startRun() {
  if (run && !run.finished) return toast('The macro is still running', 'warn');
  const def = macroDef(macro);
  if (!macroTotal(macro)) return toast('The flow is empty: add a step with at least one request', 'warn');
  try {
    const r = await invoke('macro_run', { def });
    run = { id: r.id, total: r.total, done: 0, rows: [], finished: false, error: null, vars: null, cookies: null, macroName: macro.name };
    table.setData([]);
    reqView.setEmpty('Select a request');
    respView.setEmpty('No response');
    renderRun();
    setMode('results');
  } catch (e) {
    toast(String(e), 'error', 6000);
  }
}

function renderRun() {
  const running = run && !run.finished;
  runBtn.disabled = !!running;
  table?.refreshEmpty();
  stopBtn.disabled = !running;
  resultsBadge.hidden = !run;
  resultsBadge.textContent = running ? 'running' : run ? String(run.rows.length) : '';
  resultsBadge.classList.toggle('live', !!running);
  if (!run) {
    progressBar.style.width = '0';
    progressText.textContent = 'Run the macro to see every request and response';
    sessionBtn.disabled = true;
    runError.textContent = '';
    return;
  }
  progressBar.style.width = (run.total ? (run.done / run.total) * 100 : 0) + '%';
  progressBar.parentElement.classList.toggle('done', run.finished);
  const errs = run.rows.filter((r) => r.error).length;
  progressText.textContent = `${run.macroName} · ${run.done.toLocaleString()} / ${run.total.toLocaleString()}${run.finished ? ' · finished' : ''}${errs ? ` · ${errs} error${errs > 1 ? 's' : ''}` : ''}`;
  runError.textContent = run.error || '';
  sessionBtn.disabled = !run.finished;
}

function showSession() {
  if (!run) return;
  const vars = Object.entries(run.vars || {});
  const jars = Object.entries(run.cookies || {});
  const body = h('div', { class: 'mac-session' },
    h('div', { class: 'mac-session-title' }, 'Variables'),
    vars.length ? h('table', {}, vars.map(([k, v]) => h('tr', {}, h('td', { class: 'mono' }, `{{${k}}}`), h('td', { class: 'mono' }, v))))
      : h('div', { class: 'faint' }, 'No variables were extracted.'),
    h('div', { class: 'mac-session-title' }, 'Cookie jar'),
    jars.length ? h('table', {}, jars.flatMap(([host, list]) => list.map(([n, v]) => h('tr', {}, h('td', { class: 'mono' }, host), h('td', { class: 'mono' }, `${n}=${v}`)))))
      : h('div', { class: 'faint' }, macro.cookie_jar ? 'No cookies were set.' : 'The cookie jar is off for this macro.'));
  modal({ title: 'Session after the run', width: 620, body, actions: [
    ...(vars.length ? [{ label: 'Use as session variables', action: (c) => { mergeSessionVars(run.vars); toast(`${vars.length} variable${vars.length === 1 ? '' : 's'} available as {{name}} in Repeater`, 'ok', 2600); c(); } }] : []),
    { label: 'Close', cls: 'primary', action: (c) => c() },
  ] });
}

let loadToken = 0;
async function loadRow(row) {
  if (!run) return;
  const my = ++loadToken;
  const v = await invoke('macro_get', { id: run.id, idx: row.idx });
  if (my !== loadToken || !v) return;
  reqView.setMessage(v.request, { title: `#${row.idx + 1} · ${row.name}`, meta: fmtBytes(v.request.size) });
  if (v.response) respView.setMessage(v.response, { title: 'Response', meta: `${row.status} · ${fmtBytes(row.length)} · ${row.ms} ms`, url: row.url });
  else respView.setEmpty(row.error || 'No response', true);
}

// ---------------------------------------------------------------- init
export function init(root) {
  ensureMacro();
  selReq = macro.requests[0] ? macro.requests[0].id : null;

  // ---- toolbar
  macroSel = h('select', { class: 'select', style: { minWidth: '200px' } });
  macroSel.addEventListener('change', () => selectMacro(macroSel.value));
  resultsBadge = h('span', { class: 'seg-badge', hidden: true });
  modeSeg = h('div', { class: 'seg seg-lg' },
    h('button', { 'data-m': 'build', onclick: () => setMode('build') }, iconEl('macro'), 'Build'),
    h('button', { 'data-m': 'results', onclick: () => setMode('results') }, iconEl('list'), 'Results', resultsBadge));
  runBtn = h('button', { class: 'btn primary', title: 'Run the macro (Ctrl+Enter)', onclick: startRun }, iconEl('play'), 'Run macro');
  stopBtn = h('button', { class: 'btn danger', disabled: true, onclick: () => run && invoke('macro_stop', { id: run.id }) }, iconEl('stop'), 'Stop');
  totalTag = h('span', { class: 'tag' });
  const toolbar = h('div', { class: 'toolbar' },
    modeSeg,
    h('div', { class: 'sep' }),
    h('span', { class: 'label' }, 'Macro'),
    macroSel,
    h('button', { class: 'btn ghost sm', title: 'New macro', onclick: newMacro }, iconEl('plus'), 'New'),
    h('button', { class: 'btn ghost sm icon', title: 'Rename macro', html: icon('edit'), onclick: renameMacro }),
    h('button', { class: 'btn ghost sm icon', title: 'Duplicate macro', html: icon('copy'), onclick: duplicateMacro }),
    h('button', { class: 'btn ghost sm icon', title: 'Delete macro', html: icon('trash'), onclick: deleteMacro }),
    h('div', { class: 'sep' }),
    autoBtn = h('button', { class: 'btn ghost sm', title: 'Find the values the server hands out fresh each time (CSRF tokens, nonces, access tokens) and wire them up as {{variables}}', onclick: findDynamic }, iconEl('wand'), 'Find dynamic values'),
    h('div', { class: 'spacer' }),
    totalTag,
    stopBtn,
    runBtn);

  // ---- requests card
  reqCount = h('span', { class: 'tag' });
  reqList = h('div', { class: 'mac-reqs' });
  const newReq = () => {
    addRequest({ target: { host: 'example.com', port: 443, tls: true }, text: 'GET / HTTP/1.1\nHost: example.com\nUser-Agent: Belchy\nConnection: close\n\n', name: '' });
    renderAll();
  };
  const reqCard = h('div', { class: 'card mac-card' },
    h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Requests'), reqCount, h('div', { class: 'spacer' }),
      h('button', { class: 'btn ghost sm', onclick: newReq }, iconEl('plus'), 'New')),
    reqList);

  // ---- flow card
  flowList = h('div', { class: 'mac-flow' });
  loopsIn = h('input', { class: 'input sm mac-repeat', type: 'number', min: '1', max: '100000', title: 'Run the whole flow this many times' });
  loopsIn.addEventListener('input', () => { macro.loops = Math.max(1, Math.floor(+loopsIn.value || 1)); save(); updateSummary(); });
  flowSummary = h('span', { class: 'dim mac-summary' });
  optsRow = h('div', { class: 'row wrap mac-opts' });
  const flowCard = h('div', { class: 'card mac-card' },
    h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Flow'), h('div', { class: 'spacer' }),
      h('label', { class: 'mac-times', title: 'Run the whole flow this many times' }, 'Repeat flow', loopsIn, 'times')),
    flowList,
    h('div', { class: 'mac-flow-foot' },
      h('div', { class: 'row' },
        h('button', { class: 'btn sm', onclick: () => addStepWith(selReq ? [selReq] : []) }, iconEl('plus'), 'Add step'),
        h('div', { class: 'spacer' }), flowSummary),
      optsRow));

  // ---- request editor
  schemeSel = h('select', { class: 'select sm' }, h('option', { value: 'https' }, 'https'), h('option', { value: 'http' }, 'http'));
  hostIn = h('input', { class: 'input sm host', placeholder: 'host or paste a URL', spellcheck: 'false' });
  portIn = h('input', { class: 'input sm port', type: 'number', min: '1', max: '65535' });
  schemeSel.addEventListener('change', () => {
    const r = reqById(selReq);
    if (!r) return;
    const wasDefault = +portIn.value === (r.target.tls ? 443 : 80);
    r.target.tls = schemeSel.value === 'https';
    if (wasDefault) portIn.value = r.target.tls ? 443 : 80;
    readTarget();
  });
  hostIn.addEventListener('change', readTarget);
  portIn.addEventListener('change', readTarget);
  edPane = createEditorPane({
    title: 'Request',
    storeKey: 'mac-req',
    onInput: debounce((v) => { const r = reqById(selReq); if (r) { r.text = v; save(); renderRequests(); } }, 250),
    menu: (e) => {
      const r = reqById(selReq);
      if (!r) return;
      requestEditorMenu(e, {
        editor: edPane.editor,
        getTarget: () => ({ ...r.target }),
        setTarget: (t) => { r.target = { ...t }; renderTargetInputs(); save(); },
        name: () => r.name || shortReq(r),
      });
    },
  });
  edPane.headRight.append(h('div', { class: 'target target-sm' }, schemeSel, hostIn, portIn));
  emptyEditor = h('div', { class: 'pane-empty' });
  es.fillNote(emptyEditor, 'Select or add a request');
  edPane.el.querySelector('.pane-body').append(emptyEditor);
  varsList = h('div', { class: 'mac-vars' });
  const varsCard = h('div', { class: 'card mac-card' },
    h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Variables and scripts'), h('div', { class: 'spacer' }),
      h('button', { class: 'btn ghost sm', onclick: () => { const r = reqById(selReq); if (!r) return; r.extract.push({ var: '', pattern: '', scope: 'response' }); save(); renderVars(); varsList.querySelector('.mac-var:last-child input')?.focus(); } }, iconEl('plus'), 'Add variable')),
    hooksRow = h('div', { class: 'mac-hooks' }),
    varsList,
    h('div', { class: 'mac-hint' }, 'Use ', h('code', {}, '{{name}}'), ' in any later request. Built-ins: ',
      h('code', {}, '{{i}}'), ' repeat number in the step, ', h('code', {}, '{{loop}}'), ' flow repeat, ', h('code', {}, '{{n}}'), ' request number.'));
  editorWrap = h('div', { class: 'mac-editor' }, split([edPane.el, varsCard], { dir: 'v', key: 'macros-editor-v', initial: 0.68 }));

  const left = split([reqCard, flowCard], { dir: 'v', key: 'macros-left-v', initial: 0.4 });
  const build = h('div', { class: 'subview', 'data-m': 'build' }, split([left, editorWrap], { dir: 'h', key: 'macros-h', initial: 0.44 }));

  // ---- results
  progressBar = h('div');
  progressText = h('span', { class: 'progress-text' });
  runError = h('span', { class: 'filter-error' });
  sessionBtn = h('button', { class: 'btn sm', disabled: true, title: 'Variables and cookies at the end of the run', onclick: showSession }, iconEl('database'), 'Session');
  table = new VTable({
    columns: [
      { key: 'idx', label: '#', width: 56, cls: 'num', get: (r) => r.idx + 1 },
      { key: 'loop_no', label: 'Loop', width: 56, align: 'right' },
      { key: 'step', label: 'Step', width: 56, align: 'right' },
      { key: 'iter', label: 'Repeat', width: 66, align: 'right' },
      { key: 'name', label: 'Request', width: 200 },
      { key: 'method', label: 'Method', width: 74 },
      { key: 'url', label: 'URL', width: 320, title: (r) => r.url },
      { key: 'status', label: 'Status', width: 72, html: (r) => (r.error ? '<span class="st-5">—</span>' : `<span class="${statusClass(r.status)}">${r.status ?? ''}</span>`), sortGet: (r) => r.status ?? 0 },
      { key: 'length', label: 'Length', width: 80, align: 'right', get: (r) => r.length ?? '' },
      { key: 'ms', label: 'Time', width: 76, align: 'right', get: (r) => `${r.ms} ms` },
      { key: 'vars', label: 'Extracted', width: 220, html: (r) => r.vars.map(([k, v]) => (v == null ? `<span class="st-5">{{${esc(k)}}} ✗</span>` : `<span class="accent">{{${esc(k)}}}</span>=${esc(v)}`)).join('  '), title: (r) => r.vars.map(([k, v]) => `${k} = ${v ?? '(no match)'}`).join('\n'), sortGet: (r) => r.vars.length },
      { key: 'script', label: 'Script', width: 240, html: (r) => (r.script || []).map((l) => (/^(error|fail): /.test(l) ? `<span class="st-5">${esc(l)}</span>` : esc(l))).join(' · '), title: (r) => (r.script || []).join('\n'), sortGet: (r) => (r.script || []).length },
      { key: 'set_cookies', label: 'Set-Cookie', width: 220, get: (r) => r.set_cookies.join('; '), title: (r) => r.set_cookies.join('\n') },
      { key: 'error', label: 'Error', width: 220, html: (r) => (r.error ? `<span class="st-5">${esc(r.error)}</span>` : ''), title: (r) => r.error || '' },
    ],
    sort: { key: 'idx', dir: 1 },
    storeKey: 'macro-results',
    empty: () => (!run ? es.idle('Not started yet', 'Press Run macro. Every request and response is listed here.', 'macro') : run.finished ? es.done('No results', 'The run ended before any request was sent.') : es.busy()),
    onSelect: loadRow,
    rowClass: (r) => (r.error ? 'err' : ''),
  });
  reqView = createMessagePane({ title: 'Request', empty: 'Select a request', storeKey: 'mac-res-req', menu: (e) => viewerMenu(e, { pane: reqView, kind: 'request', pair: () => respView, target: () => rowTarget() }) });
  respView = createMessagePane({ title: 'Response', empty: 'No response', storeKey: 'mac-res-resp', renderable: true, menu: (e) => viewerMenu(e, { pane: respView, kind: 'response', pair: () => reqView, request: () => reqView.text(), target: () => rowTarget() }) });
  table.link(reqView, respView);
  const resultsCard = h('div', { class: 'card' },
    h('div', { class: 'card-head results-head' }, h('span', { class: 'card-title' }, 'Run'), h('div', { class: 'progress' }, progressBar), progressText,
      h('div', { class: 'spacer' }), runError, sessionBtn),
    table.el);
  const results = h('div', { class: 'subview', 'data-m': 'results' },
    split([resultsCard, split([reqView.el, respView.el], { dir: 'h', key: 'macros-res-h' })], { dir: 'v', key: 'macros-res-v', initial: 0.45 }));

  subviews = [build, results];
  actions = createActionsPanel({ tool: 'macros', getCtx: actionCtx, applyRequest: applyActionRequest, onToggle: () => actBtn.sync() });
  const actBtn = actionsToggle(actions);
  toolbar.insertBefore(actBtn, totalTag);
  root.append(toolbar, sidePanels(h('div', { class: 'insp-wrap mac-wrap' }, h('div', { class: 'insp-main' }, h('div', { class: 'subviews' }, build, results)), actions.el), actions));
  on('actions-changed', () => { renderHooks(); renderRequests(); });

  renderAll();
  renderRun();
  setMode('build');

  // requests sent from other tools land in the selected macro
  on('send:macros', ({ target, text, name }) => {
    addRequest({ target, text, name });
    renderAll();
  });
  listen('macro:progress', (p) => {
    if (!run || p.id !== run.id) return;
    for (const r of p.rows) run.rows.push({ ...r, id: r.idx });
    run.done = p.done;
    if (p.finished) {
      run.finished = true;
      run.error = p.error;
      run.vars = p.vars;
      run.cookies = p.cookies;
      if (p.error && p.error !== 'Stopped') toast(p.error, 'warn', 5000);
    }
    table.setData(run.rows);
    if (run.rows.length === 1 || (p.finished && table.selectedId == null && run.rows.length)) table.select(run.rows[0].id, true);
    renderRun();
  });
}

/** What a custom action sees: the selected result (Results) or the selected request and its
 *  latest response from the last run (Build). */
async function actionCtx() {
  let r = reqById(selReq);
  let row = null;
  if (mode === 'results' && table.selected()) {
    row = table.selected();
    r = reqById(row.request_id) || r;
  } else if (r && run) {
    row = [...run.rows].reverse().find((x) => x.request_id === r.id) || null;
  }
  if (!r && !row) { toast('Select a request first', 'warn'); return null; }
  let response = null;
  let sent = r ? r.text : '';
  if (row && run) {
    const v = await invoke('macro_get', { id: run.id, idx: row.idx }).catch(() => null);
    if (v && v.response) response = v.response.pretty;
    if (v && mode === 'results') sent = toEditorText(v.request.pretty);
  }
  const target = r ? { ...r.target } : parseUrlTarget(row.url);
  return { request: sent, response, status: row ? row.status ?? null : null, ms: row ? row.ms : null, target, url: row ? row.url : '', name: r ? r.name || shortReq(r) : row.name, vars: run && run.vars ? run.vars : {} };
}

/** setRequest() from an action edits the macro request (Build) / the result's request. */
function applyActionRequest(text) {
  let r = reqById(selReq);
  if (mode === 'results' && table.selected()) r = reqById(table.selected().request_id) || r;
  if (!r) return;
  r.text = text;
  if (r.id === selReq) edPane.editor.value = text;
  save();
  renderRequests();
  if (mode === 'results') toast(`Updated macro request ${reqLabel(r)}`, 'ok', 1800);
}

// ---------------------------------------------------------------- automatic variables

async function findDynamic() {
  if (!macroTotal(macro)) return toast('Build the flow first: values are traced in flow order', 'warn');
  const inFlow = new Set(macro.steps.flatMap((s) => s.requests));
  if (inFlow.size < 2) return toast('The flow needs at least two requests: values flow from one response into a later request', 'warn');
  const n = inFlow.size;
  if (!(await confirmDialog('Find dynamic values?', `Belchy sends the ${n} requests of “${macro.name}” twice, in flow order, to see which values the server changes between runs. Then it proposes {{variables}} with the extract rules filled in.`, { ok: 'Run and analyse' }))) return;
  autoBtn.disabled = true;
  autoBtn.lastChild.textContent = 'Analysing…';
  let rep = null;
  try {
    rep = await invoke('macro_autovars', { def: macroDef(macro) });
  } catch (e) {
    toast(String(e), 'error', 6000);
  } finally {
    autoBtn.disabled = false;
    autoBtn.lastChild.textContent = 'Find dynamic values';
  }
  if (!rep) return;
  if (rep.error) return toast(`The macro could not run: ${rep.error}`, 'error', 7000);
  showAutovars(rep);
}

function showAutovars(rep) {
  const label = (id) => { const r = reqById(id); return r ? `${reqLabel(r)} · ${r.name || shortReq(r)}` : id; };
  const where = (u) => `${u.kind === 'header' ? u.name + ' header' : `${u.kind} ${u.name}`}`;
  const short = (v) => (v == null ? '—' : v.length > 28 ? v.slice(0, 26) + '…' : v);
  const rows = rep.suggestions.map((s) => ({ s, on: s.dynamic, name: s.var }));
  const dyn = rep.suggestions.filter((s) => s.dynamic).length;
  const body = h('div', { class: 'av' });
  body.append(h('div', { class: 'av-summary' },
    rep.suggestions.length
      ? `${rep.suggestions.length} value${rep.suggestions.length === 1 ? '' : 's'} come from an earlier response · ${dyn} change${dyn === 1 ? 's' : ''} between runs · ${rep.requests_sent} requests sent`
      : `No value in this macro comes from an earlier response (${rep.requests_sent} requests sent).`));
  if (rows.length) {
    const table = h('div', { class: 'av-table' },
      h('div', { class: 'av-row av-head' }, h('span', {}), h('span', {}, 'Variable'), h('span', {}, 'Taken from'), h('span', {}, 'Used in'), h('span', {}, 'Recorded → run 1 → run 2'), h('span', {}, '')));
    for (const r of rows) {
      const cb = h('input', { type: 'checkbox', checked: r.on });
      cb.addEventListener('change', () => (r.on = cb.checked));
      const name = h('input', { class: 'input sm mono av-var', value: r.name, spellcheck: 'false' });
      name.addEventListener('input', () => (r.name = name.value.trim().replace(/[{}\s]/g, '')));
      const vals = [r.s.recorded, r.s.run1, r.s.run2];
      table.append(h('div', { class: 'av-row' },
        cb,
        h('span', { class: 'av-name' }, h('span', { class: 'av-brace' }, '{{'), name, h('span', { class: 'av-brace' }, '}}')),
        h('span', { class: 'av-src', title: `Extract rule (${r.s.scope}): ${r.s.pattern}\nFound ${r.s.found_by === 'history' ? 'from the response that issued the recorded value' : 'by the parameter name'}` },
          h('b', {}, label(r.s.source_request)), h('code', {}, r.s.pattern)),
        h('span', { class: 'av-uses' }, r.s.uses.map((u) => h('div', {}, label(u.request), h('span', { class: 'faint' }, ' · ' + where(u))))),
        h('span', { class: 'av-vals mono', title: vals.map((v, i) => `${['recorded', 'run 1', 'run 2'][i]}: ${v ?? '(none)'}`).join('\n') }, vals.map(short).join('  →  ')),
        h('span', { class: 'tag ' + (r.s.dynamic ? 'accent' : '') }, r.s.dynamic ? 'changes' : 'stays the same')));
    }
    body.append(table);
  }
  if (rep.unresolved.length) {
    body.append(h('div', { class: 'av-unres' },
      h('div', { class: 'av-unres-title' }, 'Not found in this macro’s responses'),
      h('div', { class: 'faint' }, 'These look like tokens but no earlier request in the flow returns them. Add the request that does (e.g. the login page) before them, then try again.'),
      rep.unresolved.map((u) => h('div', { class: 'mono av-unres-row' }, `${label(u.request)} · ${where(u)} = ${short(u.raw)}`))));
  }
  const apply = (close) => {
    const chosen = rows.filter((r) => r.on && r.name);
    // requests the analysis re-framed (chunked body → Content-Length) take that text first
    for (const nz of rep.normalized || []) {
      if (chosen.some((r) => r.s.uses.some((u) => u.request === nz.request))) {
        const t = reqById(nz.request);
        if (t) t.text = nz.text;
      }
    }
    let n = 0;
    for (const r of chosen) {
      const src = reqById(r.s.source_request);
      if (!src) continue;
      if (!src.extract.some((x) => x.var === r.name)) src.extract.push({ var: r.name, pattern: r.s.pattern, scope: r.s.scope });
      for (const u of r.s.uses) {
        const target = reqById(u.request);
        // a value that was URL-encoded in the request is wired as an encoded variable
        const slot = u.encoded ? `<@url>{{${r.name}}}<@/url>` : `{{${r.name}}}`;
        if (target && u.raw && target.text.includes(u.raw)) target.text = target.text.split(u.raw).join(slot);
      }
      n++;
    }
    save();
    renderAll();
    close();
    if (n) toast(`Wired ${n} variable${n === 1 ? '' : 's'}: run the macro to check it`, 'ok', 3500);
  };
  modal({
    title: 'Dynamic values',
    width: 1180,
    body,
    actions: rows.length ? [{ label: 'Cancel', action: (c) => c() }, { label: 'Wire selected', cls: 'primary', action: apply }] : [{ label: 'Close', cls: 'primary', action: (c) => c() }],
  });
}

function rowTarget() {
  const row = table && table.selected();
  if (!row) return null;
  const r = reqById(row.request_id);
  return r ? r.target : parseUrlTarget(row.url);
}

export function show() {
  if (mode === 'results') table.schedule();
}

export function onKey(e) {
  const mod = e.ctrlKey || e.metaKey;
  if (mod && e.key === 'Enter') {
    e.preventDefault();
    startRun();
  }
}
