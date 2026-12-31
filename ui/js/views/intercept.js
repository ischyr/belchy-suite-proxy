import { h, toggleSwitch, toEditorText, fmtBytes, split, hostLabel, statusClass, esc, toast } from '../util.js';
import * as es from '../emptystate.js';
import { featureOn } from '../edition.js';
import { iconEl } from '../icons.js';
import { VTable } from '../vtable.js';
import { createEditorPane } from '../editor.js';
import { invoke } from '../api.js';
import { state, on, emit } from '../store.js';
import { getEntry, saveSettings, sendRequestToRepeater, sendRequestToIntruder, setIntercept, sendTextToComparer, sendToDecoder, saveText } from '../actions.js';
import { blockOf } from '../explainblock.js';
import { explainBlock } from '../explain.js';
import { explainItem, requestEditorMenu, requestEditorItems, convertSelectionItem, clipboardItems, enableUrlEncodeTyping } from '../menus.js';
import { contextMenu, debounce } from '../util.js';
import { createInspector, inspectorToggle, withInspector } from '../inspector.js';
import { floatBarOpen, setFloatBar } from '../floatctl.js';
import { stopStrip, stopItems, stopsOnlyMatches, waitingFor } from '../stoprules.js';

function targetOf(p) {
  return { host: p.host, port: p.port, tls: p.tls };
}

/** Ctrl+K palette: the held request, and Forward / Drop / Copilot. */
export function paletteContext() {
  const p = current();
  if (!p || p.kind !== 'request' || !pane) return null;
  return {
    label: `${p.method} ${p.path}`,
    where: 'Intercept (held)',
    items: () => requestEditorItems({ editor: pane.editor, getTarget: () => targetOf(p), name: () => `${p.method} ${p.path}` }, { palette: true }),
    request: () => ({ target: targetOf(p), text: pane.editor.value }),
  };
}

export function paletteActions() {
  const p = current();
  if (!p) return [];
  return [
    { label: `Forward held ${p.kind}`, hint: 'Ctrl+Enter', keywords: 'intercept send release', action: () => decide('forward') },
    { label: `Drop held ${p.kind}`, hint: 'Ctrl+D', keywords: 'intercept discard', action: () => decide('drop') },
    { label: 'Copilot: suggest edits', hint: 'Ctrl+J', keywords: 'intercept ai ideas', action: () => { if (!cop.open) setCopOpen(true); suggest(cop.by.get(selected)?.status === 'ok'); } },
  ];
}

function editorMenu(e) {
  const p = current();
  if (!p) return;
  const ed = pane.editor;
  if (p.kind === 'request') {
    const opts = { editor: ed, getTarget: () => targetOf(p), name: () => `${p.method} ${p.path}` };
    if (e.explain) return requestEditorMenu(e, opts);
    contextMenu(e.clientX, e.clientY, [{ label: 'Intercept', submenu: stopItems(p) }, { sep: true }, ...requestEditorItems(opts)]);
    return;
  }
  const sel = ed.selection().text;
  const explain = async (anchor) => {
    const entry = p.entry_id != null ? await getEntry(p.entry_id).catch(() => null) : null;
    explainBlock(blockOf(ed, { kind: 'response', message: ed.value, request: entry?.request?.raw, target: targetOf(p) }), anchor);
  };
  if (e.explain) return void explain(e.anchor);
  contextMenu(e.clientX, e.clientY, [
    explainItem(sel.trim() ? 'the selection' : 'this response', () => explain(ed.textarea.getBoundingClientRect())),
    { label: 'Send to Comparer', action: () => sendTextToComparer(ed.value, 'intercepted response') },
    { label: sel ? 'Send selection to Decoder' : 'Send to Decoder', action: () => sendToDecoder(sel || ed.value) },
    { label: 'Copy to file', action: () => saveText('response.txt', ed.value) },
    { sep: true },
    convertSelectionItem(ed),
    { sep: true },
    ...clipboardItems(ed),
  ]);
}

let selected = null; // iid
const edits = new Map(); // iid -> edited text
let pane;
let table;
let toggleBtn;
let respSwitch;
let scopeSwitch;

function current() {
  return state.queue.find((q) => q.iid === selected) || null;
}

function showSelected() {
  const p = current();
  if (!p) {
    pane.setTitle('Nothing intercepted');
    pane.setMeta('');
    pane.editor.setReadOnly(true);
    pane.editor.value = '';
    renderCopilot();
    return;
  }
  const where = `${p.tls ? 'https' : 'http'}://${hostLabel(p)}`;
  pane.setTitle(p.kind === 'request' ? `Request to ${where}` : `Response from ${where}${p.path}`);
  pane.setMeta(h('span', { class: 'row' }, h('span', { class: 'tag ' + (p.kind === 'request' ? 'accent' : 'green') }, p.kind), fmtBytes(p.size), p.editable ? null : h('span', { class: 'tag red' }, 'too large to edit')));
  pane.editor.setReadOnly(!p.editable);
  pane.editor.value = edits.has(p.iid) ? edits.get(p.iid) : toEditorText(p.text);
  renderCopilot();
  if (cop.open && cop.auto) suggest(false, true);
}

// ---------------------------------------------------------------- copilot

// The copilot strip: three concrete edits worth trying on the paused message, each with its
// reason. Suggestions are kept per message (iid) while it waits; Apply runs the edit's operations
// on the text as it is now (so the user's own edits are kept), Undo puts the text back.
const cop = {
  open: localStorage.getItem('belchy.copilot.open') !== '0',
  auto: localStorage.getItem('belchy.copilot.auto') === '1',
  by: new Map(), // iid -> { status: 'loading'|'ok'|'error', result, error }
  undo: new Map(), // iid -> { i, text }
};
let copEl, copBody, copBtn, copAuto;

const OWASP_NAMES = { A01: 'Broken Access Control', A02: 'Cryptographic Failures', A03: 'Injection', A04: 'Insecure Design', A05: 'Security Misconfiguration', A06: 'Vulnerable Components', A07: 'Authentication Failures', A08: 'Data Integrity Failures', A09: 'Logging & Monitoring', A10: 'SSRF' };

function setCopOpen(v) {
  cop.open = v;
  localStorage.setItem('belchy.copilot.open', v ? '1' : '0');
  copEl.hidden = !v;
  copBtn.classList.toggle('on', v);
  if (v) {
    renderCopilot();
    if (cop.auto) suggest(false, true);
  }
}

async function suggest(fresh = false, auto = false) {
  const p = current();
  if (!p || !p.editable || !featureOn('assistant')) return;
  const have = cop.by.get(p.iid);
  if (have && (have.status === 'loading' || (auto && have.status !== 'idle'))) return;
  const iid = p.iid;
  cop.by.set(iid, { status: 'loading' });
  renderCopilot();
  try {
    const result = await invoke('copilot_suggest', { kind: p.kind, target: targetOf(p), text: pane.editor.value, entryId: p.entry_id, fresh });
    cop.by.set(iid, { status: 'ok', result });
  } catch (e) {
    cop.by.set(iid, { status: 'error', error: String(e) });
  }
  if (selected === iid) renderCopilot();
}

async function applySuggestion(p, s, i) {
  const before = pane.editor.value;
  let text;
  try {
    text = await invoke('copilot_apply', { kind: p.kind, text: before, ops: s.ops });
  } catch (e) {
    toast(`This edit no longer applies to the edited message (${e}).`, 'error', 6000, { label: 'Use the suggested version', onClick: () => setText(p, s.text, before, i) });
    return;
  }
  setText(p, text, before, i);
}

function setText(p, text, before, i) {
  if (selected !== p.iid) return;
  pane.editor.value = text;
  edits.set(p.iid, text);
  cop.undo.set(p.iid, { i, text: before });
  renderCopilot();
}

function undoSuggestion(p) {
  const u = cop.undo.get(p.iid);
  if (!u || selected !== p.iid) return;
  pane.editor.value = u.text;
  edits.set(p.iid, u.text);
  cop.undo.delete(p.iid);
  renderCopilot();
}

function copMsg(text, ...rest) {
  return h('div', { class: 'cop-msg' }, h('div', { class: 'faint' }, text), ...rest);
}

function renderCopilot() {
  if (!copBody) return;
  copAuto.set(cop.auto);
  const p = current();
  copBody.replaceChildren();
  if (!featureOn('assistant')) {
    copBody.append(copMsg('The copilot is part of the AI assistant (Pro edition).'));
    return;
  }
  if (!p) {
    copBody.append(copMsg('Pause a request or response: the copilot suggests three edits worth trying on it, with the reason for each.', h('div', { class: 'faint cop-hint' }, 'Ctrl+J asks for suggestions.')));
    return;
  }
  if (!p.editable) {
    copBody.append(copMsg('This message is too large to edit.'));
    return;
  }
  const st = cop.by.get(p.iid);
  if (!st || st.status === 'idle') {
    copBody.append(copMsg(`Ask for three edits worth trying on this ${p.kind}.`,
      h('button', { class: 'btn primary sm', onclick: () => suggest(false) }, iconEl('spark'), 'Suggest edits'),
      h('div', { class: 'faint cop-hint' }, 'Ctrl+J · uses the chat model set on the Assistant page · session values are hidden from it')));
    return;
  }
  if (st.status === 'loading') {
    copBody.append(h('div', { class: 'cop-msg' }, h('div', { class: 'cop-loading' }, h('span', { class: 'cop-dot' }), h('span', { class: 'cop-dot' }), h('span', { class: 'cop-dot' })), h('div', { class: 'faint' }, `Reading the ${p.kind}…`)));
    return;
  }
  if (st.status === 'error') {
    const noModel = /no ai model|assistant page/i.test(st.error);
    copBody.append(copMsg('', h('div', { class: 'cop-err' }, st.error),
      h('div', { class: 'row' },
        h('button', { class: 'btn sm', onclick: () => suggest(true) }, iconEl('refresh'), 'Try again'),
        noModel ? h('button', { class: 'btn ghost sm', onclick: () => emit('navigate', 'assistant') }, 'Open Assistant') : null)));
    return;
  }
  const u = cop.undo.get(p.iid);
  const r = st.result;
  r.suggestions.forEach((s, i) => {
    const applied = u && u.i === i;
    copBody.append(h('div', { class: 'cop-card' + (applied ? ' applied' : '') },
      h('div', { class: 'cop-card-top' },
        h('span', { class: 'cop-n' }, String(i + 1)),
        h('span', { class: 'cop-title', title: s.title }, s.title || 'Edit'),
        s.owasp ? h('span', { class: 'tag cop-owasp', title: `OWASP Top 10 2021 — ${OWASP_NAMES[s.owasp] || ''}` }, s.owasp) : null),
      s.why ? h('div', { class: 'cop-why' }, s.why) : null,
      s.changes.length ? h('pre', { class: 'cop-diff' }, ...s.changes.map((c) => h('div', { class: c.startsWith('+') ? 'add' : 'del' }, c))) : null,
      h('div', { class: 'cop-actions' },
        applied
          ? h('button', { class: 'btn sm', onclick: () => undoSuggestion(p) }, 'Undo')
          : h('button', { class: 'btn primary sm', title: 'Apply this edit to the paused message (your own edits are kept)', onclick: () => applySuggestion(p, s, i) }, 'Apply'),
        p.kind === 'request' ? h('button', { class: 'btn ghost sm', title: 'Open the edited request in Repeater; the paused one is not changed', onclick: async () => {
          const t = await invoke('copilot_apply', { kind: p.kind, text: pane.editor.value, ops: s.ops }).catch(() => s.text);
          sendRequestToRepeater(targetOf(p), t, s.title || `${p.method} ${p.path}`);
        } }, iconEl('repeater'), 'Repeater') : null)));
  });
  copBody.append(h('div', { class: 'cop-foot faint' },
    h('span', {}, r.model + (r.cached ? ' · cached' : '')),
    h('div', { class: 'spacer' }),
    h('button', { class: 'btn ghost sm', title: 'Ask again for different suggestions', onclick: () => suggest(true) }, iconEl('refresh'), 'New ideas')));
}

function sync() {
  const ids = new Set(state.queue.map((q) => q.iid));
  for (const k of edits.keys()) if (!ids.has(k)) edits.delete(k);
  for (const m of [cop.by, cop.undo]) for (const k of m.keys()) if (!ids.has(k)) m.delete(k);
  table.setData(state.queue.map((q) => ({ ...q, id: q.iid })));
  if (!ids.has(selected)) {
    selected = state.queue.length ? state.queue[0].iid : null;
    table.select(selected);
    showSelected();
  }
  renderToggle();
}

function renderToggle() {
  toggleBtn.classList.toggle('primary', state.intercept);
  table?.refreshEmpty();
  toggleBtn.textContent = '';
  toggleBtn.append(iconEl('intercept'), state.intercept ? 'Intercept is ON' : 'Intercept is OFF');
  respSwitch.set(state.interceptResponses);
  scopeSwitch.set(state.settings.intercept_in_scope_only);
}

async function decide(action) {
  const p = current();
  if (!p) return;
  const edited = edits.get(p.iid);
  const text = action === 'forward' && edited != null && edited !== toEditorText(p.text) ? edited : null;
  edits.delete(p.iid);
  await invoke('intercept_decide', { iid: p.iid, action, text });
}

export function init(root) {
  toggleBtn = h('button', { class: 'btn big-toggle', onclick: () => setIntercept(!state.intercept) });
  // the floating bar: Forward / Drop / Edit from a small always-on-top strip while the browser is full screen
  const floatBtn = h('button', { class: 'btn ghost', title: 'A small always-on-top bar with the held message, Forward / Drop / Edit and intercept on/off — for testing with the browser full screen', onclick: () => setFloatBar().catch((e) => toast(String(e), 'error')) }, iconEl('external'), 'Floating bar');
  const syncFloat = (o = floatBarOpen()) => { floatBtn.classList.toggle('on', o); floatBtn.lastChild.textContent = o ? 'Close floating bar' : 'Floating bar'; };
  on('floatbar', syncFloat);
  syncFloat();
  respSwitch = toggleSwitch('Intercept responses', state.interceptResponses, (v) => setIntercept(state.intercept, v));
  scopeSwitch = toggleSwitch('Only in-scope', state.settings.intercept_in_scope_only, (v) => saveSettings({ intercept_in_scope_only: v }));

  const toolbar = h(
    'div',
    { class: 'toolbar' },
    toggleBtn,
    h('div', { class: 'sep' }),
    h('button', { class: 'btn primary', title: 'Forward (Ctrl+Enter)', onclick: () => decide('forward') }, iconEl('forward'), 'Forward'),
    h('button', { class: 'btn', title: 'Drop (Ctrl+D)', onclick: () => decide('drop') }, iconEl('x'), 'Drop'),
    h('button', { class: 'btn ghost', onclick: () => invoke('intercept_forward_all') }, 'Forward all'),
    floatBtn,
    h('div', { class: 'sep' }),
    h('button', {
      class: 'btn ghost',
      title: 'Send to Repeater',
      onclick: () => {
        const p = current();
        if (p && p.kind === 'request') sendRequestToRepeater({ host: p.host, port: p.port, tls: p.tls }, pane.editor.value, `${p.method} ${p.path}`);
      },
    }, iconEl('repeater'), 'Send to Repeater'),
    h('div', { class: 'spacer' }),
    respSwitch,
    scopeSwitch,
  );

  table = new VTable({
    columns: [
      { key: 'iid', label: '#', width: 56, cls: 'num' },
      { key: 'kind', label: 'Type', width: 90, html: (r) => `<span class="tag ${r.kind === 'request' ? 'accent' : 'green'}">${r.kind}</span>` },
      { key: 'method', label: 'Method', width: 80 },
      { key: 'host', label: 'Host', width: 240, html: (r) => `<span class="faint">${r.tls ? 'https://' : 'http://'}</span>${esc(hostLabel(r))}` },
      { key: 'path', label: 'Path', width: 420 },
      { key: 'status', label: 'Status', width: 70, html: (r) => (r.status ? `<span class="${statusClass(r.status)}">${r.status}</span>` : '') },
    ],
    sort: null,
    empty: () => (state.intercept && stopsOnlyMatches() ? es.idle('Waiting for a match', state.stopRules?.list?.some((r) => r.enabled && r.action === 'stop' && !r.error) ? `Browse normally. Only this stops here: ${waitingFor()}` : 'No rule is on, so everything passes. Add one with + Rule.', 'intercept') : state.intercept ? es.idle('Waiting for a request', 'Browse the target: each request stops here first.', 'intercept') : es.idle('Nothing held', 'Turn Intercept on and browse: each request stops here so you can edit it.', 'intercept')),
    onContext: (r, e) => contextMenu(e.clientX, e.clientY, [
      { label: 'Forward', hint: 'Ctrl+Enter', action: () => decide('forward') },
      { label: 'Drop', hint: 'Ctrl+D', action: () => decide('drop') },
      { sep: true },
      ...stopItems(r),
    ]),
    onSelect: (r) => {
      selected = r.iid;
      showSelected();
    },
  });

  pane = createEditorPane({
    title: 'Nothing intercepted',
    placeholder: 'Intercepted messages appear here. Edit them freely, then Forward.',
    onInput: (v) => selected != null && edits.set(selected, v),
    menu: editorMenu,
  });
  enableUrlEncodeTyping(pane.editor);
  let inspBtn;
  const insp = createInspector({
    storeKey: 'intercept',
    onToggle: () => inspBtn && inspBtn.sync(),
    parts: [{ key: 'msg', label: 'Message', getText: () => pane.editor.value, editor: pane.editor, editable: true }],
  });
  inspBtn = inspectorToggle(insp);
  const mrBtn = h('button', { class: 'btn ghost sm', title: 'Rules that rewrite traffic as it passes through the proxy', onclick: () => {
    emit('navigate', 'settings');
    setTimeout(() => document.getElementById('match-replace')?.scrollIntoView({ behavior: 'smooth', block: 'start' }), 120);
  } }, 'Match & Replace');
  copBtn = h('button', { class: 'btn ghost sm cop-toggle', title: 'Copilot: three edits worth trying on the paused message (Ctrl+J)', onclick: () => setCopOpen(!cop.open) }, iconEl('spark'), 'Copilot');
  toolbar.append(mrBtn, inspBtn, copBtn);

  copAuto = toggleSwitch('Auto', cop.auto, (v) => {
    cop.auto = v;
    localStorage.setItem('belchy.copilot.auto', v ? '1' : '0');
    if (v) suggest(false, true);
  });
  copAuto.title = 'Ask for suggestions as soon as a message is selected (each new message is one AI call; answers are cached)';
  copBody = h('div', { class: 'cop-body' });
  copEl = h('div', { class: 'cop-strip' },
    h('div', { class: 'cop-head' }, iconEl('spark'), h('b', {}, 'Copilot'), h('div', { class: 'spacer' }), copAuto,
      h('button', { class: 'btn ghost sm icon', title: 'Hide the copilot', onclick: () => setCopOpen(false) }, iconEl('x'))),
    copBody);
  copEl.hidden = !cop.open;
  copBtn.classList.toggle('on', cop.open);

  root.append(toolbar, stopStrip({ held: current }), split([h('div', { class: 'card' }, table.el), h('div', { class: 'cop-wrap' }, withInspector(pane.el, insp), copEl)], { dir: 'v', key: 'intercept-v', initial: 0.28 }));
  on('intercept', sync);
  on('intercept-state', renderToggle);
  on('intercept-rules', () => table.refreshEmpty());
  on('settings', renderToggle);
  sync();
  showSelected();
}

export function onKey(e) {
  const mod = e.ctrlKey || e.metaKey;
  if (mod && !e.shiftKey && e.key.toLowerCase() === 'j') {
    e.preventDefault();
    if (!cop.open) setCopOpen(true);
    suggest(cop.by.get(selected)?.status === 'ok');
  } else if (mod && e.key === 'Enter') {
    e.preventDefault();
    decide('forward');
  } else if (mod && e.key.toLowerCase() === 'd') {
    e.preventDefault();
    decide('drop');
  } else if (mod && !e.shiftKey && (e.key.toLowerCase() === 'r' || e.key.toLowerCase() === 'i')) {
    const p = current();
    if (!p || p.kind !== 'request') return;
    e.preventDefault();
    if (e.key.toLowerCase() === 'r') sendRequestToRepeater(targetOf(p), pane.editor.value, `${p.method} ${p.path}`);
    else sendRequestToIntruder(targetOf(p), pane.editor.value);
  }
}
