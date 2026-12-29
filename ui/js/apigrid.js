// API spec ▸ Missing squares: every resource against GET, POST, PUT, PATCH and DELETE, filled from
// the traffic, the API file and the checks made here (backend: apigrid.rs).
import { h, toast, split, esc, contextMenu, copyText, debounce, confirmDialog, toggleSwitch, statusClass } from './util.js';
import * as es from './emptystate.js';
import { iconEl } from './icons.js';
import { invoke } from './api.js';
import { emit, state as app } from './store.js';
import { VTable } from './vtable.js';
import { createMessagePane } from './editor.js';
import { getEntry, sendToRepeater, sendRequestToRepeater, sendToApiLearn, runAuthMatrix } from './actions.js';
import { ctx, onCtx, modelOptions, methodHtml, pathHtml, plural, createRun, runButton } from './apictx.js';

const METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'];
// class, text in the square, name, what it means
const STATE = {
  seen: ['seen', '', 'Seen', 'In your traffic'],
  works: ['found', 'works', 'Works', 'Answered here, never seen before'],
  exists: ['found', 'there', 'There', 'The method exists: it refused the made-up input'],
  refused: ['held', 'refused', 'Refused', 'The method exists, but not for this login'],
  allowed: ['found', 'allowed', 'Allowed', 'The server names it in its Allow header'],
  doc: ['doc', 'in the file', 'In the API file', 'Documented, never called'],
  notallowed: ['no', 'no', 'Not allowed', 'The server doesn’t take this method here'],
  missing: ['no', 'no', 'Not there', 'Answers like an address that doesn’t exist'],
  unclear: ['what', 'unclear', 'Unclear', 'The answer doesn’t tell'],
  error: ['what', 'failed', 'Failed', 'No usable answer'],
  '': ['', '', 'Never seen', 'Nobody called it, and no file names it'],
};
const isOpen = (c) => ['', 'doc', 'allowed', 'error', 'unclear'].includes(c.state);
const isGap = (c) => ['', 'doc'].includes(c.state);
const isFound = (c) => ['works', 'exists', 'refused', 'allowed'].includes(c.state);

export function createGridView() {
  let grid = null;
  let loading = false;
  let loadedFor = '';
  let gaps = false;
  let query = '';
  let col = 0; // the selected square's method
  let sel = null; // … and its row
  let shown = 0;

  const status = h('span', { class: 'apx-status' });
  const say = (t, warn = false) => { status.textContent = t; status.title = t; status.classList.toggle('warn', warn); };
  let which = 'safe';
  const run = createRun({
    'apigrid:row': (r) => {
      const c = grid?.rows.find((x) => x.key === r.key)?.cells[METHODS.indexOf(r.method)];
      if (!c) return;
      c.state = r.state;
      c.note = r.note;
      if (r.entry) { c.last = r.entry; if (r.status && !c.statuses.includes(r.status)) c.statuses.push(r.status); }
      redraw();
    },
    'apigrid:done': async (r) => {
      await load(true);
      say(r.error || [r.stopped ? 'Stopped' : 'Finished', plural(r.sent, 'request'), `${plural(r.squares, 'square')} answered`, r.found ? `${plural(r.found, 'method')} found that you had never seen` : 'no new method found'].join(' · '), !!r.error);
    },
  }, (on) => { buttons(on); table.refreshEmpty(); });

  let timer = 0;
  const redraw = () => { if (!timer) timer = setTimeout(() => { timer = 0; refresh(); const a = grid.rows.flatMap((r) => r.cells); if (run.running()) say(`Checking… ${a.filter(isFound).length} found so far`); }, 150); };

  const safe = () => (grid?.rows || []).flatMap((r) => (r.cells[0].why || !isOpen(r.cells[0]) || r.cells[0].count ? [] : [[r.key, 'GET']]));
  const askable = () => (grid?.rows || []).filter((r) => !r.asked && r.cells.some((c) => isOpen(c) && !c.count && c.allow == null));
  const writing = () => (grid?.rows || []).flatMap((r) => r.cells.flatMap((c, i) => (i && !c.why && isOpen(c) && !c.count ? [[r.key, METHODS[i]]] : [])));

  function buttons(on = run.running()) {
    safeBtn.set(on && which === 'safe');
    writeBtn.set(on && which === 'write');
    const n = safe().length;
    const w = writing().length;
    if (!(on && which === 'safe')) { safeBtn.lastChild.textContent = n ? `Try the safe ones (${n})` : 'Try the safe ones'; safeBtn.disabled = on || !grid?.rows.length || (!n && !askable().length); }
    if (!(on && which === 'write')) { writeBtn.lastChild.textContent = w ? `Check the writing methods (${w})` : 'Check the writing methods'; writeBtn.disabled = on || !w; writeBtn.classList.remove('primary'); }
    if (on) (which === 'safe' ? safeBtn : writeBtn).disabled = false;
  }

  function cellHtml(r, i) {
    const c = r.cells[i];
    const [cls, text, name] = STATE[c.state] || STATE[''];
    const on = sel === r.key && col === i ? ' on' : '';
    const label = c.state === 'seen' ? `${c.statuses.slice(0, 2).map((s) => `<span class="${statusClass(s)}">${s}</span>`).join(' ')}<i>${c.count}×</i>` : esc(text);
    return `<span class="sq ${cls}${on}${c.why && isOpen(c) ? ' shut' : ''}" data-m="${i}" title="${esc(`${METHODS[i]}: ${name}${c.note ? `, ${c.note}` : ''}${c.why && isOpen(c) ? `\nNot checked: ${c.why}` : ''}`)}">${label}</span>`;
  }
  const rank = { works: 0, exists: 1, allowed: 2, refused: 3, seen: 4, doc: 5, unclear: 6, error: 7, '': 8, notallowed: 9, missing: 9 };
  const table = new VTable({
    storeKey: 'apigrid',
    rowHeight: 30,
    empty: () => (loading ? es.busy('', 'Collecting the resources…') : grid?.rows.length ? (gaps && !query ? es.done('No empty square left', 'Every method of every resource was seen or checked.', 'check') : es.noMatch())
      : es.done('No resources yet', grid?.note || 'Browse the API through Belchy, or open its API file.', 'matrix')),
    onSelect: (r) => { sel = r.key; showSquare(); table.schedule(); },
    onContext: menu,
    onActivate: () => openInRepeater(),
    columns: [
      { key: 'path', label: 'Resource', width: 300, html: (r) => pathHtml(r.path), title: (r) => `${r.origin}${r.path}${r.real && r.real !== r.path ? `\nfor example ${r.real}` : ''}` },
      ...METHODS.map((m, i) => ({ key: m, label: m, width: 112, html: (r) => cellHtml(r, i), sortGet: (r) => rank[r.cells[i].state] ?? 9 })),
      { key: 'gap', label: 'Empty', width: 58, align: 'right', get: (r) => r.cells.filter(isGap).length || '', sortGet: (r) => r.cells.filter(isGap).length },
      { key: 'host', label: 'Host', width: 160, cls: 'dim' },
    ],
  });
  // which square: set before the table selects the row
  table.el.addEventListener('mousedown', (e) => { const s = e.target.closest?.('.sq'); if (s) col = +s.dataset.m; }, true);
  table.el.addEventListener('keydown', (e) => {
    const d = e.key === 'ArrowLeft' ? -1 : e.key === 'ArrowRight' ? 1 : 0;
    if (!d || e.ctrlKey || e.altKey || !sel) return;
    e.preventDefault();
    col = Math.max(0, Math.min(4, col + d));
    table.schedule();
    showSquare();
  });

  function refresh() {
    const all = (grid?.rows || []).map((r) => ({ ...r, id: r.key }));
    table.setData(all.filter((r) => (!gaps || r.cells.some(isGap)) && (!query || `${r.origin}${r.path}`.toLowerCase().includes(query))));
    table.refreshEmpty();
    const cells = all.flatMap((r) => r.cells);
    countEl.textContent = all.length ? `${plural(all.length, 'resource')} · ${cells.filter(isGap).length} empty squares` : '';
    buttons();
    showFacts();
  }

  async function load(force = false) {
    if (loading) return;
    const key = JSON.stringify([app.rows.length, modelOptions(), ctx.doc?.name || '']);
    if (!force && key === loadedFor) return;
    loading = true;
    table.refreshEmpty();
    try {
      grid = await invoke('apigrid_build', { options: modelOptions() });
      loadedFor = key;
      if (!run.running() && !status.textContent) say(grid.note || '');
    } catch (e) {
      toast(String(e), 'error', 6000);
    } finally {
      loading = false;
      refresh();
      showSquare();
    }
  }

  const row = () => grid?.rows.find((r) => r.key === sel);

  async function go(mode, cells = []) {
    if (!grid) await load();
    which = mode;
    say('Starting…');
    if (!(await run.start('apigrid_run', { spec: { options: modelOptions(), who: ctx.who, mode, cells, delay_ms: 0 } }))) say('');
  }
  const RISK = 'Every request uses an ID that doesn’t exist, such as 999999999, and a body that is broken on purpose. A normal API refuses that and changes nothing, and the way it refuses shows whether the method is there.\n\nA server that ignores the ID or the body could still carry the request out.';
  async function askWriting(cells) {
    const n = cells || writing();
    const by = new Map();
    for (const [, m] of n) by.set(m, (by.get(m) || 0) + 1);
    const text = `${[...by].map(([m, k]) => `${k} ${m}`).join(', ')}.\n\n${RISK}${cells ? '' : ' Addresses that log out, cancel, pay or send messages are left out, and so is DELETE on a whole list.'}`;
    if (await confirmDialog(cells ? `Check ${cells[0][1]} here?` : `Check ${plural(n.length, 'square')} of writing methods?`, text, { ok: 'Check them' })) go('write', n);
  }

  // ---- the selected square
  const reqPane = createMessagePane({ title: 'Request', waiting: 'No request yet', empty: 'Select a square', storeKey: 'apigrid-req' });
  const respPane = createMessagePane({ title: 'Response', waiting: 'No response yet', empty: 'Select a square', storeKey: 'apigrid-resp' });
  table.link(reqPane, respPane);
  const facts = h('div', { class: 'sq-facts' });
  function showFacts() {
    const r = row();
    facts.replaceChildren();
    if (!r) { facts.append(es.note(es.idle(grid?.rows.length ? 'Select a square' : 'Nothing to show yet', '', 'matrix'))); return; }
    const c = r.cells[col];
    const m = METHODS[col];
    const [cls, , name, means] = STATE[c.state] || STATE[''];
    const kv = (k, v) => v && h('div', { class: 'apx-kv' }, h('span', {}, k), typeof v === 'string' ? h('span', {}, v) : v);
    const busy = run.running();
    facts.append(...[
      h('div', { class: 'apx-title' }, h('span', { html: methodHtml(m) }), h('span', { class: 'mono' }, r.path)),
      h('div', { class: 'sq-is' }, h('span', { class: `sq ${cls}` }, name), h('span', { class: 'apx-why' }, c.note && c.state !== 'seen' ? c.note : means)),
      kv('Requests', c.count ? `${c.count} captured, answered ${c.statuses.join(', ')}` : c.last && c.statuses.length ? `checked here, answered ${c.statuses.join(', ')}` : ''),
      kv('API file', c.documented ? 'documented' : ctx.doc && c.state !== '' && !['missing', 'notallowed'].includes(c.state) ? 'not documented' : ''),
      kv('Allow', c.allow == null ? '' : c.allow ? 'the server names it' : 'the server leaves it out'),
      kv('Example', r.real ? h('span', { class: 'mono pv-v' }, r.real) : ''),
      kv('Not checked', isOpen(c) && c.why ? `${c.why}.` : ''),
      h('div', { class: 'row apx-acts' },
        h('button', { class: `btn sm${isOpen(c) && !c.why ? ' primary' : ''}`, disabled: busy || !!c.why || c.state === 'seen', title: c.why || (m === 'GET' ? 'Only reads' : 'With a made-up ID and a broken body'), onclick: () => (m === 'GET' ? go('safe', [[r.key, m]]) : askWriting([[r.key, m]])) }, iconEl('play'), 'Try this one'),
        h('button', { class: 'btn sm', onclick: openInRepeater }, iconEl('repeater'), 'Repeater')),
    ].filter(Boolean));
  }
  async function showSquare() {
    const me = ++shown;
    showFacts();
    const c = row()?.cells[col];
    const e = c?.last ? await getEntry(c.last).catch(() => null) : null;
    if (me !== shown) return;
    if (!e) { const t = !c ? 'Select a square' : c.last ? 'No longer in History' : `No ${METHODS[col]} request yet`; reqPane.setTitle('Request'); respPane.setTitle('Response'); reqPane.setEmpty(t); respPane.setEmpty(t); return; }
    reqPane.setMessage(e.request, { title: `Request · #${c.last}` });
    if (e.response) respPane.setMessage(e.response, { title: 'Response' });
    else respPane.setEmpty('No response');
  }

  /** The newest request of the square, or one built for it: a real ID, and the body that fits. */
  async function openInRepeater() {
    const r = row();
    if (!r) return;
    const c = r.cells[col];
    if (c.state === 'seen' || (c.state === 'works' && !col)) return sendToRepeater(c.last);
    try {
      const [target, text] = await invoke('apigrid_request', { key: r.key, method: METHODS[col], options: modelOptions() });
      sendRequestToRepeater(target, text, `${METHODS[col]} ${r.path}`);
      if (col) toast('This request uses a real ID: sending it can change that object', 'warn', 5000);
    } catch (e) { toast(String(e), 'error', 6000); }
  }

  function menu(r, ev) {
    const c = r.cells[col];
    const m = METHODS[col];
    const ids = r.cells.filter((x) => x.last && x.state === 'seen').map((x) => x.last);
    contextMenu(ev.clientX, ev.clientY, [
      { header: `${m} ${r.path}` },
      { label: 'Try this one', disabled: run.running() || !!c.why || c.state === 'seen', hint: c.why && isOpen(c) ? c.why : '', action: () => (col ? askWriting([[r.key, m]]) : go('safe', [[r.key, m]])) },
      { label: 'Send to Repeater', action: openInRepeater },
      { label: 'Learn what this endpoint needs', disabled: !c.last, action: () => sendToApiLearn(c.last) },
      { label: 'Show in History', disabled: !c.last, action: () => { emit('navigate', 'history'); emit('history:reveal', c.last); } },
      { sep: true },
      { label: 'Run Auth matrix on this resource', hint: String(ids.length), disabled: !ids.length, action: () => runAuthMatrix(ids) },
      { label: 'Copy the table as text', action: copyTable },
    ]);
  }
  function copyTable() {
    const word = (c) => (c.state === 'seen' ? c.statuses.join('/') : (STATE[c.state] || STATE[''])[2]);
    copyText([['Resource', ...METHODS].join('\t'), ...table.view.map((r) => [r.origin + r.path, ...r.cells.map(word)].join('\t'))].join('\n'));
    toast('Copied', 'ok', 1000);
  }

  const safeBtn = runButton('Try the safe ones', 'play', () => go('safe'), () => run.stop());
  safeBtn.title = 'Sends only OPTIONS and GET, with IDs from your traffic. Nothing is changed.';
  const writeBtn = runButton('Check the writing methods', 'edit', () => askWriting(), () => run.stop());
  writeBtn.title = 'Asks whether POST, PUT, PATCH and DELETE are there, with an ID that doesn’t exist and a broken body.';
  const gapSw = toggleSwitch('Only with empty squares', gaps, (v) => { gaps = v; refresh(); });
  const search = h('input', { class: 'input sm apx-search', placeholder: 'Filter', spellcheck: 'false' });
  search.addEventListener('input', debounce(() => { query = search.value.trim().toLowerCase(); refresh(); }, 120));
  const countEl = h('span', { class: 'faint apx-count' });
  const legend = h('div', { class: 'sq-legend' }, ...[['seen', 'seen'], ['found', 'found here'], ['held', 'refused'], ['doc', 'only in the API file'], ['', 'never seen'], ['no', 'not there']].map(([c, t]) => h('span', {}, h('i', { class: `sq ${c}` }), t)));

  onCtx(() => { if (run.running()) return; say(''); loadedFor = ''; if (el.parentElement?.classList.contains('active')) load(true); });
  const el = h('div', { class: 'apx-page' },
    h('div', { class: 'apx-tools' }, safeBtn, writeBtn, gapSw, legend, h('div', { class: 'spacer' }), countEl, search),
    status,
    split([
      h('div', { class: 'card apx-card' }, table.el),
      split([h('div', { class: 'card apx-card sq-card' }, facts), h('div', { class: 'card apx-card' }, split([reqPane.el, respPane.el], { dir: 'h', key: 'apigrid-m', initial: 0.45 }))], { dir: 'h', key: 'apigrid-b', initial: 0.3, min: 220 }),
    ], { dir: 'v', key: 'apigrid-v', initial: 0.56, min: 110 }));
  refresh();
  showSquare();
  return { el, show() { table.schedule(); if (!run.running()) load(); } };
}
