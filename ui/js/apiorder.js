// API spec ▸ Right order: which endpoint gives the IDs another one needs, and calling them in that
// order with real, fresh IDs (backend: apichain.rs).
import { h, toast, split, esc, contextMenu, copyText, statusClass, debounce, confirmDialog, toggleSwitch } from './util.js';
import * as es from './emptystate.js';
import { iconEl } from './icons.js';
import { invoke } from './api.js';
import { VTable } from './vtable.js';
import { createMessagePane } from './editor.js';
import { getEntry, sendToRepeater, runAuthMatrix } from './actions.js';
import { ctx, onCtx, modelOptions, methodHtml, pathHtml, badge, plural, isRead, createRun, runButton } from './apictx.js';

const VERDICT = { ok: ['ok', 'Worked', 5], refused: ['warn', 'Refused', 1], notfound: ['warn', 'Not found', 2], invalid: ['warn', 'Not accepted', 0], error: ['bad', 'Failed', 0], skipped: ['dim', 'Skipped', 6] };
const WHY = { asked: '', needed: 'needed first', cleanup: 'cleaning up' };

export function createOrderView(go) {
  let model = null;
  let loading = false;
  let stale = false;
  let off = new Set(); // endpoints that are not called
  let only = null; // endpoints another page asked for
  let calls = [];
  let report = null;
  let query = '';
  let shown = 0;
  const opt = { fresh: true, learn: true, cleanup: true };

  const status = h('span', { class: 'apx-status' });
  const run = createRun({
    'apichain:row': (r) => { calls.push({ ...r, id: r.n }); refreshCalls(); refresh(); say(`${plural(calls.length, 'call')} · ${r.method} ${r.path}`); },
    'apichain:done': (r) => {
      report = r;
      const n = (v) => calls.filter((c) => c.verdict === v).length;
      say(r.error ? `Failed: ${r.error}` : [r.stopped ? 'Stopped' : 'Finished', plural(r.sent, 'request'), `${n('ok')} worked`, calls.length - n('ok') - n('skipped') ? `${calls.length - n('ok') - n('skipped')} did not` : '', r.created ? `${plural(r.created, 'object')} created${r.left ? `, ${r.left} still there` : opt.cleanup ? ', all deleted again' : ''}` : ''].filter(Boolean).join(' · '));
      refreshCalls();
      if (callTable.selectedId == null && callTable.view.length) callTable.selectIndex(Math.max(0, callTable.view.findIndex((c) => c.verdict !== 'ok')));
    },
  }, (on) => { runBtn.set(on); findBtn.disabled = on; callTable.refreshEmpty(); });
  const say = (t) => { status.textContent = t; status.title = t; status.classList.remove('warn'); };

  const chosen = (o) => (only ? only.has(o.key) : !off.has(o.key));
  const table = new VTable({
    storeKey: 'apiorder',
    empty: () => (loading ? es.busy('', 'Looking for IDs…') : !model ? es.idle('No order yet', 'Press Find the order. Belchy looks which answers hold the IDs that other requests need.', 'list')
      : model.ops.length ? es.noMatch() : es.done('No endpoints found', model.note || 'Browse the API, or open its API file.', 'list')),
    onContext: opMenu,
    onSelect: (r) => { const i = callTable.view.findIndex((c) => c.key === r.key); if (i >= 0) callTable.selectIndex(i); },
    onActivate: (r) => toggle(r.key),
    rowClass: (r) => (r.on ? '' : 'apx-off'),
    columns: [
      { key: 'on', label: 'Call', width: 54, html: (r) => `<input type="checkbox" class="apx-chk" data-k="${esc(r.key)}"${r.on ? ' checked' : ''} tabindex="-1">`, sortGet: (r) => (r.on ? 0 : 1) },
      { key: 'n', label: '#', width: 42, align: 'right' },
      { key: 'method', label: 'Method', width: 74, html: (r) => methodHtml(r.method) },
      { key: 'path', label: 'Path', width: 250, html: (r) => pathHtml(r.path), title: (r) => `${r.origin}${r.base}${r.path}${r.summary ? `\n${r.summary}` : ''}` },
      { key: 'needs', label: 'Needs', width: 330, html: needsHtml, title: needsText, sortGet: (r) => r.inputs.length },
      { key: 'gives', label: 'Gives IDs to', width: 96, get: (r) => (r.gives ? plural(r.gives, 'endpoint') : ''), sortGet: (r) => r.gives, cls: 'dim' },
      { key: 'called', label: 'Seen', width: 56, align: 'right', get: (r) => r.called || '', title: (r) => (r.called ? `${plural(r.called, 'request')} in History` : 'Never called: the request is built from the document') },
      { key: 'result', label: 'Result', width: 120, html: (r) => { const c = calls.filter((x) => x.key === r.key && x.why !== 'cleanup').pop(); return c ? resultHtml(c) : ''; }, sortGet: (r) => { const c = calls.filter((x) => x.key === r.key).pop(); return c ? VERDICT[c.verdict]?.[2] ?? 4 : 9; } },
    ],
  });
  // the tick is handled on mousedown: selecting the row draws it again before a click would arrive
  table.el.addEventListener('mousedown', (e) => {
    const c = e.target.closest?.('.apx-chk');
    if (!c) return;
    e.preventDefault();
    e.stopPropagation();
    toggle(c.dataset.k);
  }, true);
  table.el.addEventListener('click', (e) => { if (e.target.closest?.('.apx-chk')) e.preventDefault(); }, true);

  function resultHtml(c) {
    const [cls, label] = VERDICT[c.verdict] || ['dim', c.verdict];
    return `${badge(cls, label)}${c.status ? ` <span class="${statusClass(c.status)}">${c.status}</span>` : ''}`;
  }
  const source = (i) => (!i.from ? 'nothing gives it' : i.seen ? `seen ${i.seen}×` : 'by its name');
  function needsHtml(r) {
    if (!r.inputs.length) return '<span class="faint">nothing</span>';
    return r.inputs.map((i) => `<span class="apx-need${i.from ? '' : ' none'}"><b>${esc(i.name)}</b> ${i.from ? `← ${esc(i.from)}` : '?'}</span>`).join('');
  }
  function needsText(r) {
    return r.inputs.map((i) => `${i.name} (${i.place}) ← ${i.from || 'no endpoint gives it'}${i.at ? `, field ${i.at}` : ''} · ${source(i)}${i.others.length ? `\n   also: ${i.others.slice(0, 5).join(', ')}` : ''}`).join('\n');
  }

  function toggle(key) {
    if (run.running()) return;
    if (only) { off = new Set(model.ops.map((o) => o.key).filter((k) => !only.has(k))); only = null; }
    if (off.has(key)) off.delete(key); else off.add(key);
    refresh();
  }
  function setAll(fn) {
    only = null;
    off = new Set((model?.ops || []).filter((o) => !fn(o)).map((o) => o.key));
    refresh();
  }
  function refresh() {
    const rows = (model?.ops || []).map((o, i) => ({ ...o, id: o.key, n: i + 1, on: chosen(o) }));
    table.setData(rows.filter((r) => !query || `${r.method} ${r.path} ${r.summary}`.toLowerCase().includes(query)));
    table.refreshEmpty();
    const n = rows.filter((r) => r.on).length;
    countEl.textContent = model ? `${n} of ${rows.length} chosen` : '';
    runBtn.disabled = !run.running() && !n;
  }

  async function find() {
    loading = true;
    findBtn.disabled = true;
    table.refreshEmpty();
    try {
      const first = !model;
      model = await invoke('apichain_model', { options: modelOptions(), fresh: opt.fresh });
      stale = false;
      if (first && !only) off = new Set(model.ops.filter((o) => o.method === 'DELETE').map((o) => o.key));
      if (only && !model.ops.some((o) => only.has(o.key))) only = null;
      const links = model.ops.reduce((s, o) => s + o.inputs.filter((i) => i.from).length, 0);
      const lost = model.ops.reduce((s, o) => s + o.inputs.filter((i) => !i.from).length, 0);
      say(model.ops.length ? `${plural(links, 'ID')} matched to the endpoint that gives ${links === 1 ? 'it' : 'them'}${lost ? ` · ${lost} without a source` : ''}${model.note ? ` · ${model.note}` : ''}` : '');
    } catch (e) {
      toast(String(e), 'error', 6000);
    } finally {
      loading = false;
      findBtn.disabled = false;
      refresh();
    }
  }

  async function start() {
    if (!model || stale) await find();
    const ops = (model?.ops || []).filter(chosen);
    if (!ops.length) return toast('Choose at least one endpoint', 'warn');
    const writes = ops.filter((o) => !isRead(o.method));
    const needsNew = opt.fresh && ops.some((o) => o.inputs.some((i) => i.creates));
    if (writes.length || needsNew) {
      const by = new Map();
      for (const o of writes) by.set(o.method, (by.get(o.method) || 0) + 1);
      const text = [
        writes.length ? `${plural(writes.length, 'request')} can change data on the server (${[...by].map(([m, n]) => `${n} ${m}`).join(', ')}).` : 'Belchy creates new objects first, because the chosen endpoints need their IDs.',
        opt.fresh ? 'IDs come from objects that this run creates, where the API allows it.' : 'IDs come from objects that already exist, so PUT, PATCH and DELETE change or delete real data.',
        opt.learn ? 'A refused request is corrected from its error message and sent again.' : '',
        opt.fresh && opt.cleanup ? 'What was created is deleted at the end, where the API can delete it.' : '',
      ].filter(Boolean).join('\n\n');
      if (!(await confirmDialog(`Call ${plural(ops.length, 'endpoint')}?`, text, { ok: 'Call them', danger: !opt.fresh && writes.length > 0 }))) return;
    }
    calls = [];
    report = null;
    callTable.selectedId = null;
    showCall(null);
    refreshCalls();
    refresh();
    say('Starting…');
    if (!(await run.start('apichain_run', { spec: { options: modelOptions(), keys: ops.map((o) => o.key), who: ctx.who, ...opt, cleanup: opt.fresh && opt.cleanup, delay_ms: 0 } }))) say('');
  }

  // ---- the calls of the last run
  const callTable = new VTable({
    storeKey: 'apiorder-calls',
    sort: { key: 'n', dir: 1 },
    empty: () => (run.running() ? es.busy() : report ? es.done('Nothing was called', report.error || '') : es.idle('Not started yet', 'Choose the endpoints above and press Call them. Every call is listed here with the IDs it used.', 'play')),
    onSelect: showCall,
    onContext: callMenu,
    onActivate: (r) => r.entry && sendToRepeater(r.entry),
    columns: [
      { key: 'n', label: '#', width: 42, align: 'right' },
      { key: 'verdict', label: 'Result', width: 120, html: resultHtml, sortGet: (r) => VERDICT[r.verdict]?.[2] ?? 4 },
      { key: 'method', label: 'Method', width: 74, html: (r) => methodHtml(r.method) },
      { key: 'path', label: 'Path', width: 190, html: (r) => pathHtml(r.path), title: (r) => r.url || r.path },
      { key: 'used', label: 'IDs used', width: 250, html: (r) => r.used.map((u) => `<span class="apx-id${u.real ? '' : ' none'}">${esc(u.name)} = <b>${esc(u.value)}</b></span>`).join(''), title: (r) => r.used.map((u) => `${u.name} = ${u.value}\n   ${u.real ? 'from' : 'made up:'} ${u.from}`).join('\n') },
      { key: 'why', label: 'Why', width: 90, get: (r) => WHY[r.why] ?? r.why, cls: 'dim' },
      { key: 'note', label: 'Note', width: 230, cls: 'dim', title: (r) => r.note },
      { key: 'ms', label: 'Time', width: 62, align: 'right', get: (r) => (r.status ? `${r.ms} ms` : ''), sortGet: (r) => r.ms },
    ],
  });
  const reqPane = createMessagePane({ title: 'Request', waiting: 'Nothing sent yet', empty: 'Select a call', storeKey: 'apiorder-req' });
  const respPane = createMessagePane({ title: 'Response', waiting: 'No response yet', empty: 'Select a call', storeKey: 'apiorder-resp' });
  callTable.link(reqPane, respPane);
  const refreshCalls = () => { callTable.setData(calls); callTable.refreshEmpty(); };
  async function showCall(c) {
    const me = ++shown;
    if (!c) { reqPane.setTitle('Request'); reqPane.setEmpty('Select a call'); respPane.setEmpty('Select a call'); return; }
    const e = c.entry ? await getEntry(c.entry).catch(() => null) : null;
    if (me !== shown) return;
    if (!e) { reqPane.setEmpty(c.note || 'Nothing was sent'); respPane.setEmpty(c.entry ? 'No longer in History' : 'Nothing was sent'); return; }
    reqPane.setMessage(e.request, { title: `Request · call ${c.n}` });
    if (e.response) respPane.setMessage(e.response, { title: 'Response' });
    else respPane.setEmpty(c.note || 'No response');
  }
  function callMenu(c, ev) {
    contextMenu(ev.clientX, ev.clientY, [
      { header: `${c.method} ${c.path}` },
      { label: 'Send to Repeater', disabled: !c.entry, action: () => sendToRepeater(c.entry) },
      { label: 'Learn what this endpoint needs', disabled: !c.entry, action: async () => { const e = await getEntry(c.entry); if (e) go.learn(e.target, e.request.raw); } },
      { label: 'Run Auth matrix on the calls that worked', disabled: !calls.some((x) => x.verdict === 'ok'), action: () => runAuthMatrix(calls.filter((x) => x.verdict === 'ok' && x.why !== 'cleanup').map((x) => x.entry)) },
      { label: 'Copy the calls as text', action: () => { copyText(calls.map((x) => `${x.n}\t${VERDICT[x.verdict]?.[1] || x.verdict}\t${x.status || ''}\t${x.method} ${x.url || x.path}\t${x.used.map((u) => `${u.name}=${u.value} (${u.from})`).join(', ')}\t${x.note}`).join('\n')); toast('Copied', 'ok', 1000); } },
    ]);
  }
  function opMenu(r, ev) {
    contextMenu(ev.clientX, ev.clientY, [
      { header: `${r.method} ${r.path}` },
      { label: 'Call only this one', hint: r.inputs.some((i) => i.from) ? 'and what it needs' : '', action: () => { only = new Set([r.key]); refresh(); start(); } },
      { label: 'Send the last request to Repeater', disabled: !r.last, action: () => sendToRepeater(r.last) },
      { sep: true },
      { label: 'Choose all', action: () => setAll(() => true) },
      { label: 'Choose none', action: () => setAll(() => false) },
      { label: 'Choose only reading requests (GET)', action: () => setAll((o) => isRead(o.method)) },
      { label: 'Copy the order as text', action: () => { copyText(model.ops.map((o, i) => `${i + 1}. ${o.method} ${o.path}${o.inputs.length ? `\n${o.inputs.map((x) => `   ${x.name} <- ${x.from || '?'}`).join('\n')}` : ''}`).join('\n')); toast('Copied', 'ok', 1000); } },
    ]);
  }

  const search = h('input', { class: 'input sm apx-search', placeholder: 'Filter', spellcheck: 'false' });
  search.addEventListener('input', debounce(() => { query = search.value.trim().toLowerCase(); refresh(); }, 120));
  const countEl = h('span', { class: 'faint apx-count' });
  const findBtn = h('button', { class: 'btn sm', onclick: find }, iconEl('refresh'), 'Find the order');
  const runBtn = runButton('Call them', 'play', start, () => run.stop());
  const cleanSw = toggleSwitch('Delete them at the end', opt.cleanup, (v) => { opt.cleanup = v; });
  const freshSw = toggleSwitch('Create new objects', opt.fresh, (v) => { opt.fresh = v; cleanSw.classList.toggle('off', !v); cleanSw.querySelector('input').disabled = !v; if (model) find(); });
  const learnSw = toggleSwitch('Correct refused requests', opt.learn, (v) => { opt.learn = v; });
  freshSw.title = 'On: IDs come from objects this run creates. Off: only IDs of objects that exist already.';
  learnSw.title = 'Reads the error message of a refused request, changes the request and sends it again (up to 16 times).';
  cleanSw.title = 'Deletes what the run created, where the API has a DELETE for it.';

  onCtx(() => {
    if (run.running()) return;
    stale = true;
    model = null;
    only = null;
    say('');
    refresh();
  });
  const el = h('div', { class: 'apx-page' },
    h('div', { class: 'apx-tools' }, findBtn, runBtn, freshSw, cleanSw, learnSw, h('div', { class: 'spacer' }), countEl, search,
      h('button', { class: 'btn ghost sm', title: 'Choose the endpoints to call', onclick: (ev) => { const b = ev.currentTarget.getBoundingClientRect(); contextMenu(b.left, b.bottom + 4, [{ label: 'All', action: () => setAll(() => true) }, { label: 'All but DELETE', action: () => setAll((o) => o.method !== 'DELETE') }, { label: 'Only reading requests (GET)', action: () => setAll((o) => isRead(o.method)) }, { label: 'None', action: () => setAll(() => false) }]); } }, iconEl('check'), 'Choose')),
    status,
    split([
      h('div', { class: 'card apx-card' }, table.el),
      split([h('div', { class: 'card apx-card' }, callTable.el), h('div', { class: 'card apx-card' }, split([reqPane.el, respPane.el], { dir: 'h', key: 'apiorder-m', initial: 0.5 }))], { dir: 'h', key: 'apiorder-b', initial: 0.52, min: 260 }),
    ], { dir: 'v', key: 'apiorder-v', initial: 0.5, min: 110 }));
  refresh();
  showCall(null);
  return {
    el,
    show() { table.schedule(); callTable.schedule(); if (!model && !loading) find(); },
    /** Chooses exactly these endpoints ("GET /orders/{id}"); the ones they need are called too. */
    async choose(keys) {
      if (run.running()) return toast('A run is going on: stop it first', 'warn');
      await find();
      const have = (model?.ops || []).filter((o) => keys.includes(o.key) || keys.includes(`${o.method} ${o.path}`)).map((o) => o.key);
      only = new Set(have);
      refresh();
      if (!have.length) toast('These endpoints are not in the list', 'warn');
    },
  };
}
