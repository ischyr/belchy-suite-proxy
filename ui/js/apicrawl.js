// API spec ▸ Crawl: starts with the GET endpoints that are known, takes IDs and links from the JSON
// answers, calls what they lead to, and goes on until nothing new appears (backend: apicrawl.rs).
import { h, toast, split, esc, contextMenu, copyText, statusClass, debounce, toggleSwitch, store, save } from './util.js';
import * as es from './emptystate.js';
import { iconEl } from './icons.js';
import { emit } from './store.js';
import { VTable } from './vtable.js';
import { createMessagePane } from './editor.js';
import { getEntry, sendToRepeater, runAuthMatrix, sendToApiLearn, discoverOnMany } from './actions.js';
import { ctx, onCtx, modelOptions, methodHtml, pathHtml, badge, plural, createRun, runButton } from './apictx.js';

// label and how telling it is: an endpoint shows the best of its answers
const VERDICT = {
  ok: ['ok', 'Works', 0], refused: ['warn', 'Refused', 1], invalid: ['warn', 'Not accepted', 2], other: ['dim', 'Other methods', 3], error: ['bad', 'Failed', 4],
  notcalled: ['dim', 'Not called', 5], notfound: ['dim', 'Not found', 6], same: ['dim', 'Not there', 7],
};
const SOURCE = { new: ['ok', 'New', 'Neither in your traffic nor in the API file'], document: ['info', 'From the file', 'In the API file, never called before'], script: ['info', 'From a script', 'Named in a script of the site, never called before'], traffic: ['', '', ''] };
const HOW = { start: 'start', link: 'link', id: 'ID', guess: 'tried' };
const there = (e) => ['ok', 'refused', 'invalid', 'other'].includes(e.verdict) || (e.verdict === 'notcalled' && e.method !== 'GET');

export function createCrawlView() {
  let eps = new Map();
  let report = null;
  let cur = null;
  let query = '';
  let onlyNew = false;
  let shown = 0;
  const opt = store('apicrawl', { per: 3, max: 500, guess: true, scripts: true, delay_ms: 0 });
  const keep = () => save('apicrawl', opt);

  const status = h('span', { class: 'apx-status' });
  const say = (t, warn = false) => { status.textContent = t; status.title = t; status.classList.toggle('warn', warn); };
  const run = createRun({
    'apicrawl:row': (r) => {
      let e = eps.get(r.key);
      if (!e) eps.set(r.key, (e = { id: r.key, key: r.key, method: r.method, origin: r.origin, path: r.path, source: r.source, calls: [], ids: 0, links: 0, verdict: r.verdict, n: eps.size + 1 }));
      e.calls.push({ ...r, id: r.n });
      e.ids += r.ids;
      e.links += r.links;
      if ((VERDICT[r.verdict]?.[2] ?? 9) <= (VERDICT[e.verdict]?.[2] ?? 9)) { e.verdict = r.verdict; e.status = r.status; e.note = r.note; e.entry = r.entry; }
      e.from ||= r.from;
      e.how ||= r.how;
      redraw();
    },
    'apicrawl:done': (r) => {
      report = r;
      const all = [...eps.values()];
      const fresh = all.filter((e) => e.source !== 'traffic' && there(e)).length;
      say(r.error || [r.stopped ? 'Stopped' : r.reason ? `Ended: ${r.reason}` : 'Finished: nothing new appears any more', plural(r.sent, 'request'), plural(all.filter(there).length, 'endpoint'), `${fresh} never called before`, r.waiting ? `${r.waiting} addresses left` : ''].filter(Boolean).join(' · '), !!r.error);
      refresh();
      if (table.selectedId == null && table.view.length) table.selectIndex(0);
    },
  }, (on) => { runBtn.set(on); table.refreshEmpty(); calls.refreshEmpty(); });

  let timer = 0;
  const redraw = () => { if (!timer) timer = setTimeout(() => { timer = 0; refresh(); if (run.running()) { const a = [...eps.values()]; say(`${plural(a.reduce((s, e) => s + e.calls.filter((c) => c.status).length, 0), 'answer')} · ${plural(a.filter(there).length, 'endpoint')} · ${a.filter((e) => e.source !== 'traffic' && there(e)).length} never called before`); } }, 150); };

  function refresh() {
    const all = [...eps.values()];
    table.setData(all.filter((e) => (!onlyNew || (e.source !== 'traffic' && there(e))) && (!query || `${e.method} ${e.origin}${e.path}`.toLowerCase().includes(query))));
    table.refreshEmpty();
    const n = all.filter((e) => e.source !== 'traffic' && there(e)).length;
    useBtn.disabled = !all.some(there);
    newBtn.lastChild.textContent = n ? `Only new (${n})` : 'Only new';
    if (cur) calls.setData(eps.get(cur)?.calls || []);
  }

  const state = (e) => { const [cls, label] = VERDICT[e.verdict] || ['dim', e.verdict]; return `${badge(cls, label)}${e.status ? ` <span class="${statusClass(e.status)}">${e.status}</span>` : ''}`; };
  const table = new VTable({
    storeKey: 'apicrawl',
    empty: () => (eps.size ? es.noMatch() : run.running() ? es.busy('', 'Collecting the endpoints to start with…') : report ? es.done('Nothing to start with', report.error || '', 'radar')
      : es.idle('Not started yet', 'Press Start crawling. Belchy calls the GET endpoints it knows, takes IDs and links from the answers, and follows them until nothing new appears.', 'radar')),
    onSelect: showEndpoint,
    onContext: menu,
    onActivate: (e) => e.entry && sendToRepeater(e.entry),
    rowClass: (e) => (there(e) ? '' : 'apx-off'),
    columns: [
      { key: 'source', label: 'Known', width: 96, html: (e) => { const [cls, l, t] = SOURCE[e.source] || SOURCE.traffic; return l && there(e) ? badge(cls, l, t) : ''; }, sortGet: (e) => (there(e) ? ['new', 'script', 'document', 'traffic'].indexOf(e.source) : 9) },
      { key: 'method', label: 'Method', width: 70, html: (e) => methodHtml(e.method) },
      { key: 'path', label: 'Endpoint', width: 270, html: (e) => pathHtml(e.path), title: (e) => e.origin + e.path },
      { key: 'verdict', label: 'Answer', width: 140, html: state, title: (e) => e.note || '', sortGet: (e) => VERDICT[e.verdict]?.[2] ?? 9 },
      { key: 'calls', label: 'Calls', width: 62, align: 'right', get: (e) => e.calls.filter((c) => c.status).length || '', sortGet: (e) => e.calls.length },
      { key: 'ids', label: 'IDs', width: 48, align: 'right', get: (e) => e.ids || '', sortGet: (e) => e.ids, title: () => 'New IDs in its answers' },
      { key: 'from', label: 'Found through', width: 260, cls: 'dim', title: (e) => e.from },
      { key: 'host', label: 'Host', width: 140, cls: 'dim', get: (e) => e.origin.split('://')[1] || '' },
    ],
  });
  const calls = new VTable({
    storeKey: 'apicrawl-calls',
    sort: { key: 'n', dir: 1 },
    empty: () => (cur ? es.done('Not called', eps.get(cur)?.note || '') : es.idle('No endpoint selected', 'The calls of the selected endpoint are listed here.', 'list')),
    onSelect: showCall,
    onActivate: (c) => c.entry && sendToRepeater(c.entry),
    onContext: callMenu,
    columns: [
      { key: 'n', label: '#', width: 44, align: 'right' },
      { key: 'url', label: 'Address', width: 210, title: (c) => c.url, html: (c) => `<span class="mono pv-v">${esc(c.url)}</span>` },
      { key: 'verdict', label: 'Answer', width: 130, html: state, title: (c) => c.note },
      { key: 'how', label: 'By', width: 48, get: (c) => HOW[c.how] || c.how, cls: 'dim' },
      { key: 'from', label: 'From', width: 200, cls: 'dim', title: (c) => c.from },
      { key: 'size', label: 'Size', width: 60, align: 'right', get: (c) => (c.status ? c.size : '') },
      { key: 'ms', label: 'ms', width: 48, align: 'right', get: (c) => (c.status ? c.ms : '') },
    ],
  });
  const reqPane = createMessagePane({ title: 'Request', waiting: 'Nothing sent yet', empty: 'Select an endpoint', storeKey: 'apicrawl-req' });
  const respPane = createMessagePane({ title: 'Response', waiting: 'No response yet', empty: 'Select an endpoint', storeKey: 'apicrawl-resp' });
  table.link(reqPane, respPane);

  function showEndpoint(e) {
    const same = cur === e.key;
    cur = e.key;
    calls.setData(e.calls);
    calls.refreshEmpty();
    if (same && calls.selectedId != null) return;
    const best = e.calls.find((c) => c.entry && c.entry === e.entry) || e.calls[0];
    if (best) calls.select(best.id, true); else showCall(null);
  }
  async function showCall(c) {
    const me = ++shown;
    const e = c?.entry ? await getEntry(c.entry).catch(() => null) : null;
    if (me !== shown) return;
    if (!e) { const t = !c ? 'Select an endpoint' : c.entry ? 'No longer in History' : c.note ? `Not sent: ${c.note}` : 'Nothing was sent'; reqPane.setTitle('Request'); reqPane.setEmpty(t); respPane.setEmpty(c ? 'No response' : t); return; }
    reqPane.setMessage(e.request, { title: `Request · call ${c.n}` });
    if (e.response) respPane.setMessage(e.response, { title: 'Response' });
    else respPane.setEmpty(c.note || 'No response');
  }

  /** One request for each of these endpoints. */
  const entries = (list) => list.filter((e) => there(e) && e.entry).map((e) => e.entry);
  const fresh = () => [...eps.values()].filter((e) => e.source !== 'traffic');
  const text = (list) => list.map((e) => `${e.method}\t${e.origin}${e.path}\t${VERDICT[e.verdict]?.[1] || e.verdict}\t${e.status || ''}\t${e.from || ''}`).join('\n');
  function useItems(list, what) {
    const ids = entries(list);
    return [
      { label: `Run Auth matrix on ${what}`, hint: String(ids.length), disabled: !ids.length, action: () => runAuthMatrix(ids) },
      { label: `Discover hidden parameters on ${what}`, hint: String(ids.length), disabled: !ids.length, action: () => discoverOnMany(ids) },
      { label: `Copy ${what} as text`, disabled: !list.length, action: () => { copyText(text(list)); toast('Copied', 'ok', 1000); } },
    ];
  }
  function menu(e, ev) {
    contextMenu(ev.clientX, ev.clientY, [
      { header: `${e.method} ${e.path}` },
      { label: 'Send to Repeater', disabled: !e.entry, action: () => sendToRepeater(e.entry) },
      { label: 'Learn what this endpoint needs', disabled: !e.entry, action: () => sendToApiLearn(e.entry) },
      { label: 'Show in History', disabled: !e.entry, action: () => { emit('navigate', 'history'); emit('history:reveal', e.entry); } },
      { sep: true },
      ...useItems([e], 'this one'),
      { sep: true },
      ...useItems(fresh().filter(there), 'the new ones'),
    ]);
  }
  function callMenu(c, ev) {
    contextMenu(ev.clientX, ev.clientY, [
      { header: c.url },
      { label: 'Send to Repeater', disabled: !c.entry, action: () => sendToRepeater(c.entry) },
      { label: 'Show in History', disabled: !c.entry, action: () => { emit('navigate', 'history'); emit('history:reveal', c.entry); } },
      { label: 'Copy address', action: () => copyText(c.origin + c.url) },
    ]);
  }

  async function start() {
    eps = new Map();
    report = null;
    cur = null;
    table.selectedId = null;
    calls.selectedId = null;
    calls.setData([]);
    showCall(null);
    refresh();
    say('Starting…');
    if (!(await run.start('apicrawl_run', { spec: { options: modelOptions(), who: ctx.who, ...opt } }))) say('');
  }

  const num = (key, label, min, max, title, w = 62) => h('label', { class: 'apx-f', title }, label, h('input', { class: 'input sm', type: 'number', min, max, value: opt[key], style: { width: `${w}px` }, onchange: (e) => { opt[key] = Math.max(min, Math.min(max, parseInt(e.target.value, 10) || min)); e.target.value = opt[key]; keep(); } }));
  const runBtn = runButton('Start crawling', 'play', start, () => run.stop());
  const guessSw = toggleSwitch('Try neighbours', opt.guess, (v) => { opt.guess = v; keep(); });
  guessSw.title = 'When /orders lists the ID 57, /orders/57 is called too, even if nobody ever mentioned that address. Each guess is held against a made-up address.';
  const scriptSw = toggleSwitch('Addresses from scripts', opt.scripts, (v) => { opt.scripts = v; keep(); });
  scriptSw.title = 'Also start with the addresses that the JS analyzer found in the scripts of the site.';
  const newBtn = h('button', { class: 'chip-toggle', onclick: () => { onlyNew = !onlyNew; newBtn.classList.toggle('on', onlyNew); refresh(); } }, h('span', {}, 'Only new'));
  const search = h('input', { class: 'input sm apx-search', placeholder: 'Filter', spellcheck: 'false' });
  search.addEventListener('input', debounce(() => { query = search.value.trim().toLowerCase(); refresh(); }, 120));
  const useBtn = h('button', { class: 'btn sm', disabled: true, onclick: (ev) => { const b = ev.currentTarget.getBoundingClientRect(); contextMenu(b.left, b.bottom + 4, [...useItems(fresh().filter(there), 'the new ones'), { sep: true }, ...useItems([...eps.values()].filter(there), 'all of them')]); } }, iconEl('forward'), 'Continue with');

  onCtx((what) => { if (what === 'doc' && !run.running()) table.refreshEmpty(); });
  const el = h('div', { class: 'apx-page' },
    h('div', { class: 'apx-tools' }, runBtn,
      num('per', 'Answers per endpoint', 1, 50, 'How many different IDs to try on each endpoint', 54), num('max', 'Most requests', 1, 20000, 'The crawl ends after this many requests', 74), num('delay_ms', 'Delay (ms)', 0, 10000, 'Milliseconds to wait before the next requests'),
      guessSw, scriptSw, h('div', { class: 'spacer' }), newBtn, search, useBtn),
    status,
    split([
      split([h('div', { class: 'card apx-card' }, table.el), h('div', { class: 'card apx-card' }, calls.el)], { dir: 'h', key: 'apicrawl-h', initial: 0.6, min: 260 }),
      h('div', { class: 'card apx-card' }, split([reqPane.el, respPane.el], { dir: 'h', key: 'apicrawl-m', initial: 0.42 })),
    ], { dir: 'v', key: 'apicrawl-v', initial: 0.56, min: 110 }));
  refresh();
  showCall(null);
  return { el, show() { table.schedule(); calls.schedule(); }, start: () => { if (!run.running()) start(); } };
}
