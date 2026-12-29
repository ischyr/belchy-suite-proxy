// Params ▸ Discover ▸ Every captured request: the queue. All requests in History with look-alikes
// merged (backend: paramqueue.rs), looked through one after the other by the same engine that
// Discover uses for one request (paramminer.js), into the same list of finds.
import { h, toast, esc, contextMenu, toggleSwitch, modal, debounce, statusClass } from './util.js';
import * as es from './emptystate.js';
import { iconEl } from './icons.js';
import { invoke, listen } from './api.js';
import { on, emit, state } from './store.js';
import { pget, pset } from './pstore.js';
import { VTable } from './vtable.js';
import { getEntry, sendToRepeater } from './actions.js';
import { startJob } from './jobs.js';
import { KINDS, kindsFor, buildCandidates, learnNames, estimate, mine } from './paramminer.js';
import { PARAM_NAMES, HEADER_NAMES } from './minerwords.js';
import { methodHtml, pathHtml, badge, plural } from './apictx.js';

const DONE = 'hiddenParams.done';
/** found on this many endpoints: the whole site reads it, asking the others adds nothing */
const EVERYWHERE = 3;
const STATE = {
  waiting: ['dim', 'Waiting'], running: ['info', 'Running'], done: ['ok', 'Done'], login: ['warn', 'Login needed'], gone: ['dim', 'Gone'],
  failed: ['bad', 'Failed'], stopped: ['dim', 'Stopped'], skipped: ['dim', 'Nothing to guess'],
};
const wait = (ms) => new Promise((r) => setTimeout(r, ms));

/**
 * api: { opts, names(kinds, host) → {names, headerExtra}, savedFindings(), store(finding, where, target, cap),
 *        request(ev, row, target), say(text), note(level, text), state(on), show(sel), who() }
 */
export function createQueue(api) {
  const o = { hosts: [], merge: true, only: null };
  let q = null; // { rows, captured, files, out_of_scope, hosts, scoped }
  let writes = null; // null: not asked yet
  let live = false;
  let running = false;
  let stop = false;
  let epoch = 0; // another project: whatever still runs belongs to the old one
  let loadedFor = '';
  let loading = null;
  let ticks = new Map(); // key → ticked by hand
  let st = new Map(); // key → { state, done, batches, found, sent, note }
  let again = new Set(); // finished before, chosen once more
  let wake = () => {};

  const doneBefore = () => pget(DONE, {}) || {};
  const need = () => q && !q.scoped && !o.hosts.length && !o.only; // no scope: every site ever opened
  const rows = () => (need() ? [] : q?.rows || []);
  const canWrite = (r) => !r.writes || writes === true;
  function ticked(r) {
    if (ticks.has(r.key)) return ticks.get(r.key);
    if (r.why || !canWrite(r)) return false;
    return !doneBefore()[r.key] || again.has(r.key);
  }
  const open = (r) => ticked(r) && !['done', 'running', 'login', 'gone', 'failed', 'skipped'].includes(st.get(r.key)?.state);
  /** ticked, or it would be if requests that change data were included */
  const wanted = (r) => ticked(r) || (writes === null && r.writes && !r.why && !ticks.has(r.key) && !doneBefore()[r.key]);

  // ---------------------------------------------------------------- the list

  let queued = null;
  /** One at a time; asked while it reads, it reads once more with what was chosen by then. */
  function load() {
    if (loading) return (queued ||= loading.then(() => { queued = null; return load(); }));
    loading = read();
    return loading;
  }
  async function read() {
    const mine_ = epoch;
    const key = `${state.rows.length}|${JSON.stringify(o)}`;
    try {
      const r = await invoke('params_queue', { options: { hosts: o.hosts, merge: o.merge, only: o.only || [] } });
      if (mine_ !== epoch) return;
      q = r;
      loadedFor = key;
    } catch (e) {
      toast(String(e), 'error', 6000);
    } finally {
      loading = null;
    }
    refresh();
    wake();
  }

  /** inputs saved for this endpoint, from this run and from earlier ones */
  const has = (r) => counts.get(r.key) || 0;
  function stateHtml(r) {
    const s = st.get(r.key);
    if (s) {
      const [cls, label] = STATE[s.state];
      if (s.state === 'running') return `${badge(cls, s.batches ? `${Math.round((s.done / s.batches) * 100)} %` : 'Running')}${s.found ? ` <span class="pq-found">${s.found} found</span>` : ''}`;
      if (s.state === 'done') return has(r) ? badge('ok', `${has(r)} found`) : `<span class="faint">${s.note ? 'nothing else found' : 'nothing found'}</span>`;
      return `${badge(cls, label)}${s.found ? ` <span class="pq-found">${s.found} found</span>` : ''}`;
    }
    const d = doneBefore()[r.key];
    if (d && !ticked(r)) return `<span class="faint">done before${has(r) ? `, ${has(r)} found` : ''}</span>`;
    if (r.why && !ticked(r)) return `<span class="pq-why">${esc(r.why)}</span>`;
    if (!ticked(r)) return `<span class="faint">${r.writes && !canWrite(r) ? 'changes data' : 'left out'}</span>`;
    return running ? '<span class="faint">waiting</span>' : '';
  }
  const stateText = (r) => st.get(r.key)?.note || (r.why ? `${r.why}. Tick it to include it anyway: it is then sent many times.` : '');

  const table = new VTable({
    storeKey: 'pm-queue',
    empty: () => (!q ? es.busy('', 'Reading History…')
      : need() ? es.done('Pick a host first', 'No scope is set, so this list would hold every site you opened. Set a scope, or choose hosts above.', 'globe')
        : es.idle('No requests to look at yet', q.out_of_scope ? `Nothing in scope so far: ${plural(q.out_of_scope, 'request')} to other hosts.` : 'Browse the application through Belchy. Every request is listed here once.', 'braces')),
    onSelect: (r) => api.show({ queue: true, id: r.id }),
    onContext: menu,
    onActivate: (r) => tick(r),
    rowClass: (r) => (ticked(r) || st.has(r.key) ? '' : 'apx-off'),
    columns: [
      { key: 'on', label: '', width: 44, html: (r) => `<input type="checkbox" class="apx-chk" data-k="${esc(r.key)}"${ticked(r) ? ' checked' : ''} tabindex="-1">`, sortGet: (r) => (ticked(r) ? 0 : 1) },
      { key: 'method', label: 'Method', width: 70, html: (r) => methodHtml(r.method) },
      { key: 'path', label: 'Address', width: 260, html: (r) => `${(q?.hosts.length || 0) > 1 ? `<span class="faint">${esc(r.host)}</span>` : ''}${pathHtml(r.path)}`, title: (r) => `${r.origin}${r.path}`, sortGet: (r) => r.host + r.path },
      { key: 'state', label: 'State', width: 150, html: stateHtml, title: stateText, sortGet: (r) => st.get(r.key)?.state || (r.why ? 'z' : ticked(r) ? 'waiting' : 'y') },
      { key: 'names', label: 'Known inputs', width: 170, get: (r) => r.names.join(', '), sortGet: (r) => r.names.length, cls: 'dim' },
      { key: 'captured', label: 'Captured', width: 84, align: 'right', get: (r) => `${r.captured}×`, sortGet: (r) => r.captured },
      { key: 'status', label: 'Status', width: 68, html: (r) => `<span class="${statusClass(r.status)}">${r.status}</span>` },
    ],
  });
  // handled on mousedown: selecting the row draws it again before a click would arrive
  table.el.addEventListener('mousedown', (e) => {
    const c = e.target.closest?.('.apx-chk');
    if (!c) return;
    e.preventDefault();
    e.stopPropagation();
    const r = rows().find((x) => x.key === c.dataset.k);
    if (r) tick(r);
  }, true);
  table.el.addEventListener('click', (e) => { if (e.target.closest?.('.apx-chk')) e.preventDefault(); }, true);

  function tick(r) {
    const v = !ticked(r);
    ticks.set(r.key, v);
    if (v && st.get(r.key)?.state !== 'running') st.delete(r.key); // once more
    refresh();
    wake();
  }
  function setAll(fn) {
    for (const r of rows()) ticks.set(r.key, !!fn(r));
    refresh();
    wake();
  }
  function menu(r, ev) {
    contextMenu(ev.clientX, ev.clientY, [
      { header: `${r.method} ${r.path}` },
      { label: 'Look at this one only', disabled: running, action: () => { st.delete(r.key); setAll((x) => x.key === r.key); start(); } },
      { label: 'Open in Discover as one request', action: async () => { const e = await getEntry(r.id); if (e) emit('send:paramminer', { target: e.target, text: e.request.raw }); } },
      { label: 'Send to Repeater', action: () => sendToRepeater(r.id) },
      { label: 'Show in History', action: () => { emit('navigate', 'history'); emit('history:reveal', r.id); } },
      { sep: true },
      ...chooseItems(),
    ]);
  }
  const chooseItems = () => [
    { label: 'Tick everything that is safe to repeat', action: () => { ticks.clear(); again = new Set(rows().map((r) => r.key)); for (const [k, s] of [...st]) if (s.state !== 'running') st.delete(k); refresh(); wake(); } },
    { label: 'Tick only what was never looked at', action: () => { ticks.clear(); again.clear(); refresh(); wake(); } },
    { label: 'Tick only reading requests (GET)', action: () => setAll((r) => !r.writes && !r.why) },
    { label: 'Tick nothing', action: () => setAll(() => false) },
  ];

  /** Requests one endpoint takes when nothing is found. */
  function cost(r) {
    const k = kindsOf(r);
    const n = { query: PARAM_NAMES.length, form: PARAM_NAMES.length, json: PARAM_NAMES.length, cookie: PARAM_NAMES.length, header: HEADER_NAMES.length };
    if (!api.opts.builtin) return 0;
    return estimate(Object.fromEntries(k.map((x) => [x, n[x]])), Object.fromEntries(k.map((x) => [x, x === 'header' ? Math.min(24, api.opts.batch) : api.opts.batch])), api.opts.values);
  }
  const kindsOf = (r) => Object.keys(KINDS).filter((k) => api.opts.kinds[k] && (k === 'json' ? r.body === 'json' : k === 'form' ? r.body === 'form' : true));

  function summary() {
    const todo = rows().filter((r) => open(r));
    if (!todo.length) return q && !need() ? 'Nothing ticked' : '';
    if (!Object.values(api.opts.kinds).some(Boolean)) return 'Pick at least one location';
    const n = todo.reduce((s, r) => s + cost(r), 0);
    const extra = [api.opts.learn && '+ names learnt from the target', api.opts.wordlist && '+ the wordlist'].filter(Boolean).join(' ');
    return `${plural(todo.length, 'endpoint')} · about ${Math.round(n / todo.length).toLocaleString()} requests each, ${n.toLocaleString()} in all ${extra}`;
  }

  let counts = new Map(); // endpoint → inputs found on it
  function refresh() {
    counts = new Map();
    for (const f of api.savedFindings()) if (f.key) counts.set(f.key, (counts.get(f.key) || 0) + 1);
    table.setData(rows().map((r, i) => ({ ...r, id: r.id, i })));
    table.refreshEmpty();
    const list = rows();
    const n = list.filter(ticked).length;
    countEl.textContent = list.length ? `${n} of ${list.length} ticked` : '';
    countEl.title = q ? `${plural(q.captured, 'request')} looked at. Left out: ${q.files.toLocaleString()} images, scripts and styles, ${q.out_of_scope.toLocaleString()} out of scope.` : '';
    const w = list.filter((r) => r.writes && !r.why).length;
    writeSw.lastChild.textContent = `Requests that change data${w ? ` (${w})` : ''}`;
    writeSw.set(writes === true);
    hostBtn.lastChild.textContent = o.only ? `${o.only.length} chosen` : o.hosts.length === 1 ? o.hosts[0] : o.hosts.length ? `${o.hosts.length} hosts` : q?.scoped ? 'All hosts in scope' : 'Choose hosts';
    hostBtn.classList.toggle('primary', !!need());
    estEl.textContent = summary();
    estEl.title = estEl.textContent;
  }

  function hostMenu(ev) {
    const b = ev.currentTarget.getBoundingClientRect();
    const set = (fn) => () => { fn(); load(); };
    const all = q?.hosts || [];
    contextMenu(b.left, b.bottom + 4, [
      o.only && { label: 'Every captured request again', action: set(() => { o.only = null; }) },
      o.only && { sep: true },
      q?.scoped && { label: 'All hosts in scope', checked: !o.hosts.length && !o.only, action: set(() => { o.hosts = []; o.only = null; }) },
      { header: all.length ? (q?.scoped ? 'Only these' : 'No scope is set: choose hosts') : 'No traffic yet' },
      ...all.slice(0, 40).map(([host, n]) => ({ label: host, hint: String(n), checked: o.hosts.includes(host), action: set(() => { o.only = null; o.hosts = o.hosts.includes(host) ? o.hosts.filter((x) => x !== host) : [...o.hosts, host]; }) })),
    ]);
  }

  // ---------------------------------------------------------------- the run

  /** null: cancelled, true: with them, false: only those that read */
  function askWrites(list) {
    const n = list.length;
    const by = new Map();
    for (const r of list) by.set(r.method, (by.get(r.method) || 0) + 1);
    const reads = rows().filter((r) => open(r) && !r.writes).length;
    return new Promise((resolve) => {
      let v = null;
      const pick = (x) => (c) => { v = x; c(); };
      modal({
        title: `Include ${plural(n, 'request')} that can change data?`,
        width: 520,
        onClose: () => resolve(v),
        body: h('div', { class: 'dim', style: { whiteSpace: 'pre-wrap' } }, `${[...by].map(([m, k]) => `${k} ${m}`).join(', ')}. To find hidden inputs, each of them is sent about ${Math.round(list.reduce((s, r) => s + cost(r), 0) / n)} times with extra names in it. That can create or change data on the server many times over.\n\nRequests that log out, delete, pay or send messages stay unticked either way.`),
        actions: [
          { label: 'Cancel', action: (c) => c() },
          { label: reads ? `Only the ${reads} that read` : 'Leave them out', action: pick(false) },
          { label: 'Include them', cls: 'primary', action: pick(true) },
        ],
      });
    });
  }

  async function start() {
    if (running) return;
    if (!q || `${state.rows.length}|${JSON.stringify(o)}` !== loadedFor) await load();
    if (need()) return toast('No scope is set: choose the hosts first', 'warn');
    if (!Object.values(api.opts.kinds).some(Boolean)) return toast('Pick at least one location to guess in', 'warn');
    if (writes === null) {
      const w = rows().filter((r) => r.writes && wanted(r) && !ticked(r));
      if (w.length) {
        const v = await askWrites(w);
        if (v === null) return;
        writes = v;
        refresh();
      }
    }
    for (const [k, s] of [...st]) if (['stopped', 'failed', 'login'].includes(s.state)) st.delete(k); // another try
    if (!live && !rows().some(open)) return toast(rows().length ? 'Nothing left to look at: tick a request to look at it again' : 'No captured request to look at', 'info');

    running = true;
    stop = false;
    const me = epoch;
    const started = Date.now();
    const names = new Map(); // host → names
    const tally = { sent: 0, found: 0, ended: 0 };
    let bad = 0;
    let locked = 0;
    let fatal = null;
    const everywhere = new Map();
    const seen = (origin, f) => {
      const k = `${origin}|${f.location}|${f.name.toLowerCase()}`;
      if (!everywhere.has(k)) everywhere.set(k, new Set());
      return everywhere.get(k);
    };
    for (const f of api.savedFindings()) seen(f.origin, f).add(`${f.method} ${f.path}`);
    api.state(true);
    api.say('Starting…');
    refresh();
    const job = startJob({ kind: 'params', title: 'Parameter discovery', target: 'every captured request', view: 'params', unit: 'endpoints', onStop: () => { halt(); }, stopped: () => stop });
    const over = () => stop || fatal || me !== epoch;
    const say = () => {
      const left = rows().filter(open).length;
      const active = [...st.values()].filter((s) => s.state === 'running').length;
      job.progress(tally.ended, tally.ended + left + active);
      api.say(active || left ? `${tally.ended}/${tally.ended + left + active} endpoints · ${plural(tally.sent, 'request')} · ${tally.found} found` : `Waiting for new requests · ${tally.ended} endpoints · ${tally.found} found`);
      if (!active && !left) job.label('waiting for new requests');
    };

    async function one(r) {
      const s = { state: 'running', done: 0, batches: 0, found: 0, sent: 0, note: '' };
      st.set(r.key, s);
      redraw();
      const end = (state_, note = '') => { s.state = state_; s.note = note; redraw(); };
      let target, text, captured;
      try {
        [target, text] = await invoke('api_login', { entry: r.id, who: api.who() });
        captured = await getEntry(r.id);
      } catch (e) {
        bad++;
        return end('failed', String(e));
      }
      const avail = kindsFor(text);
      const kinds = Object.keys(KINDS).filter((k) => avail[k].ok && api.opts.kinds[k]);
      if (!kinds.length) return end('skipped', 'None of the chosen locations fits this request');
      if (!names.has(target.host)) names.set(target.host, api.names(kinds, target.host));
      const host = await names.get(target.host);
      const list = new Set(host.names);
      if (api.opts.learn) for (const n of [...learnNames(text), ...learnNames(captured?.response?.pretty || '', 400)]) list.add(n);
      const cand = buildCandidates(text, kinds, { names: [...list], headers: api.opts.builtin ? HEADER_NAMES : [], extraHeaders: host.headerExtra });
      const known_ = new Set();
      for (const k of kinds) {
        const known = (n) => (everywhere.get(`${r.origin}|${KINDS[k].location}|${n.toLowerCase()}`)?.size || 0) >= EVERYWHERE;
        cand[k] = cand[k].filter((x) => { const n = k === 'header' ? x[0] : x; if (!known(n)) return true; known_.add(n); return false; });
      }
      const label = `${r.method} ${r.path}`;
      job.label(label);
      let quit = '';
      let base = 0;
      const path = text.match(/^\S+\s+(\S+)/)?.[1].split('?')[0] || r.path;
      const res = await mine({
        request: text, candidates: cand, values: api.opts.values, concurrency: api.opts.concurrency, delay: api.opts.delay, cacheBuster: api.opts.cacheBuster,
        batch: Object.fromEntries(Object.keys(KINDS).map((k) => [k, k === 'header' ? Math.min(24, api.opts.batch) : api.opts.batch])),
        send: async (t) => {
          for (let n = 0; ; n++) {
            const a = await api.send(target, t);
            if (a.status !== 429) return a;
            if (n === 3) { fatal = 'The server says it gets too many requests (429). Set a delay and start again.'; return a; }
            const after = +(a.raw.match(/^retry-after:\s*(\d+)/im) || [])[1] || 3 * (n + 1);
            job.label(`${label}: too many requests, waiting ${Math.min(30, after)} s`);
            for (let i = 0; i < Math.min(30, after) * 5 && !over(); i++) await wait(200);
          }
        },
        gate: job.gate,
        stopped: () => over() || !!quit,
        emit: (ev) => {
          if (me !== epoch) return;
          if (ev.type === 'request') {
            tally.sent++;
            s.sent++;
            api.request(ev, label, target);
            if (ev.purpose === 'baseline' && ev.status && ++base === 1 && r.status < 400) {
              const to = ev.status >= 300 && ev.status < 400 ? (ev.raw.match(/^location:\s*(\S+)/im) || [])[1] || '' : '';
              const login = ev.status === 401 || ev.status === 403 || (r.status < 300 && /log-?in|sign-?in|auth|sso/i.test(to));
              if (login && api.who() !== 'none') quit = 'login';
              else if (ev.status === 404 || ev.status === 410) quit = 'gone';
              if (quit) s.note = quit === 'gone' ? 'It answers “not found” now' : `Answered ${ev.status} instead of ${r.status}`;
            }
          } else if (ev.type === 'progress') { s.done = ev.done; s.batches = ev.batches; redraw(); say(); }
          else if (ev.type === 'finding') {
            s.found++;
            tally.found++;
            job.found(tally.found);
            const where = seen(r.origin, ev.finding);
            where.add(`${r.method} ${path}`);
            if (where.size === EVERYWHERE) api.note('info', `${ev.finding.name} works on ${EVERYWHERE} endpoints of ${r.host}: not guessed again on the others`);
            api.store(ev.finding, { origin: r.origin, method: r.method, path }, target, 16384, r.key);
          } else if (ev.type === 'note' && (ev.level === 'warn' || ev.level === 'error')) api.note(ev.level, `${label}: ${ev.text}`);
        },
      });
      if (me !== epoch) return;
      if (quit) { locked = quit === 'login' ? locked + 1 : 0; bad = 0; tally.ended++; return end(quit, s.note); }
      if (res.error) { bad++; tally.ended++; api.note('error', `${label}: ${res.error}`); return end('failed', res.error); }
      bad = 0;
      locked = 0;
      if (res.stopped) return end('stopped');
      tally.ended++;
      const all = doneBefore();
      all[r.key] = { at: Date.now(), found: s.found };
      const keys = Object.keys(all);
      if (keys.length > 5000) for (const k of keys.sort((a, b) => all[a].at - all[b].at).slice(0, keys.length - 5000)) delete all[k];
      pset(DONE, all);
      again.delete(r.key);
      ticks.delete(r.key);
      end('done', known_.size ? `Not guessed here, because the whole site reads ${known_.size === 1 ? 'it' : 'them'}: ${[...known_].join(', ')}` : '');
    }

    async function worker() {
      while (!over()) {
        const r = rows().find(open);
        if (!r) {
          // others may still be busy; in live mode the next request can come at any time
          if (!live) return;
          say();
          await new Promise((done) => { wake = done; setTimeout(done, 1000); });
          await job.gate();
          continue;
        }
        await one(r);
        if (bad >= 3) fatal = 'Three endpoints in a row could not be reached';
        if (locked >= 3) fatal = 'The last three endpoints wanted a login. Log in again through the proxy, or choose another login under Send as, then start once more.';
        if (!over()) say();
      }
    }
    try {
      await Promise.all(Array.from({ length: Math.max(1, Math.min(6, api.opts.endpoints || 2)) }, worker));
    } catch (e) {
      fatal = String(e?.message || e);
    }
    const old = me !== epoch;
    if (old) stop = true;
    job.end({ error: old ? null : fatal });
    running = false;
    wake = () => {};
    api.state(false);
    if (old) return refresh();
    const secs = Math.round((Date.now() - started) / 1000);
    const t = secs > 90 ? `${Math.round(secs / 60)} min` : `${secs} s`;
    if (fatal) api.note('error', fatal);
    api.say(`${fatal ? 'Ended early' : stop ? 'Stopped' : 'Finished'} · ${plural(tally.ended, 'endpoint')} · ${plural(tally.sent, 'request')} in ${t} · ${tally.found} found`);
    if (fatal) toast(fatal, 'error', 8000);
    else if (!stop) toast(tally.found ? `Found ${plural(tally.found, 'hidden input')} on ${plural(tally.ended, 'endpoint')}` : `Looked at ${plural(tally.ended, 'endpoint')}: nothing changed the responses`, tally.found ? 'ok' : 'info', 5000);
    refresh();
  }

  function halt() {
    if (!running) return;
    stop = true;
    api.say('Stopping…');
    wake();
  }

  let timer = 0;
  const redraw = () => { if (!timer) timer = setTimeout(() => { timer = 0; refresh(); }, 200); };

  // ---------------------------------------------------------------- controls

  const hostBtn = h('button', { class: 'btn sm apx-hosts', onclick: hostMenu }, iconEl('globe'), h('span', {}, ''));
  const mergeSw = toggleSwitch('Skip look-alikes', o.merge, (v) => { o.merge = v; load(); });
  mergeSw.title = 'On: /orders/57 and /orders/58 are one, and so are pages of the same kind. Off: every different address is looked at.';
  const writeSw = toggleSwitch('Requests that change data', false, (v) => { writes = v; refresh(); wake(); });
  writeSw.title = 'POST, PUT and PATCH. Each is sent many times over, so it can create or change data on the server.';
  const liveSw = toggleSwitch('Keep going with new requests', false, (v) => { live = v; if (v) load(); wake(); });
  liveSw.title = 'While it runs, requests you capture from now on are looked at too. Browse, and the finds appear here.';
  const countEl = h('span', { class: 'faint apx-count' });
  const estEl = h('div', { class: 'pq-est' });
  const el = h('div', { class: 'card pq-card' },
    h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Captured requests'), countEl, h('div', { class: 'spacer' }),
      h('button', { class: 'btn ghost sm', onclick: (ev) => { const b = ev.currentTarget.getBoundingClientRect(); contextMenu(b.left, b.bottom + 4, chooseItems()); } }, iconEl('check'), 'Choose'), hostBtn),
    h('div', { class: 'pq-sw' }, mergeSw, writeSw, liveSw),
    table.el, estEl);

  const fresh = debounce(() => { if (live) load(); }, 1200);
  on('history', () => { if (live) fresh(); });
  listen('project:changed', () => {
    epoch++;
    stop = true;
    wake();
    q = null;
    loadedFor = '';
    writes = null;
    live = false;
    liveSw.set(false);
    o.hosts = [];
    o.only = null;
    ticks.clear();
    again.clear();
    st.clear();
    refresh();
  });

  return {
    el, start, stop: halt, refresh,
    running: () => running,
    epoch: () => epoch,
    /** The page is on screen: read History again when there is more of it. */
    show() { if (!running && !loading && `${state.rows.length}|${JSON.stringify(o)}` !== loadedFor) load(); table.schedule(); },
    /** Only these History entries. */
    async only(ids) {
      if (running) return toast('Discover is running: stop it first', 'warn');
      o.only = ids;
      o.hosts = [];
      ticks.clear();
      st.clear();
      await load();
      again = new Set(rows().map((r) => r.key));
      refresh();
    },
  };
}
