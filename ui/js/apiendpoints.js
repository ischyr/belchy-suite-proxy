// API ▸ Endpoints: the client's API file as a list to try and test (backend: apitry.rs). Left the
// endpoints with their last answers, right the request of one of them as fields, as raw text and as
// the file describes it, with the answer below. Works before there is any traffic.
import { h, toast, split, esc, contextMenu, copyText, statusClass, debounce, modal, fmtBytes } from './util.js';
import * as es from './emptystate.js';
import { iconEl } from './icons.js';
import { invoke, listen } from './api.js';
import { VTable } from './vtable.js';
import { createEditor, createEditorPane, createMessagePane } from './editor.js';
import { requestEditorMenu, requestEditorItems, viewerMenu, highlightItems } from './menus.js';
import { getEntry, addToScope, sendRequestToRepeater, runAuthMatrix, discoverOnMany, aiscanEntry, fillRealIds } from './actions.js';
import { pget, pset } from './pstore.js';
import { featureOn } from './edition.js';
import { ctx, onCtx, modelOptions, methodHtml, pathHtml, badge, plural, isRead, createRun, runButton, importButtons, importMenu, openText } from './apictx.js';

const KV = 'api.inputs';
const PLACES = { path: 'In the address', query: 'Query', header: 'Headers', cookie: 'Cookies' };
const VERDICT = { ok: 'Worked', refused: 'Refused', notfound: 'Not found', invalid: 'Not accepted', error: 'Failed', skipped: 'Skipped' };
const OPEN = { open: ['bad', 'open', 'Gives the same answer without a login'], other: ['warn', 'other', 'Answers without a login, but with something else'], closed: ['ok', 'closed', 'Refused without a login'] };
const FILTERS = [
  ['all', 'All', () => true],
  ['new', 'Not tried', (r) => !r.called],
  ['ok', 'Worked', (r) => r.status >= 200 && r.status < 300],
  ['bad', 'Failed', (r) => r.called && !(r.status >= 200 && r.status < 300)],
  ['issues', 'Issues', (r) => r.issues || r.open === 'open'],
];
const endsLogin = (r) => /log-?out|sign-?out|log-?off|revoke/i.test(r.path);

export function createEndpointsView(go) {
  let view = null;
  let loading = false;
  let failed = '';
  let query = '';
  let filter = 'all';
  let group = '';
  let picked = new Set();
  let key = null; // the endpoint on the right
  let detail = null;
  let tab = 'fields';
  let sending = false;
  let notes = new Map(); // key → note of the last run ("no {id}: …")
  let answers = new Map(); // key → the last answer and how it fits the file
  const details = new Map();
  let store = pget(KV, {});
  const own = () => { store.ops ||= {}; store.shared ||= {}; return store; };
  const edits = (k) => own().ops[k];
  const edit = (k) => (own().ops[k] ||= { v: {} });
  const keep = () => pset(KV, store);

  // ---------------------------------------------------------------- the list
  const table = new VTable({
    storeKey: 'apiendpoints',
    sort: { key: 'group', dir: 1 },
    empty: () => (loading ? es.busy('', 'Reading the file…') : failed ? es.done('This can’t be shown', failed) : es.noMatch()),
    onSelect: (r) => open(r.key),
    onActivate: (r) => { open(r.key); send(); },
    onContext: rowMenu,
    rowClass: (r) => (r.deprecated ? 'ape-old' : ''),
    columns: [
      { key: 'on', label: '', width: 34, html: (r) => `<input type="checkbox" class="apx-chk" data-k="${esc(r.key)}"${picked.has(r.key) ? ' checked' : ''} tabindex="-1">`, sortGet: (r) => (picked.has(r.key) ? 0 : 1) },
      { key: 'method', label: 'Method', width: 74, html: (r) => methodHtml(r.method) },
      { key: 'path', label: 'Path', width: 250, html: (r) => pathHtml(r.path), title: (r) => `${view?.base || ''}${r.path}${r.summary ? `\n${r.summary}` : ''}${r.deprecated ? '\nDeprecated in the file' : ''}` },
      { key: 'status', label: 'Answer', width: 76, html: (r) => (notes.has(r.key) && !r.called ? '<span class="faint">skipped</span>' : r.called ? `<span class="${statusClass(r.status)}">${r.status}</span>` : '<span class="faint">–</span>'), title: (r) => notes.get(r.key) || (r.called ? `Last answer · ${plural(r.called, 'request')} in History` : 'Not tried yet'), sortGet: (r) => r.status },
      { key: 'open', label: 'No login', width: 86, html: (r) => { const o = OPEN[r.open]; return o ? badge(o[0], o[1], o[2]) : ''; }, sortGet: (r) => ['open', 'other', 'closed', ''].indexOf(r.open) },
      { key: 'issues', label: 'Issues', width: 58, align: 'right', html: (r) => (r.issues ? `<span class="ape-n sev-${r.worst}">${r.issues}</span>` : ''), title: (r) => (r.issues ? `${plural(r.issues, 'issue')} at this address, the worst is ${r.worst}. They are on the Checks page.` : '') },
      { key: 'group', label: 'Group', width: 110, get: (r) => r.group, sortGet: (r) => `${r.group || '\uffff'} ${r.path} ${r.method}`, cls: 'dim' },
      { key: 'summary', label: 'What it does', width: 190, get: (r) => r.summary, cls: 'dim' },
    ],
  });
  table.el.addEventListener('mousedown', (e) => {
    const c = e.target.closest?.('.apx-chk');
    if (!c) return;
    e.preventDefault();
    e.stopPropagation();
    if (picked.has(c.dataset.k)) picked.delete(c.dataset.k); else picked.add(c.dataset.k);
    refresh();
  }, true);
  table.el.addEventListener('click', (e) => { if (e.target.closest?.('.apx-chk')) e.preventDefault(); }, true);

  const shown = () => {
    const f = FILTERS.find((x) => x[0] === filter)[2];
    return (view?.rows || []).filter((r) => f(r) && (!group || r.group === group) && (!query || `${r.method} ${r.path} ${r.summary} ${r.group}`.toLowerCase().includes(query)));
  };
  /** What a run works on: the ticked ones, else everything in the list that changes nothing by accident. */
  const targets = () => (picked.size ? view.rows.filter((r) => picked.has(r.key)) : shown().filter((r) => r.method !== 'DELETE' && !endsLogin(r)));

  function refresh() {
    const rows = shown().map((r) => ({ ...r, id: r.key }));
    table.setData(rows);
    table.refreshEmpty();
    for (const b of chips.children) {
      const f = FILTERS.find((x) => x[0] === b.dataset.f);
      const n = (view?.rows || []).filter((r) => f[2](r) && (!group || r.group === group)).length;
      b.classList.toggle('on', filter === f[0]);
      b.lastChild.textContent = ` ${n}`;
    }
    const n = view ? targets().length : 0;
    countEl.textContent = picked.size ? `${picked.size} ticked` : '';
    clearBtn.hidden = !picked.size;
    tryBtn.title = picked.size ? 'Calls the ticked endpoints, in the right order and with real IDs' : 'Calls every endpoint in the list except DELETE and logout, in the right order and with real IDs';
    if (!run.running()) tryBtn.lastChild.textContent = picked.size ? `Try ${n}` : 'Try all';
    tryBtn.disabled = testBtn.disabled = !run.running() && !n;
  }

  let loadNo = 0;
  async function load() {
    if (!ctx.doc) { view = null; layout(); return; }
    const me = ++loadNo;
    loading = !view;
    layout();
    try {
      const v = await invoke('apitry_view', { options: modelOptions() });
      if (me !== loadNo) return;
      view = v;
      failed = '';
      for (const k of [...picked]) if (!v.rows.some((r) => r.key === k)) picked.delete(k);
      ctx.found = v.base;
      ctx.schemes = v.schemes;
      go.source();
    } catch (e) {
      if (me !== loadNo) return;
      view = null;
      failed = String(e);
    }
    loading = false;
    groups();
    refresh();
    layout();
    if (key && !view?.rows.some((r) => r.key === key)) { key = null; detail = null; }
    if (!key && table.view.length) table.selectIndex(0);
    showHead();
  }
  const reload = debounce(() => { if (el.offsetWidth && ctx.doc) load(); }, 500);

  function groups() {
    const names = [...new Set((view?.rows || []).map((r) => r.group).filter(Boolean))].sort((a, b) => a.localeCompare(b));
    if (group && !names.includes(group)) group = '';
    groupSel.replaceChildren(h('option', { value: '' }, 'All groups'), ...names.map((n) => h('option', { value: n }, n)));
    groupSel.value = group;
    groupSel.hidden = names.length < 2;
  }

  // ---------------------------------------------------------------- one endpoint
  /** What is sent for a field: typed for this endpoint, else for any with this name, else the proposal. */
  function valueOf(f) {
    const mine = edits(key)?.v[`${f.loc}:${f.name}`];
    const shared = f.loc === 'path' && f.name.length > 2 ? own().shared[f.name] : undefined;
    return { value: mine?.v ?? shared ?? f.value, on: f.required || (mine?.on ?? f.on), from: mine?.v !== undefined ? 'typed' : shared !== undefined ? 'shared' : f.from };
  }
  const bodyOf = (d) => { const e = edits(d.key); return { on: e?.bodyOn ?? (d.body ? !isRead(d.method) || d.body.required : false), text: e?.body ?? d.body?.last ?? d.body?.short ?? '' }; };

  function buildText(d) {
    const enc = encodeURIComponent;
    const val = (f) => { const was = key; key = d.key; const v = valueOf(f); key = was; return v; };
    let path = d.path;
    const q = [];
    const heads = [];
    const cookies = [];
    for (const f of d.fields) {
      const v = val(f);
      if (f.loc === 'path') path = path.replaceAll(`{${f.name}}`, enc(v.value));
      else if (!v.on) continue;
      else if (f.loc === 'query') q.push(`${enc(f.name)}=${enc(v.value)}`);
      else if (f.loc === 'header') heads.push(`${f.name}: ${v.value.replace(/[\r\n]+/g, ' ')}`);
      else if (f.loc === 'cookie') cookies.push(`${f.name}=${v.value}`);
    }
    const t = d.target;
    const port = t && t.port !== (t.tls ? 443 : 80) ? `:${t.port}` : '';
    const url = `${d.base?.path || ''}${path}${q.length ? `?${q.join('&')}` : ''}`;
    const lines = [`${d.method} ${url || '/'} HTTP/1.1`, `Host: ${t ? t.host + port : ''}`, 'Accept: application/json, */*', ...heads];
    if (cookies.length) lines.push(`Cookie: ${cookies.join('; ')}`);
    const b = bodyOf(d);
    if (!d.body || !b.on) return `${lines.join('\n')}\n\n`;
    const cut = d.body.mime.startsWith('multipart/') && /^--(\S+)/.exec(b.text)?.[1];
    lines.push(`Content-Type: ${d.body.mime}${cut ? `; boundary=${cut}` : ''}`);
    return `${lines.join('\n')}\n\n${b.text}`;
  }
  const textOf = (d) => edits(d.key)?.raw ?? buildText(d);

  let openNo = 0;
  async function open(k, { quiet = false } = {}) {
    const me = ++openNo;
    const same = k === key;
    key = k;
    if (!same) { detail = null; showAnswer(null); }
    try {
      const d = await invoke('apitry_detail', { key: k, options: modelOptions() });
      if (me !== openNo) return;
      details.set(k, d);
      detail = d;
      // what is being typed stays as it is
      if (!(quiet && form.contains(document.activeElement))) showDetail();
      else showHead();
      if (!same || !answer) showAnswer(k);
    } catch (e) {
      if (me === openNo) toast(String(e), 'error', 6000);
    }
  }

  const titleEl = h('span', { class: 'mono ape-url' });
  const methodEl = h('span');
  const sendBtn = h('button', { class: 'btn primary sm', title: 'Send this request (Ctrl+Enter)', onclick: () => send() }, iconEl('send'), h('span', {}, 'Send'));
  const toBtn = h('button', { class: 'btn sm', title: 'Use this request in another tool', onclick: (ev) => sendTo(ev.currentTarget.getBoundingClientRect()) }, 'Send to', iconEl('chevron'));
  const checkBtn = h('button', { class: 'btn sm', title: 'Runs the active checks on this request', onclick: () => detail && checkOne() }, iconEl('shield'), 'Checks');
  const tabs = h('div', { class: 'seg' }, [['fields', 'Fields'], ['raw', 'Raw request'], ['about', 'From the file']].map(([t, l]) => h('button', { 'data-t': t, onclick: () => { tab = t; showDetail(); } }, l)));
  const resetBtn = h('button', { class: 'btn ghost sm', title: 'Forget what was typed for this endpoint', onclick: () => { delete own().ops[key]; keep(); showDetail(); } }, 'Reset');
  const idsBtn = h('button', { class: 'btn ghost sm', title: 'Asks the endpoints that list these objects for IDs that exist now', onclick: (ev) => { const b = ev.currentTarget.getBoundingClientRect(); contextMenu(b.left, b.bottom + 4, [{ label: 'IDs that exist now', action: () => realIds(false) }, { label: 'IDs of new objects…', action: () => realIds(true) }]); } }, iconEl('spark'), 'Real IDs');
  const form = h('div', { class: 'ape-form' });
  const about = h('div', { class: 'ape-form' });
  const raw = createEditorPane({ title: '', storeKey: 'apiendpoints-raw', menu: async (ev) => { if (detail?.target) requestEditorMenu(ev, menuOpts(await dressed(detail))); }, onInput: () => {
    if (!detail) return;
    const t = raw.editor.value;
    if (t === buildText(detail)) delete edit(key).raw; else edit(key).raw = t;
    keep();
    showHead();
  } });
  raw.el.querySelector('.pane-head').hidden = true;
  const bodyEd = createEditor({ mode: 'plain', onInput: () => { if (!detail) return; edit(key).body = bodyEd.value; edit(key).bodyOn = true; bodyOn.checked = true; keep(); showHead(); } });
  const bodyOn = h('input', { type: 'checkbox', onchange: () => { edit(key).bodyOn = bodyOn.checked; keep(); showHead(); } });
  const bodyMime = h('span', { class: 'mono faint' });
  const setBody = (t) => { edit(key).body = t; edit(key).bodyOn = true; keep(); showDetail(); };
  const shortBtn = h('button', { class: 'btn ghost sm', title: 'Only the fields that are needed', onclick: () => setBody(detail.body.short) }, 'Needed fields');
  const fullBtn = h('button', { class: 'btn ghost sm', title: 'Every field in the file', onclick: () => setBody(detail.body.full) }, 'All fields');
  const lastBtn = h('button', { class: 'btn ghost sm', title: 'The body of the newest request that worked', onclick: () => setBody(detail.body.last) }, 'From traffic');
  const bodyBox = h('div', { class: 'ape-body' }, h('div', { class: 'ape-sec' }, h('label', { class: 'ape-bl' }, bodyOn, 'Body'), bodyMime, h('div', { class: 'spacer' }), shortBtn, fullBtn, lastBtn), bodyEd.el);
  const fieldsPage = h('div', { class: 'ape-page' }, form, bodyBox);
  const reqCard = h('div', { class: 'card apx-card ape-req' },
    h('div', { class: 'ape-head' }, methodEl, titleEl, sendBtn),
    h('div', { class: 'ape-tools' }, tabs, h('div', { class: 'spacer' }), resetBtn, idsBtn, toBtn, checkBtn),
    fieldsPage, raw.el, about);
  reqCard.addEventListener('keydown', (e) => { if (e.key === 'Enter' && e.ctrlKey && !e.shiftKey && !e.altKey) { e.preventDefault(); e.stopPropagation(); send(); } }, true);

  /** The other tools get the request with the login in it; what they change comes back to the editor. */
  const menuOpts = (text) => ({
    editor: new Proxy(raw.editor, { get: (t, k) => (k === 'value' ? text : typeof t[k] === 'function' ? t[k].bind(t) : t[k]) }),
    getTarget: () => detail?.target,
    name: () => (detail ? `${detail.method} ${detail.path}` : undefined),
    response: () => respPane.current(),
  });

  async function sendTo(b) {
    const d = detail;
    if (!d?.target) return;
    const items = requestEditorItems(menuOpts(await dressed(d)), { palette: true });
    const end = items.findIndex((x) => /^Find and replace/.test(x?.label || ''));
    contextMenu(b.left, b.bottom + 4, items.slice(0, end < 0 ? undefined : end - 1).filter((x) => x && x.label !== 'API'));
  }

  function showHead() {
    const d = detail;
    methodEl.innerHTML = d ? methodHtml(d.method) : '';
    const text = d ? textOf(d) : '';
    titleEl.textContent = d ? `${d.target ? `${d.target.tls ? 'https' : 'http'}://${/^Host:\s*(.*)$/im.exec(text)?.[1] || d.target.host}` : ''}${text.split('\n', 1)[0].split(' ')[1] || ''}` : '';
    titleEl.title = titleEl.textContent;
    sendBtn.disabled = !d || !d.target || sending;
    sendBtn.lastChild.textContent = sending ? 'Sending…' : 'Send';
    toBtn.disabled = checkBtn.disabled = !d?.target;
    resetBtn.hidden = !d || !edits(d.key);
    idsBtn.hidden = !d || !d.fields.some((f) => f.loc === 'path');
    if (d && raw.editor.value !== text) raw.editor.value = text;
  }

  function fieldRow(f) {
    const { value, on: isOn, from } = valueOf(f);
    const tick = h('input', { type: 'checkbox', title: f.required ? 'The file says it is required' : 'Send this one', checked: isOn, disabled: f.required });
    const input = h('input', { class: 'input sm mono', spellcheck: 'false', value });
    let list = null;
    if (f.enums.length) {
      const id = `ape-${f.loc}-${f.name}`.replace(/[^\w-]/g, '_');
      input.setAttribute('list', id);
      list = h('datalist', { id }, f.enums.map((e) => h('option', { value: e })));
    }
    const src = h('span', { class: `ape-from ${from}` });
    const showSrc = (s) => { src.textContent = { traffic: 'from traffic', file: '', made: 'made up', typed: '', shared: 'as typed before' }[s] || ''; src.className = `ape-from ${s}`; };
    showSrc(from);
    const row = h('div', { class: 'ape-f' + (isOn ? '' : ' off') }, tick, h('div', { class: 'ape-name' }, h('span', { class: 'mono' }, f.name), f.required ? h('b', { title: 'Required' }, '*') : null), h('div', { class: 'ape-in' }, input, list), h('div', { class: 'ape-hint' }, src, h('span', { class: 'ape-ty' }, f.enums.length ? f.enums.slice(0, 6).join(' | ') + (f.enums.length > 6 ? ' | …' : '') : f.ty), f.about ? h('span', { title: f.about }, f.about) : null));
    const put = (patch) => { const e = edit(key); e.v[`${f.loc}:${f.name}`] = { ...e.v[`${f.loc}:${f.name}`], ...patch }; keep(); showHead(); };
    input.addEventListener('input', () => {
      if (f.loc === 'path' && f.name.length > 2) own().shared[f.name] = input.value;
      put({ v: input.value, on: true });
      tick.checked = true;
      row.classList.remove('off');
      showSrc('typed');
    });
    tick.addEventListener('change', () => { put({ on: tick.checked }); row.classList.toggle('off', !tick.checked); });
    return row;
  }

  const lines = (l) => h('div', { class: 'ape-lines' }, l.map((x) => h('div', { class: 'ape-l', style: { paddingLeft: `${x.depth * 16}px` } }, h('span', { class: 'mono' }, x.name), x.required ? h('b', { title: 'Always there / required' }, '*') : null, h('span', { class: 'ape-ty' }, x.ty), x.about ? h('span', { class: 'faint', title: x.about }, x.about) : null)));

  function showDetail() {
    const d = detail;
    tabs.querySelectorAll('button').forEach((b) => b.classList.toggle('on', b.dataset.t === tab));
    fieldsPage.hidden = tab !== 'fields';
    raw.el.hidden = tab !== 'raw';
    about.hidden = tab !== 'about';
    if (!d) { form.replaceChildren(); about.replaceChildren(); bodyBox.hidden = true; showHead(); return; }
    // ---- fields
    const kids = [];
    if (edits(d.key)?.raw !== undefined) {
      kids.push(h('div', { class: 'ape-note' }, h('span', {}, 'You changed the raw request, so these fields are not used.'), h('button', { class: 'btn sm', onclick: () => { delete edit(key).raw; keep(); showDetail(); } }, 'Use the fields')));
    }
    let place = null;
    for (const f of d.fields) {
      if (f.loc !== place) kids.push(h('div', { class: 'ape-sec' }, PLACES[(place = f.loc)] || place));
      kids.push(fieldRow(f));
    }
    if (!d.fields.length && !d.body) kids.push(h('div', { class: 'ape-none faint' }, 'This endpoint takes no values: press Send.'));
    form.replaceChildren(...kids);
    bodyBox.hidden = !d.body;
    if (d.body) {
      const b = bodyOf(d);
      bodyOn.checked = b.on;
      bodyOn.disabled = d.body.required;
      bodyMime.textContent = d.body.mime;
      lastBtn.hidden = !d.body.last;
      fullBtn.hidden = d.body.full === d.body.short;
      if (bodyEd.value !== b.text) bodyEd.value = b.text;
    }
    // ---- from the file
    const login = { true: 'Needs a login', false: 'Open to everyone', null: 'The file doesn’t say whether it needs a login' }[d.login];
    about.replaceChildren(
      h('div', { class: 'ape-what' }, d.summary ? h('b', {}, d.summary) : null, d.about && d.about !== d.summary ? h('div', {}, d.about) : null, h('div', { class: 'faint' }, [login, d.deprecated && 'deprecated'].filter(Boolean).join(' · '))),
      ...(d.fields.length ? [h('div', { class: 'ape-sec' }, 'Parameters'), h('div', { class: 'ape-lines' }, d.fields.map((f) => h('div', { class: 'ape-l' }, h('span', { class: 'mono' }, f.name), f.required ? h('b', {}, '*') : null, h('span', { class: 'faint' }, f.loc), h('span', { class: 'ape-ty' }, f.enums.length ? f.enums.join(' | ') : f.ty), f.about ? h('span', { class: 'faint', title: f.about }, f.about) : null)))] : []),
      ...(d.body ? [h('div', { class: 'ape-sec' }, 'Body', h('span', { class: 'mono faint' }, d.body.mime)), lines(d.body.lines)] : []),
      ...d.replies.flatMap((r) => [h('div', { class: 'ape-sec' }, 'Answer ', h('span', { class: `mono ${statusClass(parseInt(r.status, 10) || 0)}` }, r.status), h('span', { class: 'faint' }, r.about)), r.lines.length ? lines(r.lines) : null].filter(Boolean)));
    showHead();
  }

  async function realIds(fresh) {
    const d = detail;
    if (!d?.target) return;
    const text = await fillRealIds(d.target, textOf(d), fresh, ctx.who);
    if (!text) return;
    // back into the fields, so they can still be changed
    const base = d.base?.path || '';
    const url = text.split('\n', 1)[0].split(' ')[1] || '';
    const parts = d.path.split(/\{([^}]+)\}/);
    const re = new RegExp(`^${parts.map((p, i) => (i % 2 ? '([^/]+)' : p.replace(/[.*+?^$()|[\]\\]/g, '\\$&'))).join('')}$`);
    const m = re.exec(url.split('?')[0].slice(base.length));
    const e = (own().ops[d.key] ||= { v: {} });
    if (!m) e.raw = text;
    else {
      parts.filter((_, i) => i % 2).forEach((n, i) => { const v = decodeURIComponent(m[i + 1]); e.v[`path:${n}`] = { v, on: true }; if (n.length > 2) own().shared[n] = v; });
      const b = text.slice(text.indexOf('\n\n') + 2);
      if (d.body && b.trim()) e.body = b;
    }
    keep();
    if (key === d.key) showDetail();
  }

  // ---------------------------------------------------------------- the answer
  let answer = null; // { key, entry }
  let answerNo = 0;
  const respPane = createMessagePane({ title: 'Answer', waiting: 'Not sent yet', empty: 'Press Send to see the answer', storeKey: 'apiendpoints-resp', renderable: true, menu: (ev) => viewerMenu(ev, { pane: respPane, kind: 'response', target: () => detail?.target, entryId: () => answer?.entry, label: 'answer' }) });
  const fitEl = h('div', { class: 'ape-fit', hidden: true });
  const respCard = h('div', { class: 'card apx-card' }, fitEl, respPane.el);

  function showFit(t) {
    fitEl.hidden = !t;
    if (!t) return;
    const n = t.differs.length;
    const top = h('div', { class: 'ape-fit-h' }, badge2(t.verdict === 'ok' ? 'ok' : t.verdict === 'error' ? 'bad' : 'warn', VERDICT[t.verdict] || t.verdict), t.note ? h('span', {}, t.note) : null,
      n ? h('span', { class: 'ape-diff' }, `${plural(n, 'difference')} from the file`) : t.described ? h('span', { class: 'faint' }, 'as the file describes it') : null);
    const word = { extra: 'not in the file', missing: 'missing', type: 'another type', value: 'another value', secret: 'should never be sent back', status: 'an answer the file doesn’t list' };
    if (n) top.append(h('div', { class: 'spacer' }), h('button', { class: 'btn ghost sm', onclick: () => { const d = detail; const l = t.differs; issue(t.entry, `API answer differs from its document: ${d.method} ${d.path}`, l.some((x) => x.level === 'high') ? 'medium' : 'low', `${l.map((x) => `${x.place}: ${word[x.kind] || x.kind}\n  Document: ${x.doc || '-'}\n  Answer: ${x.seen}`).join('\n')}`); } }, 'Add issue'));
    fitEl.replaceChildren(top, ...(n ? [h('div', { class: 'ape-lines' }, t.differs.slice(0, 30).map((x) => h('div', { class: 'ape-l' }, h('span', { class: `ape-dot ${x.level}` }), h('span', { class: 'mono' }, x.place), h('span', { class: 'ape-ty' }, word[x.kind] || x.kind), h('span', { class: 'faint mono', title: `File: ${x.doc}\nAnswer: ${x.seen}` }, x.kind === 'extra' || x.kind === 'secret' ? x.seen : `${x.seen} · file: ${x.doc}`))))] : []));
  }
  async function issue(id, name, severity, about) {
    const e = await getEntry(id).catch(() => null);
    if (!e) return toast('The request is no longer in History', 'warn');
    try {
      await invoke('issue_add', { source: 'API', name, severity, detail: about, target: e.target, request: e.request.raw, response: e.response?.raw || null });
      toast('Added to Checks & Issues', 'ok', 2200);
      reload();
    } catch (x) { toast(String(x), 'error'); }
  }
  const badge2 = (cls, t) => { const s = h('span'); s.innerHTML = badge(cls, t); return s.firstChild; };

  async function showAnswer(k, only = 0) {
    const me = ++answerNo;
    const r = k && view?.rows.find((x) => x.key === k);
    const had = k && !only && answers.get(k);
    const id = only || had?.entry || r?.last;
    answer = id ? { key: k, entry: id } : null;
    showFit(had?.failed ? null : had);
    if (had?.failed) return respPane.setEmpty(had.failed, true);
    if (!id) return respPane.setEmpty(notes.get(k) || '');
    const e = await getEntry(id).catch(() => null);
    if (me !== answerNo) return;
    if (!e?.response) return respPane.setEmpty(e ? e.summary.error || 'No answer' : 'No longer in History');
    respPane.setMessage(e.response, { title: only ? 'Answer without a login' : had ? 'Answer' : 'Last answer', url: e.url, reflectFrom: e.request.raw, meta: h('span', { class: 'row' }, h('span', { class: statusClass(e.summary.status) }, e.summary.status), h('span', { class: 'faint' }, `${fmtBytes(e.summary.length || 0)} · ${e.summary.duration_ms ?? 0} ms`)) });
  }

  async function send() {
    const d = detail;
    if (!d || sending) return;
    if (!d.target) return toast('Type the API address first', 'warn');
    if (view && !view.in_scope) return toast(`${view.host} is not in scope`, 'warn', 6000, { label: 'Add to scope', onClick: () => scopeIt(true) });
    sending = true;
    showHead();
    try {
      answers.set(d.key, await invoke('apitry_send', { key: d.key, target: d.target, request: textOf(d), who: ctx.who }));
      notes.delete(d.key);
    } catch (e) {
      answers.set(d.key, { failed: String(e) });
    }
    sending = false;
    showHead();
    if (key === d.key) showAnswer(d.key);
    load();
  }

  async function scopeIt(then) {
    await addToScope(view.host);
    await load();
    if (then) send();
  }

  // ---------------------------------------------------------------- runs
  const status = h('span', { class: 'apx-status' });
  const say = (t, warn = false) => { status.textContent = t; status.title = t; status.classList.toggle('warn', warn); };
  let calls = [];
  let after = null; // tests that follow the calls
  const run = createRun({
    'apichain:row': (r) => {
      calls.push(r);
      const k = `${r.method} ${r.path}`;
      if (r.verdict === 'skipped') notes.set(k, r.note); else notes.delete(k);
      answers.delete(k);
      const row = view?.rows.find((x) => x.key === k);
      if (row && r.status && r.why !== 'cleanup') { row.called++; row.status = r.status; row.last = r.entry; if (r.verdict === 'ok') row.ok = r.entry; }
      refresh();
      say(`Trying: ${plural(calls.length, 'request')} · ${r.method} ${r.path}`);
    },
    'apichain:done': async (r) => {
      const main = calls.filter((c) => c.why !== 'cleanup');
      const n = (v) => main.filter((c) => c.verdict === v).length;
      const lost = main.length - n('ok') - n('skipped');
      say(r.error ? `Failed: ${r.error}` : [r.stopped ? 'Stopped' : 'Finished', `${n('ok')} worked`, lost ? `${lost} did not` : '', n('skipped') ? `${n('skipped')} skipped (rest the mouse on them for the reason)` : '', r.created ? `${plural(r.created, 'object')} created, ${r.left ? `${r.left} left on the server` : 'all deleted again'}` : ''].filter(Boolean).join(' · '), !!r.error);
      await load();
      if (key) showAnswer(key);
      const next = after;
      after = null;
      if (next && !r.stopped && !r.error) tests(next.keys, next.what);
    },
  }, (on2) => { tryBtn.set(on2); testBtn.disabled = on2; if (!on2) refresh(); });

  async function tryThem(rows, { next = null } = {}) {
    if (!rows.length) return toast('No endpoint to call', 'warn');
    if (!view.base) return toast('Type the API address first', 'warn');
    if (!view.in_scope) return toast(`${view.host} is not in scope`, 'warn', 6000, { label: 'Add to scope', onClick: () => scopeIt(false) });
    const by = new Map();
    for (const r of rows.filter((x) => !isRead(x.method))) by.set(r.method, (by.get(r.method) || 0) + 1);
    const opt = { fresh: by.size > 0, learn: true, cleanup: true };
    if (by.size && !next && !(await askTry(rows, by, opt))) return; // the tests dialog has said it already
    const texts = {};
    for (const r of rows) {
      const e = edits(r.key);
      // a request changed by hand is sent as it is; a value typed for one ID alone still leaves the rest to Belchy
      if (!e || !(e.raw !== undefined || e.body !== undefined || Object.keys(e.v).length)) continue;
      const d = details.get(r.key) || (await invoke('apitry_detail', { key: r.key, options: modelOptions() }).catch(() => null));
      if (d) { details.set(r.key, d); texts[r.key] = textOf(d); }
    }
    calls = [];
    notes = new Map();
    after = next;
    say('Starting…');
    if (!(await run.start('apichain_run', { spec: { options: modelOptions(), keys: rows.map((r) => `${r.method} ${view.base}${r.path}`), who: ctx.who, ...opt, cleanup: opt.fresh && opt.cleanup, delay_ms: 0, texts } }))) { say(''); after = null; }
  }

  const box = (label, hint, checked, set, disabled = false) => h('label', { class: 'ape-opt' + (disabled ? ' off' : '') }, h('input', { type: 'checkbox', checked, disabled, onchange: (e) => set(e.target.checked) }), h('div', {}, h('b', {}, label), h('div', { class: 'faint' }, hint)));
  function askTry(rows, by, opt) {
    return new Promise((done) => {
      let ok = false;
      modal({
        title: `Call ${plural(rows.length, 'endpoint')}?`,
        width: 540,
        onClose: () => done(ok),
        body: h('div', { class: 'ape-ask' },
          h('div', {}, `${[...by].map(([m, n]) => `${n} ${m}`).join(', ')} can change data on ${view.host}. Belchy calls them in the right order: create, read, change, delete.`),
          box('Create new objects for the IDs they need', 'Off: IDs of objects that exist already, so PUT, PATCH and DELETE change real data.', opt.fresh, (v) => { opt.fresh = v; }),
          box('Correct refused requests', 'Reads the error message, changes the request and sends it again.', opt.learn, (v) => { opt.learn = v; }),
          box('Delete what was created at the end', 'Where the API has a DELETE for it.', opt.cleanup, (v) => { opt.cleanup = v; })),
        actions: [{ label: 'Cancel', action: (c) => c() }, { label: 'Call them', cls: 'primary', action: (c) => { ok = true; c(); } }],
      });
    });
  }

  // ---- tests on the endpoints that answered
  let scan = null; // { id, done, total, issues }
  const loginRun = createRun({
    'apilogin:row': (r) => { const row = view?.rows.find((x) => x.key === r.key); if (row) { row.open = r.verdict; row.open_id = r.id; refresh(); } },
    'apilogin:done': () => load(),
  }, () => {});
  listen('checks:progress', (p) => {
    if (!scan || p.id !== scan.id) return;
    say(p.finished ? `Active checks finished · ${plural(p.issues, 'issue')}` : `Active checks: ${p.done.toLocaleString()} of ${p.total.toLocaleString()} · ${plural(p.issues, 'issue')}`);
    stopScan.hidden = p.finished;
    if (p.finished) { scan = null; load(); }
  });
  const stopScan = h('button', { class: 'btn ghost sm', hidden: true, onclick: () => scan && invoke('checks_scan_stop', { id: scan.id }) }, iconEl('stop'), 'Stop the checks');

  /** The active checks: { on: ids that are switched on, all: every id }. */
  async function activeChecks() {
    const l = (await invoke('checks_list').catch(() => [])).filter((c) => c.kind === 'active' && !c.error);
    return { on: l.filter((c) => c.enabled).map((c) => c.id), all: l.map((c) => c.id) };
  }

  function askTests() {
    const rows = targets();
    if (!rows.length) return toast('No endpoint to test', 'warn');
    if (!view.base) return toast('Type the API address first', 'warn');
    if (!view.in_scope) return toast(`${view.host} is not in scope`, 'warn', 6000, { label: 'Add to scope', onClick: () => scopeIt(false) });
    const what = pget('api.tests', { login: true, checks: true, matrix: false });
    const which = h('select', { class: 'select sm ape-which', onchange: () => { what.all = which.value === 'all'; } }, h('option', {}, 'Counting the checks…'));
    // the list of checks is long: the dialog doesn't wait for it
    activeChecks().then((a) => {
      if (!a.on.length) what.all = true;
      which.replaceChildren(...(a.on.length && a.on.length < a.all.length ? [h('option', { value: 'on' }, `The ${a.on.length} switched on in Checks`)] : []), h('option', { value: 'all' }, `All ${a.all.length}`));
      which.value = what.all || which.options.length < 2 ? 'all' : 'on';
    });
    const fresh = rows.filter((r) => !r.ok).length;
    const reads = rows.filter((r) => r.method === 'GET').length;
    const writes = rows.filter((r) => !isRead(r.method)).length;
    modal({
      title: `Test ${plural(rows.length, 'endpoint')}`,
      width: 540,
      body: h('div', { class: 'ape-ask' },
        fresh ? h('div', {}, `A test needs a request that works. ${fresh === rows.length ? 'None of them was' : `${fresh} of them ${fresh === 1 ? 'was not' : 'were not'}`} called successfully yet, so Belchy tries ${fresh === 1 ? 'it' : 'them'} first.`) : null,
        writes ? h('div', { class: 'ape-warn' }, `${writes === 1 ? 'One of them changes' : `${writes} of them change`} data on ${view.host}. The checks send ${writes === 1 ? 'it' : 'them'} many times. Tick only GET endpoints if that is not wanted.`) : null,
        box('Does it work without a login?', `Sends the ${plural(reads, 'GET request')} again without the login the file asks for.`, what.login, (v) => { what.login = v; }),
        box('Active checks', 'Injection, path traversal, open redirect and more. They send many requests with the values changed.', what.checks, (v) => { what.checks = v; which.disabled = !v; }),
        h('div', { class: 'ape-sub' }, which),
        box('Auth matrix', 'Every endpoint as each of your saved test accounts and without one, side by side.', what.matrix, (v) => { what.matrix = v; })),
      actions: [{ label: 'Cancel', action: (c) => c() }, { label: 'Run the tests', cls: 'primary', action: (c) => {
        if (!what.login && !what.checks && !what.matrix) return toast('Choose at least one test', 'warn');
        pset('api.tests', what);
        c();
        const keys = rows.map((r) => r.key);
        const todo = rows.filter((r) => !r.ok);
        if (todo.length) tryThem(todo, { next: { keys, what } }); else tests(keys, what);
      } }],
    });
  }

  async function tests(keys, what) {
    const rows = view.rows.filter((r) => keys.includes(r.key) && r.ok);
    const missed = keys.length - rows.length;
    if (!rows.length) return say('Nothing was tested: none of the endpoints answered successfully. Check the login under “Send as”, or fill in their values.', true);
    if (missed) toast(`${plural(missed, 'endpoint')} left out: no successful answer to test with`, 'warn', 6000);
    const ids = rows.map((r) => r.ok);
    if (what.login) {
      const gets = rows.filter((r) => r.method === 'GET').map((r) => r.ok);
      if (gets.length) await loginRun.start('apidoc_check_logins', { ids: gets, base: ctx.base.trim() });
    }
    if (what.checks) await scanEntries(ids, what.all);
    if (what.matrix) {
      try {
        await invoke('authmatrix_start', { ids });
        toast('The Auth matrix is running', 'ok', 6000, { label: 'Open', onClick: () => go.view('authmatrix') });
      } catch (e) { toast(String(e), 'error', 9000); }
    }
  }
  async function scanEntries(ids, all = false) {
    const active = await activeChecks();
    const only = all || !active.on.length ? active.all : null;
    const items = [];
    for (const id of ids) {
      const e = await getEntry(id).catch(() => null);
      if (e) items.push({ target: e.target, request: e.request.raw.replace(/\r\n/g, '\n') });
    }
    if (!items.length) return;
    try {
      const r = await invoke('checks_scan', { items, only });
      scan = { id: r.id };
      stopScan.hidden = false;
      say(`Active checks: 0 of ${r.total.toLocaleString()}`);
    } catch (e) { say(String(e), true); }
  }
  /** The request on the right, with the login it would be sent with. */
  async function checkOne() {
    const r = view.rows.find((x) => x.key === key);
    const last = answers.get(key)?.entry || r?.ok;
    if (last) return scanEntries([last]);
    if (!view.in_scope) return toast(`${view.host} is not in scope`, 'warn', 6000, { label: 'Add to scope', onClick: () => scopeIt(false) });
    await send();
    const id = answers.get(key)?.entry;
    if (id) scanEntries([id]);
  }

  function rowMenu(r, ev) {
    const rows = picked.has(r.key) && picked.size > 1 ? view.rows.filter((x) => picked.has(x.key)) : [r];
    const many = rows.length > 1;
    const ok = rows.map((x) => x.ok).filter(Boolean);
    const last = rows.map((x) => x.last).filter(Boolean);
    const none = ok.length ? '' : 'try it first';
    contextMenu(ev.clientX, ev.clientY, [
      { header: many ? `${rows.length} endpoints` : `${r.method} ${r.path}` },
      { label: many ? `Try these ${rows.length}` : 'Try it, with real IDs', action: () => tryThem(rows) },
      { label: 'Test…', action: () => { picked = new Set(rows.map((x) => x.key)); refresh(); askTests(); } },
      { sep: true },
      { label: many ? 'Send to Repeater, one tab each' : 'Send to Repeater', action: () => toRepeater(rows) },
      { label: 'Run Auth matrix', disabled: !ok.length, hint: none, action: () => runAuthMatrix(ok) },
      { label: 'Discover hidden parameters', disabled: !ok.length, hint: none, action: () => discoverOnMany(ok) },
      { label: 'AI scan', disabled: !ok.length || !featureOn('assistant'), hint: featureOn('assistant') ? none : 'Pro', action: () => aiscanEntry(ok) },
      { label: 'Learn what this endpoint needs', disabled: many, action: async () => { await open(r.key); if (detail?.target) go.learn(detail.target, textOf(detail)); } },
      r.open_id && !many && { label: 'See the answer without a login', action: async () => { await open(r.key); await showAnswer(r.key, r.open_id); } },
      r.open_id && !many && r.open !== 'closed' && { label: 'Add issue: works without a login', action: () => issue(r.open_id, `API endpoint works without the documented login: ${r.method} ${r.path}`, r.open === 'open' ? 'high' : 'medium', `The API file says this endpoint needs a login. The same request was answered without one${r.open === 'open' ? ', with the same data' : ', with other data'}.`) },
      { label: 'Colour in History', disabled: !last.length, submenu: highlightItems(null, (c) => last.forEach((id) => invoke('history_annotate', { id, field: 'highlight', value: c }))) },
      { sep: true },
      { label: 'Tick all in the list', action: () => { shown().forEach((x) => picked.add(x.key)); refresh(); } },
      { label: 'Tick only GET', action: () => { picked = new Set(shown().filter((x) => isRead(x.method)).map((x) => x.key)); refresh(); } },
      r.group && { label: `Tick the group “${r.group}”`, action: () => { view.rows.filter((x) => x.group === r.group).forEach((x) => picked.add(x.key)); refresh(); } },
      { label: 'Untick all', disabled: !picked.size, action: () => { picked.clear(); refresh(); } },
      { sep: true },
      { label: 'Copy the address', action: () => { copyText(rows.map((x) => `${view.base}${x.path}`).join('\n')); toast('Copied', 'ok', 1000); } },
    ].filter(Boolean));
  }
  async function toRepeater(rows) {
    if (!view.base) return toast('Type the API address first', 'warn');
    if (rows.length > 50) return toast('At most 50 tabs at once', 'warn');
    for (const r of rows) {
      const d = await invoke('apitry_detail', { key: r.key, options: modelOptions() }).catch(() => null);
      if (d?.target) { const t = await dressed(d); sendRequestToRepeater(d.target, t, `${r.method} ${r.path}`); }
    }
  }
  /** Other tools get the request with the login in it. */
  const dressed = (d) => invoke('apitry_dress', { target: d.target, request: textOf(d), who: ctx.who }).catch(() => textOf(d));

  // ---------------------------------------------------------------- the page
  const search = h('input', { class: 'input sm apx-search', placeholder: 'Filter', spellcheck: 'false' });
  search.addEventListener('input', debounce(() => { query = search.value.trim().toLowerCase(); refresh(); }, 120));
  const chips = h('div', { class: 'seg ape-chips' }, FILTERS.map(([f, l]) => h('button', { 'data-f': f, onclick: () => { filter = f; refresh(); } }, l, h('span', { class: 'ape-c' }))));
  const groupSel = h('select', { class: 'select sm ape-group', onchange: () => { group = groupSel.value; refresh(); } });
  const countEl = h('span', { class: 'faint apx-count' });
  const clearBtn = h('button', { class: 'btn ghost sm', onclick: () => { picked.clear(); refresh(); } }, 'Untick');
  const tryBtn = runButton('Try all', 'play', () => tryThem(targets()), () => { after = null; run.stop(); });
  const testBtn = h('button', { class: 'btn sm', title: 'Login, active checks and Auth matrix on the ticked endpoints, or on the whole list', onclick: askTests }, iconEl('shield'), 'Test…');
  const banner = h('div', { class: 'ape-note', hidden: true });
  const main = split([
    h('div', { class: 'card apx-card' }, h('div', { class: 'ape-bar' }, search, chips, groupSel), table.el),
    split([reqCard, respCard], { dir: 'v', key: 'apiendpoints-v', initial: 0.52, min: 120 }),
  ], { dir: 'h', key: 'apiendpoints-h', initial: 0.52, min: 300 });
  const tools = h('div', { class: 'apx-tools' }, tryBtn, testBtn, countEl, clearBtn, status, h('div', { class: 'spacer' }), stopScan);
  const seenEl = h('div', { class: 'ape-seen' });
  const start = h('div', { class: 'card ape-start' },
    h('div', { class: 'ape-start-in' }, iconEl('file'),
      h('div', { class: 'ape-start-t' }, 'Import an API file'),
      h('div', { class: 'dim' }, 'Its endpoints appear here with their fields filled in, ready to send and to test. Drop the file on this page, or:'),
      importButtons(), seenEl,
      h('div', { class: 'faint ape-kinds' }, 'OpenAPI 3 · Swagger 2 · Postman · Insomnia · HAR recordings, as JSON or YAML. The address of a Swagger UI or Redoc page works too.')));
  const el = h('div', { class: 'apx-page ape' }, start, tools, banner, main);

  el.addEventListener('dragover', (e) => { if ([...e.dataTransfer.types].includes('Files')) { e.preventDefault(); el.classList.add('ape-drop'); } });
  el.addEventListener('dragleave', (e) => { if (!el.contains(e.relatedTarget)) el.classList.remove('ape-drop'); });
  el.addEventListener('drop', async (e) => {
    const f = e.dataTransfer.files[0];
    if (!f) return;
    e.preventDefault();
    el.classList.remove('ape-drop');
    openText(f.name, await f.text());
  });

  function layout() {
    const has = !!ctx.doc;
    start.hidden = has;
    tools.hidden = main.hidden = !has;
    banner.hidden = true;
    if (has && view && !view.base) {
      banner.hidden = false;
      banner.replaceChildren(h('span', {}, 'The file doesn’t say where the API runs. Type its address in “API address” above, such as https://api.example.com/v1.'));
    } else if (has && view && !view.in_scope) {
      banner.hidden = false;
      banner.replaceChildren(h('span', {}, h('b', {}, view.host), ' is not in scope, so nothing is sent to it.'), h('button', { class: 'btn sm', onclick: () => scopeIt(false) }, 'Add to scope'));
    }
    if (!has) importMenu().then((l) => seenEl.replaceChildren(...l));
  }

  onCtx((what) => {
    if (what === 'who') return;
    if (what === 'doc') { view = null; table.setData([]); key = null; detail = null; picked.clear(); notes = new Map(); answers = new Map(); details.clear(); group = ''; showDetail(); showAnswer(null); say(''); }
    if (!el.offsetWidth) { stale = true; return; }
    load().then(() => { if (what === 'source' && key) open(key); });
  });
  let stale = false;
  listen('project:changed', () => { store = pget(KV, {}); });
  for (const e of ['issues:new', 'issues:grown', 'issues:address', 'history:batch']) listen(e, reload);
  showDetail();
  showAnswer(null);
  return {
    el,
    show() {
      table.schedule();
      if (ctx.doc && (stale || !view) && !loading) { stale = false; load().then(() => key && open(key, { quiet: true })); } else if (ctx.doc) reload(); else layout();
    },
  };
}
