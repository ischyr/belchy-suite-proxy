// What the API pages share: the client's API file, which traffic counts, the address of the API and
// whose login the requests carry. Also the small pieces they all use (run with events, badges).
import { h, toast, contextMenu, esc, formDialog, debounce, modal } from './util.js';
import { iconEl } from './icons.js';
import { invoke, listen } from './api.js';
import { state } from './store.js';
import { pget, pset } from './pstore.js';

const METHOD = { GET: 'm-get', POST: 'm-post', PUT: 'm-put', PATCH: 'm-patch', DELETE: 'm-delete' };
export const methodHtml = (m) => `<span class="as-m ${METHOD[m] || ''}">${esc(m)}</span>`;
export const pathHtml = (p) => esc(p).replace(/\{([^}]+)\}/g, '<span class="apx-param">{$1}</span>');
export const badge = (cls, text, title = '') => `<span class="vr-badge ${cls}"${title ? ` title="${esc(title)}"` : ''}>${esc(text)}</span>`;
export const plural = (n, one, many = `${one}s`) => `${n.toLocaleString()} ${n === 1 ? one : many}`;
export const isRead = (m) => /^(GET|HEAD|OPTIONS)$/.test(m);

// `found` = the address Belchy found by itself, `servers` = the ones the file names, `schemes` = its logins
export const ctx = { doc: null, hosts: [], in_scope_only: true, include_pages: false, base: '', who: 'latest', found: '', schemes: [] };
const KV = 'api.ctx';
const keepCtx = () => pset(KV, { base: ctx.base, who: ctx.who });
const recall = () => { const k = pget(KV, {}); ctx.base = k.base || ''; ctx.who = k.who || 'latest'; };
export const modelOptions = () => ({ hosts: ctx.hosts, in_scope_only: ctx.in_scope_only, base: ctx.base.trim() });

const watchers = new Set();
/** Calls `fn(what)` when the document ('doc') or the traffic choice ('source') changes. */
export const onCtx = (fn) => { watchers.add(fn); };
const changed = (what) => { for (const fn of watchers) fn(what); };

export async function loadDoc() {
  if (!ready) { ready = true; recall(); }
  ctx.doc = await invoke('apidoc_get').catch(() => null);
  changed('doc');
}
listen('project:changed', () => { ctx.hosts = []; ctx.found = ''; ctx.schemes = []; ready = false; });
let ready = false;

async function opening(promise) {
  try {
    const d = await promise;
    if (!d) return;
    ctx.doc = d;
    ctx.base = '';
    ctx.found = '';
    ctx.schemes = [];
    if (ctx.who === 'typed') ctx.who = (await invoke('apitry_login').catch(() => [])).length ? 'typed' : 'latest'; // each file has its own
    keepCtx();
    changed('doc');
    toast(`${d.name}: ${plural(d.endpoints, 'endpoint')}`, 'ok', 2600);
    if (d.warnings?.length) toast(d.warnings.slice(0, 3).join('\n'), 'warn', 8000);
  } catch (e) {
    toast(String(e), 'error', 8000);
  }
}
export const openFile = () => opening(invoke('apidoc_open'));
export const openText = (name, text) => opening(invoke('apidoc_open_text', { name, text }));
export async function openUrl() {
  const r = await formDialog('Import from an address', [{ key: 'u', label: 'Address of the API file, or of its Swagger UI or Redoc page', value: '' }], { ok: 'Import' });
  if (!r?.u.trim()) return;
  toast('Loading…', 'info', 1500);
  await opening(invoke('apidoc_open_url', { url: r.u }));
}
async function openPaste() {
  const r = await formDialog('Paste an API file', [{ key: 't', label: 'OpenAPI, Swagger, Postman, Insomnia or HAR, as JSON or YAML', value: '', type: 'textarea' }], { ok: 'Import' });
  if (r?.t.trim()) await openText('Pasted file', r.t);
}
export const importButtons = () => h('div', { class: 'row ape-imports' },
  h('button', { class: 'btn primary', onclick: openFile }, iconEl('folder'), 'Open a file…'),
  h('button', { class: 'btn', onclick: openUrl }, iconEl('globe'), 'From an address…'),
  h('button', { class: 'btn', onclick: openPaste }, iconEl('copy'), 'Paste text…'));
const cut = (u) => (u.length > 90 ? `${u.slice(0, 60)}…${u.slice(-26)}` : u);
export const openSeen = (id) => opening(invoke('apidoc_open_history', { id }));

/** What can be opened at once: API files in the traffic, as buttons. */
export async function importMenu() {
  const seen = await invoke('apidoc_seen').catch(() => []);
  return seen.length ? [h('div', { class: 'ape-sec' }, 'Seen in the traffic'), ...seen.slice(0, 6).map(([id, url]) => h('button', { class: 'ape-link mono', title: url, onclick: () => openSeen(id) }, cut(url)))] : [];
}
async function openMenu(ev) {
  const b = ev.currentTarget.getBoundingClientRect();
  const [seen, files] = await Promise.all([invoke('apidoc_seen').catch(() => []), invoke('apidoc_files').catch(() => [])]);
  contextMenu(b.left, b.bottom + 4, [
    { label: 'Open a file…', action: openFile },
    { label: 'From an address…', action: openUrl },
    { label: 'Paste text…', action: openPaste },
    ...(files.length > 1 ? [{ header: 'Files in this project' }, ...files.map((f) => ({ label: f.title || f.name, hint: plural(f.endpoints, 'endpoint'), checked: f.current, action: () => opening(invoke('apidoc_use', { id: f.id })) }))] : []),
    { header: seen.length ? 'Seen in the traffic' : 'None seen in the traffic so far' },
    ...seen.map(([id, url]) => ({ label: cut(url), action: () => openSeen(id) })),
    ...(ctx.doc ? [{ sep: true }, { label: 'Remove this file from the project', danger: true, action: async () => { await invoke('apidoc_clear'); await loadDoc(); } }] : []),
  ]);
}

/** The login for an API nobody logged in to yet: a token, a key or a user name. */
export async function openLogin(done) {
  const parts = await invoke('apitry_login').catch(() => []);
  const schemes = ctx.schemes.length ? ctx.schemes : [{ id: '', kind: 'bearer', loc: 'header', name: 'Authorization', about: '' }];
  const kinds = [...schemes.map((s) => ({ ...s, label: { bearer: 'Bearer token', basic: 'User name and password', key: `${s.name} (${s.loc})` }[s.kind] || s.name }))];
  for (const k of [{ kind: 'bearer', loc: 'header', name: 'Authorization', label: 'Bearer token' }, { kind: 'basic', loc: 'header', name: 'Authorization', label: 'User name and password' }]) if (!kinds.some((x) => x.kind === k.kind)) kinds.push({ ...k, more: true });
  kinds.push({ kind: 'key', loc: 'header', name: '', label: 'Another header', more: true, free: true });
  const read = (k) => {
    const p = parts.find((x) => x.loc === k.loc && x.name.toLowerCase() === k.name.toLowerCase());
    if (!p) return {};
    if (k.kind === 'bearer') return /^bearer /i.test(p.value) ? { v: p.value.slice(7) } : {};
    if (k.kind === 'basic') { try { const [u, ...w] = decodeURIComponent(escape(atob(/^basic (.+)/i.exec(p.value)[1]))).split(':'); return { u, v: w.join(':') }; } catch { return {}; } }
    return { v: p.value };
  };
  const input = (value, placeholder, cls = '') => h('input', { class: `input mono ${cls}`, spellcheck: 'false', value: value || '', placeholder });
  const known = new Set(kinds.filter((k) => !k.free).map((k) => `${k.loc}:${k.name.toLowerCase()}`));
  const other = parts.find((p) => !known.has(`${p.loc}:${p.name.toLowerCase()}`));
  const rows = kinds.map((k) => {
    const had = k.free ? { n: other?.name, v: other?.value } : read(k);
    const name = k.free ? input(had.n, 'Name') : k.kind === 'basic' ? input(had.u, 'User name') : null;
    const val = input(had.v, k.kind === 'bearer' ? 'Token' : k.kind === 'basic' ? 'Password' : 'Value', 'ape-secret');
    return { k, name, val, el: h('div', { class: 'ape-login' }, h('div', { class: 'ape-login-l' }, h('b', {}, k.label), k.about ? h('span', { class: 'faint', title: k.about }, k.about) : null), h('div', { class: 'ape-login-i' }, name, val)) };
  });
  const save = async (close) => {
    const out = [];
    for (const { k, name, val } of rows) {
      const v = val.value.trim();
      if (k.kind === 'basic' ? !name.value : !v) continue;
      if (k.free && !name.value.trim()) return toast('Type the name of the header', 'warn');
      const value = k.kind === 'bearer' ? `Bearer ${v.replace(/^bearer\s+/i, '')}` : k.kind === 'basic' ? `Basic ${btoa(unescape(encodeURIComponent(`${name.value}:${val.value}`)))}` : v;
      const at = { loc: k.loc, name: k.free ? name.value.trim() : k.name, value };
      if (out.some((o) => o.loc === at.loc && o.name.toLowerCase() === at.name.toLowerCase())) return toast(`Only one login can go into “${at.name}”: clear the other one`, 'warn', 5000);
      out.push(at);
    }
    try {
      await invoke('apitry_login_set', { parts: out });
    } catch (e) { return toast(String(e), 'error', 6000); }
    ctx.who = out.length ? 'typed' : ctx.who === 'typed' ? 'latest' : ctx.who;
    keepCtx();
    close();
    changed('who');
    done?.();
  };
  const wanted = rows.filter((r) => !r.k.more);
  const extra = rows.filter((r) => r.k.more);
  modal({
    title: 'Type a login',
    width: 560,
    body: h('div', { class: 'ape-ask' }, h('div', { class: 'dim' }, ctx.schemes.length ? 'The API file asks for these. Fill in what you have; it is saved with this project and goes only into requests to the API.' : 'The API file doesn’t say which login it wants. It is saved with this project and goes only into requests to the API.'),
      ...wanted.map((r) => r.el), extra.length ? h('div', { class: 'ape-sec' }, 'Others') : null, ...extra.map((r) => r.el)),
    actions: [{ label: 'Cancel', action: (c) => c() }, { label: 'Use this login', cls: 'primary', action: save }],
  });
  setTimeout(() => rows[0].el.querySelector('input')?.focus(), 30);
}

/** The bar over Compare and Right order: file, hosts, address, login. */
export function sourceBar() {
  const name = h('b', { class: 'apx-doc-n' });
  const facts = h('span', { class: 'faint apx-doc-f' });
  const openBtn = h('button', { class: 'btn sm', onclick: openMenu }, iconEl('folder'), h('span', {}, 'Import API file'));
  const hostBtn = h('button', { class: 'btn sm apx-hosts', title: 'Which traffic counts', onclick: hostMenu }, iconEl('globe'), h('span', {}));
  const base = h('input', { class: 'input sm mono apx-base', spellcheck: 'false', placeholder: 'found from the traffic' });
  base.setAttribute('list', 'apx-servers');
  const servers = h('datalist', { id: 'apx-servers' });
  base.addEventListener('input', debounce(() => { ctx.base = base.value; keepCtx(); changed('source'); }, 500));
  const who = whoSelect(() => ctx.who, (v) => { ctx.who = v; keepCtx(); changed('who'); }, { typed: true });

  function hostMenu(ev) {
    const b = ev.currentTarget.getBoundingClientRect();
    const n = new Map();
    for (const r of state.rows || []) n.set(r.host, (n.get(r.host) || 0) + 1);
    const hosts = [...n].sort((x, y) => y[1] - x[1]).slice(0, 30);
    const set = (fn) => () => { fn(); render(); changed('source'); };
    contextMenu(b.left, b.bottom + 4, [
      { label: 'Hosts in scope', checked: !ctx.hosts.length && ctx.in_scope_only, action: set(() => { ctx.hosts = []; ctx.in_scope_only = true; }) },
      { label: 'All hosts', checked: !ctx.hosts.length && !ctx.in_scope_only, action: set(() => { ctx.hosts = []; ctx.in_scope_only = false; }) },
      { header: hosts.length ? 'Only these' : 'No traffic yet' },
      ...hosts.map(([host, k]) => ({ label: host, hint: String(k), checked: ctx.hosts.includes(host), action: set(() => { ctx.hosts = ctx.hosts.includes(host) ? ctx.hosts.filter((x) => x !== host) : [...ctx.hosts, host]; ctx.in_scope_only = !ctx.hosts.length; }) })),
      { sep: true },
      { label: 'Count pages too, not only API calls', checked: ctx.include_pages, action: set(() => { ctx.include_pages = !ctx.include_pages; }) },
    ]);
  }
  function render() {
    const d = ctx.doc;
    name.textContent = d ? d.title || d.name : 'No API file';
    name.classList.toggle('none', !d);
    name.title = d ? `${d.name}\n${d.source}` : '';
    facts.textContent = d ? [d.format, d.version && `version ${d.version}`, plural(d.endpoints, 'endpoint')].filter(Boolean).join(' · ') : 'OpenAPI, Swagger, Postman, Insomnia or HAR';
    facts.title = facts.textContent;
    openBtn.lastChild.textContent = d ? 'Change' : 'Import API file';
    base.placeholder = ctx.found || (d ? 'https://api.example.com/v1' : 'found from the traffic');
    servers.replaceChildren(...(d?.servers || []).filter((x) => x.includes('://')).map((x) => h('option', { value: x })));
    hostBtn.lastChild.textContent = ctx.hosts.length === 1 ? ctx.hosts[0] : ctx.hosts.length ? `${ctx.hosts.length} hosts` : ctx.in_scope_only ? 'Hosts in scope' : 'All hosts';
    if (document.activeElement !== base) base.value = ctx.base;
  }
  onCtx((what) => { render(); if (what === 'who' || what === 'doc') who.refresh(); });
  render();
  const el = h('div', { class: 'card apx-bar' },
    h('div', { class: 'apx-doc' }, iconEl('file'), name, facts, openBtn),
    h('div', { class: 'spacer' }),
    h('div', { class: 'apx-src' }, hostBtn,
      h('label', { class: 'apx-f', title: 'Where the API runs, such as https://api.example.com/v2. Leave it empty to take it from the traffic or from the file.' }, 'API address', base, servers),
      h('label', { class: 'apx-f' }, 'Send as', who.el)));
  return { el, refresh: () => { who.refresh(); render(); } };
}

/** "Send as": the newest login seen, none, the request as it is, or a test account. */
export function whoSelect(get, set, { asis = false, typed = false } = {}) {
  const el = h('select', { class: 'select sm apx-who', title: 'Whose login the requests carry', onchange: () => {
    if (el.value === 'type…') { el.value = get(); openLogin(refresh); } else set(el.value);
  } });
  async function refresh() {
    const accounts = await invoke('vault_list').catch(() => []);
    const own = typed ? await invoke('apitry_login').catch(() => []) : [];
    const list = [['latest', 'Newest login in the traffic'], ...(asis ? [['asis', 'As written in the request']] : []), ['none', 'No login'],
      ...accounts.filter((a) => a.session?.length).map((a) => [a.id, a.label || a.username || 'Account']),
      ...(own.length ? [['typed', 'The login I typed']] : []), ...(typed ? [['type…', own.length ? 'Change the typed login…' : 'Type a login…']] : [])];
    el.replaceChildren(...list.map(([v, l]) => h('option', { value: v }, l)));
    if (!list.some(([v]) => v === get())) set('latest');
    el.value = get();
  }
  refresh();
  return { el, refresh };
}

/** A backend run that reports by events carrying [run id, data]; the last one ends in ":done". */
export function createRun(handlers, onState) {
  let id = 0;
  let running = false;
  let early = null; // events that arrive before invoke() has returned the run id
  const take = (ev, fn, p) => {
    if (early) return void early.push([ev, fn, p]);
    if (!running || p?.[0] !== id) return;
    if (ev.endsWith(':done')) { running = false; onState(false); }
    fn(p[1]);
  };
  for (const [ev, fn] of Object.entries(handlers)) listen(ev, (p) => take(ev, fn, p));
  return {
    running: () => running,
    async start(cmd, args) {
      if (running) return false;
      early = [];
      running = true;
      onState(true);
      try {
        id = await invoke(cmd, args);
        const held = early;
        early = null;
        for (const e of held) take(...e);
        return true;
      } catch (e) {
        early = null;
        running = false;
        onState(false);
        toast(String(e), 'error', 6000);
        return false;
      }
    },
    stop() { if (running) invoke('run_cancel', { id }); },
  };
}

/** Start / Stop in one button. */
export function runButton(label, icon, start, stop) {
  const b = h('button', { class: 'btn primary sm', onclick: () => (b.dataset.on ? stop() : start()) });
  b.set = (on) => {
    if (on) b.dataset.on = '1'; else delete b.dataset.on;
    b.classList.toggle('danger', on);
    b.classList.toggle('primary', !on);
    b.replaceChildren(iconEl(on ? 'stop' : icon), h('span', {}, on ? 'Stop' : label));
  };
  b.set(false);
  return b;
}
