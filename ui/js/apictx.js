// What the API pages share: the client's API file, which traffic counts, the address of the API and
// whose login the requests carry. Also the small pieces they all use (run with events, badges).
import { h, toast, contextMenu, esc, formDialog, debounce } from './util.js';
import { iconEl } from './icons.js';
import { invoke, listen } from './api.js';
import { state } from './store.js';

const METHOD = { GET: 'm-get', POST: 'm-post', PUT: 'm-put', PATCH: 'm-patch', DELETE: 'm-delete' };
export const methodHtml = (m) => `<span class="as-m ${METHOD[m] || ''}">${esc(m)}</span>`;
export const pathHtml = (p) => esc(p).replace(/\{([^}]+)\}/g, '<span class="apx-param">{$1}</span>');
export const badge = (cls, text, title = '') => `<span class="vr-badge ${cls}"${title ? ` title="${esc(title)}"` : ''}>${esc(text)}</span>`;
export const plural = (n, one, many = `${one}s`) => `${n.toLocaleString()} ${n === 1 ? one : many}`;
export const isRead = (m) => /^(GET|HEAD|OPTIONS)$/.test(m);

export const ctx = { doc: null, hosts: [], in_scope_only: true, include_pages: false, base: '', who: 'latest' };
export const modelOptions = () => ({ hosts: ctx.hosts, in_scope_only: ctx.in_scope_only, base: ctx.base.trim() });

const watchers = new Set();
/** Calls `fn(what)` when the document ('doc') or the traffic choice ('source') changes. */
export const onCtx = (fn) => { watchers.add(fn); };
const changed = (what) => { for (const fn of watchers) fn(what); };

export async function loadDoc() {
  ctx.doc = await invoke('apidoc_get').catch(() => null);
  changed('doc');
}
listen('project:changed', () => { ctx.hosts = []; ctx.base = ''; loadDoc(); });

async function opening(promise) {
  try {
    const d = await promise;
    if (!d) return;
    ctx.doc = d;
    ctx.base = '';
    changed('doc');
    toast(`${d.name}: ${plural(d.endpoints, 'endpoint')}`, 'ok', 2600);
    if (d.warnings?.length) toast(d.warnings.slice(0, 3).join('\n'), 'warn', 8000);
  } catch (e) {
    toast(String(e), 'error', 8000);
  }
}
export const openFile = () => opening(invoke('apidoc_open'));
async function openUrl() {
  const r = await formDialog('Load an API file from an address', [{ key: 'u', label: 'Address of the OpenAPI, Swagger or Postman file', value: '' }], { ok: 'Load' });
  if (r?.u.trim()) await opening(invoke('apidoc_open_url', { url: r.u }));
}
async function openMenu(ev) {
  const b = ev.currentTarget.getBoundingClientRect();
  const seen = await invoke('apidoc_seen').catch(() => []);
  contextMenu(b.left, b.bottom + 4, [
    { label: 'Open a file…', action: openFile },
    { label: 'From an address…', action: openUrl },
    { header: seen.length ? 'Seen in the traffic' : 'None seen in the traffic so far' },
    ...seen.map(([id, url]) => ({ label: url.length > 90 ? `${url.slice(0, 60)}…${url.slice(-26)}` : url, action: () => opening(invoke('apidoc_open_history', { id })) })),
    ...(ctx.doc ? [{ sep: true }, { label: 'Remove the file from this project', danger: true, action: async () => { await invoke('apidoc_clear'); await loadDoc(); } }] : []),
  ]);
}

/** The bar over Compare and Right order: file, hosts, address, login. */
export function sourceBar() {
  const name = h('b', { class: 'apx-doc-n' });
  const facts = h('span', { class: 'faint apx-doc-f' });
  const openBtn = h('button', { class: 'btn sm', onclick: openMenu }, iconEl('folder'), h('span', {}, 'Open API file'));
  const hostBtn = h('button', { class: 'btn sm apx-hosts', title: 'Which traffic counts', onclick: hostMenu }, iconEl('globe'), h('span', {}));
  const base = h('input', { class: 'input sm mono apx-base', spellcheck: 'false', placeholder: 'found from the traffic' });
  base.addEventListener('input', debounce(() => { ctx.base = base.value; changed('source'); }, 500));
  const who = whoSelect(() => ctx.who, (v) => { ctx.who = v; });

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
    facts.textContent = d ? [d.format, d.version && `version ${d.version}`, plural(d.endpoints, 'endpoint')].filter(Boolean).join(' · ') : 'OpenAPI, Swagger or Postman';
    facts.title = facts.textContent;
    openBtn.lastChild.textContent = d ? 'Change' : 'Open API file';
    hostBtn.lastChild.textContent = ctx.hosts.length === 1 ? ctx.hosts[0] : ctx.hosts.length ? `${ctx.hosts.length} hosts` : ctx.in_scope_only ? 'Hosts in scope' : 'All hosts';
    if (document.activeElement !== base) base.value = ctx.base;
  }
  onCtx(render);
  render();
  const el = h('div', { class: 'card apx-bar' },
    h('div', { class: 'apx-doc' }, iconEl('file'), name, facts, openBtn),
    h('div', { class: 'spacer' }),
    h('div', { class: 'apx-src' }, hostBtn,
      h('label', { class: 'apx-f', title: 'Where the API runs, such as https://api.example.com/v2. Leave it empty to find it from the traffic.' }, 'API address', base),
      h('label', { class: 'apx-f' }, 'Send as', who.el)));
  return { el, refresh: () => { who.refresh(); render(); } };
}

/** "Send as": the newest login seen, none, the request as it is, or a test account. */
export function whoSelect(get, set, { asis = false } = {}) {
  const el = h('select', { class: 'select sm apx-who', title: 'Whose login the requests carry', onchange: () => set(el.value) });
  async function refresh() {
    const accounts = await invoke('vault_list').catch(() => []);
    const list = [['latest', 'Newest login in the traffic'], ...(asis ? [['asis', 'As written in the request']] : []), ['none', 'No login'],
      ...accounts.filter((a) => a.session?.length).map((a) => [a.id, a.label || a.username || 'Account'])];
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
