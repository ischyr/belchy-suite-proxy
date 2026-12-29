// "Change many tabs": put a new cookie, header or host in many Repeater tabs at once. The window
// shows every tab with its old and new values first; nothing is sent, and the change can be undone.
import { h, modal, toast, toggleSwitch, contextMenu, store, save } from './util.js';
import { iconEl, icon } from './icons.js';
import { invoke } from './api.js';
import { vaultAccounts, vaultStatus } from './vault.js';
import { planChange, readCookies, readHeader, readAddress, origin, shortPair } from './tabchange.js';

/** Headers of a login: these are taken over, the rest of a request is not. */
const LOGIN = /^(authorization|x-(csrf-?token|xsrf-token|api-key|auth-token|access-token))$/i;

let open = false;

/**
 * `cfg`: { tabs() → [{ id, name, method, path, target, text, active, group: { id, name } | null }],
 *   apply(ids → plans Map) , group: id | null, only: [ids] | null }
 */
export function openTabChange(cfg) {
  if (open) return;
  open = true;
  const all = cfg.tabs();
  const active = all.find((t) => t.active) || all[0];
  const group = all.map((t) => t.group).find((g) => g && g.id === (cfg.group || active?.group?.id));
  const home = origin(active.target);
  const only = cfg.only ? new Set(cfg.only) : null;
  const scopes = [
    only && { id: 'only', label: 'Found tabs', title: 'The tabs the search in the list shows', has: (t) => only.has(t.id) },
    group && { id: 'group', label: `Group “${group.name.length > 24 ? group.name.slice(0, 23) + '…' : group.name}”`, title: `Group “${group.name}”`, has: (t) => t.group?.id === group.id },
    { id: 'host', label: 'Same address', title: `Tabs for the address of the open tab`, has: (t) => origin(t.target) === home },
    { id: 'all', label: 'All tabs', title: 'Every open Repeater tab', has: () => true },
  ].filter(Boolean);
  let scope = scopes[0].id;
  let add = store('rep.changeAdd', false);
  let more = true;
  const off = new Set(); // tabs switched off by hand
  let plans = new Map();
  const heads = [];

  // ---- what to change
  const input = (cls, placeholder, title = '') => h('input', { class: 'input sm ' + cls, placeholder, title, spellcheck: 'false', autocomplete: 'off', oninput: () => render() });
  const mode = () => {
    const el = h('select', { class: 'select sm tc-mode', title: 'Replace the value, or take it out of the requests', onchange: () => render() }, h('option', { value: '' }, 'Replace'), h('option', { value: 'drop' }, 'Remove'));
    return el;
  };
  const cookieIn = input('mono tc-cookies', 'session=new-value; csrf=…   or paste a whole Cookie header');
  const cookieMode = mode();
  const headBox = h('div', { class: 'tc-heads' });
  const addHead = (name = '', value = '') => {
    const row = { name: input('mono tc-hname', 'Header, such as Authorization'), value: input('mono tc-hvalue', 'New value'), mode: mode() };
    row.name.value = name;
    row.value.value = value;
    row.el = h('div', { class: 'tc-head' }, row.name, row.value, row.mode,
      h('button', { class: 'btn ghost sm icon tc-hx', title: 'Leave this header out', 'aria-label': 'Leave this header out', html: icon('x'), onclick: () => { if (heads.length > 1) { heads.splice(heads.indexOf(row), 1); row.el.remove(); } else { row.name.value = ''; row.value.value = ''; } render(); } }));
    heads.push(row);
    headBox.append(row.el);
    return row;
  };
  addHead();
  const moreHead = h('button', { class: 'btn ghost sm', onclick: () => { addHead().name.focus(); } }, iconEl('plus'), h('span', {}, 'Header'));
  const fromSel = h('select', { class: 'select sm mono tc-from pv-v', title: 'Tabs that use this address', onchange: () => render() });
  const toIn = input('mono tc-to', 'New host, host:port or whole address');
  const moreSw = toggleSwitch('Origin and Referer too', more, (v) => { more = v; render(); });
  const addSw = toggleSwitch('Add it to tabs that don’t have it', add, (v) => { add = v; save('rep.changeAdd', v); render(); });
  const err = h('div', { class: 'tc-err', hidden: true });

  // ---- a login to copy
  function fill(headers, from) {
    const cookies = headers.filter(([n]) => /^cookie$/i.test(n)).map(([, v]) => v).join('; ');
    const rest = headers.filter(([n]) => LOGIN.test(n));
    if (!cookies && !rest.length) return toast(`No cookies or login headers in ${from}`, 'info', 4000);
    cookieIn.value = cookies;
    cookieMode.value = '';
    heads.splice(0).forEach((r) => r.el.remove());
    for (const [n, v] of rest) addHead(n, v);
    if (!rest.length) addHead();
    render();
  }
  const splitLine = (l) => { const c = l.indexOf(':'); return [l.slice(0, c).trim(), l.slice(c + 1).trim()]; };
  function loginMenu(e) {
    const b = e.currentTarget.getBoundingClientRect();
    const accounts = vaultAccounts().filter((a) => a.session?.length);
    const cur = cfg.tabs().find((t) => t.active);
    contextMenu(b.left, b.bottom + 4, [
      { label: 'The newest one in the traffic', action: async () => { try { fill(await invoke('latest_login', { target: active.target }), 'the traffic for this address'); } catch (x) { toast(String(x), 'error', 6000); } } },
      { label: `The open tab (${cur.name})`, action: () => fill(cur.text.split(/\r?\n\r?\n/, 1)[0].split(/\r?\n/).slice(1).filter((l) => l.includes(':')).map(splitLine), 'the open tab') },
      { header: 'Test accounts' },
      ...accounts.map((a) => ({ label: a.label || a.username || 'Account', action: async () => { try { fill(((await invoke('vault_get', { id: a.id }))?.session || []).map(splitLine), `the session of ${a.label}`); } catch (x) { toast(String(x), 'error', 6000); } } })),
      accounts.length ? null : { label: vaultStatus()?.locked ? 'The vault is locked' : 'No account has a saved session', disabled: true, action() {} },
    ]);
  }
  const loginBtn = h('button', { class: 'btn sm tc-login', title: 'Fill in the cookies and login headers of a session that works', onclick: loginMenu }, iconEl('key'), h('span', {}, 'Take a login from'), iconEl('chevronDown'));

  // ---- preview
  const seg = h('div', { class: 'seg tc-scope', role: 'group', 'aria-label': 'Which tabs' }, scopes.map((s) => h('button', { 'data-s': s.id, title: s.title, onclick: () => { scope = s.id; render(); } }, s.label, h('span', { class: 'seg-badge' }, String(all.filter(s.has).length)))));
  const allBox = h('input', { type: 'checkbox', 'aria-label': 'All tabs in the list', onchange: () => { for (const t of listed()) { if (allBox.checked) off.delete(t.id); else off.add(t.id); } render(); } });
  const sum = h('span', { class: 'tc-sum' });
  const list = h('div', { class: 'tc-list' });
  const go = h('button', { class: 'btn primary', onclick: () => apply() }, 'Change tabs');
  const listed = () => cfg.tabs().filter(scopes.find((s) => s.id === scope).has);

  function readSpec() {
    const spec = { headers: [], add, cookies: [], dropCookies: cookieMode.value === 'drop', host: null };
    const errors = [];
    const c = readCookies(cookieIn.value, spec.dropCookies);
    if (c.error) errors.push(c.error);
    spec.cookies = c.list;
    for (const r of heads) {
      const x = readHeader(r.name.value, r.value.value);
      const drop = r.mode.value === 'drop';
      r.value.disabled = drop;
      if (x.error) errors.push(x.error);
      else if (x.name) {
        if (!drop && !x.value) errors.push(`Type the new value of ${x.name}, or choose Remove`);
        else spec.headers.push({ name: x.name, value: x.value, drop });
      } else if (x.value) errors.push('Type the name of the header');
    }
    if (toIn.value.trim()) {
      if (!readAddress(toIn.value, active.target)) errors.push('The new host is not valid: use host, host:port or https://host');
      else spec.host = { from: fromSel.value, to: toIn.value, more };
    }
    return { spec, errors, empty: !spec.cookies.length && !spec.headers.length && !spec.host };
  }

  function fillFrom(tabs) {
    const was = fromSel.value;
    const n = new Map();
    for (const t of tabs) n.set(origin(t.target), (n.get(origin(t.target)) || 0) + 1);
    const opts = [...n].sort((a, b) => b[1] - a[1]);
    fromSel.replaceChildren(...opts.map(([o, k]) => h('option', { value: o }, `${o} (${k})`)), ...(opts.length > 1 ? [h('option', { value: '*' }, `Any address (${tabs.length})`)] : []));
    fromSel.value = [...fromSel.options].some((o) => o.value === was) ? was : n.has(home) ? home : opts[0]?.[0] || '';
  }

  const val = (v) => (v == null ? h('span', { class: 'tc-none' }, 'none') : v === '' ? h('span', { class: 'tc-none' }, 'empty') : h('span', { class: 'pv-v' }, v));
  function changeEl(c) {
    const [a, b] = shortPair(c.from, c.to, c.what === 'address' ? 60 : 34);
    return h('div', { class: 'tc-change', title: `${c.what}\nbefore: ${c.from ?? '(not there)'}\nafter: ${c.to ?? '(removed)'}`.slice(0, 3000) },
      h('span', { class: 'tc-what' }, c.what.replace(/^cookie /, '')), h('span', { class: 'tc-old' + (c.from == null ? ' no' : '') }, val(a)), h('span', { class: 'tc-arrow' }, '→'),
      c.to == null ? h('span', { class: 'tc-gone' }, 'removed') : h('span', { class: 'tc-new' }, val(b)));
  }

  function render() {
    const tabs = listed();
    fillFrom(tabs);
    const { spec, errors, empty } = readSpec();
    seg.querySelectorAll('button').forEach((b) => b.classList.toggle('on', b.dataset.s === scope));
    err.hidden = !errors.length;
    err.textContent = errors[0] || '';
    plans = new Map();
    const top = list.scrollTop;
    let could = 0;
    list.replaceChildren(...tabs.map((t) => {
      const plan = empty ? null : planChange(t, spec);
      const n = plan ? plan.changes.length : 0;
      if (n) could++;
      const on = n > 0 && !off.has(t.id);
      if (on) plans.set(t.id, plan);
      const box = h('input', { type: 'checkbox', 'aria-label': `Change ${t.name}`, onchange: () => { if (box.checked) off.delete(t.id); else off.add(t.id); render(); } });
      box.checked = empty ? !off.has(t.id) : on;
      box.disabled = !empty && !n;
      let what;
      if (empty) what = null;
      else if (n) what = [...plan.changes.map(changeEl), ...(plan.notes.length ? [h('div', { class: 'tc-note' }, plan.notes.join(' · '))] : [])];
      else what = h('div', { class: 'tc-note' }, plan.same ? 'Already like this' : `Doesn’t have ${plan.missing.slice(0, 3).join(', ')}${plan.missing.length > 3 ? ` and ${plan.missing.length - 3} more` : ''}`);
      return h('label', { class: 'tc-row' + (on || empty ? '' : ' quiet'), 'data-id': t.id }, box,
        h('div', { class: 'tc-tab' }, h('span', { class: 'tc-name' }, t.name), h('span', { class: 'tc-path mono', title: `${t.method} ${t.path}` }, `${t.method} ${t.path}`.slice(0, 200))), h('div', { class: 'tc-what-col' }, what));
    }));
    if (!tabs.length) list.append(h('div', { class: 'tc-empty' }, 'No tabs here'));
    list.scrollTop = top;
    const usable = empty ? tabs.length : could;
    const picked = empty ? tabs.filter((t) => !off.has(t.id)).length : plans.size;
    allBox.disabled = !usable;
    allBox.checked = usable > 0 && picked === usable;
    allBox.indeterminate = picked > 0 && picked < usable;
    sum.textContent = empty ? 'Fill in a cookie, a header or a host to see what changes' : `${plans.size} of ${tabs.length} tab${tabs.length === 1 ? '' : 's'} will change`;
    go.disabled = !plans.size || errors.length > 0;
    go.textContent = plans.size ? `Change ${plans.size} tab${plans.size === 1 ? '' : 's'}` : 'Change tabs';
  }

  function apply() {
    render(); // the requests as they are now
    if (go.disabled) return;
    const done = plans;
    close();
    cfg.apply(done);
  }

  const line = (label, ...els) => h('div', { class: 'tc-line' }, h('span', { class: 'tc-label' }, label), ...els);
  const body = h('div', { class: 'tc' },
    h('div', { class: 'tc-top' }, seg, h('div', { class: 'spacer' }), loginBtn),
    h('div', { class: 'tc-form' },
      line('Cookies', cookieIn, cookieMode, h('span', { class: 'tc-gap' })),
      h('div', { class: 'tc-line tc-line-heads' }, h('span', { class: 'tc-label' }, 'Headers'), headBox),
      line('Host', fromSel, h('span', { class: 'tc-arrow' }, '→'), toIn, h('span', { class: 'tc-gap' })),
      h('div', { class: 'tc-opts' }, moreHead, addSw, moreSw), err),
    h('div', { class: 'tc-prev' }, h('label', { class: 'tc-prev-head' }, allBox, sum), list),
    h('div', { class: 'tc-foot' }, h('span', { class: 'tc-hint' }, 'Bodies stay as they are, and nothing is sent.'), h('div', { class: 'spacer' }), h('button', { class: 'btn', onclick: () => close() }, 'Cancel'), go));
  // keys pressed here never reach Repeater underneath (Ctrl+Enter there would send the request)
  body.addEventListener('keydown', (e) => { if (e.key !== 'Escape') e.stopPropagation(); if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); apply(); } });
  const close = modal({ title: 'Change many tabs', body, width: 940, onClose: () => { open = false; } });
  render();
  setTimeout(() => cookieIn.focus(), 30);
}
