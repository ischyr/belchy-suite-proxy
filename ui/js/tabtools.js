// Repeater tab bar helpers: the searchable list of every open tab, the Ctrl+Tab list of recent
// ones, and the small card that shows what a tab holds while the mouse rests on it. Both read tabs through `info` objects:
// { id, name, method, path, host, origin, status, error, busy, size, ms, time, sends, active,
//   group: { id, name, color } | null }
import { h, fmtBytes, statusClass, toEditorText, toggleSwitch } from './util.js';
import { icon } from './icons.js';
import { highlightCode, detectLang } from './highlight.js';
import { ago, hl } from './recent.js';

const methodEl = (m) => h('span', { class: `rt-m m-${(m || '').toLowerCase()}` }, m || '—');
const statusEl = (t) => (t.busy
  ? h('span', { class: 'rt-st' }, h('span', { class: 'busy-dot' }))
  : h('span', { class: 'rt-st ' + (t.error ? 'err' : statusClass(t.status)) }, t.error ? 'ERR' : t.status ? String(t.status) : ''));

// ---------------------------------------------------------------- list of all tabs

let list = null; // { el, anchor, render, prevFocus }

export const tabListOpen = () => !!list;
export const refreshTabList = () => list && list.render();

export function closeTabList(restoreFocus = false) {
  if (!list) return;
  const { el, anchor, prevFocus, outside, place } = list;
  list = null;
  removeEventListener('mousedown', outside, true);
  removeEventListener('resize', place);
  anchor.setAttribute('aria-expanded', 'false');
  el.classList.add('closing');
  setTimeout(() => el.remove(), 110);
  if (restoreFocus && prevFocus && prevFocus.isConnected) prevFocus.focus({ preventScroll: true });
}

/** `cfg`: { items(), open(id), close(id), groupByEndpoint(), changeMany(ids | null), options: [{ label, title, get(), set(v) }] } */
export function toggleTabList(anchor, cfg) {
  if (list) return closeTabList(true);
  const prevFocus = document.activeElement;
  let rows = [];
  let cur = -1; // id of the selected row
  let mouseArmed = false;

  const input = h('input', { class: 'tl-input', placeholder: 'Find a tab: name, address, method, status or group', spellcheck: 'false', autocomplete: 'off', 'aria-label': 'Find a tab' });
  const count = h('span', { class: 'tl-count' });
  const body = h('div', { class: 'tl-list', role: 'listbox', 'aria-label': 'Open tabs' });
  const foot = h('div', { class: 'tl-foot' },
    cfg.options.map((o) => { const s = toggleSwitch(o.label, o.get(), o.set); s.title = o.title; return s; }),
    h('div', { class: 'spacer' }),
    h('button', { class: 'btn ghost sm', title: 'Replace a cookie, header or host in these tabs, with a preview first', onclick: () => cfg.changeMany(input.value.trim() && rows.length ? rows.map((r) => r.id) : null) }, 'Change…'),
    h('button', { class: 'btn ghost sm', title: 'Put ungrouped tabs that use the same endpoint into one group each', onclick: () => cfg.groupByEndpoint() }, 'Group by endpoint'));
  const el = h('div', { class: 'tl-pop', role: 'dialog', 'aria-label': 'All Repeater tabs' },
    h('div', { class: 'tl-head' }, h('span', { class: 'tl-ic', html: icon('search') }), input, count), body, foot);

  const select = (id, scroll) => {
    cur = id;
    for (const r of body.querySelectorAll('.tl-row')) {
      const on = +r.dataset.id === id;
      r.classList.toggle('on', on);
      r.setAttribute('aria-selected', String(on));
      if (on && scroll) r.scrollIntoView({ block: 'nearest' });
    }
  };
  const step = (d, stop) => {
    if (!rows.length) return;
    const at = rows.findIndex((r) => r.id === cur);
    const to = stop ? Math.max(0, Math.min(rows.length - 1, at + d)) : (at + d + rows.length) % rows.length;
    select(rows[to].id, true);
  };
  const open = (id) => { closeTabList(false); cfg.open(id); };
  // closing keeps the selection where it was: the next tab moves up into the same place
  const drop = (id) => {
    const at = rows.findIndex((r) => r.id === id);
    if (at < 0) return;
    if (id === cur) cur = (rows[at + 1] || rows[at - 1] || { id: -1 }).id;
    cfg.close(id);
  };

  const render = () => {
    const all = cfg.items();
    const tokens = input.value.trim().toLowerCase().split(/\s+/).filter(Boolean);
    rows = all.filter((t) => {
      const hay = `${t.name} ${t.method} ${t.origin}${t.path} ${t.error ? 'err error' : t.status || 'not sent'} ${t.group ? t.group.name : ''}`.toLowerCase();
      return tokens.every((x) => hay.includes(x));
    });
    const top = body.scrollTop;
    body.replaceChildren();
    let gid = null;
    for (const t of rows) {
      const g = t.group;
      if ((g ? g.id : null) !== gid) {
        gid = g ? g.id : null;
        if (g) {
          const head = h('div', { class: 'tl-group' }, h('span', { class: 'tg-dot' }), h('span', { class: 'tl-gname', html: hl(g.name, tokens) }), h('span', { class: 'tg-count' }, String(all.filter((x) => x.group && x.group.id === g.id).length)));
          head.style.setProperty('--group-color', g.color);
          body.append(head);
        }
      }
      const addr = t.host + t.path;
      const row = h('div', { class: 'tl-row' + (t.active ? ' current' : '') + (g ? ' grouped' : ''), role: 'option', 'data-id': t.id, title: t.error ? `${t.method} ${addr}\n${t.error}` : `${t.method} ${addr}` },
        statusEl(t), methodEl(t.method),
        h('span', { class: 'tl-name', html: hl(t.name, tokens) }),
        // the path first: it is what tells tabs of one site apart
        h('span', { class: 'tl-addr' }, h('span', { html: hl(t.path.slice(0, 300), tokens) }), h('span', { class: 'tl-host pv-v', html: hl(t.host, tokens) })),
        h('span', { class: 'tl-ago', title: t.time ? 'Last sent ' + new Date(t.time).toLocaleString() : 'Not sent yet' }, t.time ? ago(t.time) : ''),
        h('button', { class: 'tl-x', tabindex: '-1', title: 'Close tab (Shift+Del)', 'aria-label': `Close ${t.name}`, html: icon('x'), onmousedown: (e) => { e.preventDefault(); e.stopPropagation(); }, onclick: (e) => { e.stopPropagation(); drop(t.id); } }));
      if (g) row.style.setProperty('--group-color', g.color);
      row.addEventListener('mousemove', () => mouseArmed && cur !== t.id && select(t.id, false));
      row.addEventListener('mousedown', (e) => e.preventDefault()); // the search box keeps the focus
      row.addEventListener('click', () => open(t.id));
      row.addEventListener('auxclick', (e) => { if (e.button === 1) { e.preventDefault(); drop(t.id); } });
      body.append(row);
    }
    if (!rows.length) body.append(h('div', { class: 'tl-empty' }, 'No tab matches'));
    count.textContent = tokens.length ? `${rows.length} of ${all.length}` : `${all.length} tab${all.length === 1 ? '' : 's'}`;
    body.scrollTop = top;
    if (!rows.some((r) => r.id === cur)) cur = rows.length ? (rows.find((r) => r.active) || rows[0]).id : -1;
    select(cur, false);
  };

  input.addEventListener('input', () => { cur = -1; body.scrollTop = 0; render(); if (rows.length) select(rows[0].id, true); });
  // keys typed here never reach the page underneath (Ctrl+Enter there would send the request)
  el.addEventListener('keydown', (e) => {
    const again = (e.ctrlKey || e.metaKey) && e.shiftKey && e.key.toLowerCase() === 'a';
    if (e.key === 'Tab' && e.ctrlKey) return; // the recent tabs instead (the page's own key)
    e.stopPropagation();
    if (e.key === 'Escape' || again) { e.preventDefault(); closeTabList(true); return; }
    if (e.target !== input) return;
    const acts = {
      ArrowDown: () => step(1), ArrowUp: () => step(-1), PageDown: () => step(8, true), PageUp: () => step(-8, true),
      Enter: () => cur >= 0 && rows.length && open(cur),
    };
    if (e.key === 'Delete' && e.shiftKey) { e.preventDefault(); drop(cur); }
    else if (acts[e.key]) { e.preventDefault(); acts[e.key](); }
  });
  body.addEventListener('mousemove', () => { mouseArmed = true; }, { once: true });

  const place = () => {
    const r = anchor.getBoundingClientRect();
    const w = Math.min(620, innerWidth - 16);
    el.style.width = w + 'px';
    el.style.left = Math.max(8, Math.min(r.right - w, innerWidth - w - 8)) + 'px';
    el.style.top = r.bottom + 5 + 'px';
    el.style.maxHeight = Math.max(180, Math.min(560, innerHeight - r.bottom - 40)) + 'px';
  };
  const outside = (e) => { if (!el.contains(e.target) && !anchor.contains(e.target)) closeTabList(false); };
  addEventListener('mousedown', outside, true);
  addEventListener('resize', place);
  document.body.append(el);
  place();
  list = { el, anchor, prevFocus, render, outside, place };
  anchor.setAttribute('aria-expanded', 'true');
  render();
  select(cur, true);
  input.focus();
}

// ---------------------------------------------------------------- Ctrl+Tab

const HOLD = 150; // a quick Ctrl+Tab switches without showing the list
const RECENT = 12;

let switcher = null; // { step(d) }

/**
 * Ctrl+Tab: the tabs in the order they were last used. The first press picks the one before this;
 * further presses go on, letting go of Ctrl opens the picked one. `cfg`: { items(), open(id) }
 */
export function stepTabSwitcher(cfg, dir) {
  if (switcher) return switcher.step(dir);
  const all = cfg.items();
  if (all.length < 2) return;
  const items = all.slice(0, RECENT);
  let at = dir > 0 ? 1 : items.length - 1;
  let el = null;

  const mark = () => {
    if (!el) return;
    el.querySelectorAll('.tw-row').forEach((r, i) => { r.classList.toggle('on', i === at); r.setAttribute('aria-selected', String(i === at)); });
    el.querySelector('.tw-row.on')?.scrollIntoView({ block: 'nearest' });
  };
  const show = () => {
    if (el) return;
    clearTimeout(timer);
    const list = h('div', { class: 'tw-list', role: 'listbox', 'aria-label': 'Recent tabs' }, items.map((t, i) => {
      const row = h('div', { class: 'tw-row' + (t.group ? ' grouped' : ''), role: 'option' }, statusEl(t), methodEl(t.method), h('span', { class: 'tl-name' }, t.name),
        h('span', { class: 'tl-addr' }, t.path.slice(0, 300), h('span', { class: 'tl-host pv-v' }, t.host)));
      if (t.group) row.style.setProperty('--group-color', t.group.color);
      row.addEventListener('mousemove', (e) => { if ((e.movementX || e.movementY) && at !== i) { at = i; mark(); } });
      row.addEventListener('mousedown', (e) => { e.preventDefault(); at = i; end(true); });
      return row;
    }));
    el = h('div', { class: 'tw-pop', role: 'dialog', 'aria-label': 'Recent Repeater tabs' }, list,
      h('div', { class: 'tw-foot' }, h('span', { html: '<kbd>Tab</kbd> next' }), h('span', { html: '<kbd>Shift</kbd><kbd>Tab</kbd> back' }), h('span', { html: 'let go of <kbd>Ctrl</kbd> to open' }), h('span', { html: '<kbd>Esc</kbd> stay' }),
        h('div', { class: 'spacer' }), all.length > items.length ? h('span', {}, `${items.length} of ${all.length} tabs`) : null));
    document.body.append(el);
    mark();
  };
  const step = (d) => { at = (at + d + items.length) % items.length; show(); mark(); };
  const end = (open) => {
    if (!switcher) return;
    switcher = null;
    clearTimeout(timer);
    removeEventListener('keydown', down, true);
    removeEventListener('keyup', up, true);
    removeEventListener('blur', cancel);
    removeEventListener('mousedown', outside, true);
    if (el) el.remove();
    if (open) cfg.open(items[at].id);
  };
  const cancel = () => end(false);
  const outside = (e) => { if (!el || !el.contains(e.target)) end(false); };
  // while it is open the keys belong to it, not to the request underneath
  const down = (e) => {
    if (e.key === 'Control' || e.key === 'Shift') return;
    e.preventDefault();
    e.stopImmediatePropagation();
    if (e.key === 'Tab') step(e.shiftKey ? -1 : 1);
    else if (e.key === 'ArrowDown') step(1);
    else if (e.key === 'ArrowUp') step(-1);
    else if (e.key === 'Enter') end(true);
    else end(false);
  };
  const up = (e) => { if (e.key === 'Control') end(true); };
  addEventListener('keydown', down, true);
  addEventListener('keyup', up, true);
  addEventListener('blur', cancel);
  addEventListener('mousedown', outside, true);
  const timer = setTimeout(show, HOLD);
  switcher = { step };
}

// ---------------------------------------------------------------- preview of one tab

const FIRST_WAIT = 420; // the mouse has to rest on a tab
const NEXT_WAIT = 90; // moving on to the neighbours is quick
const HEAD_SCAN = 32 * 1024;
const PEEK = 1400;

/** Head and the start of the body of an HTTP message, without copying a large one. */
function peek(text) {
  const start = toEditorText((text || '').slice(0, HEAD_SCAN));
  const at = start.indexOf('\n\n');
  if (at < 0) return { head: start, body: '' };
  return { head: start.slice(0, at), body: start.slice(at + 2) };
}

function bodyBlock(label, text) {
  const { head, body } = peek(text);
  const type = ((/^content-type:\s*([^;\n]*)/im.exec(head) || [])[1] || '').trim();
  if (!body.trim()) return null;
  const binary = /^(image|audio|video|font)\/|octet-stream|pdf|zip/i.test(type) && !/svg/i.test(type);
  if (binary || body.slice(0, 400).includes('\u0000')) return h('div', { class: 'tp-block' }, h('div', { class: 'tp-label' }, label), h('div', { class: 'tp-none' }, `${type || 'Binary data'}, not shown here`));
  const lines = body.slice(0, PEEK).split('\n').slice(0, 9).join('\n').trimEnd();
  return h('div', { class: 'tp-block' }, h('div', { class: 'tp-label' }, label), h('pre', { class: 'tp-code', html: highlightCode(lines, detectLang(lines, head)) }));
}

/** `cfg`: { strip, enabled(), info(id), content(id) → { request, response, loading } } */
export function createTabPreview(cfg) {
  const { strip } = cfg;
  let card = null;
  let shown = null; // id of the tab in the card
  let wanted = null; // id the timer is waiting for
  let timer = 0;
  let lastHide = 0;
  let hover = null; // id under the mouse
  let muted = null; // clicked or typed while on it: no card until the mouse goes to another tab

  const tabAt = (n) => (n && n.closest ? n.closest('.tab[data-id]') : null);

  function hide() {
    clearTimeout(timer);
    wanted = null;
    if (!card) return;
    lastHide = Date.now();
    card.remove();
    card = null;
    shown = null;
  }

  function build(id) {
    const t = cfg.info(id);
    if (!t) return null;
    const c = cfg.content(id);
    const facts = [];
    if (t.busy) facts.push('Waiting for the response…');
    else if (t.error) facts.push(h('span', { class: 'tp-err' }, t.error));
    else if (t.status) {
      facts.push(h('b', { class: statusClass(t.status) }, String(t.status)), fmtBytes(t.size || 0), `${t.ms ?? 0} ms`);
    } else facts.push('Not sent yet');
    if (t.time && !t.busy) facts.push(new Date(t.time).toLocaleTimeString());
    if (t.sends > 1) facts.push(`${t.sends} sends`);
    const head = h('div', { class: 'tp-head' }, h('span', { class: 'tp-name' }, t.name), t.group ? h('span', { class: 'tp-group' }, h('span', { class: 'tg-dot' }), t.group.name) : null);
    if (t.group) head.style.setProperty('--group-color', t.group.color);
    const el = h('div', { class: 'tp-card', role: 'tooltip' }, head,
      h('div', { class: 'tp-url' }, methodEl(t.method), h('span', {}, t.origin.slice(0, -t.host.length || undefined), h('span', { class: 'pv-v' }, t.host), t.path.slice(0, 600))),
      h('div', { class: 'tp-facts' }, facts.map((f) => (typeof f === 'string' ? h('span', {}, f) : f))));
    const parts = [bodyBlock('Request body', c.request), t.busy || t.error ? null : bodyBlock('Response', c.response)].filter(Boolean);
    if (c.loading) parts.push(h('div', { class: 'tp-none' }, 'Loading the saved response…'));
    el.append(...parts, h('div', { class: 'tp-hint' }, 'Double-click to rename · drag to move or group · middle-click to close'));
    return el;
  }

  function show(id) {
    clearTimeout(timer);
    wanted = null;
    const tab = strip.querySelector(`.tab[data-id="${id}"]`);
    if (!tab || !cfg.enabled()) return hide();
    const el = build(id);
    if (!el) return hide();
    const first = !card;
    if (card) card.remove();
    el.classList.toggle('in', first);
    document.body.append(el);
    card = el;
    shown = id;
    const r = tab.getBoundingClientRect();
    el.style.left = Math.max(8, Math.min(r.left, innerWidth - el.offsetWidth - 8)) + 'px';
    el.style.top = Math.min(r.bottom + 6, Math.max(8, innerHeight - el.offsetHeight - 8)) + 'px';
  }

  strip.addEventListener('mouseover', (e) => {
    const tab = tabAt(e.target);
    hover = tab ? +tab.dataset.id : null;
    if (hover != null && hover !== muted) muted = null; // (redrawing the bar passes over the strip itself)
    if (!tab || tab.querySelector('.tab-rename')) return hide();
    const id = hover;
    if (id === muted) return;
    if (id === shown || id === wanted || !cfg.enabled() || e.buttons || document.querySelector('.ctx:not(.closing), .tl-pop:not(.closing)')) return;
    clearTimeout(timer);
    wanted = id;
    timer = setTimeout(() => show(id), card || Date.now() - lastHide < 250 ? NEXT_WAIT : FIRST_WAIT);
  });
  strip.addEventListener('mouseleave', () => { hover = null; muted = null; hide(); });
  for (const ev of ['mousedown', 'keydown', 'wheel', 'contextmenu', 'dragstart']) addEventListener(ev, () => { muted = hover; hide(); }, { capture: true, passive: true });
  addEventListener('blur', hide);

  return {
    hide,
    /** The bar was drawn again: a card on screen follows its tab (new status, moved, or gone). */
    refresh() {
      if (shown != null) show(shown);
    },
  };
}
