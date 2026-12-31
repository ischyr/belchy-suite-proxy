// Ctrl+E "Recently viewed": a jump list of the requests, issues, Repeater tabs and Sitemap endpoints you
// looked at, newest first, across every tool — like recent files in an IDE. Kept per project.
//
// Pages report what they are showing (noteView); an item only counts once it stayed on screen for a
// moment, so arrowing through History doesn't flood the list. Each page registers how to describe and
// reopen its kind of item (registerKind) and what it shows right now (registerSource), so this module
// imports no page. A closed Repeater tab keeps its last request: Enter reopens it.
import { h, esc, toast, statusClass } from './util.js';
import { icon } from './icons.js';
import { invoke } from './api.js';
import { pget, pset } from './pstore.js';

const KEY = 'recent.viewed';
const MAX = 60;
const DWELL = 700; // ms an item must stay on screen to count as viewed
const KINDS = [
  { k: '', label: 'All' },
  { k: 'req', label: 'Requests' },
  { k: 'issue', label: 'Issues' },
  { k: 'finding', label: 'Findings' },
  { k: 'rep', label: 'Repeater' },
  { k: 'ep', label: 'Endpoints' },
];
const ICON = { req: 'history', issue: 'alert', finding: 'proof', rep: 'repeater', ep: 'sitemap' };

let cfg = null; // { show(view), active() }
let items = null; // [{ key, k, v, at, s: {label, sub, mono, badge}, x }]
const kinds = new Map(); // k → { view, resolve(item, ctx) → {label, sub, mono, badge, gone, reopen}, open(item) }
const sources = new Map(); // view → current() → item | null
let pending = null; // { view, item, timer }
let ui = null;
let kindFilter = '';

const load = () => (items ??= (pget(KEY, []) || []).filter((it) => it && it.key && it.k));
const persist = () => pset(KEY, items);

export function initRecent(c) {
  cfg = c;
  addEventListener('keydown', (e) => {
    if (!(e.ctrlKey || e.metaKey) || e.altKey || e.key.toLowerCase() !== 'e') return;
    e.preventDefault();
    e.stopPropagation();
    if (ui) ui.step(e.shiftKey ? -1 : 1);
    else openRecent();
  }, true);
}

/** A page's kind of item: how to describe it now (live status, gone or not) and how to open it. */
export function registerKind(k, def) {
  kinds.set(k, def);
}

/** What a page is showing right now — asked when you switch to that page. */
export function registerSource(view, current) {
  sources.set(view, current);
}

/** A page shows something (a selection changed, or the page itself came up). Without an item the
 *  page's registered source is asked. Commits after DWELL if the page is still the one on screen. */
export function noteView(view, item) {
  if (!cfg) return;
  if (item === undefined) {
    try { item = sources.get(view)?.() || null; } catch { item = null; }
  }
  if (!item) return;
  // a different kind (tree folder → its request) keeps the first one; the same kind replaces it
  if (pending && pending.item.k !== item.k && pending.item.key !== item.key) commitPending();
  if (pending) clearTimeout(pending.timer);
  pending = { view, item, timer: setTimeout(commitPending, DWELL) };
}

function commitPending() {
  const p = pending;
  pending = null;
  if (!p) return;
  clearTimeout(p.timer);
  if (cfg.active() !== p.view) return; // you left before it counted
  add(p.item, p.view);
}

function add(item, view) {
  load();
  const old = items.find((x) => x.key === item.key);
  const it = { key: item.key, k: item.k, v: view, at: Date.now(), s: { ...(old?.s || {}), ...(item.s || {}) }, x: { ...(old?.x || {}), ...(item.x || {}) } };
  items = [it, ...items.filter((x) => x.key !== item.key)].slice(0, MAX);
  persist();
}

/** Updates a stored item without moving it (a Repeater tab closing saves its last request). */
export function updateRecent(key, patch) {
  load();
  const it = items.find((x) => x.key === key);
  if (!it) return;
  if (patch.s) it.s = { ...it.s, ...patch.s };
  if (patch.x) it.x = { ...it.x, ...patch.x };
  persist();
}

export function forgetRecent(key) {
  load();
  const n = items.length;
  items = items.filter((x) => x.key !== key);
  if (items.length !== n) persist();
}

export function recentItems() {
  return load().slice();
}

export const ago = (t) => {
  const s = Math.max(0, (Date.now() - t) / 1000);
  if (s < 45) return 'just now';
  if (s < 3600) return `${Math.round(s / 60)} min`;
  if (s < 86400) return `${Math.round(s / 3600)} h`;
  const d = new Date(t);
  const y = new Date();
  y.setDate(y.getDate() - 1);
  if (d.toDateString() === y.toDateString()) return 'yesterday';
  return d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
};

export const recentOpen = () => !!ui;

export function openRecent() {
  if (ui || !cfg) return;
  if (document.querySelector('.modal-overlay, .pc-overlay, .project-chooser, .pal-overlay:not(.closing)')) return;
  // what is on screen now counts straight away (and is the "current" row)
  if (pending && cfg.active() === pending.view) commitPending();
  let current = null;
  try { current = sources.get(cfg.active())?.() || null; } catch { /* ignore */ }
  const prevFocus = document.activeElement;
  const ctx = { issues: null };
  kindFilter = ''; // every opening starts on All
  let rows = []; // resolved, filtered
  let shownKinds = [''];
  let cur = 0;
  let mouseArmed = false;
  let first = true;

  const input = h('input', { class: 'pal-input', placeholder: 'Recently viewed — type to filter', spellcheck: 'false', autocomplete: 'off' });
  const chips = h('div', { class: 'rv-kinds' });
  const list = h('div', { class: 'pal-list rv-list', role: 'listbox' });
  const count = h('span', { class: 'pal-count' });
  const clearBtn = h('button', { class: 'btn ghost sm', title: 'Forget the whole list for this project', onclick: () => {
    const old = load().slice();
    items = [];
    persist();
    render();
    toast('Recently viewed list cleared', 'info', 6000, { label: 'Undo', onClick: () => { items = old; persist(); if (ui) render(); } });
  } }, 'Clear');
  const foot = h('div', { class: 'pal-foot' },
    h('span', { html: '<kbd>Enter</kbd> open' }), h('span', { html: '<kbd>Ctrl</kbd><kbd>E</kbd> next' }), h('span', { html: '<kbd>Tab</kbd> kind' }),
    h('span', { html: '<kbd>Shift</kbd><kbd>Del</kbd> forget' }), h('span', { html: '<kbd>Esc</kbd> close' }),
    h('div', { class: 'spacer' }), count, clearBtn);
  const box = h('div', { class: 'pal rv', role: 'dialog', 'aria-label': 'Recently viewed' },
    h('div', { class: 'pal-head' }, h('span', { class: 'pal-ic', html: icon('history') }), input, chips), list, foot);
  const overlay = h('div', { class: 'pal-overlay' }, box);
  // keys typed in the list never reach the page underneath (Enter there would act on its selection)
  box.addEventListener('keydown', (e) => e.stopPropagation());
  overlay.addEventListener('mousedown', (e) => { if (e.target === overlay) close(true); });
  document.body.append(overlay);

  const resolveAll = () => load()
    .filter((it) => kinds.has(it.k))
    .map((it) => {
      let r = {};
      try { r = kinds.get(it.k).resolve(it, ctx) || {}; } catch { /* keep the snapshot */ }
      return { it, label: r.label ?? it.s.label ?? it.key, sub: r.sub ?? it.s.sub ?? '', mono: r.mono ?? it.s.mono, badge: r.badge ?? it.s.badge, gone: r.gone || null, reopen: !!r.reopen, current: !!current && current.key === it.key };
    });

  const render = () => {
    const all = resolveAll();
    const tokens = input.value.trim().toLowerCase().split(/\s+/).filter(Boolean);
    const counts = new Map();
    for (const r of all) counts.set(r.it.k, (counts.get(r.it.k) || 0) + 1);
    if (kindFilter && !counts.get(kindFilter)) kindFilter = '';
    const kindsHere = KINDS.filter((c) => !c.k || counts.get(c.k));
    shownKinds = kindsHere.map((c) => c.k);
    chips.replaceChildren(...kindsHere.map((c) => {
      const n = c.k ? counts.get(c.k) : all.length;
      const b = h('button', { class: 'rv-kind' + (kindFilter === c.k ? ' on' : ''), tabindex: '-1', onmousedown: (e) => { e.preventDefault(); kindFilter = c.k; render(); } }, c.label, h('span', { class: 'rv-n' }, String(n)));
      return b;
    }));
    rows = all.filter((r) => (!kindFilter || r.it.k === kindFilter) && tokens.every((t) => `${r.label} ${r.sub} ${r.badge?.text || ''}`.toLowerCase().includes(t)));
    list.replaceChildren();
    rows.forEach((r, i) => {
      const row = h('div', { class: 'pal-row rv-row' + (r.gone ? (r.reopen ? ' closed' : ' gone') : '') + (r.current ? ' current' : ''), role: 'option', 'data-i': i, 'data-k': r.it.k, title: r.gone ? (r.reopen ? 'Closed — Enter reopens it with its last request' : `No longer available (${r.gone})`) : '' },
        h('span', { class: 'pal-ric', html: icon(ICON[r.it.k] || 'list') }),
        h('span', { class: 'pal-label' + (r.mono ? ' mono' : ''), html: hl(r.label, tokens) }),
        r.sub ? h('span', { class: 'pal-sub', html: hl(r.sub, tokens) }) : h('span', { class: 'spacer' }),
        r.current ? h('span', { class: 'rv-tag' }, 'current') : null,
        r.gone ? h('span', { class: 'rv-tag gone' }, r.gone) : null,
        r.badge?.text ? h('span', { class: r.badge.cls || 'rv-badge' }, r.badge.text) : null,
        h('span', { class: 'rv-ago' }, ago(r.it.at)),
        h('span', { class: 'rv-x', title: 'Forget', html: icon('x'), onmousedown: (e) => { e.preventDefault(); e.stopPropagation(); forget(i); } }));
      row.addEventListener('mousemove', () => { if (mouseArmed && cur !== i) setCur(i, false); });
      row.addEventListener('mousedown', (e) => { if (e.button === 0 && !e.target.closest('.rv-x')) { e.preventDefault(); run(i); } });
      list.append(row);
    });
    if (!rows.length) list.append(h('div', { class: 'pal-empty' }, load().length ? 'Nothing matches' : 'Nothing viewed yet in this project — requests, issues, Repeater tabs and Sitemap folders you open show up here.'));
    count.textContent = rows.length ? `${rows.length} item${rows.length === 1 ? '' : 's'}` : '';
    clearBtn.disabled = !load().length;
    // like an IDE: the item you are on is first, so Ctrl+E, Enter goes back to the one before
    if (first) {
      first = false;
      setCur(rows.length > 1 && rows[0].current ? 1 : 0, true);
    } else setCur(Math.min(cur, Math.max(0, rows.length - 1)), true);
  };

  const setCur = (i, scroll) => {
    if (!rows.length) return;
    cur = (i + rows.length) % rows.length;
    list.querySelectorAll('.pal-row.on').forEach((r) => r.classList.remove('on'));
    const row = list.querySelector(`.pal-row[data-i="${cur}"]`);
    if (row) {
      row.classList.add('on');
      if (scroll) row.scrollIntoView({ block: 'nearest' });
    }
  };

  const forget = (i) => {
    const r = rows[i];
    if (!r) return;
    forgetRecent(r.it.key);
    render();
  };

  const run = async (i) => {
    const r = rows[i];
    if (!r) return;
    if (r.gone && !r.reopen) {
      toast(`That ${r.it.k === 'req' ? 'request' : r.it.k === 'issue' ? 'issue' : 'item'} is no longer available (${r.gone}) — Shift+Del forgets it`, 'info', 3000);
      return;
    }
    const def = kinds.get(r.it.k);
    close(false);
    try {
      cfg.show(def.view);
      await def.open(r.it);
    } catch (e) {
      toast(String(e?.message || e), 'error', 6000);
    }
  };

  input.addEventListener('input', () => { cur = 0; render(); });
  input.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowDown') { e.preventDefault(); setCur(cur + 1, true); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); setCur(cur - 1, true); }
    else if (e.key === 'PageDown') { e.preventDefault(); setCur(Math.min(rows.length - 1, cur + 8), true); }
    else if (e.key === 'PageUp') { e.preventDefault(); setCur(Math.max(0, cur - 8), true); }
    else if (e.key === 'Home' && !input.value) { e.preventDefault(); setCur(0, true); }
    else if (e.key === 'End' && !input.value) { e.preventDefault(); setCur(rows.length - 1, true); }
    else if (e.key === 'Enter') { e.preventDefault(); run(cur); }
    else if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); close(true); }
    else if (e.key === 'Delete' && e.shiftKey) { e.preventDefault(); forget(cur); }
    else if (e.key === 'Tab') {
      e.preventDefault();
      const at = Math.max(0, shownKinds.indexOf(kindFilter));
      kindFilter = shownKinds[(at + (e.shiftKey ? -1 : 1) + shownKinds.length) % shownKinds.length] || '';
      cur = 0;
      render();
    }
  });
  list.addEventListener('mousemove', () => { mouseArmed = true; }, { once: true });

  ui = { overlay, prevFocus, render, step: (d) => setCur(cur + d, true) };
  render();
  input.focus();
  // issues live in the backend: their names, severities and whether they still exist come a moment later
  if (load().some((it) => it.k === 'issue')) {
    invoke('issues_list').then((l) => {
      ctx.issues = new Map((l || []).map((i) => [i.id, i]));
      if (ui && ui.render === render) render();
    }).catch(() => {});
  }
}

/** `text` as HTML with the search words marked. */
export function hl(text, tokens) {
  if (!tokens.length) return esc(text);
  const low = text.toLowerCase();
  const marks = [];
  for (const t of tokens) {
    const i = low.indexOf(t);
    if (i >= 0) marks.push([i, i + t.length]);
  }
  marks.sort((a, b) => a[0] - b[0]);
  let out = '';
  let at = 0;
  for (const [a, b] of marks) {
    if (a < at) continue;
    out += esc(text.slice(at, a)) + '<mark>' + esc(text.slice(a, b)) + '</mark>';
    at = b;
  }
  return out + esc(text.slice(at));
}

function close(restoreFocus) {
  if (!ui) return;
  const { overlay, prevFocus } = ui;
  ui = null;
  overlay.classList.add('closing');
  setTimeout(() => overlay.remove(), 120);
  if (restoreFocus && prevFocus && prevFocus.isConnected) try { prevFocus.focus(); } catch { /* ignore */ }
}

/** Small helpers the pages use to build items with a consistent look. */
export const reqBadge = (status) => (status == null ? null : { text: String(status), cls: 'rv-badge mono ' + statusClass(status) });
export const sevBadge = (sev) => (sev ? { text: sev, cls: `sev sev-${sev}` } : null);
