// The tool sidebar: which pages it shows, in what order, and sets of them ("Web app", "API test").
//
// The buttons in index.html stay the only ones (badges, locks and flashes are attached to them);
// this module just arranges them. Pages a set hides wait in #nav-hidden and in the "More" menu.
//
//   side = { set, stars: [view], large, sets: { id: { name?, groups: { g: [view] }, hidden: [view] } } }
//
// `sets` holds only what differs from the built-in sets below: an edited built-in, or a set of the
// user's own (those have a name). Scope, Help, Guide and Settings are always there.
import { h, store, save, contextMenu, modal, formDialog, toast, confirmDialog } from './util.js';
import { iconEl } from './icons.js';

const KEY = 'side';
const GROUPS = [['top', ''], ['capture', 'Capture'], ['attack', 'Attack'], ['scan', 'Scan'], ['tools', 'Tools']];
const BUILTIN = [
  { id: 'all', name: 'Everything' },
  { id: 'web', name: 'Web app', pages: 'dashboard history sitemap untouched params tokenjar intercept repeater upload intruder fuzzer bypasser checks testcases authz idor cors headers cache cves checklist findings decoder jsrecon' },
  { id: 'api', name: 'API test', pages: 'dashboard history sitemap params intercept repeater soap intruder fuzzer macros jwt oauth checks authz authmatrix idor ratelimit nuclei findings decoder apispec' },
  { id: 'recon', name: 'Recon', pages: 'dashboard history sitemap untouched files graph params scanning checks headers cves nuclei jsrecon apispec wordlists organizer coverage findings' },
  { id: 'access', name: 'Access control', pages: 'dashboard history params tokenjar intercept repeater macros accounts jwt oauth testcases authz authmatrix idor coverage checklist decoder comparer organizer findings' },
].map((s) => ({ ...s, pages: s.pages && new Set(s.pages.split(' ')) }));

let side = { set: 'all', stars: [], large: false, sets: {} };
let defaults = {}; // group → views, as in index.html
let cfg = null;
let current = null; // the open page
const btns = new Map(); // view → its button
const els = {};

const title = (v) => cfg.titles[v]?.[0] || v;
/** The short name on the button. */
const short = (v) => btns.get(v)?.querySelector('span:not(.nav-lock):not(.badge)')?.textContent.trim() || title(v);
const persist = () => save(KEY, side);
const builtin = (id) => BUILTIN.find((s) => s.id === id);
const setName = (id) => side.sets[id]?.name || builtin(id)?.name || 'Everything';
const setIds = () => [...BUILTIN.map((s) => s.id), ...Object.keys(side.sets).filter((id) => !builtin(id))];
const isEdited = (id) => !!builtin(id) && !!side.sets[id];

/** A set's full layout: every page in a group, plus the hidden ones. */
function layout(id) {
  const base = builtin(id);
  const own = side.sets[id];
  const groups = {};
  const hidden = new Set();
  const known = new Set();
  for (const [g] of GROUPS) {
    groups[g] = (own ? own.groups?.[g] || [] : defaults[g]).filter((v) => btns.has(v) && !known.has(v) && known.add(v));
  }
  if (own) for (const v of own.hidden || []) if (known.has(v)) hidden.add(v);
  if (!own && base?.pages) for (const v of known) if (!base.pages.has(v)) hidden.add(v);
  // a page added by a newer version: after the page it follows by default; shown only in "Everything"
  for (const [g] of GROUPS) defaults[g].forEach((v, i) => {
    if (known.has(v)) return;
    const at = i ? groups[g].indexOf(defaults[g][i - 1]) : -1;
    groups[g].splice(at + 1, 0, v);
    known.add(v);
    if (id !== 'all') hidden.add(v);
  });
  return { groups, hidden };
}

/** Changes the current set's layout and stores it. */
function edit(fn, id = side.set) {
  const l = layout(id);
  fn(l);
  side.sets[id] = { ...(side.sets[id]?.name ? { name: side.sets[id].name } : {}), groups: l.groups, hidden: [...l.hidden] };
  persist();
  render();
}

// ---------------------------------------------------------------- operations

export function useSet(id) {
  if (!setIds().includes(id)) id = 'all';
  side.set = id;
  persist();
  render();
  els.nav.scrollTop = 0;
  reveal(current);
}

export const isStarred = (v) => side.stars.includes(v);
export const canStar = (v) => btns.has(v);
export function toggleStar(v) {
  if (!btns.has(v)) return;
  side.stars = isStarred(v) ? side.stars.filter((x) => x !== v) : [...side.stars, v];
  persist();
  render();
}

function setHidden(v, on) {
  edit((l) => { if (on) l.hidden.add(v); else l.hidden.delete(v); });
}

/** Puts `v` before `ref` (or at the end of the group). group 'star' = the Starred group. */
function place(v, group, ref) {
  if (v === ref) return;
  const insert = (list) => { const i = ref ? list.indexOf(ref) : -1; list.splice(i < 0 ? list.length : i, 0, v); };
  if (group === 'star') {
    side.stars = side.stars.filter((x) => x !== v);
    insert(side.stars);
    persist();
    return render();
  }
  side.stars = side.stars.filter((x) => x !== v);
  edit((l) => {
    for (const [g] of GROUPS) l.groups[g] = l.groups[g].filter((x) => x !== v);
    insert(l.groups[group]);
    l.hidden.delete(v);
  });
}

/** One step up or down among the pages that are shown; past the edge of a group it enters the next one. */
function step(v, dir) {
  if (isStarred(v)) {
    const i = side.stars.indexOf(v);
    const j = i + dir;
    if (j < 0 || j >= side.stars.length) return;
    [side.stars[i], side.stars[j]] = [side.stars[j], side.stars[i]];
    persist();
    return render();
  }
  const l = layout(side.set);
  const shown = (g) => l.groups[g].filter((x) => !l.hidden.has(x) && !isStarred(x));
  const gi = GROUPS.findIndex(([g]) => l.groups[g].includes(v));
  const g = GROUPS[gi][0];
  const list = shown(g);
  const i = list.indexOf(v);
  if (dir < 0) {
    if (i > 0) return place(v, g, list[i - 1]);
    if (gi > 0) return place(v, GROUPS[gi - 1][0], null);
  } else {
    if (i < list.length - 1) return place(v, g, list[i + 2] || null);
    if (gi < GROUPS.length - 1) return place(v, GROUPS[gi + 1][0], shown(GROUPS[gi + 1][0])[0] || null);
  }
}

function resetSet(id) {
  delete side.sets[id];
  persist();
  render();
}

async function newSet() {
  const name = await askName('New set', `Name (starts as a copy of “${setName(side.set)}”)`, '');
  if (!name) return;
  const l = layout(side.set);
  const id = 'u' + Date.now().toString(36);
  side.sets[id] = { name, groups: l.groups, hidden: [...l.hidden] };
  side.set = id;
  persist();
  render();
  customize();
}

function askName(heading, label, value) {
  return formDialog(heading, [{ key: 'name', label, value }], { ok: 'Save' })
    .then((r) => (r?.name || '').trim().slice(0, 40) || null);
}

// ---------------------------------------------------------------- the sidebar itself

function render() {
  const l = layout(side.set);
  const stars = side.stars.filter((v) => btns.has(v));
  document.getElementById('app').classList.toggle('side-large', !!side.large);
  els.setName.textContent = setName(side.set);
  const put = (box, views) => {
    // only touch the DOM where the order differs: a moved button loses hover and focus
    let at = box.firstElementChild?.classList.contains('rail-caption') ? box.children[1] : box.children[0];
    for (const v of views) {
      const b = btns.get(v);
      if (b === at) at = at.nextElementSibling;
      else box.insertBefore(b, at || null);
    }
    box.hidden = !views.length;
  };
  const rest = [];
  put(els.groups.star, stars);
  for (const [g] of GROUPS) {
    const show = [];
    for (const v of l.groups[g]) {
      if (stars.includes(v)) continue;
      if (l.hidden.has(v)) rest.push(v); else show.push(v);
    }
    put(els.groups[g], show);
  }
  // the open page always has its button, also when the set hides it
  const extra = rest.includes(current) ? [current] : [];
  put(els.groups.open, extra);
  for (const v of rest) if (!extra.includes(v)) els.hidden.append(btns.get(v));
  els.more.hidden = !rest.length;
  els.moreN.textContent = String(rest.length);
  fade();
}

/** Shades the edge where the list goes on. */
function fade() {
  const n = els.nav;
  n.classList.toggle('more-up', n.scrollTop > 2);
  n.classList.toggle('more-down', n.scrollHeight - n.clientHeight - n.scrollTop > 2);
}

function reveal(v) {
  const b = btns.get(v);
  if (!b || !els.nav.contains(b)) return;
  const r = b.getBoundingClientRect();
  const box = els.nav.getBoundingClientRect();
  if (r.top < box.top + 14) els.nav.scrollTop += r.top - box.top - 30;
  else if (r.bottom > box.bottom - 14) els.nav.scrollTop += r.bottom - box.bottom + 30;
}

/** Called on every page change. */
export function onPage(v) {
  const before = current;
  current = v;
  if (!els.nav) return;
  // a page the set hides comes and goes at the end of the list
  const inOpen = els.groups.open.contains(btns.get(before));
  if (inOpen || (btns.has(v) && els.hidden.contains(btns.get(v)))) render();
  requestAnimationFrame(() => reveal(v));
}

/** "Sent to …" for a page the set hides: the More button flashes instead. */
export function flashTarget(v) {
  const b = btns.get(v);
  return b && els.hidden.contains(b) ? els.more : document.querySelector(`.nav-item[data-view="${v}"]`);
}

function moreMenu() {
  const l = layout(side.set);
  const r = els.more.getBoundingClientRect();
  const items = [];
  for (const [g, cap] of GROUPS) {
    const list = l.groups[g].filter((v) => l.hidden.has(v) && !isStarred(v));
    if (list.length && cap) items.push({ header: cap });
    for (const v of list) items.push({ label: title(v), action: () => cfg.show(v) });
  }
  items.push({ sep: true }, { label: 'Customize sidebar…', action: customize });
  contextMenu(r.right + 4, r.top - 40, items);
}

function setMenu(x, y) {
  contextMenu(x, y, [
    { header: 'Sidebar' },
    ...setIds().map((id) => {
      const l = layout(id);
      const n = Object.values(l.groups).flat().length - l.hidden.size;
      return { label: setName(id), checked: id === side.set, hint: isEdited(id) ? `${n} · edited` : String(n), action: () => useSet(id) };
    }),
    { sep: true },
    { label: 'Customize sidebar…', action: customize },
    { label: 'New set…', action: newSet },
    isEdited(side.set) ? { label: `Reset “${setName(side.set)}”`, action: () => resetSet(side.set) } : null,
    { sep: true },
    { label: 'Large icons', checked: !!side.large, action: () => { side.large = !side.large; persist(); render(); reveal(current); } },
  ].filter(Boolean));
}

function itemMenu(v, x, y) {
  const star = isStarred(v);
  const l = layout(side.set);
  contextMenu(x, y, [
    { header: title(v) },
    { label: 'Open beside the current page', hint: 'Ctrl+click', disabled: v === current, action: () => cfg.beside(v) },
    { sep: true },
    { label: star ? 'Remove star' : 'Star — keep it on top in every set', action: () => toggleStar(v) },
    { label: 'Move up', action: () => step(v, -1) },
    { label: 'Move down', action: () => step(v, 1) },
    l.hidden.has(v) ? { label: `Show in “${setName(side.set)}”`, action: () => setHidden(v, false) } : star ? null : { label: `Hide from “${setName(side.set)}”`, action: () => { setHidden(v, true); toast(`${title(v)} is under “More” now`, 'info', 2600, { label: 'Undo', onClick: () => setHidden(v, false) }); } },
    { sep: true },
    { label: 'Customize sidebar…', action: customize },
  ].filter(Boolean));
}

/** Drag to reorder inside `box`, whose items carry data-view and sit in [data-g] groups. */
function dragSort(box, itemSel) {
  let drag = null;
  let mark = null;
  const clear = () => { mark?.classList.remove('drop-before', 'drop-after', 'drop-in'); mark = null; };
  const spot = (e) => {
    const g = e.target.closest?.('[data-g]');
    if (!g || g.dataset.g === 'open') return null;
    let it = e.target.closest(itemSel);
    if (!it) {
      // between two items or below the last one
      it = [...g.querySelectorAll(itemSel)].filter((x) => x.getBoundingClientRect().top < e.clientY).pop();
      if (!it) return { g: g.dataset.g, el: g.querySelector(itemSel) || g, pos: g.querySelector(itemSel) ? 'before' : 'in' };
      return { g: g.dataset.g, el: it, pos: 'after' };
    }
    const r = it.getBoundingClientRect();
    return { g: g.dataset.g, el: it, pos: e.clientY < r.top + r.height / 2 ? 'before' : 'after' };
  };
  box.addEventListener('dragstart', (e) => {
    const it = e.target.closest?.(itemSel);
    if (!it || !btns.has(it.dataset.view)) return;
    drag = it.dataset.view;
    it.classList.add('dragging');
    box.classList.add('sorting');
    e.dataTransfer.effectAllowed = 'move';
    e.dataTransfer.setData('text/plain', title(drag));
  });
  box.addEventListener('dragover', (e) => {
    if (!drag) return;
    const s = spot(e);
    clear();
    if (!s) return;
    e.preventDefault();
    mark = s.el;
    mark.classList.add('drop-' + s.pos);
  });
  box.addEventListener('drop', (e) => {
    const s = drag && spot(e);
    if (!s) return;
    e.preventDefault();
    const v = drag;
    let ref = s.pos === 'in' ? null : s.el.dataset.view;
    if (s.pos === 'after') {
      const list = [...s.el.closest('[data-g]').querySelectorAll(itemSel)].map((x) => x.dataset.view);
      ref = list[list.indexOf(ref) + 1] || null;
      if (ref === v) ref = list[list.indexOf(v) + 1] || null;
    }
    end();
    if (ref !== v) place(v, s.g, ref);
    box.dispatchEvent(new CustomEvent('sorted'));
  });
  const end = () => { drag = null; clear(); box.classList.remove('sorting'); box.querySelectorAll('.dragging').forEach((x) => x.classList.remove('dragging')); };
  box.addEventListener('dragend', end);
}

// ---------------------------------------------------------------- customize dialog

export function customize() {
  const cols = h('div', { class: 'sbx-cols' });
  const head = h('div', { class: 'sbx-head' });
  const draw = () => {
    const id = side.set;
    const l = layout(id);
    const own = !builtin(id);
    const sel = h('select', { class: 'select sm', 'aria-label': 'Set', onchange: (e) => { useSet(e.target.value); draw(); } }, setIds().map((x) => h('option', { value: x }, setName(x))));
    sel.value = id;
    const all = Object.values(l.groups).flat();
    const b = (label, fn, cls = '') => h('button', { class: `btn ghost sm ${cls}`, onclick: fn }, label);
    head.replaceChildren(h('span', { class: 'dim' }, 'Set'), sel,
      h('span', { class: 'faint' }, `${all.length - l.hidden.size} of ${all.length} pages`),
      h('div', { class: 'spacer' }),
      b('Show all', () => { edit((x) => x.hidden.clear()); draw(); }),
      b('Hide all', () => { edit((x) => all.forEach((v) => x.hidden.add(v))); draw(); }),
      ...(own ? [b('Rename…', async () => { const n = await askName('Rename the set', 'Name', setName(id)); if (n) { side.sets[id].name = n; persist(); render(); draw(); } }),
        b('Delete set', async () => { if (await confirmDialog(`Delete the set “${setName(id)}”?`, 'The pages themselves stay; only this arrangement goes.', { ok: 'Delete', danger: true })) { delete side.sets[id]; useSet('all'); draw(); } }, 'danger')]
        : isEdited(id) ? [b('Reset', () => { resetSet(id); draw(); })] : []),
      b('New set…', () => { close(); newSet(); }));
    const row = (v, inStar) => h('div', { class: 'sbx-item' + (!inStar && l.hidden.has(v) ? ' off' : ''), 'data-view': v, draggable: 'true' },
      h('span', { class: 'sbx-grip' }, iconEl('grip')),
      h('label', { class: 'sbx-lab', title: [title(v), cfg.titles[v]?.[1]].filter(Boolean).join(' — ') },
        h('input', { type: 'checkbox', checked: inStar || !l.hidden.has(v), disabled: inStar, title: inStar ? 'Starred pages are always shown' : 'Show in this set', onchange: (e) => { setHidden(v, !e.target.checked); draw(); } }),
        iconEl(btns.get(v).querySelector('[data-icon]')?.dataset.icon || 'list'), h('span', {}, short(v))),
      h('button', { class: 'sbx-star' + (inStar ? ' on' : ''), title: inStar ? 'Remove star' : 'Star: on top in every set', 'aria-pressed': String(inStar), onclick: () => { toggleStar(v); draw(); } }, iconEl('star')));
    const col = (g, cap, list, inStar) => h('div', { class: 'sbx-col', 'data-g': g }, h('div', { class: 'sbx-cap' }, cap), list.map((v) => row(v, inStar)), list.length ? null : h('div', { class: 'sbx-none' }, inStar ? 'Click ☆ or drag a page here' : 'Empty'));
    const stars = side.stars.filter((v) => btns.has(v));
    cols.replaceChildren(col('star', 'Starred', stars, true), ...GROUPS.map(([g, cap]) => col(g, cap || 'Top', l.groups[g].filter((v) => !stars.includes(v)), false)));
  };
  dragSort(cols, '.sbx-item');
  cols.addEventListener('sorted', draw);
  draw();
  const close = modal({
    title: 'Customize sidebar', width: 1040,
    body: h('div', { class: 'sbx-body' }, head, cols, h('div', { class: 'faint sbx-hint' }, 'Tick what the set shows, drag to reorder or move to another group. Hidden pages stay one click away under “More”, in Ctrl+K and wherever Belchy links to them. Scope, Help, Guide and Settings are always there.')),
    actions: [{ label: 'Done', cls: 'primary', action: (c) => c() }],
  });
}

/** Ctrl+K commands. */
export function sidebarActions() {
  const v = current;
  return [
    ...setIds().filter((id) => id !== side.set).map((id) => ({ id: 'side:' + id, label: `Sidebar: ${setName(id)}`, ic: 'list', keywords: 'switch set pages menu navigation layout', action: () => useSet(id) })),
    { id: 'side:custom', label: 'Customize sidebar…', ic: 'sliders', keywords: 'hide reorder star pages menu navigation set', action: customize },
    canStar(v) ? { id: 'side:star', label: isStarred(v) ? `Remove the star from ${title(v)}` : `Star this page (${title(v)})`, ic: 'star', keywords: 'favourite favorite pin page sidebar', action: () => toggleStar(v) } : null,
  ].filter(Boolean);
}

export function initSidebar(c) {
  cfg = c;
  const nav = document.getElementById('nav');
  // read the default groups from the page
  let g = 0;
  for (const [id] of GROUPS) defaults[id] = [];
  for (const el of [...nav.children]) {
    if (el.classList.contains('rail-caption')) { g++; el.remove(); continue; }
    const v = el.dataset.view;
    btns.set(v, el);
    defaults[GROUPS[g][0]].push(v);
    el.draggable = true;
  }
  const saved = store(KEY, null);
  if (saved && typeof saved === 'object') side = { ...side, ...saved, stars: Array.isArray(saved.stars) ? saved.stars : [], sets: saved.sets && typeof saved.sets === 'object' ? saved.sets : {} };
  if (!setIds().includes(side.set)) side.set = 'all';

  els.nav = nav;
  els.groups = {};
  for (const [id, cap] of [['star', 'Starred'], ...GROUPS, ['open', 'Open now']]) {
    els.groups[id] = h('div', { class: 'nav-group', 'data-g': id }, cap ? h('div', { class: 'rail-caption' }, cap) : null);
    nav.append(els.groups[id]);
  }
  els.hidden = h('div', { id: 'nav-hidden', hidden: true });
  nav.after(els.hidden);

  // the logo becomes the set switcher
  const logo = document.querySelector('.rail-logo');
  els.setName = h('span', { class: 'side-set-n' });
  const sw = h('button', { class: 'side-set', id: 'side-set', title: 'Choose which pages the sidebar shows' }, els.setName, iconEl('chevronDown'));
  sw.addEventListener('click', () => { const r = sw.getBoundingClientRect(); setMenu(r.left, r.bottom + 4); });
  logo.after(sw);

  els.moreN = h('span', { class: 'side-more-n' });
  els.more = h('button', { class: 'side-more', id: 'side-more', title: 'Pages this set doesn’t show' }, iconEl('more'), h('span', {}, 'More'), els.moreN);
  els.more.addEventListener('click', moreMenu);
  document.querySelector('.nav-bottom').before(els.more);

  nav.addEventListener('contextmenu', (e) => {
    e.preventDefault();
    const b = e.target.closest('.nav-item');
    if (b) itemMenu(b.dataset.view, e.clientX, e.clientY);
    else setMenu(e.clientX, e.clientY);
  });
  nav.addEventListener('scroll', fade, { passive: true });
  new ResizeObserver(fade).observe(nav);
  dragSort(nav, '.nav-item');
  render();
}
