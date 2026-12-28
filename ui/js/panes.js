// Pages side by side: one page, or two next to each other with a divider between them.
//
// Drag a page from the sidebar to the left or right half, Ctrl+click it, or press Ctrl+\ . One of
// the two has the focus (the one last clicked or typed in): the sidebar, shortcuts, Ctrl+K and the
// help pane follow it, and opening a page replaces it. Which pages are open and the position of the
// divider are remembered.
//
//   panes = { left, right: view | null, focus: 'left' | 'right', at: share of the left page }
import { h, store, save, contextMenu } from './util.js';
import { iconEl } from './icons.js';

const KEY = 'panes';
const MIN = 360; // px a page keeps when the divider is dragged

let cfg = null;
let left = null;
let right = null;
let focus = 'left';
let at = 0.5;
let recent = []; // pages by last use, newest first
let box, div, drop;
const bars = {};

const el = (name) => document.getElementById('view-' + name);
const pageAt = (side) => (side === 'right' ? right : left);
const sideOf = (name) => (name === left ? 'left' : name === right ? 'right' : null);
const other = (side) => (side === 'right' ? 'left' : 'right');
const title = (name) => cfg.titles[name][0];

export const isOpen = (name) => !!name && (name === left || name === right);
export const isSplit = () => !!right;
export const focused = () => pageAt(focus);

const persist = () => save(KEY, { left, right, focus, at });

/** Puts the classes, bars and divider where the state says. */
function place() {
  box.classList.toggle('split-pages', !!right);
  box.style.setProperty('--at', `${(at * 100).toFixed(2)}%`);
  for (const v of box.querySelectorAll(':scope > .view')) {
    const side = sideOf(v.id.slice(5));
    v.classList.toggle('active', !!side);
    v.classList.toggle('pane-r', side === 'right');
    v.classList.toggle('pane-l', side === 'left' && !!right);
  }
  for (const side of ['left', 'right']) {
    const b = bars[side];
    b.el.classList.toggle('on', side === focus);
    if (!right) continue;
    const name = pageAt(side);
    if (b.name === name) continue;
    b.name = name;
    b.ic.replaceChildren(iconEl(cfg.iconOf(name)));
    b.t.textContent = title(name);
    b.t.title = cfg.titles[name][1];
  }
  document.querySelectorAll('.nav-item[data-view]').forEach((b) => {
    b.classList.toggle('active', b.dataset.view === focused());
    b.classList.toggle('beside', !!right && b.dataset.view === pageAt(other(focus)));
  });
  document.getElementById('split-btn').classList.toggle('on', !!right);
  persist();
}

function settle(leave = [], enter = []) {
  for (const v of leave) if (!isOpen(v)) cfg.leave(v);
  const f = focused();
  recent = [f, ...recent.filter((v) => v !== f)].slice(0, 12);
  place();
  for (const v of enter) cfg.enter(v);
  cfg.focus(f);
}

function setFocus(side) {
  if (!right || focus === side) return;
  focus = side;
  settle();
}

/** Opens a page where the focus is; one that is open already gets the focus. */
export function openPage(name) {
  const side = sideOf(name);
  if (side) return setFocus(side);
  const was = focused();
  if (focus === 'right') right = name;
  else left = name;
  settle(was ? [was] : [], [name]);
}

/** What to put next to the only open page: the page used before it, or the usual companion. */
function partner() {
  return recent.find((v) => v !== left) || (left === 'history' ? 'repeater' : 'history');
}

/** Opens a page on one side, keeping the other one. */
export function openBeside(name = partner(), side = 'right') {
  if (!right) {
    const mate = name === left ? partner() : left;
    const fresh = name === left ? mate : name;
    left = side === 'right' ? mate : name;
    right = side === 'right' ? name : mate;
    focus = side;
    return settle([], [fresh]);
  }
  const now = sideOf(name);
  if (now === side) return setFocus(side);
  if (now) return swap(side);
  const was = pageAt(side);
  if (side === 'right') right = name;
  else left = name;
  focus = side;
  settle([was], [name]);
}

function swap(to = other(focus)) {
  [left, right] = [right, left];
  focus = to;
  settle();
}

/** Back to one page; the page on `side` goes. */
export function closePane(side = other(focus)) {
  if (!right) return;
  const gone = pageAt(side);
  left = pageAt(other(side));
  right = null;
  focus = 'left';
  settle([gone]);
}

const toggle = () => (right ? closePane() : openBeside());

// ---------------------------------------------------------------- menu and commands

function menu(e) {
  const r = e.currentTarget.getBoundingClientRect();
  if (right) {
    return contextMenu(r.left, r.bottom + 4, [
      { label: 'Swap the two pages', action: () => swap() },
      { label: 'Same width', action: () => { at = 0.5; place(); } },
      { label: 'Go to the other page', hint: 'F6', action: () => setFocus(other(focus)) },
      { sep: true },
      { label: `Close ${title(left)}`, hint: focus === 'right' ? 'Ctrl+\\' : '', action: () => closePane('left') },
      { label: `Close ${title(right)}`, hint: focus === 'left' ? 'Ctrl+\\' : '', action: () => closePane('right') },
    ]);
  }
  const usual = ['history', 'repeater', 'intercept', 'sitemap', 'intruder', 'checks', 'decoder', 'comparer', 'organizer', 'guide'];
  const first = partner();
  const list = [first, ...recent, ...usual].filter((v, i, a) => v !== left && a.indexOf(v) === i).slice(0, 9);
  contextMenu(r.left, r.bottom + 4, [
    { header: `Next to ${title(left)}` },
    ...list.map((v) => ({ label: title(v), hint: v === first ? 'Ctrl+\\' : '', action: () => openBeside(v) })),
    { sep: true },
    { header: 'Any page: drag it from the sidebar, or Ctrl+click' },
  ]);
}

/** Ctrl+K commands. */
export function paneActions() {
  if (!right) {
    const p = partner();
    const pairs = [['history', 'repeater'], ['repeater', 'decoder'], ['checks', 'repeater']];
    return [
      { id: 'pane:beside', label: `Side by side: ${title(left)} and ${title(p)}`, hint: 'Ctrl+\\', ic: 'panes', keywords: 'split two pages next to beside view', action: () => openBeside(p) },
      ...pairs.filter(([a, b]) => !(a === left && b === p)).map(([a, b]) => ({ id: `pane:${a}-${b}`, label: `Side by side: ${title(a)} and ${title(b)}`, ic: 'panes', keywords: 'split two pages next to beside view', action: () => { openPage(a); openBeside(b); } })),
    ];
  }
  return [
    { id: 'pane:close', label: `Close ${title(pageAt(other(focus)))} (one page)`, hint: 'Ctrl+\\', ic: 'panes', keywords: 'side by side split single unsplit', action: () => closePane() },
    { id: 'pane:swap', label: 'Swap the two pages', ic: 'swap', keywords: 'side by side split left right', action: () => swap() },
    { id: 'pane:other', label: `Go to ${title(pageAt(other(focus)))}`, hint: 'F6', ic: 'panes', keywords: 'side by side other page focus', action: () => setFocus(other(focus)) },
  ];
}

// ---------------------------------------------------------------- divider and drop zones

function divider() {
  const clamp = (x) => { const m = Math.min(0.5, MIN / (box.clientWidth || 1)); return Math.min(1 - m, Math.max(m, x)); };
  div.addEventListener('pointerdown', (e) => {
    e.preventDefault();
    div.setPointerCapture(e.pointerId);
    document.body.classList.add('resizing-h');
    const r = box.getBoundingClientRect();
    let raf = 0;
    const move = (ev) => {
      at = clamp((ev.clientX - r.left) / r.width);
      raf ||= requestAnimationFrame(() => { raf = 0; box.style.setProperty('--at', `${(at * 100).toFixed(2)}%`); });
    };
    const up = () => {
      div.removeEventListener('pointermove', move);
      document.body.classList.remove('resizing-h');
      place();
    };
    div.addEventListener('pointermove', move);
    div.addEventListener('pointerup', up, { once: true });
    div.addEventListener('pointercancel', up, { once: true });
  });
  div.addEventListener('dblclick', () => { at = 0.5; place(); });
  div.addEventListener('keydown', (e) => {
    const d = { ArrowLeft: -0.02, ArrowRight: 0.02 }[e.key];
    if (!d) return;
    e.preventDefault();
    e.stopPropagation();
    at = clamp(at + d);
    place();
  });
}

/** While a sidebar page is dragged, the page area shows where it would open. */
function dropZones() {
  let page = null;
  const half = (side) => h('div', { class: 'pane-drop-half', 'data-side': side }, h('span', {}));
  drop = h('div', { class: 'pane-drop', hidden: true }, half('left'), half('right'));
  box.append(drop);
  const sideAt = (e) => { const r = box.getBoundingClientRect(); return e.clientX < r.left + r.width / 2 ? 'left' : 'right'; };
  const end = () => { page = null; drop.hidden = true; drop.removeAttribute('data-over'); };
  document.addEventListener('dragstart', (e) => {
    const b = e.target.closest?.('.nav-item[data-view]');
    if (!b) return;
    page = b.dataset.view;
    for (const x of drop.children) x.firstChild.textContent = `${title(page)} here`;
    // Chromium drops the drag when the page changes under it in the same task
    setTimeout(() => { if (page) drop.hidden = false; }, 0);
  });
  document.addEventListener('dragend', end);
  drop.addEventListener('dragover', (e) => {
    if (!page) return;
    e.preventDefault();
    e.dataTransfer.dropEffect = 'move';
    drop.dataset.over = sideAt(e);
  });
  drop.addEventListener('dragleave', (e) => { if (!drop.contains(e.relatedTarget)) drop.removeAttribute('data-over'); });
  drop.addEventListener('drop', (e) => {
    if (!page) return;
    e.preventDefault();
    const [name, side] = [page, sideAt(e)];
    end();
    openBeside(name, side);
  });
}

function bar(side) {
  const b = { name: null, ic: h('span', { class: 'pane-ic' }), t: h('span', { class: 'pane-bar-t' }) };
  b.el = h('div', { class: `pane-bar pane-bar-${side}`, onpointerdown: () => setFocus(side) }, b.ic, b.t, h('div', { class: 'spacer' }),
    side === 'left' ? h('button', { class: 'pane-btn', title: 'Swap the two pages', 'aria-label': 'Swap the two pages', onclick: () => swap() }, iconEl('swap')) : null,
    h('button', { class: 'pane-btn', title: 'Close this page', 'aria-label': 'Close this page', onpointerdown: (e) => e.stopPropagation(), onclick: () => closePane(side) }, iconEl('x')));
  bars[side] = b;
  return b.el;
}

/**
 * cfg: { titles, iconOf(view), enter(view), leave(view), focus(view) }. Call once every page is built;
 * opens what was open last time (`first` when that is unknown).
 */
export function initPanes(c, first) {
  cfg = c;
  box = document.getElementById('views');
  div = h('div', { class: 'pane-div', role: 'separator', 'aria-orientation': 'vertical', 'aria-label': 'Divider between the two pages', tabindex: '0', title: 'Drag to resize · double-click for the same width' });
  box.append(bar('left'), bar('right'), div);
  divider();
  dropZones();
  // clicking, typing or tabbing into a page gives it the focus; a page that focuses its own search
  // field a moment after opening doesn't take it away from the other one
  let tabbed = 0;
  addEventListener('keydown', (e) => { if (e.key === 'Tab') tabbed = Date.now(); }, true);
  for (const ev of ['pointerdown', 'keydown', 'focusin']) {
    box.addEventListener(ev, (e) => {
      if (ev === 'focusin' && Date.now() - tabbed > 200) return;
      const v = right && e.target.closest?.('.view.active');
      if (v) setFocus(sideOf(v.id.slice(5)));
    }, true);
  }
  document.querySelectorAll('.nav-item[data-view]').forEach((b) => {
    b.draggable = true;
    b.addEventListener('click', (e) => (e.ctrlKey || e.metaKey ? openBeside(b.dataset.view) : openPage(b.dataset.view)));
    b.addEventListener('mousedown', (e) => { if (e.button === 1) e.preventDefault(); }); // no autoscroll
    b.addEventListener('auxclick', (e) => { if (e.button === 1) { e.preventDefault(); openBeside(b.dataset.view); } });
  });
  document.getElementById('split-btn').addEventListener('click', menu);
  addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey && (e.key === '\\' || e.code === 'Backslash')) {
      e.preventDefault();
      toggle();
    } else if (e.key === 'F6' && !e.ctrlKey && !e.altKey) {
      e.preventDefault();
      if (!right) return;
      setFocus(other(focus));
      const v = el(focused());
      if (!v.contains(document.activeElement)) { v.tabIndex = -1; v.focus({ preventScroll: true }); }
    }
  });

  const was = store(KEY, null) || {};
  if (was.at > 0 && was.at < 1) at = was.at;
  const ok = (v) => (c.titles[v] && el(v) ? v : null);
  openPage(ok(was.left) || ok(first) || 'history');
  if (ok(was.right) && was.right !== left) {
    openBeside(was.right);
    setFocus(was.focus === 'left' ? 'left' : 'right');
  }
}
