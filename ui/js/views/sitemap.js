// Host → path tree built from history, with the matching requests on the right.
import { h, split, throttle, store, save, hostLabel, toggleSwitch, toast } from '../util.js';
import * as es from '../emptystate.js';
import { icon } from '../icons.js';
import { VTable } from '../vtable.js';
import { state, on } from '../store.js';
import { inScope } from '../scopematch.js';
import { historyColumns, rowClass, entryPanes, recentReq } from './history.js';
import { noteView, registerKind, registerSource } from '../recent.js';
import { entryShortcuts } from '../actions.js';
import { rowsMenu, entriesItems } from '../menus.js';

let treeEl, table, visible = false, dirty = true, refresh;
let roots = new Map();
const expanded = new Set(store('sm.expanded', []));
let selectedKey = null;
let scopeOnly = store('sm.scope', false);

const origin = (r) => `${r.tls ? 'https' : 'http'}://${hostLabel(r)}`;

function build() {
  roots = new Map();
  for (const r of state.rows) {
    if (scopeOnly && !inScope(state.settings.scope, r.host)) continue;
    const o = origin(r);
    let node = roots.get(o);
    if (!node) {
      node = { key: o, label: o, origin: o, prefix: '', children: new Map(), count: 0 };
      roots.set(o, node);
    }
    node.count++;
    const segs = r.path.split('/').filter(Boolean);
    let prefix = '';
    for (const s of segs) {
      prefix += '/' + s;
      let child = node.children.get(s);
      if (!child) {
        child = { key: o + prefix, label: s, origin: o, prefix, children: new Map(), count: 0 };
        node.children.set(s, child);
      }
      child.count++;
      node = child;
    }
  }
}

function renderTree() {
  const frag = document.createDocumentFragment();
  const walk = (node, depth) => {
    const hasKids = node.children.size > 0;
    const open = expanded.has(node.key);
    const row = h(
      'div',
      { class: 'tree-row' + (depth === 0 ? ' tree-host' : '') + (node.key === selectedKey ? ' sel' : ''), style: { paddingLeft: 6 + depth * 14 + 'px' } },
      h('span', { class: 'tree-caret' + (open ? ' open' : ''), html: hasKids ? icon('chevron') : '' }),
      h('span', { class: 'tree-label', title: node.key }, node.label),
      h('span', { class: 'tree-count' }, node.count),
    );
    row.addEventListener('click', (e) => {
      if (hasKids && (e.target.closest('.tree-caret') || node.key === selectedKey)) {
        open ? expanded.delete(node.key) : expanded.add(node.key);
        save('sm.expanded', [...expanded].slice(-500));
      }
      selectedKey = node.key;
      renderTree();
      renderTable();
      noteView('sitemap', recentEp(node));
    });
    frag.append(row);
    if (open) [...node.children.values()].sort((a, b) => a.label.localeCompare(b.label)).forEach((c) => walk(c, depth + 1));
  };
  [...roots.values()].sort((a, b) => a.label.localeCompare(b.label)).forEach((n) => walk(n, 0));
  treeEl.textContent = '';
  if (!roots.size) treeEl.append(es.note(state.rows.length ? es.done('No host in scope', 'Turn off “In scope” to see every host.') : es.idle('No hosts yet', 'Browse the target through Belchy.', 'sitemap'), 'sm'));
  treeEl.append(frag);
}

/** Ctrl+E recently viewed: a host or folder of the tree. */
function recentEp(node) {
  return { key: 'ep:' + node.key, k: 'ep', s: { label: node.prefix || node.origin, sub: node.prefix ? node.origin : 'host' , mono: true }, x: { key: node.key, origin: node.origin, prefix: node.prefix } };
}

/** Opens a tree node by key: expands its parents, selects it and scrolls it into view. */
function reveal(key) {
  build();
  dirty = false;
  const node = findNode(key);
  if (!node) {
    toast(scopeOnly ? 'That folder has no requests in scope — turn off “In scope” to see it' : 'That folder has no requests any more', 'info', 3000);
    return;
  }
  for (let p = key; p.length > node.origin.length; ) {
    p = p.slice(0, p.lastIndexOf('/'));
    expanded.add(p.length < node.origin.length ? node.origin : p);
  }
  save('sm.expanded', [...expanded].slice(-500));
  selectedKey = key;
  renderTree();
  renderTable();
  treeEl.querySelector('.tree-row.sel')?.scrollIntoView({ block: 'center' });
}

function findNode(key) {
  for (const root of roots.values()) {
    if (key === root.key) return root;
    if (!key.startsWith(root.key + '/')) continue;
    let node = root;
    for (const s of key.slice(root.key.length).split('/').filter(Boolean)) {
      node = node.children.get(s);
      if (!node) return null;
    }
    return node;
  }
  return null;
}

function renderTable() {
  const node = selectedKey && findNode(selectedKey);
  if (!node) return table.setData([]);
  table.setData(state.rows.filter((r) => origin(r) === node.origin && (!node.prefix || r.path === node.prefix || r.path.startsWith(node.prefix + '/'))));
}

export function init(root) {
  treeEl = h('div', { class: 'tree' });
  const treeCard = h(
    'div',
    { class: 'card' },
    h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Site map'), h('div', { class: 'spacer' }),
      toggleSwitch('In scope', scopeOnly, (v) => { scopeOnly = v; save('sm.scope', v); refresh(); })),
    treeEl,
  );
  const { reqPane, respPane, load } = entryPanes('sm');
  table = new VTable({
    columns: historyColumns().filter((c) => c.key !== 'host'),
    sort: { key: 'id', dir: -1 },
    storeKey: 'sitemap',
    empty: () => (roots.size ? 'Select a host or folder in the tree' : es.idle('No requests yet', 'Every host you browse becomes a folder on the left; its requests are listed here.', 'history')),
    onSelect: (r) => { load(r.id); noteView('sitemap', recentReq(r)); },
    onContext: (r, e) => rowsMenu(table.selectedIds(), e),
    rowClass,
    multi: true,
  });
  table.link(reqPane, respPane);
  const right = split([h('div', { class: 'card' }, table.el), split([reqPane.el, respPane.el], { dir: 'h', key: 'sm-msg' })], { dir: 'v', key: 'sm-v', initial: 0.42 });
  root.append(split([treeCard, right], { dir: 'h', key: 'sm-h', initial: 0.26 }));

  refresh = throttle(() => {
    if (!visible) {
      dirty = true;
      return;
    }
    dirty = false;
    build();
    renderTree();
    renderTable();
  }, 800);
  on('history', refresh);
  on('history-cleared', refresh);
  on('history-deleted', refresh);
  on('settings', () => scopeOnly && refresh());
  registerSource('sitemap', () => {
    const r = table.selected();
    if (r) return recentReq(r);
    const n = selectedKey && findNode(selectedKey);
    return n ? recentEp(n) : null;
  });
  registerKind('ep', {
    view: 'sitemap',
    resolve: (it) => {
      const { origin: o, prefix: p } = it.x;
      const any = state.rows.some((r) => origin(r) === o && (!p || r.path === p || r.path.startsWith(p + '/')));
      return any ? {} : { gone: 'no requests' };
    },
    open: (it) => reveal(it.x.key),
  });
}

export function show() {
  visible = true;
  if (dirty) refresh();
}

export function hide() {
  visible = false;
}

/** Ctrl+K palette: the selected history entry. */
export function paletteContext() {
  if (!table || table.selectedId == null) return null;
  const ids = table.selectedIds();
  return ids.length > 1 ? { label: `${ids.length.toLocaleString()} selected requests`, where: 'Sitemap', items: () => entriesItems(ids) } : { entryId: table.selectedId };
}

export function onKey(e) {
  entryShortcuts(e, table.selectedIds());
}
