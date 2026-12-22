// Help page: every page's help and the cross-cutting topics, grouped and searchable.
import { h, debounce, esc } from '../util.js';
import { icon } from '../icons.js';
import { emit } from '../store.js';
import { GROUPS, PAGES, TOPICS, GLOBAL_KEYS } from '../helpdata.js';
import { article, searchHelp, titleOf, keyTable } from '../help.js';

let listEl, bodyEl, searchIn;
let selected = 'getting-started';

function entries() {
  const byGroup = new Map(GROUPS.map((g) => [g, []]));
  for (const t of TOPICS) byGroup.get(t.group)?.push({ id: t.id, title: t.title, topic: true });
  for (const [id, p] of Object.entries(PAGES)) if (id !== 'help') byGroup.get(p.group)?.push({ id, title: titleOf(id) });
  return byGroup;
}

function hl(text, words) {
  let out = esc(text);
  for (const w of words) out = out.replace(new RegExp(`(${w.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')})`, 'gi'), '<mark>$1</mark>');
  return out;
}

function renderList() {
  const q = searchIn.value.trim();
  listEl.textContent = '';
  if (q) {
    const res = searchHelp(q);
    const words = q.toLowerCase().split(/\s+/).filter(Boolean);
    listEl.append(h('div', { class: 'hl-group' }, res.length ? `${res.length} result${res.length === 1 ? '' : 's'}` : 'Nothing found'));
    for (const r of res) {
      const b = h('button', { class: 'hl-item hl-result' + (r.id === selected ? ' on' : '') },
        h('span', { class: 'hl-t', html: hl(r.title, words) }),
        h('span', { class: 'hl-snip', html: hl(r.snippet, words) }));
      b.addEventListener('click', () => select(r.id));
      listEl.append(b);
    }
    return;
  }
  for (const [group, items] of entries()) {
    if (!items.length) continue;
    listEl.append(h('div', { class: 'hl-group' }, group));
    for (const it of items) {
      const b = h('button', { class: 'hl-item' + (it.id === selected ? ' on' : '') }, it.title);
      b.addEventListener('click', () => select(it.id));
      listEl.append(b);
    }
  }
  listEl.append(h('div', { class: 'hl-group' }, 'Reference'), (() => { const b = h('button', { class: 'hl-item' + (selected === '__keys' ? ' on' : '') }, 'Keyboard shortcuts'); b.addEventListener('click', () => select('__keys')); return b; })());
}

function select(id) {
  selected = id;
  renderList();
  bodyEl.textContent = '';
  if (id === '__keys') {
    bodyEl.append(h('div', { class: 'hp-article' }, h('div', { class: 'hp-a-head' }, h('div', { class: 'hp-a-title' }, 'Keyboard shortcuts')),
      h('div', { class: 'hp-secs' }, [['Everywhere', GLOBAL_KEYS], ...Object.entries(PAGES).filter(([, p]) => p.keys?.length).map(([pid, p]) => [titleOf(pid), p.keys])]
        .map(([t, keys]) => h('section', { class: 'hp-sec' }, h('div', { class: 'hp-h' }, t), keyTable(keys))))));
    return;
  }
  bodyEl.append(article(id));
  if (PAGES[id] && id !== 'help') {
    bodyEl.append(h('div', { class: 'row hp-open' }, h('button', { class: 'btn primary sm', onclick: () => emit('navigate', id) }, `Open ${titleOf(id)}`)));
  }
  bodyEl.scrollTop = 0;
}

export function init(root) {
  searchIn = h('input', { class: 'input', placeholder: 'Search help — a tool, a technique, a setting…', spellcheck: 'false' });
  searchIn.addEventListener('input', debounce(() => {
    renderList();
    const first = listEl.querySelector('.hl-result');
    if (first) first.click();
  }, 120));
  listEl = h('div', { class: 'hl-list' });
  bodyEl = h('div', { class: 'hl-body' });
  root.append(h('div', { class: 'hl-page' },
    h('div', { class: 'card hl-side' }, h('div', { class: 'hl-search' }, h('span', { class: 'hl-search-ic', html: icon('search') }), searchIn), listEl),
    h('div', { class: 'card hl-main' }, bodyEl)));
  select(selected);
}

export function show(arg) {
  if (typeof arg === 'string' && (PAGES[arg] || TOPICS.some((t) => t.id === arg))) select(arg);
  setTimeout(() => searchIn?.focus(), 50);
}

export function openTopic(id) {
  select(id);
}
