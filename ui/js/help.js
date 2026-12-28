// Built-in help: the side pane for the current page (F1 / the ? next to the page title) and the
// article renderer shared with the Help page.
import { h } from './util.js';
import { icon } from './icons.js';
import { emit } from './store.js';
import { PAGES, TOPICS, GLOBAL_KEYS } from './helpdata.js';

let titles = {};
let pane = null;
let current = null;

/** app.js hands over the page titles (name → [title, subtitle]). */
export function setTitles(t) {
  titles = t;
}

export function titleOf(view) {
  return titles[view]?.[0] || (view === 'help' ? 'Help' : view);
}

export const pageIds = () => Object.keys(PAGES);

/** The help article for a page or a topic id. */
export function article(id, { onNavigate, compact = false } = {}) {
  const page = PAGES[id];
  const topic = !page && TOPICS.find((t) => t.id === id);
  if (!page && !topic) return h('div', { class: 'hp-empty' }, 'No help for this yet.');
  const go = (v) => (onNavigate ? onNavigate(v) : emit('navigate', v));
  const title = page ? titleOf(id) : topic.title;
  const out = h('div', { class: 'hp-article' + (compact ? ' compact' : '') });
  out.append(h('div', { class: 'hp-a-head' },
    h('div', { class: 'hp-a-title' }, title),
    h('span', { class: 'hp-a-group' }, (page || topic).group),
    page?.edition ? h('span', { class: 'hp-a-ed', title: `Part of Belchy ${page.edition}` }, page.edition) : null));
  out.append(h('p', { class: 'hp-summary' }, (page || topic).summary));
  // sections sit side by side when there is room (Help page), one below the other in the side pane
  const secs = h('div', { class: 'hp-secs' });
  const add = (...parts) => secs.append(h('section', { class: 'hp-sec' }, ...parts));
  if (page) {
    if (page.steps?.length) add(h('div', { class: 'hp-h' }, 'Typical workflow'), h('ol', { class: 'hp-steps' }, page.steps.map((s) => h('li', {}, s))));
    if (page.tips?.length) add(h('div', { class: 'hp-h' }, 'Tips'), h('ul', { class: 'hp-tips' }, page.tips.map((s) => h('li', {}, s))));
    if (page.keys?.length) add(h('div', { class: 'hp-h' }, 'Keyboard shortcuts'), keyTable(page.keys));
  } else {
    for (const sec of topic.sections) {
      add(sec.h ? h('div', { class: 'hp-h' }, sec.h) : null,
        sec.p ? h('p', { class: 'hp-p' }, sec.p) : null,
        sec.steps ? h('ol', { class: 'hp-steps' }, sec.steps.map((s) => h('li', {}, s))) : null);
    }
  }
  if (topic?.action) out.append(h('div', { class: 'row' }, h('button', { class: 'btn primary sm', onclick: () => { closeHelpPane(); emit(topic.action.event); } }, topic.action.label)));
  if (secs.childElementCount) out.append(secs);
  const related = (page || topic).related || [];
  if (related.length) {
    out.append(h('div', { class: 'hp-h' }, 'Related'), h('div', { class: 'hp-related' }, related.filter((r) => PAGES[r]).map((r) => h('button', { class: 'chip-toggle sm', onclick: () => go(r) }, titleOf(r)))));
  }
  return out;
}

export function keyTable(keys) {
  return h('div', { class: 'hp-keys' }, keys.flatMap(([k, d]) => [h('kbd', {}, k), h('span', {}, d)]));
}

/** Help for a page, in the side pane (toggles when already showing that page). */
export function toggleHelpPane(view) {
  if (pane && current === view) return closeHelpPane();
  openHelpPane(view);
}

export function openHelpPane(view) {
  current = view;
  if (!pane) {
    pane = h('aside', { class: 'hp-pane', role: 'complementary', 'aria-label': 'Help' });
    document.body.append(pane);
    addEventListener('keydown', (e) => { if (e.key === 'Escape' && pane && !pane.hidden && !document.querySelector('.modal, .ctx, .pc-overlay')) closeHelpPane(); });
  }
  pane.hidden = false;
  pane.replaceChildren(
    h('div', { class: 'hp-pane-head' },
      h('span', { class: 'hp-pane-ic', html: icon('help') }),
      h('span', { class: 'hp-pane-t' }, 'Help'),
      h('div', { class: 'spacer' }),
      h('button', { class: 'btn ghost sm', title: 'All help topics (Shift+F1)', onclick: () => { closeHelpPane(); emit('navigate', 'help'); } }, 'All help'),
      h('button', { class: 'btn ghost sm icon', title: 'Close (Esc)', html: icon('x'), onclick: closeHelpPane })),
    h('div', { class: 'hp-pane-body' },
      article(view, { compact: true, onNavigate: (v) => { emit('navigate', v); openHelpPane(v); } }),
      h('div', { class: 'hp-h' }, 'Everywhere'),
      keyTable(GLOBAL_KEYS)));
  document.getElementById('help-btn')?.classList.add('on');
}

export function closeHelpPane() {
  if (pane) pane.hidden = true;
  current = null;
  document.getElementById('help-btn')?.classList.remove('on');
}

export function helpPaneOpen() {
  return !!pane && !pane.hidden;
}

// ---- search (Help page) ------------------------------------------------------------------------

function textOf(id) {
  const p = PAGES[id];
  if (p) return [titleOf(id), p.summary, ...(p.steps || []), ...(p.tips || []), ...(p.keys || []).flat()].join('\n');
  const t = TOPICS.find((x) => x.id === id);
  return [t.title, t.summary, ...t.sections.flatMap((s) => [s.h || '', s.p || '', ...(s.steps || [])])].join('\n');
}

/** Ranked matches for a query: [{ id, title, snippet, score }]. */
export function searchHelp(q) {
  const words = q.toLowerCase().split(/\s+/).filter(Boolean);
  if (!words.length) return [];
  const ids = [...TOPICS.map((t) => t.id), ...Object.keys(PAGES)];
  const out = [];
  for (const id of ids) {
    const title = (PAGES[id] ? titleOf(id) : TOPICS.find((t) => t.id === id).title).toLowerCase();
    const text = textOf(id);
    const low = text.toLowerCase();
    let score = 0;
    let ok = true;
    for (const w of words) {
      const n = low.split(w).length - 1;
      if (!n) { ok = false; break; }
      score += n + (title.includes(w) ? 8 : 0);
    }
    if (!ok) continue;
    // snippet: the first line containing the first word (not the title)
    const line = text.split('\n').slice(1).find((l) => l.toLowerCase().includes(words[0])) || text.split('\n')[1] || '';
    out.push({ id, title: PAGES[id] ? titleOf(id) : TOPICS.find((t) => t.id === id).title, snippet: line, score });
  }
  return out.sort((a, b) => b.score - a.score);
}
