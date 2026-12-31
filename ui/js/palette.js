// Ctrl+K command palette: jump to any page, request, issue, guide entry or help topic, and run any
// action — including everything in the right-click menu of the request you are looking at
// (History / Sitemap selection, the Repeater tab, the held Intercept message).
//
// Typing filters everything at once and ranks by how well each word matches. Prefixes narrow it:
//   >  actions only      #123 / req …  requests      issue … / !  issues      ? …  guide & help
// Anything that reads like an intent ("replay /api/orders/{id} as bob for ids 1–50") can go to the AI
// instead: Ctrl+Enter (or the "Plan with AI" row, or an `ai …` prefix) asks the model for a plan, shows
// it resolved against the real history, and runs it only when you press Run (see nlrun.js).
import { h, esc, store, save, toast, hostLabel, originOf, toEditorText } from './util.js';
import { icon } from './icons.js';
import { state, emit, rowById } from './store.js';
import { invoke } from './api.js';
import { entryItems } from './menus.js';
import { VULNS } from './guide-data.js';
import { TOPICS } from './helpdata.js';
import { getEntry } from './actions.js';
import { featureOn } from './edition.js';
import { looksLikeIntent, looksLikeQuestion } from './nlplan.js';
import { planView } from './nlrun.js';
import { openFinding } from './findingsave.js';

let cfg = null; // { views, titles, show, active(), actions() }
let ui = null; // the open palette

const GROUPS = ['AI', 'Recent', 'This request', 'This page', 'Actions', 'Pages', 'Settings', 'Findings', 'Issues', 'Requests', 'Guide', 'Help'];
const MRU_KEY = 'pal.mru';
// what an empty palette offers first for the current request
const PREFER = ['Send to Repeater', 'Send to Intruder', 'Run active checks', 'Minimize request', 'Copy as curl command', 'Copy URL'];

export function initPalette(c) {
  cfg = c;
  addEventListener('keydown', (e) => {
    const mod = e.ctrlKey || e.metaKey;
    const k = e.key.toLowerCase();
    if (!mod || e.altKey) return;
    if ((k === 'k' && !e.shiftKey) || (k === 'p' && e.shiftKey)) {
      e.preventDefault();
      e.stopPropagation();
      if (ui) close(true);
      else openPalette();
    }
  }, true);
}

// ------------------------------------------------------------------------------------- sources

/** The request the palette's "This request" group acts on: the active page's, else History's selection. */
function requestContext() {
  const active = cfg.active();
  let ctx = cfg.views[active]?.paletteContext?.() || null;
  let where = null;
  if (!ctx && active !== 'history') {
    ctx = cfg.views.history?.paletteContext?.() || null;
    where = 'selected in History';
  }
  if (!ctx) return null;
  if (ctx.entryId != null) {
    const r = rowById(ctx.entryId);
    if (!r) return null;
    const title = cfg.titles[active]?.[0] || active;
    return {
      label: `${r.method} ${originOf(r)}${r.path}${r.query ? '?' + r.query : ''}`,
      where: where || `${title} #${r.id}`,
      items: () => entryItems(ctx.entryId),
      request: async () => {
        const e = await getEntry(ctx.entryId);
        return e ? { target: e.target, text: toEditorText(e.request.raw), id: ctx.entryId } : null;
      },
    };
  }
  return { label: ctx.label, where: where || ctx.where, items: ctx.items, request: ctx.request ? async () => ctx.request() : null };
}

/** Right-click menu items → flat palette commands ("Web cache tester › Cache poisoning"). */
function flatten(items, prefix = '', out = []) {
  for (const it of items || []) {
    if (!it || it.sep || it.header) continue;
    const label = prefix + it.label;
    if (it.submenu) {
      if (!it.disabled) flatten(it.submenu, label + ' › ', out);
      continue;
    }
    if (!it.action) continue;
    out.push({ id: 'ctx:' + label, group: 'This request', label, hint: it.checked ? 'on' : it.hint || '', disabled: !!it.disabled, danger: !!it.danger, action: it.action });
  }
  return out;
}

function pages() {
  const names = Object.keys(cfg.views);
  return names
    .filter((v) => cfg.titles[v])
    .map((v, i) => {
      const nav = document.querySelector(`.nav-item[data-view="${v}"]`);
      return {
        id: 'page:' + v,
        group: 'Pages',
        label: cfg.titles[v][0],
        sub: cfg.titles[v][1],
        keywords: `${v} go open page tool ${nav?.textContent || ''}`,
        ic: nav?.querySelector('[data-icon]')?.dataset.icon || 'list',
        hint: i < 10 ? `Alt+${(i + 1) % 10}` : '',
        action: () => cfg.show(v),
      };
    });
}

function staticCommands(ctx) {
  const list = [];
  if (ctx) list.push(...flatten(ctx.items()));
  const page = cfg.views[cfg.active()]?.paletteActions?.() || [];
  const title = cfg.titles[cfg.active()]?.[0] || '';
  for (const a of page) list.push({ id: `pa:${cfg.active()}:${a.label}`, group: 'This page', ic: a.ic || 'play', keywords: `${title} ${a.keywords || ''}`, ...a });
  for (const a of cfg.actions()) list.push({ group: 'Actions', ic: a.ic || 'wand', ...a });
  list.push(...pages());
  list.push(...(cfg.views.settings?.paletteSettings?.(() => cfg.show('settings')) || []));
  return list;
}

function guideItems() {
  return VULNS.map((v) => ({ id: 'guide:' + v.id, group: 'Guide', label: v.name, sub: v.summary, noSub: true, ic: 'book', keywords: `guide ${(v.aka || []).join(' ')} ${(v.cwe || []).join(' ')} ${v.cat}`, action: () => { cfg.show('guide'); emit('guide:search', v.name); } }));
}

function helpItems() {
  return TOPICS.map((t) => ({ id: 'help:' + t.id, group: 'Help', label: t.title, sub: t.summary, noSub: true, ic: 'help', keywords: `help ${t.group || ''}`, action: () => { cfg.show('help'); cfg.views.help?.openTopic?.(t.id); } }));
}

function requestItems(tokens, idWanted, limit) {
  const out = [];
  if (idWanted != null) {
    const r = rowById(idWanted);
    if (r) out.push(reqItem(r, 100));
  }
  if (!tokens.length) return out;
  const rows = state.rows;
  for (let i = rows.length - 1; i >= 0 && out.length < limit; i--) {
    const r = rows[i];
    if (r.id === idWanted) continue;
    const hay = `${r.method} ${r.tls ? 'https' : 'http'}://${hostLabel(r)}${r.path}${r.query ? '?' + r.query : ''} ${r.status ?? ''} ${r.mime || ''} ${r.comment || ''}`.toLowerCase();
    if (tokens.every((t) => hay.includes(t))) out.push(reqItem(r, 0));
  }
  return out;
}

function reqItem(r, bonus) {
  return {
    id: 'req:' + r.id,
    group: 'Requests',
    label: `${r.method} ${r.path}${r.query ? '?' + r.query : ''}`,
    sub: hostLabel(r),
    hint: `${r.status ?? '—'}  #${r.id}`,
    ic: 'history',
    mono: true,
    bonus,
    keywords: `${hostLabel(r)} ${r.status ?? ''} ${r.mime || ''} ${r.comment || ''}`,
    action: () => { cfg.show('history'); emit('history:reveal', r.id); },
  };
}

function issueItems(list) {
  return (list || []).map((i) => ({
    id: 'issue:' + i.id,
    group: 'Issues',
    label: i.name,
    sub: i.url,
    sev: i.severity,
    ic: 'alert',
    keywords: `issue ${i.check_id} ${i.severity} ${i.host} ${i.param || ''} ${i.source}`,
    action: () => { cfg.show('checks'); emit('checks:open-issue', i.id); },
  }));
}

function findingItems(list) {
  return list.map((f) => ({
    id: 'finding:' + f.id,
    group: 'Findings',
    label: f.title,
    sub: f.url,
    sev: f.severity,
    ic: 'proof',
    keywords: `finding ${f.severity} ${f.status.replace(/_/g, ' ')}`,
    action: () => openFinding(f.id),
  }));
}

// ------------------------------------------------------------------------------------- matching

const isWordStart = (s, i) => i === 0 || !/[a-z0-9]/.test(s[i - 1]);
const initials = (s) => s.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean).map((w) => w[0]).join('');

/** -1 = no match. Every word must match the label, keywords or the secondary text. */
function score(item, tokens, full) {
  const label = item.label.toLowerCase();
  const kw = (item.keywords || '').toLowerCase();
  const sub = (item.sub || '').toLowerCase();
  let s = 0;
  for (const t of tokens) {
    const i = label.indexOf(t);
    if (i >= 0) {
      s += i === 0 ? 16 : isWordStart(label, i) ? 12 : 6;
      continue;
    }
    if (tokens.length === 1 && t.length >= 2 && initials(item.label).startsWith(t)) { s += 14; continue; }
    const k = kw.indexOf(t);
    if (k >= 0) { s += isWordStart(kw, k) ? 5 : 2; continue; }
    if (!item.noSub && sub.includes(t)) { s += 1; continue; }
    return -1;
  }
  if (full && label.startsWith(full)) s += 20;
  else if (full && tokens.length > 1 && kw.includes(full)) s += 18; // the whole phrase is a known alias ("toggle intercept")
  if (item.disabled) s -= 6;
  return s + (item.bonus || 0);
}

function highlight(label, tokens) {
  const low = label.toLowerCase();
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
    out += esc(label.slice(at, a)) + '<mark>' + esc(label.slice(a, b)) + '</mark>';
    at = b;
  }
  return out + esc(label.slice(at));
}

/** Parses prefixes; returns { only: Set<group>|null, text, idWanted }. */
function parse(raw) {
  let q = raw.trim();
  let only = null;
  let idWanted = null;
  const m = /^#\s*(\d+)\b\s*(.*)$/.exec(q);
  if (m) {
    idWanted = +m[1];
    only = new Set(['Requests']);
    q = m[2];
  } else if (q.startsWith('>')) {
    only = new Set(['This request', 'This page', 'Actions', 'Recent']);
    q = q.slice(1);
  } else if (q.startsWith('?')) {
    only = new Set(['Guide', 'Help']);
    q = q.slice(1);
  } else if (q.startsWith('!')) {
    only = new Set(['Issues']);
    q = q.slice(1);
  } else if (/^(ai|ask)\s+\S/i.test(q)) {
    only = new Set(['AI']);
    q = q.replace(/^(ai|ask)\s+/i, '');
  } else {
    const w = /^(findings?|issues?|reqs?|requests?|guide|help|go|page)\s+(.*)$/i.exec(q);
    if (w) {
      const k = w[1].toLowerCase();
      only = new Set([k.startsWith('find') ? 'Findings' : k.startsWith('issue') ? 'Issues' : k.startsWith('req') ? 'Requests' : k === 'guide' ? 'Guide' : k === 'help' ? 'Help' : 'Pages']);
      q = w[2];
      if (only.has('Requests') && /^\d+$/.test(q.trim())) { idWanted = +q.trim(); q = ''; }
    }
  }
  return { only, text: q.trim().toLowerCase(), idWanted };
}

// ------------------------------------------------------------------------------------- UI

function mru() {
  return store(MRU_KEY, []);
}

function remember(id) {
  if (!id || /^(req|issue|finding):/.test(id)) return; // these change all the time
  save(MRU_KEY, [id, ...mru().filter((x) => x !== id)].slice(0, 12));
}

export function openPalette(initial = '') {
  if (ui || !cfg) return;
  // not on top of another dialog (project chooser, license, a confirm…)
  if (document.querySelector('.modal-overlay, .pc-overlay, .project-chooser, .pal-overlay:not(.closing)')) return; // incl. Ctrl+E's list
  const prevFocus = document.activeElement;
  const ctx = requestContext();
  const base = staticCommands(ctx);
  let issues = null;
  let findings = null;
  let results = [];
  let cur = 0;
  let mouseArmed = false;

  const input = h('input', { class: 'pal-input', placeholder: 'Type a page, action, request, issue…   (> actions · #id requests · issue … · ? guide)', spellcheck: 'false', autocomplete: 'off' });
  input.value = initial;
  const list = h('div', { class: 'pal-list', role: 'listbox' });
  const ctxBar = ctx
    ? h('div', { class: 'pal-ctx', title: ctx.label }, h('span', { class: 'pal-ctx-k' }, 'Request'), h('span', { class: 'pal-ctx-v mono' }, ctx.label), h('span', { class: 'pal-ctx-w' }, ctx.where))
    : h('div', { class: 'pal-ctx none' }, h('span', { class: 'pal-ctx-k' }, 'Request'), h('span', { class: 'pal-ctx-w' }, 'none selected — select one in History, Sitemap, Repeater or Intercept for its actions'));
  const count = h('span', { class: 'pal-count' });
  const foot = h('div', { class: 'pal-foot' },
    h('span', { html: '<kbd>↑</kbd><kbd>↓</kbd> move' }), h('span', { html: '<kbd>Enter</kbd> run' }), h('span', { html: '<kbd>Esc</kbd> close' }),
    h('div', { class: 'spacer' }),
    h('span', { class: 'pal-tips', html: '<b>&gt;</b> actions  <b>#12</b> request  <b>issue</b> …  <b>?</b> guide' }), count);
  const box = h('div', { class: 'pal', role: 'dialog', 'aria-label': 'Command palette' },
    h('div', { class: 'pal-head' }, h('span', { class: 'pal-ic', html: icon('search') }), input), ctxBar, list, foot);
  const overlay = h('div', { class: 'pal-overlay' }, box);
  overlay.addEventListener('mousedown', (e) => { if (e.target === overlay) close(true); });
  document.body.append(overlay);

  const render = () => {
    const { only, text, idWanted } = parse(input.value);
    const tokens = text.split(/\s+/).filter(Boolean);
    const want = (g) => !only || only.has(g);
    const scored = [];
    const add = (it) => {
      if (!want(it.group)) return;
      const s = tokens.length ? score(it, tokens, text) : 0;
      if (s >= 0) scored.push({ it, s });
    };
    if (!tokens.length && !only) {
      // empty: recent commands, the request's main actions, this page's commands, then everything else
      const recent = mru().map((id) => base.find((b) => b.id === id)).filter(Boolean).slice(0, 5);
      recent.forEach((it, i) => scored.push({ it: { ...it, ic: it.ic || (it.group === 'This request' ? 'send' : 'list'), group: 'Recent' }, s: 100 - i }));
      const seen = new Set(recent.map((r) => r.id));
      for (const it of base) {
        if (seen.has(it.id) || it.group === 'Settings') continue; // settings only show when searched for
        if (it.group === 'This request') {
          const p = PREFER.indexOf(it.label);
          if (p >= 0) scored.push({ it, s: 50 - p });
        } else scored.push({ it, s: it.group === 'Pages' ? 0 : 10 });
      }
    } else {
      base.forEach(add);
      if (tokens.length || only) {
        if (want('Issues') && issues) issueItems(issues).forEach(add);
        if (want('Findings') && findings) findingItems(findings).forEach(add);
        if (want('Requests')) requestItems(tokens, idWanted, only ? 60 : 12).forEach((it) => scored.push({ it, s: (tokens.length ? Math.max(0, score(it, tokens, text)) : 0) + (it.bonus || 0) }));
        if (tokens.length && want('Guide')) guideItems().forEach(add);
        if (tokens.length && want('Help')) helpItems().forEach(add);
      }
    }
    // group, rank inside each group, order groups by their best hit (fixed order breaks ties)
    const by = new Map();
    for (const x of scored) {
      if (!by.has(x.it.group)) by.set(x.it.group, []);
      by.get(x.it.group).push(x);
    }
    const lim = (g) => (only ? 60 : !tokens.length ? (g === 'Pages' ? 60 : 12) : g === 'Requests' ? 8 : 6);
    const best = (x) => x.xs[0].s - (x.g === 'Settings' ? 30 : 0);
    const groups = [...by.entries()]
      .map(([g, xs]) => ({ g, xs: xs.sort((a, b) => b.s - a.s).slice(0, lim(g)) }))
      // a setting named like an action (“Cache poisoning” notifications) comes after the action
      .sort((a, b) => (tokens.length ? best(b) - best(a) : 0) || GROUPS.indexOf(a.g) - GROUPS.indexOf(b.g));
    // natural-language intent → offer the AI planner (first when it reads like one and nothing fits well)
    const raw = input.value.trim();
    if (only ? only.has('AI') : tokens.length >= 2 && !/^[>#!?]/.test(raw)) {
      const q = raw.replace(/^(ai|ask)\s+/i, '');
      const on = featureOn('assistant');
      const pro = on ? null : 'needs the Assistant (Pro edition)';
      const planIt = { id: 'ai:plan', group: 'AI', label: `Plan with AI: “${q}”`, sub: pro || 'the model proposes a plan; you check it and press Run', noSub: true, ic: 'spark', hint: on ? 'Ctrl+Enter' : 'Pro', disabled: !on, plan: q };
      const askIt = { id: 'ai:ask', group: 'AI', label: `Ask the project: “${q}”`, sub: pro || 'answered from what Belchy recorded, with links', noSub: true, ic: 'ask', hint: on ? '' : 'Pro', disabled: !on, action: () => { cfg.show('ask'); emit('ask:question', q); } };
      const question = /^ask\s/i.test(raw) || looksLikeQuestion(raw);
      const xs = /^ai\s/i.test(raw) ? [planIt] : /^ask\s/i.test(raw) ? [askIt] : question ? [askIt, planIt] : [planIt, askIt];
      const best = groups.length ? groups[0].xs[0].s : 0;
      const g = { g: 'AI', xs: xs.map((it) => ({ it, s: 0 })) };
      // short phrases ("send intr") are usually commands: the AI goes first only when nothing else fits
      if (only || ((looksLikeIntent(raw) || question) && (!groups.length || (tokens.length >= 4 && best < 40)))) groups.unshift(g);
      else groups.push(g);
    }
    results = [];
    list.replaceChildren();
    for (const { g, xs } of groups) {
      list.append(h('div', { class: 'pal-group' }, g));
      for (const { it } of xs) {
        const i = results.length;
        results.push(it);
        const row = h('div', { class: 'pal-row' + (it.disabled ? ' disabled' : '') + (it.danger ? ' danger' : ''), role: 'option', 'data-i': i },
          h('span', { class: 'pal-ric', html: icon(it.ic || (it.group === 'This request' ? 'send' : 'list')) }),
          h('span', { class: 'pal-label' + (it.mono ? ' mono' : ''), html: highlight(it.label, tokens) }),
          it.sub ? h('span', { class: 'pal-sub' }, it.sub) : null,
          h('span', { class: 'spacer' }),
          it.sev ? h('span', { class: `sev sev-${it.sev}` }, it.sev) : null,
          it.hint ? h('kbd', { class: 'pal-hint' }, it.hint) : null);
        row.addEventListener('mousemove', () => { if (mouseArmed && cur !== i) setCur(i, false); });
        row.addEventListener('mousedown', (e) => { e.preventDefault(); run(i); });
        list.append(row);
      }
    }
    if (!results.length) list.append(h('div', { class: 'pal-empty' }, issues === null && want('Issues') && tokens.length ? 'Searching…' : 'Nothing matches — try fewer words, or a prefix: > actions, #id, issue …, ? guide'));
    count.textContent = results.length ? `${results.length} result${results.length === 1 ? '' : 's'}` : '';
    setCur(0, true);
  };

  const setCur = (i, scroll) => {
    if (!results.length) return;
    cur = (i + results.length) % results.length;
    list.querySelectorAll('.pal-row.on').forEach((r) => r.classList.remove('on'));
    const row = list.querySelector(`.pal-row[data-i="${cur}"]`);
    if (row) {
      row.classList.add('on');
      if (scroll) row.scrollIntoView({ block: 'nearest' });
    }
  };

  const run = async (i) => {
    const it = results[i];
    if (!it) return;
    if (it.plan != null && !it.disabled) return startPlan(it.plan);
    if (it.disabled) {
      toast(it.hint ? `Not available here (${it.hint})` : 'Not available for this request', 'info', 2200);
      return;
    }
    remember(it.id);
    close(false);
    try {
      await it.action();
    } catch (e) {
      toast(String(e?.message || e), 'error', 6000);
    }
  };

  // ---- AI plan mode: the list area shows the plan card; Enter runs it, Esc goes back to the results
  let plan = null;
  const searchFoot = [...foot.childNodes];
  const runBtn = h('button', { class: 'btn primary sm', disabled: true, onclick: () => plan?.run() }, h('span', { html: icon('play') }), 'Run plan');
  const backBtn = h('button', { class: 'btn ghost sm', onclick: () => endPlan() }, 'Back');
  const planFoot = [h('span', { html: '<kbd>Enter</kbd> run plan' }), h('span', { html: '<kbd>Esc</kbd> back' }), h('span', { html: '<kbd>Ctrl</kbd><kbd>Enter</kbd> re-plan' }), h('div', { class: 'spacer' }), backBtn, runBtn];
  const startPlan = (q) => {
    q = q.trim().replace(/^ai\s+/i, '');
    if (!featureOn('assistant')) return toast('Natural-language commands need the Assistant (Pro edition)', 'info', 3500);
    if (q.split(/\s+/).length < 2) return toast('Describe what you want to do, e.g. “find POSTs that returned 500 after login”', 'info', 3500);
    plan?.cancel();
    box.classList.add('planning');
    runBtn.disabled = true;
    plan = planView({
      cfg,
      query: q,
      current: ctx?.request || null,
      onRan: () => close(false),
      onState: (st) => { runBtn.disabled = st.busy || !st.runnable; },
    });
    list.replaceChildren(plan.el);
    list.scrollTop = 0;
    foot.replaceChildren(...planFoot);
  };
  const endPlan = () => {
    if (!plan) return;
    plan.cancel();
    plan = null;
    box.classList.remove('planning');
    foot.replaceChildren(...searchFoot);
    render();
    input.focus();
  };
  box.addEventListener('keydown', (e) => {
    if (!plan || e.target === input) return;
    if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); endPlan(); }
    else if (e.key === 'Enter' && e.target.tagName !== 'BUTTON') { e.preventDefault(); plan.run(); }
  });

  input.addEventListener('input', () => { if (plan) endPlan(); else render(); });
  input.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) {
      e.preventDefault();
      if (plan) plan.replan();
      else startPlan(input.value.replace(/^[>!?]/, '').replace(/^ask\s+/i, ''));
      return;
    }
    if (plan) {
      if (e.key === 'Enter') { e.preventDefault(); plan.run(); }
      else if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); endPlan(); }
      else if (e.key === 'ArrowDown' || e.key === 'ArrowUp') { e.preventDefault(); list.scrollTop += e.key === 'ArrowDown' ? 40 : -40; }
      else if (e.key === 'Tab') e.preventDefault();
      return;
    }
    if (e.key === 'ArrowDown') { e.preventDefault(); setCur(cur + 1, true); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); setCur(cur - 1, true); }
    else if (e.key === 'PageDown') { e.preventDefault(); setCur(Math.min(results.length - 1, cur + 8), true); }
    else if (e.key === 'PageUp') { e.preventDefault(); setCur(Math.max(0, cur - 8), true); }
    else if (e.key === 'Enter') { e.preventDefault(); run(cur); }
    else if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); close(true); }
    else if (e.key === 'Tab') e.preventDefault(); // keep focus in the palette
  });
  // hover only takes over once the mouse really moves (opening under a resting pointer must not steal the selection)
  list.addEventListener('mousemove', () => { mouseArmed = true; }, { once: true });

  ui = { overlay, prevFocus, render };
  render();
  input.focus();
  input.select();
  invoke('issues_list')
    .then((l) => {
      issues = l;
      if (ui && ui.render === render && input.value.trim()) render();
    })
    .catch(() => { issues = []; });
  invoke('finding_list').then((l) => {
    findings = l;
    if (l.length && ui && ui.render === render && input.value.trim()) render();
  }).catch(() => {});
}

function close(restoreFocus) {
  if (!ui) return;
  const { overlay, prevFocus } = ui;
  ui = null;
  overlay.classList.add('closing');
  setTimeout(() => overlay.remove(), 120);
  if (restoreFocus && prevFocus && prevFocus.isConnected) try { prevFocus.focus(); } catch { /* ignore */ }
}

export const paletteOpen = () => !!ui;
