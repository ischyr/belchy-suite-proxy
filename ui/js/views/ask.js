// Ask the project: plain-language questions about this project's own data ("did we test IDOR on
// invoices?", "which endpoints accept file uploads?", "what changed since yesterday's session?").
// The backend (askproject.rs) builds a digest of what Belchy recorded, the model answers from it, and
// every citation — [E3] endpoint, [#88] request, [I12] issue, [A2] Autopilot run, [S1] AI scan item,
// [R1] Repeater tab, [O4] Organizer note — becomes a link to that data (or is flagged if it doesn't exist).
import { h, esc, toast, copyText } from '../util.js';
import { iconEl, icon } from '../icons.js';
import { invoke } from '../api.js';
import { on, emit } from '../store.js';
import { pget, pset } from '../pstore.js';
import { askTabs } from './repeater.js';

const KEY = 'ask';
const MAX_TURNS = 40;
const EXAMPLES = [
  'Did we test IDOR on invoices?',
  'Which endpoints accept file uploads?',
  'What changed since yesterday’s session?',
  'Which in-scope endpoints has no tool touched yet?',
  'What did the Auth matrix find?',
];

let turns = [];
let listEl, inputEl, askBtn, emptyEl;
let busy = false;

const persist = () => pset(KEY, { turns: turns.filter((t) => !t.pending).slice(-MAX_TURNS) });

// ------------------------------------------------------------------------------- answer → HTML

const TAG = /^(#\d{1,9}|[EIASRO]\d{1,9})$/;

function inline(text, refs) {
  const byTag = new Map((refs || []).map((r) => [r.tag, r]));
  let s = esc(text);
  s = s.replace(/\*\*([^*]+)\*\*/g, '<b>$1</b>').replace(/`([^`]+)`/g, '<code>$1</code>');
  return s.replace(/\[([^[\]\n]{1,120})\]/g, (whole, inner) => {
    const tags = inner.split(/[,;\s]+/).filter(Boolean);
    if (!tags.length || !tags.every((t) => TAG.test(t.replace(/&#39;|&quot;/g, '')))) return whole;
    return tags.map((t) => {
      const r = byTag.get(t);
      const ok = r && r.ok;
      return `<button class="ask-ref${ok ? '' : ' bad'}" data-tag="${esc(t)}" title="${esc(ok ? r.label : 'Not found in this project — the model cited something that does not exist')}">${esc(t)}</button>`;
    }).join('');
  });
}

function renderAnswer(text, refs) {
  const out = [];
  let ul = null;
  for (const raw of text.split('\n')) {
    const line = raw.trimEnd();
    const b = /^\s*(?:[-*•]|\d+[.)])\s+(.*)$/.exec(line);
    if (b) {
      if (!ul) out.push((ul = h('ul', { class: 'ask-ul' })));
      ul.append(h('li', { html: inline(b[1], refs) }));
    } else if (line.trim()) {
      ul = null;
      out.push(h('p', { html: inline(line.trim(), refs) }));
    } else ul = null;
  }
  return out;
}

// ------------------------------------------------------------------------------- following a citation

function follow(r) {
  if (!r || !r.ok) return toast('That citation is not in this project', 'warn', 2500);
  switch (r.kind) {
    case 'endpoint': {
      if (!r.ids.length) {
        emit('navigate', 'jsrecon');
        return toast(`${r.label} was never requested — the JS analyzer found it in code`, 'info', 3500);
      }
      const ids = new Set(r.ids);
      emit('navigate', 'history');
      emit('history:filter', { rule: { label: `${r.tag} ${r.label}`, match: (row) => ids.has(row.id) } });
      return;
    }
    case 'request':
      emit('navigate', 'history');
      return emit('history:reveal', r.id);
    case 'issue':
      emit('navigate', 'checks');
      return emit('checks:open-issue', r.id);
    case 'autopilot':
      emit('navigate', 'autopilot');
      return emit('autopilot:open', r.id);
    case 'aiscan':
      emit('navigate', 'aiscan');
      return emit('aiscan:open', r.id);
    case 'repeater':
      emit('navigate', 'repeater');
      return emit('repeater:select', r.id);
    case 'organizer':
      return emit('navigate', 'organizer');
    default:
      return null;
  }
}

// ------------------------------------------------------------------------------- the thread

function turnEl(t, i) {
  const refsBy = new Map((t.refs || []).map((r) => [r.tag, r]));
  const head = h('div', { class: 'ask-q' },
    h('span', { class: 'ask-q-ic', html: icon('help') }),
    h('span', { class: 'ask-q-t' }, t.q),
    h('span', { class: 'spacer' }),
    h('span', { class: 'faint ask-time' }, new Date(t.time).toLocaleString([], { weekday: 'short', hour: '2-digit', minute: '2-digit' })),
    t.pending ? null : h('button', { class: 'btn ghost sm', title: 'Ask again with fresh data (skips the cache)', onclick: () => ask(t.q, { fresh: true, replace: i }) }, 'Re-ask'),
    t.pending || !t.a ? null : h('button', { class: 'btn ghost sm icon', title: 'Copy the answer', html: icon('copy'), onclick: () => { copyText(t.a); toast('Answer copied', 'ok', 1200); } }),
    t.pending ? null : h('button', { class: 'btn ghost sm icon', title: 'Remove from the thread', html: icon('x'), onclick: () => { turns.splice(i, 1); persist(); render(); } }));
  let body;
  if (t.pending) body = h('div', { class: 'ask-wait' }, h('span', { class: 'plan-spin' }), 'Reading the project…');
  else if (t.error) body = h('div', { class: 'ask-err' }, t.error);
  else body = h('div', { class: 'ask-a' }, renderAnswer(t.a, t.refs));
  const used = (t.refs || []).filter((r) => r.ok);
  const bad = (t.refs || []).filter((r) => !r.ok);
  const sources = used.length || bad.length
    ? h('div', { class: 'ask-sources' }, h('span', { class: 'faint' }, 'Based on'),
      ...used.slice(0, 24).map((r) => h('button', { class: 'ask-src', 'data-tag': r.tag, title: r.label }, h('b', {}, r.tag), ' ', r.label)),
      used.length > 24 ? h('span', { class: 'faint' }, `+${used.length - 24} more`) : null,
      bad.length ? h('span', { class: 'ask-bad', title: 'Cited by the model but not in this project' }, `${bad.length} unverified citation${bad.length === 1 ? '' : 's'}: ${bad.map((b) => b.tag).join(', ')}`) : null)
    : null;
  const st = t.stats;
  const meta = !t.pending && !t.error && st
    ? h('div', { class: 'ask-meta faint' },
      `${t.model}${t.cached ? ' · cached' : ''} · read ${st.endpoints_sent === st.endpoints ? `all ${st.endpoints}` : `${st.endpoints_sent} of ${st.endpoints}`} endpoints, ${st.issues} issues, ${st.runs} AI runs, ${st.sessions} sessions · ${Math.round(st.chars / 1000)}k chars sent (masked)`)
    : null;
  const card = h('div', { class: 'ask-turn' + (t.error ? ' err' : '') }, head, body, sources, meta);
  card.addEventListener('click', (e) => {
    const b = e.target.closest('[data-tag]');
    if (b) follow(refsBy.get(b.dataset.tag));
  });
  return card;
}

function render() {
  listEl.replaceChildren(...turns.map(turnEl));
  emptyEl.hidden = turns.length > 0;
  listEl.hidden = !turns.length;
  requestAnimationFrame(() => (listEl.scrollTop = listEl.scrollHeight));
}

async function ask(q, { fresh = false, replace = null } = {}) {
  q = (q || '').trim();
  if (!q || busy) return;
  busy = true;
  askBtn.disabled = true;
  const t = { q, time: Date.now(), pending: true };
  const prev = turns.filter((x) => x.a && !x.error).slice(-3).map((x) => ({ q: x.q, a: x.a }));
  if (replace != null) turns.splice(replace, 1, t);
  else turns.push(t);
  render();
  try {
    const r = await invoke('ask_project', { question: q, context: { repeater: askTabs(), previous: replace != null ? [] : prev, tz_offset_min: -new Date().getTimezoneOffset() }, fresh });
    Object.assign(t, { a: r.answer, refs: r.refs, model: r.model, cached: r.cached, stats: r.stats, error: null });
  } catch (e) {
    t.error = String(e?.message || e);
  }
  t.pending = false;
  busy = false;
  askBtn.disabled = false;
  persist();
  render();
}

export function init(root) {
  turns = (pget(KEY, {}).turns || []).filter((t) => t && t.q);
  inputEl = h('textarea', { class: 'ask-input', rows: '1', spellcheck: 'false', placeholder: 'Ask about this project — “did we test IDOR on invoices?”, “which endpoints accept file uploads?”' });
  const grow = () => { inputEl.style.height = 'auto'; inputEl.style.height = Math.min(140, inputEl.scrollHeight) + 'px'; };
  inputEl.addEventListener('input', grow);
  inputEl.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) {
      e.preventDefault();
      const q = inputEl.value;
      inputEl.value = '';
      grow();
      ask(q);
    }
  });
  askBtn = h('button', { class: 'btn primary', title: 'Ask (Enter)', onclick: () => { const q = inputEl.value; inputEl.value = ''; grow(); ask(q); } }, iconEl('send'), 'Ask');
  const clearBtn = h('button', { class: 'btn ghost sm', onclick: () => { turns = turns.filter((t) => t.pending); persist(); render(); } }, iconEl('trash'), 'Clear thread');
  const privacyBtn = h('button', { class: 'btn ghost sm', title: 'What may be sent to the AI (Assistant › AI privacy)', onclick: () => emit('ai-privacy:open') }, iconEl('lock'), 'AI privacy');
  const toolbar = h('div', { class: 'toolbar' }, h('span', { class: 'faint ask-tb' }, 'Answers come only from what Belchy recorded in this project. Every citation links to the data.'), h('div', { class: 'spacer' }), privacyBtn, clearBtn);

  emptyEl = h('div', { class: 'ask-empty' },
    h('div', { class: 'ask-empty-t' }, 'Ask about this project'),
    h('div', { class: 'faint' }, 'Belchy sends the model a digest of what it recorded: endpoints (templated paths, request ids, statuses, parameter names, file uploads), which tools touched each one and when, coverage notes, issues, Autopilot / AI scan runs, Repeater tabs, Organizer notes and your work sessions. No bodies, cookies or parameter values.'),
    h('div', { class: 'ask-ex' }, EXAMPLES.map((x) => h('button', { class: 'chip-toggle', onclick: () => ask(x) }, x))));
  listEl = h('div', { class: 'ask-list' });
  const compose = h('div', { class: 'ask-compose' }, inputEl, askBtn);
  root.append(toolbar, h('div', { class: 'ask-body' }, emptyEl, listEl), compose);
  render();

  // from the Ctrl+K palette
  on('ask:question', (q) => {
    if (busy) return toast('Still answering the previous question', 'info', 2000);
    ask(q);
  });
}

export function show() {
  setTimeout(() => inputEl?.focus(), 50);
}

export function paletteActions() {
  return [
    { label: 'Clear the Ask thread', keywords: 'ask reset', action: () => { turns = []; persist(); render(); } },
  ];
}
