// "Explain this block" side panel: what a strange piece of a message means, the likely technology
// behind it (each with the text that points to it) and three things to try next. Next steps that are
// request edits were applied to the real request by the backend (explain.rs) and open in Repeater.
// The panel does not block the page and docks on the side away from the text it explains.
import { h, toast, copyText } from './util.js';
import { icon, iconEl } from './icons.js';
import { invoke } from './api.js';
import { emit } from './store.js';
import { featureOn } from './edition.js';
import { sendRequestToRepeater, sendRequestToAssistant } from './actions.js';
import { helpPaneOpen } from './help.js';

const KEEP = 12;
const items = []; // { block, status: 'loading'|'ok'|'error', result, error, seq }
let cur = -1;
let pane = null;
let side = 'right';

const firstLine = (t) => (t || '').split('\n', 1)[0];

/** "GET /items?id=5 · 500": which message this is about. */
function whereOf(b) {
  const parts = [];
  const req = firstLine(b.request || (b.kind === 'request' ? b.message : ''));
  if (req) parts.push(req.replace(/ HTTP\/[\d.]+$/, ''));
  const st = b.kind === 'response' && /^HTTP\/[\d.]+ (\d{3})/.exec(firstLine(b.message));
  if (st) parts.push(st[1]);
  return parts.join(' · ');
}

const same = (a, b) => a.kind === b.kind && a.selection === b.selection && a.before === b.before && a.message === b.message && a.request === b.request;

/** Opens the panel for a block (explainblock.js). `anchor`: the rectangle of the text being explained. */
export function explainBlock(block, anchor = null) {
  if (!block || !(block.selection || block.message).trim()) return toast('There is nothing to explain here', 'info', 2200);
  if (!featureOn('assistant')) return toast('Explain is part of the AI assistant (Pro edition)', 'info', 4000);
  side = helpPaneOpen() || (anchor && anchor.left + anchor.width / 2 > innerWidth / 2) ? 'left' : 'right';
  let i = items.findIndex((x) => same(x.block, block));
  if (i === -1 || items[i].status === 'error') {
    if (i !== -1) items.splice(i, 1);
    items.push({ block, status: 'loading' });
    if (items.length > KEEP) items.shift();
    i = items.length - 1;
    ask(items[i], false);
  }
  cur = i;
  open();
}

async function ask(it, fresh) {
  const seq = (it.seq = (it.seq || 0) + 1);
  it.status = 'loading';
  render();
  try {
    const result = await invoke('explain_block', { block: it.block, fresh });
    if (it.seq !== seq) return;
    Object.assign(it, { status: 'ok', result, error: null });
  } catch (e) {
    if (it.seq !== seq) return;
    Object.assign(it, { status: 'error', error: String(e?.message || e) });
  }
  if (items[cur] === it) render(true);
}

/** Palette: the last explanations again. */
export function reopenExplain() {
  if (items.length) open();
}
export const explainCount = () => items.length;

function open() {
  if (!pane) {
    pane = h('aside', { class: 'xp-pane', role: 'complementary', 'aria-label': 'Explain' });
    document.body.append(pane);
    addEventListener('keydown', (e) => {
      if (e.key === 'Escape' && !e.defaultPrevented && !pane.hidden && !document.querySelector('.modal, .ctx, .pc-overlay, .gate-overlay, .pal-overlay')) close();
    });
  }
  const was = pane.hidden || !pane.childElementCount;
  pane.hidden = false;
  pane.classList.toggle('left', side === 'left');
  // next to the sidebar, whatever its width is
  pane.style.left = side === 'left' ? `${Math.round((document.getElementById('rail')?.getBoundingClientRect().right || 0) + 10)}px` : '';
  if (was) { pane.classList.remove('in'); void pane.offsetWidth; pane.classList.add('in'); }
  render(true);
}

function close() {
  if (pane) pane.hidden = true;
}

function go(d) {
  cur = Math.min(items.length - 1, Math.max(0, cur + d));
  render(true);
}

function asText(it) {
  const r = it.result;
  const b = it.block;
  return [
    r.title, whereOf(b), '',
    ...(b.selection ? [b.selection.trim().slice(0, 1500), ''] : []),
    r.meaning, '',
    ...(r.technology.length ? ['Likely technology:', ...r.technology.map((t) => `- ${t.name} (${t.confidence})${t.evidence ? `: ${t.evidence}` : ''}`), ''] : []),
    ...(r.next.length ? ['To try next:', ...r.next.map((s, i) => `${i + 1}. ${s.title}${s.why ? ` — ${s.why}` : ''}`)] : []),
  ].join('\n').trim();
}

const CONF = { high: ['likely', 'The text names it or is unique to it'], medium: ['possible', 'The text fits it, but fits other products too'], low: ['guess', 'The model gave no text from this message that proves it'] };

function resultEls(it) {
  const r = it.result;
  const b = it.block;
  const out = [
    r.title ? h('div', { class: 'xp-title' }, r.title) : null,
    h('div', { class: 'xp-mean' }, r.meaning),
    h('div', { class: 'xp-h' }, 'Likely technology'),
    r.technology.length
      ? h('div', { class: 'xp-techs' }, r.technology.map((t) => h('div', { class: 'xp-tech' },
        h('span', { class: 'xp-tech-n' }, t.name),
        h('span', { class: `tag xp-conf xp-${t.confidence}`, title: (CONF[t.confidence] || CONF.low)[1] }, (CONF[t.confidence] || CONF.low)[0]),
        t.evidence ? h('code', { class: 'xp-ev', title: t.evidence }, t.evidence) : null)))
      : h('div', { class: 'faint xp-none' }, 'Nothing in this text points to a product.'),
  ];
  if (r.next.length) {
    out.push(h('div', { class: 'xp-h' }, 'Try next'));
    out.push(...r.next.map((s, i) => h('div', { class: 'cop-card xp-step' },
      h('div', { class: 'cop-card-top' }, h('span', { class: 'cop-n' }, String(i + 1)), h('span', { class: 'xp-step-t' }, s.title)),
      s.why ? h('div', { class: 'cop-why' }, s.why) : null,
      s.changes.length ? h('pre', { class: 'cop-diff' }, s.changes.map((c) => h('div', { class: c.startsWith('+') ? 'add' : 'del' }, c))) : null,
      s.text && b.target ? h('div', { class: 'cop-actions' },
        h('button', { class: 'btn sm', title: 'Opens your request with this change in a new Repeater tab. Nothing is sent yet.', onclick: () => sendRequestToRepeater(b.target, s.text, s.title) }, iconEl('repeater'), 'Open in Repeater')) : null)));
  }
  const notes = [
    r.hidden && 'Session values were hidden from the model.',
    r.trimmed && 'The text was long: only its start and end were sent.',
  ].filter(Boolean);
  out.push(h('div', { class: 'xp-foot faint' }, h('div', {}, `${r.model}${r.cached ? ' · cached' : ''} · AI can be wrong, so test before you report.`), notes.length ? h('div', {}, notes.join(' ')) : null));
  return out;
}

function render(top = false) {
  if (!pane || pane.hidden) return;
  const it = items[cur];
  if (!it) return close();
  const b = it.block;
  const ok = it.status === 'ok';
  const btn = (title, ic, onclick, disabled = false) => h('button', { class: 'btn ghost sm icon', title, disabled, html: icon(ic), onclick });
  const text = b.selection.trim();
  const canAsk = b.target && b.request;
  const body = h('div', { class: 'xp-body' },
    h('div', { class: 'xp-src' },
      h('div', { class: 'xp-src-h', title: whereOf(b) }, h('b', {}, text ? `Selected in the ${b.kind}` : `The whole ${b.kind}`), ' ', whereOf(b)),
      text ? h('pre', { class: 'xp-quote' }, text.length > 1200 ? `${text.slice(0, 1200)}…` : text) : null),
    it.status === 'loading' ? h('div', { class: 'cop-msg' }, h('div', { class: 'cop-loading' }, h('span', { class: 'cop-dot' }), h('span', { class: 'cop-dot' }), h('span', { class: 'cop-dot' })), h('div', { class: 'faint' }, 'Working out what this is…'))
      : it.status === 'error' ? h('div', { class: 'cop-msg' }, h('div', { class: 'cop-err' }, it.error),
        h('div', { class: 'row' },
          h('button', { class: 'btn sm', onclick: () => ask(it, true) }, iconEl('refresh'), 'Try again'),
          /no ai model|assistant page|model routing|assistant settings/i.test(it.error) ? h('button', { class: 'btn ghost sm', onclick: () => emit('navigate', 'assistant') }, 'Open Assistant') : null))
        : resultEls(it));
  const old = pane.querySelector('.xp-body');
  const y = !top && old ? old.scrollTop : 0;
  pane.replaceChildren(
    h('div', { class: 'xp-head' },
      h('span', { class: 'xp-ic', html: icon('spark') }), h('span', { class: 'xp-t' }, 'Explain'),
      h('div', { class: 'spacer' }),
      items.length > 1 ? h('span', { class: 'xp-nav' }, btn('Previous explanation', 'chevron', () => go(-1), cur === 0), h('span', { class: 'faint' }, `${cur + 1} / ${items.length}`), btn('Next explanation', 'chevron', () => go(1), cur === items.length - 1)) : null,
      ok && canAsk ? btn('Ask the Assistant more about this message', 'ask', () => sendRequestToAssistant(b.target, b.request, b.kind === 'response' ? b.message : null)) : null,
      btn('Copy the explanation', 'copy', () => { copyText(asText(it)); }, !ok),
      btn('Ask again (skips the saved answer)', 'refresh', () => ask(it, true), it.status === 'loading'),
      btn('Close (Esc)', 'x', close)),
    body);
  body.scrollTop = y;
}
