// AI privacy gate, UI side: the "Send to AI?" preview (src-tauri/src/aigate.rs asks for it before a
// call leaves the machine) and the status-bar indicator of the active rules.
//
// The preview shows the exact messages, with what Belchy already masked marked green and values that
// still look secret marked red — ticked red ones are replaced with [masked] before sending.
import { h, esc, toast } from './util.js';
import { icon } from './icons.js';
import { invoke, listen } from './api.js';
import { emit } from './store.js';

const queue = [];
let ui = null;

// ------------------------------------------------------------------------------- what to mark

const MASKED = /\[(?:hidden|vault secret|masked|jwt|token|redacted|secret)\]/gi;
const SECRET_RES = [
  /eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*/g, // JWT
  /\bAKIA[0-9A-Z]{16}\b/g, // AWS access key id
  /\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{10,}\b/g, // Stripe-style
  /\bsk-[A-Za-z0-9_-]{20,}\b/g, // OpenAI-style
  /\bgh[pousr]_[A-Za-z0-9]{30,}\b/g, // GitHub
  /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/g, // Slack
  /\bAIza[0-9A-Za-z_-]{35}\b/g, // Google API key
];
const KV_SECRET = /\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|token|session(?:id)?|sessid|sid|auth)["']?\s*[:=]\s*["']?([^\s"'&;,}{<>\]\[]{6,})/gi;
const BEARER = /\b(?:Bearer|Basic)\s+([A-Za-z0-9._~+/-]{12,}=*)/g;
const LONG = /\b[A-Za-z0-9_-]{32,}\b/g;

/** Values in `text` that still look like secrets: [{ start, end, value }]. */
export function findSecrets(text) {
  const out = [];
  const add = (start, value) => {
    if (!value || /^\[.*\]$/.test(value) || /^(?:true|false|null|undefined)$/i.test(value)) return;
    const end = start + value.length;
    if (out.some((o) => start < o.end && end > o.start)) return;
    out.push({ start, end, value });
  };
  for (const re of SECRET_RES) for (const m of text.matchAll(re)) add(m.index, m[0]);
  for (const m of text.matchAll(BEARER)) add(m.index + m[0].length - m[1].length, m[1]);
  for (const m of text.matchAll(KV_SECRET)) add(m.index + m[0].length - m[1].length, m[1]);
  for (const m of text.matchAll(LONG)) {
    const v = m[0];
    if (/\d/.test(v) && /[A-Za-z]/.test(v) && !/^[a-z]+(?:[-_][a-z]+)+$/i.test(v)) add(m.index, v);
  }
  return out.sort((a, b) => a.start - b.start);
}

function masks(text) {
  return [...text.matchAll(MASKED)].map((m) => ({ start: m.index, end: m.index + m[0].length }));
}

/** HTML for one message: masked markers green, secrets red (ticked = will be masked). */
function marked(text, secrets, off) {
  const spans = [...masks(text).map((m) => ({ ...m, kind: 'm' })), ...secrets.map((s) => ({ ...s, kind: 's' }))].sort((a, b) => a.start - b.start);
  let out = '';
  let at = 0;
  for (const s of spans) {
    if (s.start < at) continue;
    out += esc(text.slice(at, s.start));
    const v = text.slice(s.start, s.end);
    out += s.kind === 'm'
      ? `<mark class="gate-m" title="Masked by Belchy">${esc(v)}</mark>`
      : `<mark class="gate-s${off.has(v) ? ' off' : ''}" data-v="${esc(v)}" title="${off.has(v) ? 'Will be sent as is — click to mask it' : 'Looks secret — will be replaced with [masked]. Click to send it as is'}">${esc(v)}</mark>`;
    at = s.end;
  }
  return out + esc(text.slice(at));
}

const HOST_RE = /\b(?:\d{1,3}\.){3}\d{1,3}\b|\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,24})\b/gi;
const FILEISH = /\.(?:js|mjs|css|png|jpe?g|gif|svg|ico|json|html?|php|aspx?|jsp|txt|xml|map|woff2?|ttf|py|rs|go|java|rb|yaml|yml|md)$/i;

function hostsIn(text) {
  const s = new Set();
  for (const m of text.matchAll(HOST_RE)) if (!FILEISH.test(m[0])) s.add(m[0].toLowerCase());
  return [...s];
}

// ------------------------------------------------------------------------------- the preview

function showNext() {
  if (ui || !queue.length) return;
  const p = queue[0];
  const off = new Set(); // secrets the user chose to send as is
  const texts = p.messages.map((m) => m.text || '');
  const secretsPer = texts.map(findSecrets);
  const allSecrets = [...new Set(secretsPer.flat().map((s) => s.value))];
  const maskedCount = texts.reduce((n, t) => n + masks(t).length, 0);
  const hosts = [...new Set(texts.flatMap(hostsIn))].slice(0, 12);
  const jobName = { chat: 'Chat', passive: 'Passive', agent: 'Agent' }[p.job] || p.job;

  const list = h('div', { class: 'gate-msgs' });
  const paint = () => {
    list.replaceChildren();
    p.messages.forEach((m, i) => {
      const long = m.role === 'system' && texts[i].length > 700;
      const pre = h('pre', { class: 'gate-text' + (long ? ' folded' : ''), html: marked(texts[i], secretsPer[i], off) });
      const more = long ? h('button', { class: 'btn ghost sm', onclick: () => { pre.classList.toggle('folded'); more.textContent = pre.classList.contains('folded') ? 'Show all' : 'Fold'; } }, 'Show all') : null;
      list.append(h('div', { class: 'gate-msg' },
        h('div', { class: 'gate-role' }, h('span', { class: 'gate-role-n' }, m.role), h('span', { class: 'faint' }, `${texts[i].length.toLocaleString()} chars`), h('span', { class: 'spacer' }), more),
        pre));
    });
    if (p.tools?.length) list.append(h('div', { class: 'gate-tools faint' }, `+ ${p.tools.length} tool definition${p.tools.length === 1 ? '' : 's'} (names and parameter schemas only): ${p.tools.join(', ')}`));
    sum.textContent = allSecrets.length ? `${allSecrets.length - [...off].filter((v) => allSecrets.includes(v)).length} of ${allSecrets.length} flagged value${allSecrets.length === 1 ? '' : 's'} will be masked` : '';
  };
  list.addEventListener('click', (e) => {
    const m = e.target.closest('mark.gate-s');
    if (!m) return;
    const v = m.dataset.v;
    off.has(v) ? off.delete(v) : off.add(v);
    paint();
  });

  const sum = h('span', { class: 'gate-sum' });
  const decide = async (action) => {
    const redact = action === 'deny' ? [] : allSecrets.filter((v) => !off.has(v));
    close(); // first: the backend's ai-gate-done for this id can arrive before the answer call returns
    try {
      await invoke('ai_gate_answer', { id: p.id, decision: { action, redact } });
    } catch (e) {
      toast(String(e), 'error');
    }
  };
  const sendBtn = h('button', { class: 'btn primary', onclick: () => decide('send') }, h('span', { html: icon('send') }), 'Send');
  const allowBtn = h('button', { class: 'btn', title: `Send, and don't preview ${jobName} calls again until the project changes`, onclick: () => decide('allow_job') }, `Send · don't ask again for ${jobName}`);
  const denyBtn = h('button', { class: 'btn ghost', onclick: () => decide('deny') }, "Don't send");
  const count = h('span', { class: 'gate-q faint' });
  const head = h('div', { class: 'gate-head' },
    h('span', { class: 'gate-ic', html: icon('lock') }),
    h('div', { class: 'gate-title' }, h('b', {}, 'Send to AI?'), h('span', { class: 'faint' }, p.job_label)),
    h('span', { class: 'spacer' }), count);
  const facts = h('div', { class: 'gate-facts' },
    h('span', { class: 'mono' }, p.model || '—'),
    h('span', { class: 'mono faint' }, p.host || ''),
    h('span', { class: 'tag ' + (p.local ? 'green' : 'red'), title: p.local ? 'This machine or the local network' : 'Leaves your network' }, p.local ? 'local' : 'cloud'),
    h('span', { class: 'faint' }, `${p.chars.toLocaleString()} chars ≈ ${p.tokens.toLocaleString()} tokens`),
    h('span', {}, h('mark', { class: 'gate-m' }, 'green'), ` masked by Belchy: ${maskedCount}`),
    allSecrets.length ? h('span', {}, h('mark', { class: 'gate-s' }, 'red'), ` look secret: ${allSecrets.length} (click one to send it as is)`) : h('span', { class: 'faint' }, 'nothing else looks secret'));
  const hostLine = hosts.length ? h('div', { class: 'gate-hosts' }, h('span', { class: 'faint' }, 'Hosts mentioned:'), ...hosts.map((x) => h('span', { class: 'mono gate-host' }, x)), h('button', { class: 'btn ghost sm', title: 'Open the AI privacy settings to add never-send rules', onclick: () => { emit('ai-privacy:open'); } }, 'Never-send rules…')) : null;
  const foot = h('div', { class: 'gate-foot' }, sum, h('span', { class: 'spacer' }),
    h('span', { class: 'faint gate-keys', html: '<kbd>Esc</kbd> don’t send · <kbd>Enter</kbd> send' }), denyBtn, allowBtn, sendBtn);
  const box = h('div', { class: 'gate', role: 'dialog', 'aria-label': 'AI privacy preview' }, head, facts, hostLine, list, foot);
  const overlay = h('div', { class: 'gate-overlay' }, box);
  const onKey = (e) => {
    if (!ui) return;
    if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); decide('deny'); }
    else if (e.key === 'Enter' && !e.ctrlKey && !e.metaKey && !e.shiftKey && (e.target === sendBtn || e.target.tagName !== 'BUTTON')) { e.preventDefault(); e.stopPropagation(); decide('send'); }
  };
  addEventListener('keydown', onKey, true);
  document.body.append(overlay);
  const close = () => {
    if (!ui || ui.id !== p.id) return;
    removeEventListener('keydown', onKey, true);
    overlay.remove();
    ui = null;
    queue.shift();
    showNext();
  };
  ui = { id: p.id, close, count };
  updateCount();
  paint();
  sendBtn.focus();
}

function updateCount() {
  if (ui) ui.count.textContent = queue.length > 1 ? `1 of ${queue.length} waiting` : '';
}

function add(p) {
  if (!p || queue.some((q) => q.id === p.id)) return;
  queue.push(p);
  if (ui) updateCount();
  else showNext();
}

function drop(id) {
  if (ui && ui.id === id) {
    toast('The AI call was cancelled or timed out — nothing was sent', 'info', 3000);
    ui.close();
    return;
  }
  const i = queue.findIndex((q) => q.id === id);
  if (i >= 0) queue.splice(i, 1);
  updateCount();
}

// ------------------------------------------------------------------------------- status bar

export async function refreshPrivacyBadge() {
  const el = document.getElementById('sb-ai');
  if (!el) return;
  let v;
  try {
    v = await invoke('ai_privacy_get');
  } catch {
    return;
  }
  const e = v.effective;
  const parts = [];
  if (e.ai_off) parts.push('off for this project');
  else {
    if (e.local_only) parts.push('local only');
    if (e.preview !== 'off') parts.push(e.preview === 'always' ? 'preview all' : 'preview cloud');
    if (e.never_hosts.length) parts.push(`${e.never_hosts.length} host${e.never_hosts.length === 1 ? '' : 's'} never sent`);
  }
  el.hidden = !parts.length;
  el.classList.toggle('strict', e.ai_off || e.local_only);
  el.replaceChildren(h('span', { html: icon('lock') }), `AI: ${parts.join(' · ')}`);
  el.title = 'AI privacy rules in force — click to change them (Assistant › AI privacy)';
}

export function initAiGate() {
  listen('ai-gate', (p) => add(p));
  listen('ai-gate-done', (p) => drop(p?.id));
  listen('ai-privacy-changed', () => refreshPrivacyBadge());
  invoke('ai_gate_pending').then((l) => (l || []).forEach(add)).catch(() => {});
  document.getElementById('sb-ai')?.addEventListener('click', () => emit('ai-privacy:open'));
  refreshPrivacyBadge();
}
