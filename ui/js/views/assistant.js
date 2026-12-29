// AI Assistant: chat with an LLM (OpenAI / ChatGPT, DeepSeek, Ollama, LM Studio or any OpenAI-
// compatible endpoint) that can read Belchy's traffic through tools. Guide mode only advises
// (and writes ready-to-send requests); Agent mode also sends requests itself — every one lands in
// History (magenta) and appears here as a live step, optionally approved one by one.
// The panel on the right (provider, limits, notes, privacy, usage) is aipanel.js.
import { h, esc, toast, statusClass, contextMenu, confirmDialog, formDialog, modal, split, copyText, debounce } from '../util.js';
import { iconEl } from '../icons.js';
import { invoke, listen } from '../api.js';
import { on, emit, state } from '../store.js';
import { pget, pset } from '../pstore.js';
import { createMessagePane } from '../editor.js';
import { highlightHttp, highlightCode } from '../highlight.js';
import { sendRequestToRepeater, sendToAssistant, addToScope, draftCheck, saveText } from '../actions.js';
import { createPanel, fmtTok, fmtUsd, scopeHosts } from '../aipanel.js';

const MAX_CHATS = 40;
const MAX_ATTACH_CHARS = 9000;

let chats = [];
let cur = null;
let running = null; // { run, chat, box, bubble, text, reasoning, cards, approvals, requests, … }
let attachments = [];
let editing = null; // the index of the user message being written again
let find = '';
let root, view, panel, chatListEl, findEl, logEl, jumpBtn, inputEl, sendBtn, chipsEl, editBar, modeSeg, modelPill, liveBtn, panelBtn, statusEl, footLeft, footRight;
// Auto-scroll "sticks" to the bottom only while the user is already there. Once they scroll up to
// read history, it stays put (even as the agent keeps streaming) until they scroll back down.
let stickBottom = true;

// ---------------------------------------------------------------------------- persistence

function persist() {
  const keep = chats.length <= MAX_CHATS ? chats : [...chats].sort((a, b) => (b.pin ? 1 : 0) - (a.pin ? 1 : 0) || (b.updated || 0) - (a.updated || 0)).slice(0, MAX_CHATS);
  pset('assistant', { chats: keep, current: cur ? cur.id : null });
}

function newChat(mode) {
  let m = mode;
  if (!m) { try { m = localStorage.getItem('belchy.ai.mode') || 'guide'; } catch { m = 'guide'; } }
  const c = { id: 'c' + Date.now().toString(36) + Math.random().toString(36).slice(2, 6), title: 'New chat', mode: m, messages: [], created: Date.now(), updated: Date.now() };
  chats.unshift(c);
  return c;
}

/** Keeps what was typed with the chat it was typed in. */
function stashDraft() {
  if (cur && editing == null) cur.draft = inputEl.value;
}

function selectChat(c) {
  if (c !== cur) {
    stashDraft();
    editing = null;
    cur = c;
    inputEl.value = c.draft || '';
  }
  persist();
  renderChats();
  renderMode();
  renderEditBar();
  renderLog(true);
  autoGrow();
  inputEl.focus();
}

function startChat() {
  // one empty chat is enough
  const empty = chats.find((c) => !c.messages.length && !c.draft);
  selectChat(empty && empty !== cur ? empty : cur && !cur.messages.length ? cur : newChat());
}

// ---------------------------------------------------------------------------- markdown (safe)

function inline(s) {
  // s is already HTML-escaped
  return s
    .replace(/`([^`]+)`/g, (_, c) => `<code>${c}</code>`)
    .replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>')
    .replace(/(^|[^*\w])\*([^*\n]+)\*(?!\w)/g, '$1<em>$2</em>')
    .replace(/\[([^\]]+)\]\((https?:\/\/[^)\s]+)\)/g, (_, t, u) => `<a class="ai-link" data-url="${u}" title="${u}">${t}</a>`)
    .replace(/(^|[\s(])#(\d{1,7})\b/g, (_, p, id) => `${p}<a class="ai-hid" data-id="${id}" title="Open history item #${id}">#${id}</a>`);
}

function looksLikeRequest(code) {
  return /^[A-Z]{3,10} \S+ HTTP\/[\d.]+\s*$/m.test(code.split('\n')[0] || '');
}

function renderText(container, text) {
  const lines = text.split('\n');
  let html = '';
  let i = 0;
  let para = [];
  const flush = () => { if (para.length) { html += `<p>${para.map((l) => inline(esc(l))).join('<br>')}</p>`; para = []; } };
  while (i < lines.length) {
    const l = lines[i];
    let m;
    if (!l.trim()) { flush(); i++; continue; }
    if ((m = /^(#{1,4})\s+(.*)$/.exec(l))) { flush(); const n = Math.min(4, m[1].length + 2); html += `<h${n}>${inline(esc(m[2]))}</h${n}>`; i++; continue; }
    if (/^\s*(---|\*\*\*)\s*$/.test(l)) { flush(); html += '<hr>'; i++; continue; }
    if (/^\s*>/.test(l)) {
      flush();
      const q = [];
      while (i < lines.length && /^\s*>/.test(lines[i])) q.push(lines[i++].replace(/^\s*>\s?/, ''));
      html += `<blockquote>${q.map((x) => inline(esc(x))).join('<br>')}</blockquote>`;
      continue;
    }
    if (/^\s*\|.*\|\s*$/.test(l) && i + 1 < lines.length && /^\s*\|?\s*:?-{2,}/.test(lines[i + 1])) {
      flush();
      const cells = (row) => row.trim().replace(/^\||\|$/g, '').split('|').map((c) => inline(esc(c.trim())));
      const head = cells(l);
      i += 2;
      let body = '';
      while (i < lines.length && /^\s*\|/.test(lines[i])) body += `<tr>${cells(lines[i++]).map((c) => `<td>${c}</td>`).join('')}</tr>`;
      html += `<div class="ai-table-wrap"><table class="ai-table"><thead><tr>${head.map((c) => `<th>${c}</th>`).join('')}</tr></thead><tbody>${body}</tbody></table></div>`;
      continue;
    }
    if (/^\s*([-*+]|\d+[.)])\s+/.test(l)) {
      flush();
      const ordered = /^\s*\d+[.)]/.test(l);
      let items = '';
      while (i < lines.length && /^\s*([-*+]|\d+[.)])\s+/.test(lines[i])) {
        const indent = /^\s{2,}/.test(lines[i]);
        items += `<li${indent ? ' class="sub"' : ''}>${inline(esc(lines[i].replace(/^\s*([-*+]|\d+[.)])\s+/, '')))}</li>`;
        i++;
        // continuation lines of a list item
        while (i < lines.length && /^\s{2,}\S/.test(lines[i]) && !/^\s*([-*+]|\d+[.)])\s+/.test(lines[i])) items = items.replace(/<\/li>$/, ' ' + inline(esc(lines[i++].trim())) + '</li>');
      }
      html += ordered ? `<ol>${items}</ol>` : `<ul>${items}</ul>`;
      continue;
    }
    para.push(l);
    i++;
  }
  flush();
  container.insertAdjacentHTML('beforeend', html);
}

function codeBlock(lang, code, open) {
  const isReq = (lang === 'http' || lang === '') && looksLikeRequest(code);
  const isCheck = /^(yaml|yml|)$/.test(lang) && /^id:\s*\S+/m.test(code) && /^match:/m.test(code) && /^type:\s*(passive|active)/m.test(code);
  const openCheck = () => {
    emit('navigate', 'checks');
    emit('checks:draft', { yaml: code, name: (/^name:\s*(.+)$/m.exec(code) || [])[1] || '', valid: true, matched: null, note: 'Check from the Assistant.' });
  };
  const pre = h('pre', { class: 'ai-pre' });
  try {
    pre.innerHTML = isReq || lang === 'http' ? highlightHttp(code) : lang ? highlightCode(code, lang) : esc(code);
  } catch { pre.textContent = code; }
  return h('div', { class: 'ai-code' + (open ? ' streaming' : '') },
    h('div', { class: 'ai-code-head' },
      h('span', { class: 'ai-code-lang' }, isReq ? 'HTTP request' : isCheck ? 'Belchy check' : lang || 'code'),
      h('div', { class: 'spacer' }),
      isReq && h('button', { class: 'btn sm primary', title: 'Open this request in a new Repeater tab', onclick: () => toRepeater(code) }, iconEl('repeater'), 'Send to Repeater'),
      isCheck && h('button', { class: 'btn sm primary', title: 'Open this check in the Checks editor (review, then Save)', onclick: openCheck }, iconEl('shieldcheck'), 'Open in Checks'),
      h('button', { class: 'btn sm ghost', title: 'Copy', onclick: () => { copyText(code); toast('Copied', 'ok', 1200); } }, iconEl('copy'))),
    pre);
}

function renderMarkdown(container, text) {
  container.textContent = '';
  const re = /```([\w-]*)[^\n]*\n?([\s\S]*?)(```|$)/g;
  let last = 0;
  let m;
  while ((m = re.exec(text))) {
    if (m.index > last) renderText(container, text.slice(last, m.index));
    container.append(codeBlock(m[1].toLowerCase(), m[2].replace(/\n$/, ''), m[3] !== '```'));
    last = re.lastIndex;
    if (m[0] === '') { re.lastIndex++; }
  }
  if (last < text.length) renderText(container, text.slice(last));
}

// ---------------------------------------------------------------------------- helpers

function targetFromRequest(text) {
  const first = (text.split('\n')[0] || '').trim();
  const abs = /^\S+\s+(https?):\/\/([^/\s:]+)(?::(\d+))?/i.exec(first);
  if (abs) { const tls = abs[1].toLowerCase() === 'https'; return { host: abs[2], port: abs[3] ? +abs[3] : tls ? 443 : 80, tls }; }
  const hm = /^host:\s*([^\s:]+)(?::(\d+))?\s*$/im.exec(text);
  if (!hm) return null;
  const host = hm[1];
  const port = hm[2] ? +hm[2] : null;
  const seen = state.rows.find((r) => r.host === host && (port == null || r.port === port));
  if (seen) return { host, port: seen.port, tls: seen.tls };
  const tls = port !== 80;
  return { host, port: port || (tls ? 443 : 80), tls };
}

function toRepeater(code) {
  const t = targetFromRequest(code);
  if (!t) return toast('No Host header in this request', 'error');
  const text = code.endsWith('\n\n') || /\n\n[\s\S]/.test(code) ? code : code.replace(/\n*$/, '\n\n');
  sendRequestToRepeater(t, text);
  toast('Sent to Repeater', 'ok', 1600);
}

async function openHistoryItem(id) {
  let e;
  try { e = await invoke('history_get', { id: +id }); } catch (err) { return toast(String(err), 'error'); }
  if (!e) return toast(`History item #${id} not found`, 'error');
  const req = createMessagePane({ title: 'Request', storeKey: 'ai-hist-req' });
  const resp = createMessagePane({ title: 'Response', storeKey: 'ai-hist-resp', renderable: true });
  req.setMessage(e.request);
  if (e.response) resp.setMessage(e.response, { reflectFrom: e.request.raw });
  const body = h('div', { class: 'ai-hist-modal' }, split([req.el, resp.el], { dir: 'h', key: 'ai-hist' }));
  modal({
    title: `#${id}  ${e.summary.method} ${e.url}`,
    width: 1100,
    body,
    actions: [
      { label: 'Send to Repeater', cls: 'primary', action: (c) => { sendRequestToRepeater(e.target, e.request.raw); c(); } },
      { label: 'Close', action: (c) => c() },
    ],
  });
}

function relTime(ms) {
  const s = Math.max(0, (Date.now() - ms) / 1000);
  if (s < 60) return 'just now';
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return new Date(ms).toLocaleDateString();
}


// ---------------------------------------------------------------------------- tool cards

const TOOL_LABEL = {
  search_history: (a) => ['search', `Searched history${a.query ? ` for “${a.query}”` : ''}${a.host ? ` on ${a.host}` : ''}`],
  get_request: (a) => ['file', `Read request #${a.id ?? '?'}`],
  site_map: (a) => ['sitemap', `Read the site map${a.host ? ` for ${a.host}` : ''}`],
  list_issues: () => ['shieldcheck', 'Listed issues'],
  get_scope: () => ['scope', 'Checked the scope'],
  js_recon: (a) => ['search', `Read JS recon${a.host ? ` for ${a.host}` : ''}`],
  report_finding: (a) => ['bug', `Reported: ${a.title || 'finding'}`],
  param_inventory: (a) => ['list', `Read the parameter inventory${a.flag ? ` (${a.flag})` : ''}${a.location ? ` · ${a.location}` : ''}${a.name ? ` · “${a.name}”` : ''}`],
  save_check: (a) => ['shieldcheck', `Saved a check${(/^id:\s*(\S+)/m.exec(a.yaml || '') || [])[1] ? `: ${/^id:\s*(\S+)/m.exec(a.yaml)[1]}` : ''}`],
};

function toolCard(call) {
  const name = call.function ? call.function.name : call.name;
  let args = call.args;
  if (args === undefined) { try { args = JSON.parse(call.function.arguments || '{}'); } catch { args = {}; } }
  args = args || {};
  const card = h('div', { class: 'ai-tool pending', 'data-name': name });
  card._name = name;
  card._args = args;
  if (name === 'http_request') {
    const method = (args.method || 'GET').toUpperCase();
    card.classList.add('ai-req');
    const meta = h('span', { class: 'ai-tool-meta' }, h('span', { class: 'ai-spin' }));
    const head = h('div', { class: 'ai-tool-head', onclick: () => toggleReq(card) },
      h('span', { class: `ai-method m-${method.toLowerCase()}` }, method),
      h('span', { class: 'ai-url', title: args.url || '' }, args.url || ''),
      args.note ? h('span', { class: 'ai-note' }, args.note) : null,
      h('div', { class: 'spacer' }), meta, iconEl('chevron', 'ai-chev'));
    card._meta = meta;
    card.append(head, h('div', { class: 'ai-tool-body' }));
    return card;
  }
  const [ic, label] = (TOOL_LABEL[name] || (() => ['wand', name]))(args);
  const meta = h('span', { class: 'ai-tool-meta' }, h('span', { class: 'ai-spin' }));
  const body = h('div', { class: 'ai-tool-body' });
  const head = h('div', { class: 'ai-tool-head', onclick: () => card.classList.toggle('open') }, iconEl(ic), h('span', { class: 'ai-tool-label' }, label), h('div', { class: 'spacer' }), meta, iconEl('chevron', 'ai-chev'));
  card._meta = meta;
  card.append(head, body);
  if (Object.keys(args).length) body.append(h('div', { class: 'ai-kv-title' }, 'Arguments'), h('pre', { class: 'ai-json' }, JSON.stringify(args, null, 2)));
  return card;
}

function fillToolCard(card, result) {
  if (!card) return;
  card.classList.remove('pending');
  card._result = result;
  const meta = card._meta;
  meta.textContent = '';
  const body = card.querySelector('.ai-tool-body');
  const r = result || {};
  if (card._name === 'http_request') {
    if (r.error) {
      card.classList.add('err');
      meta.append(h('span', { class: 'ai-chip red' }, r.declined ? 'declined' : r.blocked === 'scope' ? 'out of scope' : 'error'));
      body.textContent = '';
      body.append(h('div', { class: 'ai-tool-err' }, r.error));
      if (r.blocked === 'scope' && r.host) {
        body.append(h('div', { class: 'row', style: { gap: '8px', marginTop: '8px' } },
          h('button', { class: 'btn sm primary', onclick: async (e) => { e.stopPropagation(); await addToScope(r.host); toast('Added — tell the assistant to continue', 'ok'); } }, iconEl('plus'), `Add ${r.host} to scope`)));
        card.classList.add('open');
      }
    } else {
      meta.append(...[
        h('span', { class: `ai-chip status ${statusClass(r.status)}` }, String(r.status)),
        h('span', { class: 'ai-dim' }, `${r.time_ms} ms`),
        h('span', { class: 'ai-dim' }, fmtLen(r.length)),
        r.history_id != null ? h('a', { class: 'ai-hid', 'data-id': r.history_id, title: 'Open in a viewer' }, `#${r.history_id}`) : null].filter(Boolean));
      card._historyId = r.history_id;
    }
    return;
  }
  if (r.error) {
    card.classList.add('err');
    meta.append(h('span', { class: 'ai-chip red' }, 'error'));
    body.append(h('div', { class: 'ai-tool-err' }, r.error));
    return;
  }
  let summary = '';
  switch (card._name) {
    case 'search_history': summary = `${r.total} match${r.total === 1 ? '' : 'es'}`; break;
    case 'get_request': summary = r.status != null ? String(r.status) : 'no response'; break;
    case 'site_map': summary = `${(r.hosts || []).length} host${(r.hosts || []).length === 1 ? '' : 's'} · ${(r.hosts || []).reduce((n, x) => n + (x.endpoint_count || 0), 0)} endpoints`; break;
    case 'list_issues': summary = `${r.total} issue${r.total === 1 ? '' : 's'}`; break;
    case 'get_scope': summary = (r.scope || []).length ? (r.scope || []).join(', ') : 'empty'; break;
    case 'js_recon': summary = `${(r.endpoints || []).length} endpoints · ${(r.secrets || []).length} secrets`; break;
    case 'report_finding': summary = (card._args.severity || 'info'); break;
    case 'param_inventory': summary = `${r.matching} of ${r.total_params} params`; break;
    case 'save_check': summary = r.ok ? `${r.type} · ${r.verified_on_evidence === true ? 'verified on evidence' : 'saved'}` : ''; break;
  }
  if (card._name === 'report_finding') {
    meta.append(h('span', { class: `ai-chip sev-${(card._args.severity || 'info').toLowerCase()}` }, summary));
    if (r.issue_id != null) meta.prepend(h('button', { class: 'btn sm', title: 'Have the AI write a YAML check from this finding', onclick: (e) => { e.stopPropagation(); draftCheck({ issueId: r.issue_id, title: card._args.title }); } }, 'Turn into check'));
  } else if (summary) meta.append(h('span', { class: 'ai-dim' }, summary));
  if (card._name === 'search_history' && Array.isArray(r.items) && r.items.length) {
    body.append(h('div', { class: 'ai-kv-title' }, 'Results'), h('div', { class: 'ai-hits' }, r.items.slice(0, 60).map((it) =>
      h('div', { class: 'ai-hit', onclick: () => openHistoryItem(it.id) },
        h('span', { class: 'ai-hid-plain' }, `#${it.id}`), h('span', { class: `ai-method m-${String(it.method).toLowerCase()}` }, it.method),
        h('span', { class: 'ai-url' }, it.url), h('span', { class: `ai-chip status ${statusClass(it.status)}` }, it.status ?? '—')))));
  } else {
    body.append(h('div', { class: 'ai-kv-title' }, 'Result'), h('pre', { class: 'ai-json' }, JSON.stringify(r, null, 2).slice(0, 20000)));
  }
}

function fmtLen(n) {
  if (n == null) return '';
  return n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(1)} MB`;
}

async function toggleReq(card) {
  const open = card.classList.toggle('open');
  if (!open || card._loaded || card._historyId == null) return;
  card._loaded = true;
  const body = card.querySelector('.ai-tool-body');
  body.textContent = '';
  let e;
  try { e = await invoke('history_get', { id: card._historyId }); } catch { e = null; }
  if (!e) { body.append(h('div', { class: 'ai-tool-err' }, 'This request is no longer in History.')); return; }
  const req = createMessagePane({ title: 'Request', storeKey: 'ai-req' });
  const resp = createMessagePane({ title: 'Response', storeKey: 'ai-resp', renderable: true });
  req.setMessage(e.request);
  if (e.response) resp.setMessage(e.response, { reflectFrom: e.request.raw });
  body.append(
    h('div', { class: 'ai-req-panes' }, split([req.el, resp.el], { dir: 'h', key: 'ai-req-split' })),
    h('div', { class: 'row', style: { gap: '8px', marginTop: '8px' } },
      h('button', { class: 'btn sm', onclick: () => sendRequestToRepeater(e.target, e.request.raw) }, iconEl('repeater'), 'Send to Repeater'),
      h('button', { class: 'btn sm', onclick: () => openHistoryItem(card._historyId) }, iconEl('external'), 'Open larger')));
}

function approvalCard(ev) {
  const decide = async (decision) => {
    for (const b of card.querySelectorAll('button')) b.disabled = true;
    try { await invoke('assistant_approve', { run: ev.run, id: ev.id, decision }); } catch (e) { toast(String(e), 'error'); }
  };
  const pre = h('pre', { class: 'ai-pre' });
  try { pre.innerHTML = highlightHttp(ev.request || ''); } catch { pre.textContent = ev.request || ''; }
  const card = h('div', { class: 'ai-approve', 'data-id': ev.id },
    h('div', { class: 'ai-approve-head' }, iconEl('alert'), h('span', {}, 'The assistant wants to send this request'), ev.note ? h('span', { class: 'ai-note' }, `— ${ev.note}`) : null),
    pre,
    h('div', { class: 'ai-approve-actions' },
      h('button', { class: 'btn sm primary', onclick: () => decide('allow') }, iconEl('check'), 'Allow'),
      h('button', { class: 'btn sm', onclick: () => decide('all'), title: "Allow this and every further request in this run" }, 'Allow all this run'),
      h('button', { class: 'btn sm danger', onclick: () => decide('deny') }, iconEl('x'), 'Deny'),
      h('div', { class: 'spacer' }),
      h('span', { class: 'ai-dim ai-approve-state' }, 'waiting for you…')));
  return card;
}

// ---------------------------------------------------------------------------- steps

/** Look-ups and requests in a row, as one list. Long ones fold to a line that sums them up. */
function stepsGroup(live) {
  const list = h('div', { class: 'ai-steps-list' });
  const label = h('span', { class: 'ai-steps-label' });
  const hint = h('span', { class: 'ai-dim' });
  const head = h('button', { class: 'ai-steps-head', type: 'button', onclick: () => { g.classList.toggle('open'); update(); } }, iconEl('chevron', 'ai-chev'), label, h('span', { class: 'spacer' }), hint);
  const g = h('div', { class: 'ai-steps' + (live ? ' live' : '') }, head, list);
  const update = () => {
    const cards = [...list.children].filter((x) => x._name);
    const sent = cards.filter((x) => x._name === 'http_request').length;
    const bad = cards.filter((x) => x.classList.contains('err')).length;
    const reads = cards.length - sent;
    const some = [sent ? `${sent} request${sent === 1 ? '' : 's'}` : '', reads ? `${reads} look-up${reads === 1 ? '' : 's'}` : '', bad ? `${bad} failed` : ''].filter(Boolean);
    label.textContent = some.join(' · ') || 'Reasoning';
    g.classList.toggle('few', list.children.length <= (g.classList.contains('live') ? 3 : 4));
    hint.textContent = g.classList.contains('open') ? 'Show less' : g.classList.contains('live') ? 'Show all' : 'Show steps';
  };
  g.add = (el) => { list.append(el); update(); };
  g.update = update;
  g.finish = (fold) => {
    g.classList.remove('live');
    if (!fold || list.querySelector('.ai-tool.open')) g.classList.add('open');
    update();
  };
  return g;
}

/** Findings and saved checks stand on their own; everything else joins the list above it. */
function addStep(content, el, live) {
  if (el._name === 'report_finding' || el._name === 'save_check') { content.append(el); return; }
  let g = content.lastElementChild;
  if (!g || !g.classList.contains('ai-steps')) { g = stepsGroup(live); content.append(g); }
  g.add(el);
}

// ---------------------------------------------------------------------------- chat log rendering

function bubble(role) {
  const content = h('div', { class: 'ai-content' });
  const el = h('div', { class: `ai-msg ${role}` },
    role === 'bot' ? h('div', { class: 'ai-avatar' }, iconEl('spark')) : null,
    h('div', { class: 'ai-body' }, content));
  el._content = content;
  return el;
}

function thinkBlock(text, live) {
  const pre = h('div', { class: 'ai-think-text' }, text);
  const d = h('details', { class: 'ai-think' + (live ? ' live' : '') }, h('summary', {}, live ? 'Thinking…' : 'Reasoning'), pre);
  d._pre = pre;
  return d;
}

const act = (icon, label, tip, fn) => h('button', { class: 'ai-act', type: 'button', title: tip, onclick: fn }, iconEl(icon), label);

/** Index of the user message that message `i` answers. */
function askedAt(chat, i) {
  while (i >= 0 && chat.messages[i].role !== 'user') i--;
  return i;
}

/** The line under an answer: what it took, copy, ask again. `from`..`to`: its messages. */
function answerFoot(chat, from, to) {
  const part = chat.messages.slice(from, to);
  const text = part.filter((m) => m.role === 'assistant' && m.content).map((m) => m.content).join('\n\n');
  const m = part.map((x) => x._meta).filter(Boolean).pop();
  const last = !chat.messages.slice(to).some((x) => x.role === 'user');
  const facts = m ? [m.model, m.ms >= 1000 ? fmtTime(m.ms) : '', m.requests ? `${m.requests} request${m.requests === 1 ? '' : 's'}` : '', m.tokens ? `${m.estimated ? '≈ ' : ''}${fmtTok(m.tokens)} tokens` : '', m.cost ? fmtUsd(m.cost) : ''].filter(Boolean) : [];
  return h('div', { class: 'ai-foot' + (last ? ' last' : '') },
    facts.length ? h('span', { class: 'ai-foot-meta', title: m.at ? new Date(m.at).toLocaleString() : '' }, facts.join(' · ')) : null,
    text ? act('copy', 'Copy', 'Copy this answer as Markdown', () => { copyText(text); toast('Answer copied', 'ok', 1400); }) : null,
    last ? act('refresh', 'Ask again', 'Replace this answer with a new one', () => askAgain(chat)) : null);
}

function userBubble(m, i) {
  const b = bubble('user');
  const text = m._display != null ? m._display : m.content;
  b._content.append(h('div', { class: 'ai-user-text' }, text));
  if (m._attach && m._attach.length) b._content.append(h('div', { class: 'ai-attached' }, m._attach.map((a) => h('span', { class: 'ai-chip-att' }, iconEl('file'), h('span', { class: 'ai-chip-t' }, a)))));
  b.title = m._at ? new Date(m._at).toLocaleString() : '';
  b.prepend(h('div', { class: 'ai-user-acts' },
    act('copy', '', 'Copy', () => { copyText(text); toast('Copied', 'ok', 1200); }),
    act('edit', '', 'Edit and send again', () => startEdit(i))));
  return b;
}

function noticeEl(m, last) {
  const error = m.kind === 'error';
  const t = m.text || '';
  const acts = [];
  if (last && !running) {
    if (error) acts.push(h('button', { class: 'btn sm', onclick: () => askAgain(cur) }, iconEl('refresh'), 'Try again'));
    else if (/step limit|^Stopped/.test(t)) acts.push(h('button', { class: 'btn sm', onclick: () => ask('Continue where you stopped.') }, iconEl('play'), 'Continue'));
  }
  if (error && /budget/i.test(t)) acts.push(h('button', { class: 'btn sm', onclick: () => panel.open('usage', 'usd') }, 'Raise the budget'));
  else if (error && /privacy|never-send|local models/i.test(t)) acts.push(h('button', { class: 'btn sm', onclick: () => panel.open('privacy') }, 'AI privacy'));
  else if (error && last) acts.push(h('button', { class: 'btn ghost sm', onclick: () => panel.open('setup', 'model') }, 'Provider settings'));
  return h('div', { class: `ai-notice ${m.kind || ''}` }, iconEl(error ? 'alert' : 'spark'), h('span', { class: 'ai-notice-t' }, t), acts.length ? h('div', { class: 'ai-notice-a' }, acts) : null);
}

function welcome() {
  const hosts = scopeHosts();
  const hist = state.rows.length;
  return h('div', { class: 'ai-welcome' },
    h('div', { class: 'ai-welcome-head' },
      h('div', { class: 'ai-welcome-title' }, 'New conversation'),
      h('div', { class: 'ai-welcome-meta' },
        `${hist.toLocaleString()} request${hist === 1 ? '' : 's'} in History`,
        h('span', { class: 'ai-sep' }, '·'),
        hosts.length ? `scope: ${hosts.slice(0, 3).join(', ')}${hosts.length > 3 ? ` +${hosts.length - 3}` : ''}` : 'scope is empty')),
    panel.cfg() && !panel.ready() && h('div', { class: 'ai-setup-hint' },
      h('span', {}, 'No model is set up yet. Add an OpenAI or DeepSeek key, or use a local Ollama or LM Studio server.'),
      h('button', { class: 'btn sm primary', onclick: () => panel.open('setup', 'provider') }, 'Set up')),
    h('div', { class: 'ai-sugg-label' }, 'Start with'),
    h('div', { class: 'ai-sugg' }, builtinPrompts().map((x) =>
      h('button', { class: 'ai-sugg-row', title: x.text, onclick: () => usePrompt(x) },
        iconEl(x.icon),
        h('span', { class: 'ai-sugg-title' }, x.title),
        h('span', { class: 'ai-sugg-text' }, x.text),
        h('span', { class: `ai-mode-tag ${x.mode}` }, x.mode)))));
}

function renderLog(toBottom = false) {
  const live = running && running.chat === cur;
  // a full rebuild resets the scroll position, so remember where the user was first
  const keep = toBottom || stickBottom;
  // only read when it is needed: reading it forces a layout (costly right as the page appears)
  const prevTop = keep || !cur || !cur.messages.length ? 0 : logEl.scrollTop;
  // reading inside the answer that just ended: its steps fold away above, so hold on to the end
  const box = keep ? null : logEl.querySelector('.ai-livebox');
  const below = box && box.firstElementChild && logEl.scrollTop > box.firstElementChild.offsetTop - logEl.offsetTop ? distFromBottom() : null;
  logEl.textContent = '';
  if (!cur || !cur.messages.length) {
    logEl.append(welcome());
    stickBottom = true;
    renderJump();
    return;
  }
  const cards = new Map();
  const all = cur.messages;
  let bot = null;
  let from = 0;
  const close = (to) => {
    if (!bot) return;
    bot.querySelectorAll('.ai-steps').forEach((g) => g.finish(true));
    if (!(live && to === all.length)) bot._content.append(answerFoot(cur, from, to));
    bot = null;
  };
  all.forEach((m, i) => {
    if (m.role === 'user') {
      close(i);
      logEl.append(userBubble(m, i));
    } else if (m.role === 'assistant') {
      if (!bot) { bot = bubble('bot'); from = i; logEl.append(bot); }
      const calls = m.tool_calls || [];
      if (m._reasoning) { const t = thinkBlock(m._reasoning, false); if (calls.length && !m.content) addStep(bot._content, t); else bot._content.append(t); }
      if (m.content) { const t = h('div', { class: 'ai-md' }); renderMarkdown(t, m.content); bot._content.append(t); }
      for (const c of calls) { const card = toolCard(c); cards.set(c.id, card); addStep(bot._content, card); }
    } else if (m.role === 'tool') {
      let r;
      try { r = JSON.parse(m.content); } catch { r = { error: m.content }; }
      fillToolCard(cards.get(m.tool_call_id), r);
    } else if (m.role === 'ui') {
      close(i);
      logEl.append(noticeEl(m, i === all.length - 1));
    }
  });
  close(all.length);
  if (live) logEl.append(running.box);
  if (keep) toBottomNow();
  else if (below != null) setTop(logEl.scrollHeight - logEl.clientHeight - below - footSpace());
  else setTop(prevTop); // preserve the reading position (and stay detached)
  renderJump();
}

/** What the line under the last answer added to the end of the log. */
function footSpace() {
  const f = logEl.querySelector('.ai-foot.last');
  return f && f.previousElementSibling ? f.getBoundingClientRect().bottom - f.previousElementSibling.getBoundingClientRect().bottom : 0;
}

// ---- follow-the-output scrolling -------------------------------------------------------------
// Decided by the DIRECTION the user scrolls, not by "how close to the bottom" they are: Chromium's
// wheel scrolling is smooth, so the first frames of an upward scroll only move a few pixels — a
// position threshold kept the log stuck and the next streamed chunk snapped it back down.
let lastTop = 0;
function setTop(v) { logEl.scrollTop = v; lastTop = logEl.scrollTop; } // programmatic: remember, so it isn't read as a user scroll
function toBottomNow() { stickBottom = true; setTop(logEl.scrollHeight); renderJump(); }
// follow the output only while attached; once the user scrolled up, leave them where they are
function stick() { if (stickBottom) setTop(logEl.scrollHeight); }
function distFromBottom() { return logEl.scrollHeight - logEl.scrollTop - logEl.clientHeight; }
function renderJump() { jumpBtn.hidden = stickBottom || !cur || !cur.messages.length; if (running && running.waiting) renderStatus(); }
function onLogScroll() {
  const top = logEl.scrollTop;
  // moved UP by the user (wheel, scrollbar drag, keys, touch) → detach. Our own scrolls only ever
  // go down, and a log that shrinks while at the bottom just clamps (distance stays ~0).
  if (top < lastTop - 1 && distFromBottom() > 2) stickBottom = false;
  // re-attach only when the user moves DOWN to the bottom. Never on position alone: scroll events
  // arrive asynchronously, and a stale one from our own follow-scroll can land right after the
  // user's first wheel notch up — reading "at the bottom" would re-attach and yank them back down.
  else if (top > lastTop + 1 && distFromBottom() <= 24) stickBottom = true;
  lastTop = top;
  renderJump();
}
// wheel down while already at the very bottom produces no scroll event: re-attach from the wheel too
function onLogWheel(e) {
  if (e.deltaY < 0 && logEl.scrollHeight > logEl.clientHeight + 2) stickBottom = false; // fires before the smooth-scroll animation even starts
  else if (e.deltaY > 0) requestAnimationFrame(() => { if (distFromBottom() <= 24) { stickBottom = true; renderJump(); } });
}

// ---------------------------------------------------------------------------- run events
// The running answer is built in its own box. It keeps filling while another chat is open and is
// put back when the user returns, so nothing (above all: no request waiting for an OK) gets lost.

function liveBubble() {
  if (!running.bubble) {
    running.bubble = bubble('bot');
    running.bubble.classList.add('live');
    running.mdEl = null;
    running.thinkEl = null;
    running.text = '';
    running.reasoning = '';
    running.box.append(running.bubble);
  }
  return running.bubble;
}

const paint = () => {
  if (!running || !running.bubble || running.painted) return;
  running.painted = true;
  requestAnimationFrame(() => {
    if (!running) return;
    running.painted = false;
    if (running.thinkEl) running.thinkEl._pre.textContent = running.reasoning;
    if (running.text) {
      if (!running.mdEl) { running.mdEl = h('div', { class: 'ai-md' }); running.bubble._content.append(running.mdEl); }
      renderMarkdown(running.mdEl, running.text);
    }
    if (running.chat === cur) stick();
  });
};

function endThinking() {
  if (!running.thinkEl) return;
  running.thinkEl.classList.remove('live');
  running.thinkEl._pre.textContent = running.reasoning;
  running.thinkEl.querySelector('summary').textContent = 'Reasoning';
}

function activity(text) {
  if (running.doing === text) return;
  running.doing = text;
  renderStatus();
}

function onEvent(ev) {
  if (!running || ev.run !== running.run) return;
  running.box.querySelector('.ai-typing')?.remove();
  switch (ev.kind) {
    case 'delta':
      liveBubble();
      endThinking();
      running.text += ev.text;
      activity('Writing the answer');
      paint();
      break;
    case 'reasoning':
      liveBubble();
      if (!running.thinkEl) { running.thinkEl = thinkBlock('', true); running.bubble._content.append(running.thinkEl); }
      running.reasoning += ev.text;
      activity('Thinking');
      paint();
      break;
    case 'step':
      running.step = ev.step;
      running.max = ev.max;
      break;
    case 'turn': {
      const b = liveBubble();
      const calls = ev.message.tool_calls || [];
      endThinking();
      if (running.text) {
        if (!running.mdEl) { running.mdEl = h('div', { class: 'ai-md' }); b._content.append(running.mdEl); }
        renderMarkdown(running.mdEl, running.text);
      } else if (running.thinkEl && calls.length) {
        const t = running.thinkEl;
        t.remove();
        addStep(b._content, t, true);
      }
      for (const c of calls) { const card = toolCard(c); running.cards.set(c.id, card); addStep(b._content, card, true); }
      // the next turn streams into the same visual reply
      running.mdEl = null; running.thinkEl = null; running.text = ''; running.reasoning = '';
      activity(calls.length ? 'Working' : 'Finishing');
      break;
    }
    case 'tool_call': {
      const card = running.cards.get(ev.id);
      if (card) activity(ev.name === 'http_request' ? `Sending ${(card._args.method || 'GET').toUpperCase()} ${card._args.url || ''}` : (card.querySelector('.ai-tool-label')?.textContent || ev.name));
      break;
    }
    case 'tool_result': {
      const card = running.cards.get(ev.id);
      fillToolCard(card, ev.result);
      card?.closest('.ai-steps')?.update();
      if (ev.name === 'http_request' && !ev.result.error) running.requests++;
      if (ev.name === 'report_finding' && !ev.result.error) toast('The assistant reported a finding', 'ok');
      if (ev.name === 'save_check' && ev.result.ok) { emit('checks-changed'); toast(`The assistant saved check ${ev.result.id}`, 'ok'); }
      activity('Thinking');
      break;
    }
    case 'approve': {
      const card = approvalCard(ev);
      running.approvals.set(ev.id, card);
      running.waiting = ev;
      running.box.append(card);
      renderStatus();
      renderChats();
      if (!root.classList.contains('active') || running.chat !== cur) toast(`The assistant asks before sending ${ev.method} ${ev.url}`, 'info', 9000, { label: 'Show', onClick: showWaiting });
      break;
    }
    case 'approved': {
      const card = running.approvals.get(ev.id);
      running.waiting = null;
      if (card) {
        card.classList.add('done', ev.decision === 'deny' ? 'denied' : 'allowed');
        card.querySelector('.ai-approve-state').textContent = ev.decision === 'deny' ? 'denied' : ev.decision === 'all' ? 'allowed (and all further)' : 'allowed';
        setTimeout(() => card.remove(), ev.decision === 'deny' ? 2500 : 900);
      }
      renderStatus();
      renderChats();
      break;
    }
    case 'notice':
      running.notices.push(ev.text);
      break;
  }
  if (running.chat === cur) stick();
}

function showWaiting() {
  if (!running) return;
  emit('navigate', 'assistant');
  if (cur !== running.chat) selectChat(running.chat);
  toBottomNow();
}

// ---------------------------------------------------------------------------- sending

function buildAttachment(a) {
  const clip = (s) => (s && s.length > MAX_ATTACH_CHARS ? s.slice(0, MAX_ATTACH_CHARS) + `\n…[${s.length - MAX_ATTACH_CHARS} more characters truncated]` : s);
  if (a.text != null) return `<context label="${String(a.label).replace(/"/g, "'")}">\n${clip(a.text)}\n</context>`;
  let out = `<request${a.id != null ? ` history_id="${a.id}"` : ''}${a.url ? ` url="${a.url}"` : ''}>\n${clip(a.request || '')}\n</request>`;
  if (a.response) out += `\n<response${a.status != null ? ` status="${a.status}"` : ''}>\n${clip(a.response)}\n</response>`;
  return out;
}

async function canRun() {
  if (running) {
    if (running.chat === cur) toast('Still working on the last question. Stop it first, or wait.', 'info');
    else toast(`The assistant is still working in “${running.chat.title}”`, 'info', 5000, { label: 'Go there', onClick: () => running && selectChat(running.chat) });
    return false;
  }
  // the config may have changed elsewhere since the page loaded
  if (!panel.ready()) { try { await panel.loadConfig(); } catch { /* keep the old one */ } }
  if (panel.ready()) return !running;
  toast('Set up an AI model first', 'error');
  panel.open('setup', 'provider');
  return false;
}

async function send() {
  let text = inputEl.value.trim();
  if (!text && !attachments.length) return;
  if (!(await canRun())) return;
  if (!text) text = 'What should I test on this request? Be specific about parameters and payloads.';
  let kept = '';
  let keptNames = [];
  if (editing != null && cur && cur.messages[editing]) {
    // the requests attached to the old message stay attached
    const old = cur.messages[editing];
    if (old._display != null && old.content.startsWith(old._display)) kept = old.content.slice(old._display.length);
    keptNames = old._attach || [];
    cur.messages.length = editing;
  }
  editing = null;
  const added = attachments;
  attachments = [];
  inputEl.value = '';
  if (cur) delete cur.draft;
  renderChips();
  renderEditBar();
  autoGrow();
  ask(text, kept + (added.length ? `\n\n${added.map(buildAttachment).join('\n\n')}` : ''), [...keptNames, ...added.map((a) => a.label)]);
}

/** Adds a question to the open chat and answers it. */
async function ask(text, context = '', names = []) {
  if (!(await canRun())) return;
  if (!cur) cur = newChat();
  cur.messages.push({ role: 'user', content: text + context, _display: text, _attach: names, _at: Date.now() });
  if (cur.title === 'New chat') cur.title = text.replace(/\s+/g, ' ').slice(0, 60);
  answer(cur);
}

/** Drops the last answer (or error) and asks the same question again. */
async function askAgain(chat) {
  if (!(await canRun())) return;
  const i = askedAt(chat, chat.messages.length - 1);
  if (i < 0) return;
  chat.messages.length = i + 1;
  answer(chat);
}

async function answer(chat) {
  chat.updated = Date.now();
  const run = Date.now() * 1000 + Math.floor(Math.random() * 1000);
  running = { run, chat, box: h('div', { class: 'ai-livebox' }), bubble: null, text: '', reasoning: '', cards: new Map(), approvals: new Map(), notices: [], requests: 0, started: Date.now(), doing: 'Thinking', step: 0, max: 0, waiting: null };
  liveBubble()._content.append(h('div', { class: 'ai-typing' }, h('i'), h('i'), h('i')));
  persist();
  renderChats();
  if (cur === chat) renderLog(true);
  setRunning(true);
  let result;
  try {
    result = await invoke('assistant_run', { run, messages: chat.messages.filter((m) => m.role !== 'ui'), mode: chat.mode });
  } catch (e) {
    result = { messages: [], error: String(e), stopped: false };
  }
  const done = running;
  const got = result.messages || [];
  const last = got.filter((m) => m.role === 'assistant').pop();
  const spent = result.spent || {};
  if (last) last._meta = { at: Date.now(), ms: Date.now() - done.started, model: spent.model || '', requests: result.requests || 0, tokens: (spent.input || 0) + (spent.output || 0), cost: spent.cost || 0, estimated: !!spent.estimated };
  chat.messages.push(...got);
  for (const t of done.notices) chat.messages.push({ role: 'ui', kind: 'notice', text: t });
  if (result.error) chat.messages.push({ role: 'ui', kind: 'error', text: result.error });
  else if (result.stopped) chat.messages.push({ role: 'ui', kind: 'notice', text: 'Stopped.' });
  chat.updated = Date.now();
  running = null;
  setRunning(false);
  persist();
  renderChats();
  if (cur === chat) renderLog();
  else toast(result.error ? `The assistant stopped in “${chat.title}”` : `The answer in “${chat.title}” is ready`, result.error ? 'error' : 'ok', 6000, { label: 'Show', onClick: () => { emit('navigate', 'assistant'); selectChat(chat); } });
}

let clock = 0;
function setRunning(yes) {
  root.classList.toggle('ai-running', yes);
  clearInterval(clock);
  if (yes) clock = setInterval(renderStatus, 1000);
  renderStatus();
}

function fmtTime(ms) {
  const s = Math.round(ms / 1000);
  return s < 60 ? `${s} s` : `${Math.floor(s / 60)} min ${s % 60} s`;
}

/** The strip above the input: what is being done, for how long, and Stop. */
function renderStatus() {
  statusEl.hidden = !running;
  if (!running) return;
  const here = running.chat === cur;
  const w = running.waiting;
  statusEl.classList.toggle('waiting', !!w);
  const counts = [running.chat.mode === 'agent' && running.requests ? `${running.requests} request${running.requests === 1 ? '' : 's'}` : '', running.step > 1 ? `step ${running.step}${running.chat.mode === 'agent' ? ` of ${running.max}` : ''}` : '', fmtTime(Date.now() - running.started)].filter(Boolean).join(' · ');
  const text = w ? `Waiting for your OK: ${w.method} ${w.url}` : here ? `${running.doing}…` : `Working in “${running.chat.title}”`;
  // only the parts that changed: the Stop button must not be replaced under the pointer
  const [spin, label, info, show] = statusEl._parts;
  spin.hidden = !!w;
  if (label.textContent !== text) { label.textContent = text; label.title = text; }
  info.textContent = counts;
  show.hidden = here && !(w && !stickBottom); // the request is on screen already
}

function stop() {
  if (running) invoke('assistant_stop', { run: running.run }).catch(() => {});
}

function autoGrow() {
  inputEl.style.height = 'auto';
  inputEl.style.height = Math.min(240, Math.max(44, inputEl.scrollHeight)) + 'px';
}

function renderChips() {
  chipsEl.textContent = '';
  chipsEl.hidden = !attachments.length;
  attachments.forEach((a, i) => chipsEl.append(h('span', { class: 'ai-chip-att removable', title: a.url || '' }, iconEl('file'), h('span', { class: 'ai-chip-t' }, a.label),
    h('button', { class: 'ai-chip-x', title: 'Remove', onclick: () => { attachments.splice(i, 1); renderChips(); } }, iconEl('x')))));
}

// ---- write a message again

function startEdit(i) {
  if (running && running.chat === cur) return toast('Wait for the answer, or stop it first', 'info');
  if (editing == null) stashDraft();
  editing = i;
  const m = cur.messages[i];
  inputEl.value = m._display != null ? m._display : m.content;
  renderEditBar();
  autoGrow();
  inputEl.focus();
}

function cancelEdit() {
  if (editing == null) return;
  editing = null;
  inputEl.value = (cur && cur.draft) || '';
  renderEditBar();
  autoGrow();
}

function renderEditBar() {
  editBar.hidden = editing == null;
  if (editing == null) return;
  const later = cur.messages.slice(editing + 1).some((m) => m.role === 'user');
  editBar.replaceChildren(iconEl('edit'), h('span', {}, `Editing your message. ${later ? 'Everything after it' : 'Its answer'} is replaced when you send.`), h('div', { class: 'spacer' }), h('button', { class: 'btn ghost xs', onclick: cancelEdit }, 'Cancel'));
}

// ---- prompts and attachments

function builtinPrompts() {
  const hosts = scopeHosts();
  const host = hosts[0] ? hosts[0].replace(/^\*\./, '') : null;
  const at = host ? `https://${host}` : 'https://TARGET';
  return [
    ['history', 'Review my traffic', 'Look through what I have captured so far and tell me the most promising things to test first, with reasons.', 'guide'],
    ['sitemap', 'Map the attack surface', 'Build a picture of the application from the site map and JS recon: list the interesting endpoints, parameters and functionality, grouped by risk.', 'guide'],
    ['key', 'Access-control candidates', 'Find endpoints in history that take object IDs or user identifiers and are good IDOR / broken-access-control candidates. Explain how to test each.', 'guide'],
    ['shieldcheck', 'Explain the issues', 'Go through the issues Belchy has found, tell me which ones are real and exploitable, and how to confirm them.', 'guide'],
    ['crosshair', host ? `Enumerate ${host}` : 'Enumerate a target', `Enumerate ${at}: discover content and API endpoints, identify the tech stack, and probe the most promising inputs for common vulnerabilities. Report anything you confirm.`, 'agent'],
    ['bug', 'Hunt for injection', 'Pick the parameters most likely to be injectable from my traffic and test them for SQLi, XSS, SSTI and command injection with minimal payloads.', 'agent'],
  ].map(([icon, title, text, mode]) => ({ icon, title, text, mode }));
}

/** A menu that ends just above its button (the composer is at the bottom of the window). */
function menuAbove(anchor, items) {
  const r = anchor.getBoundingClientRect();
  contextMenu(r.left, 0, items);
  const m = [...document.querySelectorAll('.ctx:not(.closing)')].pop();
  if (!m) return;
  const room = r.top - 14;
  m.style.maxHeight = room + 'px';
  m.style.top = Math.max(8, r.top - 6 - Math.min(m.offsetHeight, room)) + 'px';
}

const PROMPTS = 'belchy.ai.prompts'; // the user's own, for every project
function myPrompts() {
  try { const l = JSON.parse(localStorage.getItem(PROMPTS) || '[]'); return Array.isArray(l) ? l : []; } catch { return []; }
}
function storePrompts(l) {
  try { localStorage.setItem(PROMPTS, JSON.stringify(l.slice(0, 60))); } catch { toast('Could not save the prompt', 'error'); }
}

function usePrompt(x) {
  if (x.mode && !(cur && cur.messages.length && cur.mode === 'guide' && x.mode === 'guide')) setMode(x.mode);
  inputEl.value = x.text;
  autoGrow();
  inputEl.focus();
}

function promptsMenu(anchor) {
  const mine = myPrompts();
  const typed = inputEl.value.trim();
  menuAbove(anchor, [
    ...(mine.length ? [{ header: 'Your prompts' }, ...mine.map((x) => ({ label: x.title, action: () => usePrompt(x) })), { sep: true }] : []),
    { header: 'Built in' },
    ...builtinPrompts().map((x) => ({ label: x.title, hint: x.mode === 'agent' ? 'Agent' : '', action: () => usePrompt(x) })),
    { sep: true },
    { label: 'Save what I typed as a prompt…', disabled: !typed, action: async () => {
      const f = await formDialog('Save a prompt', [{ key: 'title', label: 'Name', value: typed.replace(/\s+/g, ' ').slice(0, 40) }, { key: 'text', label: 'Text', type: 'textarea', value: typed }], { ok: 'Save' });
      if (!f || !f.text.trim()) return;
      storePrompts([{ title: f.title.trim() || f.text.trim().slice(0, 40), text: f.text.trim(), mode: cur ? cur.mode : 'guide' }, ...myPrompts()]);
      toast('Prompt saved. It is here in every project.', 'ok');
    } },
    ...(mine.length ? [{ label: 'Delete a prompt', submenu: mine.map((x) => ({ label: x.title, danger: true, action: () => storePrompts(myPrompts().filter((y) => !(y.title === x.title && y.text === x.text))) })) }] : []),
  ]);
}

function attachMenu(anchor) {
  const rows = state.rows;
  const newestFirst = rows.length > 1 && rows[0].id > rows[rows.length - 1].id;
  const recent = newestFirst ? rows.slice(0, 10) : rows.slice(-10).reverse();
  menuAbove(anchor, [
    { header: recent.length ? 'Attach a request (latest first)' : 'No requests in History yet' },
    ...recent.map((x) => ({ label: `#${x.id} ${x.method} ${x.host}${x.path || ''}`.slice(0, 74), hint: x.status ? String(x.status) : '', action: () => sendToAssistant(x.id) })),
    { sep: true },
    { label: 'By its number…', disabled: !rows.length, action: async () => {
      const f = await formDialog('Attach a request from History', [{ key: 'id', label: 'Number (#)', type: 'number' }], { ok: 'Attach' });
      if (f && +f.id) sendToAssistant(+f.id);
    } },
  ]);
}

// ---------------------------------------------------------------------------- mode + chats

function setMode(m) {
  if (!cur) { cur = newChat(m); renderChats(); }
  cur.mode = m;
  try { localStorage.setItem('belchy.ai.mode', m); } catch { /* ignore */ }
  persist();
  renderMode();
  renderChats();
}

function renderMode() {
  const m = cur ? cur.mode : 'guide';
  for (const b of modeSeg.querySelectorAll('button')) b.classList.toggle('on', b.dataset.m === m);
  root.classList.toggle('ai-agent', m === 'agent');
  inputEl.placeholder = m === 'agent' ? 'Tell the agent what to do…' : 'Ask about your traffic or what to test next…';
  renderFoot();
}

function renderFoot() {
  const cfg = panel && panel.cfg();
  if (!cfg) return;
  const line = panel.usageLine();
  footRight.hidden = !line;
  if (line) { footRight.textContent = line.text; footRight.title = line.title; footRight.classList.toggle('warn', line.warn); }
  if (!cur || cur.mode !== 'agent') {
    footLeft.replaceChildren(h('span', {}, 'Guide only reads and advises. '), h('span', { class: 'ai-foot-keys' }, h('kbd', {}, 'Enter'), ' sends, ', h('kbd', {}, 'Shift'), '+', h('kbd', {}, 'Enter'), ' new line, ', h('kbd', {}, '/'), ' prompts'));
    return;
  }
  const hosts = scopeHosts();
  const blocked = cfg.scope_only && !hosts.length;
  footLeft.replaceChildren(h('button', { class: 'ai-foot-btn' + (blocked || !cfg.confirm_requests ? ' warn' : ''), title: 'What the agent may do. Click to change.', onclick: () => panel.open('agent') },
    blocked ? 'Scope is empty: the agent can’t send anything' : `${cfg.confirm_requests ? 'Asks before each request' : 'Sends without asking'} · ${cfg.scope_only ? 'in scope only' : 'any host'} · up to ${cfg.max_requests} requests`));
}

function renderTop() {
  const cfg = panel.cfg();
  if (cfg) {
    const [prov, model] = panel.chatModel();
    modelPill.replaceChildren(h('span', { class: 'ai-dot' + (panel.ready() ? ' ok' : '') }), h('span', { class: 'ai-pill-t' }, panel.ready() ? `${panel.provName(prov)} · ${model}` : 'Set up a model'), iconEl('chevron', 'ai-pill-chev'));
  }
  const s = panel.live() || { enabled: false };
  const working = s.enabled && (s.busy || s.queued > 0);
  const problem = s.enabled && (!s.scope_ok || s.paused || (s.last_error && !working));
  liveBtn.className = 'ai-live-btn' + (s.enabled ? ' on' : '') + (working ? ' busy' : '') + (problem ? ' err' : '');
  liveBtn.querySelector('.ai-live-label').textContent = s.enabled ? `Live notes · ${s.annotated || 0}` : 'Live notes';
  liveBtn.title = s.enabled
    ? `On: new in-scope endpoints get a short AI note (History → "AI note" column). ${s.queued || 0} queued. Click to turn off.`
    : 'Off. Click to let the Assistant annotate new in-scope endpoints as you browse (History → "AI note" column).';
}

/** Pinned, then by day. */
function groupOf(c) {
  if (c.pin) return 'Pinned';
  const day = new Date();
  day.setHours(0, 0, 0, 0);
  const t = c.updated || c.created || 0;
  return t >= +day ? 'Today' : t >= +day - 864e5 ? 'Yesterday' : t >= +day - 6 * 864e5 ? 'This week' : 'Older';
}

function renderChats() {
  const q = find.trim().toLowerCase();
  findEl.hidden = chats.length < 6 && !q;
  const hit = (c) => !q || c.title.toLowerCase().includes(q) || c.messages.some((m) => (m.role === 'user' || m.role === 'assistant') && String(m._display ?? m.content ?? '').toLowerCase().includes(q));
  const list = chats.filter(hit);
  chatListEl.textContent = '';
  if (!list.length) chatListEl.append(h('div', { class: 'ai-empty-list dim' }, q ? 'No chat has these words' : 'No conversations yet'));
  const groups = new Map(['Pinned', 'Today', 'Yesterday', 'This week', 'Older'].map((g) => [g, []]));
  for (const c of list) groups.get(groupOf(c)).push(c);
  const used = [...groups].filter(([, l]) => l.length);
  for (const [name, l] of used) {
    if (used.length > 1 || name === 'Pinned') chatListEl.append(h('div', { class: 'ai-chat-group' }, name));
    for (const c of l.sort((a, b) => (b.updated || 0) - (a.updated || 0))) chatListEl.append(chatItem(c));
  }
}

function chatItem(c) {
  const busy = running && running.chat === c;
  return h('div', {
    class: 'ai-chat-item' + (c === cur ? ' active' : ''),
    'data-id': c.id,
    title: c.title,
    onclick: () => selectChat(c),
    ondblclick: () => renameChat(c),
    oncontextmenu: (e) => { e.preventDefault(); chatMenu(e.clientX, e.clientY, c); },
  },
  h('div', { class: 'ai-chat-title' }, busy ? h('span', { class: 'ai-spin' }) : null, h('span', { class: 'ai-chat-name' }, c.title)),
  h('div', { class: 'ai-chat-sub' }, h('span', { class: `ai-mode-tag ${c.mode}` }, c.mode === 'agent' ? 'Agent' : 'Guide'),
    busy && running.waiting ? h('span', { class: 'ai-chat-wait' }, 'needs your OK') : h('span', {}, busy ? 'working…' : c.draft && c !== cur ? 'draft' : relTime(c.updated || c.created))),
  h('button', { class: 'ai-chat-del', title: 'More', onclick: (e) => { e.stopPropagation(); const r = e.currentTarget.getBoundingClientRect(); chatMenu(r.left, r.bottom + 4, c); } }, iconEl('more')));
}

async function renameChat(c) {
  const r = await formDialog('Rename conversation', [{ key: 'title', label: 'Title', value: c.title }]);
  if (r && r.title.trim()) { c.title = r.title.trim(); persist(); renderChats(); }
}

async function deleteChat(c) {
  if (running && running.chat === c) return toast('Stop the assistant first', 'info');
  if (c.messages.length && !(await confirmDialog('Delete conversation', `Delete “${c.title}”?`, { ok: 'Delete', danger: true }))) return;
  chats = chats.filter((x) => x !== c);
  if (cur === c) { cur = null; editing = null; inputEl.value = ''; if (chats[0]) return selectChat(chats[0]); }
  persist();
  renderChats();
  renderMode();
  renderEditBar();
  renderLog(true);
}

function chatMenu(x, y, c) {
  contextMenu(x, y, [
    { label: 'Rename…', action: () => renameChat(c) },
    { label: c.pin ? 'Unpin' : 'Pin to the top', action: () => { c.pin = !c.pin; persist(); renderChats(); } },
    { sep: true },
    ...exportItems(c),
    { sep: true },
    { label: 'Delete', danger: true, action: () => deleteChat(c) },
  ]);
}

function exportItems(c) {
  const empty = !c || !c.messages.length;
  return [
    { label: 'Copy as Markdown', disabled: empty, action: () => { copyText(transcript(c)); toast('Conversation copied', 'ok'); } },
    { label: 'Save as a file…', disabled: empty, action: () => saveText(`${c.title.replace(/[^\w.-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 50) || 'conversation'}.md`, transcript(c)) },
  ];
}

function transcript(c) {
  const out = [`# ${c.title}`, ''];
  for (const m of c.messages) {
    if (m.role === 'user') out.push(`**You:** ${m._display ?? m.content}`, '');
    else if (m.role === 'assistant') {
      if (m.content) out.push(`**Assistant:** ${m.content}`, '');
      for (const t of m.tool_calls || []) out.push(`> tool \`${t.function.name}\` ${t.function.arguments}`, '');
    } else if (m.role === 'ui') out.push(`_${m.text}_`, '');
  }
  return out.join('\n');
}

// ---------------------------------------------------------------------------- the panel

// In a wide window the panel is a column, shown unless the user hides it. In a narrow one it lies
// over the conversation and is only there while it is needed.
const overlaid = () => getComputedStyle(panel.el).position === 'absolute';
function setPanel(show) {
  if (overlaid()) root.classList.toggle('ai-peek', show);
  else {
    root.classList.toggle('ai-noside', !show);
    try { localStorage.setItem('belchy.ai.side', show ? '1' : '0'); } catch { /* ignore */ }
  }
}
const panelShown = () => (overlaid() ? root.classList.contains('ai-peek') : !root.classList.contains('ai-noside'));

// ---------------------------------------------------------------------------- init

export function init(el) {
  root = el;
  root.classList.add('ai-root');
  const saved = pget('assistant', { chats: [], current: null });
  chats = Array.isArray(saved.chats) ? saved.chats : [];
  cur = chats.find((c) => c.id === saved.current) || chats[0] || null;

  chatListEl = h('div', { class: 'ai-chat-list' });
  findEl = h('input', { class: 'input sm ai-find', type: 'search', placeholder: 'Search chats', spellcheck: 'false', hidden: true });
  findEl.addEventListener('input', () => { find = findEl.value; renderChats(); });
  const left = h('div', { class: 'ai-left' }, h('button', { class: 'btn ai-new', onclick: startChat }, iconEl('plus'), 'New chat'), findEl, chatListEl);

  modeSeg = h('div', { class: 'seg seg-lg ai-mode' },
    h('button', { 'data-m': 'guide', title: 'Guide: reads your traffic and tells you what to test. Sends nothing.', onclick: () => setMode('guide') }, iconEl('book'), 'Guide'),
    h('button', { 'data-m': 'agent', title: 'Agent: can send requests itself (in scope, recorded in History).', onclick: () => setMode('agent') }, iconEl('crosshair'), 'Agent'));
  modelPill = h('button', { class: 'ai-model-pill', title: 'Change the model', onclick: () => panel.modelMenu(modelPill) });
  liveBtn = h('button', { class: 'ai-live-btn', onclick: () => panel.toggleLive() }, h('span', { class: 'ai-live-dot' }), h('span', { class: 'ai-live-label' }, 'Live notes'));
  panelBtn = h('button', { class: 'btn sm ghost icon ai-panel-btn', title: 'Show or hide the settings panel', onclick: () => setPanel(!panelShown()) }, iconEl('sliders'));
  const top = h('div', { class: 'ai-top' }, modeSeg, modelPill, liveBtn, h('div', { class: 'spacer' }),
    h('button', { class: 'btn sm ghost', title: 'Copy or save this conversation', onclick: (e) => { const r = e.currentTarget.getBoundingClientRect(); contextMenu(r.left, r.bottom + 4, exportItems(cur)); } }, iconEl('download'), h('span', { class: 'ai-top-t' }, 'Export')),
    panelBtn);

  logEl = h('div', { class: 'ai-log' });
  // scrolling up (any way) detaches from the streaming output until the user returns to the bottom
  logEl.addEventListener('scroll', onLogScroll, { passive: true });
  // the wheel fires before the smooth-scroll animation even starts: detach on the very first notch up
  logEl.addEventListener('wheel', onLogWheel, { passive: true });
  // touchpads / touch screens dragging the content down (= scrolling up)
  let touchY = null;
  logEl.addEventListener('touchstart', (e) => { touchY = e.touches[0]?.clientY ?? null; }, { passive: true });
  logEl.addEventListener('touchmove', (e) => { const y = e.touches[0]?.clientY; if (touchY != null && y > touchY + 2) stickBottom = false; touchY = y; }, { passive: true });
  logEl.addEventListener('click', (e) => {
    const hid = e.target.closest('.ai-hid');
    if (hid) { e.stopPropagation(); openHistoryItem(hid.dataset.id); return; }
    const link = e.target.closest('.ai-link');
    if (link) { e.preventDefault(); copyText(link.dataset.url); toast('Link copied', 'ok', 1400); }
  });
  jumpBtn = h('button', { class: 'ai-jump', hidden: true, title: 'Go to the end and follow the answer', onclick: toBottomNow }, iconEl('down'), 'Latest');

  const parts = [h('span', { class: 'ai-spin' }), h('span', { class: 'ai-status-t' }), h('span', { class: 'ai-dim ai-status-n' }), h('button', { class: 'btn sm', hidden: true, onclick: showWaiting }, 'Show')];
  statusEl = h('div', { class: 'ai-status', hidden: true, role: 'status' }, ...parts, h('button', { class: 'btn sm danger ai-stop', title: 'Stop the assistant (Esc)', onclick: stop }, iconEl('stop'), 'Stop'));
  statusEl._parts = parts;

  chipsEl = h('div', { class: 'ai-chips', hidden: true });
  editBar = h('div', { class: 'ai-editbar', hidden: true });
  inputEl = h('textarea', { class: 'ai-input', rows: '1', spellcheck: 'false', 'aria-label': 'Message' });
  if (cur && cur.draft) inputEl.value = cur.draft;
  inputEl.addEventListener('input', autoGrow);
  inputEl.addEventListener('blur', () => { if (cur && editing == null && (cur.draft || '') !== inputEl.value) { cur.draft = inputEl.value; persist(); } });
  inputEl.addEventListener('keydown', (e) => {
    if (e.isComposing) return;
    if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); send(); }
    else if (e.key === '/' && !inputEl.value) { e.preventDefault(); promptsMenu(promptBtn); }
    else if (e.key === 'ArrowUp' && !inputEl.value && cur) { const i = askedAt(cur, cur.messages.length - 1); if (i >= 0) { e.preventDefault(); startEdit(i); } }
    else if (e.key === 'Escape') { if (editing != null) { e.stopPropagation(); cancelEdit(); } else if (running && running.chat === cur) { e.stopPropagation(); stop(); } }
  });
  const attachBtn = h('button', { class: 'btn ghost sm', title: 'Attach a request from History', onclick: () => attachMenu(attachBtn) }, iconEl('plus'), 'Attach');
  const promptBtn = h('button', { class: 'btn ghost sm', title: 'Prompts, built in and your own ( / )', onclick: () => promptsMenu(promptBtn) }, iconEl('book'), 'Prompts');
  sendBtn = h('button', { class: 'btn primary sm ai-send', title: 'Send (Enter)', onclick: send }, iconEl('send'), 'Send');
  footLeft = h('div', { class: 'ai-foot-l' });
  footRight = h('button', { class: 'ai-foot-btn ai-foot-use', hidden: true, onclick: () => panel.open('usage') });
  const compose = h('div', { class: 'ai-compose' }, statusEl,
    h('div', { class: 'ai-box' }, editBar, chipsEl, inputEl, h('div', { class: 'ai-box-row' }, attachBtn, promptBtn, h('div', { class: 'spacer' }), sendBtn)),
    h('div', { class: 'ai-compose-foot' }, footLeft, h('div', { class: 'spacer' }), footRight));

  panel = createPanel({
    openEntry: openHistoryItem,
    onClose: () => setPanel(false),
    changed(what) {
      if (!panel) return; // still being built
      if (what === 'open') setPanel(true);
      else if (what === 'usage') renderFoot();
      else {
        renderTop();
        renderFoot();
        if (what === 'config' && !running && (!cur || !cur.messages.length)) renderLog();
      }
    },
  });
  try { root.classList.toggle('ai-noside', localStorage.getItem('belchy.ai.side') === '0'); } catch { /* shown */ }

  view = h('div', { class: 'ai-view' }, left, h('div', { class: 'ai-main' }, top, h('div', { class: 'ai-logwrap' }, logEl, jumpBtn), compose), panel.el);
  root.append(view);
  // a click beside the overlaid panel closes it
  root.addEventListener('mousedown', (e) => { if (root.classList.contains('ai-peek') && !panel.el.contains(e.target) && !panelBtn.contains(e.target)) root.classList.remove('ai-peek'); });

  renderTop();
  renderChats();
  renderMode();
  renderLog(true);
  autoGrow();

  panel.start().then(() => { if (!panel.ready() && !overlaid()) { root.classList.remove('ai-noside'); panel.open('setup'); } }).catch((e) => toast('Assistant: ' + e, 'error'));
  listen('assistant:event', onEvent);
  // the counts of the start page
  listen('history:batch', debounce(() => { if (!running && (!cur || !cur.messages.length) && root.classList.contains('active')) renderLog(); }, 400));
  on('settings', () => { renderFoot(); if (!running && (!cur || !cur.messages.length)) renderLog(); });
  on('assistant:panel', (t) => panel.open(t));
  on('send:assistant', (a) => {
    const label = a.label || (a.id != null ? `#${a.id} ${a.method || ''} ${a.path || a.url || ''}`.replace(/\s+/g, ' ').trim() : `${(a.request || '').split('\n')[0].slice(0, 70)}`);
    if (a.prompt && !inputEl.value.trim()) { inputEl.value = a.prompt; autoGrow(); }
    attachments.push({ ...a, label: label.length > 80 ? label.slice(0, 79) + '…' : label });
    renderChips();
    setTimeout(() => inputEl.focus(), 60);
  });
}

export function show() {
  // routing / prices / usage may have changed elsewhere (another page, the project switched)
  if (!running) panel.loadConfig().catch(() => {});
  panel.refresh();
  if (!running) renderChats();
  if (!running && (!cur || !cur.messages.length)) renderLog(); // refresh the start page's live counts
  setTimeout(() => inputEl && inputEl.focus(), 40);
}
