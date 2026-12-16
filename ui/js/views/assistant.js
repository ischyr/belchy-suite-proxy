// AI Assistant: chat with an LLM (OpenAI / ChatGPT, DeepSeek, Ollama, LM Studio or any OpenAI-
// compatible endpoint) that can read Belchy's traffic through tools. Guide mode only advises
// (and writes ready-to-send requests); Agent mode also sends requests itself — every one lands in
// History (magenta) and appears here as a live card, optionally approved one by one.
import { h, esc, toast, statusClass, contextMenu, confirmDialog, formDialog, modal, split, copyText, debounce } from '../util.js';
import { iconEl } from '../icons.js';
import { invoke, listen } from '../api.js';
import { on, emit, state } from '../store.js';
import { pget, pset } from '../pstore.js';
import { createMessagePane } from '../editor.js';
import { highlightHttp, highlightCode } from '../highlight.js';
import { sendRequestToRepeater, addToScope, draftCheck } from '../actions.js';
import { privacyCard } from '../aiprivacy.js';

const PROVIDERS = [
  ['openai', 'OpenAI (ChatGPT)', 'GPT-4o, GPT-4.1, o-series… needs an API key from platform.openai.com'],
  ['deepseek', 'DeepSeek', 'deepseek-chat / deepseek-reasoner — key from platform.deepseek.com'],
  ['ollama', 'Ollama (local)', 'Runs on your machine — `ollama serve`, no key needed'],
  ['lmstudio', 'LM Studio (local)', 'Start the local server in LM Studio, no key needed'],
  ['custom', 'Custom (OpenAI-compatible)', 'OpenRouter, Groq, Together, vLLM, LocalAI… any /v1/chat/completions'],
];
const LOCAL = new Set(['ollama', 'lmstudio']);
const MAX_CHATS = 40;
const MAX_ATTACH_CHARS = 9000;

let cfg = null;
let chats = [];
let cur = null;
let running = null; // { run, chatId, bubble, text, reasoning, cards: Map, requests }
let attachments = [];
let root, chatListEl, logEl, inputEl, sendBtn, stopBtn, chipsEl, modeSeg, modelPill, runInfo;
// Auto-scroll "sticks" to the bottom only while the user is already there. Once they scroll up to
// read history, it stays put (even as the agent keeps streaming) until they scroll back down.
let stickBottom = true;
let sideEls = {};

// ---------------------------------------------------------------------------- persistence

function persist() {
  pset('assistant', { chats: chats.slice(0, MAX_CHATS), current: cur ? cur.id : null });
}

function newChat(mode) {
  let m = mode;
  if (!m) { try { m = localStorage.getItem('belchy.ai.mode') || 'guide'; } catch { m = 'guide'; } }
  const c = { id: 'c' + Date.now().toString(36) + Math.random().toString(36).slice(2, 6), title: 'New chat', mode: m, messages: [], created: Date.now(), updated: Date.now() };
  chats.unshift(c);
  return c;
}

function selectChat(c) {
  if (running && running.chatId !== c.id) toast('The assistant is still working in another chat', 'info');
  cur = c;
  persist();
  renderChats();
  renderMode();
  renderLog(true);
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

function scopeHosts() {
  return (state.settings?.scope || []).filter((s) => s && !s.startsWith('!'));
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

function welcome() {
  const hosts = scopeHosts();
  const host = hosts[0] ? hosts[0].replace(/^\*\./, '') : null;
  const ideas = [
    ['history', 'Review my traffic', 'Look through what I have captured so far and tell me the most promising things to test first, with reasons.', 'guide'],
    ['sitemap', 'Map the attack surface', 'Build a picture of the application from the site map and JS recon: list the interesting endpoints, parameters and functionality, grouped by risk.', 'guide'],
    ['key', 'Access-control candidates', 'Find endpoints in history that take object IDs or user identifiers and are good IDOR / broken-access-control candidates. Explain how to test each.', 'guide'],
    ['crosshair', host ? `Enumerate ${host}` : 'Enumerate a target', host ? `Enumerate https://${host} — discover content and API endpoints, identify the tech stack, and probe the most promising inputs for common vulnerabilities. Report anything you confirm.` : 'Enumerate https://TARGET — discover content and API endpoints, identify the tech stack, and probe the most promising inputs for common vulnerabilities.', 'agent'],
    ['bug', 'Hunt for injection', 'Pick the parameters most likely to be injectable from my traffic and test them for SQLi, XSS, SSTI and command injection with minimal payloads.', 'agent'],
    ['shieldcheck', 'Explain the issues', 'Go through the issues Belchy has found, tell me which ones are real and exploitable, and how to confirm them.', 'guide'],
  ];
  const hist = state.rows.length;
  return h('div', { class: 'ai-welcome' },
    h('div', { class: 'ai-welcome-head' },
      h('div', { class: 'ai-welcome-title' }, 'New conversation'),
      h('div', { class: 'ai-welcome-meta' },
        `${hist.toLocaleString()} request${hist === 1 ? '' : 's'} in History`,
        h('span', { class: 'ai-sep' }, '·'),
        hosts.length ? `scope: ${hosts.slice(0, 3).join(', ')}${hosts.length > 3 ? ` +${hosts.length - 3}` : ''}` : 'scope is empty')),
    !cfgReady() && h('div', { class: 'ai-setup-hint' },
      h('span', {}, 'No provider configured. Add an OpenAI or DeepSeek key, or point it at a local Ollama / LM Studio server.'),
      h('button', { class: 'btn sm', onclick: () => sideEls.base?.focus() }, 'Configure')),
    h('div', { class: 'ai-sugg-label' }, 'Suggestions'),
    h('div', { class: 'ai-sugg' }, ideas.map(([ic, title, prompt, mode]) =>
      h('button', { class: 'ai-sugg-row', title: prompt, onclick: () => { setMode(mode); inputEl.value = prompt; autoGrow(); inputEl.focus(); } },
        iconEl(ic),
        h('span', { class: 'ai-sugg-title' }, title),
        h('span', { class: 'ai-sugg-text' }, prompt),
        h('span', { class: `ai-mode-tag ${mode}` }, mode)))));
}

function renderLog(toBottom = false) {
  // a full rebuild resets the scroll position, so remember where the user was first
  const keep = toBottom || stickBottom;
  // only read when it is needed: reading it forces a layout (costly right as the page appears)
  const prevTop = keep || !cur || !cur.messages.length ? 0 : logEl.scrollTop;
  logEl.textContent = '';
  if (!cur || !cur.messages.length) {
    logEl.append(welcome());
    stickBottom = true;
    return;
  }
  const cards = new Map();
  let lastBot = null;
  for (const m of cur.messages) {
    if (m.role === 'user') {
      const b = bubble('user');
      b._content.append(h('div', { class: 'ai-user-text' }, m._display != null ? m._display : m.content));
      if (m._attach && m._attach.length) b._content.append(h('div', { class: 'ai-attached' }, m._attach.map((a) => h('span', { class: 'ai-chip-att' }, iconEl('file'), a))));
      logEl.append(b);
      lastBot = null;
    } else if (m.role === 'assistant') {
      const b = lastBot || bubble('bot');
      if (!lastBot) logEl.append(b);
      lastBot = b;
      if (m._reasoning) b._content.append(thinkBlock(m._reasoning, false));
      if (m.content) { const t = h('div', { class: 'ai-md' }); renderMarkdown(t, m.content); b._content.append(t); }
      for (const c of m.tool_calls || []) { const card = toolCard(c); cards.set(c.id, card); b._content.append(card); }
    } else if (m.role === 'tool') {
      let r;
      try { r = JSON.parse(m.content); } catch { r = { error: m.content }; }
      fillToolCard(cards.get(m.tool_call_id), r);
    } else if (m.role === 'ui') {
      logEl.append(h('div', { class: `ai-notice ${m.kind || ''}` }, iconEl(m.kind === 'error' ? 'alert' : 'spark'), h('span', {}, m.text)));
      lastBot = null;
    }
  }
  if (keep) toBottomNow();
  else setTop(prevTop); // preserve the reading position (and stay detached)
}

// ---- follow-the-output scrolling -------------------------------------------------------------
// Decided by the DIRECTION the user scrolls, not by "how close to the bottom" they are: Chromium's
// wheel scrolling is smooth, so the first frames of an upward scroll only move a few pixels — a
// position threshold kept the log stuck and the next streamed chunk snapped it back down.
let lastTop = 0;
function setTop(v) { logEl.scrollTop = v; lastTop = logEl.scrollTop; } // programmatic: remember, so it isn't read as a user scroll
function toBottomNow() { stickBottom = true; setTop(logEl.scrollHeight); }
// follow the output only while attached; once the user scrolled up, leave them where they are
function stick() { if (stickBottom) setTop(logEl.scrollHeight); }
function distFromBottom() { return logEl.scrollHeight - logEl.scrollTop - logEl.clientHeight; }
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
}
// wheel down while already at the very bottom produces no scroll event: re-attach from the wheel too
function onLogWheel(e) {
  if (e.deltaY < 0) stickBottom = false; // fires before the smooth-scroll animation even starts
  else if (e.deltaY > 0) requestAnimationFrame(() => { if (distFromBottom() <= 24) stickBottom = true; });
}

// ---------------------------------------------------------------------------- run events

function liveBubble() {
  if (!running.bubble) {
    running.bubble = bubble('bot');
    running.bubble.classList.add('live');
    running.mdEl = null;
    running.thinkEl = null;
    running.text = '';
    running.reasoning = '';
    logEl.append(running.bubble);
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
    stick();
  });
};

function onEvent(ev) {
  if (!running || ev.run !== running.run || running.chatId !== (cur && cur.id)) return;
  logEl.querySelector('.ai-typing')?.remove();
  switch (ev.kind) {
    case 'delta':
      liveBubble();
      if (running.thinkEl) { running.thinkEl.classList.remove('live'); running.thinkEl.querySelector('summary').textContent = 'Reasoning'; }
      running.text += ev.text;
      paint();
      break;
    case 'reasoning':
      liveBubble();
      if (!running.thinkEl) { running.thinkEl = thinkBlock('', true); running.bubble._content.prepend(running.thinkEl); }
      running.reasoning += ev.text;
      paint();
      break;
    case 'turn': {
      const b = liveBubble();
      if (running.thinkEl) { running.thinkEl.classList.remove('live'); running.thinkEl.querySelector('summary').textContent = 'Reasoning'; }
      if (running.text && running.mdEl) renderMarkdown(running.mdEl, running.text);
      for (const c of ev.message.tool_calls || []) { const card = toolCard(c); running.cards.set(c.id, card); b._content.append(card); }
      b.classList.remove('live');
      // the next turn streams into the same visual reply until a tool round-trip ends
      running.mdEl = null; running.thinkEl = null; running.text = ''; running.reasoning = '';
      if (!(ev.message.tool_calls || []).length) running.bubble = null;
      break;
    }
    case 'tool_call':
      break;
    case 'tool_result':
      fillToolCard(running.cards.get(ev.id), ev.result);
      if (ev.name === 'http_request' && !ev.result.error) { running.requests++; renderRunInfo(); }
      if (ev.name === 'report_finding' && !ev.result.error) toast('The assistant reported a finding', 'ok');
      if (ev.name === 'save_check' && ev.result.ok) { emit('checks-changed'); toast(`The assistant saved check ${ev.result.id}`, 'ok'); }
      break;
    case 'approve': {
      const card = approvalCard(ev);
      running.approvals.set(ev.id, card);
      const host = running.cards.get(ev.id);
      if (host) host.after(card); else logEl.append(card);
      break;
    }
    case 'approved': {
      const card = running.approvals.get(ev.id);
      if (card) {
        card.classList.add('done', ev.decision === 'deny' ? 'denied' : 'allowed');
        card.querySelector('.ai-approve-state').textContent = ev.decision === 'deny' ? 'denied' : ev.decision === 'all' ? 'allowed (and all further)' : 'allowed';
        setTimeout(() => card.remove(), ev.decision === 'deny' ? 2500 : 900);
      }
      break;
    }
    case 'notice':
      logEl.append(h('div', { class: 'ai-notice' }, iconEl('spark'), h('span', {}, ev.text)));
      running.bubble = null;
      break;
  }
  stick();
}

// ---------------------------------------------------------------------------- sending

function buildAttachment(a) {
  const clip = (s) => (s && s.length > MAX_ATTACH_CHARS ? s.slice(0, MAX_ATTACH_CHARS) + `\n…[${s.length - MAX_ATTACH_CHARS} more characters truncated]` : s);
  if (a.text != null) return `<context label="${String(a.label).replace(/"/g, "'")}">\n${clip(a.text)}\n</context>`;
  let out = `<request${a.id != null ? ` history_id="${a.id}"` : ''}${a.url ? ` url="${a.url}"` : ''}>\n${clip(a.request || '')}\n</request>`;
  if (a.response) out += `\n<response${a.status != null ? ` status="${a.status}"` : ''}>\n${clip(a.response)}\n</response>`;
  return out;
}

async function send() {
  if (running) return;
  if (!cfgReady()) {
    // the config may have changed elsewhere since the page loaded
    try { cfg = await invoke('assistant_config'); renderSide(); } catch { /* keep the old one */ }
  }
  if (!cfgReady()) { toast('Set up an AI provider first (right panel)', 'error'); sideEls.base?.focus(); return; }
  let text = inputEl.value.trim();
  if (!text && !attachments.length) return;
  if (!text) text = 'What should I test on this request? Be specific about parameters and payloads.';
  if (!cur) cur = newChat();
  const content = attachments.length ? `${text}\n\n${attachments.map(buildAttachment).join('\n\n')}` : text;
  const msg = { role: 'user', content, _display: text, _attach: attachments.map((a) => a.label) };
  cur.messages.push(msg);
  if (cur.title === 'New chat') cur.title = text.replace(/\s+/g, ' ').slice(0, 60);
  cur.updated = Date.now();
  attachments = [];
  renderChips();
  inputEl.value = '';
  autoGrow();
  persist();
  renderChats();
  renderLog(true);

  const run = Date.now() * 1000 + Math.floor(Math.random() * 1000);
  running = { run, chatId: cur.id, bubble: null, text: '', reasoning: '', cards: new Map(), approvals: new Map(), requests: 0, started: Date.now() };
  liveBubble().querySelector('.ai-content').append(h('div', { class: 'ai-typing' }, h('i'), h('i'), h('i')));
  setRunning(true);
  const chat = cur;
  const history = chat.messages.filter((m) => m.role !== 'ui');
  let result;
  try {
    result = await invoke('assistant_run', { run, messages: history, mode: chat.mode });
  } catch (e) {
    result = { messages: [], error: String(e), stopped: false };
  }
  chat.messages.push(...(result.messages || []));
  if (result.error) chat.messages.push({ role: 'ui', kind: 'error', text: result.error });
  else if (result.stopped) chat.messages.push({ role: 'ui', kind: 'notice', text: 'Stopped.' });
  chat.updated = Date.now();
  running = null;
  setRunning(false);
  persist();
  renderChats();
  if (cur === chat) renderLog();
}

function setRunning(on) {
  sendBtn.hidden = on;
  stopBtn.hidden = !on;
  root.classList.toggle('ai-running', on);
  renderRunInfo();
}

function renderRunInfo() {
  runInfo.textContent = '';
  if (!running) return;
  runInfo.append(h('span', { class: 'ai-spin' }), h('span', {}, cur && cur.mode === 'agent' ? `Working · ${running.requests} request${running.requests === 1 ? '' : 's'} sent` : 'Thinking…'));
}

function stop() {
  if (running) invoke('assistant_stop', { run: running.run }).catch(() => {});
}

function autoGrow() {
  inputEl.style.height = 'auto';
  inputEl.style.height = Math.min(220, Math.max(44, inputEl.scrollHeight)) + 'px';
}

function renderChips() {
  chipsEl.textContent = '';
  chipsEl.hidden = !attachments.length;
  attachments.forEach((a, i) => chipsEl.append(h('span', { class: 'ai-chip-att removable', title: a.url || '' }, iconEl('file'), a.label,
    h('button', { class: 'ai-chip-x', title: 'Remove', onclick: () => { attachments.splice(i, 1); renderChips(); } }, iconEl('x')))));
}

// ---------------------------------------------------------------------------- mode + chats

function setMode(m) {
  if (!cur) { cur = newChat(m); renderChats(); }
  cur.mode = m;
  try { localStorage.setItem('belchy.ai.mode', m); } catch { /* ignore */ }
  persist();
  renderMode();
}

function renderMode() {
  const m = cur ? cur.mode : 'guide';
  for (const b of modeSeg.querySelectorAll('button')) b.classList.toggle('on', b.dataset.m === m);
  root.classList.toggle('ai-agent', m === 'agent');
  inputEl.placeholder = m === 'agent'
    ? 'Tell the agent what to do — e.g. “Enumerate https://target and probe the API for IDOR”  (Enter to send, Shift+Enter for a new line)'
    : 'Ask about your traffic, a request, or what to test next…  (Enter to send, Shift+Enter for a new line)';
}

function renderChats() {
  chatListEl.textContent = '';
  if (!chats.length) chatListEl.append(h('div', { class: 'ai-empty-list dim' }, 'No conversations yet'));
  for (const c of chats) {
    const busy = running && running.chatId === c.id;
    chatListEl.append(h('div', {
      class: 'ai-chat-item' + (cur && c.id === cur.id ? ' active' : ''),
      onclick: () => selectChat(c),
      oncontextmenu: (e) => { e.preventDefault(); chatMenu(e, c); },
    },
    h('div', { class: 'ai-chat-title' }, busy ? h('span', { class: 'ai-spin' }) : null, c.title),
    h('div', { class: 'ai-chat-sub' }, h('span', { class: `ai-mode-tag ${c.mode}` }, c.mode === 'agent' ? 'Agent' : 'Guide'), h('span', {}, relTime(c.updated || c.created))),
    h('button', { class: 'ai-chat-del', title: 'Delete', onclick: (e) => { e.stopPropagation(); deleteChat(c); } }, iconEl('trash'))));
  }
}

async function deleteChat(c) {
  if (running && running.chatId === c.id) return toast('Stop the assistant first', 'info');
  if (c.messages.length && !(await confirmDialog('Delete conversation', `Delete “${c.title}”?`, { ok: 'Delete', danger: true }))) return;
  chats = chats.filter((x) => x !== c);
  if (cur === c) cur = chats[0] || null;
  persist();
  renderChats();
  renderMode();
  renderLog(true);
}

function chatMenu(e, c) {
  contextMenu(e.clientX, e.clientY, [
    { label: 'Rename…', action: async () => { const r = await formDialog('Rename conversation', [{ key: 'title', label: 'Title', value: c.title }]); if (r && r.title.trim()) { c.title = r.title.trim(); persist(); renderChats(); } } },
    { label: 'Copy as Markdown', action: () => { copyText(transcript(c)); toast('Conversation copied', 'ok'); } },
    { sep: true },
    { label: 'Delete', danger: true, action: () => deleteChat(c) },
  ]);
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

// ---------------------------------------------------------------------------- settings panel

function cfgReady() {
  if (!cfg) return false;
  const p = cfg.profiles[cfg.provider];
  if (!p || !p.base_url || !p.model) return false;
  return p.has_key || LOCAL.has(cfg.provider) || cfg.provider === 'custom';
}

function configInput(keyFor, key) {
  const profiles = {};
  for (const [id, p] of Object.entries(cfg.profiles)) profiles[id] = { base_url: p.base_url, model: p.model, api_key: id === keyFor ? key : null };
  return { provider: cfg.provider, profiles, temperature: cfg.temperature, confirm_requests: cfg.confirm_requests, scope_only: cfg.scope_only, max_steps: cfg.max_steps, max_requests: cfg.max_requests, routes: cfg.routes || {}, prices: cfg.prices || {} };
}

async function saveConfig(keyFor = null, key = null) {
  try {
    cfg = await invoke('assistant_config_set', { config: configInput(keyFor, key) });
    renderSide();
    flashSaved();
    return true;
  } catch (e) {
    toast('Could not save: ' + e, 'error');
    return false;
  }
}
const saveSoon = debounce(() => saveConfig(), 400);

function flashSaved() {
  const s = sideEls.saved;
  if (!s) return;
  s.classList.add('show');
  clearTimeout(s._t);
  s._t = setTimeout(() => s.classList.remove('show'), 1200);
}

function renderSide() {
  if (!cfg) return;
  const p = cfg.profiles[cfg.provider] || { base_url: '', model: '' };
  const meta = PROVIDERS.find((x) => x[0] === cfg.provider);
  sideEls.provider.value = cfg.provider;
  sideEls.providerHint.textContent = meta ? meta[2] : '';
  if (document.activeElement !== sideEls.base) sideEls.base.value = p.base_url;
  if (document.activeElement !== sideEls.model) sideEls.model.value = p.model;
  sideEls.key.placeholder = p.has_key ? `Saved (${p.key_hint}) — type to replace` : LOCAL.has(cfg.provider) ? 'Not needed for local models' : 'Paste your API key';
  sideEls.keyState.textContent = '';
  sideEls.keyState.append(p.has_key
    ? h('span', { class: 'ai-key-ok' }, iconEl('check'), 'Key saved', h('button', { class: 'linkish', onclick: () => saveConfig(cfg.provider, '') }, 'remove'))
    : h('span', { class: 'ai-dim' }, LOCAL.has(cfg.provider) ? 'No key needed' : 'No key saved'));
  sideEls.confirm.set(cfg.confirm_requests);
  sideEls.scopeOnly.set(cfg.scope_only);
  if (document.activeElement !== sideEls.maxReq) sideEls.maxReq.value = cfg.max_requests;
  if (document.activeElement !== sideEls.maxSteps) sideEls.maxSteps.value = cfg.max_steps;
  sideEls.temp.value = cfg.temperature;
  sideEls.tempVal.textContent = Number(cfg.temperature).toFixed(1);
  renderScopeInfo();
  renderRouting();
  modelPill.textContent = '';
  modelPill.append(h('span', { class: 'ai-dot' + (cfgReady() ? ' ok' : '') }), h('span', {}, `${meta ? meta[1].replace(/ \(.*\)/, '') : cfg.provider} · ${p.model || 'no model'}`));
}

function renderScopeInfo() {
  const hosts = scopeHosts();
  const el = sideEls.scopeInfo;
  el.textContent = '';
  if (!hosts.length) el.append(h('span', { class: 'ai-warn' }, iconEl('alert'), 'Scope is empty — the agent can’t send requests until you add a target.'), h('button', { class: 'btn sm', onclick: () => emit('navigate', 'scope') }, 'Open Scope'));
  else el.append(h('span', { class: 'ai-dim' }, 'In scope: '), h('span', { class: 'ai-scope-list' }, hosts.slice(0, 6).join(', ') + (hosts.length > 6 ? ` +${hosts.length - 6}` : '')));
}

async function fetchModels() {
  const b = sideEls.fetchBtn;
  b.disabled = true;
  try {
    const list = await invoke('assistant_models');
    sideEls.models.textContent = '';
    for (const m of list) sideEls.models.append(h('option', { value: m }));
    if (!list.length) return toast('The server returned no models', 'info');
    const r = b.getBoundingClientRect();
    contextMenu(r.left, r.bottom + 4, [{ header: `${list.length} models` }, ...list.slice(0, 80).map((m) => ({ label: m, checked: m === sideEls.model.value, action: () => { sideEls.model.value = m; cfg.profiles[cfg.provider].model = m; saveConfig(); } }))]);
  } catch (e) {
    toast('Could not list models: ' + e, 'error', 7000);
  } finally {
    b.disabled = false;
  }
}

async function testConnection() {
  const out = sideEls.testOut;
  out.className = 'ai-test-out';
  out.textContent = 'Testing…';
  sideEls.testBtn.disabled = true;
  try {
    const r = await invoke('assistant_test');
    out.classList.add('ok');
    out.textContent = `✓ ${r.model} answered “${r.reply || '(empty)'}” in ${r.ms} ms`;
  } catch (e) {
    out.classList.add('err');
    out.textContent = String(e);
  } finally {
    sideEls.testBtn.disabled = false;
  }
}

function buildSide() {
  const field = (label, ...els) => h('div', { class: 'ai-field' }, h('label', {}, label), ...els);
  sideEls.provider = h('select', { class: 'select', onchange: () => { cfg.provider = sideEls.provider.value; saveConfig(); } }, PROVIDERS.map(([id, label]) => h('option', { value: id }, label)));
  sideEls.providerHint = h('div', { class: 'ai-hint' });
  sideEls.base = h('input', { class: 'input mono', spellcheck: 'false', placeholder: 'https://api.example.com/v1', onchange: () => { cfg.profiles[cfg.provider].base_url = sideEls.base.value.trim(); saveConfig(); } });
  sideEls.key = h('input', { class: 'input mono', type: 'password', autocomplete: 'off', spellcheck: 'false', onchange: async () => { const k = sideEls.key.value.trim(); if (!k) return; if (await saveConfig(cfg.provider, k)) { sideEls.key.value = ''; toast('API key saved', 'ok'); } } });
  const eye = h('button', { class: 'btn sm ghost icon', title: 'Show / hide', onclick: () => { sideEls.key.type = sideEls.key.type === 'password' ? 'text' : 'password'; } }, iconEl('search'));
  sideEls.keyState = h('div', { class: 'ai-key-state' });
  sideEls.models = h('datalist', { id: 'ai-models' });
  sideEls.model = h('input', { class: 'input mono', list: 'ai-models', spellcheck: 'false', placeholder: 'model name', onchange: () => { cfg.profiles[cfg.provider].model = sideEls.model.value.trim(); saveConfig(); } });
  sideEls.fetchBtn = h('button', { class: 'btn sm', title: 'List the models this server offers', onclick: fetchModels }, iconEl('list'), 'Fetch');
  sideEls.testBtn = h('button', { class: 'btn sm primary', onclick: testConnection }, iconEl('play'), 'Test connection');
  sideEls.testOut = h('div', { class: 'ai-test-out' });
  sideEls.saved = h('span', { class: 'ai-saved' }, iconEl('check'), 'Saved');

  sideEls.confirm = toggleSwitchEl('Ask before each request', (v) => { cfg.confirm_requests = v; saveConfig(); });
  sideEls.scopeOnly = toggleSwitchEl('Only in-scope targets', (v) => { cfg.scope_only = v; saveConfig(); });
  sideEls.scopeInfo = h('div', { class: 'ai-scope-info' });
  sideEls.maxReq = h('input', { class: 'input', type: 'number', min: '1', max: '2000', onchange: () => { cfg.max_requests = Math.max(1, +sideEls.maxReq.value || 60); saveConfig(); } });
  sideEls.maxSteps = h('input', { class: 'input', type: 'number', min: '1', max: '200', onchange: () => { cfg.max_steps = Math.max(1, +sideEls.maxSteps.value || 30); saveConfig(); } });
  sideEls.tempVal = h('span', { class: 'ai-dim' });
  sideEls.temp = h('input', { type: 'range', min: '0', max: '1', step: '0.1', class: 'ai-range', oninput: () => { cfg.temperature = +sideEls.temp.value; sideEls.tempVal.textContent = cfg.temperature.toFixed(1); saveSoon(); } });

  return h('div', { class: 'ai-side' },
    h('div', { class: 'card' },
      h('div', { class: 'card-head' }, iconEl('spark'), h('span', { class: 'card-title' }, 'AI provider'), h('div', { class: 'spacer' }), sideEls.saved),
      h('div', { class: 'card-body ai-form' },
        field('Provider', sideEls.provider, sideEls.providerHint),
        field('Base URL', sideEls.base),
        field('API key', h('div', { class: 'ai-inline' }, sideEls.key, eye), sideEls.keyState),
        field('Model', h('div', { class: 'ai-inline' }, sideEls.model, sideEls.fetchBtn), sideEls.models),
        h('div', { class: 'ai-inline' }, sideEls.testBtn),
        sideEls.testOut,
        h('div', { class: 'ai-hint' }, iconEl('lock'), 'Keys are stored locally in assistant.json and never shown again. Traffic you share is sent to the provider — use a local model for sensitive engagements.'))),
    privacyCard(),
    routingCard(),
    usageCard(),
    liveCard(),
    h('div', { class: 'card' },
      h('div', { class: 'card-head' }, iconEl('crosshair'), h('span', { class: 'card-title' }, 'Agent mode')),
      h('div', { class: 'card-body ai-form' },
        sideEls.confirm,
        h('div', { class: 'ai-hint' }, 'Every request the agent sends is recorded in History, highlighted magenta.'),
        sideEls.scopeOnly,
        sideEls.scopeInfo,
        h('div', { class: 'ai-grid2' }, field('Max requests / run', sideEls.maxReq), field('Max steps / run', sideEls.maxSteps)),
        field('Creativity (temperature)', h('div', { class: 'ai-inline' }, sideEls.temp, sideEls.tempVal)))));
}

// ---------------------------------------------------------------------------- model routing + usage

const JOBS = [
  ['chat', 'Chat', 'Conversations here and “Turn into check”'],
  ['passive', 'Passive', 'Background work on every endpoint: live notes, IDOR watch. A cheap or local model is enough.'],
  ['agent', 'Agent', 'The Autopilot. Use your strongest tool-capable model.'],
];
let routeEls = {};
let priceBox;

function routingCard() {
  const rows = JOBS.map(([job, label, tip]) => {
    const prov = h('select', { class: 'select sm', title: 'Provider (its URL and key are set above)' },
      h('option', { value: '', title: job === 'chat' ? 'The provider above' : 'Same as Chat' }, 'Default'),
      PROVIDERS.map(([id, l]) => h('option', { value: id }, l.replace(/ \(.*\)/, ''))));
    const model = h('input', { class: 'input sm mono', spellcheck: 'false', list: 'ai-models' });
    const resolved = h('div', { class: 'ai-route-res' });
    const save = () => {
      cfg.routes = { ...(cfg.routes || {}) };
      const r = { provider: prov.value, model: model.value.trim() };
      if (!r.provider && !r.model) delete cfg.routes[job];
      else cfg.routes[job] = r;
      saveConfig();
    };
    prov.addEventListener('change', save);
    model.addEventListener('change', save);
    routeEls[job] = { prov, model, resolved };
    return h('div', { class: 'ai-route' }, h('span', { class: 'ai-route-job', title: tip }, label), prov, model, resolved);
  });
  priceBox = h('div', { class: 'ai-prices' });
  return h('div', { class: 'card' },
    h('div', { class: 'card-head' }, iconEl('sliders'), h('span', { class: 'card-title' }, 'Model routing')),
    h('div', { class: 'card-body ai-form' },
      h('div', { class: 'ai-hint' }, 'Which model each kind of job uses. Empty = the provider and model above.'),
      ...rows,
      h('div', { class: 'ai-sub' }, 'Prices (USD per million tokens)'),
      priceBox,
      h('div', { class: 'ai-hint' }, 'Set a price so the budget can count dollars. Local models (Ollama, LM Studio, localhost) are free.')));
}

function renderRouting() {
  if (!cfg || !routeEls.chat) return;
  for (const [job] of JOBS) {
    const r = (cfg.routes || {})[job] || {};
    const els = routeEls[job];
    if (document.activeElement !== els.prov) els.prov.value = r.provider || '';
    if (document.activeElement !== els.model) els.model.value = r.model || '';
    const res = (cfg.resolved || {})[job];
    els.model.placeholder = res ? res[1] || 'model' : 'model';
    els.resolved.textContent = res ? `→ ${res[0]} · ${res[1] || 'no model'}` : '';
  }
  // one price row per model in use (+ any priced before)
  const models = new Set(Object.values(cfg.resolved || {}).map((x) => x[1]).filter(Boolean));
  Object.keys(cfg.prices || {}).forEach((m) => models.add(m));
  const localModel = (m) => Object.values(cfg.resolved || {}).some(([prov, model]) => model === m && (LOCAL.has(prov) || /127\.0\.0\.1|localhost/.test((cfg.profiles[prov] || {}).base_url || '')));
  if (priceBox.contains(document.activeElement)) return;
  priceBox.replaceChildren();
  for (const m of models) {
    const p = (cfg.prices || {})[m] || {};
    const free = localModel(m) && !(cfg.prices || {})[m];
    const mk = (k) => {
      const i = h('input', { class: 'input sm mono', type: 'number', min: '0', step: '0.01', placeholder: free ? 'free' : '—', value: p[k] != null ? String(p[k]) : '' });
      i.addEventListener('change', () => {
        cfg.prices = { ...(cfg.prices || {}) };
        const cur = { input: 0, output: 0, ...(cfg.prices[m] || {}) };
        cur[k] = Math.max(0, +i.value || 0);
        cfg.prices[m] = cur;
        saveConfig();
      });
      return i;
    };
    priceBox.append(h('div', { class: 'ai-price' }, h('span', { class: 'mono ai-price-m', title: m }, m), h('span', { class: 'faint' }, 'in'), mk('input'), h('span', { class: 'faint' }, 'out'), mk('output')));
  }
  if (!models.size) priceBox.append(h('div', { class: 'ai-dim' }, 'No model set yet.'));
}

let usage = null;
let usageEls = {};

function usageCard() {
  usageEls.summary = h('div', { class: 'ai-usage-sum' });
  usageEls.bar = h('div', { class: 'ai-usage-bar' }, h('div', { class: 'ai-usage-fill' }));
  usageEls.table = h('div', { class: 'ai-usage-tbl' });
  usageEls.usd = h('input', { class: 'input sm', type: 'number', min: '0', step: '0.5', placeholder: 'no limit' });
  usageEls.tok = h('input', { class: 'input sm', type: 'number', min: '0', step: '100000', placeholder: 'no limit' });
  const setBudget = async () => {
    try { usage = await invoke('ai_budget_set', { usd: Math.max(0, +usageEls.usd.value || 0), tokens: Math.max(0, Math.round(+usageEls.tok.value || 0)) }); renderUsage(); toast('Budget saved', 'ok', 1500); } catch (e) { toast(String(e), 'error'); }
  };
  usageEls.usd.addEventListener('change', setBudget);
  usageEls.tok.addEventListener('change', setBudget);
  const reset = h('button', { class: 'btn ghost sm', title: 'Zero the counters of this project (the budget stays)', onclick: async () => {
    if (!(await confirmDialog('Reset the AI usage counters?', 'The calls, tokens and cost counted for this project start from zero. The budget and the cache stay.', { ok: 'Reset' }))) return;
    usage = await invoke('ai_usage_reset', { cache: false }); renderUsage();
  } }, 'Reset');
  const clear = h('button', { class: 'btn ghost sm', title: 'Forget cached answers (endpoint classifications, double-checks)', onclick: async () => { usage = await invoke('ai_usage_reset', { cache: true }); renderUsage(); toast('Cache cleared', 'ok', 1500); } }, 'Clear cache');
  return h('div', { class: 'card' },
    h('div', { class: 'card-head' }, iconEl('gauge'), h('span', { class: 'card-title' }, 'Usage & budget'), h('div', { class: 'spacer' }), h('span', { class: 'ai-dim' }, 'this project')),
    h('div', { class: 'card-body ai-form' },
      usageEls.summary, usageEls.bar, usageEls.table,
      h('div', { class: 'ai-grid2' }, h('div', { class: 'ai-field' }, h('label', {}, 'Budget (USD)'), usageEls.usd), h('div', { class: 'ai-field' }, h('label', {}, 'Budget (tokens)'), usageEls.tok)),
      h('div', { class: 'ai-inline' }, reset, clear),
      h('div', { class: 'ai-hint' }, 'When the budget is reached, AI work in this project stops (chat, live notes, IDOR watch, Autopilot) until you raise it. Answers are cached per endpoint shape, so the same question is never paid for twice.')));
}

function fmtTok(n) {
  return n >= 1e6 ? (n / 1e6).toFixed(2) + 'M' : n >= 1e3 ? (n / 1e3).toFixed(1) + 'k' : String(n);
}

function renderUsage() {
  if (!usage || !usageEls.summary) return;
  const t = usage.total;
  const st = usage.state;
  usageEls.summary.replaceChildren(
    h('b', {}, `$${t.cost.toFixed(t.cost < 1 ? 4 : 2)}`),
    st.budget_usd ? h('span', { class: 'ai-dim' }, ` of $${st.budget_usd}`) : null,
    h('span', { class: 'ai-dim' }, ` · ${fmtTok(t.input + t.output)} tokens${st.budget_tokens ? ` of ${fmtTok(st.budget_tokens)}` : ''} · ${t.calls} calls · ${t.cache_hits} cache hits`),
    t.unpriced ? h('span', { class: 'ai-warn', title: 'Calls to models with no price set: their cost isn’t counted' }, ` · ${t.unpriced} unpriced`) : null,
    t.estimated ? h('span', { class: 'ai-dim', title: 'The provider didn’t report token usage: estimated at 4 characters a token' }, ` · ${t.estimated} estimated`) : null);
  const fill = usageEls.bar.firstChild;
  fill.style.width = `${Math.min(100, Math.round(usage.used * 100))}%`;
  usageEls.bar.classList.toggle('warn', usage.used >= 0.8);
  usageEls.bar.hidden = !(st.budget_usd || st.budget_tokens);
  usageEls.table.replaceChildren(h('div', { class: 'ai-urow head' }, h('span', {}, 'Job'), h('span', {}, 'Calls'), h('span', {}, 'Tokens'), h('span', {}, 'Cost'), h('span', {}, 'Cached')));
  for (const [job, label] of JOBS) {
    const x = st.by_job[job];
    if (!x) continue;
    usageEls.table.append(h('div', { class: 'ai-urow' }, h('span', {}, label), h('span', { class: 'mono' }, String(x.calls)), h('span', { class: 'mono' }, fmtTok(x.input + x.output)), h('span', { class: 'mono' }, x.unpriced && !x.cost ? '?' : `$${x.cost.toFixed(4)}`), h('span', { class: 'mono' }, String(x.cache_hits))));
  }
  if (usageEls.table.children.length === 1) usageEls.table.append(h('div', { class: 'ai-dim' }, 'No AI calls in this project yet.'));
  if (usage.over) usageEls.table.append(h('div', { class: 'ai-warn' }, iconEl('alert'), usage.over));
  if (document.activeElement !== usageEls.usd) usageEls.usd.value = st.budget_usd ? String(st.budget_usd) : '';
  if (document.activeElement !== usageEls.tok) usageEls.tok.value = st.budget_tokens ? String(st.budget_tokens) : '';
}

// ---------------------------------------------------------------------------- live commentary

let live = null;
let liveBtn, liveBody;

function liveCard() {
  liveBody = h('div', { class: 'card-body ai-form ai-live' });
  return h('div', { class: 'card' },
    h('div', { class: 'card-head' }, iconEl('history'), h('span', { class: 'card-title' }, 'Live notes')),
    liveBody);
}

async function toggleLive() {
  const turnOn = !(live && live.enabled);
  if (turnOn && !cfgReady()) {
    try { cfg = await invoke('assistant_config'); renderSide(); } catch { /* ignore */ }
    if (!cfgReady()) { toast('Set up an AI provider first (right panel)', 'error'); return; }
  }
  try {
    live = await invoke('assistant_live_set', { enabled: turnOn });
    renderLive();
    toast(turnOn ? (live.scope_ok ? 'Live notes on: new in-scope endpoints get an AI note in History' : 'Live notes on, but the scope is empty: add your target to Scope') : 'Live notes off', turnOn && !live.scope_ok ? 'info' : 'ok', 5000);
  } catch (e) {
    toast(String(e), 'error');
  }
}

async function backfill() {
  try {
    const n = await invoke('assistant_live_backfill', { limit: 150 });
    toast(n ? `Queued ${n} endpoint${n === 1 ? '' : 's'} from History` : 'Every in-scope endpoint in History already has a note', 'ok');
  } catch (e) {
    toast(String(e), 'error');
  }
}

function renderLive() {
  if (!liveBtn || !liveBody) return;
  const s = live || { enabled: false, recent: [] };
  const working = s.enabled && (s.busy || s.queued > 0);
  const problem = s.enabled && (!s.scope_ok || s.paused || (s.last_error && !working));
  liveBtn.className = 'ai-live-btn' + (s.enabled ? ' on' : '') + (working ? ' busy' : '') + (problem ? ' err' : '');
  liveBtn.querySelector('.ai-live-label').textContent = s.enabled ? `Live notes · ${s.annotated || 0}` : 'Live notes';
  liveBtn.title = s.enabled
    ? `On: new in-scope endpoints get a short AI note (History → "AI note" column). ${s.queued || 0} queued. Click to turn off.`
    : 'Off. Click to let the Assistant annotate new in-scope endpoints as you browse (History → "AI note" column).';

  liveBody.textContent = '';
  const sw = toggleSwitchEl('Annotate new in-scope endpoints as you browse', () => toggleLive());
  sw.set(!!s.enabled);
  liveBody.append(sw);
  liveBody.append(h('div', { class: 'ai-live-stats' },
    h('span', {}, h('b', {}, String(s.annotated || 0)), ' annotated'),
    h('span', {}, h('b', {}, String(s.queued || 0)), ' queued'),
    s.errors ? h('span', { class: 'err' }, h('b', {}, String(s.errors)), ' errors') : null,
    working ? h('span', { class: 'ai-live-working' }, h('span', { class: 'ai-spin' }), 'annotating') : null));
  if (s.enabled && !s.scope_ok) liveBody.append(h('div', { class: 'ai-warn' }, iconEl('alert'), 'Scope is empty: notes only cover in-scope hosts.'), h('button', { class: 'btn sm', onclick: () => emit('navigate', 'scope') }, 'Open Scope'));
  if (s.enabled && s.paused) liveBody.append(h('div', { class: 'ai-warn' }, iconEl('alert'), 'Paused for a minute after repeated provider errors.'));
  if (s.last_error) liveBody.append(h('div', { class: 'ai-live-err' }, s.last_error));
  liveBody.append(h('div', { class: 'ai-inline' },
    h('button', { class: 'btn sm', title: 'Queue the in-scope endpoints already in History (up to 150, newest first)', disabled: !s.scope_ok, onclick: backfill }, iconEl('history'), 'Annotate existing history')));
  const recent = s.recent || [];
  if (recent.length) {
    liveBody.append(h('div', { class: 'ai-live-list' }, recent.slice(0, 25).map((n) =>
      h('button', { class: 'ai-live-item', title: `${n.key}\n${n.note}\nClick to open the request`, onclick: () => openHistoryItem(n.entry_id) },
        h('div', { class: 'ai-live-note' }, n.note),
        h('div', { class: 'ai-live-key' }, n.key)))));
  }
  liveBody.append(h('div', { class: 'ai-hint' }, iconEl('lock'), 'Sends a reduced summary of each new endpoint (parameter names, short values, auth type, JWT alg, JSON keys) — never raw tokens or cookie values — in batches of 8.'));
}

function toggleSwitchEl(label, onChange) {
  const input = h('input', { type: 'checkbox' });
  input.addEventListener('change', () => onChange(input.checked));
  const el = h('label', { class: 'switch' }, input, h('span', { class: 'track' }), label);
  el.set = (v) => (input.checked = !!v);
  return el;
}

// ---------------------------------------------------------------------------- init

export function init(el) {
  root = el;
  root.classList.add('ai-root');
  const saved = pget('assistant', { chats: [], current: null });
  chats = Array.isArray(saved.chats) ? saved.chats : [];
  cur = chats.find((c) => c.id === saved.current) || chats[0] || null;

  chatListEl = h('div', { class: 'ai-chat-list' });
  const left = h('div', { class: 'ai-left' },
    h('button', { class: 'btn ai-new', onclick: () => { cur = newChat(); persist(); renderChats(); renderMode(); renderLog(); inputEl.focus(); } }, iconEl('plus'), 'New chat'),
    chatListEl);

  modeSeg = h('div', { class: 'seg seg-lg ai-mode' },
    h('button', { 'data-m': 'guide', title: 'Guide: reads your traffic and tells you what to test. Sends nothing.', onclick: () => setMode('guide') }, iconEl('decoder'), 'Guide'),
    h('button', { 'data-m': 'agent', title: 'Agent: can send requests itself (in scope, recorded in History).', onclick: () => setMode('agent') }, iconEl('crosshair'), 'Agent'));
  modelPill = h('button', { class: 'ai-model-pill', title: 'Provider settings', onclick: () => sideEls.model?.focus() });
  runInfo = h('div', { class: 'ai-run-info' });
  liveBtn = h('button', { class: 'ai-live-btn', onclick: toggleLive }, h('span', { class: 'ai-live-dot' }), h('span', { class: 'ai-live-label' }, 'Live notes'));
  const top = h('div', { class: 'ai-top' }, modeSeg, modelPill, liveBtn, runInfo, h('div', { class: 'spacer' }),
    h('button', { class: 'btn sm ghost', title: 'Copy this conversation as Markdown', onclick: () => { if (cur) { copyText(transcript(cur)); toast('Conversation copied', 'ok'); } } }, iconEl('copy'), 'Copy'));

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

  chipsEl = h('div', { class: 'ai-chips', hidden: true });
  inputEl = h('textarea', { class: 'ai-input', rows: '1', spellcheck: 'false' });
  inputEl.addEventListener('input', autoGrow);
  inputEl.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) { e.preventDefault(); send(); }
  });
  sendBtn = h('button', { class: 'btn primary ai-send', title: 'Send (Enter)', onclick: send }, iconEl('send'), 'Send');
  stopBtn = h('button', { class: 'btn danger ai-send', title: 'Stop the assistant', onclick: stop, hidden: true }, iconEl('stop'), 'Stop');
  const compose = h('div', { class: 'ai-compose' }, chipsEl, h('div', { class: 'ai-compose-row' }, inputEl, sendBtn, stopBtn),
    h('div', { class: 'ai-compose-foot' }, h('span', {}, 'Right-click any request → '), h('b', {}, 'Ask Assistant'), h('span', {}, ' to attach it. Responses are treated as untrusted data.')));

  const main = h('div', { class: 'ai-main' }, top, logEl, compose);
  root.append(h('div', { class: 'ai-view' }, left, main, buildSide()));

  renderChats();
  renderMode();
  renderLog(true);
  autoGrow();

  invoke('assistant_config').then((c) => { cfg = c; renderSide(); if (!cur || !cur.messages.length) renderLog(); }).catch((e) => toast('Assistant: ' + e, 'error'));
  invoke('assistant_live_status').then((s) => { live = s; renderLive(); }).catch(() => {});
  invoke('ai_usage').then((u) => { usage = u; renderUsage(); }).catch(() => {});
  listen('ai:usage', (u) => { usage = u; renderUsage(); });
  listen('ai:budget', (b) => toast(`AI budget for this project: ${Math.round(b.used * 100)}% used`, 'warn', 8000, { label: 'Open', onClick: () => emit('navigate', 'assistant') }));
  listen('project:changed', () => invoke('ai_usage').then((u) => { usage = u; renderUsage(); }).catch(() => {}));
  listen('assistant:live', (ev) => {
    if (ev.kind === 'status') live = ev.status;
    else if (ev.kind === 'note' && live) live = { ...live, annotated: (live.annotated || 0) + 0, recent: [ev.note, ...(live.recent || [])].slice(0, 40) };
    renderLive();
  });
  on('settings', () => { if (live) { live.scope_ok = scopeHosts().length > 0; renderLive(); } });
  listen('assistant:event', onEvent);
  on('settings', () => renderScopeInfo());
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
  if (!running) invoke('assistant_config').then((c) => { cfg = c; renderSide(); }).catch(() => {});
  invoke('ai_usage').then((u) => { usage = u; renderUsage(); }).catch(() => {});
  renderScopeInfo();
  if (!running) renderChats();
  if (!running && (!cur || !cur.messages.length)) renderLog(); // refresh the start panel's live counts
  setTimeout(() => inputEl && inputEl.focus(), 40);
}
