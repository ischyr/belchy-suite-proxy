// Parameter inventory: every input seen in History (query, body, JSON paths, multipart, cookies,
// ID-like path segments, custom headers) plus JSON keys only ever seen in RESPONSES (hidden /
// mass-assignment candidates), with types, samples, endpoints and "interesting" flags. Built by
// the backend on demand (params_inventory). Feeds Intruder / Fuzzer (value pre-marked with §) and
// the Assistant. The Discover tab (paramdiscover.js) guesses hidden inputs; confirmed finds are
// merged in here, flagged "hidden".
import { h, toast, split, debounce, contextMenu, copyText, statusClass, toEditorText, store, save } from '../util.js';
import * as es from '../emptystate.js';
import { iconEl } from '../icons.js';
import { createMessagePane } from '../editor.js';
import { VTable } from '../vtable.js';
import { invoke } from '../api.js';
import { emit, on, state } from '../store.js';
import { createDiscover, loadRequest, savedFindings, refreshDiscover, selectFinding, markValue, discoverMany } from './paramdiscover.js';
import { sendRequestToIntruder, sendRequestToFuzzer, sendRequestToRepeater } from '../actions.js';

const LOCATIONS = [
  ['request', 'All inputs'], ['query', 'Query'], ['body', 'Form'], ['json', 'JSON'], ['multipart', 'Multipart'],
  ['cookie', 'Cookie'], ['path', 'Path'], ['header', 'Header'], ['response', 'Response-only'],
];
const FLAG_INFO = {
  idor: 'Object identifier: swap in another user\'s value (IDOR / broken object-level authorization)',
  redirect: 'Redirect target: open redirect, OAuth code/token theft',
  ssrf: 'Takes a URL or host: server-side request forgery',
  file: 'File, path or template name: path traversal, LFI, SSTI',
  debug: 'Debug / feature switch: try enabling it',
  privilege: 'Role or permission field: privilege escalation, mass assignment',
  secret: 'Token, key or session value: check reuse, entropy and leakage',
  pricing: 'Price or quantity: business-logic tampering (negative, zero, huge)',
  injection: 'Search / filter / sort input: SQL, NoSQL or command injection',
  reflected: 'Value is echoed in the response: XSS and other injection',
  'response-only': 'Seen only in responses, never sent: send it back (mass assignment / hidden parameter)',
  hidden: 'Never sent by the app, but the server reacts to it (found by Discover)',
};
const HOT = new Set(['hidden', 'idor', 'ssrf', 'redirect', 'file', 'injection', 'privilege', 'reflected', 'response-only']);
const plainView = (s) => ({ raw: s, pretty: s, b64: '', size: s.length, truncated: false, notes: [] });

let root, table, detailEl, reqPane, countEl, searchIn, locSeg, interestingChip, scopeChip, refreshBtn, hiddenChip;
let tabSeg, subviews, discover, discBadge, discControls;
let fromHistory = [];
let all = [];
let hiddenOnly = false;
let meta = { entries: 0, truncated: false };
let loc = 'request';
let interesting = false;
let inScope = false;
let q = '';
let current = null;
let loadedFor = -1;
let loading = false;

const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
const reEsc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

async function load() {
  if (loading) return;
  loading = true;
  refreshBtn.disabled = true;
  countEl.textContent = 'Scanning history…';
  try {
    const inv = await invoke('params_inventory', { scopeOnly: inScope, host: null });
    fromHistory = inv.params;
    merge();
    meta = { entries: inv.entries, truncated: inv.truncated };
    loadedFor = state.rows.length;
  } catch (e) {
    toast('Inventory failed: ' + e, 'error');
  } finally {
    loading = false;
    refreshBtn.disabled = false;
  }
  render();
}

/** History's inventory plus the inputs Discover confirmed (flag "hidden", endpoint = the request it was found on). */
function merge() {
  const out = fromHistory.map((p) => ({ ...p }));
  const finds = savedFindings();
  for (const f of [...finds].reverse()) {
    let p = out.find((x) => x.location === f.location && (f.location === 'header' ? x.name.toLowerCase() === f.name.toLowerCase() : x.name === f.name));
    if (!p) {
      p = { name: f.name, location: f.location, types: ['string'], samples: [], distinct: 0, count: 0, endpoints: [], endpoint_count: 0, hosts: [], flags: [], reflected: false, last_id: null };
      out.push(p);
    }
    p.hidden = [f, ...(p.hidden || [])];
    p.flags = [...new Set(['hidden', ...p.flags, ...(f.flags || []), ...(f.reflected ? ['reflected'] : [])])];
    p.reflected = p.reflected || f.reflected;
    p.endpoints = [{ method: f.method, origin: f.origin, path: f.path, id: null, status: f.status, count: 1, finding: f }, ...p.endpoints];
    p.endpoint_count += 1;
    const host = f.target ? f.target.host : '';
    if (host && !p.hosts.includes(host)) p.hosts = [...p.hosts, host];
  }
  all = out;
  if (discBadge) { discBadge.textContent = String(finds.length); discBadge.hidden = !finds.length; }
}

function visible() {
  const ql = q.toLowerCase();
  return all.filter((p) => !hiddenOnly || p.hidden)
    .filter((p) => (loc === 'request' ? p.location !== 'response' : p.location === loc))
    .filter((p) => !interesting || p.flags.length)
    .filter((p) => !ql || p.name.toLowerCase().includes(ql) || p.samples.some((s) => s.toLowerCase().includes(ql)) || p.endpoints.some((e) => e.path.toLowerCase().includes(ql)) || p.flags.some((f) => f.includes(ql)));
}

function render() {
  const rows = visible().map((p, i) => ({ ...p, id: `${p.location}|${p.name}|${i}` }));
  table.setData(rows);
  const flagged = all.filter((p) => p.flags.length && p.location !== 'response').length;
  const hidden = all.filter((p) => p.location === 'response').length;
  countEl.textContent = all.length
    ? `${rows.length} shown · ${all.length - hidden} inputs (${flagged} flagged) · ${hidden} response-only keys · ${meta.entries.toLocaleString()} requests scanned${meta.truncated ? ' (newest 60k)' : ''}`
    : meta.entries ? 'No parameters found' : '';
  for (const [k, b] of Object.entries(locSeg._btns)) {
    b.classList.toggle('on', k === loc);
    const n = k === 'request' ? all.length - hidden : all.filter((p) => p.location === k).length;
    b.querySelector('.seg-badge').textContent = String(n);
    b.querySelector('.seg-badge').hidden = !n;
  }
  const keep = current && rows.find((r) => r.name === current.name && r.location === current.location);
  if (keep) table.select(keep.id);
  else if (rows.length) table.select(rows[0].id, true); // land on the most interesting parameter
  else showDetail(null);
}

function flagsHtml(flags) {
  return flags.map((f) => `<span class="pi-flag${HOT.has(f) ? ' hot' : ''}" title="${esc(FLAG_INFO[f] || f)}">${esc(f)}</span>`).join('');
}

// ---------------------------------------------------------------------------- marking a parameter

function markParam(text, p) {
  const sep = text.search(/\r?\n\r?\n/);
  const head = sep < 0 ? text : text.slice(0, sep);
  const tail = sep < 0 ? '' : text.slice(sep);
  const m = tail.match(/^\r?\n\r?\n/);
  const gap = m ? m[0] : '';
  const body = tail.slice(gap.length);
  const lines = head.split('\n');
  const leaf = p.name.split('.').pop().replace(/\[\]$/g, '');
  const names = [...new Set([p.name, encodeURIComponent(p.name), p.name.replace(/\[/g, '%5B').replace(/\]/g, '%5D')])].map(reEsc).join('|');
  const once = (str, re, fn) => {
    let hit = false;
    const out = str.replace(re, (...a) => { if (hit) return a[0]; hit = true; return fn(...a); });
    return hit ? out : null;
  };
  let r = null;
  switch (p.location) {
    case 'query': {
      const l0 = once(lines[0], new RegExp(`([?&](?:${names})=)([^&\\s#]*)`), (_, a, v) => `${a}§${v}§`);
      if (l0 != null) { lines[0] = l0; r = lines.join('\n') + tail; }
      break;
    }
    case 'body': {
      const b = once(body, new RegExp(`((?:^|&)(?:${names})=)([^&\\r\\n]*)`), (_, a, v) => `${a}§${v}§`);
      if (b != null) r = head + gap + b;
      break;
    }
    case 'json': {
      const b = once(body, new RegExp(`("${reEsc(leaf)}"\\s*:\\s*)("(?:[^"\\\\]|\\\\.)*"|-?\\d[\\d.eE+-]*|true|false|null)`), (_, a, v) => (v.startsWith('"') ? `${a}"§${v.slice(1, -1)}§"` : `${a}§${v}§`));
      if (b != null) r = head + gap + b;
      break;
    }
    case 'multipart': {
      const b = once(body, new RegExp(`(name="${reEsc(p.name)}"[^\\r\\n]*\\r?\\n(?:[^\\r\\n]+\\r?\\n)*\\r?\\n)([^\\r\\n]*)`), (_, a, v) => `${a}§${v}§`);
      if (b != null) r = head + gap + b;
      break;
    }
    case 'cookie':
    case 'header': {
      for (let i = 1; i < lines.length; i++) {
        let nl = null;
        if (p.location === 'cookie' && /^cookie\s*:/i.test(lines[i])) nl = once(lines[i], new RegExp(`((?:[:;]\\s*)${reEsc(p.name)}=)([^;\\r]*)`), (_, a, v) => `${a}§${v}§`);
        if (p.location === 'header') nl = once(lines[i], new RegExp(`^(${reEsc(p.name)}\\s*:\\s*)([^\\r]*)`, 'i'), (_, a, v) => `${a}§${v}§`);
        if (nl != null) { lines[i] = nl; r = lines.join('\n') + tail; break; }
      }
      break;
    }
    case 'path': {
      const prev = p.name.replace(/\/?:id$/, '');
      const re = prev ? new RegExp(`(/${reEsc(prev)}/)([^/?#\\s]+)`) : /(\s\/)([^/?#\s]+)/;
      const l0 = once(lines[0], re, (_, a, v) => `${a}§${v}§`);
      if (l0 != null) { lines[0] = l0; r = lines.join('\n') + tail; }
      break;
    }
    case 'response': {
      // a key the client never sends: add it, so Intruder/Fuzzer test it as a hidden / mass-assignment input
      if (/^\s*\{/.test(body)) r = head + gap + body.replace(/\{/, `{"${leaf}":"§${p.samples[0] ?? 'test'}§",`);
      else { lines[0] = lines[0].replace(/^(\S+\s+)(\S+)/, (_, a, u) => `${a}${u}${u.includes('?') ? '&' : '?'}${encodeURIComponent(leaf)}=§${encodeURIComponent(p.samples[0] ?? 'test')}§`); r = lines.join('\n') + tail; }
      break;
    }
  }
  return r;
}

async function exampleRequest(p, ep) {
  const x = ep || p.endpoints[0];
  if (x.finding) return { target: x.finding.target, request: { raw: x.finding.request } };
  const e = await invoke('history_get', { id: x.id });
  if (!e) throw new Error('The example request is no longer in History');
  return e;
}

async function sendTo(where, p, ep) {
  try {
    const e = await exampleRequest(p, ep);
    const text = toEditorText(e.request.raw);
    const x = ep || p.endpoints[0];
    const marked = x.finding ? markValue(x.finding) : markParam(text, p);
    if (!marked) toast(`Couldn't locate ${p.name} in the example request; sent unmarked`, 'info');
    if (where === 'intruder') sendRequestToIntruder(e.target, marked || text);
    else if (where === 'fuzzer') sendRequestToFuzzer(e.target, marked || text);
    else sendRequestToRepeater(e.target, text, p.name);
  } catch (err) {
    toast(String(err.message || err), 'error');
  }
}

function askAssistant(p) {
  const lines = [
    `Parameter "${p.name}" (${p.location})`,
    `Types: ${p.types.join(', ') || 'unknown'} · seen ${p.count}× · ${p.distinct} distinct value(s) · ${p.endpoint_count} endpoint(s) · hosts: ${p.hosts.join(', ')}`,
    `Flags: ${p.flags.length ? p.flags.join(', ') : 'none'}${p.reflected ? ' (a value is reflected in a response)' : ''}`,
    `Sample values: ${p.samples.map((s) => JSON.stringify(s)).join(', ')}`,
    'Endpoints:',
    ...p.endpoints.slice(0, 15).map((e) => `  ${e.method} ${e.origin}${e.path} (status ${e.status ?? '—'}, history #${e.id})`),
  ];
  emit('navigate', 'assistant');
  emit('send:assistant', { label: `param ${p.name} (${p.location})`, text: lines.join('\n'), prompt: `How should I test the parameter "${p.name}"? Use the example requests.` });
}

/** What to highlight in the example request: the parameter as it is written there (values may be encoded). */
function searchTerm(p) {
  const leaf = p.name.split('.').pop().replace(/\[\]$/, '');
  switch (p.location) {
    case 'query': case 'body': case 'cookie': return `${p.name}=`;
    case 'json': return `"${leaf}"`;
    case 'multipart': return `name="${p.name}"`;
    case 'header': return `${p.name}:`;
    case 'path': return p.samples[0] || leaf;
    default: return leaf;
  }
}

// ---------------------------------------------------------------------------- detail panel

async function showEndpoint(ep) {
  for (const r of detailEl.querySelectorAll('.pi-ep')) r.classList.toggle('sel', r._ep === ep);
  if (!ep) return reqPane.setEmpty('Select an endpoint');
  if (ep.finding) {
    reqPane.setMessage(plainView(ep.finding.request), { title: `Discovered · ${ep.method} ${ep.path}` });
    if (current && reqPane.setSearch) reqPane.setSearch(searchTerm(current));
    return;
  }
  let e;
  try { e = await invoke('history_get', { id: ep.id }); } catch { e = null; }
  if (!e) return reqPane.setEmpty('No longer in History');
  reqPane.setMessage(e.request, { title: `#${ep.id} ${ep.method} ${ep.path}` });
  if (current && reqPane.setSearch) reqPane.setSearch(searchTerm(current));
}

function showDetail(p) {
  current = p;
  detailEl.textContent = '';
  if (!p) {
    detailEl.append(es.note(all.length ? es.done('Select a parameter', 'Its values, endpoints and why it was flagged show here.') : es.idle('Nothing to show yet')));
    reqPane.setEmpty('Select a parameter');
    return;
  }
  const act = (icon, label, fn, title) => h('button', { class: 'btn sm', title, onclick: fn }, iconEl(icon), label);
  detailEl.append(...[
    h('div', { class: 'pi-d-head' },
      h('span', { class: 'pi-d-name mono' }, p.name),
      h('span', { class: 'pi-loc' }, p.location),
      h('span', { class: 'pi-d-types mono' }, p.types.join(' · '))),
    h('div', { class: 'pi-d-acts' },
      act('intruder', 'Intruder', () => sendTo('intruder', p), p.location === 'response' ? 'Add this key to the example request, marked for Intruder' : 'Example request with this value marked §…§'),
      act('crosshair', 'Fuzzer', () => sendTo('fuzzer', p), 'Example request with this value marked for the Fuzzer'),
      act('repeater', 'Repeater', () => sendTo('repeater', p)),
      act('spark', 'Ask Assistant', () => askAssistant(p)),
      act('copy', 'Copy name', () => { copyText(p.name); toast('Copied', 'ok', 1200); })),
    p.flags.length
      ? h('div', { class: 'pi-d-sec' }, h('div', { class: 'pi-d-label' }, 'Why it\'s interesting'),
          ...p.flags.map((f) => h('div', { class: 'pi-d-flag' }, h('span', { class: `pi-flag${HOT.has(f) ? ' hot' : ''}` }, f), h('span', {}, FLAG_INFO[f] || ''))))
      : null,
    p.hidden
      ? h('div', { class: 'pi-d-sec' }, h('div', { class: 'pi-d-label' }, `Discovered · ${p.hidden.length} endpoint${p.hidden.length === 1 ? '' : 's'}`),
          ...p.hidden.map((f) => h('div', { class: 'pi-disc' },
            h('div', { class: 'pi-disc-head' }, h('span', { class: `pi-m m-${f.method.toLowerCase()}` }, f.method), h('span', { class: 'pi-ep-url mono', title: f.origin + f.path }, f.origin + f.path),
              h('button', { class: 'btn ghost sm', title: 'Open this finding in Discover', onclick: () => { setTab('discover'); selectFinding(f); } }, iconEl('radar'))),
            ...f.reasons.map((r) => h('div', { class: 'pi-disc-r' }, r)))))
      : null,
    p.samples.length || !p.hidden ? h('div', { class: 'pi-d-sec' }, h('div', { class: 'pi-d-label' }, `Sample values · ${p.distinct} distinct`),
      h('div', { class: 'pi-samples' }, p.samples.length ? p.samples.map((s) => h('div', { class: 'pi-sample mono', title: 'Click to copy', onclick: () => { copyText(s); toast('Copied', 'ok', 1000); } }, s === '' ? '(empty)' : s)) : h('span', { class: 'faint' }, 'none'))) : null,
    h('div', { class: 'pi-d-sec' }, h('div', { class: 'pi-d-label' }, `Endpoints · ${p.endpoint_count}${p.endpoint_count > p.endpoints.length ? ` (top ${p.endpoints.length})` : ''}`),
      h('div', { class: 'pi-eps' }, p.endpoints.map((ep) => {
        const row = h('div', { class: 'pi-ep', onclick: () => showEndpoint(ep), oncontextmenu: (e) => { e.preventDefault(); contextMenu(e.clientX, e.clientY, [
          { label: 'Send to Intruder (marked)', action: () => sendTo('intruder', p, ep) },
          { label: 'Send to Fuzzer (marked)', action: () => sendTo('fuzzer', p, ep) },
          { label: 'Send to Repeater', action: () => sendTo('repeater', p, ep) },
        ]); } },
          h('span', { class: `pi-m m-${ep.method.toLowerCase()}` }, ep.method),
          h('span', { class: 'pi-ep-url mono', title: ep.origin + ep.path }, ep.origin + ep.path),
          h('span', { class: `pi-ep-st ${statusClass(ep.status)}` }, ep.status ?? '—'),
          h('span', { class: 'faint' }, ep.finding ? 'found' : `${ep.count}×`));
        row._ep = ep;
        return row;
      })))].filter(Boolean));
  showEndpoint(p.endpoints[0]);
}

async function exportNames(e) {
  const names = [...new Set(visible().map((p) => p.name.split('.').pop().replace(/\[\]$/, '')).filter(Boolean))];
  if (!names.length) return toast('Nothing to export', 'info');
  const r = e.currentTarget.getBoundingClientRect();
  contextMenu(r.left, r.bottom + 4, [
    { header: `${names.length} unique names (current filter)` },
    { label: 'Save as wordlist (params / inventory)', action: async () => {
      try { await invoke('wordlist_add', { category: 'params', name: `inventory-${new Date().toISOString().slice(0, 10)}`, content: names.join('\n') + '\n' }); toast(`Saved ${names.length} names to Wordlists → params`, 'ok'); }
      catch (err) { toast(String(err), 'error'); }
    } },
    { label: 'Copy to clipboard', action: () => { copyText(names.join('\n')); toast('Copied', 'ok'); } },
  ]);
}

// ---------------------------------------------------------------------------- tabs

function setTab(t) {
  save('params-tab', t);
  tabSeg.querySelectorAll('button').forEach((b) => b.classList.toggle('on', b.dataset.s === t));
  subviews.forEach((sv) => sv.classList.toggle('active', sv.dataset.s === t));
  for (const c of discControls) c.classList.toggle('pi-hide', t !== 'discover');
  if (t === 'inventory') table.schedule();
}

async function discoverFrom(p) {
  try {
    const e = await exampleRequest(p);
    loadRequest(e.target, toEditorText(e.request.raw));
    setTab('discover');
  } catch (err) { toast(String(err.message || err), 'error'); }
}

// ---------------------------------------------------------------------------- init

export function init(el) {
  root = el;
  searchIn = h('input', { class: 'input pi-search', placeholder: 'Filter by name, value, path or flag…', spellcheck: 'false' });
  searchIn.addEventListener('input', debounce(() => { q = searchIn.value.trim(); render(); }, 120));
  locSeg = h('div', { class: 'seg pi-seg' });
  locSeg._btns = {};
  for (const [k, label] of LOCATIONS) {
    const b = h('button', { class: 'seg-btn', onclick: () => { loc = k; render(); } }, label, h('span', { class: 'seg-badge', hidden: true }));
    locSeg._btns[k] = b;
    locSeg.append(b);
  }
  interestingChip = h('button', { class: 'chip-toggle', title: 'Only parameters with at least one flag', onclick: () => { interesting = !interesting; interestingChip.classList.toggle('on', interesting); render(); } }, 'Flagged only');
  scopeChip = h('button', { class: 'chip-toggle', title: 'Only in-scope hosts', onclick: () => { inScope = !inScope; scopeChip.classList.toggle('on', inScope); load(); } }, 'In scope');
  refreshBtn = h('button', { class: 'btn sm', title: 'Rebuild from History', onclick: load }, iconEl('refresh'), 'Refresh');
  countEl = h('span', { class: 'pi-count' });
  hiddenChip = h('button', { class: 'chip-toggle', title: 'Only inputs found by Discover', onclick: () => { hiddenOnly = !hiddenOnly; hiddenChip.classList.toggle('on', hiddenOnly); render(); } }, 'Discovered');
  const toolbar = h('div', { class: 'pi-toolbar' }, searchIn, locSeg, interestingChip, hiddenChip, scopeChip);
  const statusLine = h('div', { class: 'pi-status' }, countEl, h('div', { class: 'spacer' }), refreshBtn,
    h('button', { class: 'btn sm', title: 'Export parameter names as a wordlist', onclick: exportNames }, iconEl('wordlist'), 'Export names'));

  table = new VTable({
    columns: [
      { key: 'name', label: 'Parameter', width: 230, html: (r) => `<span class="mono">${esc(r.name)}</span>`, title: (r) => r.name },
      { key: 'location', label: 'Location', width: 90, html: (r) => `<span class="pi-loc">${esc(r.location)}</span>` },
      { key: 'flags', label: 'Flags', width: 220, html: (r) => flagsHtml(r.flags), sortGet: (r) => r.flags.length },
      { key: 'types', label: 'Type', width: 120, get: (r) => r.types.slice(0, 3).join(', ') },
      { key: 'count', label: 'Seen', width: 64, sortGet: (r) => r.count },
      { key: 'endpoint_count', label: 'Endpoints', width: 82, sortGet: (r) => r.endpoint_count },
      { key: 'distinct', label: 'Values', width: 64, sortGet: (r) => r.distinct },
      { key: 'samples', label: 'Sample values', width: 340, get: (r) => r.samples.map((s) => (s === '' ? '∅' : s)).join('  ·  '), title: (r) => r.samples.join('\n') },
      { key: 'hosts', label: 'Hosts', width: 160, get: (r) => r.hosts.join(', ') },
    ],
    sort: { key: 'flags', dir: -1 },
    storeKey: 'params',
    empty: () => (all.length ? es.noMatch() : es.idle('No parameters yet', 'Browse through the proxy, or import a Burp / HAR file in History. Every input seen is listed here.', 'braces')),
    onSelect: (r) => showDetail(r),
    onActivate: (r) => sendTo('intruder', r),
    onContext: (r, e) => contextMenu(e.clientX, e.clientY, [
      { header: `${r.name} (${r.location})` },
      { label: 'Send to Intruder (marked)', action: () => sendTo('intruder', r) },
      { label: 'Send to Fuzzer (marked)', action: () => sendTo('fuzzer', r) },
      { label: 'Send to Repeater', action: () => sendTo('repeater', r) },
      { label: 'Ask Assistant', action: () => askAssistant(r) },
      { label: 'Discover hidden parameters on this endpoint', action: () => discoverFrom(r) },
      { sep: true },
      { label: 'Copy name', action: () => copyText(r.name) },
      { label: 'Copy sample values', action: () => copyText(r.samples.join('\n')) },
    ]),
  });

  detailEl = h('div', { class: 'pi-detail' });
  reqPane = createMessagePane({ title: 'Example request', waiting: 'No request to show yet', empty: 'Select a parameter', storeKey: 'params-req' });
  table.link(reqPane, () => { if (!current) showDetail(null); });
  const bottom = split([h('div', { class: 'card pi-detail-card' }, detailEl), reqPane.el], { dir: 'h', key: 'params-h', initial: 0.42 });
  const invView = h('div', { class: 'subview', 'data-s': 'inventory' }, toolbar, statusLine, split([h('div', { class: 'card pi-table-card' }, table.el), bottom], { dir: 'v', key: 'params-v', initial: 0.52 }));

  // Discover: guess hidden inputs; confirmed finds land in the inventory
  discover = createDiscover({ changed: () => { merge(); render(); } });
  discBadge = h('span', { class: 'seg-badge', hidden: true });
  tabSeg = h('div', { class: 'seg seg-lg' },
    h('button', { 'data-s': 'inventory', onclick: () => setTab('inventory'), title: 'Every input seen in History, plus discovered ones' }, iconEl('list'), 'Inventory'),
    h('button', { 'data-s': 'discover', onclick: () => setTab('discover'), title: 'Guess hidden query / body / JSON / cookie parameters and headers' }, iconEl('radar'), 'Discover', discBadge));
  discControls = [h('div', { class: 'sep' }), ...discover.controls, discover.status];
  root.append(h('div', { class: 'toolbar' }, tabSeg, ...discControls.slice(0, -1), h('div', { class: 'spacer' }), discover.status), h('div', { class: 'subviews' }, invView, discover.view));
  subviews = [invView, discover.view];
  setTab(store('params-tab', 'inventory') === 'discover' ? 'discover' : 'inventory');
  merge();
  showDetail(null);

  on('send:paramminer', ({ target, text }) => { loadRequest(target, text); setTab('discover'); });
  on('params:many', (ids) => { setTab('discover'); discoverMany(ids); });
  on('params:show', ({ name, location }) => {
    setTab('inventory');
    loc = location === 'response' ? 'response' : 'request';
    hiddenOnly = false;
    hiddenChip.classList.remove('on');
    q = '';
    searchIn.value = '';
    render();
    const r = table.data.find((x) => x.name === name && x.location === location);
    if (r) { table.select(r.id, true); table.scrollTo(table.view.indexOf(r)); }
  });
}

export function show() {
  refreshDiscover();
  if (!loading && loadedFor !== state.rows.length) load();
}
