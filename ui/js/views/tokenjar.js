// Cookie & token jar: every cookie, bearer / API token and JWT seen across proxied traffic,
// decoded and de-duplicated. Cookies show their security flags (HttpOnly, Secure, SameSite, Path,
// expiry) with the common misconfigurations called out; JWTs are decoded inline. Each entry keeps
// a "set by" / "used in" backlink to the exact requests, which open in the message pane below.
import { h, split, debounce, copyText, toast, esc, contextMenu } from '../util.js';
import * as es from '../emptystate.js';
import { iconEl } from '../icons.js';
import { invoke, listen } from '../api.js';
import { emit } from '../store.js';
import { VTable } from '../vtable.js';
import { createMessagePane } from '../editor.js';
import { decodeJwt, renderDecoded } from '../tokens.js';
import { saveText } from '../actions.js';

let root, cookieTable, tokenTable, cookieWrap, tokenWrap, filterIn, countEl, issuesOnly;
let detailEl, pane;
let tab = 'cookies';
let jar = { cookies: [], tokens: [], stats: {} };
let selected = null; // { kind:'cookie'|'token', row }

function trunc(s, n = 48) {
  s = s || '';
  return s.length > n ? s.slice(0, n) + '…' : s;
}

function matches(text, f) {
  return !f || (text || '').toLowerCase().includes(f);
}

function filteredCookies() {
  const f = filterIn.value.trim().toLowerCase();
  return jar.cookies.filter((c) => (!issuesOnly.checked || c.issues.length) && matches(`${c.name} ${c.host} ${c.value} ${c.same_site} ${c.issues.join(' ')}`, f));
}
function filteredTokens() {
  const f = filterIn.value.trim().toLowerCase();
  return jar.tokens.filter((t) => (!issuesOnly.checked || t.risks.length) && matches(`${t.kind} ${t.host} ${t.source} ${t.value} ${t.alg} ${t.basic_user} ${t.state.text} ${t.risks.join(' ')}`, f));
}

// ---- JWT analysis (client-side: expiry is relative to *now*, so it is computed at render) ----

function relTime(sec) {
  const a = Math.abs(sec);
  const u = a < 90 ? `${Math.round(a)}s` : a < 5400 ? `${Math.round(a / 60)}m` : a < 172800 ? `${Math.round(a / 3600)}h` : `${Math.round(a / 86400)}d`;
  return u;
}

/**
 * Expiry state + weaknesses of a JWT: `state` {key, text} drives the Expiry column; `risks` is a
 * list of short findings (alg none, HMAC, no exp, long lifetime, key-location headers, …).
 */
export function analyseJwt(value, nowSec = Date.now() / 1000) {
  const d = decodeJwt(value);
  const risks = [];
  if (!d || !d.header || !d.payload) return { state: { key: 'na', text: '' }, risks, lifetime: null };
  const hd = d.header;
  const p = d.payload;
  const alg = String(hd.alg || '');
  if (!alg || /^none$/i.test(alg)) risks.push('alg "none" — unsigned token');
  else if (/^HS/i.test(alg)) risks.push(`${alg} (shared secret) — try a weak-secret brute force`);
  if (!d.signature && !/^none$/i.test(alg)) risks.push('empty signature');
  for (const k of ['jku', 'x5u', 'jwk']) if (hd[k] != null) risks.push(`"${k}" header — key location an attacker may control`);
  if (hd.kid != null && /[./\\'"]|\s/.test(String(hd.kid))) risks.push('"kid" contains path / quote characters — injection surface');
  let state;
  let lifetime = null;
  if (typeof p.exp !== 'number') {
    state = { key: 'noexp', text: 'no exp' };
    risks.push('no "exp" — the token never expires');
  } else {
    const left = p.exp - nowSec;
    state = left < 0 ? { key: 'expired', text: `expired ${relTime(left)} ago` } : { key: left < 600 ? 'soon' : 'valid', text: `valid ${relTime(left)}` };
    if (typeof p.iat === 'number') {
      lifetime = p.exp - p.iat;
      if (lifetime > 86400 * 7) risks.push(`long lifetime (${relTime(lifetime)})`);
    }
  }
  if (typeof p.nbf === 'number' && p.nbf > nowSec + 60) risks.push('"nbf" is in the future');
  return { state, risks, lifetime };
}

/** The header line this token travels in, ready to paste into a request. */
function asHeader(t) {
  if (t.kind === 'bearer' || (t.jwt && /^authorization/i.test(t.source))) return `Authorization: Bearer ${t.value}`;
  if (t.kind === 'basic') return `Authorization: Basic ${t.value}`;
  const m = /^([A-Za-z0-9-]+)\s*(header)?$/i.exec(t.source || '');
  if (m && /^x-|api|token|auth/i.test(m[1])) return `${m[1]}: ${t.value}`;
  return `Authorization: Bearer ${t.value}`;
}

/** Compact flag chips for the cookie table / detail. */
function flagChipsHtml(c) {
  if (!c.set) return '<span class="tj-faint" title="Only seen in a request Cookie: header — no Set-Cookie captured">sent only</span>';
  const chip = (on, label, warn) => `<span class="tj-flag ${on ? 'on' : warn ? 'bad' : 'off'}">${label}</span>`;
  const ss = c.same_site
    ? `<span class="tj-flag ${/^none$/i.test(c.same_site) && !c.secure ? 'bad' : 'on'}">SS:${esc(c.same_site)}</span>`
    : `<span class="tj-flag ${c.sensitive ? 'bad' : 'off'}">SS:—</span>`;
  return chip(c.http_only, 'HttpOnly', c.sensitive) + chip(c.secure, 'Secure', c.sensitive) + ss;
}

function render() {
  const cs = filteredCookies();
  const ts = filteredTokens();
  cookieTable.setData(cs);
  tokenTable.setData(ts);
  cookieWrap.hidden = tab !== 'cookies';
  tokenWrap.hidden = tab !== 'tokens';
  const s = jar.stats;
  countEl.textContent = tab === 'cookies'
    ? `${cs.length} of ${jar.cookies.length} cookies`
    : `${ts.length} of ${jar.tokens.length} tokens`;
  countEl.title = `${s.cookies || 0} cookies · ${s.tokens || 0} tokens · ${s.jwts || 0} JWTs · ${s.hosts || 0} hosts · ${s.scanned || 0} requests scanned`;
}

async function reload() {
  try { jar = await invoke('tokenjar_build'); } catch { jar = { cookies: [], tokens: [], stats: {} }; }
  if (!jar.cookies) jar.cookies = [];
  if (!jar.tokens) jar.tokens = [];
  // VTable keys rows by a unique `id` — synthesise stable ones.
  jar.cookies.forEach((c) => { c.id = `c\u0001${c.host}\u0001${c.name}`; });
  jar.tokens.forEach((t) => {
    t.id = `t\u0001${t.host}\u0001${t.kind}\u0001${t.value}`;
    const a = t.jwt ? analyseJwt(t.value) : { state: { key: 'na', text: '' }, risks: [] };
    t.state = a.state;
    t.risks = a.risks;
  });
  // keep the current selection if it still exists
  if (selected) {
    const list = selected.kind === 'cookie' ? jar.cookies : jar.tokens;
    const found = selected.kind === 'cookie'
      ? list.find((x) => x.host === selected.row.host && x.name === selected.row.name)
      : list.find((x) => x.host === selected.row.host && x.kind === selected.row.kind && x.value === selected.row.value);
    selected = found ? { kind: selected.kind, row: found } : null;
  }
  render();
  renderDetail();
}

// ---- backlink requests ------------------------------------------------------

async function openRequest(id, wantResponse, searchTerm) {
  try {
    const e = await invoke('history_get', { id });
    if (!e) return pane.setEmpty(`#${id} is no longer in History`);
    const msg = wantResponse ? (e.response || e.request) : e.request;
    pane.setMessage(msg, { title: `#${id} ${e.summary ? e.summary.method + ' ' : ''}${wantResponse ? 'response' : 'request'}` });
    if (searchTerm && pane.setSearch) pane.setSearch(searchTerm);
  } catch (err) {
    pane.setEmpty(String(err.message || err));
  }
}

function refChips(ids, wantResponse, term) {
  if (!ids || !ids.length) return h('span', { class: 'tj-faint' }, 'none');
  return h('span', { class: 'tj-chips' },
    ...ids.map((id) => h('button', { class: 'tj-chip', title: `Open #${id}`, onclick: () => openRequest(id, wantResponse, term) }, `#${id}`)));
}

// ---- detail panel -----------------------------------------------------------

function kv(label, value, cls) {
  return h('div', { class: 'tj-kv' }, h('span', { class: 'tj-k' }, label), h('span', { class: 'tj-v mono ' + (cls || '') }, value));
}
function yn(v) { return h('span', { class: 'tj-v ' + (v ? 'tj-yes' : 'tj-no') }, v ? 'yes' : 'no'); }

function valueRow(value) {
  return h('div', { class: 'tj-valrow' },
    h('code', { class: 'tj-value mono' }, value || '(empty)'),
    h('button', { class: 'btn ghost sm', title: 'Copy value', onclick: () => { copyText(value); toast('Copied', 'ok', 1000); } }, iconEl('copy')));
}

function jwtBlock(value) {
  const box = h('div', { class: 'tj-jwt' });
  renderDecoded(box, value, {
    title: 'Decoded JWT',
    actions: [h('button', { class: 'btn sm', title: 'Open in the JWT editor to re-sign / attack', onclick: () => { emit('navigate', 'jwt'); emit('send:jwt', value); } }, iconEl('jwt'), 'JWT editor')],
  });
  return box;
}

function renderDetail() {
  detailEl.textContent = '';
  pane.setWaiting(jar.cookies.length || jar.tokens.length ? null : 'idle');
  if (!selected) {
    detailEl.append(h('div', { class: 'tj-empty' }, es.note(es.idle(jar.cookies.length || jar.tokens.length ? 'Select a cookie or token' : 'Nothing to show yet', h('p', {}, 'Every cookie, bearer / API token and JWT seen in traffic is collected here — decoded, with its security flags and the exact requests that ', h('b', {}, 'set'), ' or ', h('b', {}, 'used'), ' it. Click a ', h('span', { class: 'tj-chip' }, '#id'), ' to open that request below.')))));
    pane.setEmpty('Select a request id above to see it here.');
    return;
  }
  if (selected.kind === 'cookie') renderCookieDetail(selected.row);
  else renderTokenDetail(selected.row);
}

function renderCookieDetail(c) {
  const badges = h('div', { class: 'tj-badges' });
  if (c.sensitive) badges.append(h('span', { class: 'tj-badge warn' }, 'session / credential'));
  if (c.jwt) badges.append(h('span', { class: 'tj-badge jwt' }, 'JWT'));
  if (c.session) badges.append(h('span', { class: 'tj-badge' }, 'session cookie'));
  if (c.partitioned) badges.append(h('span', { class: 'tj-badge' }, 'Partitioned'));

  detailEl.append(
    h('div', { class: 'tj-dhead' },
      h('span', { class: 'tj-dtitle mono' }, c.name),
      h('span', { class: 'tj-dhost' }, c.host),
      h('div', { class: 'spacer' }), badges),
    valueRow(c.value));

  // flags grid
  const grid = h('div', { class: 'tj-grid' });
  if (c.set) {
    grid.append(...[
      h('div', { class: 'tj-kv' }, h('span', { class: 'tj-k' }, 'HttpOnly'), yn(c.http_only)),
      h('div', { class: 'tj-kv' }, h('span', { class: 'tj-k' }, 'Secure'), yn(c.secure)),
      h('div', { class: 'tj-kv' }, h('span', { class: 'tj-k' }, 'SameSite'), h('span', { class: 'tj-v mono ' + (c.same_site ? '' : 'tj-no') }, c.same_site || 'absent (→ Lax)')),
      kv('Path', c.path || '/'),
      c.domain ? kv('Domain', c.domain) : null,
      kv('Expiry', c.session ? 'session (browser close)' : c.expires),
    ].filter(Boolean));
  } else {
    grid.append(h('div', { class: 'tj-note' }, 'No Set-Cookie captured — flags unknown. This cookie was only seen being sent in requests.'));
  }
  detailEl.append(grid);

  if (c.issues && c.issues.length) {
    detailEl.append(h('div', { class: 'tj-issues' },
      h('div', { class: 'tj-issues-h' }, iconEl('shield'), 'Flag issues'),
      ...c.issues.map((i) => h('div', { class: 'tj-issue' }, i))));
  }

  if (c.jwt) detailEl.append(jwtBlock(c.value));

  detailEl.append(
    h('div', { class: 'tj-refs' },
      h('div', { class: 'tj-ref' }, h('span', { class: 'tj-ref-l' }, 'Set by'), refChips(c.set_by, true, 'Set-Cookie')),
      h('div', { class: 'tj-ref' }, h('span', { class: 'tj-ref-l' }, 'Sent in'), refChips(c.sent_in, false, c.name + '='))));
}

function renderTokenDetail(t) {
  const badges = h('div', { class: 'tj-badges' });
  badges.append(h('span', { class: 'tj-badge kind ' + t.kind }, t.kind));
  if (t.jwt && t.alg) badges.append(h('span', { class: 'tj-badge alg' }, t.alg));
  if (t.state?.text) badges.append(h('span', { class: 'tj-badge exp-' + t.state.key }, t.state.text));

  detailEl.append(
    h('div', { class: 'tj-dhead' },
      h('span', { class: 'tj-dtitle mono' }, t.source),
      h('span', { class: 'tj-dhost' }, t.host),
      h('div', { class: 'spacer' }), badges),
    valueRow(t.value),
    h('div', { class: 'tj-actions' },
      h('button', { class: 'btn ghost sm', title: 'Copy the header line this token travels in', onclick: () => { copyText(asHeader(t)); toast('Copied', 'ok', 1000); } }, iconEl('copy'), 'Copy as header')));

  if (t.risks?.length) {
    detailEl.append(h('div', { class: 'tj-issues' },
      h('div', { class: 'tj-issues-h' }, iconEl('shield'), 'Token weaknesses'),
      ...t.risks.map((i) => h('div', { class: 'tj-issue' }, i))));
  }

  if (t.kind === 'basic' && t.basic_user) {
    detailEl.append(h('div', { class: 'tj-grid' }, kv('Decoded user', t.basic_user, 'hi'),
      h('div', { class: 'tj-note' }, 'HTTP Basic — the password is in the same base64 blob; decode it in the Decoder.')));
  }

  if (t.jwt) detailEl.append(jwtBlock(t.value));
  else if (t.kind === 'bearer') detailEl.append(h('div', { class: 'tj-note' }, 'Opaque bearer token (not a JWT).'));

  detailEl.append(h('div', { class: 'tj-refs' },
    h('div', { class: 'tj-ref' }, h('span', { class: 'tj-ref-l' }, 'Used in'), refChips(t.used_in, false, t.kind === 'bearer' || t.jwt ? trunc(t.value, 24) : t.value))));
}

// ---- export -----------------------------------------------------------------

const COOKIE_COLS = ['host', 'name', 'value', 'http_only', 'secure', 'same_site', 'path', 'domain', 'expires', 'sensitive', 'jwt', 'issues', 'set_by', 'sent_in', 'seen'];
const TOKEN_COLS = ['host', 'kind', 'source', 'alg', 'value', 'expiry', 'risks', 'basic_user', 'used_in', 'seen'];

function exportRows(fmt) {
  const isC = tab === 'cookies';
  const list = isC ? filteredCookies() : filteredTokens();
  const cols = isC ? COOKIE_COLS : TOKEN_COLS;
  const pick = (r) => Object.fromEntries(cols.map((k) => [k, k === 'expiry' ? r.state?.text || '' : r[k]]));
  const name = `belchy-${isC ? 'cookies' : 'tokens'}.${fmt}`;
  if (fmt === 'json') return saveText(name, JSON.stringify(list.map(pick), null, 2));
  const q = (v) => {
    const s = Array.isArray(v) ? v.join('; ') : v == null ? '' : String(v);
    return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  };
  saveText(name, [cols.join(','), ...list.map((r) => cols.map((k) => q(pick(r)[k])).join(','))].join('\n') + '\n');
}

function exportMenu(e) {
  const r = e.currentTarget.getBoundingClientRect();
  const n = tab === 'cookies' ? filteredCookies().length : filteredTokens().length;
  contextMenu(r.left, r.bottom + 4, [
    { header: `${n} ${tab === 'cookies' ? 'cookies' : 'tokens'} (current filter)` },
    { label: 'Save as JSON…', action: () => exportRows('json') },
    { label: 'Save as CSV…', action: () => exportRows('csv') },
  ]);
}

function selectCookie(c) { selected = { kind: 'cookie', row: c }; markSel(); renderDetail(); }
function selectToken(t) { selected = { kind: 'token', row: t }; markSel(); renderDetail(); }
function markSel() { /* VTable manages row selection highlight itself */ }

// ---- init -------------------------------------------------------------------

function setTab(t) {
  tab = t;
  for (const b of root.querySelectorAll('.tj-tabs button')) b.classList.toggle('on', b.dataset.t === t);
  render();
}

export function init(el) {
  root = el;
  const tabs = h('div', { class: 'seg tj-tabs' },
    h('button', { 'data-t': 'cookies', class: 'on', onclick: () => setTab('cookies') }, iconEl('cookie'), 'Cookies'),
    h('button', { 'data-t': 'tokens', onclick: () => setTab('tokens') }, iconEl('key'), 'Tokens & JWTs'));
  filterIn = h('input', { class: 'input sm tj-filter', placeholder: 'Filter name / host / value / flag', spellcheck: 'false' });
  filterIn.addEventListener('input', debounce(render, 150));
  issuesOnly = h('input', { type: 'checkbox', onchange: render });
  countEl = h('span', { class: 'filter-summary' });
  const refresh = h('button', { class: 'btn ghost sm', title: 'Rebuild from History', onclick: reload }, iconEl('refresh'), 'Refresh');
  const exportBtn = h('button', { class: 'btn ghost sm', title: 'Save the current list as JSON or CSV', onclick: exportMenu }, iconEl('download'), 'Export');
  const toolbar = h('div', { class: 'toolbar tj-toolbar' }, tabs, filterIn,
    h('label', { class: 'grep-chk', title: 'Only cookies with flag issues / tokens with weaknesses' }, issuesOnly, 'Issues only'),
    h('div', { class: 'spacer' }), countEl, exportBtn, refresh);

  cookieTable = new VTable({
    storeKey: 'tj-cookies',
    empty: () => (jar.cookies.length ? es.noMatch() : es.idle('No cookies yet', 'Browse the target: every cookie seen in traffic is listed here.', 'cookie')),
    rowHeight: 26,
    onSelect: selectCookie,
    sort: { key: 'sensitive', dir: -1 },
    rowClass: (r) => (r.issues && r.issues.length ? 'tj-row-warn' : ''),
    columns: [
      { key: 'name', label: 'Name', width: 170, cls: 'mono', html: (r) => esc(r.name) + (r.jwt ? ' <span class="tj-tag">JWT</span>' : '') + (r.sensitive ? ' <span class="tj-tag sens">session</span>' : ''), title: (r) => r.value },
      { key: 'host', label: 'Host', width: 150 },
      { key: 'flags', label: 'Flags', width: 190, html: flagChipsHtml, sortGet: (r) => (r.http_only ? 1 : 0) + (r.secure ? 1 : 0) },
      { key: 'issues', label: 'Issues', width: 58, align: 'right', html: (r) => (r.issues && r.issues.length ? `<span class="tj-icount">${r.issues.length}</span>` : '<span class="tj-faint">—</span>'), sortGet: (r) => (r.issues ? r.issues.length : 0) },
      { key: 'seen', label: 'Seen', width: 50, align: 'right' },
      { key: 'value', label: 'Value', width: 200, fill: true, cls: 'mono', get: (r) => trunc(r.value, 120), title: (r) => r.value },
    ],
  });
  tokenTable = new VTable({
    storeKey: 'tj-tokens',
    empty: () => (jar.tokens.length ? es.noMatch() : es.idle('No tokens yet', 'Every bearer token, API token and JWT seen in traffic is listed here.', 'key')),
    rowHeight: 26,
    onSelect: selectToken,
    sort: { key: 'jwt', dir: -1 },
    columns: [
      { key: 'kind', label: 'Kind', width: 72, html: (r) => `<span class="tj-tag kind ${esc(r.kind)}">${esc(r.kind)}</span>` },
      { key: 'host', label: 'Host', width: 150 },
      { key: 'source', label: 'Source', width: 130, get: (r) => r.source },
      { key: 'alg', label: 'Alg', width: 64, html: (r) => (r.alg ? `<span class="${/^(none|HS)/i.test(r.alg) ? 'tj-alg-weak' : ''}">${esc(r.alg)}</span>` : r.jwt ? '?' : '') },
      { key: 'expiry', label: 'Expiry', width: 104, html: (r) => (r.state.text ? `<span class="tj-exp ${r.state.key}">${esc(r.state.text)}</span>` : '<span class="tj-faint">—</span>'), sortGet: (r) => ({ expired: 0, soon: 1, valid: 2, noexp: 3, na: 4 }[r.state.key] ?? 5), title: (r) => r.state.text },
      { key: 'risks', label: 'Risks', width: 54, align: 'right', html: (r) => (r.risks.length ? `<span class="tj-icount">${r.risks.length}</span>` : '<span class="tj-faint">—</span>'), sortGet: (r) => r.risks.length, title: (r) => r.risks.join('\n') },
      { key: 'seen', label: 'Seen', width: 50, align: 'right' },
      { key: 'value', label: 'Value', width: 200, fill: true, cls: 'mono', get: (r) => trunc(r.value, 120), title: (r) => r.value },
    ],
  });
  cookieWrap = h('div', { class: 'card tj-list' }, cookieTable.el);
  tokenWrap = h('div', { class: 'card tj-list', hidden: true }, tokenTable.el);

  detailEl = h('div', { class: 'tj-detail' });
  pane = createMessagePane({ title: 'Request', waiting: 'No request to show yet', empty: 'Select a request id above to see it here.', storeKey: 'tj-req' });
  const rightCol = h('div', { class: 'tj-right' },
    split([detailEl, h('div', { class: 'card tj-reqcard' }, pane.el)], { dir: 'v', key: 'tj-v', initial: 0.56, min: 160 }));

  const left = h('div', { class: 'tj-left' }, cookieWrap, tokenWrap);
  root.append(h('div', { class: 'tj-page' }, toolbar, split([left, rightCol], { dir: 'h', key: 'tj-h', initial: 0.56, min: 420 })));

  renderDetail();
  reload();
  listen('history:batch', debounce(() => { if (root.closest('.view.active')) reload(); }, 2000));
}

export function show() { reload(); }
