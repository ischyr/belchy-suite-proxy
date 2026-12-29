// JWT page. Token tab: the tokens seen in the project (or a pasted one), the editor that re-signs
// them, and what is known about the token (claims, weak points, who signed it). Test tab: sends
// changed tokens to the server. Keys tab: the key library.
import { h, debounce, toast, contextMenu, copyText, esc, originOf, hostLabel, parseUrlTarget } from '../util.js';
import * as es from '../emptystate.js';
import { createJwtEditor, findJwt } from '../jwteditor.js';
import { renderDecoded, isJwt, jweHeader, analyseJwt, decodeJwt } from '../tokens.js';
import { on, emit } from '../store.js';
import { invoke, listen } from '../api.js';
import { VTable } from '../vtable.js';
import { createKeysView, keyFacts, fetchServerKeys, describe } from '../jwtkeys.js';
import { createTestView } from '../jwttest.js';
import { iconEl } from '../icons.js';

let root = null;
let jwtEd = null;
let input = null;
let decoded = null;
let weakEl = null;
let sigEl = null;
let testBtn = null;
let table = null;
let countEl = null;
let test = null;
let setMode = () => {};
let list = []; // tokens of the project
let current = ''; // the token on the page
let origin = ''; // the site it was sent to, when known

const who = (p) => String(p?.preferred_username || p?.email || p?.username || p?.name || p?.sub || p?.client_id || p?.iss || '');

/** Every JWT of the project, newest first, once per site. */
async function reload() {
  const jar = await invoke('tokenjar_build').catch(() => null);
  if (!jar) return;
  const rows = new Map();
  const add = (host, value, source, ids, last) => {
    const id = `${host}\u0001${value}`;
    const had = rows.get(id);
    if (had) { had.used = [...new Set([...had.used, ...ids])].sort((a, b) => b - a); return; }
    const d = decodeJwt(value);
    const a = analyseJwt(value);
    rows.set(id, { id, host, value, source, used: ids, last, alg: d?.header?.alg || '', who: who(d?.payload), state: a.state, risks: a.risks });
  };
  for (const t of jar.tokens || []) if (t.jwt) add(t.host, t.value, t.source, t.used_in, t.last_id);
  for (const c of jar.cookies || []) if (c.jwt) add(c.host, c.value, `Cookie: ${c.name}`, c.sent_in, Math.max(0, ...c.sent_in, ...c.set_by));
  list = [...rows.values()].sort((a, b) => b.last - a.last);
  table.setData(list);
  countEl.textContent = String(list.length);
  syncTest();
}

const known = () => list.find((t) => t.value === current && (!origin || origin.includes(t.host))) || list.find((t) => t.value === current);

/** Feed a token into the page (from the list, the paste box or another view). */
function load(text, from = '') {
  const tok = findJwt(text) || (text || '').trim();
  if (input.value !== (text || '')) input.value = text || '';
  current = tok;
  origin = from;
  jwtEd.setToken(isJwt(tok) ? tok : '');
  renderInfo();
}

function renderInfo() {
  const tok = current;
  weakEl.textContent = '';
  decoded.textContent = '';
  syncTest();
  const jwe = jweHeader(tok);
  if (jwe) {
    decoded.append(es.note(es.done('Encrypted token (JWE)', `Only the header can be read: ${jwe.alg || '?'} with ${jwe.enc}. The contents need the receiver’s private key.`, 'lock')));
    sigEl.textContent = '';
    return;
  }
  if (!tok || !isJwt(tok)) {
    decoded.append(es.note(tok ? es.done('Not a readable JWT', 'A JWT has three parts, separated by dots, and starts with eyJ.') : es.idle('No token yet', 'Pick a token from the list, or paste one, to see its claims, algorithm and expiry.', 'jwt')));
    sigEl.textContent = '';
    return;
  }
  renderDecoded(decoded, tok, { title: 'Contents' });
  const { risks } = analyseJwt(tok);
  if (risks.length) weakEl.append(h('div', { class: 'jw-sec' }, 'Weak points'), ...risks.map((r) => h('div', { class: 'jw-weak' }, iconEl('alert'), h('span', {}, r))));
  signature(tok);
}

/** Who signed it: saved keys and well-known secrets, checked without sending anything. */
async function signature(tok) {
  sigEl.textContent = '';
  const f = await keyFacts(tok, [origin]);
  if (current !== tok) return;
  sigEl.textContent = '';
  const alg = decodeJwt(tok).header.alg || '';
  const line = (cls, icon, text, ...more) => sigEl.append(h('div', { class: `jw-sig ${cls}` }, iconEl(icon), h('span', {}, text), ...more));
  sigEl.append(h('div', { class: 'jw-sec' }, 'Signature'));
  if (f.secret) {
    line('bad', 'alert', `Signed with a known secret: ${f.secret.secret ? `“${f.secret.secret}”` : 'an empty key'}. You can sign your own tokens.`, h('button', { class: 'btn sm', onclick: () => jwtEd.useSecret(f.secret) }, 'Sign with it'));
  } else if (f.signKey) line('ok', 'check', `Correct: signed with your key ${f.signKey.kid} (${describe(f.signKey).label}).`);
  else if (f.serverKeys.length) line('ok', 'check', `Correct: signed with ${f.serverKeys[0].kid} (${describe(f.serverKeys[0]).label}, public key).`);
  else if (/^none$/i.test(alg) || !tok.split('.')[2]) line('bad', 'alert', 'There is no signature.');
  else if (/^HS/i.test(alg)) line('dim', 'key', 'Shared secret, not one Belchy knows. Use “Recover secret” with a wordlist.');
  else {
    const btn = h('button', { class: 'btn sm', title: 'Asks the token’s issuer and its site for their public keys (a few GET requests)', onclick: async () => {
      btn.disabled = true;
      btn.lastChild.textContent = 'Asking…';
      const r = await fetchServerKeys(tok, origin);
      if (r.keys.length) toast(`${r.keys.length} key${r.keys.length === 1 ? '' : 's'} from ${r.url}, saved on the Keys tab`, 'ok', 5000);
      else toast(`No public keys at the ${r.tried.length} usual addresses`, 'warn', 5000);
      if (current !== tok) return;
      await signature(tok);
      if (r.keys.length && sigEl.querySelector('.jw-sig.dim')) sigEl.append(h('div', { class: 'jw-sig bad' }, iconEl('alert'), h('span', {}, 'None of the server’s current keys signed this token.')));
    } }, iconEl('download'), h('span', {}, 'Get the server’s keys'));
    line('dim', 'key', `Not checked: ${alg || 'this algorithm'} needs the server’s public key.`, btn);
  }
}

function syncTest() {
  if (testBtn) testBtn.disabled = !isJwt(current);
}

/** Opens the Test tab with a request that carried this token (a GET that worked, if there is one). */
async function testCurrent() {
  const row = known();
  let pick = null;
  for (const id of (row?.used || []).slice(0, 12)) {
    const e = await invoke('history_get', { id }).catch(() => null);
    if (!e || !e.request.raw.includes(current)) continue;
    pick ||= e;
    if (/^GET /.test(e.request.raw) && e.summary.status >= 200 && e.summary.status < 300) { pick = e; break; }
  }
  setMode('test');
  if (pick) test.load(pick.target, pick.request.raw.replace(/\r\n/g, '\n'), current);
  else {
    const t = (origin && parseUrlTarget(origin)) || { host: 'example.com', port: 443, tls: true };
    test.load(t, `GET / HTTP/1.1\nHost: ${hostLabel(t)}\nAuthorization: Bearer ${current}\n\n`, current);
  }
  if (!pick) toast('No request with this token in History: fill in the address and a page that needs a login', 'info', 6000);
}

export function init(el) {
  root = el;
  input = h('textarea', { class: 'textarea mono jwt-token', spellcheck: 'false', rows: 3, placeholder: 'Paste a JWT here (eyJ…), or a whole request that has one' });
  input.addEventListener('input', debounce(() => load(input.value), 150));

  const pasteBtn = h('button', { class: 'btn sm', onclick: async () => {
    try {
      const t = await navigator.clipboard.readText();
      if (t) load(t);
      else toast('Clipboard is empty', 'warn', 1600);
    } catch { toast('Clipboard not available', 'warn', 2000); }
  } }, 'Paste');
  const clearBtn = h('button', { class: 'btn ghost sm', onclick: () => { load(''); table.clearSelection?.(); } }, 'Clear');
  testBtn = h('button', { class: 'btn primary sm', disabled: true, title: 'Sends the request that carried this token again with changed tokens, to see which ones the server accepts', onclick: testCurrent }, iconEl('play'), 'Test on the server');

  countEl = h('span', { class: 'tag' }, '0');
  table = new VTable({
    storeKey: 'jwt-list',
    rowHeight: 26,
    empty: () => es.idle('No tokens yet', 'Every JWT seen in traffic is listed here. Browse the site after logging in, or paste a token.', 'jwt'),
    sort: { key: 'last', dir: -1 },
    onSelect: (r) => { if (r && r.value !== current) open(r); },
    onContext: (r, e) => contextMenu(e.clientX, e.clientY, [
      { header: `${r.host} · ${r.source}` },
      { label: 'Test on the server', action: async () => { await open(r); testCurrent(); } },
      { label: 'Copy token', action: () => { copyText(r.value); toast('Copied', 'ok', 1000); } },
      { label: 'Show in the cookie & token jar', action: () => emit('navigate', 'tokenjar') },
    ]),
    columns: [
      { key: 'who', label: 'User', width: 110, cls: 'jw-who', get: (r) => r.who || '—', title: (r) => r.value },
      { key: 'host', label: 'Host', width: 120, fill: true },
      { key: 'alg', label: 'Alg', width: 66, html: (r) => `<span class="${/^(none|HS)/i.test(r.alg) || !r.alg ? 'tj-alg-weak' : ''}">${esc(r.alg || '?')}</span>` },
      { key: 'exp', label: 'Expiry', width: 96, html: (r) => `<span class="tj-exp ${r.state.key}">${esc(r.state.text)}</span>`, sortGet: (r) => ({ expired: 0, soon: 1, valid: 2, noexp: 3 }[r.state.key] ?? 4) },
      { key: 'risks', label: 'Weak', width: 62, align: 'right', html: (r) => (r.risks.length ? `<span class="tj-icount">${r.risks.length}</span>` : '<span class="faint">—</span>'), sortGet: (r) => r.risks.length, title: (r) => r.risks.join('\n') },
    ],
  });
  const listCard = h('div', { class: 'card jw-list' }, h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Tokens in this project'), countEl), table.el);

  jwtEd = createJwtEditor('', { hints: () => [origin] });
  const inputCard = h('div', { class: 'card jwt-input-card' },
    h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Token'), h('div', { class: 'spacer' }), pasteBtn, clearBtn, testBtn),
    input);
  sigEl = h('div', { class: 'jw-sigs' });
  weakEl = h('div', { class: 'jw-weaks' });
  decoded = h('div', { class: 'jwt-decoded' });
  const infoCard = h('div', { class: 'card jwt-decoded-card' },
    h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Decoded')),
    h('div', { class: 'jw-info' }, sigEl, weakEl, decoded));

  const page = h('div', { class: 'jwt-page subview', 'data-m': 'token' }, listCard, h('div', { class: 'jwt-main' }, inputCard, jwtEd.el), infoCard);
  test = createTestView({
    // tokens of the same site and algorithm that ran out: a real signature with a past expiry
    oldTokens: (host, tok) => {
      const d = decodeJwt(tok);
      return list.filter((t) => t.host === host && t.value !== tok && t.state.key === 'expired' && t.alg === d?.header?.alg && decodeJwt(t.value)?.payload?.iss === d?.payload?.iss).map((t) => t.value);
    },
  });
  const testPage = h('div', { class: 'subview jwt-test-page', 'data-m': 'test' }, test.el);
  const keysPage = h('div', { class: 'subview jwt-keys-page', 'data-m': 'keys' }, createKeysView().el);
  const subs = [page, testPage, keysPage];
  const seg = h('div', { class: 'seg seg-lg' },
    h('button', { 'data-m': 'token', onclick: () => setMode('token') }, iconEl('jwt'), 'Token'),
    h('button', { 'data-m': 'test', onclick: () => setMode('test') }, iconEl('shieldcheck'), 'Test'),
    h('button', { 'data-m': 'keys', onclick: () => setMode('keys') }, iconEl('key'), 'Keys'));
  setMode = (m) => {
    seg.querySelectorAll('button').forEach((b) => b.classList.toggle('on', b.dataset.m === m));
    subs.forEach((s) => s.classList.toggle('active', s.dataset.m === m));
  };
  root.append(h('div', { class: 'toolbar' }, seg), h('div', { class: 'subviews' }, ...subs));
  setMode('token');
  load('');
  reload();

  // let other views push a token here (e.g. a "Send to JWT editor" action)
  on('send:jwt', (text) => { setMode('token'); load(text); });
  on('send:jwt-test', async ({ target, text, token }) => {
    emit('navigate', 'jwt');
    setMode('test');
    if (!test.load(target, text, token)) toast('There is no JWT in this request', 'warn', 4000);
  });
  on('jwt-keys-changed', () => { if (isJwt(current)) signature(current); });
  listen('history:batch', debounce(() => { if (root.closest('.view.active') || root.classList.contains('active')) reload(); }, 2000));
}

/** A token of the list; its newest request tells which site it goes to. */
async function open(r) {
  const e = r.used.length ? await invoke('history_get', { id: r.used[0] }).catch(() => null) : null;
  load(r.value, e ? originOf(e.target) : `https://${r.host}`);
}

export function show() { reload(); }
