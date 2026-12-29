// OAuth / OIDC. Flow: walk through a login by hand (endpoints, client, PKCE, authorization request,
// code, tokens), filled in from the logins seen in History. Test: send the authorization request
// again with changed values (oauthtest.js). PKCE and hashing use WebCrypto.
import { h, toast, debounce, copyText, originOf, esc, toEditorText } from '../util.js';
import { iconEl } from '../icons.js';
import { invoke } from '../api.js';
import { state, on, emit } from '../store.js';
import { pget, pset } from '../pstore.js';
import { renderDecoded, decodeJwt } from '../tokens.js';
import { httpSend } from '../authhttp.js';
import { getEntry } from '../actions.js';
import { VTable } from '../vtable.js';
import { readAuth } from '../oauthattack.js';
import { createOauthTest } from '../oauthtest.js';
import * as es from '../emptystate.js';

const DEFAULTS = {
  issuer: '', auth_endpoint: '', token_endpoint: '',
  client_id: '', client_secret: '', client_auth: 'post', redirect_uri: 'https://localhost/callback',
  scope: 'openid profile email', extra: '',
  state: '', nonce: '', verifier: '', challenge: '',
  code: '', grant: 'authorization_code', refresh_token: '', username: '', password: '',
};
const GRANTS = [['authorization_code', 'Authorization code'], ['refresh_token', 'Refresh token'], ['client_credentials', 'Client credentials'], ['password', 'Username and password']];
let cfg = { ...DEFAULTS };
const inputs = {};
let logins = []; // { id, entry, e, params, n, token }
let table;
let answer;
let facts;
let authUrl;
let codeNote;
let setMode;
let test;
let root_;

const save = debounce(() => pset('oauth', cfg), 400);
const put = (patch) => {
  Object.assign(cfg, patch);
  for (const k of Object.keys(patch)) if (inputs[k]) inputs[k].value = cfg[k];
  save();
  shape();
};

// ---- encoding -------------------------------------------------------------
const b64url = (bytes) => btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const rand = (n) => b64url(crypto.getRandomValues(new Uint8Array(n)));
const challengeOf = async (v) => b64url(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(v))));
const form = (obj) => Object.entries(obj).filter(([, v]) => v != null && v !== '').map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`).join('&');

async function regenerate() {
  const verifier = rand(32);
  put({ verifier, challenge: await challengeOf(verifier), state: rand(16), nonce: rand(16) });
}

// ---- logins seen in History -------------------------------------------------
const isAuth = (e) => /(^|&)client_id=/.test(e.query || '') && /(^|&)(response_type|request_uri|redirect_uri)=/.test(e.query);
const isToken = (e) => (e.body_params || []).includes('grant_type');

/** One row per app and login address; the newest request stands for it. */
function readLogins() {
  const seen = new Map();
  const tokens = [];
  for (const e of state.rows) {
    if (isToken(e)) tokens.push(e);
    if (!isAuth(e)) continue;
    const p = Object.fromEntries(new URLSearchParams(e.query));
    const key = `${e.host}|${e.path}|${p.client_id}|${p.redirect_uri || ''}`;
    const old = seen.get(key);
    seen.set(key, { id: key, entry: e.id, e, params: p, n: (old ? old.n : 0) + 1 });
  }
  logins = [...seen.values()].reverse();
  for (const l of logins) {
    // the token request that follows it: same login server first, else the next one
    l.token = tokens.find((t) => t.id > l.entry && t.host === l.e.host) || tokens.find((t) => t.host === l.e.host) || null;
  }
  table.setData(logins);
}

async function useLogin(l) {
  const p = l.params;
  const known = ['client_id', 'redirect_uri', 'scope', 'state', 'nonce', 'code_challenge', 'code_challenge_method', 'response_type'];
  const origin = originOf(l.e);
  const patch = {
    grant: 'authorization_code', auth_endpoint: origin + l.e.path, client_id: p.client_id || '', redirect_uri: p.redirect_uri || '', scope: p.scope || '', client_secret: '', token_endpoint: '',
    issuer: /\/(oauth2?|authorize|auth|connect|protocol)(\/|$)/i.test(l.e.path) ? origin + l.e.path.replace(/\/(oauth2?|authorize|auth|connect|protocol)(\/.*)?$/i, '') : origin,
    extra: Object.entries(p).filter(([k]) => !known.includes(k)).map(([k, v]) => `${k}=${v}`).join('\n'), code: '',
  };
  if (l.token) {
    patch.token_endpoint = originOf(l.token) + l.token.path;
    const e = await getEntry(l.token.id);
    const text = e ? toEditorText(e.request.raw) : '';
    const body = Object.fromEntries(new URLSearchParams(text.slice(text.search(/\n\n/) + 2)));
    if (body.client_secret) patch.client_secret = body.client_secret;
    const basic = /\nauthorization:\s*basic\s+(\S+)/i.exec(text);
    if (basic) { try { const [, ...rest] = atob(basic[1]).split(':'); Object.assign(patch, { client_secret: decodeURIComponent(rest.join(':')), client_auth: 'basic' }); } catch { /* not ours */ } }
  }
  put(patch);
  await regenerate(); // the values of the seen login belong to its own code
  showUrl();
  toast(`Filled in from ${l.e.host}${patch.token_endpoint ? '' : '. The token endpoint was not seen: use Discover'}`, 'ok', 3500);
}

async function testLogin(l) {
  const e = await getEntry(l.entry);
  if (e) loadTest(e.target, toEditorText(e.request.raw));
}
function loadTest(target, text) {
  setMode('test');
  if (!test.load(target, text)) toast('This request doesn’t start an OAuth login', 'warn', 4000);
}

// ---- actions --------------------------------------------------------------
function describeServer(j) {
  const list = (k) => (Array.isArray(j[k]) ? j[k] : null);
  const out = [];
  const add = (cls, icon, t) => out.push(h('div', { class: `jt-fact ${cls}` }, iconEl(icon), h('span', {}, t)));
  const types = list('response_types_supported') || [];
  const pkce = list('code_challenge_methods_supported');
  const implicit = types.filter((t) => /token/.test(t));
  if (implicit.length) add('warn', 'alert', `Tokens in the address are offered: ${implicit.join(', ')}`);
  if (!pkce) add('warn', 'alert', 'PKCE is not announced');
  else add(pkce.some((m) => /^plain$/i.test(m)) ? 'warn' : 'ok', 'key', `PKCE methods: ${pkce.join(', ')}`);
  if (list('grant_types_supported')) add('dim', 'list', `Grants: ${j.grant_types_supported.join(', ')}`);
  if (j.registration_endpoint) add('warn', 'alert', `New apps can be registered at ${j.registration_endpoint}: check whether anyone may do that`);
  if ((list('token_endpoint_auth_methods_supported') || []).includes('none')) add('dim', 'lock', 'Apps without a secret are allowed');
  if ((list('id_token_signing_alg_values_supported') || []).some((a) => /^none$/i.test(a))) add('bad', 'alert', 'Unsigned ID tokens (alg “none”) are offered');
  facts.replaceChildren(...out);
}

async function discover(ev) {
  const typed = (cfg.issuer || '').trim().replace(/\/+$/, '');
  if (!typed) return toast('Enter the address of the login server first', 'warn');
  const base = /^https?:\/\//i.test(typed) ? typed : `https://${typed}`;
  const b = ev.currentTarget;
  b.disabled = true;
  const u = new URL(base);
  const tries = /\.well-known\//.test(base) ? [base] : [...new Set([`${base}/.well-known/openid-configuration`, `${u.origin}/.well-known/oauth-authorization-server${u.pathname === '/' ? '' : u.pathname}`, `${u.origin}/.well-known/openid-configuration`])];
  let last = '';
  try {
    for (const url of tries) {
      try {
        const { status, body } = await httpSend('GET', url);
        last = `${status} from ${url}`;
        const j = status === 200 ? JSON.parse(body) : null;
        if (j && (j.authorization_endpoint || j.token_endpoint)) {
          put({ issuer: base, auth_endpoint: j.authorization_endpoint || cfg.auth_endpoint, token_endpoint: j.token_endpoint || cfg.token_endpoint });
          describeServer(j);
          return undefined;
        }
      } catch (e) { last = String(e.message || e); }
    }
    facts.replaceChildren(h('div', { class: 'jt-fact bad' }, iconEl('alert'), h('span', {}, `No description of the login server was found (${last})`)));
  } finally {
    b.disabled = false;
  }
  return undefined;
}

function buildUrl() {
  try {
    const u = new URL(cfg.auth_endpoint);
    const params = { response_type: 'code', client_id: cfg.client_id, redirect_uri: cfg.redirect_uri, scope: cfg.scope, state: cfg.state, nonce: cfg.nonce, code_challenge: cfg.challenge, code_challenge_method: cfg.challenge ? 'S256' : '' };
    for (const [k, v] of Object.entries(params)) if (v) u.searchParams.set(k, v);
    for (const line of (cfg.extra || '').split('\n')) { const i = line.indexOf('='); if (i > 0) u.searchParams.set(line.slice(0, i).trim(), line.slice(i + 1).trim()); }
    return u.toString();
  } catch {
    return '';
  }
}
function showUrl() { if (authUrl) authUrl.value = buildUrl(); }
const needUrl = () => { showUrl(); if (!authUrl.value) toast('Set the authorization endpoint first', 'warn'); return authUrl.value; };

/** The newest answer of the login server in History. `quiet`: only when it belongs to this state. */
function findCode(quiet) {
  const back = (e) => /(^|&)code=/.test(e.query || '') && !isAuth(e);
  const mine = (e) => !!cfg.state && new URLSearchParams(e.query).get('state') === cfg.state;
  const rows = [...state.rows].reverse().filter(back);
  let path = '';
  try { path = new URL(cfg.redirect_uri).pathname; } catch { /* custom scheme */ }
  const hit = rows.find(mine) || (quiet ? null : rows.find((e) => !path || e.path === path));
  if (!hit) { if (!quiet) toast('No callback with a code in History yet: finish the login in the browser first', 'warn', 4500); return; }
  const code = new URLSearchParams(hit.query).get('code');
  if (quiet && (cfg.code === code || cfg.grant !== 'authorization_code')) return;
  put({ code });
  codeNote.textContent = mine(hit) ? 'From your login. A code works once and only for a minute or so.' : 'From another login (its state is different), so your PKCE verifier will not fit.';
  codeNote.classList.toggle('cc-warn', !mine(hit));
}

async function exchange(ev) {
  if (!cfg.token_endpoint) { toast('Set the token endpoint', 'warn'); return; }
  const g = cfg.grant;
  const body = { grant_type: g };
  const headers = [];
  if (cfg.client_auth === 'basic' && cfg.client_secret) headers.push(['Authorization', `Basic ${btoa(`${encodeURIComponent(cfg.client_id)}:${encodeURIComponent(cfg.client_secret)}`)}`]);
  else Object.assign(body, { client_id: cfg.client_id, client_secret: cfg.client_secret });
  if (g === 'authorization_code') Object.assign(body, { code: cfg.code, redirect_uri: cfg.redirect_uri, code_verifier: cfg.verifier });
  else if (g === 'refresh_token') body.refresh_token = cfg.refresh_token;
  else if (g === 'password') Object.assign(body, { username: cfg.username, password: cfg.password, scope: cfg.scope });
  else body.scope = cfg.scope;
  if (g === 'authorization_code' && !cfg.code) { toast('Get a code first (step 2)', 'warn'); return; }
  const b = ev.currentTarget;
  b.disabled = true;
  answer.replaceChildren(es.note(es.busy('', 'Asking for tokens…'), 'sm'));
  try {
    const r = await httpSend('POST', cfg.token_endpoint, { headers, body: form(body) });
    showAnswer(r);
  } catch (e) {
    answer.replaceChildren(es.note(es.done('No answer', String(e.message || e), 'alert'), 'sm'));
  } finally {
    b.disabled = false;
  }
}

const HINT = {
  invalid_grant: 'The code or refresh token was already used, is too old, or doesn’t fit the redirect_uri or the PKCE verifier.',
  invalid_client: 'The client_id or its secret is wrong, or the secret is expected in the other place (body or header).',
  unauthorized_client: 'This app may not use this grant.',
  unsupported_grant_type: 'The server doesn’t offer this grant.',
  invalid_scope: 'One of the scopes doesn’t exist or isn’t allowed for this app.',
};

function showAnswer({ status, body }) {
  let j = null;
  try { j = JSON.parse(body); } catch { /* not JSON */ }
  const out = [];
  const ok = status < 400 && j && (j.access_token || j.id_token);
  out.push(h('div', { class: `jt-fact ${ok ? 'ok' : 'bad'}` }, iconEl(ok ? 'check' : 'alert'), h('span', {}, ok ? `${status}: tokens received${j.expires_in ? `, valid for ${Math.round(j.expires_in / 60)} minutes` : ''}${j.scope ? `. Scope: ${j.scope}` : ''}` : `${status}${j && j.error ? `: ${j.error}` : ''}${j && j.error_description ? ` (${j.error_description})` : ''}${j && HINT[j.error] ? `. ${HINT[j.error]}` : ''}`)));
  if (j && j.refresh_token) { put({ refresh_token: j.refresh_token }); }
  const cards = ['id_token', 'access_token', 'refresh_token'].filter((k) => j && typeof j[k] === 'string').map((k) => {
    const el = h('div', { class: 'oauth-claims' });
    const tok = j[k];
    renderDecoded(el, tok, { title: k, actions: [
      decodeJwt(tok) ? h('button', { class: 'btn ghost xs', onclick: () => { emit('navigate', 'jwt'); emit('send:jwt', tok); } }, 'Open in JWT') : null,
      h('button', { class: 'btn ghost xs icon', title: 'Copy the token', onclick: () => { copyText(tok); toast('Copied', 'ok', 1200); } }, iconEl('copy'))].filter(Boolean) });
    return el;
  });
  if (cards.length) out.push(h('div', { class: 'oauth-claimcols' }, cards));
  let pretty = body;
  if (j) pretty = JSON.stringify(j, null, 2);
  out.push(h('details', { open: !ok }, h('summary', {}, 'Whole answer'), h('pre', { class: 'oauth-raw mono' + (status >= 400 ? ' err' : '') }, pretty || '(empty)')));
  answer.replaceChildren(...out);
}

// ---- view -----------------------------------------------------------------
function field(key, label, { placeholder = '', mono = false, type = 'text', grants = null, copy = false, onInput = null } = {}) {
  const inp = h('input', { class: 'input' + (mono ? ' mono' : ''), type, placeholder, spellcheck: 'false', autocomplete: 'off', value: cfg[key] || '' });
  inp.addEventListener('input', () => { cfg[key] = inp.value; save(); showUrl(); if (onInput) onInput(); });
  inputs[key] = inp;
  const el = h('label', { class: 'oauth-field' + (copy ? ' has-copy' : '') }, h('span', {}, label), inp,
    copy ? h('button', { class: 'btn ghost xs oauth-inlinecopy', type: 'button', title: 'Copy', onclick: () => { copyText(cfg[key]); toast('Copied', 'ok', 1200); } }, iconEl('copy')) : null);
  if (grants) el.dataset.grants = grants.join(' ');
  return el;
}
function choose(key, label, options, grants) {
  const s = h('select', { class: 'select' }, options.map(([v, l]) => h('option', { value: v }, l)));
  s.value = cfg[key];
  s.addEventListener('change', () => { cfg[key] = s.value; save(); shape(); });
  inputs[key] = s;
  const el = h('label', { class: 'oauth-field' }, h('span', {}, label), s);
  if (grants) el.dataset.grants = grants.join(' ');
  return el;
}
const card = (title, tools, ...body) => h('div', { class: 'card oauth-card' }, h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, title), h('div', { class: 'spacer' }), tools), h('div', { class: 'card-body' }, ...body));

/** Shows only what the chosen grant needs. */
function shape() {
  if (!root_) return;
  root_.querySelectorAll('[data-grants]').forEach((el) => { el.hidden = !el.dataset.grants.split(' ').includes(cfg.grant); });
  showUrl();
}

function flowPage() {
  const CODE = ['authorization_code'];
  table = new VTable({
    storeKey: 'oauth-logins',
    empty: () => es.idle('No logins seen yet', 'Log in to the site through Belchy. OAuth and OpenID Connect logins are listed here and fill in the rest.', 'lock'),
    onSelect: (l) => { useBtn.disabled = testBtn.disabled = !l; },
    onActivate: useLogin,
    columns: [
      { key: 'host', label: 'Login server', width: 190, get: (l) => l.e.host, title: (l) => originOf(l.e) + l.e.path },
      { key: 'client', label: 'App (client_id)', width: 190, get: (l) => l.params.client_id },
      { key: 'back', label: 'Sent back to', width: 260, fill: true, cls: 'dim', get: (l) => l.params.redirect_uri || '' },
      { key: 'type', label: 'Type', width: 90, cls: 'dim', get: (l) => l.params.response_type || 'by reference' },
      { key: 'pkce', label: 'PKCE', width: 74, html: (l) => (l.params.code_challenge ? esc(l.params.code_challenge_method || 'plain') : l.params.request_uri ? '<span class="faint">?</span>' : '<span class="cc-warn">no</span>') },
      { key: 'n', label: 'Seen', width: 58, align: 'right' },
    ],
  });
  const picked = () => logins.find((l) => l.id === table.selectedId);
  const useBtn = h('button', { class: 'btn sm', disabled: true, title: 'Fill in everything below from this login', onclick: () => { const l = picked(); if (l) useLogin(l); } }, iconEl('down'), 'Use it');
  const testBtn = h('button', { class: 'btn sm primary', disabled: true, title: 'Which changed versions of this login does the server accept?', onclick: () => { const l = picked(); if (l) testLogin(l); } }, iconEl('shieldcheck'), 'Test it');
  const seen = h('div', { class: 'card oauth-seen' }, h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Logins in this project'), h('div', { class: 'spacer' }), useBtn, testBtn), table.el);

  facts = h('div', { class: 'jt-facts oauth-facts' });
  const extra = h('textarea', { class: 'input mono oauth-extra', rows: '2', spellcheck: 'false', placeholder: 'prompt=login\naudience=https://api.example.com', value: cfg.extra || '' });
  extra.addEventListener('input', () => { cfg.extra = extra.value; save(); showUrl(); });
  inputs.extra = extra;
  const extraField = h('label', { class: 'oauth-field' }, h('span', {}, 'More parameters (one name=value per line)'), extra);
  extraField.dataset.grants = CODE.join();

  const setup = card('1 · Server and app', null,
    h('div', { class: 'oauth-row' }, field('issuer', 'Login server', { placeholder: 'https://accounts.example.com' }), h('button', { class: 'btn', title: 'Reads /.well-known/openid-configuration', onclick: discover }, iconEl('search'), 'Discover')),
    facts,
    h('div', { class: 'oauth-grid' },
      choose('grant', 'Grant', GRANTS),
      field('token_endpoint', 'Token endpoint', { placeholder: 'https://…/token' }),
      field('client_id', 'client_id'),
      field('auth_endpoint', 'Authorization endpoint', { placeholder: 'https://…/authorize', grants: CODE }),
      field('client_secret', 'client_secret (if the app has one)'),
      choose('client_auth', 'Send the secret in', [['post', 'the body'], ['basic', 'the Authorization header']]),
      field('redirect_uri', 'redirect_uri', { grants: CODE }),
      field('scope', 'scope', { grants: ['authorization_code', 'client_credentials', 'password'] }),
      field('username', 'Username', { grants: ['password'] }),
      field('password', 'Password', { type: 'password', grants: ['password'] })),
    extraField);

  authUrl = h('textarea', { class: 'input mono oauth-url', rows: '4', readonly: true, spellcheck: 'false', placeholder: 'Set the authorization endpoint and the app first' });
  codeNote = h('div', { class: 'faint oauth-codenote' });
  const login = card('2 · Log in', h('button', { class: 'btn ghost sm', title: 'New state, nonce and PKCE values', onclick: regenerate }, iconEl('refresh'), 'New values'),
    authUrl,
    h('div', { class: 'oauth-btns' },
      h('button', { class: 'btn sm primary', title: 'In the browser that goes through Belchy, so the callback is seen', onclick: () => { const u = needUrl(); if (u) invoke('launch_browser', { url: u }).then((m) => toast(m, 'ok', 2500)).catch((e) => toast(String(e), 'error')); } }, iconEl('external'), 'Open in browser'),
      h('button', { class: 'btn sm', onclick: () => { const u = needUrl(); if (u) { copyText(u); toast('Copied', 'ok', 1200); } } }, iconEl('copy'), 'Copy')),
    h('div', { class: 'oauth-grid' },
      field('verifier', 'code_verifier', { mono: true, copy: true, onInput: async () => { put({ challenge: cfg.verifier ? await challengeOf(cfg.verifier) : '' }); } }),
      field('challenge', 'code_challenge (S256)', { mono: true, copy: true }),
      field('state', 'state', { mono: true, copy: true }),
      field('nonce', 'nonce', { mono: true, copy: true })),
    h('div', { class: 'oauth-row' }, field('code', 'Code from the callback', { mono: true, placeholder: 'filled in by itself after the login' }), h('button', { class: 'btn', onclick: () => findCode(false) }, iconEl('search'), 'Find in History')),
    codeNote);
  login.dataset.grants = CODE.join();

  answer = h('div', { class: 'oauth-answer' }, es.note(es.idle('No tokens yet', 'The answer of the token endpoint is shown here, decoded.', 'key'), 'sm'));
  const tokens = card('3 · Tokens', h('button', { class: 'btn sm primary', onclick: exchange }, iconEl('send'), 'Get tokens'),
    field('refresh_token', 'refresh_token', { mono: true, copy: true, grants: ['refresh_token'] }), answer);

  return h('div', { class: 'subview oauth-view', 'data-m': 'flow' }, seen, h('div', { class: 'oauth-col' }, setup), h('div', { class: 'oauth-col' }, login, tokens));
}

export function init(root) {
  root_ = root;
  cfg = { ...DEFAULTS, ...(pget('oauth', {}) || {}) };
  test = createOauthTest();
  const subs = [flowPage(), h('div', { class: 'subview oauth-test-page', 'data-m': 'test' }, test.el)];
  const seg = h('div', { class: 'seg seg-lg' },
    h('button', { 'data-m': 'flow', onclick: () => setMode('flow') }, iconEl('lock'), 'Flow'),
    h('button', { 'data-m': 'test', onclick: () => setMode('test') }, iconEl('shieldcheck'), 'Test'));
  setMode = (m) => {
    seg.querySelectorAll('button').forEach((b) => b.classList.toggle('on', b.dataset.m === m));
    subs.forEach((s) => s.classList.toggle('active', s.dataset.m === m));
  };
  root.append(h('div', { class: 'toolbar' }, seg), h('div', { class: 'subviews' }, ...subs));
  setMode('flow');
  shape();
  if (!cfg.verifier) regenerate();
  const again = debounce(() => { if (root.classList.contains('active')) show(); }, 1200);
  on('history', again);
  on('history-deleted', again);
  on('history-cleared', again);
  on('send:oauth-test', ({ target, text }) => { emit('navigate', 'oauth'); loadTest(target, text); });
}

export function show() {
  readLogins();
  findCode(true);
}
