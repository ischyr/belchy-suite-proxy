// OAuth / OIDC helper: generate PKCE pairs, discover endpoints, build an authorization-code
// request, grab the returned code from proxied traffic, exchange it for tokens, and decode the
// id_token / access_token. HTTP calls reuse the Repeater send; PKCE/hashing use WebCrypto.
import { h, toast, debounce, parseUrlTarget, copyText } from '../util.js';
import { iconEl } from '../icons.js';
import { invoke } from '../api.js';
import { pget, pset } from '../pstore.js';
import { renderDecoded } from '../tokens.js';

const DEFAULTS = {
  issuer: '', auth_endpoint: '', token_endpoint: '',
  client_id: '', client_secret: '', redirect_uri: 'https://localhost/callback',
  scope: 'openid profile email', extra: '',
  state: '', nonce: '', verifier: '', challenge: '',
  code: '', grant: 'authorization_code', refresh_token: '',
};
let cfg = { ...DEFAULTS };
const inputs = {};
let rawPre, idClaims, atClaims, inspectTa, inspectOut, authUrlOut;

const save = debounce(() => pset('oauth', cfg), 400);

// ---- crypto / encoding ----------------------------------------------------
const b64url = (bytes) => btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const randB64url = (n) => { const a = new Uint8Array(n); crypto.getRandomValues(a); return b64url(a); };
async function sha256(str) { return new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(str))); }

async function regenPkce() {
  cfg.verifier = randB64url(32);
  cfg.challenge = b64url(await sha256(cfg.verifier));
  cfg.state = randB64url(16);
  cfg.nonce = randB64url(16);
  for (const k of ['verifier', 'challenge', 'state', 'nonce']) if (inputs[k]) inputs[k].value = cfg[k];
  save();
}


// ---- HTTP via the Repeater send -------------------------------------------
function urlParts(url) {
  const t = parseUrlTarget(url);
  if (!t) return null;
  const after = url.replace(/^https?:\/\/[^/?#]+/i, '');
  const path = after.startsWith('/') ? after : '/' + (after || '');
  const hostHeader = t.port === (t.tls ? 443 : 80) ? t.host : `${t.host}:${t.port}`;
  return { target: t, path: path || '/', hostHeader };
}
const bodyOf = (pretty) => { const m = (pretty || '').match(/\r?\n\r?\n([\s\S]*)$/); return m ? m[1] : ''; };

async function send(method, url, { headers = [], body = '' } = {}) {
  const parts = urlParts(url);
  if (!parts) throw new Error('Enter a valid https:// URL');
  const head = [['Host', parts.hostHeader], ['Accept', 'application/json'], ...headers];
  if (body) head.push(['Content-Type', 'application/x-www-form-urlencoded']);
  const text = `${method} ${parts.path} HTTP/1.1\r\n${head.map(([k, v]) => `${k}: ${v}`).join('\r\n')}\r\nConnection: close\r\n\r\n${body}`;
  const r = await invoke('repeater_send', { req: { target: parts.target, text, update_cl: true } });
  return { status: r.status, body: bodyOf(r.response.pretty) };
}
const form = (obj) => Object.entries(obj).filter(([, v]) => v != null && v !== '').map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`).join('&');

// ---- actions --------------------------------------------------------------
async function discover() {
  const iss = (cfg.issuer || '').trim().replace(/\/+$/, '');
  if (!iss) return toast('Enter the issuer / base URL first', 'warn');
  const url = iss + '/.well-known/openid-configuration';
  try {
    const { status, body } = await send('GET', url);
    if (status !== 200) return toast(`Discovery returned ${status}`, 'error');
    const j = JSON.parse(body);
    if (j.authorization_endpoint) { cfg.auth_endpoint = j.authorization_endpoint; inputs.auth_endpoint.value = j.authorization_endpoint; }
    if (j.token_endpoint) { cfg.token_endpoint = j.token_endpoint; inputs.token_endpoint.value = j.token_endpoint; }
    save();
    toast('Endpoints discovered', 'ok', 1800);
  } catch (e) {
    toast('Discovery failed: ' + e, 'error');
  }
}

function buildAuthUrl() {
  try {
    const u = new URL(cfg.auth_endpoint);
    const params = { response_type: 'code', client_id: cfg.client_id, redirect_uri: cfg.redirect_uri, scope: cfg.scope, state: cfg.state, nonce: cfg.nonce, code_challenge: cfg.challenge, code_challenge_method: 'S256' };
    for (const [k, v] of Object.entries(params)) if (v) u.searchParams.set(k, v);
    for (const line of (cfg.extra || '').split('\n')) { const i = line.indexOf('='); if (i > 0) u.searchParams.set(line.slice(0, i).trim(), line.slice(i + 1).trim()); }
    return u.toString();
  } catch {
    return null;
  }
}
function showAuthUrl() {
  const url = buildAuthUrl();
  if (!url) return toast('Set a valid authorization endpoint first', 'warn');
  authUrlOut.value = url;
  return url;
}

async function grabCode() {
  try {
    const list = await invoke('history_list');
    const rpath = (cfg.redirect_uri || '').replace(/^https?:\/\/[^/?#]+/i, '').split('?')[0] || '';
    const hit = [...list].reverse().find((e) => e.query && /(^|&)code=/.test(e.query) && (!rpath || e.path === rpath));
    if (!hit) return toast('No redirect with a ?code= found in history yet — complete the login first', 'warn');
    const m = /(?:^|&)code=([^&]+)/.exec(hit.query);
    cfg.code = decodeURIComponent(m[1]);
    inputs.code.value = cfg.code;
    save();
    toast('Authorization code captured from traffic', 'ok', 1800);
  } catch (e) {
    toast(String(e), 'error');
  }
}

async function exchange() {
  if (!cfg.token_endpoint) return toast('Set the token endpoint', 'warn');
  const body = { grant_type: cfg.grant, client_id: cfg.client_id, client_secret: cfg.client_secret };
  if (cfg.grant === 'authorization_code') Object.assign(body, { code: cfg.code, redirect_uri: cfg.redirect_uri, code_verifier: cfg.verifier });
  else if (cfg.grant === 'refresh_token') body.refresh_token = cfg.refresh_token;
  else if (cfg.grant === 'client_credentials') body.scope = cfg.scope;
  try {
    const { status, body: resp } = await send('POST', cfg.token_endpoint, { body: form(body) });
    rawPre.textContent = `HTTP ${status}\n\n` + resp;
    rawPre.classList.toggle('err', status >= 400);
    let j = null;
    try { j = JSON.parse(resp); } catch {}
    if (j) {
      if (j.refresh_token) { cfg.refresh_token = j.refresh_token; inputs.refresh_token.value = j.refresh_token; save(); }
      renderClaims(idClaims, 'id_token', j.id_token);
      renderClaims(atClaims, 'access_token', j.access_token);
    } else {
      idClaims.textContent = '';
      atClaims.textContent = '';
    }
  } catch (e) {
    toast('Token request failed: ' + e, 'error');
  }
}

function renderClaims(container, title, tok) {
  renderDecoded(container, tok, { title, actions: tok ? [h('button', { class: 'btn ghost xs', title: 'Copy token', onclick: () => copyText(tok) }, iconEl('copy'))] : [] });
}

// ---- view -----------------------------------------------------------------
function field(key, { label, placeholder = '', readonly = false, mono = false } = {}) {
  const inp = h('input', { class: 'input' + (mono ? ' mono' : ''), placeholder, spellcheck: 'false', value: cfg[key] || '' });
  if (readonly) inp.readOnly = true;
  else inp.addEventListener('input', () => { cfg[key] = inp.value; save(); });
  inputs[key] = inp;
  return h('label', { class: 'oauth-field' }, h('span', {}, label), inp);
}
const card = (title, ...body) => h('div', { class: 'card oauth-card' }, h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, title)), h('div', { class: 'card-body' }, ...body));
const copyBtn = (fn) => h('button', { class: 'btn ghost sm', title: 'Copy', onclick: () => copyText(fn()) }, iconEl('copy'));

export function init(root) {
  cfg = { ...DEFAULTS, ...(pget('oauth', {}) || {}) };

  const discoverCard = card('1 · Endpoints',
    h('div', { class: 'oauth-row' }, field('issuer', { label: 'Issuer / base URL', placeholder: 'https://accounts.example.com' }), h('button', { class: 'btn sm', onclick: discover }, iconEl('search'), 'Discover')),
    field('auth_endpoint', { label: 'Authorization endpoint', placeholder: 'https://…/authorize' }),
    field('token_endpoint', { label: 'Token endpoint', placeholder: 'https://…/token' }));

  const clientCard = card('2 · Client',
    h('div', { class: 'oauth-grid' },
      field('client_id', { label: 'client_id' }),
      field('client_secret', { label: 'client_secret (optional)' }),
      field('redirect_uri', { label: 'redirect_uri' }),
      field('scope', { label: 'scope' })),
    h('label', { class: 'oauth-field' }, h('span', {}, 'Extra authorize params (key=value per line)'), inputsExtra()));

  const pkceCard = card('3 · PKCE & state',
    h('div', { class: 'oauth-grid' },
      wrapCopy(field('verifier', { label: 'code_verifier', readonly: true, mono: true }), () => cfg.verifier),
      wrapCopy(field('challenge', { label: 'code_challenge (S256)', readonly: true, mono: true }), () => cfg.challenge),
      wrapCopy(field('state', { label: 'state', readonly: true, mono: true }), () => cfg.state),
      wrapCopy(field('nonce', { label: 'nonce', readonly: true, mono: true }), () => cfg.nonce)),
    h('button', { class: 'btn sm', onclick: regenPkce }, iconEl('wand'), 'Regenerate'));

  authUrlOut = h('textarea', { class: 'input mono oauth-url', rows: '3', readonly: true, spellcheck: 'false', placeholder: 'Click “Build URL”' });
  const authCard = card('4 · Authorization request',
    h('div', { class: 'oauth-btns' },
      h('button', { class: 'btn sm primary', onclick: showAuthUrl }, 'Build URL'),
      h('button', { class: 'btn sm', title: 'Open in the proxied browser so Belchy captures the redirect', onclick: () => { const u = showAuthUrl(); if (u) invoke('launch_browser', { url: u }).then((m) => toast(m, 'ok', 2500)).catch((e) => toast(String(e), 'error')); } }, iconEl('external'), 'Open in browser'),
      copyBtnLabel('Copy URL', () => authUrlOut.value)),
    authUrlOut,
    h('div', { class: 'oauth-row' }, field('code', { label: 'Authorization code (from the redirect)', mono: true }), h('button', { class: 'btn sm', title: 'Find the ?code= in captured traffic', onclick: grabCode }, iconEl('search'), 'Grab from traffic')));

  rawPre = h('pre', { class: 'oauth-raw mono' });
  idClaims = h('div', { class: 'oauth-claims' });
  atClaims = h('div', { class: 'oauth-claims' });
  const grantSel = h('select', { class: 'select sm' }, [['authorization_code', 'Authorization code'], ['refresh_token', 'Refresh token'], ['client_credentials', 'Client credentials']].map(([v, l]) => h('option', { value: v }, l)));
  grantSel.value = cfg.grant;
  grantSel.addEventListener('change', () => { cfg.grant = grantSel.value; save(); });
  const exchangeCard = card('5 · Token exchange',
    h('div', { class: 'oauth-row' }, h('span', { class: 'dim' }, 'Grant'), grantSel, field('refresh_token', { label: 'refresh_token', mono: true }), h('button', { class: 'btn sm primary', onclick: exchange }, iconEl('send'), 'Exchange')),
    rawPre,
    h('div', { class: 'oauth-claimcols' }, idClaims, atClaims));

  inspectTa = h('textarea', { class: 'input mono', rows: '3', spellcheck: 'false', placeholder: 'Paste any JWT (id_token / access_token)…' });
  inspectOut = h('div', { class: 'oauth-claims' });
  inspectTa.addEventListener('input', () => renderClaims(inspectOut, 'token', inspectTa.value.trim()));
  const inspectCard = card('Token inspector', inspectTa, inspectOut);

  root.append(h('div', { class: 'oauth-view' },
    h('div', { class: 'oauth-col' }, discoverCard, clientCard, pkceCard),
    h('div', { class: 'oauth-col' }, authCard, exchangeCard, inspectCard)));

  if (!cfg.verifier) regenPkce();
}

function inputsExtra() {
  const ta = h('textarea', { class: 'input mono oauth-extra', rows: '3', spellcheck: 'false', placeholder: 'prompt=login\naudience=https://api.example.com', value: cfg.extra || '' });
  ta.addEventListener('input', () => { cfg.extra = ta.value; save(); });
  inputs.extra = ta;
  return ta;
}
function wrapCopy(labelEl, fn) {
  labelEl.append(h('button', { class: 'btn ghost xs oauth-inlinecopy', title: 'Copy', onclick: () => copyText(fn()) }, iconEl('copy')));
  return labelEl;
}
function copyBtnLabel(label, fn) {
  return h('button', { class: 'btn ghost sm', onclick: () => { copyText(fn()); toast('Copied', 'ok', 1200); } }, iconEl('copy'), label);
}

export function show() {}
