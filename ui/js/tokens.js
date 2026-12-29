// Shared token rendering: colour a JWT's three parts, decode it, and lay out its claims with
// human-readable timestamps, a relative "expires in…" and standard-claim descriptions.
// Used by the JWT workbench and the OAuth helper.
import { h } from './util.js';

export const STD = {
  iss: 'Issuer', sub: 'Subject (user id)', aud: 'Audience', azp: 'Authorized party', exp: 'Expiry', iat: 'Issued at',
  nbf: 'Not valid before', jti: 'Token id', scope: 'Scopes', scp: 'Scopes', nonce: 'Nonce (replay protection)',
  auth_time: 'Authenticated at', updated_at: 'Updated at', at_hash: 'Access-token hash', c_hash: 'Code hash',
  email: 'Email', email_verified: 'Email verified', name: 'Name', preferred_username: 'Username', given_name: 'First name',
  family_name: 'Last name', roles: 'Roles', role: 'Role', groups: 'Groups', client_id: 'Client id', typ: 'Type', cty: 'Content type',
  token_use: 'Token use', sid: 'Session id', acr: 'Auth context', amr: 'Auth methods',
};
const TIMEC = new Set(['exp', 'iat', 'nbf', 'auth_time', 'updated_at']);

const fromB64url = (s) => { try { return decodeURIComponent(escape(atob(s.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(s.length / 4) * 4, '=')))); } catch { return null; } };

export function decodeJwt(tok) {
  const parts = (tok || '').trim().split('.');
  if (parts.length < 2) return null;
  const j = (s) => { const t = fromB64url(s); if (t == null) return null; try { return JSON.parse(t); } catch { return null; } };
  return { header: j(parts[0]), payload: j(parts[1]), signature: parts[2] || '' };
}

/** Encrypted token (JWE): five parts, only the header can be read. */
export function jweHeader(tok) {
  const parts = (tok || '').trim().split('.');
  if (parts.length !== 5) return null;
  const d = decodeJwt(tok);
  return d && d.header && d.header.enc ? d.header : null;
}

export function isJwt(tok) {
  const d = decodeJwt(tok);
  return !!(d && d.header && d.payload);
}

/** The raw token with header / payload / signature in three colours. */
export function colorToken(tok) {
  const parts = (tok || '').trim().split('.');
  const cls = ['tok-h', 'tok-p', 'tok-s'];
  const el = h('div', { class: 'tok-colored mono' });
  parts.forEach((p, i) => {
    if (i) el.append(h('span', { class: 'tok-dot' }, '.'));
    el.append(h('span', { class: cls[i] || 'tok-s' }, p || ''));
  });
  return el;
}

function rel(ts) {
  const d = ts - Date.now() / 1000;
  const a = Math.abs(d);
  const [n, u] = a < 60 ? [a, 's'] : a < 3600 ? [a / 60, 'm'] : a < 86400 ? [a / 3600, 'h'] : [a / 86400, 'd'];
  const v = Math.round(n);
  return d < 0 ? `${v}${u} ago` : `in ${v}${u}`;
}

export function claimRow(k, v) {
  const std = STD[k];
  const disp = typeof v === 'object' && v !== null ? JSON.stringify(v) : String(v);
  const timed = TIMEC.has(k) && typeof v === 'number';
  return h('div', { class: 'claim-row' },
    h('span', { class: 'claim-key', title: std || k }, k),
    h('span', { class: 'claim-val mono' + (k === 'sub' || k === 'email' ? ' hi' : '') }, disp),
    timed ? h('span', { class: 'claim-time' }, `${new Date(v * 1000).toLocaleString()} · ${rel(v)}`) : (std ? h('span', { class: 'claim-desc' }, std) : null));
}

export function expState(payload) {
  if (!payload || typeof payload.exp !== 'number') return null;
  const expired = payload.exp * 1000 < Date.now();
  return { expired, text: expired ? `Expired ${rel(payload.exp)}` : `Valid — expires ${rel(payload.exp)} (${new Date(payload.exp * 1000).toLocaleTimeString()})` };
}

/**
 * Renders a decoded token into `container`: a title row with alg/validity badges, the coloured
 * token, a claims table and an expiry banner. `extra` fns can add buttons to the title row.
 */
export function renderDecoded(container, tok, { title = 'token', showToken = true, actions = [] } = {}) {
  container.textContent = '';
  if (!tok) return;
  const d = decodeJwt(tok);
  const head = h('div', { class: 'claim-head' }, h('span', { class: 'claim-title' }, title));
  if (d && d.header && d.header.alg) head.append(h('span', { class: 'tok-badge alg' }, d.header.alg));
  if (d && d.header && d.header.kid) head.append(h('span', { class: 'tok-badge kid', title: 'Key id' }, 'kid'));
  const es = d && expState(d.payload);
  if (es) head.append(h('span', { class: 'tok-badge ' + (es.expired ? 'bad' : 'good') }, es.expired ? 'expired' : 'valid'));
  head.append(h('div', { class: 'spacer' }), ...actions);
  container.append(head);
  if (showToken) container.append(colorToken(tok));
  if (!d || !d.payload) {
    container.append(h('div', { class: 'claim-opaque mono' }, tok.length > 64 ? 'Opaque token (not a JWT)' : tok));
    return;
  }
  const list = h('div', { class: 'claim-list' });
  for (const [k, v] of Object.entries(d.payload)) list.append(claimRow(k, v));
  container.append(list);
  if (es) container.append(h('div', { class: 'claim-exp ' + (es.expired ? 'bad' : 'good') }, es.text));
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
