// JWT key library (like Burp's JWT Editor Keys): symmetric, RSA, EC, OKP keys and passwords,
// generated or imported (JWK / PEM), kept in <data>/jwt-keys.json. Keys are generated and used
// with WebCrypto, so private keys never leave the machine.
import { h, toast, modal, contextMenu, confirmDialog } from './util.js';
import { icon, iconEl } from './icons.js';
import { invoke } from './api.js';
import { emit, on } from './store.js';
import { httpSend } from './authhttp.js';
import * as es from './emptystate.js';

// ---------------------------------------------------------------------------- encoding

const b64uToBytes = (s) => {
  s = String(s).replace(/-/g, '+').replace(/_/g, '/');
  s += '='.repeat((4 - (s.length % 4)) % 4);
  return Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
};
const bytesToB64 = (b) => { let s = ''; for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode(...b.subarray(i, i + 0x8000)); return btoa(s); };
const bytesToB64u = (b) => bytesToB64(b).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
export const strToB64u = (s) => bytesToB64u(new TextEncoder().encode(s));
const uuid = () => (crypto.randomUUID ? crypto.randomUUID() : bytesToB64u(crypto.getRandomValues(new Uint8Array(16))));

export function derToPem(label, der) {
  const b64 = bytesToB64(new Uint8Array(der));
  return `-----BEGIN ${label}-----\n${b64.match(/.{1,64}/g).join('\n')}\n-----END ${label}-----\n`;
}
function pemToDer(text) {
  const m = /-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/.exec(text);
  if (!m) return null;
  return { label: m[1], der: Uint8Array.from(atob(m[2].replace(/\s+/g, '')), (c) => c.charCodeAt(0)) };
}
// minimal DER, to wrap PKCS#1 RSA keys into SPKI / PKCS#8 (what WebCrypto imports)
const derLen = (n) => (n < 0x80 ? [n] : n < 0x100 ? [0x81, n] : n < 0x10000 ? [0x82, n >> 8, n & 0xff] : [0x83, n >> 16, (n >> 8) & 0xff, n & 0xff]);
const der = (tag, content) => Uint8Array.from([tag, ...derLen(content.length), ...content]);
const RSA_ALG_ID = [0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00];
const pkcs1PubToSpki = (pkcs1) => der(0x30, [...RSA_ALG_ID, ...der(0x03, [0, ...pkcs1])]);
const pkcs1PrivToPkcs8 = (pkcs1) => der(0x30, [0x02, 0x01, 0x00, ...RSA_ALG_ID, ...der(0x04, [...pkcs1])]);

// ---------------------------------------------------------------------------- library

let lib = null;
let loading = null;

export function loadKeys() {
  if (lib) return Promise.resolve(lib);
  if (!loading) {
    loading = invoke('jwt_keys_load').then((text) => {
      try { lib = text ? JSON.parse(text) : []; } catch { lib = []; toast('jwt-keys.json could not be read', 'error'); }
      if (!Array.isArray(lib)) lib = [];
      return lib;
    }).catch(() => (lib = []));
  }
  return loading;
}
export const allKeys = () => lib || [];
export const keyByKid = (kid) => allKeys().find((k) => k.kid === kid) || null;

function persist() {
  invoke('jwt_keys_save', { json: JSON.stringify(lib) }).catch((e) => toast('Saving keys failed: ' + e, 'error'));
  emit('jwt-keys-changed');
}
export async function putKey(k) {
  await loadKeys();
  const i = lib.findIndex((x) => x.kid === k.kid);
  if (i >= 0) lib[i] = k;
  else lib.push(k);
  persist();
}
function removeKey(kid) {
  lib = lib.filter((k) => k.kid !== kid);
  persist();
}

/** A clean JWK: no WebCrypto alg / key_ops / ext, kid first. */
function cleanJwk(jwk, kid) {
  const { alg, key_ops, ext, ...rest } = jwk; // eslint-disable-line no-unused-vars
  return { kid: kid || rest.kid || uuid(), ...rest };
}
export function publicJwk(jwk) {
  const keep = { RSA: ['kty', 'e', 'kid', 'n'], EC: ['kty', 'crv', 'kid', 'x', 'y'], OKP: ['kty', 'crv', 'kid', 'x'] }[jwk.kty];
  if (!keep) return null;
  const out = {};
  for (const k of keep) if (jwk[k] != null) out[k] = jwk[k];
  return out;
}

// ---------------------------------------------------------------------------- what a key can do

const EC_ALG = { 'P-256': 'ES256', 'P-384': 'ES384', 'P-521': 'ES512' };
const HS_ALGS = ['HS256', 'HS384', 'HS512'];

export function describe(k) {
  const j = k.jwk || {};
  if (k.type === 'password') return { label: 'Password', pub: false, priv: true, sign: HS_ALGS, verify: true, encrypt: true, decrypt: true };
  if (j.kty === 'oct') return { label: `Symmetric ${b64uToBytes(j.k || '').length * 8}`, pub: false, priv: true, sign: HS_ALGS, verify: true, encrypt: true, decrypt: true };
  if (j.kty === 'RSA') {
    const n = b64uToBytes(j.n || '');
    const bits = (n.length - (n[0] === 0 ? 1 : 0)) * 8;
    const priv = !!j.d;
    return { label: `RSA ${bits}`, pub: true, priv, sign: priv ? ['RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512'] : [], verify: true, encrypt: true, decrypt: priv, confusion: true };
  }
  if (j.kty === 'EC') {
    const priv = !!j.d;
    return { label: `EC ${j.crv}`, pub: true, priv, sign: priv && EC_ALG[j.crv] ? [EC_ALG[j.crv]] : [], verify: true, encrypt: true, decrypt: priv, confusion: true };
  }
  if (j.kty === 'OKP') {
    const priv = !!j.d;
    const signs = j.crv === 'Ed25519';
    return { label: `OKP ${j.crv}`, pub: true, priv, sign: priv && signs ? ['EdDSA'] : [], verify: signs, encrypt: !signs, decrypt: !signs && priv, confusion: signs };
  }
  return { label: j.kty || '?', pub: false, priv: false, sign: [], verify: false, encrypt: false, decrypt: false };
}

// ---------------------------------------------------------------------------- WebCrypto

const HASH = (alg) => ({ 256: 'SHA-256', 384: 'SHA-384', 512: 'SHA-512' })[alg.slice(-3)];
function algoFor(jwk, purpose, alg) {
  if (jwk.kty === 'RSA') return purpose === 'sign' && alg && alg.startsWith('PS') ? { name: 'RSA-PSS', hash: HASH(alg) } : { name: 'RSASSA-PKCS1-v1_5', hash: alg ? HASH(alg) : 'SHA-256' };
  if (jwk.kty === 'EC') return { name: 'ECDSA', namedCurve: jwk.crv };
  if (jwk.kty === 'OKP') return { name: jwk.crv };
  throw new Error('No WebCrypto algorithm for ' + jwk.kty);
}
const usagesFor = (jwk, priv) => (jwk.kty === 'OKP' && jwk.crv === 'X25519' ? (priv ? ['deriveBits'] : []) : [priv ? 'sign' : 'verify']);

async function importJwk(jwk, priv, alg) {
  const j = { ...(priv ? jwk : publicJwk(jwk)) };
  delete j.kid;
  return crypto.subtle.importKey('jwk', j, algoFor(jwk, 'sign', alg), true, usagesFor(jwk, priv));
}

/** PEM of a key: 'public' (X.509 SubjectPublicKeyInfo) or 'private' (PKCS#8). */
export async function toPem(k, which = 'public') {
  const j = k.jwk;
  if (!j || j.kty === 'oct') return null;
  if (which === 'private' && !j.d) return null;
  const key = await importJwk(j, which === 'private');
  const der = await crypto.subtle.exportKey(which === 'private' ? 'pkcs8' : 'spki', key);
  return derToPem(which === 'private' ? 'PRIVATE KEY' : 'PUBLIC KEY', der);
}

/** PKCS#1 "RSA PUBLIC KEY" PEM (strips the SPKI wrapper). */
export async function toPkcs1Pem(k) {
  const pem = await toPem(k, 'public');
  const { der: spki } = pemToDer(pem);
  // SEQ { AlgorithmIdentifier (15 bytes for rsaEncryption), BIT STRING { 00, RSAPublicKey } }
  const outer = spki[1] < 0x80 ? 2 : 2 + (spki[1] & 0x7f);
  const bit = outer + RSA_ALG_ID.length; // the BIT STRING tag
  const lb = spki[bit + 1];
  const hdr = lb < 0x80 ? 2 : 2 + (lb & 0x7f);
  return derToPem('RSA PUBLIC KEY', spki.slice(bit + hdr + 1)); // + 1: the unused-bits byte
}

/** A JWK from pasted JWK JSON or PEM (public or private; X.509, PKCS#8, PKCS#1). */
export async function parseKeyText(text, kid) {
  const t = String(text || '').trim();
  if (t.startsWith('{')) {
    const j = JSON.parse(t);
    if (!j.kty) throw new Error('The JWK has no "kty"');
    return cleanJwk(j, kid || j.kid);
  }
  const p = pemToDer(t);
  if (!p) throw new Error('Paste a JWK (JSON) or a PEM key');
  let format = /PRIVATE/.test(p.label) ? 'pkcs8' : 'spki';
  let der = p.der;
  if (p.label === 'RSA PUBLIC KEY') der = pkcs1PubToSpki(der);
  else if (p.label === 'RSA PRIVATE KEY') der = pkcs1PrivToPkcs8(der);
  else if (p.label === 'EC PRIVATE KEY') throw new Error('Convert SEC1 EC keys to PKCS#8 first (openssl pkcs8 -topk8 -nocrypt)');
  const priv = format === 'pkcs8';
  const tries = [
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
    { name: 'ECDSA', namedCurve: 'P-256' }, { name: 'ECDSA', namedCurve: 'P-384' }, { name: 'ECDSA', namedCurve: 'P-521' },
    { name: 'Ed25519' }, { name: 'X25519' },
  ];
  for (const algo of tries) {
    try {
      const usages = algo.name === 'X25519' ? (priv ? ['deriveBits'] : []) : [priv ? 'sign' : 'verify'];
      const key = await crypto.subtle.importKey(format, der, algo, true, usages);
      return cleanJwk(await crypto.subtle.exportKey('jwk', key), kid);
    } catch { /* next */ }
  }
  throw new Error('Unsupported key (RSA, EC P-256/384/521, Ed25519 and X25519 are supported)');
}

export async function generateJwk(type, opt) {
  if (type === 'oct') return { kid: uuid(), kty: 'oct', k: bytesToB64u(crypto.getRandomValues(new Uint8Array(opt / 8))) };
  let pair;
  if (type === 'RSA') pair = await crypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: +opt, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['sign', 'verify']);
  else if (type === 'EC') pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: opt }, true, ['sign', 'verify']);
  else if (opt === 'X25519') pair = await crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);
  else pair = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  return cleanJwk(await crypto.subtle.exportKey('jwk', pair.privateKey), uuid());
}

// HMAC on top of digest, so empty / long keys work like every JWT library
async function hmac(hash, key, msg) {
  const block = hash === 'SHA-256' ? 64 : 128;
  let k = key;
  if (k.length > block) k = new Uint8Array(await crypto.subtle.digest(hash, k));
  const kb = new Uint8Array(block);
  kb.set(k);
  const cat = (a, b) => { const o = new Uint8Array(a.length + b.length); o.set(a); o.set(b, a.length); return o; };
  const ipad = kb.map((x) => x ^ 0x36);
  const opad = kb.map((x) => x ^ 0x5c);
  const inner = new Uint8Array(await crypto.subtle.digest(hash, cat(ipad, msg)));
  return new Uint8Array(await crypto.subtle.digest(hash, cat(opad, inner)));
}
export const hmacSecretOf = (k) => (k.type === 'password' ? new TextEncoder().encode(k.password.password) : b64uToBytes(k.jwk.k || ''));

/** base64url signature of `input` with key `k` and algorithm `alg`. */
export async function signWith(k, alg, input) {
  const msg = new TextEncoder().encode(input);
  if (alg.startsWith('HS')) return bytesToB64u(await hmac(HASH(alg), hmacSecretOf(k), msg));
  const key = await importJwk(k.jwk, true, alg);
  let params;
  if (alg.startsWith('RS')) params = { name: 'RSASSA-PKCS1-v1_5' };
  else if (alg.startsWith('PS')) params = { name: 'RSA-PSS', saltLength: +alg.slice(2) / 8 };
  else if (alg.startsWith('ES')) params = { name: 'ECDSA', hash: HASH(alg) };
  else params = { name: 'Ed25519' };
  return bytesToB64u(new Uint8Array(await crypto.subtle.sign(params, key, msg)));
}

/** Does key `k` verify this token? (public, private and symmetric keys) */
export async function verifies(k, token) {
  const [h0, p0, s0] = String(token).split('.');
  let alg;
  try { alg = JSON.parse(new TextDecoder().decode(b64uToBytes(h0))).alg || ''; } catch { return false; }
  if (!s0) return false;
  const input = `${h0}.${p0}`;
  try {
    if (/^HS(256|384|512)$/.test(alg)) return (k.type === 'password' || (k.jwk && k.jwk.kty === 'oct')) && (await signWith(k, alg, input)) === s0;
    const j = k.jwk;
    if (!j || (/^[RP]S/.test(alg) ? j.kty !== 'RSA' : /^ES/.test(alg) ? EC_ALG[j.crv] !== alg : /^Ed/i.test(alg) ? j.crv !== 'Ed25519' : true)) return false;
    const params = alg.startsWith('RS') ? { name: 'RSASSA-PKCS1-v1_5' } : alg.startsWith('PS') ? { name: 'RSA-PSS', saltLength: +alg.slice(2) / 8 } : alg.startsWith('ES') ? { name: 'ECDSA', hash: HASH(alg) } : { name: 'Ed25519' };
    return await crypto.subtle.verify(params, await importJwk(j, false, alg), b64uToBytes(s0), new TextEncoder().encode(input));
  } catch { return false; }
}

/**
 * What is known about the key behind a token, without sending anything:
 * serverKeys — public keys that verify it, signKey — a saved key that can sign like it,
 * secret — { secret, encoding } when it is one of the well-known ones.
 */
export async function keyFacts(token, hints = []) {
  await loadKeys();
  const good = [];
  for (const k of allKeys()) if (await verifies(k, token)) good.push(k);
  let alg = '';
  try { alg = JSON.parse(new TextDecoder().decode(b64uToBytes(token.split('.')[0]))).alg || ''; } catch { /* unreadable */ }
  const secret = /^HS(256|384|512)$/.test(alg) ? await invoke('jwt_crack', { token, hints }).catch(() => null) : null;
  return { serverKeys: good.filter((k) => describe(k).pub), signKey: good.find((k) => describe(k).priv) || null, secret };
}

const sameKey = (a, b) => a && b && a.kty === b.kty && a.n === b.n && a.x === b.x && a.y === b.y && a.crv === b.crv;

/**
 * Asks the server for its public keys: the address in the token's issuer (OpenID configuration),
 * then the usual addresses on the issuer and on `origin` (the site the token was sent to).
 * New keys are added to the library. → { url, keys, tried } — keys is empty when none was found.
 */
export async function fetchServerKeys(token, origin = '') {
  await loadKeys();
  let iss = '';
  try { iss = String(JSON.parse(new TextDecoder().decode(b64uToBytes(token.split('.')[1]))).iss || ''); } catch { /* no issuer */ }
  const bases = [...new Set([iss, origin].filter((u) => /^https?:\/\//i.test(u)).flatMap((u) => { const b = u.replace(/[?#].*$/, '').replace(/\/+$/, ''); return [b, b.replace(/^(https?:\/\/[^/]+).*$/i, '$1')]; }))];
  const tried = [];
  const dead = new Set(); // hosts that don't answer: one failed try is enough
  const get = async (url) => {
    const site = url.replace(/^(https?:\/\/[^/]+).*$/i, '$1');
    if (tried.includes(url) || dead.has(site)) return null;
    tried.push(url);
    let r;
    try { r = await httpSend('GET', url); } catch { dead.add(site); return null; }
    try { return r.status === 200 ? JSON.parse(r.body) : null; } catch { return null; }
  };
  const take = async (url) => {
    const j = await get(url);
    const list = j && Array.isArray(j.keys) ? j.keys.filter((k) => k && k.kty && k.kty !== 'oct') : [];
    if (!list.length) return null;
    const keys = [];
    for (const raw of list) {
      // keep what WebCrypto needs; a certificate chain in the key set isn't part of the key
      const jwk = publicJwk({ ...raw, kid: raw.kid || '' });
      if (!jwk) continue;
      const have = allKeys().find((k) => sameKey(k.jwk, jwk));
      if (have) { keys.push(have); continue; }
      let kid = raw.kid || uuid();
      while (keyByKid(kid)) kid += '-2';
      const k = { kid, type: jwk.kty, jwk: { ...jwk, kid }, created: Date.now(), note: `from ${url}` };
      await putKey(k);
      keys.push(k);
    }
    return keys.length ? { url, keys, tried } : null;
  };
  const ask = async (list) => {
    for (const b of list) {
      for (const path of ['/.well-known/openid-configuration', '/.well-known/oauth-authorization-server']) {
        const conf = await get(b + path);
        if (conf && /^https?:\/\//i.test(conf.jwks_uri || '')) { const r = await take(conf.jwks_uri); if (r) return r; }
      }
      for (const path of ['/.well-known/jwks.json', '/jwks.json', '/oauth/jwks', '/jwks']) { const r = await take(b + path); if (r) return r; }
    }
    return null;
  };
  // the issuer and the site at the same time: an issuer that can't be reached must not hold up the rest
  const mine = bases.filter((b) => iss && b.startsWith(iss.replace(/^(https?:\/\/[^/]+).*$/i, '$1')));
  const jobs = [ask(mine), ask(bases.filter((b) => !mine.includes(b)))];
  const first = await Promise.any(jobs.map((j) => j.then((r) => r || Promise.reject(new Error('none'))))).catch(() => null);
  return first || { url: '', keys: [], tried };
}

// ---------------------------------------------------------------------------- dialogs

const TYPES = {
  oct: { title: 'Symmetric Key', opts: [['128', '128 bits'], ['192', '192 bits'], ['256', '256 bits'], ['384', '384 bits'], ['512', '512 bits']], def: '256' },
  RSA: { title: 'RSA Key', opts: [['512', '512'], ['1024', '1024'], ['2048', '2048'], ['3072', '3072'], ['4096', '4096']], def: '2048' },
  EC: { title: 'EC Key', opts: [['P-256', 'P-256'], ['P-384', 'P-384'], ['P-521', 'P-521']], def: 'P-256' },
  OKP: { title: 'OKP', opts: [['Ed25519', 'Ed25519 (signing)'], ['X25519', 'X25519 (encryption)']], def: 'Ed25519' },
};

/** Burp-style key dialog: generate, view as JWK or PEM, edit, save. `existing` edits a key. */
export async function keyDialog(type, existing = null) {
  await loadKeys();
  if (type === 'password') return passwordDialog(existing);
  const T = TYPES[type];
  let jwk = existing ? existing.jwk : null;
  let format = 'jwk';
  const sizeSel = h('select', { class: 'select' }, T.opts.map(([v, l]) => h('option', { value: v }, l)));
  sizeSel.value = existing ? (existing.opt || T.def) : T.def;
  const ta = h('textarea', { class: 'textarea mono jk-text', spellcheck: 'false' });
  const err = h('div', { class: 'jk-err' });
  const secretIn = type === 'oct' ? h('input', { class: 'input mono', placeholder: 'or type a secret (e.g. a recovered HMAC secret) to use it as the key', spellcheck: 'false' }) : null;
  const fmtJwk = h('button', { class: 'on', onclick: () => setFormat('jwk') }, 'JWK');
  const fmtPem = h('button', { onclick: () => setFormat('pem') }, 'PEM');
  const showText = async () => {
    err.textContent = '';
    if (!jwk) { ta.value = ''; return; }
    if (format === 'jwk') ta.value = JSON.stringify(jwk, null, 2);
    else ta.value = (await toPem({ jwk }, jwk.d ? 'private' : 'public').catch((e) => { err.textContent = String(e.message || e); return ''; })) || '';
  };
  async function setFormat(f) {
    if (f === format) return;
    try { jwk = await parseKeyText(ta.value, jwk && jwk.kid); } catch (e) { if (ta.value.trim()) { err.textContent = String(e.message || e); return; } }
    format = f;
    fmtJwk.classList.toggle('on', f === 'jwk');
    fmtPem.classList.toggle('on', f === 'pem');
    showText();
  }
  const generate = async () => {
    try {
      genBtn.disabled = true;
      const kid = jwk && jwk.kid;
      jwk = await generateJwk(type, sizeSel.value);
      if (kid) jwk = { ...jwk, kid };
      showText();
    } catch (e) {
      err.textContent = `${T.title} generation failed: ${e.message || e}`;
    } finally {
      genBtn.disabled = false;
    }
  };
  const genBtn = h('button', { class: 'btn', onclick: generate }, 'Generate');
  if (secretIn) secretIn.addEventListener('input', () => { jwk = { kid: (jwk && jwk.kid) || uuid(), kty: 'oct', k: strToB64u(secretIn.value) }; format = 'jwk'; showText(); });
  const body = h('div', { class: 'jk-dialog' },
    h('div', { class: 'jk-row' }, sizeSel, genBtn),
    type !== 'oct' ? h('div', { class: 'jk-row' }, h('span', { class: 'jk-lbl' }, 'Key format'), h('div', { class: 'seg' }, fmtJwk, fmtPem)) : null,
    secretIn ? h('div', { class: 'jk-row' }, secretIn) : null,
    h('div', { class: 'jk-lbl' }, 'Key'),
    ta, err);
  if (jwk) showText();
  else generate();
  return new Promise((resolve) => {
    modal({
      title: T.title,
      width: 720,
      body,
      onClose: () => resolve(null),
      actions: [
        { label: 'Cancel', action: (close) => close() },
        { label: 'OK', cls: 'primary', action: async (close) => {
          let parsed;
          try { parsed = await parseKeyText(ta.value, jwk && jwk.kid); } catch (e) { err.textContent = String(e.message || e); return; }
          if ((type === 'oct') !== (parsed.kty === 'oct') || (type !== 'oct' && parsed.kty !== type)) { err.textContent = `That is a ${parsed.kty} key, not ${T.title.toLowerCase()}`; return; }
          if (existing && existing.kid !== parsed.kid) removeKey(existing.kid);
          const k = { kid: parsed.kid, type: parsed.kty, opt: sizeSel.value, jwk: parsed, created: existing ? existing.created : Date.now() };
          await putKey(k);
          resolve(k);
          close();
        } },
      ],
    });
  });
}

async function passwordDialog(existing) {
  const p = existing ? existing.password : { password: '', saltLength: 8, iterations: 1000 };
  const kidIn = h('input', { class: 'input mono', value: existing ? existing.kid : uuid(), spellcheck: 'false' });
  const pwIn = h('input', { class: 'input mono', value: p.password, spellcheck: 'false' });
  const saltIn = h('input', { class: 'input', type: 'number', min: '1', value: p.saltLength });
  const itIn = h('input', { class: 'input', type: 'number', min: '1', value: p.iterations });
  const err = h('div', { class: 'jk-err' });
  const body = h('div', { class: 'jk-dialog jk-pw' },
    h('label', {}, 'Key ID'), kidIn, h('label', {}, 'Password'), pwIn, h('label', {}, 'Salt length'), saltIn, h('label', {}, 'Iterations'), itIn,
    h('div', { class: 'jk-note' }, 'Signs HS256/384/512 with the password as the HMAC secret.'), err);
  return new Promise((resolve) => {
    modal({ title: 'Password', width: 520, body, onClose: () => resolve(null), actions: [
      { label: 'Cancel', action: (c) => c() },
      { label: 'OK', cls: 'primary', action: async (close) => {
        if (!pwIn.value) { err.textContent = 'Enter a password'; return; }
        if (existing && existing.kid !== kidIn.value.trim()) removeKey(existing.kid);
        const k = { kid: kidIn.value.trim() || uuid(), type: 'password', jwk: null, password: { password: pwIn.value, saltLength: +saltIn.value || 8, iterations: +itIn.value || 1000 }, created: existing ? existing.created : Date.now() };
        await putKey(k);
        resolve(k);
        close();
      } },
    ] });
  });
}

async function importDialog() {
  const ta = h('textarea', { class: 'textarea mono jk-text', spellcheck: 'false', placeholder: 'Paste a JWK, a JWK Set ({"keys":[…]}) or a PEM key (public or private; X.509, PKCS#8 or PKCS#1)' });
  const err = h('div', { class: 'jk-err' });
  modal({ title: 'Import keys', width: 720, body: h('div', { class: 'jk-dialog' }, ta, err), actions: [
    { label: 'Cancel', action: (c) => c() },
    { label: 'Import', cls: 'primary', action: async (close) => {
      try {
        const t = ta.value.trim();
        const list = t.startsWith('{') && JSON.parse(t).keys ? JSON.parse(t).keys.map((x) => JSON.stringify(x)) : [t];
        let n = 0;
        for (const item of list) {
          const j = await parseKeyText(item);
          await putKey({ kid: j.kid, type: j.kty, jwk: j, created: Date.now() });
          n++;
        }
        toast(`Imported ${n} key${n === 1 ? '' : 's'}`, 'ok', 1800);
        close();
      } catch (e) {
        err.textContent = String(e.message || e);
      }
    } },
  ] });
}

async function copy(text, what) {
  if (!text) return toast(`This key has no ${what}`, 'warn');
  await invoke('clipboard_write', { text });
  toast(`Copied ${what}`, 'ok', 1400);
}

// ---------------------------------------------------------------------------- keys view

/** The Keys table with the New … buttons (JWT page). */
export function createKeysView() {
  const tbody = h('div', { class: 'jk-rows' });
  const count = h('span', { class: 'tag' });
  const find = h('input', { class: 'input sm jk-find', placeholder: 'Filter id, type or note', spellcheck: 'false' });
  find.addEventListener('input', () => render());
  const btn = (label, fn) => h('button', { class: 'btn sm', onclick: fn }, iconEl('plus'), label);
  const head = h('div', { class: 'jk-row-h' }, ['ID', 'Type', 'Where from', 'Public key', 'Private key', 'Signing', 'Verification', 'Encryption', 'Decryption'].map((c) => h('span', {}, c)));
  const el = h('div', { class: 'card jk-card' },
    h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Keys'), count, find, h('div', { class: 'spacer' }),
      btn('Symmetric key', () => keyDialog('oct')), btn('RSA key', () => keyDialog('RSA')), btn('EC key', () => keyDialog('EC')),
      btn('OKP', () => keyDialog('OKP')), btn('Password', () => keyDialog('password')),
      h('button', { class: 'btn ghost sm', onclick: importDialog }, iconEl('upload'), 'Import…')),
    h('div', { class: 'jk-table' }, head, tbody));
  const yes = (v) => h('span', { class: v ? 'jk-yes' : 'jk-no' }, v ? '✓' : '—');
  function render() {
    const all = allKeys();
    const words = find.value.trim().toLowerCase().split(/\s+/).filter(Boolean);
    const keys = all.filter((k) => { const t = `${k.kid} ${describe(k).label} ${k.note || ''}`.toLowerCase(); return words.every((w) => t.includes(w)); });
    count.textContent = keys.length === all.length ? String(all.length) : `${keys.length} of ${all.length}`;
    find.hidden = !all.length;
    tbody.textContent = '';
    if (!keys.length) {
      tbody.append(es.note(all.length ? es.noMatch() : es.idle('No keys yet', 'Create one with the buttons above, or import a JWK or PEM file. Keys are kept for every project.', 'key')));
      return;
    }
    for (const k of keys) {
      const d = describe(k);
      const row = h('div', { class: 'jk-row-d', title: 'Double-click to edit · right-click for more' },
        h('span', { class: 'mono jk-kid' }, k.kid), h('span', {}, d.label), h('span', { class: 'faint jk-note-cell', title: k.note || '' }, k.note || '—'), yes(d.pub), yes(d.priv), yes(d.sign.length), yes(d.verify), yes(d.encrypt), yes(d.decrypt));
      row.addEventListener('dblclick', () => keyDialog(k.type === 'password' ? 'password' : k.jwk.kty, k));
      row.addEventListener('contextmenu', (e) => {
        e.preventDefault();
        contextMenu(e.clientX, e.clientY, [
          { header: `${d.label} · ${k.kid}` },
          { label: 'Edit…', action: () => keyDialog(k.type === 'password' ? 'password' : k.jwk.kty, k) },
          { sep: true },
          { label: 'Copy public key as JWK', disabled: !d.pub, action: () => copy(JSON.stringify(publicJwk(k.jwk), null, 2), 'public JWK') },
          { label: 'Copy public key as PEM', disabled: !d.pub, action: async () => copy(await toPem(k, 'public'), 'public PEM') },
          { label: 'Copy public key as PKCS#1 PEM', disabled: !(k.jwk && k.jwk.kty === 'RSA'), action: async () => copy(await toPkcs1Pem(k), 'PKCS#1 PEM') },
          { label: 'Copy private key as JWK', disabled: !d.priv || k.type === 'password', action: () => copy(JSON.stringify(k.jwk, null, 2), 'private JWK') },
          { label: 'Copy private key as PEM', disabled: !(k.jwk && k.jwk.d), action: async () => copy(await toPem(k, 'private'), 'private PEM') },
          { label: 'Copy JWK Set (public)', disabled: !d.pub, action: () => copy(JSON.stringify({ keys: [publicJwk(k.jwk)] }, null, 2), 'JWK Set') },
          { sep: true },
          { label: 'Delete', danger: true, action: async () => { if (await confirmDialog(`Delete key “${k.kid}”?`, 'It is removed from the library for every project.', { ok: 'Delete', danger: true })) removeKey(k.kid); } },
        ]);
      });
      tbody.append(row);
    }
  }
  on('jwt-keys-changed', render);
  loadKeys().then(render);
  return { el, refresh: render };
}

/**
 * Picks a key + algorithm. mode: 'sign' (any signing key), 'embed' (asymmetric private key, for
 * the embedded-JWK attack), 'confusion' (a public RSA/EC/Ed25519 key used as an HMAC secret).
 * Resolves { key, alg, headerMode, pem } or null.
 */
export async function pickKey(mode) {
  await loadKeys();
  const ok = (k) => {
    const d = describe(k);
    if (mode === 'sign') return d.sign.length > 0;
    if (mode === 'embed') return d.sign.length > 0 && k.jwk && k.jwk.kty !== 'oct';
    return d.confusion;
  };
  const keys = allKeys().filter(ok);
  if (!keys.length) {
    const need = mode === 'confusion' ? 'a public RSA or EC key (import the server’s key, or derive it from two tokens)' : mode === 'embed' ? 'an RSA, EC or Ed25519 key' : 'a key';
    toast(`Add ${need} in JWT ▸ Keys first`, 'warn', 4500);
    return null;
  }
  const keySel = h('select', { class: 'select' }, keys.map((k) => h('option', { value: k.kid }, `${k.kid} (${describe(k).label})`)));
  const algSel = h('select', { class: 'select' });
  const fillAlgs = () => {
    const k = keys.find((x) => x.kid === keySel.value);
    algSel.textContent = '';
    for (const a of mode === 'confusion' ? HS_ALGS : describe(k).sign) algSel.append(h('option', { value: a }, a));
    pemSel.hidden = !(mode === 'confusion' && k.jwk.kty === 'RSA');
  };
  const headerSel = h('div', { class: 'jk-radios' },
    h('label', {}, h('input', { type: 'radio', name: 'jk-hdr', value: 'keep' }), 'Don’t modify the header'),
    h('label', {}, h('input', { type: 'radio', name: 'jk-hdr', value: 'alg', checked: true }), 'Update/generate the “alg” parameter'),
    h('label', {}, h('input', { type: 'radio', name: 'jk-hdr', value: 'update' }), 'Update/generate “alg”, “typ” and “kid”'));
  const pemSel = h('select', { class: 'select' }, h('option', { value: 'x509' }, 'X.509 PEM (BEGIN PUBLIC KEY)'), h('option', { value: 'pkcs1' }, 'PKCS#1 PEM (BEGIN RSA PUBLIC KEY)'));
  const nl = h('input', { type: 'checkbox', checked: true });
  keySel.addEventListener('change', fillAlgs);
  fillAlgs();
  const title = { sign: 'Sign', embed: 'Embedded JWK', confusion: 'HMAC key confusion' }[mode];
  const hint = {
    sign: null,
    embed: 'Signs with the key and puts its public JWK in the header (jwk), with its kid. Servers that trust an embedded key accept it.',
    confusion: 'Signs HS* using the key’s public PEM as the HMAC secret: servers that verify with the public key but take the algorithm from the token accept it.',
  }[mode];
  const body = h('div', { class: 'jk-dialog jk-pick' },
    h('fieldset', {}, h('legend', {}, mode === 'confusion' ? 'Public key' : 'Signing key'), keySel),
    h('fieldset', {}, h('legend', {}, 'Signing algorithm'), algSel),
    mode === 'sign' ? h('fieldset', {}, h('legend', {}, 'Header'), headerSel) : null,
    mode === 'confusion' ? h('fieldset', {}, h('legend', {}, 'HMAC secret'), pemSel, h('label', { class: 'jk-check' }, nl, 'PEM ends with a newline')) : null,
    hint ? h('div', { class: 'jk-note' }, hint) : null);
  return new Promise((resolve) => {
    modal({ title, width: 520, body, onClose: () => resolve(null), actions: [
      { label: 'Cancel', action: (c) => c() },
      { label: 'OK', cls: 'primary', action: async (close) => {
        const key = keys.find((x) => x.kid === keySel.value);
        let pem = null;
        if (mode === 'confusion') {
          pem = key.jwk.kty === 'RSA' && pemSel.value === 'pkcs1' ? await toPkcs1Pem(key) : await toPem(key, 'public');
          if (!nl.checked) pem = pem.replace(/\n$/, '');
        }
        const headerMode = (body.querySelector('input[name="jk-hdr"]:checked') || {}).value || 'alg';
        resolve({ key, alg: algSel.value, headerMode, pem });
        close();
      } },
    ] });
  });
}

/**
 * "Algorithm confusion with no exposed key": runs silentsignal's rsa_sign2n (third_party,
 * GPL-3.0, run as a separate program) on two tokens, then offers the lab's next steps for each
 * key it finds: a symmetric key whose k is the base64 of the PEM, signing HS256 with it, adding
 * the public key, and the tool's test tokens.
 *   onToken(token)   — put a test token in the editor / request
 *   onSignWith(kid)  — sign the editor's token HS256 with that new symmetric key
 */
export async function deriveDialog(token1 = '', { onToken = null, onSignWith = null } = {}) {
  const t1 = h('textarea', { class: 'textarea mono jk-tok', spellcheck: 'false', placeholder: 'First RS256 token' });
  const t2 = h('textarea', { class: 'textarea mono jk-tok', spellcheck: 'false', placeholder: 'Second RS256 token signed with the same key (log in again to get one)' });
  t1.value = token1;
  const out = h('div', { class: 'jk-derive-out' });
  const status = h('div', { class: 'jk-note' });
  const runnerBox = h('div', { class: 'jk-runners' });
  let st = null;
  let runner = 'venv';

  const renderRunners = () => {
    runnerBox.textContent = '';
    const opt = (value, title, state, ok) => {
      const r = h('input', { type: 'radio', name: 'jk-runner', value, checked: runner === value });
      r.addEventListener('change', () => (runner = value));
      return h('label', { class: 'jk-runner' }, r, h('span', { class: 'jk-runner-t' }, title), h('span', { class: ok ? 'jk-ok' : 'jk-warn' }, state));
    };
    if (!st) { runnerBox.append(h('span', { class: 'jk-note busy' }, 'Checking Python and Docker…')); return; }
    runnerBox.append(
      opt('venv', 'Python environment (Belchy’s own venv)', st.venv_ready ? 'ready' : st.python ? 'set up on first run (pip install, about a minute)' : 'needs Python 3.11+', st.venv_ready),
      opt('docker', 'Docker image (the tool’s Dockerfile)', st.docker_image ? 'ready' : st.docker ? 'built on first run (a few minutes)' : 'Docker isn’t running', st.docker_image));
  };
  invoke('jwt_sig2n_status').then((s) => {
    st = s;
    runner = s.venv_ready || (!s.docker_image && s.python) ? 'venv' : s.docker_image || s.docker ? 'docker' : 'venv';
    renderRunners();
  }).catch(() => { st = { venv_ready: false, docker: false, docker_image: false, python: null }; renderRunners(); });
  renderRunners();

  const b64 = (text) => bytesToB64(new TextEncoder().encode(text));
  const newSymmetric = async (pem, form) => {
    const kid = uuid();
    await putKey({ kid, type: 'oct', jwk: { kid, kty: 'oct', k: b64(pem) }, created: Date.now(), note: `rsa_sign2n ${form} PEM as HMAC secret` });
    return kid;
  };
  const candEl = (c) => {
    const form = (label, pem, tok) => h('div', { class: 'jk-form' },
      h('div', { class: 'jk-form-head' }, h('b', {}, label), h('code', { class: 'mono', title: b64(pem) }, b64(pem).slice(0, 48) + '…'), h('div', { class: 'spacer' }),
        h('button', { class: 'btn ghost sm', title: 'Copy the base64 of the PEM (what goes into k)', onclick: () => copy(b64(pem), 'base64 PEM') }, iconEl('copy'), 'Base64'),
        h('button', { class: 'btn sm', title: 'A symmetric key whose k is the base64 of this PEM (the server’s public key used as the HMAC secret)', onclick: async () => { await newSymmetric(pem, label); toast('Symmetric key added to JWT ▸ Keys', 'ok', 2000); } }, iconEl('plus'), 'New symmetric key'),
        onSignWith ? h('button', { class: 'btn primary sm', title: 'Creates that symmetric key, then signs the token HS256 with it (alg RS256 → HS256, kid kept)', onclick: async (e) => { const kid = await newSymmetric(pem, label); onSignWith(kid); e.target.closest('.modal-overlay')?.querySelector('.modal-head .btn')?.click(); } }, iconEl('key'), 'Sign HS256 with it') : null),
      h('div', { class: 'jk-tamp' }, h('span', { class: 'jk-lbl' }, 'Test token'), h('code', { class: 'mono', title: tok }, tok),
        h('button', { class: 'btn ghost sm', onclick: () => copy(tok, 'test token') }, iconEl('copy'), 'Copy'),
        onToken ? h('button', { class: 'btn ghost sm', title: 'Put this test token in the editor / request to see if the server accepts it', onclick: () => onToken(tok) }, 'Use') : null));
    // the real modulus is as long as the signature; a longer n is a multiple of it
    const hex = c.n.replace(/^0+/, '');
    const bits = hex.length * 4 - (Math.clz32(parseInt(hex[0] || '0', 16)) - 28);
    const sigBits = (() => { try { return b64uToBytes(t1.value.trim().split('.')[2]).length * 8; } catch { return 0; } })();
    const likely = bits === sigBits;
    return h('div', { class: 'jk-cand' + (likely ? ' likely' : '') },
      h('div', { class: 'jk-cand-head' }, h('b', {}, `${bits}-bit n = ${c.n.replace(/^0+/, '').slice(0, 20)}…`), h('span', { class: 'faint' }, `e = ${c.e}`),
        h('span', { class: 'tag ' + (likely ? 'green' : '') , title: likely ? 'Same length as the signature: most likely the real key' : 'Longer than the signature: probably a multiple of the real modulus' }, likely ? 'matches the signature length' : 'unlikely'),
        h('div', { class: 'spacer' }),
        h('button', { class: 'btn ghost sm', onclick: async () => { const j = await parseKeyText(c.pem_x509); await putKey({ kid: j.kid, type: 'RSA', jwk: j, created: Date.now(), note: 'rsa_sign2n' }); toast('Public key added to JWT ▸ Keys', 'ok', 1800); } }, iconEl('plus'), 'Add public key')),
      form('X.509', c.pem_x509, c.tampered_x509),
      form('PKCS#1', c.pem_pkcs1, c.tampered_pkcs1));
  };

  const run = async (btnEl) => {
    out.textContent = '';
    btnEl.disabled = true;
    status.classList.add('busy');
    const t0 = performance.now();
    try {
      if (!st) st = await invoke('jwt_sig2n_status');
      if (runner === 'venv' && !st.venv_ready) {
        status.textContent = 'Setting up Belchy’s Python environment for rsa_sign2n (pip install gmpy2 pycryptodome asn1tools)…';
        await invoke('jwt_sig2n_setup');
        st.venv_ready = true;
        renderRunners();
      } else if (runner === 'docker' && !st.docker_image) {
        status.textContent = 'Building the rsa_sign2n Docker image from its Dockerfile…';
        await invoke('jwt_sig2n_build');
        st.docker_image = true;
        renderRunners();
      }
      status.textContent = 'Running rsa_sign2n (it computes a big GCD: a minute or two)…';
      const cands = await invoke('jwt_sig2n_run', { token1: t1.value.trim(), token2: t2.value.trim(), runner });
      status.textContent = `rsa_sign2n found ${cands.length} key${cands.length === 1 ? '' : 's'} in ${((performance.now() - t0) / 1000).toFixed(0)} s. Send the test tokens: the one the server accepts shows which PEM form it uses. Then make a symmetric key from that PEM and sign HS256.`;
      cands.forEach((c) => out.append(candEl(c)));
    } catch (e) {
      status.textContent = String(e);
    } finally {
      status.classList.remove('busy');
      btnEl.disabled = false;
    }
  };
  const body = h('div', { class: 'jk-dialog' },
    h('div', { class: 'jk-note' }, 'Recovers the server’s RSA public key from two different tokens it signed, with ', h('b', {}, 'silentsignal/rsa_sign2n'), ' (GPL-3.0, run as a separate program).'),
    h('div', { class: 'jk-lbl' }, 'Token 1'), t1, h('div', { class: 'jk-lbl' }, 'Token 2'), t2,
    h('div', { class: 'jk-lbl' }, 'Run with'), runnerBox,
    status, out);
  modal({ title: 'Derive the public key from two tokens', width: 960, body, actions: [
    { label: 'Close', action: (c) => c() },
    { label: 'Derive key', cls: 'primary', action: () => run(document.querySelector('.modal-overlay:not(.closing) .modal-foot .btn.primary')) },
  ] });
}
