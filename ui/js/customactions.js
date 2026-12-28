// Custom actions (like Burp's Bambda custom actions): small JavaScript snippets run from a side
// panel in Repeater and Macros, after every Repeater send, or before / after a macro request.
//
// * The library is shared by all projects (`custom-actions.json` in the data dir).
// * Session variables ({{name}}) are per project: actions set them with setVar(), Repeater sends
//   fill them in, and every macro run starts with them.
// * Scripts run in a sandboxed Web Worker (no DOM, no Tauri) on top of the extensions' `belchy`
//   worker API; one worker per distinct script, reused between runs.
import { invoke, listen } from './api.js';
import { h, toast, modal, contextMenu, formDialog, confirmDialog, toggleSwitch } from './util.js';
import { icon, iconEl } from './icons.js';
import { createEditor } from './editor.js';
import { emit, on } from './store.js';
import { pget, pset } from './pstore.js';
import { workerApiSource } from './extensions.js';

const RUN_LIMIT_MS = 30000; // execution time per run (time spent in a prompt doesn't count)
const IDLE_MS = 120000; // idle workers are stopped after this

// ---------------------------------------------------------------------------- examples

const EXAMPLES = [
  {
    name: 'Token → next tab',
    description: 'Takes the token from this response, puts it in the next tab’s Authorization header and saves it as {{token}}.',
    code: String.raw`// Takes the token from this response and puts it in the next tab's Authorization
// header. It is also saved as {{token}}, usable in any request.
const token = get(json, 'access_token') || get(json, 'token') || get(json, 'data.token')
  || find(/"(?:access_?token|id_?token|token|jwt)"\s*:\s*"([^"]+)"/i);
if (!token) fail('No token found in the response');
await tabs.setHeader('next', 'Authorization', 'Bearer ' + token);
setVar('token', token);
show('token', token);
`,
  },
  {
    name: 'Show a JSON field',
    description: 'Decodes the JSON response and shows one field (asks for the path).',
    code: String.raw`// Decodes the JSON response body and shows one field.
if (!json) fail('The response body is not JSON');
const path = await prompt('JSON path, e.g. data.user.id or items[0].name', 'data');
if (!path) return;
show(path, get(json, path));
`,
  },
  {
    name: 'Decode base64 body',
    description: 'Decodes a base64 / base64url response body and shows it (pretty-printed when it is JSON).',
    code: String.raw`// Decodes a base64 (or base64url) response body.
const text = decode.base64(body.trim());
let out = text;
try { out = JSON.parse(text); } catch {}
show('decoded body', out);
`,
  },
  {
    name: 'Decode JWTs',
    description: 'Shows the header and claims of every JWT in the request and response, with expiry.',
    code: String.raw`// Shows every JWT in the request and the response.
const tokens = jwt.find(request + '\n' + (response || ''));
if (!tokens.length) return log('No JWTs found');
for (const t of tokens) {
  const d = jwt.decode(t);
  if (!d) continue;
  const exp = d.payload.exp ? new Date(d.payload.exp * 1000) : null;
  const when = exp ? ' · expires ' + exp.toLocaleString() + (exp < new Date() ? ' (EXPIRED)' : '') : '';
  show('alg ' + d.header.alg + when, d.payload);
}
`,
  },
  {
    name: 'CSRF token → this request',
    description: 'Copies the CSRF token from the response into this request (header or form field). Turn on “run after every send” to keep it fresh.',
    code: String.raw`// Copies the CSRF token from the response into this request.
const csrf = find(/name=["']?(?:csrf[_-]?token|_csrf|authenticity_token|__RequestVerificationToken)["']?[^>]*?value=["']([^"']+)/i)
  || find(/<meta[^>]+name=["']csrf-token["'][^>]+content=["']([^"']+)/i)
  || header('X-CSRF-Token');
if (!csrf) fail('No CSRF token in the response');
let req = request;
if (http.header(req, 'X-CSRF-Token') !== null) req = http.setHeader(req, 'X-CSRF-Token', csrf);
else req = req.replace(/((?:csrf[_-]?token|_csrf|authenticity_token)=)[^&\s]*/i, '$1' + encode.url(csrf));
setRequest(req);
setVar('csrf', csrf);
show('csrf', csrf);
`,
  },
  {
    name: 'Cookie flags',
    description: 'Lists the cookies the response sets and flags missing Secure / HttpOnly / SameSite.',
    code: String.raw`// Lists the cookies this response sets and the security flags they lack.
const head = (response || '').split(/\r?\n\r?\n/)[0];
const cookies = head.split(/\r?\n/).filter((l) => /^set-cookie:/i.test(l)).map((l) => l.slice(11).trim());
if (!cookies.length) return log('The response sets no cookies');
for (const c of cookies) {
  const [nv, ...attrs] = c.split(';').map((s) => s.trim());
  const a = attrs.map((x) => x.toLowerCase());
  const missing = ['secure', 'httponly'].filter((f) => !a.includes(f));
  if (!a.some((x) => x.startsWith('samesite'))) missing.push('samesite');
  show(nv.split('=')[0], (missing.length ? 'missing ' + missing.join(', ') + ' · ' : 'ok · ') + attrs.join('; '));
}
`,
  },
  {
    name: 'URLs in the response',
    description: 'Lists the URLs and paths in the response body (links, API routes, script sources).',
    code: String.raw`// Lists URLs and paths found in the response.
const found = new Set(findAll(/(?:https?:)?\/\/[^\s"'<>\\]+|["'](\/[A-Za-z0-9_\-./]{2,}(?:\?[^"'\s]*)?)["']/g, body));
const list = [...found].sort();
show(list.length + ' URLs / paths', list.join('\n'));
`,
  },
  {
    name: 'Copy as curl',
    description: 'Copies this request as a curl command.',
    code: String.raw`// Copies this request as a curl command.
const p = http.parse(request);
const args = ['curl', '-i', '-s', '-k', '-X', p.method];
for (const [n, v] of p.headers) if (!/^(host|content-length)$/i.test(n)) args.push('-H', n + ': ' + v);
if (p.body) args.push('--data-binary', p.body);
args.push(url);
const q = (s) => (/^[\w@%+=:,./-]+$/.test(s) ? s : "'" + s.replace(/'/g, "'\\''") + "'");
const cmd = args.map(q).join(' ');
copy(cmd);
show('curl', cmd);
`,
  },
  {
    name: 'Check: logged in',
    description: 'For a macro login request (“After the response”): stops the run when the login failed.',
    code: String.raw`// Use on a macro login request, "After the response": stops the run when the
// login did not work. Change the test to whatever proves you are logged in.
if (status >= 400 || /invalid|incorrect|try again/i.test(body)) fail('Login failed (status ' + status + ')');
log('logged in, status ' + status);
`,
  },
  {
    name: 'Sign body (HMAC)',
    description: 'For a macro request (“Before sending”): signs timestamp + body with HMAC-SHA256 using {{hmacKey}}.',
    code: String.raw`// Use on a macro request, "Before sending" (or click it in Repeater to sign the
// request in the editor). Needs the session variable hmacKey.
const key = vars.hmacKey;
if (!key) fail('Set the session variable hmacKey first');
const ts = Math.floor(Date.now() / 1000).toString();
const sig = await hmac('SHA-256', key, ts + '.' + http.body(request));
setRequest(http.setHeader(http.setHeader(request, 'X-Timestamp', ts), 'X-Signature', sig));
show('signature', sig);
`,
  },
];

// ---------------------------------------------------------------------------- library

let lib = null;
let libBroken = false;
let loading = null;
const uid = () => 'a' + Math.random().toString(36).slice(2, 9) + Date.now().toString(36).slice(-3);

export function loadLibrary() {
  if (lib) return Promise.resolve(lib);
  if (loading) return loading;
  loading = (async () => {
    let text = null;
    try {
      text = await invoke('actions_load');
    } catch (e) {
      toast('Could not read the custom actions: ' + e, 'error', 6000);
      libBroken = true;
      lib = [];
      return lib;
    }
    if (text == null) {
      lib = EXAMPLES.map((x) => ({ id: uid(), ...x, auto_run: false }));
      saveLibrary();
    } else {
      try {
        const v = JSON.parse(text);
        lib = Array.isArray(v) ? v.filter((a) => a && typeof a.code === 'string').map((a) => ({ id: a.id || uid(), name: String(a.name || 'Action'), description: String(a.description || ''), code: a.code, auto_run: !!a.auto_run })) : [];
      } catch {
        // never overwrite a library we couldn't read
        libBroken = true;
        lib = [];
        toast('custom-actions.json is not valid JSON; fix or delete it (in the Belchy data folder)', 'error', 8000);
      }
    }
    emit('actions-changed');
    return lib;
  })();
  return loading;
}

export const allActions = () => lib || [];
export const actionById = (id) => (lib || []).find((a) => a.id === id) || null;

export function saveLibrary() {
  emit('actions-changed');
  if (libBroken) return toast('Not saved: the custom actions file could not be read', 'error');
  invoke('actions_save', { json: JSON.stringify(lib) }).catch((e) => toast('Saving custom actions failed: ' + e, 'error', 6000));
}

/** The `{ name, code }` a macro definition carries for a request's before/after action. */
export function hookFor(id) {
  if (!id) return null;
  const a = actionById(id);
  if (a) return { name: a.name, code: a.code };
  return { name: 'missing action', code: lib ? "fail('The custom action used on this request was deleted')" : "fail('Custom actions are still loading; run again')" };
}

// ---------------------------------------------------------------------------- session variables

export const sessionVars = () => pget('sessionVars', {}) || {};

export function mergeSessionVars(vars) {
  pset('sessionVars', { ...sessionVars(), ...vars });
  emit('session-vars');
}

export function removeSessionVar(name) {
  const v = { ...sessionVars() };
  delete v[name];
  pset('sessionVars', v);
  emit('session-vars');
}

export function clearSessionVars() {
  pset('sessionVars', {});
  emit('session-vars');
}

/** Fills `{{name}}` with session variables (other placeholders are left as they are). */
export function applyVars(text) {
  if (!text || !text.includes('{{')) return text;
  const v = sessionVars();
  return text.replace(/\{\{\s*([\w.-]{1,64})\s*\}\}/g, (m, k) => (Object.prototype.hasOwnProperty.call(v, k) ? String(v[k]) : m));
}

// ---------------------------------------------------------------------------- worker runtime

// Runs inside the worker after the extensions' `belchy` API (injected via toString, so it must
// only use worker globals, `belchy` and `__call`). Each 'run' message calls self.__action.
function actionRuntime() {
  const H = self.__h;
  const S = (v) => {
    if (typeof v === 'string') return v;
    if (v === undefined) return 'undefined';
    try { return JSON.stringify(v, null, 2); } catch { return String(v); }
  };
  const utf8 = (bytes) => new TextDecoder().decode(bytes);
  const b64e = (s) => { let bin = ''; for (const x of new TextEncoder().encode(String(s))) bin += String.fromCharCode(x); return btoa(bin); };
  const b64d = (s) => {
    let t = String(s).trim().replace(/-/g, '+').replace(/_/g, '/').replace(/\s+/g, '');
    t += '==='.slice((t.length + 3) % 4);
    return utf8(Uint8Array.from(atob(t), (c) => c.charCodeAt(0)));
  };
  const hexOf = (bytes) => [...bytes].map((b) => b.toString(16).padStart(2, '0')).join('');
  const encode = {
    base64: b64e,
    base64url: (s) => b64e(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''),
    url: (s) => encodeURIComponent(String(s)),
    hex: (s) => hexOf(new TextEncoder().encode(String(s))),
    html: (s) => String(s).replace(/[&<>"']/g, (c) => '&#' + c.charCodeAt(0) + ';'),
  };
  const decode = {
    base64: b64d,
    base64url: b64d,
    url: (s) => { try { return decodeURIComponent(String(s).replace(/\+/g, ' ')); } catch { return String(s); } },
    hex: (s) => { const c = String(s).replace(/[^0-9a-f]/gi, ''); const b = new Uint8Array(c.length >> 1); for (let i = 0; i < b.length; i++) b[i] = parseInt(c.substr(i * 2, 2), 16); return utf8(b); },
    html: (s) => String(s).replace(/&#x([0-9a-f]+);/gi, (_, x) => String.fromCodePoint(parseInt(x, 16))).replace(/&#(\d+);/g, (_, d) => String.fromCodePoint(+d))
      .replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&'),
  };
  const hmac = async (alg, key, msg, format) => {
    const hash = { 'SHA-1': 'SHA-1', SHA1: 'SHA-1', 'SHA-256': 'SHA-256', SHA256: 'SHA-256', 'SHA-384': 'SHA-384', SHA384: 'SHA-384', 'SHA-512': 'SHA-512', SHA512: 'SHA-512' }[String(alg).toUpperCase()];
    if (!hash) throw new Error('hmac: unknown algorithm ' + alg);
    const k = await crypto.subtle.importKey('raw', new TextEncoder().encode(String(key)), { name: 'HMAC', hash }, false, ['sign']);
    const sig = new Uint8Array(await crypto.subtle.sign('HMAC', k, new TextEncoder().encode(String(msg))));
    if (format === 'base64') { let bin = ''; for (const x of sig) bin += String.fromCharCode(x); return btoa(bin); }
    return hexOf(sig);
  };
  const splitMsg = (t) => { const x = String(t || '').replace(/\r\n/g, '\n'); const i = x.indexOf('\n\n'); return i < 0 ? [x, ''] : [x.slice(0, i), x.slice(i + 2)]; };
  const get = (obj, path) => {
    let cur = obj;
    for (const k of String(path).replace(/\[(\d+|[^\]]+)\]/g, '.$1').split('.').filter(Boolean)) {
      if (cur == null) return undefined;
      cur = cur[k.replace(/^["']|["']$/g, '')];
    }
    return cur;
  };

  async function start(rid, ctx) {
    const out = (o) => self.postMessage({ type: 'out', rid, ...o });
    const call = (method, args) => __call(method, { ...(args || {}), run: rid });
    const res = { request: null, vars: {}, fail: null };
    const request = String(ctx.request || '');
    const response = ctx.response == null ? null : String(ctx.response);
    const body = response == null ? '' : splitMsg(response)[1];
    let json = null;
    try { const b = body.trim(); if (b && (b[0] === '{' || b[0] === '[')) json = JSON.parse(b); } catch { json = null; }
    const vars = { ...(ctx.vars || {}) };
    const target = ctx.target || null;

    const log = (...a) => out({ kind: 'log', text: a.map(S).join(' ') });
    const show = (label, ...rest) => (rest.length ? out({ kind: 'show', label: S(label), value: S(rest[0]) }) : out({ kind: 'show', label: '', value: S(label) }));
    const toRe = (re, flags) => (re instanceof RegExp ? re : new RegExp(String(re), flags || ''));
    const find = (re, text) => {
      const r = toRe(re);
      const m = new RegExp(r.source, r.flags.replace('g', '')).exec(text == null ? response || '' : String(text));
      return m ? (m[1] !== undefined ? m[1] : m[0]) : null;
    };
    const findAll = (re, text) => {
      const r = toRe(re);
      const g = new RegExp(r.source, r.flags.includes('g') ? r.flags : r.flags + 'g');
      return [...String(text == null ? response || '' : text).matchAll(g)].map((m) => (m[1] !== undefined ? m[1] : m[0]));
    };
    const header = (name, msg) => belchy.http.header(msg == null ? response || '' : msg, name);
    const setRequest = (t) => { res.request = String(t); };
    const setVar = (k, v) => {
      const key = String(k).trim();
      if (!/^[\w.-]{1,64}$/.test(key)) throw new Error('setVar: invalid variable name "' + key + '" (letters, digits, _ . - only)');
      res.vars[key] = v == null ? '' : S(v);
      vars[key] = res.vars[key];
    };
    const fail = (msg) => { throw { __fail: msg == null ? 'failed' : S(msg) }; };
    const tabs = {
      list: () => call('tabs.list'),
      get: (which) => call('tabs.get', { which }),
      set: (which, text) => call('tabs.set', { which, text: String(text) }),
      setHeader: async (which, name, value) => { const t = await tabs.get(which); return tabs.set(which, belchy.http.setHeader(t.text, name, value)); },
      replace: async (which, pattern, value) => { const t = await tabs.get(which); return tabs.set(which, t.text.replace(pattern, value)); },
      open: (text, opts) => call('tabs.open', { text: String(text), name: opts && opts.name, target: (opts && opts.target) || target }),
    };
    const send = (text, tgt) => call('send', { text: String(text == null ? request : text), target: tgt || target });
    const copy = (t) => call('copy', { text: S(t) });
    const notify = (m, kind) => call('notify', { msg: S(m), kind: kind || 'info' });
    const prompt = (title, value) => call('prompt', { title: S(title), value: value == null ? '' : S(value) });
    const sleep = (ms) => new Promise((r) => setTimeout(r, Math.max(0, Math.min(+ms || 0, 10000))));
    try {
      await self.__action(ctx, request, response, body, json, ctx.status == null ? null : ctx.status, target, String(ctx.url || ''), vars,
        String(ctx.name || ''), String(ctx.phase || 'manual'), String(ctx.source || ''),
        log, show, find, findAll, get, header, setRequest, setVar, fail, tabs, send, copy, notify, prompt,
        belchy.http, belchy.jwt, encode, decode, belchy.sha256, hmac, sleep);
      self.postMessage({ type: 'done', rid, result: res });
    } catch (err) {
      if (err && err.__fail !== undefined) self.postMessage({ type: 'done', rid, result: { ...res, fail: err.__fail } });
      else self.postMessage({ type: 'done', rid, result: { ...res, error: String((err && (err.stack || err.message)) || err) } });
    }
  }

  self.onmessage = (e) => {
    const m = e.data;
    if (m.type === 'result') {
      const p = H.pending[m.rid];
      if (p) { delete H.pending[m.rid]; m.ok ? p.res(m.value) : p.rej(new Error(m.error)); }
    } else if (m.type === 'run') start(m.rid, m.ctx);
  };
}

const PARAMS = ['ctx', 'request', 'response', 'body', 'json', 'status', 'target', 'url', 'vars', 'name', 'phase', 'source',
  'log', 'show', 'find', 'findAll', 'get', 'header', 'setRequest', 'setVar', 'fail', 'tabs', 'send', 'copy', 'notify', 'prompt',
  'http', 'jwt', 'encode', 'decode', 'sha256', 'hmac', 'sleep'];

const pool = new Map(); // code → worker record
let ridSeq = 0;

/** "Error: x\n at … blob:…:57:3" → "Error: x (line 4)" using the user code's line numbers. */
function cleanError(w, text) {
  const s = String(text || '');
  const first = s.split('\n')[0];
  let line = null;
  for (const m of s.matchAll(/blob:[^\s)]*?:(\d+):(\d+)/g)) {
    const l = +m[1] - w.offset;
    if (l >= 1 && l <= w.lines) { line = l; break; }
  }
  return line ? `${first} (line ${line})` : first;
}

function kill(w, reason) {
  if (w.dead) return;
  w.dead = true;
  try { w.worker.terminate(); } catch { /* ignore */ }
  URL.revokeObjectURL(w.url);
  if (pool.get(w.code) === w) pool.delete(w.code);
  if (w.readyFail) w.readyFail(new Error(reason || 'stopped'));
  for (const run of w.runs.values()) {
    clearTimeout(run.timer);
    run.resolve({ request: null, vars: {}, fail: null, error: reason || 'stopped', out: run.out });
  }
  w.runs.clear();
}

function workerFor(code) {
  const have = pool.get(code);
  if (have && !have.dead) {
    have.lastUsed = Date.now();
    return have;
  }
  const head = workerApiSource() + `\n;(${actionRuntime.toString()})();\nself.__action = async function (${PARAMS.join(', ')}) {\n{\n`;
  const src = head + code + '\n}\n};\nself.postMessage({ type: "ready" });\n';
  const url = URL.createObjectURL(new Blob([src], { type: 'text/javascript' }));
  const w = { code, url, runs: new Map(), offset: head.split('\n').length - 1, lines: code.split('\n').length, dead: false, lastUsed: Date.now(), worker: null, ready: null, readyFail: null };
  w.ready = new Promise((res, rej) => { w.readyOk = res; w.readyFail = rej; });
  w.ready.catch(() => {});
  try {
    w.worker = new Worker(url);
  } catch (e) {
    URL.revokeObjectURL(url);
    w.dead = true;
    w.readyFail(new Error(String(e)));
    return w;
  }
  w.worker.onmessage = (e) => onWorkerMessage(w, e.data);
  w.worker.onerror = (e) => {
    e.preventDefault();
    const l = e.lineno ? e.lineno - w.offset : 0;
    const where = l >= 1 && l <= w.lines ? ` (line ${l})` : l > w.lines ? ' (at the end of the script: a bracket or quote is probably not closed)' : '';
    const msg = `${e.message || 'Script error'}${where}`;
    if (w.readyOk) kill(w, msg); // a syntax error: nothing ran
    else for (const run of w.runs.values()) run.out.push({ kind: 'log', text: 'Uncaught: ' + msg });
  };
  pool.set(code, w);
  return w;
}

async function onWorkerMessage(w, m) {
  if (m.type === 'ready') {
    const ok = w.readyOk;
    w.readyOk = null;
    w.readyFail = null;
    if (ok) ok();
    return;
  }
  const run = w.runs.get(m.rid) || (m.args && w.runs.get(m.args.run));
  if (m.type === 'out') {
    if (!run) return;
    const o = { kind: m.kind, label: m.label, value: m.value, text: m.text };
    run.out.push(o);
    if (run.host.onOut) run.host.onOut(o);
  } else if (m.type === 'done') {
    if (!run) return;
    clearTimeout(run.timer);
    w.runs.delete(m.rid);
    const r = m.result || {};
    run.resolve({ request: r.request ?? null, vars: r.vars || {}, fail: r.fail ?? null, error: r.error ? cleanError(w, r.error) : null, out: run.out });
  } else if (m.type === 'call') {
    const reply = (ok, value, error) => { if (!w.dead) w.worker.postMessage({ type: 'result', rid: m.rid, ok, value, error }); };
    try {
      reply(true, await hostCall(w, run, m.method, m.args || {}));
    } catch (e) {
      reply(false, null, String((e && e.message) || e));
    }
  }
}

async function hostCall(w, run, method, a) {
  const name = (run && run.host.name) || 'Custom action';
  if (method === 'send') {
    if (!a.target || !a.target.host) throw new Error('send: no target');
    const r = await invoke('repeater_send', { req: { target: a.target, text: applyVars(a.text), update_cl: true } });
    return { status: r.status, response: r.response.pretty, raw: r.response.raw, ms: r.ms, size: r.size };
  }
  if (method === 'copy') {
    await invoke('clipboard_write', { text: a.text });
    toast('Copied to the clipboard', 'ok', 1400);
    return true;
  }
  if (method === 'notify') {
    toast(`${name}: ${a.msg}`, ['ok', 'error', 'info', 'warn'].includes(a.kind) ? a.kind : 'info', 5000);
    return true;
  }
  if (method === 'prompt') {
    // the time the tester takes to answer doesn't count towards the run's limit
    if (run) clearTimeout(run.timer);
    try {
      const r = await formDialog(name, [{ key: 'v', label: String(a.title || '').slice(0, 200), value: a.value }], { ok: 'OK' });
      return r ? r.v : null;
    } finally {
      if (run && !w.dead && w.runs.has(run.rid)) run.arm();
    }
  }
  if (method.startsWith('tabs.')) {
    if (!run || !run.host.tabs) throw new Error('tabs.* only work in Repeater');
    return run.host.tabs(method.slice(5), a);
  }
  throw new Error('unknown API: ' + method);
}

/**
 * Runs a script. `ctx` = { request, response, status, target, url, name, vars, phase, source };
 * `host` = { name, tabs(op, args), onOut(entry) }. Never rejects: resolves to
 * { request, vars, fail, error, out: [{ kind: 'show'|'log', label, value, text }] }.
 */
export async function runScript(code, ctx, host = {}) {
  const w = workerFor(code);
  try {
    await w.ready;
  } catch (e) {
    return { request: null, vars: {}, fail: null, error: (e && e.message) || String(e), out: [] };
  }
  if (w.dead) return { request: null, vars: {}, fail: null, error: 'the script could not start', out: [] };
  const rid = ++ridSeq;
  return new Promise((resolve) => {
    const run = { rid, host, out: [], resolve, timer: null };
    run.arm = () => {
      clearTimeout(run.timer);
      run.timer = setTimeout(() => kill(w, `The action ran for more than ${RUN_LIMIT_MS / 1000} s and was stopped`), RUN_LIMIT_MS);
    };
    run.arm();
    w.runs.set(rid, run);
    w.lastUsed = Date.now();
    let safe;
    try { safe = JSON.parse(JSON.stringify(ctx)); } catch { safe = { request: String(ctx.request || '') }; }
    w.worker.postMessage({ type: 'run', rid, ctx: safe });
  });
}

/** One line per output entry (what a macro row shows). */
export const outLines = (out) => out.map((o) => (o.kind === 'show' ? (o.label ? `${o.label}: ${o.value}` : o.value) : o.text));

/** Answers macro runs' `script:run` requests. Call once at startup. */
let bridgeStarted = false;
export function initCustomActions() {
  if (bridgeStarted) return;
  bridgeStarted = true;
  loadLibrary();
  listen('script:run', async (p) => {
    const r = await runScript(p.code, p.ctx || {}, { name: p.name || 'Custom action' });
    invoke('script_result', { id: p.id, result: { request: r.request, vars: r.vars, fail: r.fail, error: r.error, log: outLines(r.out) } }).catch(() => {});
  });
  setInterval(() => {
    const now = Date.now();
    for (const w of [...pool.values()]) if (!w.runs.size && now - w.lastUsed > IDLE_MS) kill(w, null);
  }, 30000);
}

// ---------------------------------------------------------------------------- editor dialog

const API_REF = [
  ['request', 'request text (editor format)'],
  ['response', 'response, decoded (null before a send)'],
  ['body / json', 'response body · parsed JSON or null'],
  ['status, url, target', 'status code · full URL · { host, port, tls }'],
  ['vars', 'session variables ({{name}})'],
  ['phase', 'manual · after-send · before · after'],
  ['show(label, value)', 'show a value in Output'],
  ['log(...)', 'write a line to Output'],
  ['find(re[, text])', 'first match (group 1) in the response'],
  ['findAll(re[, text])', 'every match'],
  ['get(obj, "a.b[0].c")', 'read a JSON path'],
  ['header(name[, msg])', 'response header value'],
  ['setRequest(text)', 'replace the request'],
  ['setVar(name, value)', 'set {{name}} for later requests'],
  ['fail(message)', 'stop (a macro run stops too)'],
  ['await tabs.get / set(which, text)', 'Repeater tabs: "next", "prev", 2, "Login"'],
  ['await tabs.setHeader(which, n, v)', 'set a header in another tab'],
  ['await tabs.open(text)', 'open a new Repeater tab'],
  ['await send([text, target])', '→ { status, response, ms }'],
  ['await prompt(question, value)', 'ask for a value'],
  ['copy(text) · notify(msg)', 'clipboard · toast'],
  ['http.*', 'parse, build, header, setHeader, removeHeader, body, setBody, query, setQuery, cookies'],
  ['jwt.find / decode', 'JWTs in text · header + payload'],
  ['encode.* / decode.*', 'base64, base64url, url, hex, html'],
  ['await sha256(s) · hmac(alg, key, msg)', 'hex digests'],
];

/** Opens the editor for `action` (null = new). `getCtx` supplies the request "Test" runs on. */
export async function editAction(action, { getCtx = null, tool = 'repeater', tabs = null } = {}) {
  await loadLibrary();
  const isNew = !action;
  const draft = action ? { ...action } : { id: uid(), name: '', description: '', code: '// request, response, json, vars… are ready to use\nshow(\'status\', status);\n', auto_run: false };
  const nameIn = h('input', { class: 'input', value: draft.name, placeholder: 'Name, e.g. Token → next tab', spellcheck: 'false', maxlength: '80' });
  const descIn = h('input', { class: 'input', value: draft.description, placeholder: 'What it does (shown as a tooltip)', spellcheck: 'false', maxlength: '300' });
  const ed = createEditor({ mode: 'code:js', placeholder: 'JavaScript' });
  ed.value = draft.code;
  const autoSw = toggleSwitch('Run after every Repeater send', draft.auto_run, (v) => (draft.auto_run = v));
  const exSel = h('select', { class: 'select sm', title: 'Replace the code with an example' }, h('option', { value: '' }, 'Start from an example…'), EXAMPLES.map((x, i) => h('option', { value: String(i) }, x.name)));
  exSel.addEventListener('change', () => {
    const x = EXAMPLES[+exSel.value];
    if (!x) return;
    ed.value = x.code;
    if (!nameIn.value.trim()) nameIn.value = x.name;
    if (!descIn.value.trim()) descIn.value = x.description;
    exSel.value = '';
  });
  const testOut = h('div', { class: 'act-test-out' }, h('div', { class: 'act-line note' }, getCtx ? 'Test runs the code on the current request without changing anything.' : 'Open this editor from Repeater or Macros to test on a request.'));
  const test = async () => {
    const ctx = getCtx ? await getCtx() : null;
    if (!ctx) return;
    testOut.textContent = '';
    testOut.append(h('div', { class: 'act-line note' }, 'Running…'));
    const t0 = performance.now();
    const r = await runScript(ed.value, { ...ctx, phase: 'manual', source: tool, vars: { ...sessionVars(), ...(ctx.vars || {}) } }, { name: nameIn.value || 'Test', tabs: null });
    testOut.textContent = '';
    for (const o of r.out) testOut.append(entryEl(o));
    if (r.request != null) testOut.append(h('div', { class: 'act-line note' }, `Would replace the request (${r.request.length} chars)`));
    const vk = Object.keys(r.vars);
    if (vk.length) testOut.append(h('div', { class: 'act-line note' }, 'Would set ' + vk.map((k) => `{{${k}}} = ${r.vars[k]}`).join(', ')));
    if (r.fail != null) testOut.append(h('div', { class: 'act-line fail' }, 'fail: ' + r.fail));
    if (r.error) testOut.append(h('div', { class: 'act-line error' }, r.error));
    testOut.append(h('div', { class: 'act-line note' }, `${Math.round(performance.now() - t0)} ms${tabs ? ' · tabs.* calls are skipped in tests' : ''}`));
  };
  const ref = h('div', { class: 'act-ref' }, API_REF.map(([k, v]) => h('div', { class: 'act-ref-row' }, h('code', {}, k), h('span', {}, v))));
  const body = h('div', { class: 'act-editor' },
    h('div', { class: 'act-ed-main' },
      h('div', { class: 'act-ed-fields' }, nameIn, descIn),
      h('div', { class: 'act-ed-bar' }, exSel, h('div', { class: 'spacer' }), autoSw),
      h('div', { class: 'act-ed-code' }, ed.el),
      h('div', { class: 'act-ed-testhead' }, h('span', {}, 'Test output'), h('div', { class: 'spacer' }), h('button', { class: 'btn sm', disabled: !getCtx, onclick: test }, iconEl('play'), 'Test on current request')),
      testOut),
    h('div', { class: 'act-ed-side' }, h('div', { class: 'act-ref-title' }, 'Available in the script'), ref));
  const save = (close) => {
    const name = nameIn.value.trim();
    if (!name) return toast('Give the action a name', 'warn');
    if (!ed.value.trim()) return toast('The action has no code', 'warn');
    Object.assign(draft, { name, description: descIn.value.trim(), code: ed.value });
    const i = lib.findIndex((a) => a.id === draft.id);
    if (i >= 0) lib[i] = draft;
    else lib.push(draft);
    saveLibrary();
    close();
  };
  const actions = [];
  if (!isNew) actions.push({ label: 'Delete', cls: 'danger ghost', action: async (close) => { if (await deleteAction(draft)) close(); } });
  actions.push({ label: 'Cancel', action: (close) => close() }, { label: isNew ? 'Create' : 'Save', cls: 'primary', action: save });
  modal({ title: isNew ? 'New custom action' : `Edit “${action.name}”`, body, width: 1120, actions });
  body.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') { e.preventDefault(); e.stopPropagation(); test(); }
  });
  setTimeout(() => (isNew ? nameIn : ed.textarea || nameIn).focus(), 60);
}

async function deleteAction(a) {
  if (!(await confirmDialog(`Delete “${a.name}”?`, 'It is removed from the library for every project. Macro requests that use it stop with an error until you pick another action.', { ok: 'Delete', danger: true }))) return false;
  lib = lib.filter((x) => x.id !== a.id);
  saveLibrary();
  return true;
}

function duplicateAction(a) {
  const c = { ...a, id: uid(), name: a.name + ' copy', auto_run: false };
  lib.splice(lib.indexOf(a) + 1, 0, c);
  saveLibrary();
}

async function copyText(text) {
  try {
    await invoke('clipboard_write', { text });
    toast('Copied', 'ok', 1100);
  } catch {
    toast('Copy failed', 'error');
  }
}

function entryEl(o) {
  if (o.kind === 'show') {
    const v = h('pre', { class: 'act-val', title: 'Click to copy' }, o.value);
    v.addEventListener('click', () => copyText(o.value));
    return h('div', { class: 'act-kv' }, o.label ? h('div', { class: 'act-k' }, o.label) : null, v);
  }
  return h('div', { class: 'act-line ' + (o.kind || 'log') }, o.text);
}

// ---------------------------------------------------------------------------- side panel

/**
 * The Custom actions column (Repeater, Macros).
 *  tool          'repeater' | 'macros'
 *  getCtx        async () => { request, response, status, target, url, name, vars } | null
 *  applyRequest  (text) => void — setRequest() result
 *  tabs          (op, args) => value — Repeater tab access for tabs.*
 */
export function createActionsPanel({ tool, getCtx, applyRequest = null, tabs = null, onToggle = null }) {
  const key = `belchy.actions.${tool}.open`;
  let open = false;
  try { open = localStorage.getItem(key) === '1'; } catch { /* ignore */ }
  let narrow = null; // while it is a drawer (sidePanels in inspector.js): closes the other one
  let wideOpen = open;
  let running = null;
  let entries = [];
  let last = null; // { name, ms, state: 'ok'|'fail'|'error'|'running', phase }

  const list = h('div', { class: 'act-list' });
  const outHead = h('div', { class: 'act-sec-head' });
  const outBody = h('div', { class: 'act-out' });
  const varsHead = h('div', { class: 'act-sec-head' });
  const varsBody = h('div', { class: 'act-vars' });
  const el = h('aside', { class: 'inspector act-panel' + (open ? '' : ' closed') },
    h('div', { class: 'insp-head' }, h('span', { class: 'insp-title' }, 'Custom actions'), h('div', { class: 'spacer' }),
      h('button', { class: 'btn ghost sm icon', title: 'New custom action', html: icon('plus'), onclick: () => edit(null) }),
      h('button', { class: 'btn ghost sm icon', title: 'Hide custom actions', html: icon('x'), onclick: () => api.setOpen(false) })),
    h('div', { class: 'act-body' }, list, outHead, outBody, varsHead, varsBody));

  const edit = (a) => editAction(a, { getCtx, tool, tabs });

  function rowMenu(e, a) {
    e.preventDefault();
    contextMenu(e.clientX, e.clientY, [
      { header: a.name },
      { label: 'Run', action: () => run(a) },
      { label: 'Edit…', action: () => edit(a) },
      { label: 'Duplicate', action: () => duplicateAction(a) },
      ...(tool === 'repeater' ? [{ label: 'Run after every send', checked: !!a.auto_run, action: () => { a.auto_run = !a.auto_run; saveLibrary(); } }] : []),
      { sep: true },
      { label: 'Delete', danger: true, action: () => deleteAction(a) },
    ]);
  }

  function renderList() {
    list.textContent = '';
    const acts = allActions();
    if (!acts.length) {
      list.append(h('div', { class: 'act-empty' }, lib ? 'No custom actions. Click + to write one.' : 'Loading…'));
      return;
    }
    for (const a of acts) {
      const auto = tool === 'repeater'
        ? h('button', { class: 'act-auto' + (a.auto_run ? ' on' : ''), title: a.auto_run ? 'Runs after every send (click to stop)' : 'Run after every send', onclick: (e) => { e.stopPropagation(); a.auto_run = !a.auto_run; saveLibrary(); } }, a.auto_run ? 'auto' : h('span', { html: icon('repeat') }))
        : null;
      const row = h('div', { class: 'act-row' + (running === a.id ? ' running' : ''), title: a.description || a.name },
        h('span', { class: 'act-play', html: icon('play') }),
        h('span', { class: 'act-name' }, a.name),
        auto,
        h('button', { class: 'act-edit', title: 'Edit', html: icon('edit'), onclick: (e) => { e.stopPropagation(); edit(a); } }));
      row.addEventListener('click', () => run(a));
      row.addEventListener('contextmenu', (e) => rowMenu(e, a));
      list.append(row);
    }
  }

  function renderOut() {
    outHead.textContent = '';
    outHead.append(h('span', { class: 'act-sec-title' }, 'Output'));
    if (last) {
      outHead.append(h('span', { class: 'act-last ' + last.state, title: last.name }, last.name),
        h('span', { class: 'act-meta' }, last.state === 'running' ? 'running…' : `${last.phase === 'after-send' ? 'auto · ' : ''}${last.ms} ms`));
    }
    outHead.append(h('div', { class: 'spacer' }),
      h('button', { class: 'btn ghost sm', disabled: !entries.length, onclick: () => { entries = []; last = null; renderOut(); } }, 'Clear'));
    outBody.textContent = '';
    if (!entries.length) {
      outBody.append(h('div', { class: 'act-empty' }, 'Click an action to run it on this request.'));
      return;
    }
    for (const o of entries) outBody.append(entryEl(o));
  }

  function renderVars() {
    const v = sessionVars();
    const keys = Object.keys(v);
    varsHead.textContent = '';
    varsHead.append(h('span', { class: 'act-sec-title' }, 'Session variables'), h('span', { class: 'insp-count' }, String(keys.length)), h('div', { class: 'spacer' }),
      h('button', { class: 'btn ghost sm icon', title: 'Add a variable', html: icon('plus'), onclick: addVar }),
      h('button', { class: 'btn ghost sm', disabled: !keys.length, onclick: async () => { if (await confirmDialog('Clear all session variables?', 'Requests that use them keep the {{name}} placeholders.', { ok: 'Clear', danger: true })) clearSessionVars(); } }, 'Clear'));
    varsBody.textContent = '';
    if (!keys.length) {
      varsBody.append(h('div', { class: 'act-empty' }, 'Actions save values with setVar(). Use them as {{name}} in Repeater requests and macros.'));
      return;
    }
    for (const k of keys.sort()) {
      const name = h('span', { class: 'act-var-name', title: `Copy {{${k}}}` }, `{{${k}}}`);
      name.addEventListener('click', () => copyText(`{{${k}}}`));
      const val = h('span', { class: 'act-var-val', title: `${v[k]}\n\nDouble-click to edit` }, String(v[k]));
      val.addEventListener('dblclick', () => editVar(k, v[k]));
      varsBody.append(h('div', { class: 'act-var' }, name, val,
        h('button', { class: 'act-edit', title: 'Remove', html: icon('x'), onclick: () => removeSessionVar(k) })));
    }
  }

  async function addVar() {
    const r = await formDialog('New session variable', [{ key: 'k', label: 'Name', value: '' }, { key: 'v', label: 'Value', value: '' }], { ok: 'Add' });
    if (!r) return;
    const k = r.k.trim();
    if (!/^[\w.-]{1,64}$/.test(k)) return toast('Use letters, digits, _ . - for the name', 'warn');
    mergeSessionVars({ [k]: r.v });
  }

  async function editVar(k, value) {
    const r = await formDialog(`{{${k}}}`, [{ key: 'v', label: 'Value', value }], { ok: 'Save' });
    if (r) mergeSessionVars({ [k]: r.v });
  }

  /** Runs one action. `ctxIn` skips getCtx (after-send runs pass the fresh exchange). */
  async function run(a, phase = 'manual', ctxIn = null) {
    if (running) return toast('An action is still running', 'warn', 1500);
    const ctx = ctxIn || (await getCtx());
    if (!ctx) return null;
    running = a.id;
    entries = [];
    last = { name: a.name, ms: 0, state: 'running', phase };
    renderList();
    renderOut();
    const t0 = performance.now();
    let pending = false;
    const r = await runScript(a.code, { ...ctx, phase, source: tool, vars: { ...sessionVars(), ...(ctx.vars || {}) } }, {
      name: a.name,
      tabs,
      onOut: (o) => {
        entries.push(o);
        if (!pending) { pending = true; requestAnimationFrame(() => { pending = false; renderOut(); }); }
      },
    });
    entries = r.out.slice();
    if (r.request != null && applyRequest) {
      applyRequest(r.request);
      entries.push({ kind: 'note', text: 'Request updated' });
    }
    const vk = Object.keys(r.vars);
    if (vk.length) {
      mergeSessionVars(r.vars);
      entries.push({ kind: 'note', text: 'Set ' + vk.map((k) => `{{${k}}}`).join(' ') });
    }
    if (r.fail != null) entries.push({ kind: 'fail', text: r.fail });
    if (r.error) entries.push({ kind: 'error', text: r.error });
    if (!entries.length) entries.push({ kind: 'note', text: 'Done (no output)' });
    last = { name: a.name, ms: Math.round(performance.now() - t0), state: r.error ? 'error' : r.fail != null ? 'fail' : 'ok', phase };
    running = null;
    renderList();
    renderOut();
    if (!open && (r.error || r.fail != null)) toast(`${a.name}: ${r.error || r.fail}`, r.error ? 'error' : 'warn', 5000);
    return r;
  }

  const api = {
    el,
    isOpen: () => open,
    setOpen(v) {
      open = !!v;
      if (!narrow) try { localStorage.setItem(key, open ? '1' : '0'); } catch { /* ignore */ }
      else if (open) narrow();
      el.classList.toggle('closed', !open);
      if (onToggle) onToggle(open);
    },
    /** On a narrow page the panel is a drawer over the content: closed until asked for, and not remembered. */
    setNarrow(v, closeOthers) {
      if (v) wideOpen = open;
      open = v ? false : wideOpen;
      narrow = v ? closeOthers : null;
      el.classList.toggle('closed', !open);
      if (onToggle) onToggle(open);
    },
    /** Runs every "after every send" action on a fresh exchange (Repeater). */
    async afterSend(ctx) {
      for (const a of allActions().filter((x) => x.auto_run)) {
        if (running) break;
        await run(a, 'after-send', ctx);
      }
    },
    refresh() { renderList(); renderOut(); renderVars(); },
  };

  on('actions-changed', renderList);
  on('session-vars', renderVars);
  loadLibrary().then(renderList);
  renderList();
  renderOut();
  renderVars();
  return api;
}

/** Toolbar button that shows / hides a Custom actions panel. */
export function actionsToggle(panel) {
  const b = h('button', { class: 'btn ghost sm insp-toggle', title: 'Custom actions: scripts that run on this request' }, h('span', { html: icon('braces') }), 'Actions');
  const sync = () => b.classList.toggle('on', panel.isOpen());
  b.addEventListener('click', () => { panel.setOpen(!panel.isOpen()); sync(); });
  sync();
  b.sync = sync;
  return b;
}
