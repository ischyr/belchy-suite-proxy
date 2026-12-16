// Extensions runtime. Each enabled extension runs in its own Web Worker (no DOM, no direct Tauri
// access): everything it does goes through the `belchy` API, which posts messages to this module,
// which validates them and calls the backend. See views/extensions.js for the management page.
import { invoke, listen } from './api.js';
import { on, emit, state } from './store.js';
import { getEntry } from './actions.js';
import { registerCategory } from './fuzzpayloads.js';
import { toast, formDialog } from './util.js';
import { showExtReport } from './extreport.js';

const workers = new Map(); // id -> { worker, info, menuItems: Map, wantsResp, wantsReq, log: [] }
const logListeners = new Set();
let started = false;

// Code injected ahead of every extension. Defines `belchy` and the message bridge.
const BOOTSTRAP = `
self.__h = { resp: null, req: null, menu: {}, rid: 0, pending: {} };
function __call(method, args) {
  return new Promise((res, rej) => {
    const rid = ++self.__h.rid;
    self.__h.pending[rid] = { res, rej };
    self.postMessage({ type: 'call', rid, method, args });
  });
}
const belchy = {
  log: (...a) => self.postMessage({ type: 'log', args: a.map(x => { try { return typeof x === 'string' ? x : JSON.stringify(x); } catch { return String(x); } }) }),
  onResponse: (fn) => { self.__h.resp = fn; self.postMessage({ type: 'want', event: 'response' }); },
  onRequest: (fn) => { self.__h.req = fn; self.postMessage({ type: 'want', event: 'request' }); },
  addMenuItem: (label, handler) => { const id = 'm' + Object.keys(self.__h.menu).length; self.__h.menu[id] = handler; self.postMessage({ type: 'menu', id, label }); },
  addFuzzCategory: (cat) => self.postMessage({ type: 'fuzz', cat }),
  addCheck: (yaml) => self.postMessage({ type: 'check', yaml }),
  addIssue: (issue) => self.postMessage({ type: 'issue', issue }),
  send: (target, request) => __call('send', { target, request }),
  decode: {
    base64: (s) => { try { return atob(s); } catch { return ''; } },
    base64url: (s) => { try { return atob(s.replace(/-/g,'+').replace(/_/g,'/')); } catch { return ''; } },
    url: (s) => { try { return decodeURIComponent(s); } catch { return s; } },
  },
  encode: {
    base64: (s) => btoa(s),
    url: (s) => encodeURIComponent(s),
  },
};
self.onmessage = (e) => {
  const m = e.data;
  try {
    if (m.type === 'event') { const fn = m.event === 'response' ? self.__h.resp : self.__h.req; if (fn) fn(m.entry); }
    else if (m.type === 'menu') { const fn = self.__h.menu[m.id]; if (fn) fn(m.ctx); }
    else if (m.type === 'result') { const p = self.__h.pending[m.rid]; if (p) { delete self.__h.pending[m.rid]; m.ok ? p.res(m.value) : p.rej(new Error(m.error)); } }
  } catch (err) { self.postMessage({ type: 'log', args: ['Error: ' + (err && err.message || err)] }); }
};
self.onerror = (err) => self.postMessage({ type: 'log', args: ['Uncaught: ' + (err && err.message || err)] });
belchy.log('loaded');
`;

// API v2, injected into every worker after BOOTSTRAP (as source, via toString — so it must stay
// self-contained: it only sees the worker's globals, `belchy` and `__call`). Adds request
// transforms, result windows, clipboard / toasts / storage, and HTTP + JWT helpers so extensions
// don't have to hand-parse requests.
function workerApiV2(belchy) {
  const H = self.__h;
  H.transforms = {};
  const run = (fn, arg) => { try { return Promise.resolve(fn(arg)); } catch (e) { return Promise.reject(e); } };
  const errText = (e) => String((e && (e.stack || e.message)) || e);
  belchy.addRequestTransform = (label, fn) => {
    const id = 't' + Object.keys(H.transforms).length;
    H.transforms[id] = fn;
    self.postMessage({ type: 'transform', id, label: String(label) });
  };
  belchy.report = (r) => self.postMessage({ type: 'report', report: JSON.parse(JSON.stringify(r || {})) });
  belchy.copy = (text) => self.postMessage({ type: 'copy', text: String(text) });
  belchy.notify = (msg, kind) => self.postMessage({ type: 'notify', msg: String(msg), kind: kind || 'info' });
  // prompt('Header', 'X-Debug: 1') → string | null;  prompt('Title', [{key, label, value}]) → {key: value} | null
  belchy.prompt = (title, fields) => {
    const multi = Array.isArray(fields);
    const list = multi ? fields.map((f) => ({ key: String(f.key), label: String(f.label || f.key), value: f.value == null ? '' : String(f.value) }))
      : [{ key: 'v', label: String(title), value: fields == null ? '' : String(fields) }];
    return __call('prompt', { title: String(title), fields: list, single: !multi }).then((r) => (r == null ? null : multi ? r : r.v));
  };
  belchy.storage = {
    get: (k, fallback) => __call('storage.get', { k: String(k) }).then((v) => (v === undefined || v === null ? fallback : v)),
    set: (k, v) => __call('storage.set', { k: String(k), v }),
  };
  belchy.sha256 = async (s) => {
    const b = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(String(s)));
    return [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, '0')).join('');
  };
  belchy.randomString = (n = 12) => {
    const a = 'abcdefghijklmnopqrstuvwxyz0123456789';
    let s = '';
    for (let i = 0; i < n; i++) s += a[Math.floor(Math.random() * a.length)];
    return s;
  };

  // ---- HTTP helpers. Requests are editor text ("\n" line endings; CRLF is accepted too).
  const splitMsg = (text) => {
    const t = String(text || '').replace(/\r\n/g, '\n');
    const i = t.indexOf('\n\n');
    return i < 0 ? [t.replace(/\n+$/, ''), ''] : [t.slice(0, i), t.slice(i + 2)];
  };
  const dec = (s) => { try { return decodeURIComponent(String(s).replace(/\+/g, ' ')); } catch { return String(s); } };
  const parseQuery = (q) => {
    const o = {};
    for (const part of String(q || '').split('&')) {
      if (!part) continue;
      const i = part.indexOf('=');
      o[dec(i < 0 ? part : part.slice(0, i))] = i < 0 ? '' : dec(part.slice(i + 1));
    }
    return o;
  };
  const toQuery = (o) => Object.entries(o || {}).map(([k, v]) => encodeURIComponent(k) + '=' + encodeURIComponent(v == null ? '' : v)).join('&');
  const http = {
    /** { method, path, query, params, version, headers: [[name, value]], body } */
    parse(text) {
      const [head, body] = splitMsg(text);
      const lines = head.split('\n');
      const [method = 'GET', target = '/', version = 'HTTP/1.1'] = (lines[0] || '').split(' ');
      const qi = target.indexOf('?');
      const query = qi < 0 ? '' : target.slice(qi + 1);
      const headers = lines.slice(1).filter((l) => l.trim()).map((l) => {
        const c = l.indexOf(':');
        return c < 0 ? [l.trim(), ''] : [l.slice(0, c).trim(), l.slice(c + 1).trim()];
      });
      return { method, path: qi < 0 ? target : target.slice(0, qi), query, params: parseQuery(query), version, headers, body };
    },
    /** builds request text from a parse()-like object */
    build(p) {
      const target = p.path + (p.query ? '?' + p.query : '');
      return [`${p.method || 'GET'} ${target} ${p.version || 'HTTP/1.1'}`, ...(p.headers || []).map(([n, v]) => `${n}: ${v}`)].join('\n') + '\n\n' + (p.body || '');
    },
    header(text, name) {
      const h = http.parse(text).headers.find(([n]) => n.toLowerCase() === String(name).toLowerCase());
      return h ? h[1] : null;
    },
    setHeader(text, name, value) {
      const p = http.parse(text);
      const i = p.headers.findIndex(([n]) => n.toLowerCase() === String(name).toLowerCase());
      if (i >= 0) p.headers[i] = [p.headers[i][0], String(value)];
      else p.headers.push([String(name), String(value)]);
      return http.build(p);
    },
    removeHeader(text, name) {
      const p = http.parse(text);
      p.headers = p.headers.filter(([n]) => n.toLowerCase() !== String(name).toLowerCase());
      return http.build(p);
    },
    body: (text) => splitMsg(text)[1],
    setBody(text, body) { const p = http.parse(text); p.body = String(body); return http.build(p); },
    query: (text) => http.parse(text).params,
    setQuery(text, obj) { const p = http.parse(text); p.query = toQuery(obj); return http.build(p); },
    form: (body) => parseQuery(body),
    toForm: toQuery,
    cookies(text) {
      const c = http.header(text, 'cookie') || '';
      const o = {};
      for (const part of c.split(';')) { const i = part.indexOf('='); if (i > 0) o[part.slice(0, i).trim()] = part.slice(i + 1).trim(); }
      return o;
    },
    /** full URL of a menu/transform context { target, request } */
    url(ctx) {
      if (ctx.url) return ctx.url;
      const t = ctx.target || {};
      const def = t.tls ? 443 : 80;
      const p = http.parse(ctx.request);
      return `${t.tls ? 'https' : 'http'}://${t.host}${t.port && t.port !== def ? ':' + t.port : ''}${p.path}${p.query ? '?' + p.query : ''}`;
    },
    status(response) { const m = /^HTTP\/[\d.]+ (\d{3})/.exec(String(response || '')); return m ? +m[1] : 0; },
    responseHeader: (response, name) => http.header(response, name),
    responseBody: (response) => splitMsg(response)[1],
  };
  belchy.http = http;

  // ---- JWT helpers (decode only — signing lives on the JWT page)
  const b64urlJson = (s) => {
    try {
      const b = atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4));
      return JSON.parse(new TextDecoder().decode(Uint8Array.from(b, (c) => c.charCodeAt(0))));
    } catch { return null; }
  };
  belchy.jwt = {
    find: (text) => [...new Set(String(text || '').match(/eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*/g) || [])],
    decode(token) {
      const [h, p, s] = String(token).split('.');
      const header = b64urlJson(h || '');
      const payload = b64urlJson(p || '');
      return header && payload ? { header, payload, signature: s || '' } : null;
    },
  };

  self.onmessage = (e) => {
    const m = e.data;
    if (m.type === 'event') {
      const fn = m.event === 'response' ? H.resp : H.req;
      if (fn) run(fn, m.entry).catch((err) => belchy.log('Error in on' + (m.event === 'response' ? 'Response' : 'Request') + ': ' + errText(err)));
    } else if (m.type === 'menu') {
      const fn = H.menu[m.id];
      if (fn) run(fn, m.ctx).catch((err) => { belchy.log('Error: ' + errText(err)); belchy.notify('Extension error: ' + ((err && err.message) || err), 'error'); });
    } else if (m.type === 'transform') {
      const fn = H.transforms[m.id];
      if (!fn) return self.postMessage({ type: 'transformResult', rid: m.rid, ok: false, error: 'unknown transform' });
      run(fn, m.ctx)
        .then((v) => self.postMessage({ type: 'transformResult', rid: m.rid, ok: true, value: v == null ? null : String(v) }))
        .catch((err) => { belchy.log('Error: ' + errText(err)); self.postMessage({ type: 'transformResult', rid: m.rid, ok: false, error: String((err && err.message) || err) }); });
    } else if (m.type === 'result') {
      const p = H.pending[m.rid];
      if (p) { delete H.pending[m.rid]; m.ok ? p.res(m.value) : p.rej(new Error(m.error)); }
    }
  };
}

const API_V2 = `\n(${workerApiV2.toString()})(belchy);\n`;

/** The `belchy` worker API (bootstrap + v2 helpers); custom actions build on it. */
export const workerApiSource = () => BOOTSTRAP + API_V2;
let transformSeq = 0;
const transformPending = new Map();

function appendLog(id, line) {
  const w = workers.get(id);
  if (!w) return;
  w.log.push({ t: Date.now(), line });
  if (w.log.length > 500) w.log.shift();
  logListeners.forEach((fn) => fn(id));
}

async function handleCall(id, rid, method, args) {
  const w = workers.get(id);
  if (!w) return;
  const reply = (ok, value, error) => w.worker.postMessage({ type: 'result', rid, ok, value, error });
  try {
    if (method === 'storage.get') {
      let v = null;
      try { const raw = localStorage.getItem(`belchy.ext.${id}.${args.k}`); v = raw == null ? null : JSON.parse(raw); } catch { v = null; }
      reply(true, v);
    } else if (method === 'storage.set') {
      try { localStorage.setItem(`belchy.ext.${id}.${args.k}`, JSON.stringify(args.v ?? null)); } catch { /* quota / private mode */ }
      reply(true, true);
    } else if (method === 'prompt') {
      const fields = (Array.isArray(args.fields) ? args.fields : []).slice(0, 12);
      // a transform waiting on the user must not time out
      for (const p of transformPending.values()) if (p.ext === id) { clearTimeout(p.timer); p.timer = null; }
      // a single question is already the field label, so the title is just the extension's name
      const title = args.single ? w.info.name : `${w.info.name}: ${String(args.title || '').slice(0, 120)}`;
      reply(true, await formDialog(title, fields, { ok: 'OK' }));
    } else if (method === 'send') {
      if (!args.target || !args.request) throw new Error('send needs { target, request }');
      const r = await invoke('repeater_send', { req: { target: args.target, text: args.request, update_cl: true } });
      reply(true, { status: r.status, response: r.response.raw, size: r.size, ms: r.ms });
    } else {
      throw new Error('unknown API: ' + method);
    }
  } catch (e) {
    reply(false, null, String(e));
  }
}

async function onMessage(id, m) {
  const w = workers.get(id);
  if (!w) return;
  switch (m.type) {
    case 'log':
      appendLog(id, m.args.join(' '));
      break;
    case 'want':
      if (m.event === 'response') w.wantsResp = true;
      else w.wantsReq = true;
      break;
    case 'menu':
      w.menuItems.set(m.id, m.label);
      emit('extensions-menu');
      break;
    case 'transform':
      w.transforms.set(m.id, m.label);
      emit('extensions-menu');
      break;
    case 'transformResult': {
      const p = transformPending.get(m.rid);
      if (p) { transformPending.delete(m.rid); clearTimeout(p.timer); m.ok ? p.res(m.value) : p.rej(new Error(m.error)); }
      break;
    }
    case 'report':
      w.reports.unshift({ t: Date.now(), report: m.report });
      w.reports.length = Math.min(w.reports.length, 20);
      appendLog(id, `result: ${(m.report && m.report.title) || 'report'}`);
      showExtReport(w.info, m.report || {});
      break;
    case 'copy':
      invoke('clipboard_write', { text: m.text }).then(() => toast('Copied to the clipboard', 'ok', 1500)).catch(() => toast('Copy failed', 'error'));
      break;
    case 'notify':
      toast(`${w.info.name}: ${m.msg}`, ['ok', 'error', 'info'].includes(m.kind) ? m.kind : 'info', 5000);
      break;
    case 'fuzz':
      try {
        registerCategory({ ...m.cat, id: m.cat.id && `ext:${id}:${m.cat.id}` });
        appendLog(id, `registered fuzz category “${m.cat.name || m.cat.id}”`);
      } catch (e) {
        appendLog(id, 'fuzz category rejected: ' + e);
      }
      break;
    case 'check':
      w.checks.push(m.yaml);
      syncChecks(id);
      break;
    case 'issue':
      try {
        const i = m.issue || {};
        await invoke('issue_add', {
          source: w.info.name || id,
          name: String(i.name || 'Extension issue').slice(0, 200),
          severity: ['info', 'low', 'medium', 'high', 'critical'].includes(i.severity) ? i.severity : 'info',
          detail: String(i.detail || '').slice(0, 20000),
          target: i.target || guessTarget(i.url),
          request: String(i.request || ''),
          response: i.response != null ? String(i.response) : null,
        });
        appendLog(id, `reported issue “${i.name}”`);
      } catch (e) {
        appendLog(id, 'issue rejected: ' + e);
      }
      break;
    case 'call':
      handleCall(id, m.rid, m.method, m.args);
      break;
  }
}

function guessTarget(url) {
  try {
    const u = new URL(url);
    return { host: u.hostname, port: +u.port || (u.protocol === 'https:' ? 443 : 80), tls: u.protocol === 'https:' };
  } catch {
    return { host: 'unknown', port: 0, tls: false };
  }
}

const syncChecks = (() => {
  const timers = new Map();
  return (id) => {
    clearTimeout(timers.get(id));
    timers.set(id, setTimeout(async () => {
      const w = workers.get(id);
      if (!w) return;
      try {
        const errors = await invoke('checks_set_extension', { ext: id, sources: w.checks });
        if (errors.length) errors.forEach((e) => appendLog(id, 'check error: ' + e));
        emit('checks-changed');
      } catch (e) {
        appendLog(id, 'checks rejected: ' + e);
      }
    }, 200));
  };
})();

function spawn(info) {
  stop(info.id);
  return invoke('ext_source', { id: info.id }).then((src) => {
    const blob = new Blob([BOOTSTRAP + API_V2 + '\n;(function(){\n' + src + '\n})();'], { type: 'text/javascript' });
    const url = URL.createObjectURL(blob);
    let worker;
    try {
      worker = new Worker(url);
    } catch (e) {
      URL.revokeObjectURL(url);
      toast(`Extension ${info.name} failed to start: ${e}`, 'error', 6000);
      return;
    }
    const entry = { worker, info, menuItems: new Map(), transforms: new Map(), reports: [], checks: [], wantsResp: false, wantsReq: false, log: [], url };
    workers.set(info.id, entry);
    worker.onmessage = (e) => onMessage(info.id, e.data);
    worker.onerror = (e) => appendLog(info.id, 'Worker error: ' + (e.message || e.filename || 'unknown'));
  }).catch((e) => toast(`Extension ${info.name}: ${e}`, 'error'));
}

export function stop(id) {
  const w = workers.get(id);
  if (!w) return;
  try {
    w.worker.terminate();
  } catch { /* ignore */ }
  URL.revokeObjectURL(w.url);
  workers.delete(id);
  if (w.menuItems.size || w.transforms.size) emit('extensions-menu');
  if (w.checks && w.checks.length) invoke('checks_set_extension', { ext: id, sources: [] }).then(() => emit('checks-changed')).catch(() => {});
}

export function logOf(id) {
  const w = workers.get(id);
  return w ? w.log : [];
}

export function isRunning(id) {
  return workers.has(id);
}

export function onLog(fn) {
  logListeners.add(fn);
  return () => logListeners.delete(fn);
}

/** (Re)starts one extension (or stops it when disabled), leaving the others running. */
export async function restart(info) {
  if (!info) return;
  if (info.enabled) await spawn(info);
  else stop(info.id);
}

/** Which proxy events an extension listens to. */
export function passiveOf(extId) {
  const w = workers.get(extId);
  return { response: !!(w && w.wantsResp), request: !!(w && w.wantsReq) };
}

const entryEvent = (e) => ({ url: e.url, target: e.target, request: e.request ? e.request.raw : '', response: e.response ? e.response.raw : null, status: e.summary ? e.summary.status : null });

/** Feeds already-captured History entries to one extension's onRequest / onResponse. */
export async function replayHistory(extId, ids) {
  const w = workers.get(extId);
  if (!w || !(w.wantsResp || w.wantsReq)) return 0;
  let n = 0;
  for (const entryId of ids) {
    const e = await getEntry(entryId).catch(() => null);
    if (!e || !workers.has(extId)) continue;
    const ev = entryEvent(e);
    if (w.wantsReq) w.worker.postMessage({ type: 'event', event: 'request', entry: ev });
    if (w.wantsResp && ev.response) w.worker.postMessage({ type: 'event', event: 'response', entry: ev });
    n++;
  }
  return n;
}

/** (Re)starts all enabled extensions. */
export async function reloadExtensions() {
  for (const id of [...workers.keys()]) stop(id);
  let list = [];
  try {
    list = await invoke('ext_list');
  } catch { /* backend not ready */ }
  for (const info of list) if (info.enabled) await spawn(info);
}

function ctxUrl(ctx) {
  if (ctx.url) return ctx.url;
  const t = ctx.target || {};
  const def = t.tls ? 443 : 80;
  const path = String(ctx.request || '').split(/\r?\n/, 1)[0].split(' ')[1] || '/';
  return `${t.tls ? 'https' : 'http'}://${t.host}${t.port && t.port !== def ? ':' + t.port : ''}${path}`;
}

/** Runs an extension's request transform; resolves to the new request text (or null). */
export function runTransform(extId, tid, ctx) {
  const w = workers.get(extId);
  if (!w) return Promise.reject(new Error('extension not running'));
  const rid = ++transformSeq;
  return new Promise((res, rej) => {
    const timer = setTimeout(() => { transformPending.delete(rid); rej(new Error('the transform took longer than 20 s')); }, 20000);
    transformPending.set(rid, { res, rej, timer, ext: extId });
    w.worker.postMessage({ type: 'transform', id: tid, rid, ctx: { ...ctx, url: ctxUrl(ctx) } });
  });
}

/** Runs an extension's right-click action with a context { target, request, response, url }. */
export function runMenuItem(extId, mid, ctx) {
  const w = workers.get(extId);
  if (!w) throw new Error('extension not running');
  w.worker.postMessage({ type: 'menu', id: mid, ctx: { ...ctx, url: ctxUrl(ctx) } });
}

/** The actions a running extension registered: { menu: [[id, label]], transforms: [[id, label]] }. */
export function actionsOf(extId) {
  const w = workers.get(extId);
  return w ? { menu: [...w.menuItems], transforms: [...w.transforms] } : { menu: [], transforms: [] };
}

/** Recent result windows an extension produced (newest first). */
export function reportsOf(extId) {
  const w = workers.get(extId);
  return w ? w.reports : [];
}

/**
 * Right-click menu items contributed by extensions, grouped per extension.
 * `getCtx` returns { target, request, response, url }; `replace` (editable editors only) receives
 * the new request text of a request transform.
 */
export function extensionMenuItems(getCtx, replace = null) {
  const items = [];
  for (const [id, w] of workers) {
    const own = [];
    for (const [mid, label] of w.menuItems) {
      own.push({ label, action: async () => { const ctx = await getCtx(); if (ctx) runMenuItem(id, mid, ctx); } });
    }
    if (replace) {
      for (const [tid, label] of w.transforms) {
        own.push({
          label, hint: 'edits request',
          action: async () => {
            const ctx = await getCtx();
            if (!ctx) return;
            try {
              const v = await runTransform(id, tid, ctx);
              if (v != null && v !== ctx.request) { replace(v); toast(`${w.info.name}: request updated`, 'ok', 1500); }
            } catch (e) { toast(`${w.info.name}: ${e.message || e}`, 'error', 6000); }
          },
        });
      }
    }
    if (own.length) items.push({ header: w.info.name }, ...own);
  }
  if (!items.length) return [];
  return [{ label: 'Extensions', submenu: items }];
}

/** Forward proxied traffic to extensions that asked for it. Call once at startup. */
export function initExtensionRuntime() {
  if (started) return;
  started = true;
  reloadExtensions();
  on('extensions-reload', reloadExtensions);
  // proxied exchanges → onRequest / onResponse
  on('history', async (ids) => {
    const want = [...workers.values()].filter((w) => w.wantsResp || w.wantsReq);
    if (!want.length || !ids || !ids.length) return;
    for (const entryId of ids.slice(-50)) {
      const e = await getEntry(entryId).catch(() => null);
      if (!e) continue;
      const base = entryEvent(e);
      for (const w of want) {
        if (w.wantsReq) w.worker.postMessage({ type: 'event', event: 'request', entry: base });
        if (w.wantsResp && base.response) w.worker.postMessage({ type: 'event', event: 'response', entry: base });
      }
    }
  });
}
