// Hidden parameter / header discovery (Param Miner style). Pure engine, no DOM: the caller passes
// send(text) → { status, raw, ms } and receives events. Node-testable.
//
//   1. Baseline: the request is sent a few times; only response attributes that stay identical
//      (status, length, words, lines, title, header names, JSON keys, error keywords…) are trusted.
//   2. Calibration per location: one unknown junk name must not change the response (if it does,
//      the endpoint reacts to ANY unknown name, so junk responses become the baseline); a full batch
//      of junk names must not either (otherwise the batch is halved: size limits, strict parsers).
//   3. Guessing: candidate names go out in batches, each with a unique canary value. A canary in the
//      response pins the parameter at once (reflection). An attribute change means one of the batch
//      matters: the batch is split in halves until a single name is left.
//   4. Confirmation: the name alone, twice, with fresh values, must reproduce the change; then the
//      plain baseline is re-sent to rule out drift. Differences that don't reproduce are learnt as noise.

const KW = ['error', 'exception', 'warning', 'invalid', 'denied', 'forbidden', 'unauthori', 'debug', 'admin', 'stack', 'trace',
  'sql', 'syntax', 'undefined', 'missing', 'required', 'not found', 'fail', 'success', 'internal', 'deprecated', 'verbose'];
const VOLATILE_HDR = /^(date|expires|age|etag|last-modified|content-length|x-request-id|x-correlation-id|x-trace-id|traceparent|tracestate|x-amzn?-[\w-]*|cf-ray|cf-cache-status|x-cache|x-cache-hits|x-served-by|x-timer|server-timing|x-runtime|report-to|nel|x-varnish|keep-alive|connection|transfer-encoding|x-envoy-upstream-service-time|x-response-time|x-b3-[\w-]*)$/i;
const TOKEN = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;

/** Where Belchy can add guesses, and what the Params page calls that location. */
export const KINDS = {
  query: { label: 'Query', location: 'query' },
  form: { label: 'Form body', location: 'body' },
  json: { label: 'JSON body', location: 'json' },
  header: { label: 'Headers', location: 'header' },
  cookie: { label: 'Cookies', location: 'cookie' },
};

// ---------------------------------------------------------------------------- request text

export function parseReq(text) {
  const t = String(text || '').replace(/\r\n/g, '\n');
  const i = t.indexOf('\n\n');
  const head = i < 0 ? t.replace(/\n+$/, '') : t.slice(0, i);
  const body = i < 0 ? '' : t.slice(i + 2);
  const lines = head.split('\n');
  const m = lines[0].match(/^(\S+)\s+(\S+)(?:\s+(\S+))?/) || [];
  const headers = lines.slice(1).filter((l) => l.trim()).map((l) => {
    const k = l.indexOf(':');
    return k < 0 ? [l.trim(), ''] : [l.slice(0, k).trim(), l.slice(k + 1).trim()];
  });
  return { method: (m[1] || 'GET').toUpperCase(), url: m[2] || '/', version: m[3] || 'HTTP/1.1', headers, body };
}

export function buildReq(r) {
  return `${r.method} ${r.url} ${r.version}\n${r.headers.map(([k, v]) => `${k}: ${v}`).join('\n')}\n\n${r.body}`;
}

const hget = (r, name) => (r.headers.find(([k]) => k.toLowerCase() === name.toLowerCase()) || [])[1];

function jsonObject(body) {
  const t = body.trim();
  if (!t.startsWith('{')) return null;
  try { const o = JSON.parse(t); return o && typeof o === 'object' && !Array.isArray(o) ? o : null; } catch { return null; }
}

/** Which locations make sense for this request, with the reason when one doesn't. */
export function kindsFor(text) {
  const r = parseReq(text);
  const ct = (hget(r, 'content-type') || '').toLowerCase();
  const bodyless = /^(GET|HEAD|OPTIONS|DELETE)$/.test(r.method);
  const form = ct.includes('application/x-www-form-urlencoded') || (!ct && !r.body.trim() && !bodyless);
  const json = !!jsonObject(r.body);
  return {
    query: { ok: true },
    form: { ok: form, why: form ? '' : (ct.includes('json') ? 'The body is JSON' : ct.includes('multipart') ? 'Multipart bodies aren\'t supported' : bodyless ? `${r.method} request without a form body` : 'The body isn\'t URL-encoded') },
    json: { ok: json, why: json ? '' : 'The body isn\'t a JSON object' },
    header: { ok: true },
    cookie: { ok: true },
  };
}

function queryNames(url) {
  const q = url.indexOf('?');
  return q < 0 ? [] : url.slice(q + 1).split('&').map((p) => safeDecode(p.split('=')[0]));
}
function safeDecode(s) { try { return decodeURIComponent(s.replace(/\+/g, ' ')); } catch { return s; } }

/** Names the request already sends at a location (never guessed again). Lower-case for headers. */
export function existingNames(text, kind) {
  const r = parseReq(text);
  switch (kind) {
    case 'query': return new Set(queryNames(r.url));
    case 'form': return new Set(r.body.trim() ? r.body.trim().split('&').map((p) => safeDecode(p.split('=')[0])) : []);
    case 'json': return new Set(Object.keys(jsonObject(r.body) || {}));
    case 'header': return new Set(r.headers.map(([k]) => k.toLowerCase()));
    case 'cookie': return new Set((hget(r, 'cookie') || '').split(';').map((c) => c.split('=')[0].trim()).filter(Boolean));
    default: return new Set();
  }
}

const encQ = (s) => encodeURIComponent(String(s)).replace(/%20/g, '+');

/**
 * Adds the guesses ([{name, value}]) to the request at a location, plus an optional cache-buster
 * query parameter. Returns the text and the exact fragments added (stripped from echoes later).
 */
export function applyGuesses(text, kind, guesses, cb = null) {
  const r = parseReq(text);
  const frags = [];
  const addQuery = (pairs) => {
    if (!pairs.length) return;
    const s = pairs.map(([k, v]) => `${encQ(k)}=${encQ(v)}`).join('&');
    const joiner = r.url.includes('?') ? (/[?&]$/.test(r.url) ? '' : '&') : '?';
    r.url += joiner + s;
    frags.push(s);
  };
  if (cb) addQuery([[cb.name, cb.value]]);
  const pairs = guesses.map((g) => [g.name, g.value]);
  switch (kind) {
    case 'query': addQuery(pairs); break;
    case 'form': {
      if (!pairs.length) break;
      const s = pairs.map(([k, v]) => `${encQ(k)}=${encQ(v)}`).join('&');
      const b = r.body.replace(/\s+$/, '');
      r.body = b ? `${b}&${s}` : s;
      if (!hget(r, 'content-type')) r.headers.push(['Content-Type', 'application/x-www-form-urlencoded']);
      frags.push(s);
      break;
    }
    case 'json': {
      if (!pairs.length) break;
      const end = r.body.lastIndexOf('}');
      if (end < 0) break;
      const before = r.body.slice(0, end).replace(/\s+$/, '');
      const s = pairs.map(([k, v]) => `${JSON.stringify(String(k))}:${JSON.stringify(v)}`).join(',');
      r.body = `${before}${/\{$/.test(before) ? '' : ','}${s}${r.body.slice(end)}`;
      frags.push(s);
      break;
    }
    case 'header':
      for (const [k, v] of pairs) r.headers.push([k, String(v)]);
      break;
    case 'cookie': {
      if (!pairs.length) break;
      const s = pairs.map(([k, v]) => `${k}=${v}`).join('; ');
      const i = r.headers.findIndex(([k]) => k.toLowerCase() === 'cookie');
      if (i < 0) r.headers.push(['Cookie', s]);
      else r.headers[i] = [r.headers[i][0], r.headers[i][1].replace(/;?\s*$/, '') ? `${r.headers[i][1].replace(/;?\s*$/, '')}; ${s}` : s];
      frags.push(s);
      break;
    }
  }
  return { text: buildReq(r), frags };
}

// ---------------------------------------------------------------------------- response fingerprint

export function splitResp(raw) {
  const s = String(raw || '');
  let i = s.indexOf('\r\n\r\n');
  let gap = 4;
  const j = s.indexOf('\n\n');
  if (i < 0 || (j >= 0 && j < i)) { i = j; gap = 2; }
  const head = i < 0 ? s : s.slice(0, i);
  const body = i < 0 ? '' : s.slice(i + gap);
  const lines = head.split(/\r?\n/);
  const status = +((lines[0] || '').match(/^HTTP\/\S+\s+(\d{3})/) || [])[1] || 0;
  const headers = lines.slice(1).map((l) => { const k = l.indexOf(':'); return k < 0 ? null : [l.slice(0, k).trim(), l.slice(k + 1).trim()]; }).filter(Boolean);
  return { status, headers, body };
}

const reEsc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const count = (hay, needle) => { if (!needle) return 0; let n = 0, i = 0; while ((i = hay.indexOf(needle, i)) >= 0) { n++; i += needle.length; } return n; };

function jsonKeys(body) {
  const t = body.trim();
  if (!t || (t[0] !== '{' && t[0] !== '[') || t.length > 2_000_000) return null;
  let v;
  // removing an echoed fragment of our own input can leave a dangling comma behind
  try { v = JSON.parse(t); } catch { try { v = JSON.parse(t.replace(/,\s*([}\]])/g, '$1').replace(/([{[])\s*,/g, '$1')); } catch { return null; } }
  const out = new Set();
  const walk = (x, p, d) => {
    if (d > 5 || out.size > 400) return;
    if (Array.isArray(x)) { for (const e of x.slice(0, 20)) walk(e, p + '[]', d + 1); return; }
    if (x && typeof x === 'object') for (const k of Object.keys(x)) { const q = p ? `${p}.${k}` : k; out.add(q); walk(x[k], q, d + 1); }
  };
  walk(v, '', 0);
  return [...out].sort().join(',');
}

/**
 * Attributes of a response that a hidden input could change. `strip` lists exact strings (canaries,
 * added fragments, cache-buster values) removed first, so echoes of our own input don't count;
 * `names` are removed only beyond how often they appear in `namesRef` (strict endpoints that list
 * unknown names in their error).
 */
export function fingerprint(raw, strip = [], names = null, namesRef = '') {
  let s = String(raw || '');
  for (const x of strip) {
    if (!x) continue;
    for (const v of new Set([x, x.replace(/&/g, '&amp;'), x.replace(/&/g, '\\u0026'), safeDecode(x)])) if (v.length > 1) s = s.split(v).join('');
  }
  if (names && names.length) {
    for (const n of names) {
      if (!n) continue;
      const re = new RegExp(`(?<![\\w-])${reEsc(n)}(?![\\w-])`, 'g');
      const keep = (namesRef.match(re) || []).length;
      let seen = 0;
      s = s.replace(re, (m) => (++seen <= keep ? m : ''));
    }
  }
  const { status, headers, body } = splitResp(s);
  const lower = body.toLowerCase();
  const hnames = [...new Set(headers.map(([k]) => k.toLowerCase()).filter((k) => !VOLATILE_HDR.test(k)))].sort().join(',');
  const kw = KW.map((k) => `${k}:${Math.min(count(lower, k), 999)}`).join(';');
  const title = ((body.match(/<title[^>]*>([\s\S]{0,300}?)<\/title>/i) || [])[1] || '').trim().replace(/\s+/g, ' ');
  const hv = (n) => (headers.find(([k]) => k.toLowerCase() === n) || [])[1] || '';
  return {
    status,
    ctype: hv('content-type').split(';')[0].trim().toLowerCase(),
    location: hv('location'),
    hnames,
    len: body.length,
    words: (body.match(/[A-Za-z0-9_]+/g) || []).length,
    lines: count(body, '\n'),
    tags: count(body, '<'),
    title,
    kw,
    jkeys: jsonKeys(body),
  };
}

const NUMERIC = ['len', 'words', 'lines', 'tags'];
const EXACT = ['status', 'ctype', 'location', 'hnames', 'title', 'kw', 'jkeys'];
const ATTR_LABEL = { status: 'status', ctype: 'content type', location: 'redirect', hnames: 'response headers', len: 'length', words: 'words', lines: 'lines', tags: 'markup', title: 'title', kw: 'keywords', jkeys: 'JSON keys' };

function setDiff(a, b) {
  const A = new Set((a || '').split(/[,;]/).filter(Boolean));
  const B = new Set((b || '').split(/[,;]/).filter(Boolean));
  return { added: [...B].filter((x) => !A.has(x)), removed: [...A].filter((x) => !B.has(x)) };
}
const short = (s, n = 60) => (s.length > n ? s.slice(0, n - 1) + '…' : s);
const list = (xs, n = 4) => xs.slice(0, n).join(', ') + (xs.length > n ? ` +${xs.length - n}` : '');

/** How `fp` differs from the attributes that were stable across every baseline response. */
export function compare(base, fp) {
  const out = [];
  if (!base.length) return out;
  const b0 = base[0];
  for (const k of EXACT) {
    if (!base.every((b) => b[k] === b0[k]) || fp[k] === b0[k]) continue;
    let text;
    if (k === 'status') text = `status ${b0.status} → ${fp.status}`;
    else if (k === 'hnames') { const d = setDiff(b0.hnames, fp.hnames); text = [d.added.length ? `+${list(d.added)}` : '', d.removed.length ? `−${list(d.removed)}` : ''].filter(Boolean).join(' ') + ' header'; }
    else if (k === 'jkeys') { const d = setDiff(b0.jkeys, fp.jkeys); text = fp.jkeys == null ? 'no longer JSON' : b0.jkeys == null ? 'now JSON' : [d.added.length ? `+${list(d.added)}` : '', d.removed.length ? `−${list(d.removed)}` : ''].filter(Boolean).join(' ') + ' JSON key'; }
    else if (k === 'kw') {
      const a = Object.fromEntries(b0.kw.split(';').map((x) => x.split(':')));
      const c = Object.fromEntries(fp.kw.split(';').map((x) => x.split(':')));
      text = Object.keys(c).filter((x) => c[x] !== a[x]).map((x) => `"${x}" ${a[x]}→${c[x]}`).slice(0, 4).join(', ');
    } else if (k === 'title') text = `title "${short(b0.title, 40)}" → "${short(fp.title, 40)}"`;
    else if (k === 'location') text = `redirect ${b0.location ? short(b0.location) : '(none)'} → ${fp.location ? short(fp.location) : '(none)'}`;
    else text = `${ATTR_LABEL[k]} ${b0[k] || '(none)'} → ${fp[k] || '(none)'}`;
    out.push({ attr: k, text });
  }
  for (const k of NUMERIC) {
    let lo = Infinity, hi = -Infinity;
    for (const b of base) { lo = Math.min(lo, b[k]); hi = Math.max(hi, b[k]); }
    const spread = hi - lo;
    if (fp[k] >= lo - spread && fp[k] <= hi + spread) continue;
    const d = fp[k] - b0[k];
    out.push({ attr: k, text: `${ATTR_LABEL[k]} ${b0[k].toLocaleString('en-US')} → ${fp[k].toLocaleString('en-US')} (${d > 0 ? '+' : ''}${d})` });
  }
  // a length change alone that the word/line/markup counts also show adds nothing: keep the most telling
  return out;
}

// ---------------------------------------------------------------------------- names from the target

/** Names worth guessing that the target itself reveals: form fields, URL parameters, JSON keys, JS identifiers. */
export function learnNames(text, cap = 1500) {
  const s = String(text || '').slice(0, 3_000_000);
  const out = new Set();
  const add = (n) => { if (n && n.length <= 40 && /^[A-Za-z_$][\w$.\-[\]]*$/.test(n) && !/^\d+$/.test(n) && out.size < cap) out.add(n); };
  const each = (re, g = 1) => { for (const m of s.matchAll(re)) add(m[g]); };
  each(/<(?:input|select|textarea|button|param)\b[^>]*?\bname\s*=\s*["']?([^"'\s>]+)/gi);
  each(/[?&;]([A-Za-z_][\w.\-[\]]{0,39})=/g);
  each(/"([A-Za-z_][\w-]{0,39})"\s*:/g);
  each(/\b(?:var|let|const)\s+([A-Za-z_$][\w$]{1,39})/g);
  each(/[{,]\s*([A-Za-z_$][\w$]{1,39})\s*:/g);
  each(/\bdata-([a-z][\w-]{1,30})=/g);
  each(/\b(?:params|query|body|searchParams|formData)\s*(?:\.\s*(?:get|has|append|set)\s*\(\s*["']|\[\s*["'])([A-Za-z_][\w.\-]{0,39})["']/g);
  each(/\bid\s*=\s*["']([A-Za-z_][\w-]{1,39})["']/gi);
  return [...out];
}

// ---------------------------------------------------------------------------- the run

const LETTERS = 'abcdefghijklmnopqrstuvwxyz';
const ALNUM = 'abcdefghijklmnopqrstuvwxyz0123456789';
const rnd = (n, set = ALNUM) => Array.from({ length: n }, () => set[Math.floor(Math.random() * set.length)]).join('');

class Stop extends Error {}

/** Rough number of requests a run needs (no findings, no noise). */
export function estimate(counts, sizes, values = 'canary') {
  const passes = values === 'both' ? 2 : 1;
  let n = 3;
  for (const [k, c] of Object.entries(counts)) if (c) n += 2 + Math.ceil(c / Math.max(1, sizes[k] || 1)) * (k === 'header' ? 1 : passes);
  return n;
}

/**
 * Runs the discovery. `candidates` = { query: [names], form: [...], json: [...], header: [[name, template]], cookie: [...] };
 * only the kinds present are guessed. Events (emit): request, note, finding, progress.
 */
export async function mine({
  request, candidates, send,
  batch = {}, values = 'canary', concurrency = 3, delay = 0, cacheBuster = true,
  emit = () => {}, stopped = () => false, gate = null,
}) {
  const sizes = { query: 64, form: 64, json: 64, header: 24, cookie: 32, ...batch };
  const tag = rnd(3, LETTERS);
  let seq = 0;
  const canary = () => `${tag}${(seq++).toString(36).padStart(4, '0')}${rnd(3, LETTERS)}z`;
  const cbName = cacheBuster ? `${rnd(2, LETTERS)}${rnd(5)}` : null;
  const findings = [];
  const found = new Set();
  const stats = { sent: 0, errors: 0, batches: 0, done: 0, noise: 0 };
  let errRun = 0;
  let logN = 0;

  const fire = async (kind, guesses, purpose) => {
    if (stopped()) throw new Stop();
    if (delay) await new Promise((r) => setTimeout(r, delay));
    if (gate) await gate(); // paused from the Jobs list
    if (stopped()) throw new Stop();
    const cb = cbName ? { name: cbName, value: rnd(8) } : null;
    const { text, frags } = applyGuesses(request, kind || 'query', kind ? guesses : [], cb);
    let res = null;
    for (let attempt = 0; attempt < 2 && !res; attempt++) {
      try { res = await send(text); } catch (e) {
        if (attempt) { stats.errors++; errRun++; emit({ type: 'request', n: ++logN, kind, purpose, count: guesses.length, text, error: String(e && e.message || e) }); }
      }
    }
    if (!res) {
      if (errRun >= 6) throw new Error('The target stopped answering (6 failed requests in a row)');
      return null;
    }
    errRun = 0;
    stats.sent++;
    const entry = { raw: res.raw, status: res.status, ms: res.ms, text, strip: [...frags, ...(cb ? [cb.value] : []), ...guesses.map((g) => g.canary).filter(Boolean)], names: guesses.map((g) => g.name) };
    emit({ type: 'request', n: ++logN, kind, purpose, count: guesses.length, text, status: res.status, ms: res.ms, raw: res.raw });
    return entry;
  };

  // ---- baselines
  const base = [];
  const kb = {}; // kind → { entries, strict, echo }
  const fpOf = (e, k) => {
    const strict = k && kb[k] && kb[k].strict;
    // names are only removed beyond how often an unknown-name response already contains them
    const ref = !strict ? '' : e === kb[k].entries[0] ? base[0].raw : kb[k].entries[0].raw;
    return fingerprint(e.raw, e.strip, strict ? e.names : null, ref);
  };
  const baseFps = (k) => (kb[k] ? kb[k].entries : base).map((e) => e.fp);
  const analyze = (k, e, gs) => {
    const fp = fpOf(e, k);
    const reasons = compare(baseFps(k), fp);
    const echo = kb[k] ? kb[k].echo : 0;
    const reflected = gs.filter((g) => g.canary && count(e.raw, g.canary) > echo);
    return { fp, reasons, reflected };
  };
  const learnNoise = (k, e) => {
    const set = kb[k] && kb[k].strict ? kb[k].entries : base;
    if (set.length >= 12) return;
    e.fp = fpOf(e, k);
    set.push(e);
    stats.noise++;
  };

  const progress = () => emit({ type: 'progress', ...stats, found: findings.length });

  const valueFor = (k, g, mode) => {
    if (k === 'header') {
      const c = /\{c\}/.test(g.tpl || '{c}') ? canary() : null;
      return { name: g.name, tpl: g.tpl, value: (g.tpl || '{c}').replace(/\{c\}/g, c || ''), canary: c };
    }
    if (mode === '1') return { name: g.name, value: k === 'json' ? 1 : '1', canary: null };
    const c = canary();
    return { name: g.name, value: c, canary: c };
  };
  const fresh = (k, gs, mode) => gs.map((g) => valueFor(k, g, mode));
  const junkName = (k) => (k === 'header' ? `X-${rnd(1, LETTERS).toUpperCase()}${rnd(7, LETTERS)}` : `${rnd(1, LETTERS)}${rnd(7, LETTERS)}`);
  const junk = (k, n, mode) => fresh(k, Array.from({ length: n }, () => ({ name: junkName(k), tpl: '{c}' })), mode);

  try {
    emit({ type: 'note', level: 'info', text: 'Measuring the baseline…' });
    for (let i = 0; i < 3; i++) {
      const e = await fire(null, [], 'baseline');
      if (e) { e.fp = fingerprint(e.raw, e.strip); base.push(e); }
    }
    if (!base.length) throw new Error('The target didn\'t answer the baseline request');
    const unstable = [...NUMERIC, ...EXACT].filter((k) => !base.every((b) => b.fp[k] === base[0].fp[k]));
    if (unstable.length) emit({ type: 'note', level: 'info', text: `The baseline varies by itself (${unstable.map((k) => ATTR_LABEL[k]).join(', ')}): those are ignored, others still count` });
    if (unstable.includes('status')) emit({ type: 'note', level: 'warn', text: 'Even the status code changes between identical requests: results will be unreliable' });

    // ---- calibration
    const kinds = Object.keys(candidates).filter((k) => KINDS[k] && candidates[k] && candidates[k].length);
    for (const k of kinds) {
      const mode = values === '1' && k !== 'header' ? '1' : 'canary';
      const one = junk(k, 1, mode);
      const e1 = await fire(k, one, 'calibrate');
      if (!e1) continue;
      kb[k] = { entries: base, strict: false, echo: 0 };
      kb[k].echo = one[0].canary ? count(e1.raw, one[0].canary) : 0;
      if (compare(base.map((b) => b.fp), fpOf(e1, k)).length) {
        // any unknown name changes the response: compare against unknown-name responses instead
        kb[k] = { entries: [e1], strict: true, echo: kb[k].echo };
        e1.fp = fpOf(e1, k);
        for (let i = 0; i < 2; i++) {
          const e = await fire(k, junk(k, 1, mode), 'calibrate');
          if (e) { e.fp = fpOf(e, k); kb[k].entries.push(e); }
        }
        emit({ type: 'note', level: 'warn', text: `${KINDS[k].label}: the endpoint reacts to any unknown name, so guesses are compared with an unknown-name response` });
      }
      let n = Math.max(1, Math.min(sizes[k], candidates[k].length));
      while (n > 1) {
        const e = await fire(k, junk(k, n, mode), 'calibrate');
        if (e && !compare(baseFps(k), fpOf(e, k)).length) break;
        n = Math.max(1, Math.floor(n / 2));
      }
      if (n < Math.min(sizes[k], candidates[k].length)) emit({ type: 'note', level: 'info', text: `${KINDS[k].label}: batches of ${sizes[k]} change the response by themselves, using ${n}` });
      sizes[k] = n;
    }

    // ---- guessing
    const queue = [];
    for (const k of kinds) {
      if (!kb[k]) continue;
      const items = k === 'header' ? candidates[k].map(([name, tpl]) => ({ name, tpl })) : candidates[k].map((name) => ({ name }));
      const passes = k === 'header' ? ['canary'] : values === 'both' ? ['canary', '1'] : [values === '1' ? '1' : 'canary'];
      for (const mode of passes) for (let i = 0; i < items.length; i += sizes[k]) queue.push({ k, items: items.slice(i, i + sizes[k]), mode });
    }
    stats.batches = queue.length;
    emit({ type: 'note', level: 'info', text: `Guessing ${kinds.map((k) => `${candidates[k].length} ${KINDS[k].label.toLowerCase()}`).join(', ')} in ${queue.length} batches…` });
    progress();

    const key = (k, name) => `${k}|${k === 'header' ? name.toLowerCase() : name}`;

    const confirm = async (k, g, mode, why) => {
      if (found.has(key(k, g.name))) return;
      const tries = [];
      for (let i = 0; i < 2; i++) {
        const gs = fresh(k, [g], mode);
        const e = await fire(k, gs, 'confirm');
        if (!e) return;
        tries.push({ e, gs, a: analyze(k, e, gs) });
      }
      const reflected = tries.every((t) => t.a.reflected.length);
      let attrs = tries[0].a.reasons.map((r) => r.attr).filter((a) => tries[1].a.reasons.some((r) => r.attr === a));
      if (!reflected && !attrs.length) { if (why === 'diff') stats.noise++; return; }
      if (attrs.length) {
        // the plain baseline again: an attribute that drifts by itself isn't evidence
        const ctl = kb[k].strict ? await fire(k, junk(k, 1, mode), 'control') : await fire(null, [], 'control');
        if (ctl) {
          const drift = compare(baseFps(k), fpOf(ctl, k)).map((r) => r.attr);
          if (drift.length) { learnNoise(k, ctl); attrs = attrs.filter((a) => !drift.includes(a)); }
        }
      }
      if (!reflected && !attrs.length) return;
      if (found.has(key(k, g.name))) return;
      found.add(key(k, g.name));
      const t = tries[1];
      const reasons = t.a.reasons.filter((r) => attrs.includes(r.attr)).map((r) => r.text);
      const hits = reflected ? count(t.e.raw, t.gs[0].canary) - kb[k].echo : 0;
      if (reflected) reasons.unshift(`value reflected${hits > 1 ? ` ${hits}×` : ''}`);
      const f = {
        kind: k, location: KINDS[k].location, name: g.name, value: t.gs[0].value, mode,
        // the request to keep: the guess alone, without the cache buster
        reflected, reasons, attrs, request: applyGuesses(request, k, t.gs).text, response: t.e.raw, status: t.e.status,
        baseline: kb[k].entries[0].raw, baseStatus: kb[k].entries[0].status, at: Date.now(),
      };
      findings.push(f);
      emit({ type: 'finding', finding: f });
      progress();
    };

    const narrow = async (k, gs, mode) => {
      gs = gs.filter((g) => !found.has(key(k, g.name)));
      if (!gs.length) return;
      if (gs.length === 1) return confirm(k, gs[0], mode, 'diff');
      const mid = Math.ceil(gs.length / 2);
      let any = false;
      for (const half of [gs.slice(0, mid), gs.slice(mid)]) {
        const fr = fresh(k, half, mode);
        const e = await fire(k, fr, 'split');
        if (!e) continue;
        const a = analyze(k, e, fr);
        for (const g of a.reflected) await confirm(k, g, mode, 'reflect');
        if (a.reasons.length) { any = true; await narrow(k, half.filter((g) => !a.reflected.some((x) => x.name === g.name)), mode); }
      }
      if (!any) {
        // the change didn't reproduce in either half: noise, or only a combination does it
        const ctl = kb[k].strict ? await fire(k, junk(k, 1, mode), 'control') : await fire(null, [], 'control');
        if (ctl && compare(baseFps(k), fpOf(ctl, k)).length) learnNoise(k, ctl);
        else stats.noise++;
      }
    };

    const runBatch = async ({ k, items, mode }) => {
      let gs = fresh(k, items.filter((g) => !found.has(key(k, g.name))), mode);
      if (!gs.length) return;
      const e = await fire(k, gs, 'batch');
      if (!e) return;
      const a = analyze(k, e, gs);
      for (const g of a.reflected) await confirm(k, g, mode, 'reflect');
      if (!a.reasons.length) return;
      gs = gs.filter((g) => !found.has(key(k, g.name)) && !a.reflected.some((x) => x.name === g.name));
      if (!gs.length) return;
      if (a.reflected.length) {
        // was it only the reflected one(s)? re-test the rest on its own
        const fr = fresh(k, gs, mode);
        const e2 = await fire(k, fr, 'batch');
        if (!e2 || !analyze(k, e2, fr).reasons.length) return;
      }
      await narrow(k, gs, mode);
    };

    let next = 0;
    const worker = async () => {
      while (next < queue.length) {
        const b = queue[next++];
        await runBatch(b);
        stats.done++;
        progress();
      }
    };
    await Promise.all(Array.from({ length: Math.max(1, Math.min(concurrency, queue.length || 1)) }, worker));
    emit({ type: 'note', level: 'ok', text: `Done: ${stats.sent} requests, ${findings.length} finding${findings.length === 1 ? '' : 's'}` });
    return { findings, stats, stopped: false };
  } catch (e) {
    if (e instanceof Stop) {
      emit({ type: 'note', level: 'info', text: `Stopped after ${stats.sent} requests` });
      return { findings, stats, stopped: true };
    }
    emit({ type: 'note', level: 'error', text: String(e && e.message || e) });
    return { findings, stats, stopped: true, error: String(e && e.message || e) };
  }
}

/** Candidate lists per location from the built-in names, names learnt from the target and extra lists. */
export function buildCandidates(text, kinds, { names = [], headers = [], extraHeaders = [] } = {}) {
  const out = {};
  for (const k of kinds) {
    const have = existingNames(text, k);
    if (k === 'header') {
      const seen = new Set();
      out.header = [...headers, ...extraHeaders.map((n) => [n, '{c}'])]
        .filter(([n]) => TOKEN.test(n) && !have.has(n.toLowerCase()) && !/^(host|content-length|transfer-encoding|connection|cookie|content-type)$/i.test(n))
        .filter(([n]) => !seen.has(n.toLowerCase()) && seen.add(n.toLowerCase()));
    } else {
      const ok = k === 'cookie' ? (n) => TOKEN.test(n) : (n) => n.length > 0 && n.length <= 60 && !/[\s]/.test(n);
      // APIs name things in camelCase (isAdmin), forms and PHP in snake_case (is_admin): guess both
      const all = new Set(names);
      if (k !== 'cookie') for (const n of names) if (/^[a-z][a-z0-9]*(_[a-z0-9]+)+$/.test(n)) all.add(n.replace(/_([a-z0-9])/g, (_, c) => c.toUpperCase()));
      out[k] = [...all].filter((n) => ok(n) && !have.has(n));
    }
  }
  return out;
}
