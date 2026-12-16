// History filter language:  status:5xx host:api method:POST param:id after:10:00 -static
//
// Terms are ANDed; a leading - (or !) negates one; commas inside a value mean OR
// (status:4xx,5xx  method:PUT,PATCH). Text without a key searches method, URL, status, MIME and
// comment like the plain filter did. Quotes keep spaces: comment:"retest later". Slashes make a
// regular expression: path:/admin|internal/. req: / resp: / body: search the stored bodies (async).
//
// No imports: the History page passes in what the terms need (scope, pins, host label, clock), so
// the language can be tested on its own.

const MULT = { k: 1024, kb: 1024, m: 1024 * 1024, mb: 1024 * 1024, b: 1 };
const DUR = { ms: 1, s: 1000, m: 60_000, min: 60_000, h: 3_600_000, d: 86_400_000 };
const STATIC_EXT = new Set(['png', 'jpg', 'jpeg', 'gif', 'svg', 'ico', 'webp', 'avif', 'bmp', 'css', 'woff', 'woff2', 'ttf', 'otf', 'eot', 'mp4', 'webm', 'mp3', 'map']);
const FLAGS = {
  pinned: (r, c) => c.isPinned(r.id),
  static: (r) => STATIC_EXT.has((r.ext || '').toLowerCase()),
  highlighted: (r) => !!r.highlight,
  commented: (r) => !!r.comment,
  comment: (r) => !!r.comment,
  noted: (r) => !!r.ai_note,
  note: (r) => !!r.ai_note,
  edited: (r) => !!r.edited,
  inscope: (r, c) => c.inScope(r.host),
  scope: (r, c) => c.inScope(r.host),
  error: (r) => r.state === 'error',
  held: (r) => r.state === 'intercepted',
  pending: (r) => r.state === 'pending',
  dropped: (r) => r.state === 'dropped',
  https: (r) => !!r.tls,
  http: (r) => !r.tls,
  query: (r) => !!r.query,
  body: (r) => !!r.req_type,
  params: (r) => !!r.query || !!(r.body_params && r.body_params.length),
  upload: (r) => r.req_type === 'multipart',
  file: (r) => r.req_type === 'multipart',
};

/** Keys, with a one-line description and examples (the cheat sheet and autocomplete use these). */
export const KEYS = [
  ['status', 'status code, class, range or comparison; err = no response', 'status:5xx  status:404  status:4xx,5xx  status:>=400  status:err'],
  ['method', 'HTTP method', 'method:POST  method:PUT,PATCH,DELETE'],
  ['host', 'host contains (or * glob)', 'host:api  host:*.example.com'],
  ['path', 'path contains (or * glob, or /regex/)', 'path:/admin  path:/login|signin/'],
  ['url', 'whole URL contains', 'url:redirect='],
  ['query', 'query string contains', 'query:token'],
  ['param', 'has a parameter with this name (query or body; * glob)', 'param:id  param:*_id  param:redirect,next,url'],
  ['type', 'request body type: json form multipart xml text none', 'type:json  type:multipart'],
  ['mime', 'response type contains', 'mime:json  mime:html'],
  ['ext', 'file extension of the path', 'ext:js  ext:php,asp,aspx'],
  ['len', 'response length (k / m suffix)', 'len:>10k  len:<500  len:1000-2000'],
  ['time', 'response time (ms / s suffix)', 'time:>1s  time:>500'],
  ['after', 'sent after: 10:00 (latest), 2026-12-14, 14:30 yesterday, -30m, today', 'after:10:00  after:-2h  after:today'],
  ['before', 'sent before (same forms as after)', 'before:12:00  before:2026-12-14'],
  ['id', 'history id, range or comparison', 'id:>1200  id:100-200'],
  ['comment', 'comment contains', 'comment:retest'],
  ['note', 'AI live note contains', 'note:idor'],
  ['color', 'highlight colour', 'color:red  color:red,orange'],
  ['is', 'pinned static highlighted commented noted edited inscope error held pending https http', 'is:pinned  is:inscope  -is:static'],
  ['has', 'query body params upload comment note', 'has:params  has:upload'],
  ['req', 'request (headers + body) contains — searches stored bodies', 'req:"X-Api-Key"  req:/eyJ[\\w-]+\\./'],
  ['resp', 'response (headers + decoded body) contains', 'resp:password  resp:/api[_-]?key/'],
  ['body', 'request or response contains', 'body:internal'],
];
const KEYSET = new Set(KEYS.map((k) => k[0]));
const ALIASES = { size: 'len', length: 'len', dur: 'time', ms: 'time', duration: 'time', hl: 'color', highlight: 'color', m: 'method', s: 'status', h: 'host', p: 'path', since: 'after', until: 'before', response: 'resp', request: 'req', ct: 'type' };
export const FLAG_NAMES = Object.keys(FLAGS);

/** Splits a query into tokens: { neg, key, value, quoted, text, start, end }. */
export function tokenize(q) {
  const out = [];
  // a value is a regex only as /…/ followed by a space or the end: path:/admin and /api/users stay text
  const re = /(-|!)?(?:([a-zA-Z_]+):)?("([^"]*)"?|\/(?:\\.|[^/\s])+\/(?=\s|$)|[^\s]*)/g;
  let m;
  while ((m = re.exec(q))) {
    if (m.index === re.lastIndex) { re.lastIndex++; }
    const text = m[0];
    if (!text || !text.trim()) continue;
    if (/^\s/.test(text)) continue;
    out.push({ neg: !!m[1], key: m[2] ? m[2].toLowerCase() : null, value: m[4] !== undefined ? m[4] : m[3], quoted: m[4] !== undefined, text, start: m.index, end: m.index + text.length });
  }
  return out;
}

const glob = (pat) => new RegExp('^' + pat.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*') + '$', 'i');
function textMatcher(v, { anchored = false } = {}) {
  if (v.length > 2 && v.startsWith('/') && v.endsWith('/')) {
    const re = new RegExp(v.slice(1, -1), 'i'); // throws on a bad pattern → reported as an error
    return (s) => re.test(s);
  }
  if (v.includes('*')) {
    const re = anchored ? glob(v) : new RegExp(v.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*'), 'i');
    return (s) => re.test(s);
  }
  const low = v.toLowerCase();
  return anchored ? (s) => s.toLowerCase() === low : (s) => s.toLowerCase().includes(low);
}

/** a, a-b, >a, >=a, <a, <=a, =a  with a unit table → number predicate */
function numMatcher(v, units, def = 1) {
  const num = (s) => {
    const m = /^(\d+(?:\.\d+)?)\s*([a-z]*)$/i.exec(s.trim());
    if (!m) throw new Error(`not a number: ${s}`);
    const u = m[2].toLowerCase();
    if (u && !(u in units)) throw new Error(`unknown unit “${m[2]}”`);
    return parseFloat(m[1]) * (u ? units[u] : def);
  };
  let m;
  if ((m = /^(>=|<=|>|<|=)(.+)$/.exec(v))) {
    const n = num(m[2]);
    return { '>': (x) => x > n, '>=': (x) => x >= n, '<': (x) => x < n, '<=': (x) => x <= n, '=': (x) => x === n }[m[1]];
  }
  if ((m = /^([^-]+)-([^-]+)$/.exec(v))) {
    const a = num(m[1]);
    const b = num(m[2]);
    return (x) => x >= a && x <= b;
  }
  const n = num(v);
  return (x) => x === n;
}

/** after: / before: values → a time in ms. `now` is a Date.now() value. */
export function parseWhen(v, now = Date.now()) {
  const s = v.trim().toLowerCase();
  const day = (d) => { const x = new Date(d); x.setHours(0, 0, 0, 0); return x; };
  if (s === 'today') return day(now).getTime();
  if (s === 'yesterday') return day(now).getTime() - 86_400_000;
  let m;
  if ((m = /^-?(\d+(?:\.\d+)?)(ms|s|m|min|h|d)$/.exec(s))) return now - parseFloat(m[1]) * DUR[m[2]];
  if ((m = /^(\d{1,2}):(\d{2})(?::(\d{2}))?(?:@?(yesterday|today))?$/.exec(s))) {
    const x = new Date(now);
    x.setHours(+m[1], +m[2], +(m[3] || 0), 0);
    if (m[4] === 'yesterday') x.setDate(x.getDate() - 1);
    else if (!m[4] && x.getTime() > now) x.setDate(x.getDate() - 1); // the latest 10:00 that has happened
    if (+m[1] > 23 || +m[2] > 59) throw new Error(`not a time: ${v}`);
    return x.getTime();
  }
  if ((m = /^(\d{4})-(\d{2})-(\d{2})(?:[t ](\d{1,2}):(\d{2}))?$/.exec(s))) {
    return new Date(+m[1], +m[2] - 1, +m[3], +(m[4] || 0), +(m[5] || 0)).getTime();
  }
  throw new Error(`not a time: “${v}” (try 10:00, -30m, today, 2026-12-14)`);
}

function statusMatcher(v) {
  const s = v.toLowerCase();
  if (s === 'err' || s === 'error' || s === 'none') return (r) => r.state === 'error' || (r.status == null && r.state !== 'pending' && r.state !== 'intercepted');
  if (/^[1-5]xx$/.test(s)) { const d = +s[0]; return (r) => r.status != null && Math.floor(r.status / 100) === d; }
  if (/^[1-5]x$/.test(s)) { const d = +s[0]; return (r) => r.status != null && Math.floor(r.status / 100) === d; }
  const f = numMatcher(s, {}, 1);
  return (r) => r.status != null && f(r.status);
}

function paramNames(r) {
  const out = [];
  if (r.query) for (const p of r.query.split('&')) { const n = p.split('=')[0]; if (n) { try { out.push(decodeURIComponent(n.replace(/\+/g, ' '))); } catch { out.push(n); } } }
  if (r.body_params) out.push(...r.body_params);
  return out;
}

/** One key:value term → (row, ctx) => bool. Throws with a readable message when the value is bad. */
function termTest(key, value) {
  const alts = (fn) => {
    const parts = value.startsWith('/') && value.endsWith('/') ? [value] : value.split(',').map((x) => x.trim()).filter(Boolean);
    if (!parts.length) throw new Error(`${key}: needs a value`);
    const tests = parts.map(fn);
    return (r, c) => tests.some((t) => t(r, c));
  };
  switch (key) {
    case 'status': return alts(statusMatcher);
    case 'method': return alts((v) => (r) => r.method.toUpperCase() === v.toUpperCase());
    case 'host': return alts((v) => { const t = textMatcher(v, { anchored: v.includes('*') }); return (r, c) => t(r.host) || t(c.hostLabel(r)); });
    case 'path': return alts((v) => { const t = textMatcher(v); return (r) => t(r.path); });
    case 'url': return alts((v) => { const t = textMatcher(v); return (r, c) => t(`${r.tls ? 'https' : 'http'}://${c.hostLabel(r)}${r.path}${r.query ? '?' + r.query : ''}`); });
    case 'query': return alts((v) => { const t = textMatcher(v); return (r) => t(r.query || ''); });
    case 'param': return alts((v) => { const t = textMatcher(v, { anchored: true }); return (r) => paramNames(r).some(t); });
    case 'type': return alts((v) => { const w = v.toLowerCase(); return (r) => (w === 'none' ? !r.req_type : (r.req_type || '') === w); });
    case 'mime': return alts((v) => { const t = textMatcher(v); return (r) => t(r.mime || ''); });
    case 'ext': return alts((v) => { const w = v.toLowerCase().replace(/^\./, ''); return (r) => (r.ext || '').toLowerCase() === w; });
    case 'len': { const f = numMatcher(value, MULT); return (r) => r.length != null && f(r.length); }
    case 'time': { const f = numMatcher(value, DUR); return (r) => r.duration_ms != null && f(r.duration_ms); }
    case 'id': { const f = numMatcher(value, {}); return (r) => f(r.id); }
    case 'after': { return (r, c) => r.time_ms >= parseWhen(value, c.now); }
    case 'before': { return (r, c) => r.time_ms < parseWhen(value, c.now); }
    case 'comment': return alts((v) => { const t = textMatcher(v); return (r) => t(r.comment || ''); });
    case 'note': return alts((v) => { const t = textMatcher(v); return (r) => t(r.ai_note || ''); });
    case 'color': return alts((v) => { const w = v.toLowerCase(); return (r) => (r.highlight || '') === w; });
    case 'is':
    case 'has': return alts((v) => {
      const f = FLAGS[v.toLowerCase()];
      if (!f) throw new Error(`${key}:${v} — try ${key === 'has' ? 'query, body, params, upload, comment, note' : 'pinned, static, inscope, highlighted, commented, edited, error'}`);
      return f;
    });
    default: throw new Error(`unknown filter “${key}:” — ${[...KEYSET].join(', ')}`);
  }
}

/**
 * Compiles a query. Returns { test(row, ctx), body: [{ part, needle, regex, neg }], errors: [msg],
 * empty }. Bad terms are reported and skipped (the rest still filters).
 */
export function compile(q) {
  const tests = [];
  const body = [];
  const errors = [];
  for (const t of tokenize(q || '')) {
    const key = t.key ? ALIASES[t.key] || t.key : null;
    try {
      if (!key) {
        const v = t.value;
        if (!v) continue;
        // `static` on its own means static files (so -static hides them); quote it to search for the word
        if (!t.quoted && v.toLowerCase() === 'static') { const f = FLAGS.static; tests.push(t.neg ? (r, c) => !f(r, c) : f); continue; }
        const low = v.toLowerCase();
        const f = (r, c) => `${r.method} ${r.tls ? 'https' : 'http'}://${c.hostLabel(r)}${r.path}?${r.query} ${r.status ?? ''} ${r.mime} ${r.comment}`.toLowerCase().includes(low);
        tests.push(t.neg ? (r, c) => !f(r, c) : f);
        continue;
      }
      if (key === 'req' || key === 'resp' || key === 'body') {
        if (!t.value) throw new Error(`${key}: needs text to look for`);
        const rx = t.value.length > 2 && t.value.startsWith('/') && t.value.endsWith('/');
        if (rx) new RegExp(t.value.slice(1, -1)); // validate here: the backend gets the same pattern
        body.push({ part: key === 'body' ? 'any' : key, needle: rx ? t.value.slice(1, -1) : t.value, regex: rx, neg: t.neg, label: t.text });
        continue;
      }
      if (t.value === '' || t.value == null) throw new Error(`${key}: needs a value`);
      const f = termTest(key, t.value);
      if (key === 'after' || key === 'before') parseWhen(t.value); // report a bad time now, not per row
      tests.push(t.neg ? (r, c) => !f(r, c) : f);
    } catch (e) {
      errors.push(`${t.text}: ${e.message.replace(/^Invalid regular expression: /, 'bad regex ')}`);
    }
  }
  return {
    test: (r, c) => tests.every((f) => f(r, c)),
    body,
    errors,
    empty: !tests.length && !body.length,
  };
}

/** The token around the caret, for autocomplete: { token, start, end, key, value, neg }. */
export function tokenAt(q, caret) {
  let start = caret;
  let quotes = 0;
  for (let i = 0; i < caret; i++) if (q[i] === '"') quotes++;
  while (start > 0 && (quotes % 2 === 1 || !/\s/.test(q[start - 1]))) {
    if (q[start - 1] === '"') quotes--;
    start--;
  }
  let end = caret;
  while (end < q.length && !/\s/.test(q[end])) end++;
  const token = q.slice(start, end);
  const m = /^([-!]?)(?:([a-zA-Z_]+):)?(.*)$/.exec(token.slice(0, caret - start));
  return { token, start, end, neg: m[1], key: m[2] ? m[2].toLowerCase() : null, value: m[3] };
}

/** Autocomplete suggestions for the token at the caret. `facts` = values seen in the history. */
export function suggest(q, caret, facts) {
  const t = tokenAt(q, caret);
  const out = [];
  const add = (insert, label, hint = '', keepOpen = false) => out.push({ insert: t.neg + insert, label, hint, keepOpen, start: t.start, end: t.end });
  if (!t.key) {
    const w = t.value.toLowerCase();
    if (!w && !t.neg) return [];
    for (const [k, desc] of KEYS) if (k.startsWith(w)) add(k + ':', k + ':', desc, true);
    if ('static'.startsWith(w) && w) add('static ', t.neg ? '-static' : 'static', 'static files (images, CSS, fonts…)');
    return out.slice(0, 12);
  }
  const key = ALIASES[t.key] || t.key;
  // complete the last comma-separated alternative
  const parts = t.value.split(',');
  const cur = parts.pop().replace(/^"/, '').toLowerCase();
  const prefix = `${t.key}:${parts.length ? parts.join(',') + ',' : ''}`;
  const vals = {
    status: ['2xx', '3xx', '4xx', '5xx', 'err', '>=400', ...(facts.statuses || [])],
    method: facts.methods || ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'],
    host: facts.hosts || [],
    param: facts.params || [],
    type: ['json', 'form', 'multipart', 'xml', 'text', 'none'],
    mime: facts.mimes || [],
    ext: facts.exts || [],
    is: ['pinned', 'static', 'inscope', 'highlighted', 'commented', 'noted', 'edited', 'error', 'held', 'https', 'http'],
    has: ['params', 'query', 'body', 'upload', 'comment', 'note'],
    color: facts.colors || ['red', 'orange', 'yellow', 'green', 'cyan', 'blue', 'pink', 'magenta', 'gray'],
    after: ['10:00', '-30m', '-1h', '-2h', 'today', 'yesterday'],
    before: ['12:00', '-1h', 'today'],
    len: ['>10k', '>100k', '<1k', '0'],
    time: ['>500', '>1s', '>5s'],
  }[key];
  if (!vals) return [];
  const seen = new Set();
  for (const v of vals) {
    const s = String(v);
    if (seen.has(s.toLowerCase()) || !s.toLowerCase().includes(cur) || s.toLowerCase() === cur) continue;
    seen.add(s.toLowerCase());
    const needsQuotes = /\s/.test(s);
    add(`${prefix}${needsQuotes ? `"${s}"` : s} `, s, '');
    if (out.length >= 12) break;
  }
  return out;
}
