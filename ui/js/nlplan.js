// Natural-language plans for the Ctrl+K palette — the pure part (no DOM, no backend; node-testable).
//
// The model only ever proposes a plan in a fixed vocabulary (see src-tauri/src/nlplan.rs). Everything
// concrete is resolved HERE against the real history: which request "/api/orders/{id}" means, where the
// § positions go, which rows a filter matches. The card shows those resolved values before anything runs.

const STATIC_EXT = new Set(['png', 'jpg', 'jpeg', 'gif', 'svg', 'ico', 'webp', 'avif', 'bmp', 'css', 'woff', 'woff2', 'ttf', 'otf', 'eot', 'mp4', 'webm', 'mp3', 'map']);

export function hostOf(r) {
  const def = r.tls ? 443 : 80;
  const host = r.host.includes(':') ? `[${r.host}]` : r.host;
  return r.port === def || r.port == null ? host : `${host}:${r.port}`;
}

// ------------------------------------------------------------------------------- endpoint index

/** A path segment that varies between requests → a placeholder (no values reach the model). */
export function templateSeg(s) {
  if (/^\d+$/.test(s)) return '{n}';
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(s)) return '{uuid}';
  if (/^[0-9a-f]{12,}$/i.test(s) && /\d/.test(s)) return '{hex}';
  if (s.length >= 20 && /^[A-Za-z0-9_\-.~%=]+$/.test(s) && /\d/.test(s) && /[A-Za-z]/.test(s)) return '{token}';
  if (/^[^@/]+@[^@/]+\.[a-z]{2,}$/i.test(s) || /%40/i.test(s)) return '{email}';
  return s;
}

export function templatePath(path) {
  return (path || '/').split('/').map(templateSeg).join('/');
}

const queryNames = (q) => (q ? q.split('&').map((kv) => decodeURIComponentSafe(kv.split('=')[0])).filter(Boolean) : []);

function decodeURIComponentSafe(s) {
  try { return decodeURIComponent(s.replace(/\+/g, ' ')); } catch { return s; }
}

/** "GET shop.test /api/orders/{n}  ×12  200,403  #3–#88  params: page,sort" — newest-active first. */
export function endpointIndex(rows, max = 200) {
  const by = new Map();
  for (const r of rows) {
    if (STATIC_EXT.has(r.ext)) continue;
    const key = `${r.method} ${hostOf(r)} ${templatePath(r.path)}`;
    let e = by.get(key);
    if (!e) by.set(key, (e = { key, n: 0, status: new Map(), first: r.id, last: r.id, params: new Set() }));
    e.n++;
    if (r.status != null) e.status.set(r.status, (e.status.get(r.status) || 0) + 1);
    e.first = Math.min(e.first, r.id);
    e.last = Math.max(e.last, r.id);
    for (const p of queryNames(r.query)) if (e.params.size < 12) e.params.add(p);
  }
  return [...by.values()]
    .sort((a, b) => b.last - a.last)
    .slice(0, max)
    .map((e) => {
      const st = [...e.status.entries()].sort((a, b) => b[1] - a[1]).slice(0, 4).map(([s]) => s).join(',') || '-';
      const ids = e.first === e.last ? `#${e.first}` : `#${e.first}–#${e.last}`;
      return `${e.key}  ×${e.n}  ${st}  ${ids}${e.params.size ? '  params: ' + [...e.params].join(',') : ''}`;
    });
}

// ------------------------------------------------------------------------------- matching

const isPlaceholder = (seg) => /^\{[^{}/]*\}$/.test(seg) || /^:[A-Za-z_]\w*$/.test(seg);

/** Does a row path match "/api/orders/{id}" (one segment per placeholder) or contain a plain fragment? */
export function pathMatches(rowPath, pattern, exact = false) {
  if (!pattern) return true;
  const p = pattern.split('?')[0];
  const segs = p.split('/');
  if (segs.some(isPlaceholder)) {
    const rs = (rowPath || '/').split('/');
    if (rs.length !== segs.length) return false;
    return segs.every((s, i) => isPlaceholder(s) ? rs[i] !== '' : s.toLowerCase() === rs[i].toLowerCase());
  }
  const a = (rowPath || '/').toLowerCase();
  const b = p.toLowerCase();
  return exact ? a === b || a === b.replace(/\/$/, '') : a.includes(b);
}

/** The id of the first/last request matching an anchor ("after POST /login"), or null. */
export function resolveAnchor(rows, a) {
  if (!a) return null;
  const hit = (exact) => rows.filter((r) => (!a.method || r.method === a.method) && pathMatches(r.path, a.path, exact));
  let list = hit(true);
  if (!list.length) list = hit(false);
  if (!list.length) return null;
  const ids = list.map((r) => r.id);
  return a.which === 'last' ? Math.max(...ids) : Math.min(...ids);
}

const emptyFilter = (f) => !f || (!f.methods?.length && !f.status?.length && !f.status_class?.length && !f.host && !f.path && !f.text && !f.mime && !f.param && !f.after && !f.before && !f.in_scope);
export { emptyFilter };

/**
 * A History predicate for a plan filter. Anchors are resolved now (once), so the rule stays stable as
 * traffic arrives. Returns { match, notes, anchors: { after, before } }.
 */
export function compileFilter(f, rows, inScopeFn = () => true) {
  const notes = [];
  const anchors = { after: null, before: null };
  f = f || {};
  for (const k of ['after', 'before']) {
    if (!f[k]) continue;
    anchors[k] = resolveAnchor(rows, f[k]);
    if (anchors[k] == null) notes.push(`No ${f[k].method || ''} ${f[k].path} in the history yet, so the “${k}” part matches nothing.`.replace(/ {2}/g, ' '));
  }
  const methods = new Set(f.methods || []);
  const status = new Set(f.status || []);
  const cls = new Set(f.status_class || []);
  const host = (f.host || '').toLowerCase();
  const text = (f.text || '').toLowerCase();
  const mime = (f.mime || '').toLowerCase();
  const param = f.param || '';
  if (param) notes.push(`“has parameter ${param}” checks URL query parameters.`);
  const match = (r) => {
    if (methods.size && !methods.has(r.method)) return false;
    if (status.size || cls.size) {
      const s = r.status ?? 0;
      if (!(status.has(s) || cls.has(Math.floor(s / 100)))) return false;
    }
    if (host && !hostOf(r).toLowerCase().includes(host)) return false;
    if (f.path && !pathMatches(r.path, f.path)) return false;
    if (mime && !(r.mime || '').toLowerCase().includes(mime)) return false;
    if (param && !queryNames(r.query).some((n) => n.toLowerCase() === param.toLowerCase())) return false;
    if (f.after) { if (anchors.after == null || r.id <= anchors.after) return false; }
    if (f.before) { if (anchors.before == null || r.id >= anchors.before) return false; }
    if (f.in_scope && !inScopeFn(r.host)) return false;
    if (text) {
      const hay = `${r.method} ${r.tls ? 'https' : 'http'}://${hostOf(r)}${r.path}?${r.query} ${r.status ?? ''} ${r.mime} ${r.comment || ''}`.toLowerCase();
      if (!hay.includes(text)) return false;
    }
    return true;
  };
  return { match, notes, anchors };
}

/** Short chips describing a filter ("POST", "status 500", "after #37 POST /login"). */
export function filterChips(f, anchors = {}) {
  if (emptyFilter(f)) return ['all requests'];
  const out = [];
  if (f.methods?.length) out.push(f.methods.join('|'));
  const st = [...(f.status || []).map(String), ...(f.status_class || []).map((c) => `${c}xx`)];
  if (st.length) out.push('status ' + st.join('|'));
  if (f.host) out.push('host ~ ' + f.host);
  if (f.path) out.push('path ~ ' + f.path);
  if (f.text) out.push(`“${f.text}”`);
  if (f.mime) out.push('type ~ ' + f.mime);
  if (f.param) out.push('param ' + f.param);
  for (const k of ['after', 'before']) {
    if (!f[k]) continue;
    const id = anchors[k];
    out.push(`${k} ${f[k].which === 'last' ? 'last ' : ''}${f[k].method ? f[k].method + ' ' : ''}${f[k].path}${id != null ? ` (#${id})` : ' (not found)'}`);
  }
  if (f.in_scope) out.push('in scope');
  return out;
}

/** The newest row matching a request reference: prefers answered (non-error) ones. */
export function resolveRequest(rows, ref) {
  if (!ref || ref.current) return null;
  const host = (ref.host || '').toLowerCase();
  const cands = [];
  for (let i = rows.length - 1; i >= 0; i--) {
    const r = rows[i];
    if (ref.method && r.method !== ref.method) continue;
    if (host && !hostOf(r).toLowerCase().includes(host)) continue;
    if (!pathMatches(r.path, ref.path, true)) continue;
    cands.push(r);
    if (cands.length > 200) break;
  }
  return cands.find((r) => r.status && r.status < 400) || cands.find((r) => r.status) || cands[0] || null;
}

// ------------------------------------------------------------------------------- request editing

function splitReq(text) {
  const t = text.replace(/\r\n/g, '\n');
  const sep = t.indexOf('\n\n');
  return sep < 0 ? { head: t.replace(/\n+$/, ''), body: '', hasSep: false } : { head: t.slice(0, sep), body: t.slice(sep + 2), hasSep: true };
}

const joinReq = ({ head, body }) => head + '\n\n' + body;
const reEsc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/**
 * Swaps the request's own credentials for a test account's: drops Cookie, Authorization and the
 * account's other session headers, and adds a {{session:label}} line (expanded when it is sent).
 */
export function applySession(text, label, sessionLabels = []) {
  const names = new Set(['cookie', 'authorization', ...sessionLabels.map((l) => l.replace(/\s*\(\d+\)\s*$/, '').trim().toLowerCase())]);
  const p = splitReq(text);
  const lines = p.head.split('\n');
  const kept = [lines[0]];
  let hostAt = 0;
  for (let i = 1; i < lines.length; i++) {
    const c = lines[i].indexOf(':');
    const name = c > 0 ? lines[i].slice(0, c).trim().toLowerCase() : '';
    if (names.has(name) || /^\{\{session:[^}]*\}\}$/i.test(lines[i].trim())) continue;
    kept.push(lines[i]);
    if (name === 'host') hostAt = kept.length - 1;
  }
  kept.splice(hostAt + 1, 0, `{{session:${label}}}`);
  return joinReq({ head: kept.join('\n'), body: p.body });
}

/** The path segment index a "path" position means: the model's {name}, else the only/last variable one. */
function pathIndex(path, name, modelPath) {
  const rs = path.split('/');
  const n = name.replace(/^[{:]|}$/g, '').toLowerCase();
  if (modelPath) {
    const ms = modelPath.split('?')[0].split('/');
    if (ms.length === rs.length) {
      const exact = ms.findIndex((s) => isPlaceholder(s) && s.replace(/^[{:]|}$/g, '').toLowerCase() === n);
      if (exact > 0) return exact;
      const ph = ms.map((s, i) => (isPlaceholder(s) ? i : -1)).filter((i) => i > 0);
      if (ph.length === 1) return ph[0];
    }
  }
  const lit = rs.findIndex((s, i) => i > 0 && s.toLowerCase() === n);
  // "/doc/550e…" with name "doc" → the id after it; "/users/me" with name "me" → that segment
  if (lit > 0) return lit + 1 < rs.length && templateSeg(rs[lit + 1]) !== rs[lit + 1] ? lit + 1 : lit;
  const vary = rs.map((s, i) => (i > 0 && templateSeg(s) !== s ? i : -1)).filter((i) => i > 0);
  return vary.length ? vary[vary.length - 1] : -1;
}

/**
 * Puts § markers where the plan says. Returns { text, marked: ["path id", …], missing: [names] }.
 * Missing query parameters / headers are added (empty) so the attack still has its position.
 */
export function markPositions(text, positions, modelPath = '') {
  const p = splitReq(text);
  const lines = p.head.split('\n');
  const marked = [];
  const missing = [];
  for (let pos of positions || []) {
    const name = pos.name;
    const label = `${pos.location} ${name}`;
    let ok = false;
    const m = /^(\S+)\s+(\S+)(.*)$/.exec(lines[0]);
    if (pos.location === 'path' && m) {
      const [pathPart, q] = m[2].split(/\?(.*)/s);
      const segs = pathPart.split('/');
      const i = pathIndex(pathPart, name, modelPath);
      if (i > 0 && !segs[i].includes('§')) {
        segs[i] = `§${segs[i]}§`;
        lines[0] = `${m[1]} ${segs.join('/')}${q != null ? '?' + q : ''}${m[3]}`;
        ok = true;
      }
    } else if (pos.location === 'query' && m) {
      const [pathPart, q = ''] = m[2].split(/\?(.*)/s);
      const re = new RegExp(`(^|&)(${reEsc(name)}=)([^&]*)`, 'i');
      let nq;
      if (re.test(q)) nq = q.replace(re, (_, a, k, v) => `${a}${k}§${v}§`);
      else nq = (q ? q + '&' : '') + `${encodeURIComponent(name)}=§§`;
      lines[0] = `${m[1]} ${pathPart}?${nq}${m[3]}`;
      ok = true;
    } else if (pos.location === 'cookie') {
      const i = lines.findIndex((l, j) => j > 0 && /^cookie\s*:/i.test(l));
      const re = new RegExp(`((?:^|;)\\s*${reEsc(name)}=)([^;]*)`);
      if (i > 0) {
        const c = lines[i].indexOf(':');
        const v = lines[i].slice(c + 1);
        if (re.test(v)) { lines[i] = lines[i].slice(0, c + 1) + v.replace(re, (_, k, x) => `${k}§${x}§`); ok = true; }
      }
    } else if (pos.location === 'header') {
      const i = lines.findIndex((l, j) => j > 0 && l.toLowerCase().startsWith(name.toLowerCase() + ':'));
      if (i > 0) {
        const c = lines[i].indexOf(':');
        lines[i] = `${lines[i].slice(0, c + 1)} §${lines[i].slice(c + 1).trim()}§`;
      } else lines.push(`${name}: §§`);
      ok = true;
    } else if (pos.location === 'body') {
      const re = new RegExp(`((?:^|&)${reEsc(name)}=)([^&]*)`);
      if (re.test(p.body)) { p.body = p.body.replace(re, (_, k, v) => `${k}§${v}§`); ok = true; }
      else if (/"\s*:/.test(p.body)) pos = { ...pos, location: 'json' };
    }
    if (pos.location === 'json' && !ok) {
      const re = new RegExp(`("${reEsc(name)}"\\s*:\\s*)("(?:\\\\.|[^"\\\\])*"|-?\\d+(?:\\.\\d+)?|true|false|null)`);
      if (re.test(p.body)) {
        p.body = p.body.replace(re, (_, k, v) => (v[0] === '"' ? `${k}"§${v.slice(1, -1)}§"` : `${k}§${v}§`));
        ok = true;
      }
    }
    (ok ? marked : missing).push(ok ? label : name);
  }
  p.head = lines.join('\n');
  return { text: joinReq(p), marked, missing };
}

// ------------------------------------------------------------------------------- payloads

export function payloadLines(p) {
  if (!p) return [];
  if (p.kind === 'numbers') {
    const out = [];
    const step = Math.max(1, p.step || 1);
    for (let n = p.from; n <= p.to && out.length < 10000; n += step) out.push(String(n));
    return out;
  }
  return (p.items || []).map(String);
}

export function payloadText(p) {
  if (p.kind === 'numbers') return `numbers ${p.from}–${p.to}${p.step > 1 ? ` step ${p.step}` : ''} (${payloadLines(p).length})`;
  const it = p.items || [];
  return `list (${it.length}): ${it.slice(0, 4).join(', ')}${it.length > 4 ? ', …' : ''}`;
}

/** Payload sets for Intruder: one set for sniper / battering ram, one per position otherwise. */
export function payloadSets(attack, payloads, positions) {
  if (attack === 'sniper' || attack === 'battering') return [payloadLines(payloads[0]).join('\n')];
  const n = Math.max(1, positions);
  const sets = [];
  for (let i = 0; i < n; i++) sets.push(payloadLines(payloads[Math.min(i, payloads.length - 1)]).join('\n'));
  return sets;
}

export function attackSize(attack, sets, positions) {
  const lens = sets.map((s) => (s ? s.split('\n').length : 0));
  if (attack === 'sniper') return lens[0] * Math.max(1, positions);
  if (attack === 'battering') return lens[0];
  if (attack === 'pitchfork') return Math.min(...lens);
  return lens.reduce((a, b) => a * b, 1);
}

/** Does this query read like an intent rather than a search? (several words, a verb-ish start…) */
export function looksLikeIntent(q) {
  const t = q.trim();
  if (!t || /^[>#!?]/.test(t)) return false;
  const words = t.split(/\s+/);
  if (words.length >= 4) return true;
  return words.length >= 2 && /^(find|show|list|replay|fuzz|attack|brute|enumerate|iterate|test|scan|check|run|send|filter|repeat|try|compare|which|where|what|all)\b/i.test(t);
}

/** Does this query ask about the project ("did we…?", "which endpoints…") rather than ask for an action? */
export function looksLikeQuestion(q) {
  const t = q.trim();
  if (!t || /^[>#!]/.test(t) || t.split(/\s+/).length < 2) return false;
  return /\?\s*$/.test(t) || /^(did|do|does|which|what|where|when|who|why|how|is|are|was|were|have|has|had|can|could|any|anything)\b/i.test(t);
}
