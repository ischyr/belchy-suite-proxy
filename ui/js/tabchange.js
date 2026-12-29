// Changing a cookie, a header or the host in many requests at once. Pure functions (no page, no
// imports): `planChange` says what would change in one request, and its text after the change.
// Only the head of a request is ever touched; the body stays exactly as it is.

const defPort = (tls) => (tls ? 443 : 80);
const bracket = (host) => (host.includes(':') ? `[${host}]` : host);
export const authority = (t) => bracket(t.host || '') + (+t.port === defPort(t.tls) ? '' : ':' + t.port);
export const origin = (t) => `${t.tls ? 'https' : 'http'}://${authority(t)}`;

const TOKEN = /^[!#$%&'*+.^_`|~\w-]+$/;

/**
 * Cookies as typed or pasted: "a=1; b=2", "Cookie: a=1; b=2" or a Set-Cookie line (its attributes
 * are left out). For removing, names alone are enough. → { list: [[name, value]], error }
 */
export function readCookies(text, namesOnly = false) {
  let s = String(text || '').trim();
  const set = /^set-cookie\s*:/i.test(s);
  s = s.replace(/^(set-)?cookie\s*:/i, '').trim();
  if (!s) return { list: [], error: '' };
  const list = new Map();
  for (const part of set ? [s.split(';')[0]] : s.split(namesOnly ? /[;,\s]+/ : ';')) {
    const p = part.trim();
    if (!p) continue;
    const eq = p.indexOf('=');
    const name = (eq < 0 ? p : p.slice(0, eq)).trim();
    if (!name || (eq < 0 && !namesOnly)) return { list: [], error: `Write cookies as name=value (“${p.slice(0, 40)}” has no =)` };
    list.set(name, eq < 0 ? '' : p.slice(eq + 1).trim());
  }
  return { list: [...list], error: '' };
}

/** A header name and value; a whole pasted "Name: value" line in the name also works. */
export function readHeader(name, value) {
  let n = String(name || '').trim();
  let v = String(value || '').trim();
  const at = n.indexOf(':');
  if (at > 0) { v = v || n.slice(at + 1).trim(); n = n.slice(0, at).trim(); }
  return { name: n, value: v, error: n && !TOKEN.test(n) ? `“${n.slice(0, 40)}” can’t be a header name` : '' };
}

/** The new address: "host", "host:port" (scheme and missing port stay as they are) or a whole URL. */
export function readAddress(text, old) {
  const s = String(text || '').trim();
  const m = /^(?:(https?):\/\/)?(\[[0-9a-f:.]+\]|[^\s/:?#@[\]]+)(?::(\d{1,5}))?(?:[/?#].*)?$/i.exec(s);
  if (!m || +m[3] > 65535 || m[3] === '0') return null;
  const tls = m[1] ? m[1].toLowerCase() === 'https' : !!old.tls;
  return { host: m[2].replace(/^\[|\]$/g, ''), tls, port: m[3] ? +m[3] : m[1] ? defPort(tls) : +old.port };
}

function splitHead(text) {
  const m = /\r?\n\r?\n/.exec(text);
  const end = m ? m.index : text.replace(/[\r\n]+$/, '').length;
  return { head: text.slice(0, end), rest: m ? text.slice(end) : '\n\n' };
}

/**
 * `tab`: { target, text }. `spec`: { cookies: [[name, value]], dropCookies, headers: [{ name, value,
 * drop }], host: { from, to, more } | null, add } — `add` puts in what a request does not have yet.
 * → { changes: [{ what, from, to }], same, missing: [what], notes, head, oldHead, target }
 */
export function planChange(tab, spec) {
  const { head } = splitHead(tab.text || '');
  const nl = head.includes('\r\n') ? '\r\n' : '\n';
  let lines = head.split(/\r?\n/);
  const out = { changes: [], same: 0, missing: [], notes: [], head, oldHead: head, target: tab.target };
  const nameOf = (l) => { const c = l.indexOf(':'); return c > 0 ? l.slice(0, c).trim().toLowerCase() : ''; };
  const valueOf = (l) => l.slice(l.indexOf(':') + 1).trim();
  const withValue = (l, v) => /^[^:]*:[ \t]*/.exec(l)[0].replace(/:$/, ': ') + v;
  const change = (what, from, to) => { if (from === to) out.same++; else out.changes.push({ what, from, to }); };

  for (const hd of spec.headers || []) {
    const key = hd.name.toLowerCase();
    const at = lines.map((l, i) => (i && nameOf(l) === key ? i : 0)).filter(Boolean);
    if (!at.length) {
      if (spec.add && !hd.drop) { lines.push(`${hd.name}: ${hd.value}`); change(hd.name, null, hd.value); } else out.missing.push(hd.name);
    } else if (hd.drop) {
      for (const i of at) change(hd.name, valueOf(lines[i]), null);
      lines = lines.filter((_, i) => !at.includes(i));
    } else {
      for (const i of at) { change(hd.name, valueOf(lines[i]), hd.value); if (valueOf(lines[i]) !== hd.value) lines[i] = withValue(lines[i], hd.value); }
    }
  }

  if ((spec.cookies || []).length) {
    const want = new Map(spec.cookies);
    const found = new Set();
    lines = lines.map((l, i) => {
      if (!i || nameOf(l) !== 'cookie') return l;
      const parts = valueOf(l).split(';');
      const kept = [];
      let touched = false;
      for (const part of parts) {
        const eq = part.indexOf('=');
        const name = (eq < 0 ? part : part.slice(0, eq)).trim();
        if (!want.has(name)) { kept.push(part); continue; }
        found.add(name);
        const old = eq < 0 ? '' : part.slice(eq + 1).trim();
        const next = spec.dropCookies ? null : want.get(name);
        change(`cookie ${name}`, old, next);
        if (old === next) { kept.push(part); continue; }
        touched = true;
        if (next != null) kept.push(`${/^\s*/.exec(part)[0]}${name}=${next}`);
      }
      if (!touched) return l;
      const v = kept.join(';').trim();
      return v ? withValue(l, v) : null;
    }).filter((l) => l != null);
    const left = spec.cookies.filter(([n]) => !found.has(n));
    if (left.length && spec.add && !spec.dropCookies) {
      const more = left.map(([n, v]) => `${n}=${v}`).join('; ');
      const i = lines.findIndex((l, k) => k && nameOf(l) === 'cookie');
      if (i > 0) lines[i] = withValue(lines[i], valueOf(lines[i]).replace(/;\s*$/, '') + (valueOf(lines[i]) ? '; ' : '') + more);
      else lines.push(`Cookie: ${more}`);
      for (const [n, v] of left) change(`cookie ${n}`, null, v);
    } else out.missing.push(...left.map(([n]) => `cookie ${n}`));
  }

  if (spec.host && spec.host.to) {
    const old = tab.target || {};
    const oldOrigin = origin(old);
    const next = spec.host.from === '*' || spec.host.from === oldOrigin ? readAddress(spec.host.to, old) : null;
    if (!next) out.missing.push('this address');
    else if (origin(next) === oldOrigin) out.same++;
    else {
      out.target = next;
      out.changes.push({ what: 'address', from: oldOrigin, to: origin(next) });
      const also = [];
      const isOld = (v) => [authority(old), `${bracket(old.host)}:${old.port}`, bracket(old.host)].some((x) => x.toLowerCase() === v.toLowerCase());
      const swap = (v) => { // an address inside a header or the request line
        const m = /^(https?:\/\/[^/?#]*)(.*)$/i.exec(v);
        return m && [oldOrigin, `${old.tls ? 'https' : 'http'}://${bracket(old.host)}:${old.port}`].some((x) => x.toLowerCase() === m[1].toLowerCase()) ? origin(next) + m[2] : null;
      };
      lines = lines.map((l, i) => {
        if (!i) {
          const m = /^(\S+\s+)(\S+)(.*)$/.exec(l);
          const u = m && swap(m[2]);
          return u ? m[1] + u + m[3] : l;
        }
        const n = nameOf(l);
        if (n === 'host') {
          if (isOld(valueOf(l))) { also.push('Host'); return withValue(l, authority(next)); }
          if (valueOf(l).toLowerCase() !== authority(next).toLowerCase()) out.notes.push(`the Host header stays ${valueOf(l)}`);
          return l;
        }
        if (spec.host.more && (n === 'origin' || n === 'referer')) {
          const u = swap(valueOf(l));
          if (u) { also.push(n === 'origin' ? 'Origin' : 'Referer'); return withValue(l, u); }
        }
        return l;
      });
      if (also.length) out.notes.unshift(`with ${also.join(', ')}`);
    }
  }
  out.head = lines.join(nl);
  return out;
}

/** The whole request after the change. */
export function changedText(text, plan) {
  const { head, rest } = splitHead(text);
  return head === plan.oldHead ? plan.head + rest : null; // edited in the meantime
}

/** Two values short enough for a list, cut so that what differs can be seen. */
export function shortPair(a, b, max = 34) {
  const cut = (s) => (s == null || s.length <= max ? s : `${s.slice(0, 12)}…${s.slice(-(max - 13))}`);
  const x = cut(a);
  const y = cut(b);
  if (a == null || b == null || x !== y || a === b) return [x, y];
  let p = 0;
  while (p < a.length && a[p] === b[p]) p++;
  const part = (s) => { const from = Math.max(0, p - 8); const w = s.slice(from, from + max - 2); return (from ? '…' : '') + w + (from + max - 2 < s.length ? '…' : ''); };
  return [part(a), part(b)];
}
