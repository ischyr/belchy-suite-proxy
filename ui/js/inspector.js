// Inspector side panel (like Burp's): the parts of a request / response — attributes, query and
// body parameters, cookies, headers — decoded, and editable in place in editable editors.
// Edits go through the editor's undo stack (Ctrl+Z works). A "Selected text" section decodes
// whatever is selected (URL, Base64, HTML, JWT) and can write it back re-encoded.
import { sameChanged } from './samevalue.js';
import { h, esc, debounce, copyText } from './util.js';
import * as es from './emptystate.js';
import { icon } from './icons.js';

// ---------------------------------------------------------------- decoding helpers
const urlDecode = (s, plus = false) => {
  try {
    return decodeURIComponent(plus ? s.replace(/\+/g, ' ') : s);
  } catch {
    return s;
  }
};
// readable URL encoding: encode what must be encoded, keep / : @ , readable
const urlEncode = (s) => encodeURIComponent(s).replace(/%2F/gi, '/').replace(/%3A/gi, ':').replace(/%40/gi, '@').replace(/%2C/gi, ',');
const printable = (s) => s.length > 0 && [...s].filter((c) => /[\x20-\x7e\t\r\n -￿]/.test(c)).length / s.length > 0.92;

function b64Decode(s) {
  const t = s.trim().replace(/-/g, '+').replace(/_/g, '/');
  if (t.length < 8 || !/^[A-Za-z0-9+/]+={0,2}$/.test(t)) return null;
  try {
    const bin = atob(t + '='.repeat((4 - (t.length % 4)) % 4));
    const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
    const txt = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
    return printable(txt) ? txt : null;
  } catch {
    return null;
  }
}
const b64Encode = (s) => btoa(String.fromCharCode(...new TextEncoder().encode(s)));
const htmlDecode = (s) => {
  const t = document.createElement('textarea');
  t.innerHTML = s;
  return t.value;
};
const htmlEncode = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');

function jwtDecode(s) {
  const m = /^\s*([A-Za-z0-9_-]{8,})\.([A-Za-z0-9_-]{8,})\.([A-Za-z0-9_-]*)\s*$/.exec(s);
  if (!m) return null;
  const head = b64Decode(m[1]);
  const body = b64Decode(m[2]);
  if (!head || !body) return null;
  try {
    const hj = JSON.parse(head);
    const bj = JSON.parse(body);
    if (!hj.alg && !hj.typ) return null;
    return { header: JSON.stringify(hj, null, 2), payload: JSON.stringify(bj, null, 2), signed: !!m[3] };
  } catch {
    return null;
  }
}

/** Every decoding that produces something different and readable. */
function decodings(v) {
  const out = [];
  const jwt = jwtDecode(v);
  if (jwt) {
    out.push(['JWT header', jwt.header]);
    out.push(['JWT payload', jwt.payload]);
    return out;
  }
  let base = v;
  if (/%[0-9a-f]{2}/i.test(v)) {
    const d = urlDecode(v);
    if (d !== v) {
      out.push(['URL-decoded', d]);
      base = d; // chain: a URL-encoded token is often Base64 / a JWT underneath
      const jwtInner = jwtDecode(d);
      if (jwtInner) {
        out.push(['JWT header', jwtInner.header], ['JWT payload', jwtInner.payload]);
        return out;
      }
    }
  }
  const b = b64Decode(base);
  if (b && b !== base) out.push(['Base64-decoded', b]);
  if (/&(#\d+|#x[0-9a-f]+|[a-z]+);/i.test(v)) {
    const d = htmlDecode(v);
    if (d !== v) out.push(['HTML-decoded', d]);
  }
  return out;
}

// ---------------------------------------------------------------- parsing with positions
// item: { sec, name, value (raw), ns, ne, vs, ve, enc, rs, re, note }
//   ns/ne = name range, vs/ve = value range, rs/re = range removed by "Remove" (absolute offsets)

function pushPairs(items, sec, s, base, sep, enc) {
  let pos = 0;
  for (const part of s.split(sep)) {
    const start = base + pos;
    pos += part.length + sep.length;
    if (!part) continue;
    const lead = /^\s*/.exec(part)[0].length;
    const p = part.slice(lead);
    const e = p.indexOf('=');
    const ns = start + lead;
    const name = e === -1 ? p : p.slice(0, e);
    const value = e === -1 ? '' : p.slice(e + 1);
    const vs = e === -1 ? ns + p.length : ns + e + 1;
    items.push({ sec, name, value, ns, ne: ns + name.length, vs, ve: vs + value.length, enc, hasEq: e !== -1, rs: start, re: start + part.length, sep });
  }
}

/** Positional JSON scan: every scalar with its dotted path. */
function pushJson(items, body, base) {
  let i = 0;
  const ws = () => { while (i < body.length && /\s/.test(body[i])) i++; };
  const str = () => {
    const s = i;
    i++;
    while (i < body.length && body[i] !== '"') i += body[i] === '\\' ? 2 : 1;
    i++;
    return [s, i];
  };
  let count = 0;
  // Ends the whole scan. (Returning without consuming input left the caller's loop spinning on
  // the same character forever: a JSON body with more than 400 values froze the app.)
  const stop = () => { i = body.length; };
  const value = (path) => {
    ws();
    if (count > 400) return stop();
    if (i >= body.length) return;
    const c = body[i];
    if (c === '{') {
      i++;
      ws();
      while (i < body.length && body[i] !== '}') {
        const before = i;
        ws();
        if (body[i] !== '"') return stop();
        const [ks, ke] = str();
        let key;
        try { key = JSON.parse(body.slice(ks, ke)); } catch { key = body.slice(ks + 1, ke - 1); }
        ws();
        if (body[i] !== ':') return stop();
        i++;
        value(path ? `${path}.${key}` : key);
        ws();
        if (body[i] === ',') i++;
        ws();
        if (i === before) return stop(); // malformed: never loop in place
      }
      i++;
    } else if (c === '[') {
      i++;
      let k = 0;
      ws();
      while (i < body.length && body[i] !== ']') {
        const before = i;
        value(`${path}[${k++}]`);
        ws();
        if (body[i] === ',') i++;
        ws();
        if (i === before) return stop(); // malformed: never loop in place
      }
      i++;
    } else if (c === '"') {
      const [s, e] = str();
      count++;
      items.push({ sec: 'body', name: path || '(value)', value: body.slice(s + 1, e - 1), vs: base + s + 1, ve: base + e - 1, enc: 'jsonstr', fixedName: true });
    } else {
      const m = /^(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|true|false|null)/.exec(body.slice(i, i + 64));
      if (!m) { i = body.length; return; }
      count++;
      items.push({ sec: 'body', name: path || '(value)', value: m[1], vs: base + i, ve: base + i + m[1].length, enc: 'jsonraw', fixedName: true });
      i += m[1].length;
    }
  };
  value('');
}

export function parseMessage(text) {
  const out = { kind: 'none', attrs: [], query: [], body: [], cookies: [], headers: [], headEnd: 0, bodyStart: 0, firstEnd: 0, bodyKind: '' };
  if (!text) return out;
  const sep = text.indexOf('\n\n');
  const headEnd = sep === -1 ? text.length : sep;
  const bodyStart = sep === -1 ? text.length : sep + 2;
  out.headEnd = headEnd;
  out.bodyStart = bodyStart;
  const firstEnd = text.indexOf('\n') === -1 || text.indexOf('\n') > headEnd ? headEnd : text.indexOf('\n');
  out.firstEnd = firstEnd;
  const first = text.slice(0, firstEnd);

  // headers (with positions)
  let pos = firstEnd + 1;
  while (pos < headEnd) {
    let end = text.indexOf('\n', pos);
    if (end === -1 || end > headEnd) end = headEnd;
    const line = text.slice(pos, end);
    const c = line.indexOf(':', line.startsWith(':') ? 1 : 0);
    if (c > 0) {
      const name = line.slice(0, c);
      const vOff = c + 1 + /^\s*/.exec(line.slice(c + 1))[0].length;
      out.headers.push({ sec: 'headers', name, value: line.slice(vOff), ns: pos, ne: pos + c, vs: pos + vOff, ve: end, enc: 'raw', rs: pos, re: Math.min(end + 1, headEnd + 1) });
    }
    pos = end + 1;
  }

  const resp = /^HTTP\/[\d.]+\s+\d{3}/.exec(first);
  if (resp) {
    out.kind = 'response';
    const m = /^(\S+)(\s+)(\d{3})(\s*)(.*)$/.exec(first);
    if (m) {
      out.attrs.push({ sec: 'attrs', name: 'Protocol', value: m[1], vs: 0, ve: m[1].length, enc: 'raw', fixedName: true });
      const ss = m[1].length + m[2].length;
      out.attrs.push({ sec: 'attrs', name: 'Status', value: m[3] + (m[5] ? ' ' + m[5] : ''), vs: ss, ve: first.length, enc: 'raw', fixedName: true });
    }
    for (const hd of out.headers) {
      if (hd.name.trim().toLowerCase() !== 'set-cookie') continue;
      const semi = hd.value.indexOf(';');
      const nv = semi === -1 ? hd.value : hd.value.slice(0, semi);
      const e = nv.indexOf('=');
      if (e === -1) continue;
      out.cookies.push({ sec: 'cookies', name: nv.slice(0, e).trim(), value: nv.slice(e + 1), ns: hd.vs, ne: hd.vs + e, vs: hd.vs + e + 1, ve: hd.vs + nv.length, enc: 'cookie', note: semi === -1 ? '' : hd.value.slice(semi + 1).trim(), rs: hd.rs, re: hd.re });
    }
  } else {
    const m = /^(\S+)( +)(\S+)(?:( +)(\S+))?/.exec(first);
    if (!m) return out;
    out.kind = 'request';
    const target = m[3];
    const ts = m[1].length + m[2].length;
    const q = target.indexOf('?');
    const hash = target.indexOf('#');
    const pathEnd = q !== -1 ? q : hash !== -1 ? hash : target.length;
    out.attrs.push({ sec: 'attrs', name: 'Method', value: m[1], vs: 0, ve: m[1].length, enc: 'raw', fixedName: true });
    out.attrs.push({ sec: 'attrs', name: 'Path', value: target.slice(0, pathEnd), vs: ts, ve: ts + pathEnd, enc: 'path', fixedName: true });
    if (m[5]) {
      const vs = ts + target.length + m[4].length;
      out.attrs.push({ sec: 'attrs', name: 'Protocol', value: m[5], vs, ve: vs + m[5].length, enc: 'protocol', fixedName: true });
    }
    out.queryAt = ts + pathEnd; // where a new "?a=b" goes
    out.queryEnd = ts + (hash !== -1 ? hash : target.length);
    if (q !== -1) {
      const qs = target.slice(q + 1, hash !== -1 && hash > q ? hash : target.length);
      pushPairs(out.query, 'query', qs, ts + q + 1, '&', 'form');
    }
    for (const hd of out.headers) {
      if (hd.name.trim().toLowerCase() === 'cookie') pushPairs(out.cookies, 'cookies', hd.value, hd.vs, ';', 'cookie');
    }
    // body parameters
    const body = text.slice(bodyStart);
    const ct = ((out.headers.find((x) => x.name.trim().toLowerCase() === 'content-type') || {}).value || '').toLowerCase();
    const trimmed = body.replace(/\s+$/, '');
    if (!trimmed) {
      out.bodyKind = ct.includes('json') ? 'json' : 'form';
    } else if (ct.includes('json') || /^\s*[{[]/.test(body)) {
      out.bodyKind = 'json';
      pushJson(out.body, body, bodyStart);
    } else if (ct.includes('multipart/')) {
      out.bodyKind = 'multipart';
      const bnd = (/boundary=("?)([^";]+)\1/i.exec(ct.includes('multipart/') ? (out.headers.find((x) => x.name.trim().toLowerCase() === 'content-type') || {}).value || '' : '') || [])[2];
      if (bnd) {
        const marker = '--' + bnd;
        let p = body.indexOf(marker);
        while (p !== -1) {
          const next = body.indexOf(marker, p + marker.length);
          if (next === -1) break;
          const part = body.slice(p + marker.length, next);
          const hdrEnd = part.search(/\r?\n\r?\n/);
          if (hdrEnd !== -1) {
            const hdrs = part.slice(0, hdrEnd);
            const name = (/name="([^"]*)"/i.exec(hdrs) || [])[1];
            const file = /filename="/i.test(hdrs);
            const sepLen = /\r\n\r\n/.test(part.slice(hdrEnd, hdrEnd + 4)) ? 4 : 2;
            const cs = p + marker.length + hdrEnd + sepLen;
            let ce = next;
            if (body.slice(ce - 2, ce) === '\r\n') ce -= 2;
            else if (body[ce - 1] === '\n') ce -= 1;
            // offsets here are relative to the body; items carry absolute ones
            if (name != null) out.body.push({ sec: 'body', name, value: file ? '' : body.slice(cs, ce).slice(0, 4000), vs: bodyStart + cs, ve: bodyStart + ce, enc: file ? 'file' : 'raw', fixedName: true, note: file ? 'file upload' : '' });
          }
          p = next;
        }
      }
    } else if (ct.includes('x-www-form-urlencoded') || (!trimmed.includes('\n') && /^[^=&\s]+=/.test(trimmed))) {
      out.bodyKind = 'form';
      pushPairs(out.body, 'body', trimmed, bodyStart, '&', 'form');
    }
  }
  return out;
}

// ---------------------------------------------------------------- encoding for write-back
function encodeFor(item, decoded) {
  switch (item.enc) {
    case 'form':
      return urlEncode(decoded);
    case 'cookie':
      return /%[0-9a-f]{2}/i.test(item.value) || /[;\s,]/.test(decoded) ? urlEncode(decoded) : decoded;
    case 'jsonstr':
      return JSON.stringify(decoded).slice(1, -1);
    case 'path':
      return decoded.replace(/ /g, '%20');
    default:
      return decoded.replace(/[\r\n]+/g, ' ');
  }
}
function displayValue(item) {
  if (item.enc === 'form') return urlDecode(item.value, true);
  if (item.enc === 'cookie') return /%[0-9a-f]{2}/i.test(item.value) ? urlDecode(item.value) : item.value;
  if (item.enc === 'jsonstr') {
    try { return JSON.parse(`"${item.value}"`); } catch { return item.value; }
  }
  return item.value;
}
const displayName = (item) => (item.enc === 'form' ? urlDecode(item.name, true) : item.name.trim());

// ---------------------------------------------------------------- component
const SECTIONS = {
  request: [['attrs', 'Request attributes'], ['query', 'Query parameters'], ['body', 'Body parameters'], ['cookies', 'Request cookies'], ['headers', 'Request headers']],
  response: [['attrs', 'Response attributes'], ['cookies', 'Response cookies'], ['headers', 'Response headers']],
};

/**
 * parts: [{ key, label, getText: () => string, editor (createEditor api, optional), editable }]
 * Returns { el, refresh(), setOpen(bool), isOpen() }.
 */
export function createInspector({ parts, storeKey = 'insp', onToggle = null }) {
  const body = h('div', { class: 'insp-body' });
  const closeBtn = h('button', { class: 'btn ghost sm icon', title: 'Hide the Inspector', html: icon('x'), onclick: () => api.setOpen(false) });
  const el = h('aside', { class: 'inspector' }, h('div', { class: 'insp-head' }, h('span', { class: 'insp-title' }, 'Inspector'), h('div', { class: 'spacer' }), closeBtn), body);
  const collapsed = new Set(JSON.parse(localStorage.getItem('belchy.insp.collapsed') || '[]'));
  let expanded = null; // key of the row being edited / expanded
  let pending = false;
  let selection = null; // { part, start, end, text }

  const saveCollapsed = () => {
    try { localStorage.setItem('belchy.insp.collapsed', JSON.stringify([...collapsed])); } catch { /* ignore */ }
  };
  const busy = () => el.contains(document.activeElement) && /INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName);

  function section(id, title, count, content, actions = null) {
    const isCol = collapsed.has(id);
    const head = h('button', { class: 'insp-sec-head' + (isCol ? ' col' : ''), onclick: () => { isCol ? collapsed.delete(id) : collapsed.add(id); saveCollapsed(); render(); } },
      h('span', { class: 'insp-caret', html: icon('chevronDown') }), h('span', { class: 'insp-sec-title' }, title),
      count != null ? h('span', { class: 'insp-count' }, String(count)) : null);
    return h('div', { class: 'insp-sec' }, h('div', { class: 'insp-sec-bar' }, head, actions), isCol ? null : content);
  }

  function rowFor(part, item, idx, parsed) {
    const key = `${part.key}:${item.sec}:${idx}:${item.name}`;
    const open = expanded === key;
    const name = displayName(item);
    const val = displayValue(item);
    const row = h('div', { class: 'insp-row' + (open ? ' open' : '') + (item.sec === 'attrs' ? ' attr' : '') });
    const line = h('button', { class: 'insp-line', title: `${name}: ${val}`, onclick: () => { expanded = open ? null : key; render(); } },
      h('span', { class: 'insp-name' }, name || '(empty)'),
      h('span', { class: 'insp-val' }, val.length > 300 ? val.slice(0, 300) + '…' : val),
      item.note ? h('span', { class: 'insp-note', title: item.note }, item.note) : null);
    row.append(line);
    if (!open) return row;

    const editable = part.editable && part.editor && item.enc !== 'file';
    const detail = h('div', { class: 'insp-detail' });
    const nameIn = item.fixedName ? null : h('input', { class: 'input sm mono', value: name, spellcheck: 'false', readOnly: !editable });
    const valIn = h('textarea', { class: 'textarea sm mono insp-ta', spellcheck: 'false', rows: Math.min(8, Math.max(2, Math.ceil(val.length / 38))), readOnly: !editable }, val);
    valIn.value = val;
    if (item.enc === 'protocol' && editable) {
      // HTTP/1.1 ⇄ HTTP/2
      const sel = h('select', { class: 'select sm' }, ['HTTP/1.1', 'HTTP/2', 'HTTP/1.0'].map((v) => h('option', { value: v }, v)));
      sel.value = ['HTTP/1.1', 'HTTP/2', 'HTTP/1.0'].includes(val) ? val : 'HTTP/1.1';
      sel.addEventListener('change', () => write(part, item.vs, item.ve, sel.value));
      detail.append(h('label', { class: 'insp-label' }, 'Protocol'), sel);
    } else {
      if (nameIn) detail.append(h('label', { class: 'insp-label' }, 'Name'), nameIn);
      detail.append(h('label', { class: 'insp-label' }, item.enc === 'form' || item.enc === 'cookie' ? 'Value (decoded)' : 'Value'), valIn);
    }
    for (const [label, text] of decodings(item.value)) {
      detail.append(h('label', { class: 'insp-label' }, label), h('pre', { class: 'insp-decoded' }, text));
    }
    const actions = h('div', { class: 'insp-actions' });
    if (editable && item.enc !== 'protocol') {
      const apply = () => {
        const newVal = encodeFor(item, valIn.value);
        if (nameIn && displayName(item) !== nameIn.value) {
          const nn = item.enc === 'form' ? urlEncode(nameIn.value) : nameIn.value.replace(/[\r\n:;=]/g, '');
          const joiner = item.sec === 'headers' ? text(part).slice(item.ne, item.vs) : item.hasEq === false && !valIn.value ? '' : '=';
          write(part, item.ns, item.ve, nn + joiner + newVal);
        } else if (valIn.value !== val || (item.sec !== 'headers' && item.hasEq === false && valIn.value)) {
          write(part, item.hasEq === false ? item.ne : item.vs, item.ve, (item.hasEq === false ? '=' : '') + newVal);
        }
        expanded = null;
      };
      valIn.addEventListener('keydown', (e) => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); apply(); } });
      if (nameIn) nameIn.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); apply(); } });
      actions.append(h('button', { class: 'btn primary sm', title: 'Apply (Ctrl+Enter)', onclick: apply }, 'Apply'));
      actions.append(h('button', { class: 'btn ghost sm', onclick: () => { expanded = null; render(); } }, 'Cancel'));
      if (item.rs != null) actions.append(h('div', { class: 'spacer' }), h('button', { class: 'btn ghost sm danger-text', onclick: () => { expanded = null; removeItem(part, item, parsed); } }, h('span', { html: icon('trash') }), 'Remove'));
    } else {
      actions.append(h('button', { class: 'btn ghost sm', onclick: () => copyText(val) }, h('span', { html: icon('copy') }), 'Copy value'));
    }
    detail.append(actions);
    row.append(detail);
    return row;
  }

  // an editable part is read in the editor's own coordinates (folded parts stay folded), so
  // the ranges it rewrites line up with replaceRange()
  const text = (part) => (part.editable && part.editor && part.editor.displayValue != null ? part.editor.displayValue : part.getText()) || '';

  function write(part, start, end, replacement) {
    part.editor.replaceRange(start, end, replacement);
    // the editor's input event refreshes us
  }

  function removeItem(part, item, parsed) {
    const t = text(part);
    let { rs, re } = item;
    if (item.sec === 'headers' || (item.sec === 'cookies' && parsed.kind === 'response')) {
      // whole line incl. its newline
      write(part, Math.max(0, rs - 1), Math.min(re - 1, t.length), '');
      return;
    }
    // separator: prefer the one after, else the one before
    const sep = item.sep;
    if (t.slice(re, re + sep.length) === sep) re += sep.length;
    else if (rs >= sep.length && t.slice(rs - sep.length, rs) === sep) rs -= sep.length;
    else if (item.sec === 'query' && t[rs - 1] === '?' && (t[re] === ' ' || t[re] === '#' || re >= parsed.firstEnd)) rs -= 1; // last query param → drop "?"
    if (item.sec === 'cookies' && t.slice(re, re + 1) === ' ') re += 1;
    write(part, rs, re, '');
  }

  function addItem(part, parsed, sec) {
    const t = text(part);
    if (sec === 'query') {
      const has = parsed.query.length > 0 || t.slice(parsed.queryAt, parsed.queryAt + 1) === '?';
      write(part, parsed.queryEnd, parsed.queryEnd, has ? '&name=value' : '?name=value');
    } else if (sec === 'body') {
      const b = t.slice(parsed.bodyStart).replace(/\s+$/, '');
      const at = parsed.bodyStart + b.length;
      if (parsed.headEnd === t.length) write(part, t.length, t.length, '\n\nname=value');
      else write(part, at, at, b ? '&name=value' : 'name=value');
    } else if (sec === 'cookies') {
      const ck = parsed.headers.find((x) => x.name.trim().toLowerCase() === 'cookie');
      if (ck) write(part, ck.ve, ck.ve, (ck.value.trim() ? '; ' : '') + 'name=value');
      else write(part, parsed.headEnd, parsed.headEnd, '\nCookie: name=value');
    } else if (sec === 'headers') {
      write(part, parsed.headEnd, parsed.headEnd, '\nX-Header: value');
    }
  }

  function selectionSection(part) {
    const s = selection;
    const dec = decodings(s.text);
    const content = h('div', { class: 'insp-detail insp-selection' },
      h('label', { class: 'insp-label' }, `Selected text · ${s.text.length} chars`),
      h('pre', { class: 'insp-decoded' }, s.text.length > 2000 ? s.text.slice(0, 2000) + '…' : s.text));
    for (const [label, t] of dec) content.append(h('label', { class: 'insp-label' }, label), h('pre', { class: 'insp-decoded' }, t));
    if (part.editable && part.editor) {
      const best = dec.find(([l]) => l !== 'JWT header' && l !== 'JWT payload');
      const ta = h('textarea', { class: 'textarea sm mono insp-ta', rows: 3, spellcheck: 'false' });
      ta.value = best ? best[1] : s.text;
      const encSel = h('select', { class: 'select sm' }, [['url', 'URL-encode'], ['b64', 'Base64'], ['html', 'HTML-encode'], ['none', 'As typed']].map(([v, l]) => h('option', { value: v }, l)));
      encSel.value = best ? (best[0].startsWith('URL') ? 'url' : best[0].startsWith('Base64') ? 'b64' : best[0].startsWith('HTML') ? 'html' : 'none') : 'none';
      const apply = () => {
        const v = encSel.value === 'url' ? urlEncode(ta.value) : encSel.value === 'b64' ? b64Encode(ta.value) : encSel.value === 'html' ? htmlEncode(ta.value) : ta.value;
        write(part, s.start, s.end, v);
        selection = null;
      };
      content.append(h('label', { class: 'insp-label' }, 'Edit and write back'), ta, h('div', { class: 'insp-actions' }, encSel, h('button', { class: 'btn primary sm', onclick: apply }, 'Apply to selection')));
    }
    return section(`${part.key}:sel`, 'Selected text', null, content);
  }

  function render() {
    if (!api.isOpen()) return;
    if (busy()) {
      pending = true;
      return;
    }
    pending = false;
    const scroll = body.scrollTop;
    body.textContent = '';
    let any = false;
    for (const part of parts) {
      const t = text(part);
      const parsed = parseMessage(t);
      if (parsed.kind === 'none') continue;
      any = true;
      if (parts.length > 1) body.append(h('div', { class: 'insp-part' }, part.label));
      if (selection && selection.part === part.key && selection.text) body.append(selectionSection(part));
      for (const [sec, title] of SECTIONS[parsed.kind]) {
        const items = parsed[sec];
        if (sec === 'body' && parsed.kind === 'request' && !items.length && parsed.bodyKind === 'json') continue;
        const canAdd = part.editable && part.editor && sec !== 'attrs' && !(sec === 'body' && parsed.bodyKind !== 'form') && parsed.kind === 'request';
        const list = h('div', { class: 'insp-list' });
        items.forEach((it, i) => list.append(rowFor(part, it, i, parsed)));
        if (!items.length) list.append(h('div', { class: 'insp-empty' }, sec === 'body' && parsed.bodyKind === 'multipart' ? 'No fields' : 'None'));
        const add = canAdd ? h('button', { class: 'btn ghost sm icon insp-add', title: 'Add', html: icon('plus'), onclick: (e) => { e.stopPropagation(); addItem(part, parsed, sec); } }) : null;
        const label = sec === 'body' && parsed.bodyKind === 'json' ? 'Body parameters (JSON)' : sec === 'body' && parsed.bodyKind === 'multipart' ? 'Body parameters (multipart)' : title;
        body.append(section(`${parsed.kind}:${sec}`, label, sec === 'attrs' ? null : items.length, list, add));
      }
    }
    if (!any) body.append(es.note('Nothing to inspect yet', 'sm'));
    body.scrollTop = scroll;
    sameChanged();
  }

  const refresh = debounce(render, 120);

  // follow edits and selections in the editors
  for (const part of parts) {
    if (!part.editor) continue;
    const ta = part.editor.textarea;
    ta.addEventListener('input', refresh);
    part.editor.onValueSet(() => { selection = null; expanded = null; refresh(); });
    const onSel = debounce(() => {
      const { start, end, text: st } = part.editor.selection();
      const next = st && st.length <= 20000 ? { part: part.key, start, end, text: st } : null;
      const same = (next && selection && next.start === selection.start && next.end === selection.end && next.part === selection.part) || (!next && (!selection || selection.part !== part.key));
      if (same) return;
      if (!next && selection && selection.part !== part.key) return;
      selection = next;
      render();
    }, 160);
    ta.addEventListener('mouseup', onSel);
    ta.addEventListener('keyup', onSel);
    ta.addEventListener('select', onSel);
  }
  el.addEventListener('focusout', () => setTimeout(() => { if (pending && !busy()) render(); }, 0));

  const key = 'belchy.inspector.' + storeKey;
  let open = (() => { try { return localStorage.getItem(key) !== '0'; } catch { return true; } })();
  let animTimer = null;
  let narrow = null; // while it is a drawer: closes the other one
  let wideOpen = open;
  const api = {
    el,
    refresh: render,
    isOpen: () => open,
    setOpen(v) {
      v = !!v;
      if (v === open) return;
      open = v;
      if (!narrow) try { localStorage.setItem(key, open ? '1' : '0'); } catch { /* ignore */ }
      else if (open) narrow();
      clearTimeout(animTimer);
      if (open) {
        // one layout change (the column appears), then slide/fade in on the compositor
        el.classList.remove('closed', 'leaving');
        el.classList.add('entering');
        // fill the panel on the next frame, so it isn't added to the frame that changes the layout
        requestAnimationFrame(() => {
          if (!open) return;
          render();
          requestAnimationFrame(() => el.classList.remove('entering'));
        });
      } else {
        // slide/fade out first, then remove the column in a single layout change
        el.classList.remove('entering');
        el.classList.add('leaving');
        animTimer = setTimeout(() => {
          if (!open) el.classList.add('closed');
          el.classList.remove('leaving');
        }, 150);
      }
      if (onToggle) onToggle(open);
    },
    /** On a narrow page the panel is a drawer over the content: closed until asked for, and not remembered. */
    setNarrow(v, closeOthers) {
      if (v) wideOpen = open;
      open = v ? false : wideOpen;
      narrow = v ? closeOthers : null;
      el.classList.remove('entering', 'leaving');
      el.classList.toggle('closed', !open);
      if (open) render();
      if (onToggle) onToggle(open);
    },
  };
  el.classList.toggle('closed', !open);
  // before anything is loaded the panel says so (later renders follow the editors)
  if (open) setTimeout(() => { if (!body.childNodes.length) render(); }, 0);
  return api;
}

/** Lays out `main` with the inspector column on its right. */
export function withInspector(main, insp) {
  return sidePanels(h('div', { class: 'insp-wrap' }, h('div', { class: 'insp-main' }, main), insp.el), insp);
}

/** Below this width the messages need the whole page: the panels of `wrap` become drawers. */
const NARROW = 880;
export function sidePanels(wrap, ...panels) {
  let narrow = false;
  new ResizeObserver(([e]) => {
    const w = e.contentRect.width;
    if (!w || w < NARROW === narrow) return;
    narrow = !narrow;
    wrap.classList.toggle('drawer', narrow);
    for (const p of panels) p.setNarrow(narrow, () => panels.forEach((x) => x !== p && x.setOpen(false)));
  }).observe(wrap);
  return wrap;
}

/** Toolbar button that shows / hides an inspector. */
export function inspectorToggle(insp) {
  const b = h('button', { class: 'btn ghost sm insp-toggle', title: 'Show or hide the Inspector' }, h('span', { html: icon('sliders') }), 'Inspector');
  const sync = () => b.classList.toggle('on', insp.isOpen());
  b.addEventListener('click', () => { insp.setOpen(!insp.isOpen()); sync(); });
  sync();
  b.sync = sync;
  return b;
}

export const _test = { parseMessage, decodings, encodeFor, displayValue, esc };
