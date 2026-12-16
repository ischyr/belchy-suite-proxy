// Structure analysis for the XXE workbench: parse a loaded XML document, find where it can be
// injected, and build the final document from a payload template. String-level (not DOM
// re-serialisation) so the original formatting, namespaces and xsi:schemaLocation survive.

const XMLDECL = /^\s*<\?xml[^>]*\?>/i;

/** Removes the XML declaration and any DOCTYPE (with its internal subset) → the document body. */
export function bodyOf(raw) {
  let s = String(raw || '').replace(/^﻿/, '');
  s = s.replace(XMLDECL, '');
  // drop a leading DOCTYPE, balancing [...] if present
  const dt = /<!DOCTYPE\b/i.exec(s);
  if (dt && s.slice(0, dt.index).trim() === '') {
    let i = dt.index + dt[0].length;
    let depth = 0;
    for (; i < s.length; i++) {
      const c = s[i];
      if (c === '[') depth++;
      else if (c === ']') depth = Math.max(0, depth - 1);
      else if (c === '>' && depth === 0) { i++; break; }
    }
    s = s.slice(i);
  }
  return s.replace(/^\s+/, '');
}

const PRINTED = /name|title|desc|label|labl|product|pdct|note|comment|text|subject|message|nm$|address|adr|line|value|content|remark|inf$|info|street|city/i;

/** Rough type of a leaf value: what the schema is likely to accept there. */
export function guessType(v) {
  const s = String(v || '').trim();
  if (!s) return 'empty';
  if (/^-?\d+([.,]\d+)?$/.test(s)) return 'number';
  if (/^\d{4}-\d{2}-\d{2}/.test(s)) return 'date';
  if (/^(true|false)$/i.test(s)) return 'bool';
  if (/^[A-Z0-9_]{2,6}$/.test(s)) return 'code';
  return 'text';
}

/**
 * Parses `raw` and returns:
 *   ok, error, root, rootNs, declaredDoctype, entities[], namespaces[], elements[]
 * elements: { tag, path, index, leaf, textLen, printed } — index = nth element with that tag.
 */
export function analyze(raw) {
  const out = { ok: false, error: null, root: null, rootNs: null, hasDoctype: false, encoding: null, schemaLocation: null, entities: [], namespaces: [], elements: [] };
  const text = String(raw || '').trim();
  if (!text) { out.error = 'Empty document'; return out; }
  const enc = /encoding\s*=\s*["']([^"']+)["']/i.exec(text);
  out.encoding = enc ? enc[1] : null;
  out.hasDoctype = /<!DOCTYPE\b/i.test(text);
  if (out.hasDoctype) {
    for (const m of text.matchAll(/<!ENTITY\s+(%\s+)?(\S+)\s+([^>]*)>/gi)) out.entities.push({ name: m[2], param: !!m[1], def: m[3].trim() });
  }
  let doc;
  try { doc = new DOMParser().parseFromString(text, 'application/xml'); } catch (e) { out.error = String(e); return out; }
  const perr = doc.querySelector('parsererror');
  if (perr) { out.error = perr.textContent.replace(/\s+/g, ' ').trim().slice(0, 300); }
  const rootEl = doc.documentElement;
  if (!rootEl || rootEl.nodeName === 'parsererror') { if (!out.error) out.error = 'No root element'; return out; }
  out.ok = !perr;
  out.root = rootEl.nodeName;
  out.rootNs = rootEl.namespaceURI || null;
  const sl = Array.from(rootEl.attributes || []).find((a) => a.localName === 'schemaLocation' || a.localName === 'noNamespaceSchemaLocation');
  if (sl) out.schemaLocation = sl.value.trim().split(/\s+/).pop();
  // namespace declarations on any element
  const seenNs = new Set();
  const counts = {};
  const walk = (el) => {
    for (const a of el.attributes || []) {
      if ((a.name === 'xmlns' || a.name.startsWith('xmlns:')) && !seenNs.has(a.value)) { seenNs.add(a.value); out.namespaces.push({ prefix: a.name === 'xmlns' ? '(default)' : a.name.slice(6), uri: a.value }); }
    }
    const tag = el.nodeName;
    counts[tag] = (counts[tag] || 0);
    const idx = counts[tag];
    counts[tag]++;
    const kids = Array.from(el.children || []);
    const txt = (el.textContent || '').trim();
    const directText = Array.from(el.childNodes).some((n) => n.nodeType === 3 && n.textContent.trim());
    const leaf = kids.length === 0;
    const type = leaf ? guessType(txt) : '';
    const printed = leaf && (directText || txt.length > 0) && type === 'text' && (PRINTED.test(tag.split(':').pop()) || /\s/.test(txt));
    out.elements.push({ tag, path: pathOf(el), index: idx, leaf, textLen: leaf ? txt.length : 0, value: leaf ? txt.slice(0, 160) : '', type, printed });
    for (const k of kids) walk(k);
  };
  walk(rootEl);
  return out;
}

function pathOf(el) {
  const parts = [];
  let n = el;
  while (n && n.nodeType === 1) { parts.unshift(n.nodeName); n = n.parentElement; }
  return parts.join(' › ');
}

/** The best default injection element: a printed leaf with the most text, else the longest-text leaf. */
export function bestInjection(elements) {
  const leaves = elements.filter((e) => e.leaf);
  const printed = leaves.filter((e) => e.printed).sort((a, b) => b.textLen - a.textLen);
  if (printed.length) return printed[0];
  const withText = leaves.filter((e) => e.textLen > 0).sort((a, b) => b.textLen - a.textLen);
  return withText[0] || leaves[0] || null;
}

/** `s` with comments, CDATA sections and processing instructions blanked (same length), so tag
 *  searches only see real markup. */
function maskMarkup(s) {
  return s.replace(/<!--[\s\S]*?-->|<!\[CDATA\[[\s\S]*?\]\]>|<\?[\s\S]*?\?>/g, (m) => ' '.repeat(m.length));
}

/**
 * Replaces the content of the `index`-th `<tag>` element (document order, like analyze()) with
 * `value`. A self-closing `<tag/>` / `<tag a="1"/>` is expanded. Returns the new body.
 */
export function injectInto(body, tag, index, value) {
  const esc = tag.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const masked = maskMarkup(body);
  // attributes are lazy so a self-closing slash is not taken as part of them
  const re = new RegExp(`<${esc}((?:\\s[^>]*?)?)\\s*(/?)>`, 'g');
  let seen = -1;
  let m;
  while ((m = re.exec(masked))) {
    seen++;
    if (seen !== index) continue;
    const attrs = body.slice(m.index + 1 + tag.length, m.index + 1 + tag.length + m[1].length);
    if (m[2] === '/') return body.slice(0, m.index) + `<${tag}${attrs}>${value}</${tag}>` + body.slice(m.index + m[0].length);
    const openEnd = m.index + m[0].length;
    const close = new RegExp(`</${esc}\\s*>`, 'g');
    close.lastIndex = openEnd;
    const c = close.exec(masked);
    if (!c) return body;
    return body.slice(0, openEnd) + value + body.slice(c.index);
  }
  return body;
}

/** The internal DTD subset of a document (`<!DOCTYPE x [ … ]>` → the text between the brackets). */
export function subsetOf(raw) {
  const s = String(raw || '');
  const dt = /<!DOCTYPE\b/i.exec(s);
  if (!dt) return '';
  let i = dt.index + dt[0].length;
  let quote = null;
  for (; i < s.length; i++) {
    const c = s[i];
    if (quote) { if (c === quote) quote = null; continue; }
    if (c === '"' || c === "'") quote = c;
    else if (c === '>') return '';
    else if (c === '[') break;
  }
  if (i >= s.length) return '';
  const start = i + 1;
  let depth = 1;
  for (i = start; i < s.length; i++) {
    const c = s[i];
    if (quote) { if (c === quote) quote = null; continue; }
    if (c === '"' || c === "'") quote = c;
    else if (c === '[') depth++;
    else if (c === ']' && --depth === 0) return s.slice(start, i).trim();
  }
  return '';
}

/**
 * Builds the final XML sent to the server.
 *   payload.xml: template with ROOT, {{file}}, {{BODY}} ({{oob}} / {{dtd}} are left for the backend)
 *   body:        the document body (bodyOf); payload.inject goes into the (tag, index) element
 *   subset:      the document's own internal DTD subset, kept so its entities still resolve
 */
export function buildXml(payload, { root, body, file, inject, subset = '' }) {
  let tpl = payload.xml || '';
  if (file) tpl = tpl.split('{{file}}').join(file);
  // ROOT is replaced before the document goes in: the document itself may contain the word
  if (root) tpl = tpl.replace(/\bROOT\b/g, root);
  if (subset) {
    if (/<!DOCTYPE\s+\S+\s*\[/.test(tpl)) tpl = tpl.replace(/(<!DOCTYPE\s+\S+\s*\[)/, (m) => `${m}\n  ${subset}`);
    else if (/<!DOCTYPE\s[^>]*>/.test(tpl)) tpl = tpl.replace(/<!DOCTYPE(\s[^>]*?)\s*>/, (m, inner) => `<!DOCTYPE${inner} [\n  ${subset}\n]>`);
    else tpl = tpl.replace(/^(\s*<\?xml[^>]*\?>\s*)?/, (m) => `${m || ''}<!DOCTYPE ${root || 'root'} [\n  ${subset}\n]>\n`);
  }
  let docBody = body;
  if (payload.inject != null && inject && inject.tag) {
    let v = payload.inject;
    if (file) v = v.split('{{file}}').join(file);
    docBody = injectInto(body, inject.tag, inject.index, v);
  }
  return tpl.split('{{BODY}}').join(docBody);
}

// ---------------------------------------------------------------- where the XML sits in a request

const isXmlText = (s) => /^\s*﻿?\s*<(\?xml|!DOCTYPE|!--|[A-Za-z_])/.test(String(s || ''));

function base64Xml(s) {
  const c = String(s || '').replace(/\s+/g, '');
  if (c.length < 8 || c.length % 4 || !/^[A-Za-z0-9+/]+={0,2}$/.test(c)) return null;
  try {
    const bin = atob(c);
    const x = new TextDecoder().decode(Uint8Array.from(bin, (ch) => ch.charCodeAt(0)));
    return isXmlText(x) ? x : null;
  } catch { return null; }
}

const formDecode = (s) => { try { return decodeURIComponent(s.replace(/\+/g, ' ')); } catch { return s; } };

/**
 * Finds the XML document a request carries and turns the request into a template with `{{xml}}`
 * in its place. Handles a raw body, a multipart file / field, a URL-encoded form field and a JSON
 * string, each also when the XML is base64-encoded.
 * Returns { template, xml, wrap, where } (xml = null when the request already has {{xml}}), or null.
 */
export function locateXml(text) {
  const t = String(text || '').replace(/\r\n/g, '\n');
  if (!/^[A-Z]+\s+\S+\s+HTTP\/[\d.]+/i.test(t)) return null;
  const cut = t.indexOf('\n\n');
  const head = cut === -1 ? t.replace(/\n+$/, '') : t.slice(0, cut);
  const body = cut === -1 ? '' : t.slice(cut + 2);
  if (t.includes('{{xml}}')) return { template: t, xml: null, wrap: null, where: 'where you put {{xml}}' };
  if (!body.trim()) return null;
  const ct = ((/^content-type:\s*(.+)$/im.exec(head) || [])[1] || '').trim();
  const make = (start, end, xml, wrap, where) => ({ template: `${head}\n\n${body.slice(0, start)}{{xml}}${body.slice(end)}`, xml, wrap, where });

  // multipart: the part (usually the uploaded file) whose content is XML
  const bnd = /boundary=(?:"([^"]+)"|([^\s;]+))/i.exec(ct);
  if (/multipart\//i.test(ct) && bnd) {
    const delim = `--${bnd[1] || bnd[2]}`;
    let pos = body.indexOf(delim);
    while (pos !== -1) {
      const lineEnd = body.indexOf('\n', pos);
      if (lineEnd === -1) break;
      const next = body.indexOf(`\n${delim}`, lineEnd);
      if (next === -1) break;
      const hdrEnd = body.indexOf('\n\n', lineEnd + 1);
      if (hdrEnd !== -1 && hdrEnd < next) {
        const headers = body.slice(lineEnd + 1, hdrEnd);
        const start = hdrEnd + 2;
        const content = body.slice(start, next);
        const name = (/\bname="([^"]*)"/i.exec(headers) || [])[1] || '';
        const file = (/filename="([^"]*)"/i.exec(headers) || [])[1];
        const where = `multipart field "${name}"${file ? ` (file ${file})` : ''}`;
        if (isXmlText(content)) return make(start, next, content, 'raw', where);
        const x = base64Xml(content);
        if (x) return make(start, next, x, 'base64', `${where}, base64`);
      }
      pos = next + 1;
    }
    return null;
  }

  // URL-encoded form: the field whose (decoded) value is XML
  const looksForm = /^[^=&\s<{[]+=[^&]*(&[^=&\s]+=[^&]*)*\s*$/.test(body);
  if (/x-www-form-urlencoded/i.test(ct) || (looksForm && !isXmlText(body))) {
    let off = 0;
    for (const pair of body.split('&')) {
      const eq = pair.indexOf('=');
      if (eq > 0) {
        const raw = pair.slice(eq + 1).replace(/\s+$/, '');
        const start = off + eq + 1;
        const value = formDecode(raw);
        const key = formDecode(pair.slice(0, eq));
        if (isXmlText(value)) return make(start, start + raw.length, value, 'url', `form field "${key}"`);
        const x = base64Xml(value);
        if (x) return make(start, start + raw.length, x, 'url-base64', `form field "${key}", base64`);
      }
      off += pair.length + 1;
    }
  }

  // JSON: the string value that is XML
  if (/json/i.test(ct) || /^\s*[[{]/.test(body)) {
    let obj;
    try { obj = JSON.parse(body); } catch { obj = undefined; }
    if (obj !== undefined) {
      let found = null;
      const walk = (v, path, set) => {
        if (found) return;
        if (typeof v === 'string') {
          if (isXmlText(v)) found = { value: v, xml: v, wrap: 'json', path, set };
          else { const x = base64Xml(v); if (x) found = { value: v, xml: x, wrap: 'base64', path, set }; }
        } else if (Array.isArray(v)) v.forEach((x, k) => walk(x, `${path}[${k}]`, (nv) => { v[k] = nv; }));
        else if (v && typeof v === 'object') Object.keys(v).forEach((k) => walk(v[k], path ? `${path}.${k}` : k, (nv) => { v[k] = nv; }));
      };
      walk(obj, '', null);
      if (found && found.set) {
        const lit = JSON.stringify(found.value).slice(1, -1);
        const at = body.indexOf(lit);
        if (at !== -1 && body.indexOf(lit, at + 1) === -1) return make(at, at + lit.length, found.xml, found.wrap, `JSON field "${found.path}"`);
        // the body escapes it differently (e.g. \/): re-serialise with the slot in place
        found.set('{{xml}}');
        const indent = /^\s*[[{]\s*\n(\s+)/.exec(body);
        return { template: `${head}\n\n${JSON.stringify(obj, null, indent ? indent[1].length : 0)}`, xml: found.xml, wrap: found.wrap, where: `JSON field "${found.path}"` };
      }
    }
  }

  // the whole body
  if (isXmlText(body)) {
    const start = body.search(/\S/);
    const end = body.replace(/\s+$/, '').length;
    return make(start, end, body.slice(start, end), 'raw', 'request body');
  }
  const x = base64Xml(body.trim());
  if (x) {
    const start = body.search(/\S/);
    return make(start, body.replace(/\s+$/, '').length, x, 'base64', 'request body, base64');
  }
  return null;
}

/** Does the payload read the chosen target file (so the file picker matters)? */
export const usesFile = (p) => /\{\{file\}\}/.test(`${p.xml || ''}${p.dtd || ''}${p.inject || ''}`);

// what a leaked file looks like
const LEAKS = [
  [/root:[^:\n]*:0:0:/, '/etc/passwd'],
  [/\b(daemon|nobody|www-data):[^:\n]*:\d+:\d+:/, 'passwd-style file'],
  [/Linux version \d/, 'kernel version'],
  [/\[(fonts|extensions|mci extensions|files|Mail)\]/i, 'win.ini'],
  [/for 16-bit app support/i, 'win.ini / system.ini'],
  [/\[(boot loader|drivers|386Enh)\]/i, 'system.ini'],
  [/ami-id|instance-id|security-credentials|"AccessKeyId"/i, 'cloud metadata'],
  [/<connectionStrings|<configuration>|<system\.web/i, 'web.config'],
  [/BEGIN (RSA |OPENSSH |EC |)PRIVATE KEY/, 'private key'],
  [/JAVA_HOME=|CATALINA_|PATH=\/|HOSTNAME=/, 'process environment'],
  [/^\s*\d+\.\d+\.\d+\.\d+\s+localhost/m, 'hosts file'],
  [/(^|\n)(bin|boot|dev|etc|home|opt|proc|root|usr|var)(\n(bin|boot|dev|etc|home|opt|proc|root|usr|var)){3,}/, 'directory listing ( / )'],
  [/(^|\n)(Windows|Program Files|Users|PerfLogs)(\n[^\n]+){2,}/, 'directory listing ( C:\\ )'],
];
// what the parser / generator says about the payload
const ERRORS = [
  [/DOCTYPE is disallowed|disallow-doctype-decl|DTD is prohibited|DtdProcessing|DOCTYPE not allowed/i, 'blocked', 'DTDs are blocked'],
  [/accessExternalDTD|accessExternalSchema|access is not allowed due to restriction|External Entity: Failed to read external|entity resolution is disabled|ENTITY not allowed/i, 'blocked', 'external entities blocked'],
  [/FileNotFoundException|No such file or directory|cannot find the (file|path)|Could not find (file|a part of the path)|ENOENT|NoSuchFileException|Access is denied|Permission denied/i, 'resolves', 'file not found, so entities resolve — try another file'],
  [/MalformedURLException|unknown protocol|Illegal character in (path|URL|opaque)|URISyntaxException/i, 'resolves', 'URL error — entities DO resolve'],
  [/ConnectException|Connection refused|UnknownHostException|connect timed out|No route to host|Name or service not known/i, 'resolves', 'outbound connection attempted'],
  [/undefined entity|Undeclared general entity|was referenced, but not declared|Entity '[^']+' not defined/i, 'noexpand', 'entity not expanded'],
  [/SAXParseException|XMLStreamException|XmlException|XMLSyntaxError|lxml\.|xmlParse|ExpatError|parser error/i, 'error', 'parser error leaked'],
  [/\bat [\w.$]+\([\w]+\.java:\d+\)|Exception in thread|Traceback \(most recent call last\)|\bException:|   at System\./, 'error', 'stack trace leaked'],
];

/**
 * Verdict for one probe: { kind, label, detail }. kind ∈
 *   expanded | leak | callback  (proof — green)
 *   resolves | null | error     (promising — orange)
 *   blocked                     (red)
 *   noexpand | wait | none      (no sign — grey)
 */
export function assess(r, p) {
  if (!r) return { kind: 'none', label: '—', detail: '' };
  if (r.error) return { kind: 'none', label: r.notSent ? 'Not sent' : 'No response', detail: r.error };
  const text = r.text || '';
  if (p.marker && text.includes(p.marker)) return { kind: 'expanded', label: 'Entity expanded', detail: `"${p.marker}" is in the output: the parser processes DTDs` };
  for (const [re, what] of LEAKS) if (re.test(text)) return { kind: 'leak', label: 'File leaked', detail: what };
  for (const [re, kind, what] of ERRORS) {
    if (re.test(text)) return { kind, label: { blocked: 'Blocked', resolves: 'Entities resolve', noexpand: 'Not expanded', error: 'Error leaked' }[kind], detail: what };
  }
  if (r.pdf && (p.inject || usesFile(p)) && /(^|[\s:>])null(\s|$)/m.test(text)) {
    return { kind: 'null', label: 'Empty (null)', detail: 'file missing, unreadable or too long — try another' };
  }
  if (p.oob) return { kind: 'wait', label: 'Waiting for callback', detail: 'blind probe: a callback marks it' };
  if (r.status >= 500) return { kind: 'error', label: 'Server error', detail: `HTTP ${r.status}` };
  return { kind: 'none', label: 'No sign', detail: '' };
}

export const VERDICT_RANK = { leak: 9, expanded: 8, callback: 8, resolves: 6, null: 5, error: 4, blocked: 3, noexpand: 2, wait: 1, none: 0 };

/** The DTD for a payload, with {{file}} resolved ({{oob}} is left for the backend). */
export function buildDtd(payload, file) {
  if (!payload.dtd) return null;
  return file ? payload.dtd.split('{{file}}').join(file) : payload.dtd;
}
