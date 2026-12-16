// Pure helpers that transform raw request text (LF line endings, as in the editors).
import { originOf, parseUrlTarget } from './util.js';

const enc = new TextEncoder();
export const byteLen = (s) => enc.encode(s).length;

export function parseRequest(text) {
  const sep = text.indexOf('\n\n');
  const head = sep === -1 ? text.replace(/\n+$/, '') : text.slice(0, sep);
  const body = sep === -1 ? '' : text.slice(sep + 2);
  const lines = head.split('\n');
  const [method = 'GET', target = '/', ...rest] = (lines[0] || '').split(' ');
  return { lines, method, target, version: rest.join(' ') || 'HTTP/1.1', body };
}

function getHeader(lines, name) {
  const re = new RegExp('^' + name + '\\s*:', 'i');
  const l = lines.slice(1).find((x) => re.test(x));
  return l ? l.slice(l.indexOf(':') + 1).trim() : null;
}

function setHeader(lines, name, value) {
  const re = new RegExp('^' + name + '\\s*:', 'i');
  const i = lines.findIndex((x, idx) => idx > 0 && re.test(x));
  if (value == null) {
    if (i > 0) lines.splice(i, 1);
  } else if (i > 0) lines[i] = `${name}: ${value}`;
  else lines.push(`${name}: ${value}`);
}

function build({ lines, body }) {
  return lines.join('\n') + '\n\n' + body;
}

/** Burp's "Change request method": GET ⇄ POST, moving parameters between query and body. */
export function changeMethod(text) {
  const r = parseRequest(text);
  const [path, query = ''] = r.target.split(/\?(.*)/s);
  if (r.method.toUpperCase() === 'GET' || r.method.toUpperCase() === 'HEAD') {
    r.lines[0] = `POST ${path} ${r.version}`;
    setHeader(r.lines, 'Content-Type', 'application/x-www-form-urlencoded');
    r.body = query;
    setHeader(r.lines, 'Content-Length', String(byteLen(r.body)));
  } else {
    const ctRaw = getHeader(r.lines, 'Content-Type') || '';
    const ct = ctRaw.toLowerCase();
    let params = '';
    if (ct.includes('multipart/form-data')) params = multipartToPairs(r.body, ctRaw).map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`).join('&');
    else if (!ct || ct.includes('x-www-form-urlencoded')) params = r.body.trim();
    const q = [query, params].filter(Boolean).join('&');
    r.lines[0] = `GET ${path}${q ? '?' + q : ''} ${r.version}`;
    setHeader(r.lines, 'Content-Type', null);
    setHeader(r.lines, 'Content-Length', null);
    r.body = '';
  }
  return build(r);
}

function decodeComponent(s) {
  try {
    return decodeURIComponent(s.replace(/\+/g, ' '));
  } catch {
    return s;
  }
}

function multipartToPairs(body, ct) {
  const m = /boundary=("?)([^";]+)\1/i.exec(ct);
  if (!m) return [];
  const pairs = [];
  for (const part of body.split('--' + m[2])) {
    const sep = part.indexOf('\n\n') !== -1 ? part.indexOf('\n\n') : part.indexOf('\r\n\r\n');
    if (sep === -1) continue;
    const head = part.slice(0, sep);
    const name = /name="([^"]*)"/i.exec(head);
    if (!name) continue;
    const value = part.slice(sep).replace(/^\r?\n\r?\n/, '').replace(/\r?\n$/, '');
    pairs.push([name[1], value]);
  }
  return pairs;
}

/** Burp's "Change body encoding": x-www-form-urlencoded ⇄ multipart/form-data. */
export function changeBodyEncoding(text) {
  const r = parseRequest(text);
  if (/^(GET|HEAD)$/i.test(r.method)) return changeBodyEncoding(changeMethod(text));
  // keep the original header: multipart boundaries are case-sensitive
  const ctRaw = getHeader(r.lines, 'Content-Type') || '';
  const ct = ctRaw.toLowerCase();
  if (ct.includes('multipart/form-data')) {
    r.body = multipartToPairs(r.body, ctRaw).map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`).join('&');
    setHeader(r.lines, 'Content-Type', 'application/x-www-form-urlencoded');
  } else {
    const boundary = '----BelchyFormBoundary' + Math.random().toString(36).slice(2, 14);
    const pairs = r.body.trim() ? r.body.trim().split('&').map((p) => { const e = p.indexOf('='); return e === -1 ? [decodeComponent(p), ''] : [decodeComponent(p.slice(0, e)), decodeComponent(p.slice(e + 1))]; }) : [];
    r.body = pairs.map(([k, v]) => `--${boundary}\nContent-Disposition: form-data; name="${k}"\n\n${v}\n`).join('') + `--${boundary}--\n`;
    setHeader(r.lines, 'Content-Type', `multipart/form-data; boundary=${boundary}`);
  }
  // multipart bodies are sent with CRLF line endings; the backend fixes the exact length on send
  setHeader(r.lines, 'Content-Length', String(byteLen(r.body.replace(/\n/g, ct.includes('multipart') ? '\n' : '\r\n'))));
  return build(r);
}

/** Full URL of a request given its target. */
export function requestUrl(target, text) {
  const { target: t } = parseRequest(text);
  if (/^https?:\/\//i.test(t)) return t;
  return originOf(target) + (t.startsWith('/') ? t : '/' + t);
}

/** Builds a GET request for a URL (Burp's "Paste URL as request"). */
export function requestFromUrl(url) {
  const target = parseUrlTarget(url);
  if (!target) return null;
  const m = /^https?:\/\/[^/?#]+([^#]*)/i.exec(url.trim());
  const path = (m && m[1]) || '/';
  const defPort = target.tls ? 443 : 80;
  const host = target.port === defPort ? target.host : `${target.host}:${target.port}`;
  const text = `GET ${path.startsWith('/') ? path : '/' + path} HTTP/1.1\nHost: ${host}\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36\nAccept: */*\nAccept-Language: en-US,en;q=0.9\nConnection: close\n\n`;
  return { target, text };
}

/** Extracts absolute and root-relative links from a response (Burp's "Copy links"). */
export function extractLinks(baseOrigin, responseText) {
  const out = new Set();
  const re = /(?:href|src|action|data-src)\s*=\s*["']([^"'#\s]+)|(https?:\/\/[^\s"'<>()\\]+)/gi;
  let m;
  while ((m = re.exec(responseText))) {
    let u = m[1] || m[2];
    if (!u || /^(javascript|data|mailto|tel):/i.test(u)) continue;
    if (u.startsWith('//')) u = 'https:' + u;
    else if (u.startsWith('/')) u = baseOrigin + u;
    else if (!/^https?:/i.test(u)) continue;
    out.add(u);
  }
  return [...out];
}
