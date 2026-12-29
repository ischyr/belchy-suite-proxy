// One plain HTTP request from a page of Belchy (server keys, OAuth endpoints), sent like the
// Repeater does, so upstream proxies, client certificates and the licence rules all apply.
import { parseUrlTarget } from './util.js';
import { invoke } from './api.js';

export function urlParts(url) {
  const t = parseUrlTarget(url);
  if (!t) return null;
  const after = url.replace(/^https?:\/\/[^/?#]+/i, '').replace(/#.*$/, '');
  const hostHeader = t.port === (t.tls ? 443 : 80) ? t.host : `${t.host}:${t.port}`;
  return { target: t, path: after.startsWith('/') ? after : '/' + after, hostHeader };
}

const bodyOf = (text) => { const m = (text || '').match(/\r?\n\r?\n([\s\S]*)$/); return m ? m[1] : ''; };

/** The request as text (what is sent, and what an issue keeps as evidence). */
export function requestText(method, url, { headers = [], body = '' } = {}) {
  const p = urlParts(url);
  if (!p) return null;
  const head = [['Host', p.hostHeader], ['Accept', 'application/json'], ...headers];
  if (body) head.push(['Content-Type', 'application/x-www-form-urlencoded']);
  return { target: p.target, text: `${method} ${p.path} HTTP/1.1\r\n${head.map(([k, v]) => `${k}: ${v}`).join('\r\n')}\r\nConnection: close\r\n\r\n${body}` };
}

/** → { status, body, response } (response = the message view). */
export async function httpSend(method, url, opts = {}) {
  const r = requestText(method, url, opts);
  if (!r) throw new Error('Enter a valid http:// or https:// address');
  const out = await invoke('repeater_send', { req: { target: r.target, text: r.text, update_cl: true } });
  return { status: out.status, body: bodyOf(out.response.pretty), response: out.response };
}
