// Following an HTTP redirect from Repeater (like Burp's "Follow redirection"): builds the next
// request from the current one and the 3xx response, the way a browser would.
//   * 301 / 302 / 303 → GET without a body (HEAD stays HEAD); 307 / 308 keep the method + body
//   * Host and the request target come from Location (resolved against the current URL)
//   * Set-Cookie of the redirect response goes into the next request's Cookie header
//   * on a redirect to another host, the old Cookie and Authorization headers are not sent

const REDIRECTS = new Set([301, 302, 303, 307, 308]);

function splitMsg(text) {
  const t = String(text || '').replace(/\r\n/g, '\n');
  const i = t.indexOf('\n\n');
  return i < 0 ? [t.replace(/\n+$/, ''), ''] : [t.slice(0, i), t.slice(i + 2)];
}

function headers(head) {
  return head.split('\n').slice(1).filter((l) => l.trim()).map((l) => {
    const c = l.indexOf(':');
    return c < 0 ? [l.trim(), ''] : [l.slice(0, c).trim(), l.slice(c + 1).trim()];
  });
}

export function statusOf(raw) {
  const m = /^HTTP\/[\d.]+\s+(\d{3})/.exec(String(raw || ''));
  return m ? +m[1] : 0;
}

/** The Location of a redirect response, or null when it isn't one. */
export function locationOf(raw) {
  if (!REDIRECTS.has(statusOf(raw))) return null;
  const [head] = splitMsg(raw);
  const loc = headers(head).find(([n]) => n.toLowerCase() === 'location');
  return loc && loc[1] ? loc[1] : null;
}

function defaultPort(tls) {
  return tls ? 443 : 80;
}

/** Absolute URL of a request (editor text) sent to `target`. */
export function urlOf(target, text) {
  const line = String(text || '').split(/\r?\n/, 1)[0];
  const path = (/^\S+\s+(\S+)/.exec(line) || [])[1] || '/';
  if (/^https?:\/\//i.test(path)) return path;
  const host = target.host.includes(':') && !target.host.startsWith('[') ? `[${target.host}]` : target.host;
  const port = target.port && target.port !== defaultPort(target.tls) ? ':' + target.port : '';
  return `${target.tls ? 'https' : 'http'}://${host}${port}${path.startsWith('/') ? path : '/' + path}`;
}

/** Cookies a response sets: [{ name, value, domain, expired }] */
function setCookies(head) {
  const out = [];
  for (const [n, v] of headers(head)) {
    if (n.toLowerCase() !== 'set-cookie') continue;
    const parts = v.split(';');
    const eq = parts[0].indexOf('=');
    if (eq <= 0) continue;
    const c = { name: parts[0].slice(0, eq).trim(), value: parts[0].slice(eq + 1).trim(), domain: null, expired: false };
    for (const a of parts.slice(1)) {
      const i = a.indexOf('=');
      const an = (i < 0 ? a : a.slice(0, i)).trim().toLowerCase();
      const av = i < 0 ? '' : a.slice(i + 1).trim();
      if (an === 'domain' && av) c.domain = av.replace(/^\./, '').toLowerCase();
      else if (an === 'max-age' && Number(av) <= 0) c.expired = true;
      else if (an === 'expires' && Date.parse(av) < Date.now()) c.expired = true;
    }
    out.push(c);
  }
  return out;
}

/**
 * The request a browser would send next. Returns { target, text, url, method, crossHost }
 * or { error } when the response isn't a redirect or its Location can't be used.
 */
export function followRedirect(target, requestText, responseRaw) {
  const status = statusOf(responseRaw);
  const loc = locationOf(responseRaw);
  if (!loc) return { error: REDIRECTS.has(status) ? 'The redirect has no Location header' : 'The response is not a redirect' };
  let next;
  try {
    next = new URL(loc, urlOf(target, requestText));
  } catch {
    return { error: `Location “${loc}” is not a valid URL` };
  }
  if (!/^https?:$/.test(next.protocol)) return { error: `Location “${loc}” is not an HTTP(S) URL` };
  const tls = next.protocol === 'https:';
  const host = next.hostname.replace(/^\[|\]$/g, '');
  const port = next.port ? +next.port : defaultPort(tls);
  const crossHost = host.toLowerCase() !== String(target.host).toLowerCase();

  const [reqHead, reqBody] = splitMsg(requestText);
  const [method0, , version0] = (reqHead.split('\n', 1)[0] || '').split(/\s+/);
  const method = (method0 || 'GET').toUpperCase();
  const keepMethod = status === 307 || status === 308;
  const newMethod = keepMethod || method === 'HEAD' ? method : 'GET';
  const dropBody = !keepMethod;
  const version = version0 || 'HTTP/1.1';

  // cookies: the ones the request already had (same host only) + the redirect's Set-Cookie
  const [respHead] = splitMsg(responseRaw);
  const jar = new Map();
  let hdrs = headers(reqHead);
  const old = hdrs.find(([n]) => n.toLowerCase() === 'cookie');
  if (old && !crossHost) {
    for (const part of old[1].split(';')) {
      const i = part.indexOf('=');
      if (i > 0) jar.set(part.slice(0, i).trim(), part.slice(i + 1).trim());
    }
  }
  for (const c of setCookies(respHead)) {
    const applies = c.domain ? host.toLowerCase() === c.domain || host.toLowerCase().endsWith('.' + c.domain) : !crossHost;
    if (!applies) continue;
    if (c.expired) jar.delete(c.name);
    else jar.set(c.name, c.value);
  }

  const drop = new Set(['host', 'cookie']);
  if (dropBody) ['content-length', 'content-type', 'transfer-encoding', 'origin'].forEach((n) => drop.add(n));
  if (crossHost) drop.add('authorization');
  hdrs = hdrs.filter(([n]) => !drop.has(n.toLowerCase()));
  const hostHeader = next.port ? `${next.hostname}:${next.port}` : next.hostname;
  const lines = [`${newMethod} ${next.pathname}${next.search} ${version}`, `Host: ${hostHeader}`, ...hdrs.map(([n, v]) => `${n}: ${v}`)];
  if (jar.size) lines.splice(2, 0, `Cookie: ${[...jar].map(([k, v]) => `${k}=${v}`).join('; ')}`);
  const body = dropBody ? '' : reqBody;
  return {
    target: { host, port, tls },
    text: lines.join('\n') + '\n\n' + body,
    url: next.href,
    method: newMethod,
    status,
    crossHost,
  };
}
