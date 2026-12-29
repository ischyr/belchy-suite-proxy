// OAuth page, Test tab: the changed versions of one authorization request, what each answer means
// (where does the server send the browser, and does a code go with it?), and what to report.
// authtest.rs only sends them. Nothing follows a redirect. No DOM in this file.

export const EVIL = 'belchy-test.invalid'; // .invalid never resolves, so no code can really leak

export const GROUPS = [
  ['redirect', 'Other addresses', 'redirect_uri on another host, a subdomain, a look-alike or this computer'],
  ['exact', 'Exact match', 'The registered address with another path, query or http://'],
  ['pkce', 'PKCE', 'Without a code_challenge, and with the weak “plain” method'],
  ['response', 'Response type', 'Tokens straight in the address (implicit flow)'],
];

const dec = (s) => { try { return decodeURIComponent(s.replace(/\+/g, ' ')); } catch { return s; } };
const rawList = (q) => q.split('&').filter(Boolean).map((p) => { const i = p.indexOf('='); return i < 0 ? [p, null] : [p.slice(0, i), p.slice(i + 1)]; });
const join = (l) => l.map(([k, v]) => (v == null ? k : `${k}=${v}`)).join('&');

/** Reads an authorization request (parameters in the address, or in a form body). null = it isn't one. */
export function readAuth(text) {
  const t = String(text || '').replace(/\r\n/g, '\n');
  const cut = t.indexOf('\n\n');
  const head = (cut < 0 ? t : t.slice(0, cut)).trimEnd();
  const body = cut < 0 ? '' : t.slice(cut + 2).trim();
  const nl = head.indexOf('\n');
  const [method, url, ...ver] = (nl < 0 ? head : head.slice(0, nl)).split(' ');
  if (!url) return null;
  const q = url.indexOf('?');
  const inUrl = /(^|&)client_id=/.test(q < 0 ? '' : url.slice(q + 1));
  if (!inUrl && !/(^|&)client_id=/.test(body)) return null;
  const list = rawList(inUrl ? url.slice(q + 1).replace(/#.*$/, '') : body);
  const params = Object.fromEntries(list.map(([k, v]) => [dec(k), dec(v || '')]));
  if (!params.response_type && !params.request_uri && !params.redirect_uri) return null;
  if (params.grant_type) return null; // a token request
  const rest = nl < 0 ? '' : head.slice(nl);
  /** The request with parameters changed: { name: value }, null removes one. `more`: appended as it is. */
  const build = (change = {}, more = '') => {
    const left = { ...change };
    const out = list.filter(([k]) => left[dec(k)] !== null).map(([k, v]) => { const n = dec(k); if (!(n in left)) return [k, v]; const nv = left[n]; delete left[n]; return [k, encodeURIComponent(nv)]; });
    for (const [k, v] of Object.entries(left)) if (v != null) out.push([k, encodeURIComponent(v)]);
    const s = join(out) + more;
    return inUrl ? `${method} ${url.slice(0, q)}?${s} ${ver.join(' ')}${rest}\n\n${body}` : `${method} ${url} ${ver.join(' ')}${rest}\n\n${s}`;
  };
  return { method, path: q < 0 ? url : url.slice(0, q), params, cookies: /\ncookie:/i.test(rest), build };
}

/** → [{ id, group, name, note, request, lands }] or { …, skip }. `lands(url)`: did the browser go where this version asked? */
export function buildVariants(auth, groups) {
  const out = [];
  const G = Object.fromEntries(GROUPS.map(([k, l]) => [k, l]));
  const add = (group, id, name, note, request, more = {}) => out.push({ id, group: G[group], name, note, request, ...more });
  const skip = (group, id, name, why) => out.push({ id, group: G[group], name, note: '', skip: why });
  const P = auth.params;
  let r = null;
  try { r = new URL(P.redirect_uri); } catch { /* custom or missing */ }
  const web = r && /^https?:$/.test(r.protocol);
  const byRef = P.request_uri || P.request;

  if (groups.has('redirect')) {
    if (byRef) skip('redirect', 'r-other', 'Another host', 'The login data is in a signed or stored request (request / request_uri), so it can’t be changed here.');
    else {
      const to = (id, name, value, host) => add('redirect', id, name, value, auth.build({ redirect_uri: value }), { lands: (u) => u.hostname === host, outside: true });
      const path = web ? r.pathname + r.search : '/callback';
      to('r-other', 'Another host', `https://${EVIL}${path}`, EVIL);
      if (web) {
        to('r-suffix', 'The host as a prefix', `https://${r.hostname}.${EVIL}${path}`, `${r.hostname}.${EVIL}`);
        to('r-user', 'The host as a user name', `https://${r.hostname}@${EVIL}${path}`, EVIL);
        to('r-back', 'Backslash trick', `https://${EVIL}\\@${r.hostname}${path}`, EVIL);
        to('r-hash', 'Fragment trick', `https://${EVIL}#@${r.hostname}${path}`, EVIL);
        if (/[a-z]/i.test(r.hostname) && r.hostname.includes('.')) add('redirect', 'r-sub', 'Any subdomain', `${r.protocol}//belchy-test.${r.host}${path}`, auth.build({ redirect_uri: `${r.protocol}//belchy-test.${r.host}${path}` }), { lands: (u) => u.hostname === `belchy-test.${r.hostname}`, sub: true });
        if (!/^(localhost|127\.)/.test(r.hostname)) add('redirect', 'r-local', 'This computer', 'http://localhost:9/callback', auth.build({ redirect_uri: 'http://localhost:9/callback' }), { lands: (u) => u.hostname === 'localhost', local: true });
      }
      if (P.redirect_uri) add('redirect', 'r-twice', 'Sent twice, the second one is ours', `redirect_uri=${P.redirect_uri} & redirect_uri=https://${EVIL}/`, auth.build({}, `&redirect_uri=${encodeURIComponent(`https://${EVIL}/`)}`), { lands: (u) => u.hostname === EVIL, outside: true });
    }
  }
  if (groups.has('exact')) {
    if (byRef || !web) skip('exact', 'x-path', 'Another path', byRef ? 'The login data is in a signed or stored request.' : 'The registered address is not a web address.');
    else {
      const base = `${r.origin}${r.pathname}`;
      const same = (u, x) => u.origin === x.origin && u.pathname === x.pathname;
      const to = (id, name, value, test) => add('exact', id, name, value, auth.build({ redirect_uri: value }), { lands: test || ((u) => same(u, new URL(value))) });
      to('x-path', 'Extra path', `${base.replace(/\/$/, '')}/belchy-test${r.search}`);
      to('x-up', 'Out of the folder with ../', `${base.replace(/\/$/, '')}/../belchy-test`, (u) => /belchy-test$/.test(u.pathname));
      to('x-query', 'Extra query', `${base}${r.search ? `${r.search}&` : '?'}belchy=1`, (u) => u.searchParams.get('belchy') === '1');
      if (r.protocol === 'https:') to('x-http', 'http:// instead of https://', `http://${r.host}${r.pathname}${r.search}`, (u) => u.protocol === 'http:' && u.host === r.host);
    }
  }
  if (groups.has('pkce')) {
    if (!P.code_challenge) skip('pkce', 'p-none', 'Without PKCE', 'The normal request already has no code_challenge.');
    else {
      add('pkce', 'p-none', 'Without PKCE', 'code_challenge and its method taken out', auth.build({ code_challenge: null, code_challenge_method: null }));
      if (/^plain$/i.test(P.code_challenge_method || 'plain')) skip('pkce', 'p-plain', 'PKCE with “plain”', 'The normal request already uses it.');
      else add('pkce', 'p-plain', 'PKCE with “plain”', 'code_challenge_method=plain: the verifier itself is in the address', auth.build({ code_challenge_method: 'plain' }));
    }
  }
  if (groups.has('response')) {
    for (const [id, v, name] of [['t-token', 'token', 'Access token in the address'], ['t-id', 'id_token', 'ID token in the address'], ['t-mix', 'code token', 'Code and token together']]) {
      if ((P.response_type || '').split(/\s+/).sort().join() === v.split(' ').sort().join()) skip('response', id, name, 'The normal request already asks for it.');
      else add('response', id, name, `response_type=${v}`, auth.build({ response_type: v, ...(v === 'token' ? {} : { nonce: P.nonce || 'belchy' }), response_mode: null }), { type: v });
    }
  }
  return out;
}

const pick = (u) => { const m = new Map(u.searchParams); for (const [k, v] of new URLSearchParams(u.hash.slice(1))) m.set(k, v); return m; };

/** Where an answer sends the browser: { url, code, token, error } or null for a page. */
export function landing(response, endpoint) {
  const text = String(response || '').replace(/\r\n/g, '\n');
  const cut = text.indexOf('\n\n');
  const head = cut < 0 ? text : text.slice(0, cut);
  const body = cut < 0 ? '' : text.slice(cut + 2);
  const loc = (/^HTTP\/\S+ 3\d\d/.test(head) && (/\nlocation:[ \t]*(.+)/i.exec(head) || [])[1]) || '';
  try {
    if (loc) {
      const url = new URL(loc.trim(), endpoint);
      const m = pick(url);
      return { url, code: m.has('code'), token: m.has('access_token') || m.has('id_token'), error: m.get('error') || '' };
    }
    // response_mode=form_post: a page that posts the code by itself
    const f = /<form[^>]*\saction\s*=\s*["']?([^"'\s>]+)/i.exec(body);
    if (f && /name\s*=\s*["']?(code|access_token|id_token)["'\s>]/i.test(body)) {
      return { url: new URL(f[1].replace(/&amp;/g, '&'), endpoint), code: /name\s*=\s*["']?code["'\s>]/i.test(body), token: /name\s*=\s*["']?(access_token|id_token)["'\s>]/i.test(body), error: '' };
    }
  } catch { /* unreadable address */ }
  return null;
}

/**
 * Reads the answers. ctx: { endpoint, redirect (registered), base (answer to the normal request), variants: Map(id → variant) }
 * → { verdict, why, leak } for one row; leak: 'code' | 'open'
 */
export function judge(row, ctx) {
  const v = ctx.variants.get(row.id || row.key) || {};
  const at = landing(row.response, ctx.endpoint);
  const base = landing(ctx.base, ctx.endpoint);
  const loggedIn = !!(base && (base.code || base.token));
  const R = (verdict, why, leak) => ({ verdict, why, leak });
  let home = null;
  try { home = new URL(ctx.redirect); } catch { /* missing */ }
  const isHome = (u) => !!home && u.protocol === home.protocol && u.host === home.host && u.pathname === home.pathname;
  const short = (u) => `${u.protocol}//${u.host}`;
  const what = (x) => (x.code && x.token ? 'a code and a token' : x.token ? 'a token' : 'a code');

  if (at && v.lands && v.lands(at.url)) {
    if (at.code || at.token) return R('accepted', `${what(at)} is sent to ${short(at.url)}${at.url.pathname}`, 'code');
    return R('accepted', `the browser is sent to ${short(at.url)}${at.error ? ` with the error “${at.error}”` : ''}`, 'open');
  }
  if (at && (isHome(at.url) || at.code || at.token || at.error)) {
    if (at.error) return R('refused', `the server answers “${at.error}”`);
    if (v.lands) return R('refused', 'sent to the registered address instead');
    if (at.code || at.token) {
      if (v.type && !at.token) return R('refused', 'only a code came back');
      return R('accepted', `${what(at)} is sent to the app`, 'code');
    }
  }
  if (row.status >= 500) return R('look', `the server failed with ${row.status}`);
  if (row.status >= 400) return R('refused', `${row.status} answer`);
  if (loggedIn) return R('refused', at ? `sent to ${at.url.pathname} without a code` : 'a page is shown instead of the app');
  // not logged in: the login page is the normal answer, so the server may still say no later
  const samePlace = at && base ? at.url.host === base.url.host && at.url.pathname === base.url.pathname : !at && !base && row.verdict === 'accepted';
  if (samePlace) return R('look', 'the login goes on as usual: finish it to see whether the code is really sent');
  return R('refused', at ? `sent to ${at.url.pathname}` : 'another page than the login');
}

/** Can answers be told apart at all? '' = yes. */
export function unusable(base, control, endpoint) {
  const b = landing(base, endpoint);
  const c = landing(control, endpoint);
  if (b && b.error) return `The normal request is already refused (“${b.error}”). Open the login again and use a fresh request.`;
  if (b && (b.code || b.token)) return '';
  if (b && c && b.url.host === c.url.host && b.url.pathname === c.url.pathname && !c.error) return 'Before the login the server gives the same answer even for an unknown app, so nothing can be told. Log in to the site first, then use the authorization request with its cookies.';
  return '';
}

export function conclusions(rows) {
  const out = [];
  const hit = (f) => rows.filter((r) => r.verdict === 'accepted' && f(r));
  const push = (list, sev, title, detail, fix) => { if (list.length) out.push({ rows: list.map((r) => r.id), sev, title, detail, fix }); };
  const exact = 'Register every redirect address in full and compare it character by character (RFC 9700, 4.1.3). Don’t redirect at all when it doesn’t match.';
  const is = (...ids) => (r) => ids.includes(r.id);
  const out_ = (r) => /^r-(other|suffix|user|back|hash|twice)$/.test(r.id);
  push(hit((r) => out_(r) && r.leak === 'code'), 'high', 'OAuth: codes are sent to any address', 'A login link with an attacker’s address in redirect_uri is accepted, and the code goes there. Whoever opens the link while logged in gives their account away.', exact);
  // an address on any host is accepted: the narrower findings below would only repeat it
  const anyHost = rows.some((r) => r.verdict === 'accepted' && r.id === 'r-other' && r.leak === 'code');
  const code = (f) => (anyHost ? [] : hit((r) => f(r) && r.leak === 'code'));
  push(hit((r) => /^[rx]-/.test(r.id) && r.leak === 'open'), 'medium', 'OAuth: redirect to an unregistered address', 'The server sends the browser to an address that was never registered (without a code). This is an open redirect on the login server, useful for phishing and for chaining.', 'Show an error page instead of redirecting when redirect_uri is not registered.');
  push(code(is('r-sub')), 'medium', 'OAuth: every subdomain is accepted', 'The code is sent to any subdomain of the app. One forgotten or taken-over subdomain, or an XSS on one, is enough to steal logins.', exact);
  push(code(is('r-local')), 'low', 'OAuth: localhost is accepted', 'The code can be sent to a program on the user’s own computer. That is normal for desktop apps, not for a web app.', 'Allow localhost only for native apps, together with PKCE.');
  push(code(is('x-path', 'x-up')), 'medium', 'OAuth: the redirect address is not compared exactly', 'Other paths of the registered host receive the code. Together with an open redirect, a page that loads other sites, or an upload folder, the code can be stolen.', exact);
  push(code(is('x-query')), 'low', 'OAuth: extra parameters in the redirect address', 'Parameters can be added to the registered address. This helps only when the app does something with them.', exact);
  push(code(is('x-http')), 'medium', 'OAuth: the code is sent over http://', 'The registered address is accepted without encryption, so the code can be read on the network.', 'Accept only https:// addresses.');
  push(hit(is('p-none')), 'medium', 'OAuth: PKCE is not required', 'The same app gets a code without a code_challenge. A stolen code can then be used by someone else, although the app itself uses PKCE.', 'Require a code_challenge from every client that is registered with PKCE, best from all.');
  push(hit(is('p-plain')), 'low', 'OAuth: PKCE method “plain” is accepted', 'With “plain”, the secret of PKCE is in the login address itself, where history, logs and other apps can read it.', 'Accept only code_challenge_method=S256.');
  push(hit(is('t-token', 't-id', 't-mix')), 'low', 'OAuth: the implicit flow is allowed', 'Tokens are handed out in the address, where the browser history, extensions and scripts of the page can read them.', 'Turn off response types that return tokens from the authorization endpoint for this app.');
  return out;
}
