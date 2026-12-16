// Grading behind the Security headers page (pure: the page collects, this decides).
// Categories: TLS, CSP, HSTS, Cookies, CORS, Framing, Other headers — each { grade, summary,
// findings: [{ sev: high|medium|low|info|ok, title, detail, fix }] }, plus an overall host grade.
import { framingVerdict } from './pocanalysis.js';

export const GRADES = ['A+', 'A', 'B', 'C', 'D', 'F'];
const SCORE = { 'A+': 100, A: 93, B: 80, C: 65, D: 50, F: 25 };
const toGrade = (s) => (s >= 97 ? 'A+' : s >= 88 ? 'A' : s >= 75 ? 'B' : s >= 60 ? 'C' : s >= 45 ? 'D' : 'F');
const worse = (a, b) => (GRADES.indexOf(a) >= GRADES.indexOf(b) ? a : b);
const f = (sev, title, detail, fix = '') => ({ sev, title, detail, fix });
const hval = (headers, name) => headers.filter(([k]) => k.toLowerCase() === name).map(([, v]) => v);

// ---------------------------------------------------------------- CSP

/** "script-src 'self' https://x; object-src 'none'" → Map(directive → [sources]) (first wins). */
export function parseCsp(value) {
  const m = new Map();
  for (const part of String(value || '').split(';')) {
    const toks = part.trim().split(/\s+/).filter(Boolean);
    if (!toks.length) continue;
    const name = toks[0].toLowerCase();
    if (!m.has(name)) m.set(name, toks.slice(1));
  }
  return m;
}

// script-src hosts that defeat an allow-list: [host, reason, wildcardOnly]
// wildcardOnly: only a wildcard (or the shared host itself) is a bypass — a site's own bucket is not
const BYPASS_HOSTS = [
  ['ajax.googleapis.com', 'hosts AngularJS: ng-app + {{constructor.constructor(…)()}} runs script', false],
  ['cdnjs.cloudflare.com', 'hosts AngularJS / Prototype gadgets that run attacker markup', false],
  ['cdn.jsdelivr.net', 'serves any file of any npm package or GitHub repo — the attacker publishes one', false],
  ['unpkg.com', 'serves any npm package — the attacker publishes one', false],
  ['raw.githubusercontent.com', 'serves files from any GitHub repository', false],
  ['gist.githubusercontent.com', 'serves any gist', false],
  ['github.io', 'anyone can publish a GitHub Pages site', true],
  ['www.google.com', 'JSONP endpoints (e.g. /complete/search?callback=)', false],
  ['accounts.google.com', 'JSONP endpoints', false],
  ['www.googletagmanager.com', 'loads any GTM container — an attacker’s container runs their code', false],
  ['www.youtube.com', 'JSONP-style endpoints', false],
  ['api-maps.yandex.ru', 'JSONP endpoints', false],
  ['connect.facebook.net', 'script gadgets / JSONP on Facebook hosts', false],
  ['storage.googleapis.com', 'anyone can upload to a Google Cloud bucket', false],
  ['googleusercontent.com', 'user-uploaded content', true],
  ['s3.amazonaws.com', 'anyone can upload to an S3 bucket (path-style URLs)', false],
  ['amazonaws.com', 'anyone can create an S3 / CloudFront origin', true],
  ['cloudfront.net', 'anyone can create a CloudFront distribution', true],
  ['azureedge.net', 'anyone can create an Azure CDN endpoint', true],
  ['blob.core.windows.net', 'anyone can create an Azure storage account', true],
  ['azurewebsites.net', 'anyone can host an Azure web app', true],
  ['herokuapp.com', 'anyone can host a Heroku app', true],
  ['firebaseapp.com', 'anyone can host a Firebase app', true],
  ['web.app', 'anyone can host a Firebase app', true],
  ['appspot.com', 'anyone can host an App Engine app', true],
  ['netlify.app', 'anyone can host a Netlify site', true],
  ['vercel.app', 'anyone can host a Vercel app', true],
  ['pages.dev', 'anyone can host a Cloudflare Pages site', true],
  ['workers.dev', 'anyone can run a Cloudflare Worker', true],
];

function sourceHost(src) {
  const s = src.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '');
  if (s.startsWith("'") || /^[a-z][a-z0-9+.-]*:$/i.test(src)) return null;
  return s.split(/[/:]/)[0].toLowerCase();
}

/** Bypass hosts a script-src source list allows: [{ source, host, why }]. */
export function cspBypassHosts(sources) {
  const out = [];
  for (const src of sources) {
    const host = sourceHost(src);
    if (!host) continue;
    const wild = host.startsWith('*.');
    const base = wild ? host.slice(2) : host;
    for (const [bh, why] of BYPASS_HOSTS) {
      // *.googleapis.com covers ajax.googleapis.com; *.s3.amazonaws.com sits under amazonaws.com
      const hit = wild ? bh === base || bh.endsWith(`.${base}`) || base.endsWith(`.${bh}`) : host === bh;
      if (hit) { out.push({ source: src, host: bh, why }); break; }
    }
  }
  return out;
}

export const STRICT_CSP = "script-src 'nonce-{RANDOM}' 'strict-dynamic' https: 'unsafe-inline'; object-src 'none'; base-uri 'none'; frame-ancestors 'self'; form-action 'self'";

/**
 * pages: [{ url, csp: [values], cspRO: [values], meta: [values], nonces: [values] }] (newest first;
 * the first is the page that was checked). Returns { grade, summary, findings, policy, directives,
 * bypasses, source }.
 */
export function evaluateCsp(pages) {
  const findings = [];
  const main = pages[0] || { csp: [], cspRO: [], meta: [] };
  const enforced = [...(main.csp || []), ...(main.meta || [])];
  const out = { grade: 'F', summary: '', findings, policy: enforced.join(' , '), directives: [], bypasses: [], source: main.csp && main.csp.length ? 'header' : main.meta && main.meta.length ? '<meta>' : 'none' };
  if (!enforced.length) {
    if (main.cspRO && main.cspRO.length) findings.push(f('high', 'Only a report-only policy', `Content-Security-Policy-Report-Only reports violations but blocks nothing: ${main.cspRO[0].slice(0, 160)}`, 'Send the same policy as Content-Security-Policy once the reports are clean.'));
    else findings.push(f('high', 'No Content-Security-Policy', 'Nothing limits where scripts load from or whether inline script runs: any HTML injection becomes XSS.', `Content-Security-Policy: ${STRICT_CSP}`));
    out.summary = 'no policy';
    return out;
  }
  // the effective directives (strictest across multiple policies is too subtle to grade: use the first full one)
  const pol = parseCsp(enforced[0]);
  out.directives = [...pol.entries()].map(([k, v]) => ({ name: k, sources: v }));
  const script = pol.get('script-src') || pol.get('script-src-elem') || pol.get('default-src');
  const scriptFrom = pol.has('script-src') ? 'script-src' : pol.has('script-src-elem') ? 'script-src-elem' : pol.has('default-src') ? 'default-src' : null;
  const lc = (script || []).map((s) => s.toLowerCase());
  const nonce = lc.some((s) => s.startsWith("'nonce-"));
  const hash = lc.some((s) => /^'sha(256|384|512)-/.test(s));
  const strictDynamic = lc.includes("'strict-dynamic'");
  let score = 95;
  if (!script) {
    findings.push(f('high', 'No script-src or default-src', 'The policy does not restrict scripts at all.', `Add script-src: ${STRICT_CSP}`));
    score = 45;
  } else {
    if (lc.includes("'unsafe-inline'") && !nonce && !hash) {
      findings.push(f('high', `${scriptFrom} allows 'unsafe-inline'`, 'Inline <script> and on* handlers run: an injected <script>alert(1)</script> executes, so the policy does not stop XSS.', "Remove 'unsafe-inline'; give your own scripts a per-response nonce (script-src 'nonce-…' 'strict-dynamic')."));
      score = Math.min(score, 50);
    } else if (lc.includes("'unsafe-inline'")) {
      findings.push(f('info', "'unsafe-inline' next to a nonce / hash", "Browsers that understand nonces ignore 'unsafe-inline' — it is only a fallback for very old ones.", ''));
    }
    if (lc.includes("'unsafe-eval'")) {
      findings.push(f('medium', `${scriptFrom} allows 'unsafe-eval'`, 'eval(), new Function() and string setTimeout run: DOM XSS sinks and template injection reach code execution.', "Remove 'unsafe-eval' (rewrite code that builds functions from strings)."));
      score = Math.min(score, 70);
    }
    const loose = lc.filter((s) => s === '*' || s === 'http:' || s === 'https:' || s === 'data:' || s === 'blob:' || s === 'http://*' || s === 'https://*');
    if (loose.length && !(strictDynamic && (nonce || hash))) {
      findings.push(f('high', `${scriptFrom} allows ${loose.join(' ')}`, `${loose.includes('data:') ? 'data: URLs let an injected <script src="data:…"> run.' : 'Scripts load from any host, so the attacker hosts their own.'}`, `Drop ${loose.join(' ')} from ${scriptFrom}; use nonces with 'strict-dynamic'.`));
      score = Math.min(score, 50);
    }
    if (strictDynamic && !(nonce || hash)) findings.push(f('medium', "'strict-dynamic' without a nonce or hash", "'strict-dynamic' only trusts scripts loaded by a nonced / hashed script: with neither, no script is trusted (or old browsers fall back to the allow-list).", "Add a per-response 'nonce-…' to the script tags and to script-src."));
    const bypasses = strictDynamic && (nonce || hash) ? [] : cspBypassHosts(script);
    out.bypasses = bypasses;
    if (bypasses.length) {
      findings.push(f('high', `Allow-listed host${bypasses.length > 1 ? 's' : ''} that bypass the policy`, bypasses.map((b) => `${b.source} — ${b.why}`).join('; '), 'Remove these hosts from script-src, or switch to nonces + \'strict-dynamic\' (host allow-lists are then ignored).'));
      score = Math.min(score, 60);
    } else if (!nonce && !hash && lc.some((s) => sourceHost(s))) {
      findings.push(f('low', 'Host allow-list instead of nonces', 'Allow-lists tend to grow bypassable entries (JSONP endpoints, CDNs, user content); nonce-based policies do not depend on them.', `Move to: ${STRICT_CSP}`));
      score = Math.min(score, 85);
    }
    if (pol.has('script-src') && !nonce && !hash && !lc.includes("'unsafe-inline'") && !loose.length && !bypasses.length) {
      findings.push(f('ok', 'Inline script blocked', `${scriptFrom} has no 'unsafe-inline', no wildcard and no known bypass host.`));
    }
    if ((nonce || hash) && strictDynamic) findings.push(f('ok', 'Strict (nonce / hash + strict-dynamic) policy', 'The recommended modern CSP: injected scripts have no valid nonce.'));
  }
  const objectSrc = pol.get('object-src') || pol.get('default-src');
  if (!objectSrc || !objectSrc.map((s) => s.toLowerCase()).includes("'none'")) {
    findings.push(f('medium', "object-src is not 'none'", '<object> / <embed> plugins can load content that runs script in the page origin on old browsers and PDF viewers.', "Add object-src 'none'."));
    score = Math.min(score, 85);
  }
  if (!pol.has('base-uri')) {
    findings.push(f(nonce ? 'medium' : 'low', 'No base-uri', `An injected <base href="https://attacker/"> re-points every relative script URL${nonce ? ' — including nonced ones' : ''}.`, "Add base-uri 'none' (or 'self')."));
    score = Math.min(score, nonce ? 85 : 90);
  }
  if (!pol.has('form-action')) findings.push(f('low', 'No form-action', 'Injected forms can post credentials to any host.', "Add form-action 'self'."));
  if (!pol.has('frame-ancestors')) findings.push(f('info', 'No frame-ancestors', 'Framing is then controlled by X-Frame-Options only (see Framing).', "Add frame-ancestors 'self' (or 'none')."));
  if (!pol.has('report-uri') && !pol.has('report-to')) findings.push(f('info', 'No reporting', 'Violations are not reported, so you do not see attacks or breakage.', 'Add report-to (or report-uri) pointing at a collector.'));
  if (main.meta && main.meta.length && !(main.csp && main.csp.length)) findings.push(f('info', 'Policy set in <meta>', 'In <meta> browsers ignore frame-ancestors, report-uri and sandbox, and the policy only applies after the tag is parsed.', 'Send it as an HTTP header.'));
  // nonce reuse across responses (a static nonce is as good as none)
  const seen = new Map();
  for (const p of pages) for (const n of p.nonces || []) seen.set(n, (seen.get(n) || 0) + 1);
  const reused = [...seen.entries()].filter(([, c]) => c > 1);
  if (reused.length) {
    findings.push(f('high', 'The CSP nonce does not change', `Nonce ${reused[0][0]} appears in ${reused[0][1]} responses: an attacker reads it once and reuses it in their injected script.`, 'Generate a fresh random nonce (≥ 128 bits) for every response.'));
    score = Math.min(score, 50);
  }
  const shortNonce = [...seen.keys()].find((n) => n.length < 16);
  if (shortNonce) findings.push(f('medium', 'Short nonce', `Nonce "${shortNonce}" is only ${shortNonce.length} characters: it should be unguessable (≥ 128 bits, ~22 base64 characters).`, 'Use 16 random bytes, base64-encoded.'));
  const missing = pages.slice(1).filter((p) => p.html && !(p.csp && p.csp.length) && !(p.meta && p.meta.length));
  if (missing.length) {
    findings.push(f('medium', `${missing.length} HTML page${missing.length > 1 ? 's' : ''} without a policy`, `In History: ${missing.slice(0, 3).map((p) => p.url).join(', ')}${missing.length > 3 ? ' …' : ''} — an injection there is not covered.`, 'Send the policy on every HTML response (set it in the web server / middleware, not per page).'));
    score = Math.min(score, 75);
  }
  if (score >= 95 && pol.has('report-to')) score = 100;
  out.grade = toGrade(score);
  out.summary = findings.filter((x) => x.sev === 'high').map((x) => x.title)[0] || (score >= 88 ? 'strict policy' : 'policy with gaps');
  return out;
}

// ---------------------------------------------------------------- HSTS

/** https: was the page HTTPS; headers of that page; httpRedirect: { status, location } of http:// (or null). */
export function evaluateHsts({ https, headers, httpRedirect }) {
  const findings = [];
  if (!https) {
    findings.push(f('high', 'Served over plain HTTP', 'Credentials and cookies travel unencrypted; HSTS cannot apply without HTTPS.', 'Serve the site over HTTPS and redirect http:// to it.'));
    return { grade: 'F', summary: 'no HTTPS', findings };
  }
  if (httpRedirect) {
    const toHttps = httpRedirect.status >= 300 && httpRedirect.status < 400 && /^https:/i.test(httpRedirect.location || '');
    if (toHttps) findings.push(f('ok', 'http:// redirects to https://', `${httpRedirect.status} → ${httpRedirect.location}`));
    else if (httpRedirect.status) findings.push(f('medium', 'http:// does not redirect to https://', `http:// answered ${httpRedirect.status}${httpRedirect.location ? ` → ${httpRedirect.location}` : ''}: a user typing the address stays on plain HTTP.`, 'Answer every http:// request with 301 to the https:// URL.'));
  }
  const v = hval(headers, 'strict-transport-security')[0];
  if (!v) {
    findings.push(f('high', 'No Strict-Transport-Security', 'The first visit (or any http:// link) can be downgraded and intercepted (SSL stripping).', 'Strict-Transport-Security: max-age=31536000; includeSubDomains; preload'));
    return { grade: 'F', summary: 'missing', findings };
  }
  const maxAge = +((/max-age\s*=\s*"?(\d+)/i.exec(v) || [])[1] || 0);
  const sub = /includesubdomains/i.test(v);
  const pre = /preload/i.test(v);
  let grade;
  if (maxAge === 0) {
    grade = 'F';
    findings.push(f('high', 'HSTS disabled (max-age=0)', 'max-age=0 tells browsers to forget HSTS.', 'Set max-age=31536000.'));
  } else if (maxAge < 15768000) {
    grade = 'C';
    findings.push(f('medium', 'Short HSTS max-age', `max-age=${maxAge} (${Math.round(maxAge / 86400)} days): protection lapses quickly; preload needs ≥ 1 year.`, 'Set max-age=31536000 (1 year).'));
  } else if (maxAge < 31536000) {
    grade = 'B';
    findings.push(f('low', 'HSTS max-age under a year', `max-age=${maxAge} (${Math.round(maxAge / 86400)} days).`, 'Set max-age=31536000 (1 year).'));
  } else grade = sub && pre ? 'A+' : 'A';
  if (!sub) findings.push(f('low', 'No includeSubDomains', 'Subdomains (and cookies scoped to the parent domain) can still be reached over HTTP.', 'Add includeSubDomains once every subdomain serves HTTPS.'));
  if (sub && !pre && maxAge >= 31536000) findings.push(f('info', 'Not preload-ready', 'Without preload, the very first visit is still unprotected.', 'Add preload and submit the domain at hstspreload.org.'));
  if (grade === 'A' || grade === 'A+') findings.unshift(f('ok', 'HSTS enabled', v));
  return { grade, summary: `max-age=${maxAge}${sub ? ' · includeSubDomains' : ''}${pre ? ' · preload' : ''}`, findings };
}

// ---------------------------------------------------------------- cookies

const SESSION_NAME = /sess|sid\b|^sid|auth|token|jwt|login|remember|jsessionid|phpsessid|asp\.net|aspxauth|connect\.sid|laravel|csrf|xsrf|identity|account|user/i;

/** Parses one Set-Cookie value. */
export function parseSetCookie(v) {
  const [nv, ...attrs] = String(v).split(';');
  const eq = nv.indexOf('=');
  const c = { name: (eq === -1 ? nv : nv.slice(0, eq)).trim(), secure: false, httponly: false, samesite: '', domain: '', path: '', expiresDays: null, raw: v };
  for (const a of attrs) {
    const [k, ...rest] = a.split('=');
    const key = k.trim().toLowerCase();
    const val = rest.join('=').trim();
    if (key === 'secure') c.secure = true;
    else if (key === 'httponly') c.httponly = true;
    else if (key === 'samesite') c.samesite = val ? val[0].toUpperCase() + val.slice(1).toLowerCase() : '';
    else if (key === 'domain') c.domain = val.replace(/^\./, '').toLowerCase();
    else if (key === 'path') c.path = val;
    else if (key === 'max-age') c.expiresDays = +val <= 0 ? -1 : Math.round(+val / 86400); // ≤ 0 deletes the cookie
    else if (key === 'expires' && c.expiresDays == null) { const t = Date.parse(val); if (!Number.isNaN(t)) c.expiresDays = Math.round((t - Date.now()) / 86400000); }
  }
  return c;
}

/** setCookies: raw Set-Cookie values (newest first); https: site served over HTTPS. */
export function evaluateCookies(setCookies, { https = true, host = '' } = {}) {
  const byName = new Map();
  for (const v of setCookies) { const c = parseSetCookie(v); if (c.name && !byName.has(c.name)) byName.set(c.name, c); }
  const cookies = [...byName.values()].filter((c) => !(c.expiresDays != null && c.expiresDays < 0)); // deletions
  const findings = [];
  if (!cookies.length) return { grade: 'n/a', summary: 'no cookies seen', findings, cookies: [] };
  let score = 100;
  for (const c of cookies) {
    c.session = SESSION_NAME.test(c.name);
    c.issues = [];
    if (https && !c.secure) {
      c.issues.push('no Secure');
      findings.push(f(c.session ? 'high' : 'low', `${c.name}: no Secure flag`, `The cookie is also sent over plain HTTP${c.session ? ' — a network attacker steals the session' : ''}.`, `Set-Cookie: ${c.name}=…; Secure`));
      score = Math.min(score, c.session ? 40 : 85);
    }
    if (!c.httponly && c.session) {
      c.issues.push('no HttpOnly');
      findings.push(f('medium', `${c.name}: no HttpOnly`, 'JavaScript can read it: any XSS steals the session.', `Set-Cookie: ${c.name}=…; HttpOnly`));
      score = Math.min(score, 65);
    }
    if (c.samesite === 'None') {
      c.issues.push('SameSite=None');
      findings.push(f(c.session ? 'medium' : 'low', `${c.name}: SameSite=None`, 'Sent on cross-site requests: CSRF and cross-site framing ride this cookie.', `Use SameSite=Lax (or Strict) unless the cookie must be sent cross-site.`));
      score = Math.min(score, c.session ? 70 : 90);
    } else if (!c.samesite) {
      c.issues.push('no SameSite');
      findings.push(f('low', `${c.name}: no SameSite`, 'Chrome treats it as Lax, but Safari and older browsers send it on cross-site requests.', `Set-Cookie: ${c.name}=…; SameSite=Lax`));
      score = Math.min(score, 88);
    }
    if (c.name.startsWith('__Host-') && (!c.secure || c.domain || c.path !== '/')) { c.issues.push('bad __Host- prefix'); findings.push(f('medium', `${c.name}: invalid __Host- cookie`, '__Host- requires Secure, Path=/ and no Domain — browsers reject it as set.', 'Set Secure; Path=/ and drop Domain.')); }
    if (c.name.startsWith('__Secure-') && !c.secure) { c.issues.push('bad __Secure- prefix'); findings.push(f('medium', `${c.name}: invalid __Secure- cookie`, '__Secure- requires the Secure flag.', 'Add Secure.')); }
    if (c.domain && host && c.domain !== host.toLowerCase() && c.session) { c.issues.push(`Domain=${c.domain}`); findings.push(f('low', `${c.name}: scoped to ${c.domain}`, `Sent to every subdomain of ${c.domain}: one compromised or taken-over subdomain receives the session.`, 'Leave Domain out (host-only cookie) or use the __Host- prefix.')); }
    if (c.session && c.expiresDays != null && c.expiresDays > 366) { c.issues.push(`lives ${c.expiresDays} days`); findings.push(f('low', `${c.name}: long-lived session cookie`, `Expires in ${c.expiresDays} days.`, 'Keep session cookies short-lived (or session-only).')); }
  }
  const sessions = cookies.filter((c) => c.session);
  if (score === 100) findings.unshift(f('ok', 'Cookies are well flagged', `${cookies.length} cookie${cookies.length > 1 ? 's' : ''}${sessions.length ? `, session: ${sessions.map((c) => c.name).join(', ')}` : ''} — Secure, HttpOnly and SameSite where it matters.`));
  return { grade: toGrade(score), summary: `${cookies.length} cookie${cookies.length > 1 ? 's' : ''}${findings.some((x) => x.sev === 'high') ? ' · session exposed' : ''}`, findings, cookies };
}

// ---------------------------------------------------------------- CORS

/** probes: [{ url, origin, status, acao, acac }] (arbitrary + null origins); seenAcao: ACAO values in History. */
export function evaluateCors(probes, seenAcao = []) {
  const findings = [];
  let grade = 'A';
  for (const p of probes) {
    if (!p.acao) continue;
    const creds = String(p.acac || '').toLowerCase() === 'true';
    if (p.acao === p.origin && p.origin !== 'null') {
      grade = worse(grade, creds ? 'F' : 'C');
      findings.push(f(creds ? 'high' : 'medium', `Arbitrary origin reflected${creds ? ' with credentials' : ''}`, `${p.url}: Origin ${p.origin} → Access-Control-Allow-Origin: ${p.acao}${creds ? ', Allow-Credentials: true — any site reads the victim’s authenticated responses' : ''}.`, 'Check the Origin against a fixed allow-list; never echo it back.'));
    } else if (p.acao === 'null') {
      grade = worse(grade, creds ? 'F' : 'C');
      findings.push(f(creds ? 'high' : 'medium', `"null" origin allowed${creds ? ' with credentials' : ''}`, `${p.url}: a sandboxed iframe (Origin: null) is trusted.`, 'Never allow the null origin.'));
    } else if (p.acao === '*') {
      grade = worse(grade, 'B');
      findings.push(f('info', 'Access-Control-Allow-Origin: *', `${p.url}: readable by any site (browsers drop credentials with *): fine for public data only.`, 'Use * only on public, unauthenticated resources.'));
    }
  }
  for (const v of seenAcao) {
    if (v.acao === '*' && String(v.acac).toLowerCase() === 'true') findings.push(f('low', 'ACAO * with credentials', `${v.url}: browsers refuse this combination — misconfigured, check what the code means to allow.`, 'Pick explicit origins.'));
  }
  if (!findings.length) findings.push(f('ok', 'No permissive CORS', probes.length ? `Origins ${[...new Set(probes.map((p) => p.origin))].join(', ')} were not allowed.` : 'Not probed.'));
  return { grade: probes.length ? grade : 'n/a', summary: findings[0].title, findings };
}

// ---------------------------------------------------------------- framing + other headers

export function evaluateFraming(responseText) {
  const v = framingVerdict(responseText);
  const grade = v.verdict === 'blocked' ? 'A' : v.verdict === 'sameorigin' ? 'A' : v.verdict === 'not-html' ? 'n/a' : 'F';
  const sevOf = (lvl) => (lvl === 'bad' ? 'medium' : lvl === 'ok' ? 'ok' : lvl === 'warn' ? 'low' : 'info');
  return {
    grade,
    summary: { blocked: 'cannot be framed', sameorigin: 'same origin only', framable: 'framable', sandbox: 'framable (sandbox defeats the buster)', 'not-html': 'not HTML' }[v.verdict],
    findings: v.notes.map(([lvl, t]) => f(sevOf(lvl), t.split(':')[0].slice(0, 70), t, grade === 'F' ? "X-Frame-Options: DENY (or Content-Security-Policy: frame-ancestors 'self')" : '')),
  };
}

export function evaluateOther(headers) {
  const findings = [];
  let score = 100;
  const one = (n) => hval(headers, n)[0];
  if (!/nosniff/i.test(one('x-content-type-options') || '')) { findings.push(f('low', 'No X-Content-Type-Options: nosniff', 'Browsers may sniff a response into HTML / script (uploads served as text/plain become XSS).', 'X-Content-Type-Options: nosniff')); score -= 12; }
  const rp = one('referrer-policy');
  if (!rp) { findings.push(f('low', 'No Referrer-Policy', 'Full URLs (with tokens in the query) leak to other sites in the Referer header; browsers default to strict-origin-when-cross-origin.', 'Referrer-Policy: strict-origin-when-cross-origin')); score -= 8; } else if (/unsafe-url|no-referrer-when-downgrade/i.test(rp)) { findings.push(f('low', `Referrer-Policy: ${rp}`, 'Leaks full URLs cross-site.', 'Referrer-Policy: strict-origin-when-cross-origin')); score -= 8; }
  if (!one('permissions-policy')) { findings.push(f('info', 'No Permissions-Policy', 'Camera, microphone, geolocation… are not explicitly disabled for embedded content.', 'Permissions-Policy: camera=(), microphone=(), geolocation=()')); score -= 4; }
  if (!one('cross-origin-opener-policy')) findings.push(f('info', 'No Cross-Origin-Opener-Policy', 'Pages opened by other sites keep a window handle to this one (XS-Leaks, tabnabbing).', 'Cross-Origin-Opener-Policy: same-origin'));
  const xxss = one('x-xss-protection');
  if (xxss && /^\s*1/.test(xxss)) findings.push(f('info', `X-XSS-Protection: ${xxss}`, 'The XSS auditor is gone from modern browsers; in old ones it could be abused to remove page scripts.', 'X-XSS-Protection: 0 (or drop it) and rely on CSP.'));
  const leaks = [['server', one('server')], ['x-powered-by', one('x-powered-by')], ['x-aspnet-version', one('x-aspnet-version')], ['x-aspnetmvc-version', one('x-aspnetmvc-version')]].filter(([, v]) => v && /\d/.test(v));
  for (const [n, v] of leaks) { findings.push(f('low', `Version disclosed: ${n}`, `${n}: ${v} — tells an attacker which known vulnerabilities to try.`, `Remove the version from ${n} (e.g. server_tokens off / ServerTokens Prod / removeServerHeader).`)); score -= 6; }
  if (!findings.length) findings.push(f('ok', 'All recommended headers present', 'nosniff, Referrer-Policy and Permissions-Policy are set; no versions disclosed.'));
  return { grade: toGrade(score), summary: `${findings.filter((x) => x.sev !== 'ok' && x.sev !== 'info').length} missing / weak`, findings };
}

// ---------------------------------------------------------------- TLS

const groupOn = (t, id) => (t.groups || []).find((g) => g.id === id && g.on.length);
const protoYes = (t, n) => (t.protocols || []).some((p) => p.name === n && p.supported === true);

/** Fix hints by server software (from the Server header). */
function tlsFix(server, what) {
  const s = String(server || '').toLowerCase();
  const tips = {
    protocols: { nginx: 'ssl_protocols TLSv1.2 TLSv1.3;', apache: 'SSLProtocol -all +TLSv1.2 +TLSv1.3', iis: 'Disable SSL 3.0 / TLS 1.0 / 1.1 under HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols (or IIS Crypto)', default: 'Allow TLS 1.2 and 1.3 only.' },
    ciphers: { nginx: 'ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;', apache: 'SSLCipherSuite ECDHE+AESGCM:ECDHE+CHACHA20  (and SSLHonorCipherOrder off)', iis: 'Remove the weak suites from the SSL Cipher Suite Order group policy (or IIS Crypto “Best Practices”).', default: 'Offer ECDHE suites with AES-GCM or ChaCha20 only (Mozilla “intermediate” profile).' },
  };
  const k = s.includes('nginx') ? 'nginx' : s.includes('apache') ? 'apache' : s.includes('iis') || s.includes('microsoft') ? 'iis' : 'default';
  return tips[what][k];
}

/** t: tls_scan result; hsts: the HSTS evaluation (A+ needs ≥ 6 months); server: Server header. */
export function evaluateTls(t, { hsts = null, server = '' } = {}) {
  const findings = [];
  if (!t || t.error) return { grade: 'n/a', summary: t ? t.error : 'not scanned', findings: t ? [f('info', 'TLS scan failed', t.error)] : [] };
  let cap = 'A';
  const capAt = (g) => { cap = worse(cap, g); };
  if (protoYes(t, 'SSLv3')) { capAt('F'); findings.push(f('high', 'SSLv3 enabled', 'POODLE: an attacker in the network path decrypts cookies.', tlsFix(server, 'protocols'))); }
  for (const [id, sev, g, why] of [['null', 'high', 'F', 'no encryption at all'], ['anon', 'high', 'F', 'no server authentication: trivial man-in-the-middle'], ['export', 'high', 'F', 'FREAK / Logjam: broken in minutes'], ['des', 'high', 'F', '56-bit keys'], ['rc4', 'high', 'C', 'RC4 biases let an attacker recover cookies'], ['3des', 'medium', 'B', 'SWEET32: 64-bit blocks, long connections leak data']]) {
    const gg = groupOn(t, id);
    if (gg) { capAt(g); findings.push(f(sev, `${gg.name} cipher suites accepted`, `${why} — on ${gg.on.join(', ')} (e.g. ${gg.example}).`, tlsFix(server, 'ciphers'))); }
  }
  const old = ['TLS 1.0', 'TLS 1.1'].filter((n) => protoYes(t, n));
  if (old.length) { capAt('B'); findings.push(f('medium', `${old.join(' and ')} enabled`, 'Deprecated (RFC 8996): weak hashes and CBC padding attacks; browsers dropped them in 2020.', tlsFix(server, 'protocols'))); }
  if (!protoYes(t, 'TLS 1.2') && !protoYes(t, 'TLS 1.3')) { capAt('F'); findings.push(f('high', 'Neither TLS 1.2 nor 1.3', 'Modern browsers cannot connect securely.', tlsFix(server, 'protocols'))); }
  if (!protoYes(t, 'TLS 1.3')) findings.push(f('info', 'No TLS 1.3', 'TLS 1.3 is faster and removes legacy cryptography.', 'Enable TLS 1.3.'));
  const rsa = groupOn(t, 'rsa');
  if (rsa) findings.push(f('low', 'Suites without forward secrecy', `Static RSA key exchange on ${rsa.on.join(', ')} (e.g. ${rsa.example}): a stolen server key decrypts recorded traffic.`, tlsFix(server, 'ciphers')));
  if (!groupOn(t, 'aead') && !(t.tls13_suites || []).length) { capAt('B'); findings.push(f('medium', 'No AEAD + forward secrecy suite', 'Only CBC or static-RSA suites are available.', tlsFix(server, 'ciphers'))); }
  if (t.secure_reneg === false) { capAt('B'); findings.push(f('medium', 'No secure renegotiation', 'The server does not support RFC 5746: renegotiation-based injection.', 'Update the TLS library / enable secure renegotiation.')); }
  const c = t.cert;
  if (c) {
    if (c.expired) { capAt('F'); findings.push(f('high', 'Certificate expired', `Expired ${c.not_after}.`, 'Renew the certificate.')); } else if (c.days_left < 30) findings.push(f('medium', `Certificate expires in ${c.days_left} days`, `Not after ${c.not_after}.`, 'Renew it (automate with ACME).'));
    if (!c.name_match) { capAt('F'); findings.push(f('high', 'Certificate does not match the host', `Issued for ${[c.subject, ...c.sans].filter(Boolean).slice(0, 4).join(', ')}.`, 'Install a certificate whose SAN covers this host name.')); }
    if (!c.trusted && !c.expired) { capAt('F'); findings.push(f('high', c.self_signed ? 'Self-signed certificate' : 'Certificate not trusted', `${c.trust_error || 'unknown issuer'} (checked against the public root store — an internal CA trusted by your company’s machines would fail here too).`, 'Use a certificate from a public CA, and send the full chain (leaf + intermediates).')); }
    if (/^RSA (\d+)/.test(c.key) && +RegExp.$1 < 2048) { capAt('B'); findings.push(f('medium', `Weak key: ${c.key}`, 'RSA keys below 2048 bits are breakable.', 'Re-issue with RSA 2048+ or EC P-256.')); }
    if (/SHA1|MD5/.test(c.sig_alg)) { capAt('F'); findings.push(f('high', `Weak certificate signature: ${c.sig_alg}`, 'Browsers reject SHA-1 / MD5 certificate signatures.', 'Re-issue with SHA-256.')); }
  } else findings.push(f('info', 'No certificate read', 'The certificate could not be read.'));
  let grade = cap;
  if (grade === 'A' && hsts && (hsts.grade === 'A' || hsts.grade === 'A+')) grade = 'A+';
  if (!findings.some((x) => ['high', 'medium'].includes(x.sev))) findings.unshift(f('ok', 'Strong TLS configuration', `${(t.protocols || []).filter((p) => p.supported).map((p) => p.name).join(', ')}${c ? ` · ${c.key} · ${c.sig_alg}` : ''}${t.alpn ? ` · ALPN ${t.alpn}` : ''}`));
  const protos = (t.protocols || []).filter((p) => p.supported).map((p) => p.name.replace('TLS ', '')).join('/');
  return { grade, summary: `TLS ${protos}${c ? ` · ${c.key}` : ''}`, findings };
}

// ---------------------------------------------------------------- overall

const WEIGHT = { tls: 25, csp: 20, hsts: 15, cookies: 15, framing: 10, cors: 10, other: 5 };

export function overallGrade(cats) {
  let sum = 0;
  let w = 0;
  let worst = 'A+';
  for (const [k, c] of Object.entries(cats)) {
    if (!c || !(c.grade in SCORE)) continue;
    sum += SCORE[c.grade] * WEIGHT[k];
    w += WEIGHT[k];
    worst = worse(worst, c.grade);
  }
  if (!w) return 'n/a';
  let g = toGrade(sum / w);
  // one F (an exploitable hole) cannot be averaged away: at most two steps above the worst
  const cap = GRADES[Math.max(0, GRADES.indexOf(worst) - 2)];
  return worse(g, cap);
}

/** All findings of a host, worst first (for issues / export). */
export function allFindings(cats) {
  const rank = { high: 0, medium: 1, low: 2, info: 3, ok: 4 };
  return Object.entries(cats).flatMap(([k, c]) => (c ? c.findings.map((x) => ({ ...x, cat: k })) : [])).sort((a, b) => rank[a.sev] - rank[b.sev]);
}

/** Nonces of a page: from the CSP header values and script tags. */
export function noncesOf(cspValues, html) {
  const out = new Set();
  for (const v of cspValues || []) for (const m of String(v).matchAll(/'nonce-([^']+)'/g)) out.add(m[1]);
  for (const m of String(html || '').matchAll(/<script[^>]*\snonce=["']?([^"'\s>]+)/gi)) out.add(m[1]);
  return [...out];
}

/** <meta http-equiv="Content-Security-Policy" content="…"> policies in an HTML body. */
export function metaCsp(html) {
  const out = [];
  for (const m of String(html || '').matchAll(/<meta[^>]+http-equiv\s*=\s*["']?content-security-policy["']?[^>]*>/gi)) {
    const c = /content\s*=\s*"([^"]*)"|content\s*=\s*'([^']*)'/i.exec(m[0]);
    if (c) out.push(c[1] || c[2]);
  }
  return out;
}
