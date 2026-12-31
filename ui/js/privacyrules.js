// What the privacy screen hides in a piece of text: client addresses, names, cookies, tokens and
// personal details. Pure functions (no page, no imports), so they can be tested on their own.
//
//   const rules = createRules();
//   rules.addHosts(['shop.acme.com']); rules.setNames(['ACME web app']);
//   rules.find('Host: shop.acme.com')  →  [[6, 19]]

/** Names of parameters, headers, JSON keys and form fields whose value is nobody else's business. */
const KEY_RE = /token|passw|passphrase|pwd|secret|sess(?!ment)|(^|[^a-z])sid$|api[-_]?key|access[-_]?key|private[-_]?key|jwt|csrf|xsrf|otp|signature|credential|assertion|e-?mail|phone|mobile|(first|last|full|sur|nick|middle|given|family|display|customer|holder|account)[-_ ]?name|user(name|[-_]?id|[-_]?name)?$|login$|address|street|zip|postal|iban|card[-_]?(no|num)|ssn|cnp|birth|(^|[^a-z])dob$|(^|[^a-z])auth$|authorization|cookie/i;
/** In JSON and XML a plain "name" is usually a person or a client. */
const isKey = (k, plainName) => KEY_RE.test(k) || (plainName && /^name$/i.test(k));

const HEADER_RE = /^([ \t]*)([\w-]{3,40})(:[ \t]*)(\S.*)$/gm;
const HEADER_KEY = /^(cookie|set-cookie|authorization|proxy-authorization|x-forwarded-for|x-real-ip|true-client-ip|cf-connecting-ip|forwarded|from|.*(token|api-?key|secret|session|csrf|xsrf|jwt|credential|signature|user-?(id|name)|e-?mail).*)$/i;
const PAIR_RE = /(?<![\w.\-[\]%$])([\w.\-[\]%$]{2,60})=("[^"\n]*"|[^&\s;,"'<>]+)/g;
const JSON_RE = /\\?"([\w.\-$ ]{2,60})\\?"\s{0,20}:\s{0,20}(?:\\"((?:[^"\\\n]|\\[^"\n])*)|"((?:[^"\\\n]|\\.)*)|(-?\d[\d.]*))/g;
const XML_RE = /<([\w:.-]{2,60})(?:\s[^<>]*)?>([^<>\n]{1,400})<\//g;
const FIELD_RE = /\bname=["']?([\w.\-[\]]{2,60})["']?[^<>]{0,300}?\bvalue=(["'])(.*?)\2/gi;
const SHAPES = [
  /\beyJ[\w-]{6,}(?:\.[\w-]*){1,4}/g, // JWT
  /\b(?:bearer|basic|digest|negotiate)\s+([\w+/=.~-]{8,})/gi,
  /\b(?:gh[opsru]_|github_pat_|glpat-|sk-|sk_live_|pk_live_|rk_live_|xox[abeoprs]-|AKIA|ASIA|AIza|ya29\.|SG\.)[\w.-]{10,}/g,
  /(?<![\w.+-])[\w.+-]{1,64}(?:@|%40)[\w-]+(?:\.[\w-]+)+/g, // e-mail
  /\b(?:[0-9a-f]{0,4}:){3,7}[0-9a-f]{1,4}\b/gi, // IPv6
];
const LONG_RE = /[A-Za-z0-9+_=%~-]{24,}/g;
const TOKEN_RE = /[A-Za-z0-9\u00c0-\uffef](?:[\w.\u00c0-\uffef-]*[A-Za-z0-9\u00c0-\uffef])?/g;
const URL_RE = /\b(?:https?|wss?|ftp|ldaps?|mongodb(?:\+srv)?):(?:\\?\/){2}((?:[^\s/"'<>\\@]{0,200}@)?)([\w.-]+|\[[0-9a-f:.]+\])/gi;

/** Belchy itself, this computer and well-known references: nobody's address. */
const PUBLIC = new Set(['localhost', '127.0.0.1', '0.0.0.0', 'belchy', 'belchy.local', 'w3.org', 'owasp.org', 'portswigger.net', 'github.com', 'mitre.org', 'nist.gov', 'mozilla.org', 'schema.org', 'example.com', 'example.org', 'example.net', 'ietf.org', 'rfc-editor.org', 'cwe.org', 'cve.org', 'mongodb.com']);
/** Second-level parts of country domains: "acme.co.uk" belongs to "acme". */
const SECOND = new Set(['co', 'com', 'org', 'net', 'gov', 'edu', 'ac', 'gob', 'gouv', 'ltd', 'nhs', 'or', 'ne', 'go']);
/** Too general to be a client's name when it is the first part of a domain. */
const COMMON = new Set(['test', 'demo', 'shop', 'store', 'mail', 'cloud', 'online', 'portal', 'login', 'google', 'gstatic', 'googleapis', 'cloudflare', 'cloudfront', 'amazonaws', 'microsoft', 'windows', 'mozilla', 'firefox', 'facebook', 'local', 'localhost', 'internal', 'example', 'web', 'website', 'server', 'proxy', 'application', 'project', 'request', 'response', 'history', 'admin', 'administrator', 'user', 'guest', 'customer', 'manager', 'editor', 'owner', 'member', 'root', 'temporary project']);

const isIp = (s) => /^\d{1,3}(\.\d{1,3}){3}$/.test(s) && s.split('.').every((n) => +n < 256);

/** "api.shop.acme.co.uk" → "acme.co.uk" (a good guess, without the public suffix list). */
export function siteOf(host) {
  if (isIp(host)) return host;
  const p = host.split('.');
  if (p.length < 3) return host;
  return p.slice(p[p.length - 1].length === 2 && SECOND.has(p[p.length - 2]) ? -3 : -2).join('.');
}

/** Hosts named in Intercept rules ("host:*.acme.com,pay.acme.com"): perhaps nobody went there yet. */
export function hostsInRules(list) {
  const out = [];
  for (const { filter } of list || []) {
    for (const m of String(filter).matchAll(/(?<!\w)(?:host:|url:(?=\S*:\/\/))("[^"]*"|\S+)/gi)) {
      for (const h of m[1].replace(/\\\./g, '.').replace(/(\w)\/.*$/, '$1').match(/[\w-]+(?:\.[\w-]+)+/g) || []) if (/[a-z]$|^[\d.]+$/i.test(h)) out.push(h);
    }
  }
  return out;
}

/** Overlapping or touching ranges become one. */
function merge(r) {
  if (r.length < 2) return r;
  r.sort((a, b) => a[0] - b[0]);
  const out = [r[0]];
  for (const x of r) {
    const last = out[out.length - 1];
    if (x[0] <= last[1]) last[1] = Math.max(last[1], x[1]);
    else out.push(x);
  }
  return out;
}

/** Long random-looking values: session ids, keys, hashes. Words and file names are not. */
function randomLooking(s) {
  const digits = (s.match(/\d/g) || []).length;
  const letters = (s.match(/[a-z]/gi) || []).length;
  if (digits < 3) return letters >= 28 && /[A-Z]/.test(s) && /[a-z]/.test(s) && !/[-_]/.test(s) && (s.match(/[a-z][A-Z]/g) || []).length > 5;
  return letters + digits > s.length * 0.7;
}

export function createRules() {
  const hosts = new Set(); // hosts, sites and addresses of the engagement
  const words = new Set(); // "acme" from acme.com
  let names = null; // names with spaces, as one expression

  /** Returns true when something new was added (what is on screen has to be looked at again). */
  function addHosts(list) {
    const before = hosts.size + words.size;
    for (let h of list) {
      h = String(h || '').trim().toLowerCase().replace(/^[!*.-]+/, '').replace(/^\[|\]$/g, '').replace(/[/:].*$/, (m) => (/^:[0-9a-f:]*:/.test(m) ? m : ''));
      if (!h || hosts.has(h) || PUBLIC.has(h) || PUBLIC.has(siteOf(h))) continue;
      const site = siteOf(h);
      hosts.add(h).add(site);
      const word = isIp(h) || !h.includes('.') ? '' : site.split('.')[0];
      if (word.length > 3 && !COMMON.has(word)) words.add(word);
    }
    return hosts.size + words.size !== before;
  }

  /** Project, client and account names. */
  function setNames(list) {
    const l = [...new Set(list.map((s) => String(s || '').trim()).filter((s) => s.length > 2 && !COMMON.has(s.toLowerCase())))];
    const src = l.sort((a, b) => b.length - a.length).map((s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|');
    if ((names?.source || '') === (src && `(?<![\\w-])(?:${src})(?![\\w-])`)) return false;
    names = src ? new RegExp(`(?<![\\w-])(?:${src})(?![\\w-])`, 'gi') : null;
    return true;
  }

  function known(host) {
    let h = host.toLowerCase();
    if (hosts.has(h)) return true;
    for (let i = h.indexOf('.'); i !== -1; i = h.indexOf('.')) {
      h = h.slice(i + 1);
      if (hosts.has(h)) return true;
    }
    return false;
  }

  /** [start, end] of everything to hide in `t`, in order, without overlaps. */
  function find(t) {
    if (!t || t.length < 3) return [];
    const out = [];
    const add = (s, e) => { if (e > s) out.push([s, e]); };
    let m;

    TOKEN_RE.lastIndex = 0;
    while ((m = TOKEN_RE.exec(t))) {
      const w = m[0];
      if (w.length < 3 || w.length > 255) continue; // longer: not a host, LONG_RE looks at it
      if (w.includes('.')) {
        // "Chrome/120.0.0.0" is a version
        if (isIp(w)) { if (!PUBLIC.has(w) && !/[a-z]\/$/i.test(t.slice(Math.max(0, m.index - 2), m.index))) add(m.index, m.index + w.length); continue; }
        if (known(w)) { add(m.index, m.index + w.length); continue; }
      } else if (hosts.has(w.toLowerCase())) { add(m.index, m.index + w.length); continue; }
      if (words.size && w.length > 3) {
        const parts = w.toLowerCase().split(/[._-]+/);
        if (parts.some((p) => words.has(p))) add(m.index, m.index + w.length);
      }
    }
    if (names) for (const x of t.matchAll(names)) add(x.index, x.index + x[0].length);
    if (t.includes(':')) {
      for (const x of t.matchAll(URL_RE)) {
        const end = x.index + x[0].length;
        const host = x[2].toLowerCase();
        if (!PUBLIC.has(host) && !PUBLIC.has(siteOf(host))) add(end - x[2].length, end);
        if (x[1]) add(end - x[2].length - x[1].length, end - x[2].length); // user:password@
      }
      for (const x of t.matchAll(HEADER_RE)) {
        if (!HEADER_KEY.test(x[2])) continue;
        const at = x.index + x[1].length + x[2].length + x[3].length;
        const v = x[4];
        if (/^(set-)?cookie$/i.test(x[2])) {
          // the names stay readable, attributes too
          const first = /^set/i.test(x[2]);
          let pos = 0;
          for (const part of v.split(';')) {
            const eq = part.indexOf('=');
            if (!first || pos === 0) add(at + pos + (eq < 0 ? 0 : eq + 1), at + pos + part.length);
            pos += part.length + 1;
          }
        } else {
          const scheme = /^(bearer|basic|digest|negotiate|ntlm|aws4-hmac-sha256)\s+/i.exec(v);
          add(at + (scheme ? scheme[0].length : 0), at + v.length);
        }
      }
      for (const x of t.matchAll(JSON_RE)) {
        if (!isKey(x[1], true)) continue;
        const end = x.index + x[0].length;
        add(end - (x[2] ?? x[3] ?? x[4]).length, end);
      }
    }
    if (t.includes('=')) {
      for (const x of t.matchAll(PAIR_RE)) if (isKey(x[1], false)) add(x.index + x[1].length + 1, x.index + x[0].length);
      for (const x of t.matchAll(FIELD_RE)) if (isKey(x[1], true)) { const end = x.index + x[0].length - 1; add(end - x[3].length, end); }
    }
    if (t.includes('</')) for (const x of t.matchAll(XML_RE)) if (isKey(x[1].replace(/^.*:/, ''), true)) { const end = x.index + x[0].length - 2; add(end - x[2].length, end); }
    for (const re of SHAPES) {
      for (const x of t.matchAll(re)) {
        const v = x[1] || x[0];
        add(x.index + x[0].length - v.length, x.index + x[0].length);
      }
    }
    for (const x of t.matchAll(LONG_RE)) if (randomLooking(x[0])) add(x.index, x.index + x[0].length);
    return merge(out);
  }

  return { addHosts, setNames, find };
}
