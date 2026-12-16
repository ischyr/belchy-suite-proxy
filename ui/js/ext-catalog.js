// Store catalog: extensions bundled with Belchy. Each one is a normal function whose SOURCE
// (Function.prototype.toString) becomes the installed extension file, preceded by the
// ==BelchyExtension== header — so what you see in "View source" is exactly what runs.
// They run like any extension: sandboxed in a Web Worker with the `belchy` API.

const UPDATED = '2026-11-24';

function header(m) {
  return [
    '// ==BelchyExtension==',
    `// @id          ${m.id}`,
    `// @name        ${m.name}`,
    `// @version     ${m.version}`,
    '// @author      Belchy',
    `// @description ${m.summary}`,
    '// ==/BelchyExtension==',
    '',
  ].join('\n');
}

// ---------------------------------------------------------------------------- extensions

function jwtInspector(belchy) {
  // Right-click any request → Extensions ▸ JWT Inspector ▸ Analyse JWTs
  belchy.addMenuItem('Analyse JWTs', (ctx) => {
    const tokens = belchy.jwt.find((ctx.request || '') + '\n' + (ctx.response || ''));
    if (!tokens.length) {
      return belchy.report({ title: 'JWT Inspector', subtitle: ctx.url, sections: [{ text: 'No JSON Web Tokens in this request or its response.' }] });
    }
    const now = Date.now() / 1000;
    const iso = (s) => (s ? new Date(s * 1000).toISOString() : undefined);
    const sections = [];
    tokens.slice(0, 5).forEach((t, i) => {
      const d = belchy.jwt.decode(t);
      if (!d) return;
      const alg = String(d.header.alg || '').toUpperCase();
      const tests = [];
      if (!alg || alg === 'NONE') tests.push('alg is "none": the signature is not checked. Try any payload.');
      if (alg.startsWith('HS')) tests.push(`${alg}: shared secret. Try cracking it (JWT page → Recover secret) and alg:none.`);
      if (alg.startsWith('RS') || alg.startsWith('ES') || alg.startsWith('PS')) tests.push(`${alg}: asymmetric. Test RS→HS key confusion with the public key, and alg:none.`);
      if (d.header.kid != null) tests.push('kid present: try path traversal (../../dev/null) and SQL injection in kid.');
      if (d.header.jku || d.header.x5u) tests.push('jku / x5u present: point it at your own key set (SSRF + forged signature).');
      if (d.header.jwk) tests.push('embedded jwk: sign with your own key and embed it.');
      if (d.payload.exp == null) tests.push('No exp claim: the token never expires.');
      else if (d.payload.exp < now) tests.push(`Expired at ${iso(d.payload.exp)}: check whether the server still accepts it.`);
      else if (d.payload.exp - now > 7 * 86400) tests.push(`Long-lived: valid for ${Math.round((d.payload.exp - now) / 86400)} more days.`);
      const interesting = Object.keys(d.payload).filter((k) => /role|admin|scope|perm|group|tenant|org|plan|tier|email|user/i.test(k));
      if (interesting.length) tests.push(`Claims worth tampering with: ${interesting.join(', ')}.`);
      if (!d.signature) tests.push('Empty signature: check the server rejects unsigned tokens.');
      sections.push({ heading: `Token ${i + 1} · ${alg || 'no alg'}`, kv: { alg: d.header.alg, typ: d.header.typ, kid: d.header.kid, subject: d.payload.sub, issuer: d.payload.iss, audience: d.payload.aud, issued: iso(d.payload.iat), expires: iso(d.payload.exp) } });
      sections.push({ heading: 'What to test', list: tests.length ? tests : ['Nothing obviously weak: still test signature stripping and claim tampering.'] });
      sections.push({ heading: 'Payload', code: JSON.stringify(d.payload, null, 2), lang: 'json' });
    });
    belchy.report({ title: 'JWT Inspector', subtitle: ctx.url, sections, actions: [{ label: 'Open in the JWT editor', kind: 'jwt', token: tokens[0], primary: true }] });
  });
}

function copyAsCode(belchy) {
  const http = belchy.http;
  const q = (s) => JSON.stringify(String(s));
  const parts = (ctx) => {
    const p = http.parse(ctx.request);
    const headers = p.headers.filter(([n]) => !/^(host|content-length|connection)$/i.test(n));
    return { p, url: http.url(ctx), headers, body: p.body };
  };
  const generators = {
    'Python (requests)': ({ p, url, headers, body }) => [
      'import requests', '',
      `url = ${q(url)}`,
      'headers = {', ...headers.map(([n, v]) => `    ${q(n)}: ${q(v)},`), '}',
      body ? `data = ${q(body)}` : null,
      `r = requests.request(${q(p.method)}, url, headers=headers${body ? ', data=data' : ''}, verify=False, allow_redirects=False)`,
      'print(r.status_code)', 'print(r.text)',
    ].filter((l) => l !== null).join('\n'),
    'JavaScript (fetch)': ({ p, url, headers, body }) => [
      `const res = await fetch(${q(url)}, {`,
      `  method: ${q(p.method)},`,
      '  headers: {', ...headers.map(([n, v]) => `    ${q(n)}: ${q(v)},`), '  },',
      body ? `  body: ${q(body)},` : null,
      '  credentials: "include",', '});',
      'console.log(res.status, await res.text());',
    ].filter((l) => l !== null).join('\n'),
    'Go (net/http)': ({ p, url, headers, body }) => [
      'package main', '', 'import (', '\t"fmt"', '\t"io"', '\t"net/http"', '\t"strings"', ')', '',
      'func main() {',
      `\treq, _ := http.NewRequest(${q(p.method)}, ${q(url)}, strings.NewReader(${q(body)}))`,
      ...headers.map(([n, v]) => `\treq.Header.Set(${q(n)}, ${q(v)})`),
      '\tres, err := http.DefaultClient.Do(req)', '\tif err != nil {', '\t\tpanic(err)', '\t}', '\tdefer res.Body.Close()',
      '\tb, _ := io.ReadAll(res.Body)', '\tfmt.Println(res.StatusCode, string(b))', '}',
    ].join('\n'),
    'PowerShell': ({ p, url, headers, body }) => [
      '$headers = @{', ...headers.filter(([n]) => !/^user-agent$/i.test(n)).map(([n, v]) => `  ${q(n)} = ${q(v)}`), '}',
      `$r = Invoke-WebRequest -Uri ${q(url)} -Method ${p.method} -Headers $headers${body ? ` -Body ${q(body)}` : ''} -SkipCertificateCheck -MaximumRedirection 0`,
      '$r.StatusCode', '$r.Content',
    ].join('\n'),
    'curl': ({ p, url, headers, body }) => {
      const sh = (s) => "'" + String(s).replace(/'/g, "'\\''") + "'";
      return [`curl -i -s -k -X ${p.method} ${sh(url)}`, ...headers.map(([n, v]) => `  -H ${sh(`${n}: ${v}`)}`), body ? `  --data-binary ${sh(body)}` : null].filter(Boolean).join(' \\\n');
    },
  };
  for (const [lang, gen] of Object.entries(generators)) {
    belchy.addMenuItem(`Copy as ${lang}`, (ctx) => {
      const code = gen(parts(ctx));
      belchy.copy(code);
      belchy.report({ title: `Copy as ${lang}`, subtitle: belchy.http.url(ctx), sections: [{ code, lang: /python/i.test(lang) ? 'python' : /javascript/i.test(lang) ? 'js' : '' }], actions: [{ label: 'Copy again', kind: 'copy', text: code }] });
    });
  }
}

function csrfPoc(belchy) {
  const esc = (s) => String(s).replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  belchy.addMenuItem('Generate CSRF PoC', (ctx) => {
    const p = belchy.http.parse(ctx.request);
    const url = belchy.http.url(ctx);
    const ct = (belchy.http.header(ctx.request, 'content-type') || '').toLowerCase();
    const notes = [];
    let html;
    if (p.method === 'GET') {
      html = `<html><body>\n  <img src="${esc(url)}" style="display:none">\n  <p>Request sent.</p>\n</body></html>`;
      notes.push('GET request: an image tag is enough (cookies with SameSite=Lax are still sent on top-level navigations, not on images).');
    } else if (ct.includes('json')) {
      const body = p.body.trim();
      // text/plain form trick: name + value glue back into the JSON body
      const cut = Math.max(1, body.length - 1);
      html = `<html><body>\n  <form id="f" action="${esc(url)}" method="POST" enctype="text/plain">\n    <input type="hidden" name="${esc(body.slice(0, cut))}" value="${esc(body.slice(cut))}">\n  </form>\n  <script>document.getElementById('f').submit()</script>\n</body></html>`;
      notes.push('JSON body: sent as text/plain via a form (no CORS preflight). Works only if the server ignores the Content-Type; the browser adds a "=" between name and value, so check the payload still parses.');
      notes.push('Alternative: fetch(url, {method:"POST", credentials:"include", body}) only works when CORS allows your origin with credentials.');
    } else {
      const fields = belchy.http.form(p.body);
      const multipart = ct.includes('multipart');
      html = `<html><body>\n  <form id="f" action="${esc(url)}" method="${esc(p.method)}"${multipart ? ' enctype="multipart/form-data"' : ''}>\n${Object.entries(fields).map(([k, v]) => `    <input type="hidden" name="${esc(k)}" value="${esc(v)}">`).join('\n')}\n  </form>\n  <script>document.getElementById('f').submit()</script>\n</body></html>`;
      if (p.method !== 'POST') notes.push(`${p.method} cannot be sent by an HTML form: the browser will send POST. Check for method override (_method / X-HTTP-Method-Override).`);
      if (multipart) notes.push('Multipart body: fields were extracted naively; file fields need a manual edit.');
    }
    const cookies = Object.keys(belchy.http.cookies(ctx.request));
    notes.push(cookies.length ? `The browser must send these cookies cross-site: ${cookies.join(', ')}. SameSite=Lax/Strict cookies block cross-site POSTs.` : 'No cookies in this request: if authentication is a header (Authorization), CSRF usually is not possible.');
    if (/csrf|xsrf|token/i.test(p.body + p.query)) notes.push('A token-like parameter is present: remove it / reuse another session\'s value before concluding.');
    belchy.report({ title: 'CSRF PoC', subtitle: url, sections: [{ heading: 'Notes', list: notes }, { heading: 'Proof of concept', code: html, lang: 'html' }], actions: [{ label: 'Copy PoC', kind: 'copy', text: html, primary: true }] });
  });
}

function contentTypeConverter(belchy) {
  const http = belchy.http;
  const readBody = (req) => {
    const ct = (http.header(req, 'content-type') || '').toLowerCase();
    const body = http.body(req).trim();
    if (ct.includes('json') || /^[{[]/.test(body)) { try { const v = JSON.parse(body); if (v && typeof v === 'object' && !Array.isArray(v)) return v; } catch { /* fall through */ } }
    if (ct.includes('xml') || body.startsWith('<')) {
      const o = {};
      for (const m of body.matchAll(/<([A-Za-z_][\w.-]*)>([^<]*)<\/\1>/g)) o[m[1]] = m[2];
      return o;
    }
    return http.form(body);
  };
  const xmlEsc = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  const withBody = (req, ct, body) => {
    let r = http.setHeader(req, 'Content-Type', ct);
    if (http.parse(r).method === 'GET') r = r.replace(/^GET /, 'POST ');
    return http.setBody(r, body);
  };
  belchy.addRequestTransform('Body → JSON', (ctx) => withBody(ctx.request, 'application/json', JSON.stringify(readBody(ctx.request), null, 2)));
  belchy.addRequestTransform('Body → XML (for XXE testing)', (ctx) => {
    const o = readBody(ctx.request);
    return withBody(ctx.request, 'application/xml', `<?xml version="1.0" encoding="UTF-8"?>\n<root>\n${Object.entries(o).map(([k, v]) => `  <${k}>${xmlEsc(typeof v === 'object' ? JSON.stringify(v) : v)}</${k}>`).join('\n')}\n</root>`);
  });
  belchy.addRequestTransform('Body → form-urlencoded', (ctx) => {
    const o = readBody(ctx.request);
    return withBody(ctx.request, 'application/x-www-form-urlencoded', http.toForm(Object.fromEntries(Object.entries(o).map(([k, v]) => [k, typeof v === 'object' ? JSON.stringify(v) : v]))));
  });
}

function requestMinimizer(belchy) {
  const http = belchy.http;
  belchy.addMenuItem('Minimise request', async (ctx) => {
    if (!ctx.target) return belchy.notify('No target for this request', 'error');
    const fingerprint = (r) => `${r.status}|${Math.round(belchy.http.responseBody(r.response).length / 50)}`;
    belchy.notify('Minimising: sending variants…');
    const base = await belchy.send(ctx.target, ctx.request);
    const want = fingerprint(base);
    let current = ctx.request;
    const removed = [];
    let sent = 1;
    const same = async (candidate) => { sent++; const r = await belchy.send(ctx.target, candidate); return fingerprint(r) === want; };
    for (const [name] of http.parse(current).headers) {
      if (/^(host|content-length|content-type)$/i.test(name) || sent > 80) continue;
      const c = http.removeHeader(current, name);
      if (await same(c)) { current = c; removed.push(['header', name]); }
    }
    for (const name of Object.keys(http.cookies(current))) {
      if (sent > 80) break;
      const rest = Object.entries(http.cookies(current)).filter(([k]) => k !== name).map(([k, v]) => `${k}=${v}`).join('; ');
      const c = rest ? http.setHeader(current, 'Cookie', rest) : http.removeHeader(current, 'Cookie');
      if (await same(c)) { current = c; removed.push(['cookie', name]); }
    }
    for (const name of Object.keys(http.query(current))) {
      if (sent > 80) break;
      const q = http.query(current);
      delete q[name];
      const c = http.setQuery(current, q);
      if (await same(c)) { current = c; removed.push(['query', name]); }
    }
    belchy.report({
      title: 'Request minimiser',
      subtitle: `${http.url(ctx)} · ${sent} requests`,
      sections: [
        { text: removed.length ? `${removed.length} part(s) are not needed for the same response (status + length).` : 'Every header, cookie and query parameter is needed.' },
        removed.length ? { heading: 'Removed', table: { columns: ['Type', 'Name'], rows: removed } } : { text: '' },
        { heading: 'Minimal request', code: current, lang: 'http' },
      ],
      actions: [{ label: 'Send to Repeater', kind: 'repeater', target: ctx.target, request: current, primary: true }],
    });
  });
}

function graphqlRaider(belchy) {
  const http = belchy.http;
  const readGql = (req) => {
    const p = http.parse(req);
    let doc = null;
    try { doc = JSON.parse(p.body); } catch { /* not JSON */ }
    if (Array.isArray(doc)) doc = doc[0];
    if (doc && doc.query) return doc;
    if (p.params.query) return { query: p.params.query, variables: p.params.variables ? JSON.parse(p.params.variables) : undefined, operationName: p.params.operationName };
    return null;
  };
  const pretty = (q) => {
    let out = '';
    let depth = 0;
    for (const ch of String(q).replace(/\s+/g, ' ').trim()) {
      if (ch === '{') { depth++; out += ' {\n' + '  '.repeat(depth); }
      else if (ch === '}') { depth = Math.max(0, depth - 1); out = out.replace(/\s+$/, ''); out += '\n' + '  '.repeat(depth) + '}\n' + '  '.repeat(depth); }
      else if (ch === ',' || ch === ' ') { if (!/\s$/.test(out)) out += ch === ',' ? '\n' + '  '.repeat(depth) : ' '; }
      else out += ch;
    }
    return out.trim();
  };
  belchy.addMenuItem('GraphQL: analyse operation', (ctx) => {
    const g = readGql(ctx.request);
    if (!g) return belchy.report({ title: 'GraphQL Raider', subtitle: ctx.url, sections: [{ text: 'No GraphQL query in this request (JSON body with "query", or ?query=).' }] });
    const ops = [...String(g.query).matchAll(/\b(query|mutation|subscription)\s*(\w*)/g)].map((m) => `${m[1]} ${m[2] || '(anonymous)'}`);
    const args = [...String(g.query).matchAll(/\$(\w+)\s*:\s*([\w![\]]+)/g)].map((m) => [m[1], m[2]]);
    belchy.report({
      title: 'GraphQL Raider',
      subtitle: ctx.url,
      sections: [
        { heading: 'Operations', list: ops.length ? ops : ['query (shorthand)'] },
        args.length ? { heading: 'Variables', table: { columns: ['Name', 'Type'], rows: args } } : { text: '' },
        g.variables ? { heading: 'Variable values', code: JSON.stringify(g.variables, null, 2), lang: 'json' } : { text: '' },
        { heading: 'Query', code: pretty(g.query) },
        { heading: 'Ideas', list: ['Swap ids in variables for other users\' (IDOR)', 'Batch the operation with aliases to bypass rate limits', 'Add __typename / extra fields to probe field-level authorization', 'Inject into string variables (SQL / NoSQL)'] },
      ],
    });
  });
  belchy.addMenuItem('GraphQL: run introspection', async (ctx) => {
    const intro = '{"query":"query IntrospectionQuery { __schema { queryType { name } mutationType { name } types { name kind fields { name } } } }"}';
    let req = http.setBody(ctx.request.replace(/^GET /, 'POST '), intro);
    req = http.setHeader(req, 'Content-Type', 'application/json');
    const r = await belchy.send(ctx.target, req);
    let schema = null;
    try { schema = JSON.parse(http.responseBody(r.response)).data.__schema; } catch { /* disabled or not JSON */ }
    if (!schema) {
      return belchy.report({ title: 'GraphQL introspection', subtitle: ctx.url, sections: [{ text: `Introspection looks disabled (HTTP ${r.status}). Try field suggestions ("Did you mean …") with invalid field names to recover the schema.` }, { heading: 'Response', code: String(r.response).slice(0, 4000), lang: 'http' }] });
    }
    const types = schema.types.filter((t) => !t.name.startsWith('__'));
    const find = (n) => (n ? types.find((t) => t.name === n) : null);
    const q = find(schema.queryType && schema.queryType.name);
    const m = find(schema.mutationType && schema.mutationType.name);
    belchy.addIssue({ name: 'GraphQL introspection enabled', severity: 'low', detail: `The full schema (${types.length} types) is exposed via introspection.`, url: ctx.url, request: req, response: r.response });
    belchy.report({
      title: 'GraphQL introspection',
      subtitle: ctx.url,
      severity: 'low',
      sections: [
        { kv: { types: types.length, queries: q && q.fields ? q.fields.length : 0, mutations: m && m.fields ? m.fields.length : 0 } },
        q && q.fields ? { heading: 'Queries', list: q.fields.map((f) => f.name) } : { text: '' },
        m && m.fields ? { heading: 'Mutations', list: m.fields.map((f) => f.name) } : { text: '' },
        { heading: 'Object types', list: types.filter((t) => t.kind === 'OBJECT').map((t) => `${t.name} (${(t.fields || []).length} fields)`).slice(0, 200) },
      ],
      actions: [{ label: 'Send introspection request to Repeater', kind: 'repeater', target: ctx.target, request: req }],
    });
  });
}

function viewstateDecoder(belchy) {
  belchy.addMenuItem('Decode .NET ViewState', (ctx) => {
    const src = (ctx.request || '') + '\n' + (ctx.response || '');
    const m = /__VIEWSTATE(?:=|"\s+value="|\s+value=")([A-Za-z0-9+/=%]+)/.exec(src) || /id="__VIEWSTATE"[^>]*value="([^"]+)"/.exec(src);
    if (!m) return belchy.report({ title: 'ViewState decoder', subtitle: ctx.url, sections: [{ text: 'No __VIEWSTATE found in the request or response.' }] });
    let b64 = m[1];
    try { b64 = decodeURIComponent(b64); } catch { /* raw */ }
    let bytes;
    try { bytes = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0)); } catch { return belchy.report({ title: 'ViewState decoder', sections: [{ text: 'The ViewState is not valid base64 (possibly encrypted).' }] }); }
    const strings = [];
    let cur = '';
    for (const b of bytes) {
      if (b >= 32 && b < 127) cur += String.fromCharCode(b);
      else { if (cur.length >= 4) strings.push(cur); cur = ''; }
    }
    if (cur.length >= 4) strings.push(cur);
    const formatted = bytes[0] === 0xff && bytes[1] === 0x01;
    const generator = (/__VIEWSTATEGENERATOR(?:=|"\s+value="|[^>]*value=")([0-9A-Fa-f]{8})/.exec(src) || [])[1];
    const notes = [];
    notes.push(formatted ? 'LosFormatter / ObjectStateFormatter data (0xFF 0x01): NOT encrypted, the content is readable.' : 'No serializer magic bytes: probably encrypted (ViewStateEncryptionMode) or another format.');
    notes.push('A MAC is normally appended (20 or 32 bytes). Tamper with a byte and resend: if the page still processes it, EnableViewStateMac is off → deserialization RCE (ysoserial.net).');
    if (generator) notes.push(`__VIEWSTATEGENERATOR ${generator}: with a leaked machineKey, a signed malicious ViewState can be forged.`);
    if (strings.some((s) => /password|secret|key|token|connection/i.test(s))) notes.push('Sensitive-looking strings are stored in the ViewState.');
    belchy.report({
      title: 'ViewState decoder',
      subtitle: ctx.url,
      sections: [
        { kv: { size: `${bytes.length} bytes`, format: formatted ? 'ObjectStateFormatter' : 'unknown / encrypted', generator } },
        { heading: 'Assessment', list: notes },
        { heading: `Readable strings (${strings.length})`, list: strings.slice(0, 300) },
      ],
      actions: [{ label: 'Open in Decoder', kind: 'decoder', text: b64 }],
    });
  });
}

function vulnerableJsLibraries(belchy) {
  // Detects client-side libraries in JavaScript responses and flags versions with public CVEs.
  const rules = [
    { lib: 'jQuery', re: [/jQuery (?:JavaScript Library )?v(\d+\.\d+\.\d+)/, /jquery[:=]\s*["'](\d+\.\d+\.\d+)["']/i], below: '3.5.0', sev: 'medium', note: 'CVE-2020-11022 / CVE-2020-11023: XSS when passing HTML from untrusted sources to DOM manipulation methods.' },
    { lib: 'jQuery UI', re: [/jQuery UI - v(\d+\.\d+\.\d+)/], below: '1.13.0', sev: 'medium', note: 'CVE-2021-41182/41183/41184: XSS in several widget options.' },
    { lib: 'AngularJS', re: [/AngularJS v(1\.\d+\.\d+)/, /angular\.js\/(1\.\d+\.\d+)/], below: '99.0.0', sev: 'medium', note: 'AngularJS 1.x reached end of life (Dec 2021): unpatched sandbox escapes / XSS (CVE-2022-25869, CVE-2023-26116…).' },
    { lib: 'Bootstrap', re: [/Bootstrap v(\d+\.\d+\.\d+)/], below: (v) => (v.startsWith('3.') ? cmp(v, '3.4.1') < 0 : v.startsWith('4.') ? cmp(v, '4.3.1') < 0 : false), sev: 'low', note: 'CVE-2019-8331: XSS via the tooltip / popover data-template, data-content and data-title options.' },
    { lib: 'Lodash', re: [/lodash[^\n]{0,60}?(\d+\.\d+\.\d+)/i, /VERSION\s*=\s*['"](4\.\d+\.\d+)['"][^\n]{0,80}lodash/i], below: '4.17.21', sev: 'medium', note: 'CVE-2021-23337: command injection via template(); prototype pollution in older 4.17.x (CVE-2020-8203).' },
    { lib: 'Moment.js', re: [/\/\/! version : (\d+\.\d+\.\d+)[\s\S]{0,200}momentjs/, /moment\.version\s*=\s*['"](\d+\.\d+\.\d+)/], below: '2.29.4', sev: 'low', note: 'CVE-2022-31129 (ReDoS in RFC 2822 parsing) and CVE-2022-24785 (path traversal in locale loading).' },
    { lib: 'Handlebars', re: [/Handlebars v(\d+\.\d+\.\d+)/, /handlebars\.js v(\d+\.\d+\.\d+)/i], below: '4.7.7', sev: 'high', note: 'CVE-2021-23369 / CVE-2021-23383: remote code execution when compiling untrusted templates.' },
    { lib: 'DOMPurify', re: [/DOMPurify (\d+\.\d+\.\d+)/, /purify\.js[^\n]{0,40}(\d+\.\d+\.\d+)/], below: '2.0.17', sev: 'medium', note: 'CVE-2020-26870: mutation XSS bypass of the sanitiser.' },
  ];
  function cmp(a, b) {
    const x = a.split('.').map(Number);
    const y = b.split('.').map(Number);
    for (let i = 0; i < 3; i++) if ((x[i] || 0) !== (y[i] || 0)) return (x[i] || 0) - (y[i] || 0);
    return 0;
  }
  const seen = new Map(); // "lib@version|host" → { lib, version, url, vulnerable }
  belchy.onResponse((e) => {
    if (!e.response || !/\.m?js(\?|$)/i.test(e.url) && !/javascript/i.test(belchy.http.responseHeader(e.response, 'content-type') || '')) return;
    const body = belchy.http.responseBody(e.response).slice(0, 400000);
    for (const r of rules) {
      let version = null;
      for (const re of r.re) { const m = re.exec(body); if (m) { version = m[1]; break; } }
      if (!version) continue;
      const host = (e.target && e.target.host) || '';
      const key = `${r.lib}@${version}|${host}`;
      if (seen.has(key)) continue;
      const vulnerable = typeof r.below === 'function' ? r.below(version) : cmp(version, r.below) < 0;
      seen.set(key, { lib: r.lib, version, url: e.url, vulnerable, note: r.note });
      if (vulnerable) {
        belchy.addIssue({ name: `Vulnerable JavaScript library: ${r.lib} ${version}`, severity: r.sev, detail: `${r.lib} ${version} was loaded from ${e.url}.\n${r.note}\nUpgrade to a current release.`, url: e.url, request: e.request, response: e.response.slice(0, 20000) });
      }
    }
  });
  belchy.addMenuItem('Show detected JavaScript libraries', () => {
    const rows = [...seen.values()].map((d) => [d.lib, d.version, d.vulnerable ? 'VULNERABLE' : 'ok', d.url]);
    belchy.report({ title: 'JavaScript libraries', sections: [rows.length ? { table: { columns: ['Library', 'Version', 'Status', 'Loaded from'], rows } } : { text: 'Nothing detected yet: browse the application through the proxy.' }] });
  });
}

function versionReporter(belchy) {
  const found = new Map(); // host|product → { product, version, source, url }
  const add = (host, product, version, source, url) => {
    const k = `${host}|${product.toLowerCase()}`;
    if (!found.has(k) || (!found.get(k).version && version)) found.set(k, { host, product, version: version || '', source, url });
  };
  belchy.onResponse((e) => {
    const res = e.response || '';
    const host = (e.target && e.target.host) || '';
    for (const h of ['server', 'x-powered-by', 'x-aspnet-version', 'x-aspnetmvc-version', 'x-generator', 'x-drupal-cache', 'x-runtime']) {
      const v = belchy.http.responseHeader(res, h);
      if (!v) continue;
      for (const part of v.split(/[\s,]+/)) {
        const m = /^([A-Za-z][\w.-]*?)(?:\/(\d[\w.-]*))?$/.exec(part);
        if (m && m[1].length > 1) add(host, h === 'x-aspnet-version' ? 'ASP.NET' : m[1], h === 'x-aspnet-version' ? part : m[2], `header ${h}`, e.url);
      }
    }
    const body = belchy.http.responseBody(res).slice(0, 200000);
    const gen = /<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']/i.exec(body);
    if (gen) { const m = /^(.*?)\s*(\d[\d.]*)?$/.exec(gen[1]); add(host, m[1] || gen[1], m[2], 'meta generator', e.url); }
    if (/\/wp-(content|includes)\//.test(body)) add(host, 'WordPress', (/ver=(\d+\.\d+(?:\.\d+)?)/.exec(body) || [])[1], 'wp-content paths', e.url);
  });
  belchy.addMenuItem('Show detected software', () => {
    const rows = [...found.values()].sort((a, b) => a.host.localeCompare(b.host)).map((d) => [d.host, d.product, d.version || '?', d.source]);
    belchy.report({ title: 'Software & versions', sections: [rows.length ? { table: { columns: ['Host', 'Product', 'Version', 'Seen in'], rows } } : { text: 'Nothing detected yet: browse the application through the proxy.' }, { text: 'Look each version up in a CVE database; banners can lie, so confirm before reporting.' }] });
  });
}

function sensitiveDataScanner(belchy) {
  const luhn = (num) => {
    let sum = 0;
    let alt = false;
    for (let i = num.length - 1; i >= 0; i--) {
      let n = +num[i];
      if (alt) { n *= 2; if (n > 9) n -= 9; }
      sum += n;
      alt = !alt;
    }
    return sum % 10 === 0;
  };
  const detectors = [
    { kind: 'Email addresses', sev: 'info', re: /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, ok: (v) => !/\.(png|jpe?g|gif|svg|webp)$/i.test(v) && !/@(example|test|domain|email)\./i.test(v) },
    { kind: 'Credit card numbers', sev: 'high', re: /\b(?:\d[ -]?){13,19}\b/g, ok: (v) => { const d = v.replace(/\D/g, ''); return d.length >= 13 && d.length <= 19 && /^[3-6]/.test(d) && luhn(d) && !/^(\d)\1+$/.test(d); } },
    { kind: 'US social security numbers', sev: 'medium', re: /\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/g, ok: () => true },
    { kind: 'IBANs', sev: 'medium', re: /\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){3,7}(?: ?[A-Z0-9]{1,4})?\b/g, ok: (v) => v.replace(/ /g, '').length >= 15 },
    { kind: 'Private keys', sev: 'high', re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/g, ok: () => true },
    { kind: 'Password hashes', sev: 'medium', re: /\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}|\$argon2id?\$[^\s"']{20,}/g, ok: () => true },
  ];
  const found = []; // { kind, value, url }
  const reported = new Set();
  belchy.onResponse((e) => {
    const ct = belchy.http.responseHeader(e.response || '', 'content-type') || '';
    if (/image|font|video|audio|octet-stream/i.test(ct)) return;
    const body = belchy.http.responseBody(e.response || '').slice(0, 300000);
    for (const d of detectors) {
      const values = [...new Set((body.match(d.re) || []).filter(d.ok))].slice(0, 20);
      if (!values.length) continue;
      values.forEach((value) => found.push({ kind: d.kind, value, url: e.url }));
      const key = `${d.kind}|${e.url.split('?')[0]}`;
      if (reported.has(key)) continue;
      reported.add(key);
      const shown = values.slice(0, 5).map((v) => (d.sev === 'high' ? v.slice(0, 6) + '…' + v.slice(-4) : v));
      belchy.addIssue({ name: `${d.kind} in response`, severity: d.sev, detail: `${values.length} value(s) found in ${e.url}, e.g. ${shown.join(', ')}.\nCheck whether this data should be returned to this user.`, url: e.url, request: e.request, response: e.response.slice(0, 20000) });
    }
    if (found.length > 5000) found.splice(0, found.length - 5000);
  });
  belchy.addMenuItem('Show sensitive data found', () => {
    const rows = found.slice(-500).reverse().map((f) => [f.kind, f.value, f.url]);
    belchy.report({ title: 'Sensitive data', sections: [rows.length ? { table: { columns: ['Kind', 'Value', 'URL'], rows } } : { text: 'Nothing found yet: browse the application through the proxy.' }] });
  });
}

function headerToolkit(belchy) {
  const http = belchy.http;
  const spoof = ['X-Forwarded-For', 'X-Real-IP', 'X-Originating-IP', 'X-Remote-IP', 'X-Remote-Addr', 'X-Client-IP', 'True-Client-IP', 'CF-Connecting-IP'];
  belchy.addRequestTransform('Add IP-spoofing headers (127.0.0.1)', (ctx) => {
    let r = ctx.request;
    for (const h of spoof) r = http.setHeader(r, h, '127.0.0.1');
    return http.setHeader(r, 'Forwarded', 'for=127.0.0.1');
  });
  belchy.addRequestTransform('Strip authentication (unauthenticated copy)', (ctx) => {
    let r = ctx.request;
    for (const [n] of http.parse(r).headers) if (/^(cookie|authorization|x-api-key|api-key|x-auth-token|x-access-token|x-csrf-token|x-xsrf-token)$/i.test(n)) r = http.removeHeader(r, n);
    return r;
  });
  belchy.addRequestTransform('Add Origin: null', (ctx) => http.setHeader(ctx.request, 'Origin', 'null'));
  belchy.addRequestTransform('Add cache-buster parameter', (ctx) => http.setQuery(ctx.request, { ...http.query(ctx.request), cb: belchy.randomString(8) }));
  belchy.addRequestTransform('Add custom header…', async (ctx) => {
    const line = await belchy.prompt('Header to add (Name: value)', await belchy.storage.get('custom', 'X-Debug: 1'));
    const i = line ? line.indexOf(':') : -1;
    if (i <= 0) return null; // cancelled / invalid → request unchanged
    await belchy.storage.set('custom', line); // remembered for next time
    return http.setHeader(ctx.request, line.slice(0, i).trim(), line.slice(i + 1).trim());
  });
}

function oobEverywhere(belchy) {
  // {{oob}} expands to a fresh out-of-band callback URL when Repeater sends (enable OOB in Settings).
  const http = belchy.http;
  belchy.addRequestTransform('Inject {{oob}} into headers', (ctx) => {
    let r = ctx.request;
    const set = {
      Referer: '{{oob}}',
      'X-Forwarded-For': '{{oob}}',
      'X-Forwarded-Host': '{{oob}}',
      'X-Wap-Profile': '{{oob}}/wap.xml',
      'X-Original-URL': '{{oob}}',
      Origin: '{{oob}}',
      'User-Agent': `${http.header(r, 'user-agent') || 'Mozilla/5.0'} {{oob}}`,
    };
    for (const [n, v] of Object.entries(set)) r = http.setHeader(r, n, v);
    return r;
  });
  // keep the token literal: Repeater only expands an unencoded {{oob}}
  const oobPairs = (obj) => Object.keys(obj).map((k) => `${encodeURIComponent(k)}={{oob}}`).join('&');
  belchy.addRequestTransform('Inject {{oob}} into every parameter value', (ctx) => {
    const p = http.parse(ctx.request);
    if (Object.keys(p.params).length) p.query = oobPairs(p.params);
    let r = http.build(p);
    const ct = (http.header(r, 'content-type') || '').toLowerCase();
    if (ct.includes('x-www-form-urlencoded')) {
      r = http.setBody(r, oobPairs(http.form(http.body(r))));
    } else if (ct.includes('json')) {
      try {
        const walk = (v) => (Array.isArray(v) ? v.map(walk) : v && typeof v === 'object' ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, walk(x)])) : typeof v === 'string' ? '{{oob}}' : v);
        r = http.setBody(r, JSON.stringify(walk(JSON.parse(http.body(r)))));
      } catch { /* leave the body */ }
    }
    return r;
  });
}

function passwordResetPoisoning(belchy) {
  const http = belchy.http;
  belchy.addMenuItem('Test password-reset poisoning', async (ctx) => {
    const evil = 'belchy-poison.example';
    const variants = [
      ['Host', (r) => http.setHeader(r, 'Host', evil)],
      ['X-Forwarded-Host', (r) => http.setHeader(r, 'X-Forwarded-Host', evil)],
      ['X-Forwarded-Server', (r) => http.setHeader(r, 'X-Forwarded-Server', evil)],
      ['X-Host', (r) => http.setHeader(r, 'X-Host', evil)],
      ['Forwarded', (r) => http.setHeader(r, 'Forwarded', `host=${evil}`)],
      ['Host with port', (r) => http.setHeader(r, 'Host', `${http.header(r, 'host')}:${evil}`)],
    ];
    const base = await belchy.send(ctx.target, ctx.request);
    const rows = [];
    for (const [name, fn] of variants) {
      const req = fn(ctx.request);
      try {
        const r = await belchy.send(ctx.target, req);
        const reflected = String(r.response).includes(evil);
        rows.push([name, r.status, r.status === base.status ? 'same status' : `${base.status} → ${r.status}`, reflected ? 'REFLECTED in response' : '—']);
      } catch (e) {
        rows.push([name, 'error', String(e.message || e), '—']);
      }
    }
    belchy.report({
      title: 'Password-reset poisoning',
      subtitle: belchy.http.url(ctx),
      sections: [
        { text: `Each variant requests a reset with ${evil} as the host. Check the reset emails: a link pointing at ${evil} means the reset token can be stolen.` },
        { table: { columns: ['Header', 'Status', 'Compared to baseline', 'Response'], rows } },
      ],
    });
  });
}

// ---------------------------------------------------------------------------- catalog

const ENTRIES = [
  [jwtInspector, { id: 'jwt-inspector', name: 'JWT Inspector', version: '1.0.0', category: 'Authentication', adds: ['Right-click action', 'Results window'],
    summary: 'Decodes every JWT in a request or response and lists what to test.',
    description: 'Finds JSON Web Tokens in the request and its response, decodes header and claims, and turns them into a concrete test plan: alg:none, HMAC secrets to crack, RS→HS key confusion, kid / jku / x5u / jwk injection, missing or long expiry, and claims worth tampering with.',
    usage: 'Right-click a request (History, Repeater…) → Extensions ▸ JWT Inspector ▸ Analyse JWTs. Open the token in the JWT editor from the results window.' }],
  [copyAsCode, { id: 'copy-as-code', name: 'Copy as Code', version: '1.0.0', category: 'Utilities', adds: ['Right-click action', 'Results window', 'Clipboard'],
    summary: 'Copies a request as Python, JavaScript, Go, PowerShell or curl code.',
    description: 'Turns any request into a ready-to-run script for a proof of concept or automation: Python requests, JavaScript fetch, Go net/http, PowerShell Invoke-WebRequest and curl. Headers, cookies and body are preserved.',
    usage: 'Right-click a request → Extensions ▸ Copy as Code ▸ Copy as … The code is copied and also shown in a window.' }],
  [csrfPoc, { id: 'csrf-poc', name: 'CSRF PoC Generator', version: '1.0.0', category: 'Attack', adds: ['Right-click action', 'Results window'],
    summary: 'Builds a cross-site request forgery proof-of-concept page for a request.',
    description: 'Generates an auto-submitting HTML proof of concept for form, multipart, GET and JSON requests (using the text/plain form trick for JSON), with notes on SameSite cookies, method limitations and anti-CSRF tokens.',
    usage: 'Right-click a state-changing request → Extensions ▸ CSRF PoC Generator ▸ Generate CSRF PoC, then copy the HTML and open it in a browser logged in as the victim.' }],
  [contentTypeConverter, { id: 'content-type-converter', name: 'Content Type Converter', version: '1.0.0', category: 'Attack', adds: ['Request transform'],
    summary: 'Converts a request body between JSON, XML and form encoding.',
    description: 'Rewrites the request in the editor: form ↔ JSON ↔ XML, updating Content-Type. Use it to find parsers that accept other formats, reach XXE through an endpoint that normally takes JSON, or bypass input validation.',
    usage: 'Right-click inside an editable request (Repeater, Intruder…) → Extensions ▸ Content Type Converter ▸ Body → XML.' }],
  [requestMinimizer, { id: 'request-minimizer', name: 'Request Minimizer', version: '1.0.0', category: 'Utilities', adds: ['Right-click action', 'Sends requests', 'Results window'],
    summary: 'Removes every header, cookie and parameter that the response doesn\'t depend on.',
    description: 'Sends the request repeatedly, dropping one header, cookie or query parameter at a time, and keeps each removal that leaves the response the same (status and length). Shows exactly which session cookie or header matters: ideal for access-control testing and clean reports.',
    usage: 'Right-click a request → Extensions ▸ Request Minimizer ▸ Minimise request. At most ~80 requests are sent.' }],
  [graphqlRaider, { id: 'graphql-raider', name: 'GraphQL Raider', version: '1.0.0', category: 'API', adds: ['Right-click action', 'Sends requests', 'Reports issues', 'Results window'],
    summary: 'Pretty-prints GraphQL operations and dumps the schema via introspection.',
    description: 'Analyse: lists operations, variables and their types and pretty-prints the query with test ideas. Introspection: sends an introspection query to the same endpoint and summarises queries, mutations and object types (and raises an issue when it is enabled).',
    usage: 'Right-click a GraphQL request → Extensions ▸ GraphQL Raider ▸ GraphQL: analyse operation / run introspection.' }],
  [viewstateDecoder, { id: 'viewstate-decoder', name: '.NET ViewState Decoder', version: '1.0.0', category: '.NET', adds: ['Right-click action', 'Results window'],
    summary: 'Decodes ASP.NET __VIEWSTATE and assesses MAC / encryption.',
    description: 'Extracts the __VIEWSTATE from a request or page, decodes it, tells whether it is readable (ObjectStateFormatter) or encrypted, lists the readable strings and explains how to test for a missing MAC (deserialization RCE).',
    usage: 'Right-click an ASP.NET request or response → Extensions ▸ .NET ViewState Decoder ▸ Decode .NET ViewState.' }],
  [vulnerableJsLibraries, { id: 'vulnerable-js-libraries', name: 'Vulnerable JS Libraries', version: '1.0.0', category: 'Components', adds: ['Passive scanner', 'Reports issues', 'Results window'],
    summary: 'Flags outdated jQuery, AngularJS, Bootstrap, Lodash, Moment, Handlebars and DOMPurify.',
    description: 'Watches JavaScript responses passing through the proxy, detects library versions from their banners and raises an issue (with the CVE) for versions with known vulnerabilities. Covers OWASP A06 (Vulnerable & Outdated Components).',
    usage: 'Install and browse: issues appear automatically. Right-click any request → Extensions ▸ Vulnerable JS Libraries ▸ Show detected JavaScript libraries for the full list.' }],
  [versionReporter, { id: 'software-versions', name: 'Software Version Reporter', version: '1.0.0', category: 'Recon', adds: ['Passive scanner', 'Results window'],
    summary: 'Collects server, framework and CMS versions from headers and pages.',
    description: 'Gathers Server / X-Powered-By / X-AspNet-Version / X-Generator headers, meta generator tags and WordPress asset versions into one per-host inventory to look up in CVE databases.',
    usage: 'Install and browse, then right-click any request → Extensions ▸ Software Version Reporter ▸ Show detected software.' }],
  [sensitiveDataScanner, { id: 'sensitive-data-scanner', name: 'Sensitive Data Scanner', version: '1.0.0', category: 'Recon', adds: ['Passive scanner', 'Reports issues', 'Results window'],
    summary: 'Finds emails, card numbers (Luhn-checked), SSNs, IBANs, keys and hashes in responses.',
    description: 'Scans proxied responses for personal and sensitive data, one issue per endpoint and data type. Card numbers are Luhn-validated and shown masked; obvious placeholders are ignored. Useful for spotting excessive data exposure.',
    usage: 'Install and browse: issues appear automatically. Right-click → Extensions ▸ Sensitive Data Scanner ▸ Show sensitive data found.' }],
  [headerToolkit, { id: 'header-toolkit', name: 'Header Toolkit', version: '1.0.0', category: 'Attack', adds: ['Request transform', 'Storage'],
    summary: 'One-click IP-spoofing headers, unauthenticated copy, Origin: null, cache-buster.',
    description: 'Request transforms for everyday testing: add every IP-spoofing header pointing at 127.0.0.1 (IP allow-list and rate-limit bypasses), strip all authentication (does it still work logged out?), add Origin: null, add a cache-buster, or add your own saved header.',
    usage: 'Right-click inside an editable request → Extensions ▸ Header Toolkit ▸ …' }],
  [oobEverywhere, { id: 'oob-everywhere', name: 'OOB Everywhere', version: '1.0.0', category: 'Attack', adds: ['Request transform'],
    summary: 'Injects {{oob}} callbacks into headers or every parameter (blind SSRF / injection).',
    description: 'Inspired by "Collaborator Everywhere": puts {{oob}} payloads into Referer, X-Forwarded-*, Origin, User-Agent and friends, or into every query / form / JSON value. Repeater expands {{oob}} into unique callback URLs, and any interaction is raised as an issue.',
    usage: 'Enable the out-of-band listener in Settings, then right-click inside a Repeater request → Extensions ▸ OOB Everywhere ▸ … and send.' }],
  [passwordResetPoisoning, { id: 'reset-poisoning', name: 'Reset Poisoning Tester', version: '1.0.0', category: 'Authentication', adds: ['Right-click action', 'Sends requests', 'Results window'],
    summary: 'Replays a password-reset request with attacker hosts in Host / X-Forwarded-Host.',
    description: 'Sends the reset request with a marker domain in Host, X-Forwarded-Host, X-Forwarded-Server, X-Host, Forwarded and Host-with-port, and reports status changes and reflections. Then check the reset emails for links to the marker domain.',
    usage: 'Right-click the "forgot password" request → Extensions ▸ Reset Poisoning Tester ▸ Test password-reset poisoning (uses your own test account).' }],
];

export const CATALOG = ENTRIES.map(([fn, meta]) => ({
  ...meta,
  author: 'Belchy',
  updated: UPDATED,
  source: `${header(meta)}\n(${fn.toString()})(belchy);\n`,
}));

export const CATEGORIES = [...new Set(CATALOG.map((e) => e.category))].sort();
