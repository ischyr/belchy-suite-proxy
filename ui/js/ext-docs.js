// Extension authoring: the API reference shown on Extensions ▸ API, and the scaffold generator
// behind "New extension…". Every snippet here is runnable as-is inside an extension.

export const API_SECTIONS = [
  {
    id: 'start', title: 'Quick start',
    text: [
      'An extension is one JavaScript file with a header block. Belchy runs each enabled extension in its own sandboxed Web Worker: no DOM, no file system and no direct network (the only way out is belchy.send, which goes through Belchy like Repeater).',
      '1. New ▾ → New extension… and tick what it should do: you get a working skeleton.',
      '2. Edit, then Save & load (Ctrl+S). The extension restarts immediately; errors appear under Output.',
      '3. Try it: pick a request from History and run each action. Results open in a window with Send to Repeater / Copy buttons.',
      '4. Share the .js file (Folder button). Others install it with Install… on the Installed tab.',
    ],
    code: `// ==BelchyExtension==
// @id          my-extension          (letters, digits, - and _; also the file name)
// @name        My extension
// @version     1.0.0
// @author      you
// @description One line shown in the list
// ==/BelchyExtension==

belchy.addMenuItem('Say hello', (ctx) => {
  belchy.report({ title: 'Hello', subtitle: ctx.url, sections: [{ text: 'It works.' }] });
});`,
  },
  {
    id: 'menu', title: 'Right-click actions',
    text: [
      'belchy.addMenuItem(label, handler): adds Extensions ▸ <your extension> ▸ label to the right-click menu of every request (History, Repeater, Intruder, Proxy, Issues…).',
      'The handler receives ctx = { url, target: { host, port, tls }, request, response }. request / response are raw HTTP text with \\n line endings; response can be null. It may be async.',
    ],
    code: `belchy.addMenuItem('List parameters', (ctx) => {
  const req = belchy.http.parse(ctx.request);
  belchy.report({
    title: 'Parameters',
    subtitle: ctx.url,
    sections: [{ table: { columns: ['Name', 'Value'], rows: Object.entries(req.params) } }],
  });
});`,
  },
  {
    id: 'transform', title: 'Request transforms',
    text: [
      'belchy.addRequestTransform(label, fn): an action shown only in editable request editors (Repeater, Intruder, Fuzzer…). Return the new request text and Belchy replaces the editor content; return null to leave it unchanged. May be async (e.g. to prompt).',
    ],
    code: `belchy.addRequestTransform('Add X-Forwarded-For: 127.0.0.1', (ctx) =>
  belchy.http.setHeader(ctx.request, 'X-Forwarded-For', '127.0.0.1'));

belchy.addRequestTransform('Uppercase the method', (ctx) => {
  const p = belchy.http.parse(ctx.request);
  p.method = p.method.toUpperCase();
  return belchy.http.build(p);
});`,
  },
  {
    id: 'report', title: 'Results window',
    text: [
      'belchy.report({ title, subtitle, severity, sections, actions }) opens a window. Everything is plain data: no HTML is injected, so it is safe to show response content.',
      'sections: any mix of { heading }, { text }, { list: [...] }, { kv: { key: value } }, { table: { columns, rows } } and { code, lang } (lang: http, json, js, html, yaml or empty).',
      'actions (buttons): { label, kind: "repeater" | "intruder", target, request }, { kind: "copy", text }, { kind: "jwt", token }, { kind: "decoder", text }. Add primary: true to highlight one.',
      'severity (optional): critical, high, medium, low or info, shown as a badge.',
    ],
    code: `belchy.report({
  title: 'Interesting endpoint',
  subtitle: ctx.url,
  severity: 'medium',
  sections: [
    { heading: 'Summary', text: 'The id parameter is numeric and sequential.' },
    { heading: 'Facts', kv: { method: 'GET', status: 200 } },
    { heading: 'Try next', list: ['Swap the id for another user', 'Remove the session cookie'] },
    { heading: 'Request', code: ctx.request, lang: 'http' },
  ],
  actions: [
    { label: 'Send to Repeater', kind: 'repeater', target: ctx.target, request: ctx.request, primary: true },
    { label: 'Copy URL', kind: 'copy', text: ctx.url },
  ],
});`,
  },
  {
    id: 'traffic', title: 'Proxy traffic (passive)',
    text: [
      'belchy.onResponse(fn) / belchy.onRequest(fn): called for every request that passes through the proxy while the extension is enabled. The event is { url, target, request, response, status }.',
      'Keep handlers fast and remember what you have already reported (a Set), or you will raise the same issue for every request. On the Installed tab, Try it ▸ Replay History feeds already-captured traffic to these handlers.',
    ],
    code: `const seen = new Set();
belchy.onResponse((e) => {
  const body = belchy.http.responseBody(e.response || '');
  if (!/Traceback \\(most recent call last\\)|at [\\w.$]+\\([\\w]+\\.java:\\d+\\)/.test(body)) return;
  const key = e.url.split('?')[0];
  if (seen.has(key)) return;
  seen.add(key);
  belchy.addIssue({ name: 'Stack trace in response', severity: 'low', detail: 'A stack trace leaks internals.', url: e.url, request: e.request, response: e.response });
});`,
  },
  {
    id: 'send', title: 'Sending requests',
    text: [
      'await belchy.send(target, requestText) → { status, response, size, ms }. Goes through Belchy\'s HTTP client (upstream proxy rules, client certificates and Content-Length fixing apply). The request appears nowhere else, so report what matters.',
    ],
    code: `belchy.addMenuItem('Compare without cookies', async (ctx) => {
  const base = await belchy.send(ctx.target, ctx.request);
  const anon = await belchy.send(ctx.target, belchy.http.removeHeader(ctx.request, 'Cookie'));
  belchy.report({
    title: 'Unauthenticated access',
    subtitle: ctx.url,
    sections: [{ table: { columns: ['', 'Status', 'Length'], rows: [
      ['With cookies', base.status, base.size],
      ['Without cookies', anon.status, anon.size],
    ] } }],
  });
});`,
  },
  {
    id: 'issues', title: 'Issues and checks',
    text: [
      'belchy.addIssue({ name, severity, detail, url, request, response }): raises an issue on Checks ▸ Issues (source = your extension name). severity: critical, high, medium, low, info.',
      'belchy.addCheck(yaml): registers a declarative YAML check (same format as the Checks page) for as long as the extension is enabled.',
    ],
    code: `belchy.addCheck(\`
id: debug-header
name: Debug header accepted
type: passive
severity: info
confidence: firm
description: The response contains a debug marker.
match:
  - where: response.header.x-debug-token
    exists: true
report: "X-Debug-Token present."
\`);`,
  },
  {
    id: 'fuzz', title: 'Fuzzer payloads',
    text: ['belchy.addFuzzCategory({ id, name, description, payloads }): adds a payload category to the Fuzzer.'],
    code: `belchy.addFuzzCategory({
  id: 'tenant-ids',
  name: 'Tenant ids',
  description: 'Ids of the other test tenants',
  payloads: ['1001', '1002', '1003'],
});`,
  },
  {
    id: 'ui', title: 'Prompts, notifications, clipboard',
    text: [
      'await belchy.prompt(question, default) → string or null (cancelled).',
      'await belchy.prompt(title, [{ key, label, value }]) → { key: value } or null.',
      'belchy.notify(message, "info" | "ok" | "error"): a toast. belchy.copy(text): copy to the clipboard. belchy.log(...): the Output panel.',
    ],
    code: `belchy.addRequestTransform('Set a header…', async (ctx) => {
  const v = await belchy.prompt('Set header', [
    { key: 'name', label: 'Name', value: 'X-Role' },
    { key: 'value', label: 'Value', value: 'admin' },
  ]);
  if (!v) return null;
  belchy.notify(\`\${v.name} set\`, 'ok');
  return belchy.http.setHeader(ctx.request, v.name, v.value);
});`,
  },
  {
    id: 'http', title: 'HTTP helpers (belchy.http)',
    text: ['All helpers take and return raw request text, so they chain.'],
    rows: [
      ['parse(text)', '{ method, path, query, params, version, headers: [[name, value]], body }'],
      ['build(parsed)', 'request text from a parse() object (after editing it)'],
      ['header(text, name)', 'first header value (case-insensitive) or null'],
      ['setHeader(text, name, value)', 'replace or add a header'],
      ['removeHeader(text, name)', 'remove every header with that name'],
      ['body(text) / setBody(text, body)', 'read / replace the body'],
      ['query(text) / setQuery(text, obj)', 'query parameters as an object / replace them'],
      ['form(body) / toForm(obj)', 'parse / build x-www-form-urlencoded'],
      ['cookies(text)', 'Cookie header as an object'],
      ['url(ctx)', 'full URL of { target, request }'],
      ['status(response)', 'status code of a raw response'],
      ['responseHeader(response, name)', 'response header value or null'],
      ['responseBody(response)', 'response body text'],
    ],
    code: `let req = ctx.request;
req = belchy.http.setQuery(req, { ...belchy.http.query(req), debug: 'true' });
req = belchy.http.setHeader(req, 'Accept', 'application/json');
const { method, path, params } = belchy.http.parse(req);`,
  },
  {
    id: 'utils', title: 'JWT, encoding, storage',
    rows: [
      ['belchy.jwt.find(text)', 'every JWT in a string'],
      ['belchy.jwt.decode(token)', '{ header, payload, signature } or null'],
      ['belchy.decode.base64 / base64url / url', 'decode, returning "" (or the input) on bad data'],
      ['belchy.encode.base64 / url', 'encode'],
      ['await belchy.sha256(text)', 'hex digest'],
      ['belchy.randomString(n)', 'lowercase letters and digits'],
      ['await belchy.storage.get(key, fallback)', 'per-extension value that survives restarts'],
      ['await belchy.storage.set(key, value)', 'store any JSON value'],
    ],
    code: `const runs = (await belchy.storage.get('runs', 0)) + 1;
await belchy.storage.set('runs', runs);
belchy.log('run #' + runs);`,
  },
];

// ---------------------------------------------------------------------------- scaffold

export const CAPABILITIES = [
  ['menu', 'Right-click action', 'A menu item on any request that shows a results window'],
  ['transform', 'Request transform', 'Rewrites the request in Repeater / Intruder editors'],
  ['passive', 'Passive scanner', 'Inspects every proxied response and reports issues'],
  ['active', 'Active test', 'Sends variants of a request and compares the responses'],
  ['fuzz', 'Fuzzer payloads', 'Adds a payload category to the Fuzzer'],
  ['check', 'YAML check', 'Registers a declarative check while enabled'],
];

export const slug = (s) => String(s || '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 48);

const SNIPPETS = {
  menu: (m) => `// Right-click any request → Extensions ▸ ${m.name} ▸ Analyse request
belchy.addMenuItem('Analyse request', (ctx) => {
  // ctx = { url, target: { host, port, tls }, request, response }
  const req = belchy.http.parse(ctx.request);
  belchy.report({
    title: '${m.name.replace(/'/g, "\\'")}',
    subtitle: ctx.url,
    sections: [
      { heading: 'Request', kv: { method: req.method, path: req.path, headers: req.headers.length, status: belchy.http.status(ctx.response) || undefined } },
      { heading: 'Parameters', table: { columns: ['Name', 'Value'], rows: Object.entries(req.params) } },
    ],
    actions: [{ label: 'Send to Repeater', kind: 'repeater', target: ctx.target, request: ctx.request, primary: true }],
  });
});
`,
  transform: () => `// Right-click inside an editable request (Repeater…) → Extensions ▸ … ▸ Add debug header
belchy.addRequestTransform('Add debug header', (ctx) => {
  return belchy.http.setHeader(ctx.request, 'X-Debug', '1'); // the new request text, or null for no change
});
`,
  passive: () => `// Every response passing through the proxy while this extension is enabled
const seen = new Set();
belchy.onResponse((e) => {
  // e = { url, target, request, response, status }
  const body = belchy.http.responseBody(e.response || '');
  if (!/Traceback \\(most recent call last\\)|Exception in thread|at [\\w.$]+\\([\\w]+\\.java:\\d+\\)/.test(body)) return;
  const key = e.url.split('?')[0];
  if (seen.has(key)) return; // one issue per endpoint
  seen.add(key);
  belchy.addIssue({ name: 'Stack trace in response', severity: 'low', detail: 'The response contains a stack trace.', url: e.url, request: e.request, response: e.response });
});
`,
  active: () => `// Sends one probe per query parameter and compares it with the original response
belchy.addMenuItem('Probe parameters with a quote', async (ctx) => {
  const base = await belchy.send(ctx.target, ctx.request);
  const q = belchy.http.query(ctx.request);
  const rows = [];
  for (const name of Object.keys(q)) {
    const probe = belchy.http.setQuery(ctx.request, { ...q, [name]: q[name] + "'" });
    const r = await belchy.send(ctx.target, probe);
    rows.push([name, base.status, r.status, r.size - base.size]);
  }
  belchy.report({
    title: 'Quote probe',
    subtitle: ctx.url,
    sections: [rows.length ? { table: { columns: ['Parameter', 'Baseline', 'With quote', 'Δ size'], rows } } : { text: 'No query parameters.' }],
  });
});
`,
  fuzz: (m) => `// Fuzzer ▸ payload categories
belchy.addFuzzCategory({
  id: 'payloads',
  name: '${m.name.replace(/'/g, "\\'")}',
  description: 'Custom payloads',
  payloads: ['blchy-test-1', '"><svg onload=alert(1)>', "' OR '1'='1"],
});
`,
  check: (m) => `// A YAML check (same format as the Checks page), active while this extension is enabled
belchy.addCheck(\`
id: ${m.id}-check
name: Debug token header
type: passive
severity: info
confidence: firm
description: The response exposes a debug token header.
match:
  - where: response.header.x-debug-token
    exists: true
report: "X-Debug-Token present."
\`);
`,
};

/** A runnable extension skeleton for the chosen capabilities. */
export function scaffold(meta, caps) {
  const m = { ...meta, id: slug(meta.id || meta.name) || 'my-extension', name: String(meta.name || 'My extension').trim() };
  const one = (s) => String(s || '').replace(/[\r\n]+/g, ' ').trim();
  const parts = caps.filter((c) => SNIPPETS[c]).map((c) => SNIPPETS[c](m));
  return [
    '// ==BelchyExtension==',
    `// @id          ${m.id}`,
    `// @name        ${one(m.name)}`,
    '// @version     1.0.0',
    `// @author      ${one(meta.author) || 'me'}`,
    `// @description ${one(meta.description) || 'What it does'}`,
    '// ==/BelchyExtension==',
    '',
    '// Runs sandboxed in a Web Worker. Full API reference: Extensions ▸ API.',
    '',
    parts.length ? parts.join('\n') : "belchy.log('hello from " + one(m.name).replace(/'/g, "\\'") + "');\n",
  ].join('\n');
}
