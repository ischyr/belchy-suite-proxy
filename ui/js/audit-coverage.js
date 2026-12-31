// Audit coverage catalog: the issue taxonomy (Burp-style "issue definitions"), each class mapped
// to the automatic checks that find it and/or the dedicated tool that tests it. The Audit tab joins
// this against checks_list() so you can see, at a glance, that a live audit covers everything —
// and exactly what is still a gap. `match` entries are check ids OR tags (see assets/.../checks/).
// `tool` is a nav view id (an interactive tester you run yourself). Keep this honest: only list a
// check/tool that really exists, so the "gap" rows are a true backlog.

export const TOOL_LABEL = {
  cors: 'CORS tester', jwt: 'JWT editor', oauth: 'OAuth analyzer', xxe: 'XXE tester',
  upload: 'Upload tester', headers: 'Security headers', authmatrix: 'Auth matrix', authz: 'Access control',
  idor: 'IDOR hunter', ratelimit: 'Rate limit', params: 'Param discovery', bypasser: '403 bypass',
  jsrecon: 'JS analyzer', apispec: 'API', nuclei: 'Nuclei', soap: 'SOAP/XML', repeater: 'Repeater',
  intruder: 'Intruder', comparer: 'Comparer', scanning: 'Scanning',
};

// Each group mirrors the user's checklist categories. item = { name, sev, match?, tool?, note? }
export const GROUPS = [
  { group: 'Injection', items: [
    { name: 'SQL injection (error / UNION)', sev: 'high', match: ['sql-error-based', 'sql-error-passive'] },
    { name: 'Blind SQL injection (time-based)', sev: 'high', match: ['sql-time-based'] },
    { name: 'NoSQL injection', sev: 'high', match: ['nosql'] },
    { name: 'OS command injection', sev: 'high', match: ['command-injection'] },
    { name: 'Blind command injection (time)', sev: 'high', match: ['command-injection-time'] },
    { name: 'Server-side template injection (SSTI)', sev: 'high', match: ['ssti'], tool: 'repeater', note: 'Arithmetic probe; RCE confirmation is a gap.' },
    { name: 'Cross-site scripting (reflected)', sev: 'high', match: ['xss'] },
    { name: 'Stored / DOM XSS', sev: 'high', match: ['dom-xss-source-sink'], note: 'DOM source→sink flagged passively; stored-XSS correlation is a gap.' },
    { name: 'CRLF / HTTP response splitting', sev: 'medium', match: ['crlf'] },
    { name: 'XML external entity (XXE)', sev: 'high', tool: 'xxe' },
    { name: 'HTTP parameter pollution', sev: 'low', note: 'Gap — planned.' },
    { name: 'LDAP injection', sev: 'high', match: ['ldap'] },
    { name: 'XPath / XQuery injection', sev: 'high', match: ['xpath'] },
    { name: 'Insecure deserialization', sev: 'high', match: ['serialized-object', 'serialized-object-response', 'viewstate-unencrypted', 'deserialization'], note: 'Serialized blobs flagged; active confirm is a gap.' },
  ] },
  { group: 'Access control & logic', items: [
    { name: 'IDOR / BOLA', sev: 'high', tool: 'idor' },
    { name: 'Broken / missing authorization', sev: 'high', tool: 'authmatrix' },
    { name: 'Privilege escalation (vert. / horiz.)', sev: 'high', tool: 'authz' },
    { name: 'Forced browsing / hidden endpoints', sev: 'medium', tool: 'bypasser', note: 'Also fed by the JS analyzer; Never touched lists what pages link to but nobody opened.' },
    { name: '403 / 401 bypass', sev: 'medium', tool: 'bypasser' },
    { name: 'Mass assignment / hidden params', sev: 'medium', match: ['native-hidden-params'], tool: 'params' },
    { name: 'Business-logic flaw / step skip', sev: 'high', note: 'Manual — use Repeater / Macros.' },
    { name: 'Race condition', sev: 'high', tool: 'repeater', note: 'Single-packet / group send in Repeater; auto-detect is a gap.' },
    { name: 'Cross-site request forgery (CSRF)', sev: 'medium', match: ['csrf-no-token', 'html-csrf-weak', 'html-csrf-empty'], note: 'Confirm with right-click › Generate CSRF PoC.' },
    { name: 'Role / privilege in a client cookie', sev: 'medium', match: ['authz-in-cookie'] },
  ] },
  { group: 'Authentication & session', items: [
    { name: 'Credentials / password over HTTP', sev: 'high', match: ['password-over-http', 'basic-auth-over-http', 'form-action-http'] },
    { name: 'Password form sent with GET', sev: 'medium', match: ['password-form-get'] },
    { name: 'Session ID in URL', sev: 'medium', match: ['session-id-in-url'] },
    { name: 'JWT in URL / weak JWT', sev: 'medium', match: ['jwt-in-url', 'native-jwt'], tool: 'jwt', note: 'JWT editor › Test sends forged tokens and shows which ones the server accepts.' },
    { name: 'Cookie flags (HttpOnly/Secure/SameSite)', sev: 'low', match: ['cookies', 'cookie-without-httponly', 'cookie-samesite-none-insecure'] },
    { name: 'OAuth / OIDC misconfig', sev: 'medium', match: ['oauth-no-state', 'oauth-implicit-flow', 'oauth-code-no-pkce', 'oauth-weak-state', 'oauth-plain-pkce', 'oauth-redirect-local', 'oauth-token-query'], tool: 'oauth', note: 'OAuth › Test tries other return addresses, scopes, and a login without state or PKCE.' },
    { name: 'Brute force / credential stuffing', sev: 'medium', tool: 'intruder', note: 'Rate-limit tester covers lockout.' },
    { name: 'User enumeration', sev: 'low', match: ['account-enumeration-message'], note: 'Message oracle flagged passively; status / timing differences are manual (Intruder).' },
    { name: 'Session fixation', sev: 'medium', match: ['login-keeps-session', 'cookie-from-param'], note: 'Seen passively at login; confirm by hand.' },
    { name: 'Session kept after logout', sev: 'low', match: ['logout-keeps-session', 'cookie-long-session'] },
    { name: 'Known signing secret (JWT, Flask, Express)', sev: 'critical', match: ['jwt-known-secret', 'jwt-known-secret-issued', 'cookie-flask-known-secret', 'cookie-express-known-secret'], tool: 'jwt' },
    { name: 'Default or common password accepted', sev: 'high', match: ['weak-login-accepted', 'basic-weak-password'] },
    { name: 'One-time code or reset token in a response', sev: 'high', match: ['otp-in-response', 'reset-token-in-response', 'mfa-secret-in-response', 'backup-codes-in-response'] },
    { name: 'Password reset / 2FA flaws', sev: 'high', tool: 'repeater', note: 'Manual; email-token capture is a gap.' },
  ] },
  { group: 'SSRF & server-side', items: [
    { name: 'SSRF (cloud metadata)', sev: 'high', match: ['ssrf-metadata'] },
    { name: 'Blind SSRF (out-of-band)', sev: 'high', note: 'OOB listener correlates callbacks.', match: ['ssrf-metadata'] },
    { name: 'Path traversal / LFI', sev: 'high', match: ['path-traversal', 'path-traversal-windows'] },
    { name: 'Remote file inclusion', sev: 'high', note: 'Covered by traversal + OOB.', match: ['path-traversal'] },
    { name: 'Host header injection', sev: 'medium', match: ['host-header'], note: 'Reflected XFH detection + OOB; reset-poisoning confirm is manual.' },
    { name: 'HTTP request smuggling / desync', sev: 'high', match: ['native-request-smuggling'] },
  ] },
  { group: 'API & web services', items: [
    { name: 'CORS misconfiguration', sev: 'high', match: ['cors'], tool: 'cors' },
    { name: 'GraphQL introspection', sev: 'medium', match: ['graphql-introspection'] },
    { name: 'GraphQL field suggestions', sev: 'low', match: ['graphql-field-suggestions'] },
    { name: 'JSONP endpoints', sev: 'low', match: ['jsonp-endpoint'] },
    { name: 'OpenAPI / Swagger exposed', sev: 'low', match: ['openapi-exposed'], tool: 'apispec', note: 'API › Endpoints imports it from the traffic, ready to send. Compare with a file lists endpoints nobody called.' },
    { name: 'Unsecured API endpoint / no auth', sev: 'high', tool: 'authmatrix', note: 'With an API file, API › Endpoints › Test… sends every endpoint again without the login.' },
    { name: 'Excessive data exposure', sev: 'medium', match: ['secrets-in-response', 'password-in-response', 'native-card-numbers', 'pack:API answers'] },
    { name: 'Lack of rate limiting', sev: 'low', tool: 'ratelimit' },
    { name: 'SOAP / XML endpoint issues', sev: 'medium', tool: 'soap' },
    { name: 'Hidden / proxy request headers', sev: 'low', match: ['native-hidden-headers'] },
  ] },
  { group: 'Client-side', items: [
    { name: 'Clickjacking (no X-Frame / CSP)', sev: 'medium', match: ['clickjacking'] },
    { name: 'JSON served as HTML (XSS)', sev: 'medium', match: ['json-as-html'] },
    { name: 'Open redirect', sev: 'medium', match: ['open-redirect'] },
    { name: 'Secrets / tokens in JavaScript', sev: 'high', tool: 'jsrecon' },
    { name: 'Prototype pollution', sev: 'medium', match: ['js-prototype-merge'], note: 'Deep merges of URL data are flagged; confirming it is manual.' },
    { name: 'Input reflected in the page, by place', sev: 'high', match: ['pack:Reflected input'] },
    { name: 'Risky code in scripts (DOM)', sev: 'medium', match: ['pack:Scripts in the browser'] },
    { name: 'Compromised or unpinned scripts', sev: 'high', match: ['html-script-abandoned', 'html-script-ip', 'html-script-latest', 'html-skimmer'] },
    { name: 'Reverse tabnabbing', sev: 'low', match: ['html-opener'] },
    { name: 'postMessage without origin check', sev: 'low', match: ['postmessage-no-origin'] },
    { name: 'Third-party scripts without SRI', sev: 'low', match: ['native-third-party-scripts'] },
    { name: 'Flash / Silverlight cross-domain', sev: 'low', match: ['permissive-crossdomain', 'permissive-clientaccesspolicy'] },
  ] },
  { group: 'Security misconfiguration', items: [
    { name: 'Missing security headers', sev: 'low', match: ['missing-hsts', 'missing-xcto', 'headers'] },
    { name: 'Content-Security-Policy weaknesses', sev: 'low', match: ['native-csp', 'csp'] },
    { name: 'TRACE / risky HTTP methods', sev: 'low', match: ['trace-enabled', 'risky-methods-allowed'] },
    { name: 'Directory listing', sev: 'medium', match: ['directory-listing'] },
    { name: 'Debug / framework error page', sev: 'medium', match: ['framework-debug-page', 'aspnet-diagnostics-exposed', 'debug-toolbar-enabled'] },
    { name: 'Admin console reachable', sev: 'low', match: ['admin-console-exposed'] },
    { name: 'Default server page', sev: 'info', match: ['default-server-page'] },
    { name: 'Stack trace disclosure', sev: 'medium', match: ['stack-trace'] },
    { name: 'Errors of databases, frameworks and tools', sev: 'medium', match: ['pack:Error messages'] },
    { name: 'Internal consoles, files and services', sev: 'high', match: ['pack:Exposed files and consoles'] },
    { name: 'phpinfo / server-status exposed', sev: 'medium', match: ['phpinfo-exposed', 'apache-server-status'] },
    { name: 'Spring actuator exposed', sev: 'high', match: ['spring-actuator-env'] },
    { name: 'Cacheable per-user response', sev: 'low', match: ['cacheable-with-cookie', 'cacheable-authenticated'] },
    { name: 'Web cache poisoning / deception', sev: 'high', match: ['cache-poisoning'], note: 'Unkeyed-header reflection flagged; confirm it is cached. Deception probe is manual.' },
    { name: 'Content-type confusion / sniffing', sev: 'low', match: ['missing-xcto', 'json-as-html'] },
    { name: 'Server / tech version banner', sev: 'low', match: ['server-version', 'aspnet-version-headers'] },
  ] },
  { group: 'Data exposure & source', items: [
    { name: 'Exposed .git repository', sev: 'high', match: ['exposed-git'] },
    { name: 'Exposed .svn / source', sev: 'high', match: ['exposed-svn'] },
    { name: 'Exposed .env / config', sev: 'high', match: ['exposed-env'] },
    { name: 'Exposed .DS_Store', sev: 'low', match: ['exposed-ds-store'] },
    { name: 'Secrets / keys in responses', sev: 'high', match: ['secrets-in-response', 'saas-api-tokens', 'db-connection-string', 'pack:Secrets and tokens'] },
    { name: 'Open cloud storage', sev: 'high', match: ['bucket-s3-list', 'bucket-gcs-list', 'bucket-azure-list', 'bucket-firebase-open'] },
    { name: 'Personal data in responses', sev: 'high', match: ['pack:Personal data'] },
    { name: 'Server-side source code disclosure', sev: 'medium', match: ['source-code-disclosure'] },
    { name: 'Full path disclosure', sev: 'low', match: ['full-path-disclosure'] },
    { name: 'Sensitive HTML comments', sev: 'info', match: ['sensitive-html-comment'] },
    { name: 'JavaScript source maps', sev: 'info', match: ['source-map-exposed'] },
    { name: 'Payment card numbers', sev: 'medium', match: ['native-card-numbers'] },
    { name: 'PII (e-mail) in URL', sev: 'low', match: ['email-in-url'] },
    { name: 'Cloud storage buckets referenced', sev: 'info', match: ['cloud-storage-reference'] },
    { name: 'Credentials in URL', sev: 'medium', match: ['credentials-in-url'] },
    { name: 'Internal IP disclosure', sev: 'low', match: ['internal-ip-disclosure'] },
    { name: 'Backup / old files (.bak, ~, .old)', sev: 'medium', match: ['native-backup-files'] },
  ] },
  { group: 'Network & transport', items: [
    { name: 'Missing / weak HSTS', sev: 'low', match: ['missing-hsts', 'hsts-short-max-age'] },
    { name: 'Plain ws:// WebSocket', sev: 'low', match: ['websocket-plaintext'] },
    { name: 'Mixed content', sev: 'low', match: ['mixed-content'] },
    { name: 'Weak ciphers / outdated TLS', sev: 'medium', match: ['native-outdated-component'], note: 'OpenSSL version flagged from banners; a full TLS/cipher scan is still planned.' },
    { name: 'Subdomain takeover', sev: 'high', match: ['subdomain-takeover'] },
    { name: 'Outdated / vulnerable components', sev: 'medium', match: ['native-outdated-component', 'outdated'] },
  ] },
];

const STATUS = { live: 0, off: 1, tool: 2, gap: 3 };

// Join the catalog with the loaded checks. Returns groups → items with a resolved status.
export function buildCoverage(checkList) {
  const byId = new Map();
  const byTag = new Map();
  for (const c of checkList || []) {
    if (c.error) continue;
    byId.set(c.id, c);
    for (const t of c.pack ? [...(c.tags || []), 'pack:' + c.pack] : c.tags || []) { if (!byTag.has(t)) byTag.set(t, []); byTag.get(t).push(c); }
  }
  const resolve = (item) => {
    const seen = new Set();
    const matched = [];
    for (const m of item.match || []) {
      const hits = byId.has(m) ? [byId.get(m)] : byTag.get(m) || [];
      for (const c of hits) if (!seen.has(c.id)) { seen.add(c.id); matched.push(c); }
    }
    const anyOn = matched.some((c) => c.enabled);
    let status;
    if (matched.length) status = anyOn ? 'live' : 'off';
    else if (item.tool) status = 'tool';
    else status = 'gap';
    return { ...item, matched, status };
  };
  const groups = GROUPS.map((g) => ({ group: g.group, items: g.items.map(resolve) }));
  const all = groups.flatMap((g) => g.items);
  const tally = { live: 0, off: 0, tool: 0, gap: 0, total: all.length };
  for (const it of all) tally[it.status]++;
  // most-covered first within a group keeps the eye on live rows
  for (const g of groups) g.items.sort((a, b) => STATUS[a.status] - STATUS[b.status] || a.name.localeCompare(b.name));
  return { groups, tally };
}
