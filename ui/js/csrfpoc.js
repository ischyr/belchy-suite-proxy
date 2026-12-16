// CSRF PoC generator (right-click a request › Generate CSRF PoC…). Builds the attacker page for a
// request — an auto-submitting form (URL-encoded, multipart or text/plain), or fetch() when a form
// can't express it — explains what will stop it (SameSite cookies, custom headers, tokens,
// content-type checks) and opens it in the proxied browser from a cross-site origin.
import { h, toast, copyText, modal, debounce, originOf } from './util.js';
import { invoke } from './api.js';
import { saveText } from './actions.js';

const TOKEN_RE = /csrf|xsrf|_token|^token$|authenticity|nonce|__requestverificationtoken|anti.?forgery/i;
const FORM_TYPES = ['application/x-www-form-urlencoded', 'multipart/form-data', 'text/plain'];
// headers a cross-site page can't make the browser send without a CORS preflight
const PLAIN_HEADERS = /^(host|cookie|user-agent|accept|accept-language|accept-encoding|content-type|content-length|connection|origin|referer|cache-control|pragma|upgrade-insecure-requests|te|priority|dnt|keep-alive|sec-.*|if-.*)$/i;

export const TECHNIQUES = [
  ['auto', 'Auto'],
  ['form', 'Form — URL-encoded'],
  ['multipart', 'Form — multipart'],
  ['plain', 'Form — text/plain (JSON / XML bodies)'],
  ['fetch', 'fetch() with credentials'],
  ['link', 'Link / image (GET)'],
];

// ---------------------------------------------------------------- parsing

const attr = (s) => String(s).replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/\r/g, '&#13;').replace(/\n/g, '&#10;');
// a JS string literal that is also safe inside <script>: no '<' (</script>), no raw line separators
const BS = String.fromCharCode(92);
const jsStr = (s) => JSON.stringify(String(s)).split('<').join(`${BS}u003c`).split(String.fromCharCode(0x2028)).join(`${BS}u2028`).split(String.fromCharCode(0x2029)).join(`${BS}u2029`);

function decode(s) {
  try { return decodeURIComponent(s.replace(/\+/g, ' ')); } catch { return s; }
}

function pairs(q) {
  return q.split('&').filter((p) => p !== '').map((p) => {
    const i = p.indexOf('=');
    return i < 0 ? [decode(p), ''] : [decode(p.slice(0, i)), decode(p.slice(i + 1))];
  });
}

export function parseRequest(text, target) {
  const t = String(text || '').replace(/\r\n/g, '\n');
  const cut = t.indexOf('\n\n');
  const head = cut < 0 ? t.trimEnd() : t.slice(0, cut);
  const body = cut < 0 ? '' : t.slice(cut + 2);
  const [line = '', ...hl] = head.split('\n');
  const m = /^(\S+)\s+(\S+)/.exec(line.trim()) || [];
  const method = (m[1] || 'GET').toUpperCase();
  const rawPath = m[2] || '/';
  const headers = hl.map((l) => { const i = l.indexOf(':'); return i > 0 ? [l.slice(0, i).trim(), l.slice(i + 1).trim()] : null; }).filter(Boolean);
  const get = (n) => headers.find(([k]) => k.toLowerCase() === n)?.[1] || '';
  let url;
  if (/^https?:\/\//i.test(rawPath)) url = rawPath;
  else {
    const host = get('host');
    const origin = target && target.host ? originOf(target) : `https://${host}`;
    url = origin + (rawPath.startsWith('/') ? rawPath : `/${rawPath}`);
  }
  const ctFull = get('content-type');
  const ct = ctFull.split(';')[0].trim().toLowerCase();
  const qi = url.indexOf('?');
  return {
    method, url, headers, body, ct, ctFull,
    base: qi < 0 ? url : url.slice(0, qi),
    query: qi < 0 ? [] : pairs(url.slice(qi + 1).split('#')[0]),
    cookies: get('cookie').split(';').map((c) => c.split('=')[0].trim()).filter(Boolean),
    auth: get('authorization'),
    custom: headers.filter(([k]) => !PLAIN_HEADERS.test(k)).map(([k, v]) => [k, v]),
  };
}

/** multipart/form-data parts: { name, filename, type, value }. */
function multipartParts(ctFull, body) {
  const b = /boundary="?([^";]+)"?/i.exec(ctFull)?.[1];
  if (!b) return null;
  const out = [];
  for (const chunk of body.split(`--${b}`).slice(1)) {
    if (chunk.startsWith('--')) break;
    const c = chunk.replace(/^\r?\n/, '');
    const i = c.search(/\r?\n\r?\n/);
    if (i < 0) continue;
    const hdr = c.slice(0, i);
    const value = c.slice(i).replace(/^\r?\n\r?\n/, '').replace(/\r?\n$/, '');
    const name = /name="([^"]*)"/i.exec(hdr)?.[1];
    if (name == null) continue;
    out.push({ name, filename: /filename="([^"]*)"/i.exec(hdr)?.[1] ?? null, type: /content-type:\s*([^\r\n]+)/i.exec(hdr)?.[1] || '', value });
  }
  return out;
}

/** text/plain form trick: one field whose name=value is exactly the body (JSON gets a padding key). */
function plainField(body) {
  const b = body.replace(/\s+$/, '');
  const eq = b.indexOf('=');
  if (eq >= 0) return { name: b.slice(0, eq), value: b.slice(eq + 1), exact: true };
  if (/^\{[\s\S]*\}$/.test(b)) {
    const inner = b.slice(0, -1).replace(/\s+$/, '');
    const name = /^\{\s*$/.test(inner) ? `${inner}"belchy":"` : `${inner},"belchy":"`;
    return { name, value: '"}', exact: false, json: true };
  }
  return { name: b, value: '', exact: false };
}

// ---------------------------------------------------------------- generation

/**
 * Builds the PoC. opts: technique, autoSubmit, referer ('normal' | 'strip' | 'none'),
 * dropTokens, override (adds _method for PUT/PATCH/DELETE sent as a form), customHeaders (fetch).
 * Returns { html, technique, notes: [[level, text]] }.
 */
export function buildPoc(target, text, opts = {}) {
  const r = parseRequest(text, target);
  const o = { technique: 'auto', autoSubmit: true, referer: 'strip', dropTokens: false, override: false, customHeaders: false, ...opts };
  const notes = [];
  const keep = ([n]) => !(o.dropTokens && TOKEN_RE.test(n));
  const parts = r.ct === 'multipart/form-data' ? multipartParts(r.ctFull, r.body) : null;
  const hasFiles = !!parts?.some((p) => p.filename != null);
  const simpleMethod = r.method === 'GET' || r.method === 'POST';
  const isForm = r.ct === 'application/x-www-form-urlencoded' || (!r.ct && r.body && /^[^=&\s]+=/.test(r.body));

  let tech = o.technique;
  if (tech === 'auto') {
    if (r.method === 'GET' || r.method === 'HEAD') tech = 'form';
    else if (!simpleMethod && !o.override) tech = 'fetch';
    else if (parts) tech = hasFiles ? 'fetch' : 'multipart';
    else if (isForm || !r.body.trim()) tech = 'form';
    else tech = 'plain';
  }
  if (tech === 'link' && r.method !== 'GET') {
    notes.push(['warn', 'A link or image can only send GET — using a form instead.']);
    tech = 'form';
  }

  // fields
  let fields;
  let getForm = false;
  if (r.method === 'GET' || r.method === 'HEAD') { fields = r.query.filter(keep); getForm = true; }
  else if (parts) fields = parts.filter((p) => p.filename == null).map((p) => [p.name, p.value]).filter(keep);
  else if (isForm) fields = pairs(r.body.trim()).filter(keep);
  else fields = [];
  const dropped = (r.method === 'GET' ? r.query : parts ? parts.map((p) => [p.name]) : isForm ? pairs(r.body.trim()) : []).filter((f) => !keep(f)).map(([n]) => n);

  const comment = '<!-- CSRF PoC generated by Belchy -->';
  const meta = o.referer === 'none' ? '\n    <meta name="referrer" content="no-referrer">' : '';
  const push = o.referer === 'strip' ? "\n      history.pushState('', '', '/');" : '';
  const submitJs = "HTMLFormElement.prototype.submit.call(document.forms[0]);";
  const wrap = (bodyHtml, script) => `<html>\n  ${comment}\n  <head>${meta}\n  </head>\n  <body>\n${bodyHtml}${script ? `\n    <script>${push}\n      ${script}\n    </script>` : ''}\n  </body>\n</html>\n`;
  let html;
  let method = r.method;

  if (tech === 'link') {
    html = wrap(`    <a href="${attr(r.url)}">Click me</a>\n    <img src="${attr(r.url)}" style="display:none">`, o.autoSubmit ? `location = ${jsStr(r.url)};` : '');
  } else if (tech === 'fetch') {
    const init = [];
    let bodyJs = '';
    let mode = 'no-cors';
    const sendCt = parts ? '' : r.ctFull;
    const safeCt = !sendCt || FORM_TYPES.includes(r.ct);
    const extra = o.customHeaders ? r.custom.filter(([k]) => !(o.dropTokens && TOKEN_RE.test(k))) : [];
    if (!simpleMethod || !safeCt || extra.length) mode = 'cors';
    if (parts) {
      const lines = ['const data = new FormData();'];
      for (const p of parts) {
        if (o.dropTokens && TOKEN_RE.test(p.name)) continue;
        if (p.filename != null) lines.push(`data.append(${jsStr(p.name)}, new Blob([${jsStr(p.value)}], { type: ${jsStr(p.type || 'application/octet-stream')} }), ${jsStr(p.filename)});`);
        else lines.push(`data.append(${jsStr(p.name)}, ${jsStr(p.value)});`);
      }
      bodyJs = lines.join('\n      ');
      init.push('body: data');
    } else if (r.method !== 'GET' && r.method !== 'HEAD' && r.body) {
      const b = isForm && o.dropTokens ? pairs(r.body.trim()).filter(keep).map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`).join('&') : r.body;
      init.push(`body: ${jsStr(b)}`);
    }
    const headerObj = [...(sendCt ? [['Content-Type', r.ctFull]] : []), ...extra];
    if (headerObj.length) init.unshift(`headers: { ${headerObj.map(([k, v]) => `${jsStr(k)}: ${jsStr(v)}`).join(', ')} }`);
    init.unshift(`method: ${jsStr(r.method)}`, `mode: '${mode}'`, "credentials: 'include'");
    const call = `${bodyJs ? `${bodyJs}\n      ` : ''}fetch(${jsStr(r.url)}, {\n        ${init.join(',\n        ')}\n      });`;
    html = wrap(`    <button onclick="go()">Submit request</button>`, `function go() {\n      ${call}\n      }${o.autoSubmit ? '\n      go();' : ''}`);
    if (mode === 'cors') notes.push(['warn', `This request needs a CORS preflight (${[!simpleMethod && `method ${r.method}`, !safeCt && `Content-Type ${r.ct}`, extra.length && 'custom headers'].filter(Boolean).join(', ')}): it only works if the server's CORS policy allows the attacker origin with credentials.`]);
    else notes.push(['info', 'fetch() in no-cors mode sends the request with cookies; the attacker page can’t read the response (it doesn’t need to).']);
  } else {
    // forms
    if (!simpleMethod) {
      method = 'POST';
      if (o.override) fields = [['_method', r.method], ...fields];
      notes.push(['warn', `HTML forms can only send GET or POST — this sends POST${o.override ? ` with _method=${r.method} (works on frameworks that honour method override: Rails, Laravel, Express method-override…)` : '. Tick “Method override” to add _method, or use fetch()'}.`]);
    }
    let enctype = '';
    let fieldHtml;
    if (tech === 'plain' && !getForm) {
      enctype = ' enctype="text/plain"';
      const f = plainField(r.body);
      fieldHtml = `      <input type="hidden" name="${attr(f.name)}" value="${attr(f.value)}" />`;
      if (f.json) notes.push(['info', 'JSON body sent as text/plain: an extra "belchy" key carries the “=” the form adds, so the body stays valid JSON.']);
      else if (!f.exact) notes.push(['warn', 'The body has no “=” — the form adds one at the end, which may break parsing.']);
      if (r.ct && r.ct !== 'text/plain') notes.push(['warn', `Sent as Content-Type: text/plain instead of ${r.ct} — works only if the server doesn’t check the content type.`]);
    } else {
      if (tech === 'multipart' && !getForm) enctype = ' enctype="multipart/form-data"';
      if (tech === 'plain' && getForm) notes.push(['info', 'A GET request has no body — sent as a plain GET form.']);
      if (!isForm && !parts && r.body.trim() && !getForm) notes.push(['warn', `The ${r.ct || 'request'} body isn’t form data — switch the technique to text/plain or fetch().`]);
      if (hasFiles && tech !== 'fetch') notes.push(['warn', 'File parts can’t be set in a plain form — use fetch() to send them.']);
      fieldHtml = fields.map(([n, v]) => `      <input type="hidden" name="${attr(n)}" value="${attr(v)}" />`).join('\n');
    }
    const action = getForm ? r.base : r.url;
    const form = `    <form action="${attr(action)}" method="${getForm ? 'GET' : method}"${enctype}>\n${fieldHtml ? `${fieldHtml}\n` : ''}      <input type="submit" value="Submit request" />\n    </form>`;
    html = wrap(form, o.autoSubmit ? submitJs : '');
  }
  if (dropped.length) notes.push(['info', `Dropped token-like parameter${dropped.length === 1 ? '' : 's'}: ${dropped.join(', ')} — if the request still works, the token isn’t checked.`]);
  return { html, technique: tech, notes, request: r };
}

/** What will stop the attack: cookies (with their SameSite from History), headers, tokens. */
export function analyse(r, flags, technique) {
  const out = [];
  const crossSiteGet = technique === 'link' || (technique === 'form' && r.method === 'GET');
  if (!r.cookies.length) {
    out.push(r.auth
      ? ['bad', 'Authentication is an Authorization header — browsers never add it to a cross-site request, so this request is not CSRF-able as is.']
      : ['warn', 'The request carries no cookies — check that it is authenticated at all (an unauthenticated action is rarely a CSRF finding).']);
  }
  for (const c of flags) {
    const where = c.found ? ` (set by ${c.set_by})` : '';
    if (!c.found) out.push(['warn', `Cookie ${c.name}: SameSite unknown (not set in captured traffic). Chrome treats cookies without SameSite as Lax.`]);
    else if (c.samesite === 'Strict') out.push(['bad', `Cookie ${c.name} is SameSite=Strict${where} — not sent on any cross-site request.`]);
    else if (c.samesite === 'Lax' || c.samesite === '') {
      const lbl = c.samesite ? 'SameSite=Lax' : 'set without SameSite (Lax by default in Chrome; Firefox / Safari may still send it)';
      out.push([crossSiteGet ? 'ok' : 'bad', `Cookie ${c.name} is ${lbl}${where} — ${crossSiteGet ? 'sent on a top-level GET navigation, so this GET PoC carries it' : 'not sent with a cross-site POST / fetch (Chrome lets a cookie set in the last 2 minutes through a top-level POST)'}.`]);
    } else if (c.samesite === 'None') out.push(['ok', `Cookie ${c.name} is SameSite=None${c.secure ? '' : ' without Secure (browsers reject that)'}${where} — sent cross-site.`]);
  }
  const custom = r.custom.filter(([k]) => !/^authorization$/i.test(k));
  if (custom.length) out.push(['warn', `Custom header${custom.length === 1 ? '' : 's'} ${custom.map(([k]) => k).join(', ')}: a cross-site form can’t send ${custom.length === 1 ? 'it' : 'them'}. If the server requires ${custom.length === 1 ? 'it' : 'them'} (e.g. X-Requested-With, X-CSRF-Token), CSRF is blocked — try removing ${custom.length === 1 ? 'it' : 'them'} in Repeater first.`]);
  const tokens = [...r.query, ...(r.ct === 'application/x-www-form-urlencoded' ? pairs(r.body.trim()) : []), ...r.headers].map(([n]) => n).filter((n) => TOKEN_RE.test(n));
  if (tokens.length) out.push(['warn', `Anti-CSRF token${tokens.length === 1 ? '' : 's'}: ${[...new Set(tokens)].join(', ')}. Check the server rejects the request without it, with an empty value, and with another session’s value — or tick “Drop token-like parameters”.`]);
  if (r.method === 'GET' && technique !== 'link') out.push(['info', 'A state-changing GET is CSRF-able with a plain link or image too (technique “Link / image”).']);
  return out;
}

// ---------------------------------------------------------------- dialog

/** Opens the generator for a request. */
export function openCsrfPoc(target, requestText) {
  const opts = { technique: 'auto', autoSubmit: true, referer: 'strip', dropTokens: false, override: false, customHeaders: false };
  let flags = [];
  let last = null;

  const reqEl = h('textarea', { class: 'input mono csrf-req', spellcheck: 'false' });
  reqEl.value = String(requestText || '').replace(/\r\n/g, '\n');
  const outEl = h('textarea', { class: 'input mono csrf-out', spellcheck: 'false' });
  const techEl = h('select', { class: 'select sm' }, TECHNIQUES.map(([v, l]) => h('option', { value: v }, l)));
  const usedEl = h('span', { class: 'faint csrf-used' });
  const refEl = h('select', { class: 'select sm', title: 'What the Referer header shows' },
    h('option', { value: 'strip' }, 'Referer: origin only'),
    h('option', { value: 'none' }, 'No Referer'),
    h('option', { value: 'normal' }, 'Referer: full PoC URL'));
  const check = (key, label, title) => {
    const cb = h('input', { type: 'checkbox' });
    cb.checked = opts[key];
    cb.addEventListener('change', () => { opts[key] = cb.checked; regen(); });
    return h('label', { class: 'sc-check', title }, cb, label);
  };
  const overrideEl = check('override', 'Method override (_method)', 'Send PUT / PATCH / DELETE as a POST form with a _method field');
  const headersEl = check('customHeaders', 'Send custom headers (fetch)', 'Include the request’s non-standard headers — they force a CORS preflight');
  const notesEl = h('div', { class: 'csrf-notes' });
  techEl.addEventListener('change', () => { opts.technique = techEl.value; regen(); });
  refEl.addEventListener('change', () => { opts.referer = refEl.value; regen(); });

  function render() {
    notesEl.replaceChildren();
    if (!last) return;
    const all = [...analyse(last.request, flags, last.technique), ...last.notes];
    for (const [lvl, t] of all) notesEl.append(h('div', { class: `csrf-note ${lvl}` }, h('span', { class: 'csrf-dot' }), h('span', {}, t)));
  }

  function regen() {
    try {
      last = buildPoc(target, reqEl.value, opts);
      outEl.value = last.html;
      usedEl.textContent = opts.technique === 'auto' ? `→ ${TECHNIQUES.find(([v]) => v === last.technique)?.[1] || last.technique}` : '';
      const m = last.request.method;
      overrideEl.hidden = m === 'GET' || m === 'POST' || m === 'HEAD';
      headersEl.hidden = !last.request.custom.length;
    } catch (e) {
      outEl.value = `<!-- ${String(e)} -->`;
    }
    render();
  }

  async function loadFlags() {
    const r = parseRequest(reqEl.value, target);
    let host = target?.host;
    try { host = host || new URL(r.url).hostname; } catch { /* ignore */ }
    if (!host || !r.cookies.length) { flags = []; render(); return; }
    flags = await invoke('csrf_cookie_flags', { host, names: r.cookies }).catch(() => []);
    render();
  }

  const regenSoon = debounce(() => { regen(); loadFlags(); }, 300);
  reqEl.addEventListener('input', regenSoon);

  async function testInBrowser() {
    try {
      const url = await invoke('csrf_poc_serve', { html: outEl.value });
      await invoke('launch_browser', { url });
      toast(`Opened in the proxied browser: ${url}`, 'ok', 5000, { label: 'Copy URL', onClick: () => copyText(url) });
    } catch (e) { toast(String(e), 'error', 6000); }
  }

  async function copyUrl() {
    const url = await invoke('csrf_poc_serve', { html: outEl.value }).catch((e) => { toast(String(e), 'error'); return null; });
    if (url) { copyText(url); toast('URL copied — open it in a browser that uses Belchy as its proxy', 'ok', 3500); }
  }

  const body = h('div', { class: 'csrf' },
    h('div', { class: 'csrf-opts' },
      h('label', { class: 'csrf-opt' }, h('span', {}, 'Technique'), techEl), usedEl,
      refEl,
      check('autoSubmit', 'Auto-submit', 'Submit as soon as the page opens'),
      check('dropTokens', 'Drop token-like parameters', 'Leave out csrf / xsrf / token / nonce fields — does the server still accept it?'),
      overrideEl, headersEl),
    h('div', { class: 'csrf-panes' },
      h('div', { class: 'csrf-pane' }, h('div', { class: 'csrf-cap' }, 'Request ', h('span', { class: 'faint' }, '— edit it and the PoC follows')), reqEl),
      h('div', { class: 'csrf-pane' }, h('div', { class: 'csrf-cap' }, 'CSRF HTML ', h('span', { class: 'faint' }, '— editable')), outEl)),
    notesEl);

  modal({
    title: 'CSRF PoC generator',
    width: 1180,
    body,
    actions: [
      { label: 'Copy test URL', action: () => copyUrl() },
      { label: 'Save .html', action: () => saveText('csrf-poc.html', outEl.value) },
      { label: 'Copy HTML', action: () => { copyText(outEl.value); toast('PoC copied', 'ok', 1500); } },
      { label: 'Test in browser', cls: 'primary', action: () => testInBrowser() },
    ],
  });
  regen();
  loadFlags();
}
