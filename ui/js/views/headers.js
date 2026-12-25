// Security headers & TLS (shcheck + testssl in one page). Per host: grades for TLS, CSP, HSTS,
// cookies, CORS, framing and the other security headers, each finding with how to fix it.
// A check fetches the host's page (following redirects on the site), probes http:// → https://
// and CORS, scans TLS (backend: raw ClientHellos), and reads what History already holds for the host
// (every Set-Cookie, the CSP of each page, nonce reuse) — grading lives in secheaders.js.
import { h, toast, split, copyText, esc, debounce } from '../util.js';
import * as es from '../emptystate.js';
import { iconEl } from '../icons.js';
import { invoke } from '../api.js';
import { VTable } from '../vtable.js';
import { pget, pset } from '../pstore.js';
import { on } from '../store.js';
import { startJob } from '../jobs.js';
import { splitResponse } from '../pocanalysis.js';
import { evaluateCsp, evaluateHsts, evaluateCookies, evaluateCors, evaluateFraming, evaluateOther, evaluateTls, overallGrade, allFindings, noncesOf, metaCsp, parseCsp, STRICT_CSP } from '../secheaders.js';

const CATS = [
  ['tls', 'TLS'],
  ['csp', 'Content Security Policy'],
  ['hsts', 'HSTS'],
  ['cookies', 'Cookies'],
  ['cors', 'CORS'],
  ['framing', 'Framing'],
  ['other', 'Other headers'],
];
const CORS_ORIGIN = 'https://belchy-cors-check.example';
const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36';

let results = {}; // key → result
let hostsSeen = []; // [{ host, tls, port, n }]
let table;
let detailEl;
let tabSeg;
let tab = 'summary';
let selKey = null;
let statusEl;
let inputEl;
let tlsCb;
let corsCb;
let runAllBtn;
let running = false;
let stop = false;

const keyOf = (e) => `${e.tls ? 'https' : 'http'}://${e.host}:${e.port}`;
const originOf = (e) => `${e.tls ? 'https' : 'http'}://${e.host}${(e.tls && e.port === 443) || (!e.tls && e.port === 80) ? '' : `:${e.port}`}`;
const gradeClass = (g) => (g === 'A+' || g === 'A' ? 'ga' : g === 'B' ? 'gb' : g === 'C' ? 'gc' : g === 'D' ? 'gd' : g === 'F' ? 'gf' : 'gn');
const badge = (g) => `<span class="sh-grade ${gradeClass(g)}">${esc(g || '—')}</span>`;
const save = debounce(() => pset('secheaders', { results }), 400);

// ---------------------------------------------------------------- checking

function parseInput(s) {
  const t = String(s || '').trim();
  if (!t) return null;
  const m = /^(https?):\/\/(\[[^\]]+\]|[^/:?#]+)(?::(\d+))?/i.exec(t);
  if (m) {
    const tls = m[1].toLowerCase() === 'https';
    return { host: m[2].replace(/^\[|\]$/g, '').toLowerCase(), tls, port: m[3] ? +m[3] : tls ? 443 : 80 };
  }
  const hp = /^([^/:\s]+)(?::(\d+))?$/.exec(t);
  if (!hp) return null;
  const port = hp[2] ? +hp[2] : 443;
  return { host: hp[1].toLowerCase(), tls: port !== 80, port };
}

const req = (e, path, extra = []) => [`GET ${path} HTTP/1.1`, `Host: ${originOf(e).replace(/^https?:\/\//, '')}`, `User-Agent: ${UA}`, 'Accept: text/html,application/xhtml+xml,*/*;q=0.8', 'Accept-Language: en-US,en;q=0.9', ...extra, 'Connection: close', '', ''].join('\n');

async function send(e, text) {
  const r = await invoke('repeater_send', { req: { target: { host: e.host, port: e.port, tls: e.tls }, text, update_cl: true } });
  return { status: r.status, raw: r.response.raw };
}

/** The page behind "/" (following redirects on the same host, up to 3). */
async function landing(e) {
  let path = '/';
  let first = null;
  for (let i = 0; i < 4; i++) {
    const r = await send(e, req(e, path));
    first = first || r;
    const sp = splitResponse(r.raw);
    const loc = sp.headers.find(([k]) => k.toLowerCase() === 'location')?.[1];
    if (!(r.status >= 300 && r.status < 400) || !loc) return { ...r, path, first };
    let u;
    try { u = new URL(loc, `${originOf(e)}${path}`); } catch { return { ...r, path, first }; }
    if (u.hostname.toLowerCase() !== e.host || (u.protocol === 'https:') !== e.tls) return { ...r, path, first, leaves: u.href };
    path = `${u.pathname}${u.search}`;
  }
  return { ...first, path, first };
}

async function checkHost(e, say = () => {}) {
  const key = keyOf(e);
  const out = { key, host: e.host, port: e.port, tls: e.tls, url: originOf(e), checked: Date.now(), raw: {} };
  say(`${e.host}: page`);
  let page;
  try { page = await landing(e); } catch (err) { out.error = String(err); results[key] = out; save(); return out; }
  out.url = `${originOf(e)}${page.path}`;
  const sp = splitResponse(page.raw);
  out.raw.head = page.raw.replace(/\r\n/g, '\n').split('\n\n')[0];
  if (page.leaves) out.raw.leaves = page.leaves;
  // http:// → https://
  let httpRedirect = null;
  if (e.tls && e.port === 443) {
    say(`${e.host}: http:// redirect`);
    try {
      const r = await send({ host: e.host, port: 80, tls: false }, req({ host: e.host, port: 80, tls: false }, '/'));
      const loc = splitResponse(r.raw).headers.find(([k]) => k.toLowerCase() === 'location')?.[1] || '';
      httpRedirect = { status: r.status, location: loc };
    } catch (err) { httpRedirect = { status: 0, location: '', error: String(err) }; }
  }
  out.raw.httpRedirect = httpRedirect;
  // History: cookies, CSP of other pages, ACAO seen
  say(`${e.host}: History`);
  const seen = (await invoke('sec_host_responses', { host: e.host, port: e.port, limit: 300 }).catch(() => [])).filter((s) => s.tls === e.tls);
  // CORS probes: the page, and an API endpoint from History
  const probes = [];
  if (corsCb.checked) {
    say(`${e.host}: CORS`);
    const api = seen.find((s) => s.tls === e.tls && /json/i.test((s.headers.find(([k]) => k === 'content-type') || [])[1] || ''));
    const targets = [page.path];
    if (api) { try { const u = new URL(api.url); if (`${u.pathname}${u.search}` !== page.path) targets.push(`${u.pathname}${u.search}`); } catch { /* */ } }
    for (const path of targets) {
      for (const origin of [CORS_ORIGIN, 'null']) {
        try {
          const r = await send(e, req(e, path, [`Origin: ${origin}`]));
          const hs = splitResponse(r.raw).headers;
          const get = (n) => hs.find(([k]) => k.toLowerCase() === n)?.[1] || null;
          probes.push({ url: `${originOf(e)}${path}`, origin, status: r.status, acao: get('access-control-allow-origin'), acac: get('access-control-allow-credentials') });
        } catch { /* skip */ }
      }
    }
  }
  out.raw.cors = probes;
  // TLS
  let tls = null;
  if (e.tls && tlsCb.checked) {
    say(`${e.host}: TLS scan`);
    tls = await invoke('tls_scan', { host: e.host, port: e.port }).catch((err) => ({ error: String(err) }));
  }
  out.tlsScan = tls;
  // grade
  const hv = (hs, n) => hs.filter(([k]) => k.toLowerCase() === n).map(([, v]) => v);
  const pages = [{ url: out.url, csp: hv(sp.headers, 'content-security-policy'), cspRO: hv(sp.headers, 'content-security-policy-report-only'), meta: metaCsp(sp.body), nonces: noncesOf(hv(sp.headers, 'content-security-policy'), sp.body), html: true }];
  for (const s of seen) {
    if (!s.html || s.url === out.url) continue;
    const c = s.headers.filter(([k]) => k === 'content-security-policy').map(([, v]) => v);
    pages.push({ url: s.url, csp: c, cspRO: [], meta: metaCsp(s.html), nonces: noncesOf(c, s.html), html: true });
  }
  const setCookies = [...hv(sp.headers, 'set-cookie'), ...hv(splitResponse(page.first.raw).headers, 'set-cookie'), ...seen.flatMap((s) => s.headers.filter(([k]) => k === 'set-cookie').map(([, v]) => v))];
  const seenAcao = seen.filter((s) => s.headers.some(([k]) => k === 'access-control-allow-origin')).map((s) => ({ url: s.url, acao: (s.headers.find(([k]) => k === 'access-control-allow-origin') || [])[1], acac: (s.headers.find(([k]) => k === 'access-control-allow-credentials') || [])[1] }));
  const server = hv(sp.headers, 'server')[0] || '';
  const cats = {};
  cats.csp = evaluateCsp(pages);
  cats.hsts = evaluateHsts({ https: e.tls, headers: sp.headers, httpRedirect });
  cats.cookies = evaluateCookies(setCookies, { https: e.tls, host: e.host });
  cats.cors = evaluateCors(probes, seenAcao);
  cats.framing = evaluateFraming(page.raw);
  cats.other = evaluateOther(sp.headers);
  cats.tls = e.tls ? evaluateTls(tls, { hsts: cats.hsts, server }) : { grade: 'n/a', summary: 'plain HTTP', findings: [] };
  out.cats = cats;
  out.grade = overallGrade(cats);
  out.pagesWithCsp = pages.filter((p) => p.csp.length || p.meta.length).length;
  out.pages = pages.length;
  results[key] = out;
  save();
  return out;
}

// ---------------------------------------------------------------- table + detail

function rows() {
  const all = new Map();
  for (const s of hostsSeen) {
    const e = { host: s.host, tls: s.tls, port: s.port, n: s.n };
    all.set(keyOf(e), e);
  }
  for (const r of Object.values(results)) if (!all.has(r.key)) all.set(r.key, { host: r.host, tls: r.tls, port: r.port, n: 0 });
  return [...all.entries()].map(([key, e]) => {
    const r = results[key];
    const g = (c) => (r && r.cats && r.cats[c] ? r.cats[c].grade : '');
    return { id: key, ...e, grade: r ? r.grade || (r.error ? 'err' : '') : '', tlsG: g('tls'), cspG: g('csp'), hstsG: g('hsts'), cookiesG: g('cookies'), corsG: g('cors'), framingG: g('framing'), otherG: g('other'), checked: r ? r.checked : 0 };
  }).sort((a, b) => (b.checked ? 1 : 0) - (a.checked ? 1 : 0) || b.n - a.n || a.host.localeCompare(b.host));
}

function refreshTable() {
  table.setData(rows());
  if (selKey) table.select(selKey);
}

function findingHtml(x) {
  return `<div class="sh-f ${x.sev}"><span class="sh-dot"></span><div class="sh-fb"><div class="sh-ft"><b>${esc(x.title)}</b>${x.sev !== 'ok' && x.sev !== 'info' ? ` <span class="sh-sev ${x.sev}">${x.sev}</span>` : ''}</div><div class="sh-fd">${esc(x.detail || '')}</div>${x.fix ? `<div class="sh-fix"><span>Fix</span><code>${esc(x.fix)}</code></div>` : ''}</div></div>`;
}

function showDetail() {
  detailEl.textContent = '';
  const r = results[selKey];
  const row = rows().find((x) => x.id === selKey);
  if (!row) { detailEl.append(es.note(running ? es.busy('', 'Checking…') : rows().length ? 'Select a host' : es.idle('No report yet'))); return; }
  const head = h('div', { class: 'sh-head' });
  head.innerHTML = `${badge(r ? r.grade : '—')}<div class="sh-hinfo"><div class="sh-url">${esc(r ? r.url : originOf(row))}</div><div class="sh-when">${r ? (r.error ? `Check failed: ${esc(r.error)}` : `Checked ${new Date(r.checked).toLocaleString()} · ${r.pages} page${r.pages === 1 ? '' : 's'} in History, ${r.pagesWithCsp} with a CSP`) : 'Not checked yet'}</div></div>`;
  head.append(h('div', { class: 'spacer' }), h('button', { class: 'btn sm primary', onclick: () => runOne({ host: row.host, tls: row.tls, port: row.port }) }, iconEl('refresh'), h('span', {}, r ? 'Re-check' : 'Check')));
  detailEl.append(head);
  if (!r || !r.cats) return;
  const body = h('div', { class: 'sh-body' });
  detailEl.append(body);
  const c = r.cats;
  if (tab === 'summary') {
    for (const [k, name] of CATS) {
      const cat = c[k];
      if (!cat) continue;
      const sec = h('div', { class: 'sh-cat' });
      sec.innerHTML = `<div class="sh-cathead">${badge(cat.grade)}<span class="sh-catname">${esc(name)}</span><span class="sh-catsum">${esc(cat.summary || '')}</span></div>${cat.findings.map(findingHtml).join('')}`;
      body.append(sec);
    }
  } else if (tab === 'csp') {
    const p = c.csp;
    const pol = p.policy ? parseCsp(p.policy.split(' , ')[0]) : new Map();
    const bypassSrc = new Set((p.bypasses || []).map((b) => b.source));
    const dirRows = [...pol.entries()].map(([k, v]) => `<tr><td class="mono">${esc(k)}</td><td class="mono">${v.map((s) => `<span class="${bypassSrc.has(s) ? 'sh-bp' : /^'unsafe-/.test(s) || s === '*' || /^(https?|data|blob):$/.test(s) ? 'sh-weak' : ''}">${esc(s)}</span>`).join(' ')}</td></tr>`).join('');
    const sec = h('div', { class: 'sh-cat' });
    sec.innerHTML = `<div class="sh-cathead">${badge(p.grade)}<span class="sh-catname">Content Security Policy</span><span class="sh-catsum">${esc(p.source === 'none' ? 'no policy' : `from the ${p.source}`)}</span></div>${p.policy ? `<pre class="sh-pre">${esc(p.policy)}</pre><table class="sh-tbl"><thead><tr><th>Directive</th><th>Sources</th></tr></thead><tbody>${dirRows}</tbody></table>` : ''}${(p.bypasses || []).length ? `<div class="sh-sub">Bypass hosts</div>${p.bypasses.map((b) => `<div class="sh-bprow"><code>${esc(b.source)}</code> ${esc(b.why)}</div>`).join('')}` : ''}<div class="sh-sub">Findings</div>${p.findings.map(findingHtml).join('')}<div class="sh-sub">Suggested policy (nonce-based, the current recommendation)</div>`;
    const ta = h('textarea', { class: 'input mono sh-suggest', spellcheck: 'false', readOnly: true }, `Content-Security-Policy: ${STRICT_CSP}`);
    sec.append(ta, h('div', { class: 'sh-note' }, 'Replace {RANDOM} with a new random value (16+ bytes) on every response and add nonce="…" to your <script> tags. https: and \'unsafe-inline\' only serve browsers too old for strict-dynamic — modern ones ignore them.'), h('button', { class: 'btn sm', onclick: () => { copyText(ta.value); toast('Policy copied', 'ok', 1400); } }, iconEl('copy'), h('span', {}, 'Copy policy')));
    body.append(sec);
  } else if (tab === 'cookies') {
    const cc = c.cookies;
    const sec = h('div', { class: 'sh-cat' });
    const yes = (b) => (b ? '<span class="sh-yes">✓</span>' : '<span class="sh-no">✗</span>');
    sec.innerHTML = `<div class="sh-cathead">${badge(cc.grade)}<span class="sh-catname">Cookies</span><span class="sh-catsum">${esc(cc.summary)}</span></div>${cc.cookies.length ? `<table class="sh-tbl"><thead><tr><th>Name</th><th>Secure</th><th>HttpOnly</th><th>SameSite</th><th>Domain</th><th>Path</th><th>Expires</th><th>Issues</th></tr></thead><tbody>${cc.cookies.map((k) => `<tr class="${k.session ? 'sh-session' : ''}"><td class="mono">${esc(k.name)}${k.session ? ' <span class="sh-tag">session</span>' : ''}</td><td>${yes(k.secure)}</td><td>${yes(k.httponly)}</td><td>${k.samesite ? esc(k.samesite) : '<span class="sh-no">—</span>'}</td><td class="mono">${esc(k.domain || 'host')}</td><td class="mono">${esc(k.path || '/')}</td><td>${k.expiresDays == null ? 'session' : `${k.expiresDays} d`}</td><td class="sh-iss">${esc((k.issues || []).join(', '))}</td></tr>`).join('')}</tbody></table>` : '<div class="sh-note">No Set-Cookie seen for this host (on the page or in History).</div>'}${cc.findings.map(findingHtml).join('')}`;
    body.append(sec);
  } else if (tab === 'tls') {
    const t = r.tlsScan;
    const sec = h('div', { class: 'sh-cat' });
    if (!t) sec.innerHTML = `<div class="sh-note">${r.tls ? 'TLS was not scanned (TLS scan off).' : 'Plain HTTP: no TLS.'}</div>`;
    else if (t.error) sec.innerHTML = `<div class="sh-cathead">${badge('n/a')}<span class="sh-catname">TLS</span><span class="sh-catsum">${esc(t.error)}</span></div>`;
    else {
      const bad = (n) => n === 'SSLv3' || n === 'TLS 1.0' || n === 'TLS 1.1';
      const protos = t.protocols.map((p) => `<div class="sh-proto ${p.supported === true ? (bad(p.name) ? 'bad' : 'good') : p.supported === false ? (bad(p.name) ? 'good-off' : 'off') : 'unk'}" title="${esc(p.note || p.cipher || '')}"><b>${esc(p.name)}</b><span>${p.supported === true ? 'enabled' : p.supported === false ? 'disabled' : 'no answer'}</span></div>`).join('');
      const groups = t.groups.map((g) => `<tr class="${g.on.length && /null|anon|export|des|rc4|3des/.test(g.id) ? 'sh-badrow' : ''}"><td>${esc(g.name)}</td><td>${g.on.length ? esc(g.on.join(', ')) : '<span class="faint">not accepted</span>'}</td><td class="mono faint">${esc(g.example || '')}</td></tr>`).join('');
      const k = t.cert;
      const cert = k ? `<table class="sh-tbl sh-kv"><tbody>
        <tr><td>Subject</td><td class="mono">${esc(k.subject)}</td></tr>
        <tr><td>Names (SAN)</td><td class="mono">${esc(k.sans.join(', ') || '—')} ${k.name_match ? '<span class="sh-yes">✓ matches</span>' : '<span class="sh-no">✗ not this host</span>'}</td></tr>
        <tr><td>Issuer</td><td>${esc(k.issuer)}</td></tr>
        <tr><td>Valid until</td><td>${esc(k.not_after)} <span class="${k.expired ? 'sh-no' : k.days_left < 30 ? 'sh-warn' : 'faint'}">(${k.expired ? 'expired' : `${k.days_left} days left`})</span></td></tr>
        <tr><td>Key</td><td>${esc(k.key)}</td></tr><tr><td>Signature</td><td>${esc(k.sig_alg)}</td></tr>
        <tr><td>Trust</td><td>${k.trusted ? '<span class="sh-yes">✓ chains to a public root</span>' : `<span class="sh-no">✗ ${esc(k.trust_error)}</span>`} <span class="faint">· chain of ${k.chain_len}</span></td></tr></tbody></table>` : '<div class="sh-note">Certificate not read.</div>';
      sec.innerHTML = `<div class="sh-cathead">${badge(c.tls.grade)}<span class="sh-catname">TLS</span><span class="sh-catsum">${esc(c.tls.summary)} · ${t.ms} ms</span></div>
        <div class="sh-sub">Protocols</div><div class="sh-protos">${protos}</div>
        <div class="sh-sub">Cipher suites (TLS ≤ 1.2)</div><table class="sh-tbl"><thead><tr><th>Group</th><th>Accepted on</th><th>e.g.</th></tr></thead><tbody>${groups}</tbody></table>
        <div class="sh-kvline">TLS 1.3 suites: <b>${esc(t.tls13_suites.join(', ') || '—')}</b> · Secure renegotiation: <b>${t.secure_reneg == null ? '—' : t.secure_reneg ? 'yes' : 'no'}</b> · ALPN: <b>${esc(t.alpn || '—')}</b>${t.preferred.length ? ` · Server picks: ${t.preferred.map(([p, cph]) => `${esc(p)} <span class="mono">${esc(cph)}</span>`).join(', ')}` : ''}</div>
        <div class="sh-sub">Certificate</div>${cert}<div class="sh-sub">Findings</div>${c.tls.findings.map(findingHtml).join('')}`;
    }
    body.append(sec);
  } else if (tab === 'raw') {
    const sec = h('div', { class: 'sh-cat' });
    const hr = r.raw.httpRedirect;
    sec.innerHTML = `<div class="sh-sub">Response of ${esc(r.url)}${r.raw.leaves ? ` (redirects off the host to ${esc(r.raw.leaves)})` : ''}</div><pre class="sh-pre">${esc(r.raw.head || '')}</pre>
      <div class="sh-sub">http:// → https://</div><div class="sh-note">${hr ? (hr.error ? `http://${esc(r.host)}/ — ${esc(hr.error)}` : `http://${esc(r.host)}/ → ${hr.status}${hr.location ? ` ${esc(hr.location)}` : ''}`) : 'Not checked (not HTTPS on 443).'}</div>
      <div class="sh-sub">CORS probes</div>${r.raw.cors && r.raw.cors.length ? `<table class="sh-tbl"><thead><tr><th>URL</th><th>Origin</th><th>Status</th><th>Allow-Origin</th><th>Allow-Credentials</th></tr></thead><tbody>${r.raw.cors.map((p) => `<tr><td class="mono">${esc(p.url)}</td><td class="mono">${esc(p.origin)}</td><td>${p.status}</td><td class="mono">${esc(p.acao || '—')}</td><td>${esc(p.acac || '—')}</td></tr>`).join('')}</tbody></table>` : '<div class="sh-note">Not probed.</div>'}`;
    body.append(sec);
  }
}

function setTab(t) {
  tab = t;
  tabSeg.querySelectorAll('button').forEach((b) => b.classList.toggle('on', b.dataset.t === t));
  showDetail();
}

// ---------------------------------------------------------------- runs

async function runList(list) {
  if (running || !list.length) return;
  running = true;
  stop = false;
  table.refreshEmpty();
  runAllBtn.querySelector('span').textContent = 'Stop';
  let n = 0;
  const job = startJob({ kind: 'headers', title: 'Security headers & TLS', target: list.length === 1 ? list[0].host : `${list.length} hosts`, view: 'headers', total: list.length, unit: 'hosts', onStop: () => { stop = true; }, stopped: () => stop });
  try {
    for (const e of list) {
      await job.gate();
      if (stop) break;
      job.progress(n);
      n++;
      await checkHost(e, (s) => { job.label(`${e.host} · ${s}`); statusEl.textContent = `${list.length > 1 ? `${n} / ${list.length} · ` : ''}${s}…`; });
      if (!selKey || list.length === 1) selKey = keyOf(e);
      refreshTable();
      showDetail();
    }
  } finally {
    job.progress(n);
    job.end();
    running = false;
    runAllBtn.querySelector('span').textContent = 'Check all hosts';
    const done = list.slice(0, n).map((e) => results[keyOf(e)]).filter(Boolean);
    const worst = done.filter((r) => r.grade === 'F' || r.grade === 'D').length;
    statusEl.textContent = `${done.length} checked${stop ? ' (stopped)' : ''}${worst ? ` · ${worst} graded D/F` : ''}`;
  }
}

const runOne = (e) => runList([e]);

function checkInput() {
  const e = parseInput(inputEl.value);
  if (!e) return toast('Type a host, host:port or URL', 'warn');
  selKey = keyOf(e);
  runOne(e);
}

async function loadHosts() {
  hostsSeen = (await invoke('sec_hosts').catch(() => [])).map(([host, tls, port, n]) => ({ host, tls, port, n }));
  refreshTable();
}

function report() {
  const r = results[selKey];
  if (!r || !r.cats) return toast('Check a host first', 'info');
  const lines = [`## ${r.url} — security headers & TLS: ${r.grade}`, '', '| Category | Grade | Summary |', '|---|---|---|', ...CATS.map(([k, n]) => `| ${n} | ${r.cats[k].grade} | ${String(r.cats[k].summary || '').replace(/\|/g, '/')} |`), '', '### Findings', ''];
  for (const x of allFindings(r.cats).filter((y) => y.sev !== 'ok')) lines.push(`- **[${x.sev}] ${CATS.find(([k]) => k === x.cat)[1]}: ${x.title}** — ${x.detail}${x.fix ? `\n  Fix: \`${x.fix}\`` : ''}`);
  copyText(lines.join('\n'));
  toast('Report copied as Markdown', 'ok', 1800);
}

async function addIssues() {
  const r = results[selKey];
  if (!r || !r.cats) return toast('Check a host first', 'info');
  const list = allFindings(r.cats).filter((x) => x.sev === 'high' || x.sev === 'medium' || x.sev === 'low');
  if (!list.length) return toast('Nothing to report for this host', 'info');
  const reqText = `GET ${new URL(r.url).pathname || '/'} HTTP/1.1\nHost: ${new URL(r.url).host}\n\n`;
  let n = 0;
  for (const x of list) {
    try {
      await invoke('issue_add', { source: 'security-headers', name: `${CATS.find(([k]) => k === x.cat)[1]}: ${x.title}`, severity: x.sev, detail: `${x.detail}${x.fix ? `\n\nFix: ${x.fix}` : ''}`, target: { host: r.host, port: r.port, tls: r.tls }, request: reqText, response: r.raw.head || null });
      n++;
    } catch { /* skip */ }
  }
  toast(`${n} finding${n === 1 ? '' : 's'} added to Checks & Issues`, 'ok', 2500);
}

// ---------------------------------------------------------------- UI

export function init(root) {
  results = pget('secheaders', { results: {} }).results || {};
  inputEl = h('input', { class: 'input sh-input', placeholder: 'host, host:port or https://URL', spellcheck: 'false' });
  inputEl.addEventListener('keydown', (e) => { if (e.key === 'Enter') checkInput(); });
  tlsCb = h('input', { type: 'checkbox' });
  tlsCb.checked = true;
  corsCb = h('input', { type: 'checkbox' });
  corsCb.checked = true;
  statusEl = h('span', { class: 'sh-status' });
  runAllBtn = h('button', { class: 'btn', title: 'Check every host seen in History', onclick: () => { if (running) { stop = true; return; } runList(rows().map((x) => ({ host: x.host, tls: x.tls, port: x.port }))); } }, iconEl('play'), h('span', {}, 'Check all hosts'));
  const toolbar = h('div', { class: 'toolbar' },
    h('button', { class: 'btn primary', onclick: checkInput }, iconEl('shield'), h('span', {}, 'Check')), inputEl,
    h('div', { class: 'sep' }), runAllBtn,
    h('label', { class: 'sc-check', title: 'Probe SSLv3 – TLS 1.3, cipher groups and the certificate (testssl-style, ~30 connections)' }, tlsCb, 'TLS scan'),
    h('label', { class: 'sc-check', title: 'Send the page (and an API endpoint from History) with Origin: https://belchy-cors-check.example and Origin: null' }, corsCb, 'CORS probe'),
    h('div', { class: 'spacer' }), statusEl,
    h('button', { class: 'btn ghost sm', title: 'Copy the selected host’s report as Markdown', onclick: report }, iconEl('copy'), h('span', {}, 'Report')),
    h('button', { class: 'btn ghost sm', title: 'Add the selected host’s findings (low and above) to Checks & Issues', onclick: addIssues }, iconEl('alert'), h('span', {}, 'Add issues')));

  const gcol = (key, label, title) => ({ key, label, width: 54, title: () => title, html: (r) => (r[key] ? badge(r[key]) : '<span class="faint">—</span>'), sortGet: (r) => ['A+', 'A', 'B', 'C', 'D', 'F', 'n/a', ''].indexOf(r[key] || '') });
  table = new VTable({
    storeKey: 'sh-hosts',
    empty: () => (running ? es.busy('', 'Checking…') : es.idle('Not started yet', 'Type a host above and press Check, or browse through Belchy: every host seen is listed here.', 'shield')),
    onSelect: (r) => { selKey = r.id; showDetail(); },
    onActivate: (r) => runOne({ host: r.host, tls: r.tls, port: r.port }),
    columns: [
      { key: 'host', label: 'Host', width: 168, cls: 'mono', get: (r) => `${r.tls ? '' : 'http://'}${r.host}${(r.tls && r.port !== 443) || (!r.tls && r.port !== 80) ? `:${r.port}` : ''}`, title: (r) => `${r.n} response${r.n === 1 ? '' : 's'} in History` },
      { key: 'grade', label: 'Grade', width: 54, html: (r) => (r.grade ? badge(r.grade) : '<span class="faint">—</span>'), sortGet: (r) => ['A+', 'A', 'B', 'C', 'D', 'F', 'n/a', 'err', ''].indexOf(r.grade || '') },
      gcol('tlsG', 'TLS', 'TLS protocols, ciphers and certificate'),
      gcol('cspG', 'CSP', 'Content Security Policy'),
      gcol('hstsG', 'HSTS', 'Strict-Transport-Security'),
      gcol('cookiesG', 'Cookie', 'Cookie flags'),
      gcol('corsG', 'CORS', 'Cross-origin resource sharing'),
      gcol('framingG', 'Frame', 'X-Frame-Options / frame-ancestors'),
      gcol('otherG', 'Other', 'nosniff, Referrer-Policy, Permissions-Policy, version leaks'),
      { key: 'checked', label: 'Checked', width: 76, get: (r) => (r.checked ? new Date(r.checked).toLocaleTimeString() : '') },
    ],
  });
  const left = h('div', { class: 'card sh-hosts' }, h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Hosts'), h('span', { class: 'faint', style: { fontSize: '11px' } }, 'double-click to check')), table.el);

  tabSeg = h('div', { class: 'seg' }, ...[['summary', 'Summary'], ['csp', 'CSP'], ['cookies', 'Cookies'], ['tls', 'TLS'], ['raw', 'Raw']].map(([t, l]) => h('button', { 'data-t': t, class: t === tab ? 'on' : '', onclick: () => setTab(t) }, l)));
  detailEl = h('div', { class: 'sh-detail' });
  table.link(() => { if (!selKey) showDetail(); });
  const right = h('div', { class: 'card sh-right' }, h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Report'), h('div', { class: 'spacer' }), tabSeg), detailEl);

  root.append(toolbar, split([left, right], { dir: 'h', key: 'sh-split', initial: 0.44 }));
  refreshTable();
  showDetail();
  loadHosts();
  // new traffic → new hosts in the list (also while the page stays open)
  const reload = debounce(() => { if (root.classList.contains('active')) loadHosts(); }, 1200);
  on('history', reload);
}

export function show() { loadHosts(); }
