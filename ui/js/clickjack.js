// Clickjacking PoC builder (right-click a request › Clickjacking PoC…). Reads how the page may be
// framed — X-Frame-Options, CSP frame-ancestors, frame-busting scripts — and whether the session
// cookies reach a cross-site frame (SameSite), then builds the attacker page: the target in a
// transparent frame on top of a decoy button. "Test in browser" opens it from a real cross-site
// origin (http://belchy/…) in the proxied browser.
import { h, toast, copyText, modal, debounce, parseUrlTarget } from './util.js';
import { invoke } from './api.js';
import { saveText } from './actions.js';
import { parseRequest } from './csrfpoc.js';
import { framingVerdict, framingCookieNotes, clickjackHtml } from './pocanalysis.js';

const VERDICTS = {
  framable: ['Framable — clickjacking possible', 'bad'],
  sandbox: ['Framable in a sandbox — the frame-buster is defeated', 'bad'],
  sameorigin: ['Same origin only', 'ok'],
  blocked: ['Protected — cannot be framed', 'ok'],
  'not-html': ['Not an HTML page', 'info'],
};

/** A GET for the page itself (a form POST is not what gets framed). Keeps the session headers. */
function pageRequest(url, requestText) {
  const r = parseRequest(requestText);
  const u = new URL(url);
  const keep = r.headers.filter(([k]) => /^(cookie|authorization|user-agent|accept-language)$/i.test(k));
  return [`GET ${u.pathname}${u.search} HTTP/1.1`, `Host: ${u.host}`, 'Accept: text/html,application/xhtml+xml,*/*;q=0.8', ...keep.map(([k, v]) => `${k}: ${v}`), '', ''].join('\n');
}

/**
 * Opens the builder. `responseText` (optional): the page's response if already at hand; otherwise
 * (or for a non-GET request) the page is fetched once with a GET.
 */
export function openClickjackPoc(target, requestText, responseText = null) {
  const req = parseRequest(String(requestText || ''), target);
  const opts = { url: req.url, width: 1000, height: 700, x: 120, y: 240, decoy: 'Click me', opacity: 0.0001, align: false, sandbox: false };
  let sandboxTouched = false;
  let analysis = null;
  let cookieNotes = [];
  let fetched = null;

  const num = (key, label, title) => {
    const el = h('input', { class: 'input sm cj-num', type: 'number', value: String(opts[key]), title });
    el.addEventListener('input', () => { opts[key] = Number(el.value) || 0; regen(); });
    return h('label', { class: 'csrf-opt' }, h('span', {}, label), el);
  };
  const urlEl = h('input', { class: 'input sm mono cj-url', value: opts.url, spellcheck: 'false', title: 'The page shown in the frame' });
  const decoyEl = h('input', { class: 'input sm cj-decoy', value: opts.decoy, spellcheck: 'false' });
  const opEl = h('input', { type: 'range', min: '0', max: '100', value: '0', class: 'cj-range', title: 'Frame opacity: invisible for the real attack' });
  const opVal = h('span', { class: 'faint cj-opval' }, '0%');
  const alignCb = h('input', { type: 'checkbox' });
  const sandboxCb = h('input', { type: 'checkbox' });
  const verdictEl = h('div', { class: 'cj-verdict' });
  const notesEl = h('div', { class: 'csrf-notes cj-notes' });
  const headEl = h('pre', { class: 'cj-head' });
  const outEl = h('textarea', { class: 'input mono csrf-out', spellcheck: 'false' });
  const checkBtn = h('button', { class: 'btn sm', title: 'Fetch the page again (GET, with the request’s session) and re-check', onclick: () => check(true) }, 'Check the live page');

  urlEl.addEventListener('input', debounce(() => { opts.url = urlEl.value.trim(); regen(); }, 250));
  urlEl.addEventListener('change', () => check(true));
  decoyEl.addEventListener('input', () => { opts.decoy = decoyEl.value; regen(); });
  opEl.addEventListener('input', () => { opts.opacity = Math.max(0.0001, Number(opEl.value) / 100); opVal.textContent = `${opEl.value}%`; regen(); });
  alignCb.addEventListener('change', () => { opts.align = alignCb.checked; regen(); });
  sandboxCb.addEventListener('change', () => { sandboxTouched = true; opts.sandbox = sandboxCb.checked; regen(); });

  function regen() {
    outEl.value = clickjackHtml({ ...opts, opacity: opts.align ? 0.5 : opts.opacity });
  }

  function renderAnalysis() {
    verdictEl.replaceChildren();
    notesEl.replaceChildren();
    if (!analysis) {
      verdictEl.append(h('span', { class: 'faint' }, fetched === false ? 'Could not fetch the page' : 'Checking the page…'));
      return;
    }
    const [label, lvl] = VERDICTS[analysis.verdict] || [analysis.verdict, 'info'];
    verdictEl.append(h('span', { class: `cj-badge ${lvl}` }, label), h('span', { class: 'faint' }, analysis.status ? `HTTP ${analysis.status}` : ''));
    const notes = [...analysis.notes, ...((analysis.verdict === 'framable' || analysis.verdict === 'sandbox') ? cookieNotes : [])];
    for (const [l, t] of notes) notesEl.append(h('div', { class: `csrf-note ${l}` }, h('span', { class: 'csrf-dot' }), h('span', {}, t)));
  }

  function showHeaders(text) {
    const lines = String(text || '').replace(/\r\n/g, '\n').split('\n\n')[0].split('\n');
    const interesting = lines.filter((l, i) => i === 0 || /^(x-frame-options|content-security-policy(-report-only)?|content-type|set-cookie|location):/i.test(l));
    headEl.textContent = interesting.join('\n') || '(no response)';
  }

  function analyse(text) {
    analysis = framingVerdict(text);
    showHeaders(text);
    if (analysis.verdict === 'sandbox' && !sandboxTouched) {
      opts.sandbox = true;
      sandboxCb.checked = true;
      regen();
    }
    renderAnalysis();
  }

  async function check(live) {
    if (!live && responseText && req.method === 'GET') { analyse(responseText); return; }
    let t = parseUrlTarget(opts.url);
    if (!t) { toast('The URL to frame must start with http:// or https://', 'warn'); return; }
    if (target && t.host === target.host && !/^https?:\/\/[^/]+:\d+/i.test(opts.url)) t = { ...t, port: target.port };
    analysis = null;
    fetched = null;
    renderAnalysis();
    checkBtn.disabled = true;
    try {
      const r = await invoke('repeater_send', { req: { target: t, text: pageRequest(opts.url, requestText), update_cl: true } });
      fetched = true;
      analyse(r.response.raw);
    } catch (e) {
      fetched = false;
      headEl.textContent = String(e);
      renderAnalysis();
    } finally {
      checkBtn.disabled = false;
    }
  }

  async function loadCookies() {
    let host = target && target.host;
    try { host = new URL(opts.url).hostname; } catch { /* keep */ }
    if (!host || !req.cookies.length) return;
    const flags = await invoke('csrf_cookie_flags', { host, names: req.cookies }).catch(() => []);
    cookieNotes = framingCookieNotes(flags);
    renderAnalysis();
  }

  async function serve() {
    return invoke('csrf_poc_serve', { html: outEl.value });
  }
  async function testInBrowser() {
    try {
      const url = await serve();
      await invoke('launch_browser', { url });
      toast(`Opened in the proxied browser: ${url}`, 'ok', 5000, { label: 'Copy URL', onClick: () => copyText(url) });
    } catch (e) { toast(String(e), 'error', 6000); }
  }
  async function copyUrl() {
    const url = await serve().catch((e) => { toast(String(e), 'error'); return null; });
    if (url) { copyText(url); toast('URL copied — open it in a browser that uses Belchy as its proxy', 'ok', 3500); }
  }
  async function report() {
    if (!analysis || !(analysis.verdict === 'framable' || analysis.verdict === 'sandbox')) return toast('Only a framable page is a finding', 'info');
    const t = parseUrlTarget(opts.url) || target;
    const detail = [`The page ${opts.url} can be framed by any site (clickjacking).`, ...analysis.notes.map(([, x]) => `- ${x}`), ...cookieNotes.map(([, x]) => `- ${x}`), '', 'PoC (attacker page):', outEl.value].join('\n');
    try {
      await invoke('issue_add', { source: 'clickjacking', name: 'Clickjacking: page can be framed', severity: 'medium', detail, target: t, request: pageRequest(opts.url, requestText), response: null });
      toast('Added to Checks & Issues', 'ok', 2500);
    } catch (e) { toast(String(e), 'error'); }
  }

  const body = h('div', { class: 'csrf cj' },
    h('div', { class: 'csrf-opts' },
      h('label', { class: 'csrf-opt cj-urlopt' }, h('span', {}, 'Page'), urlEl), checkBtn),
    h('div', { class: 'csrf-opts' },
      num('width', 'Frame', 'Frame width (px)'), num('height', '×', 'Frame height (px)'),
      num('x', 'Decoy at x', 'Where the decoy sits — line it up with the button you want clicked'), num('y', 'y', 'Decoy y (px)'),
      h('label', { class: 'csrf-opt' }, h('span', {}, 'Decoy'), decoyEl),
      h('label', { class: 'csrf-opt', title: 'How visible the framed page is' }, h('span', {}, 'Opacity'), opEl, opVal),
      h('label', { class: 'sc-check', title: 'Show the frame at 50% to line the decoy up with the target button' }, alignCb, 'Align mode'),
      h('label', { class: 'sc-check', title: 'sandbox="allow-forms allow-scripts …" without allow-top-navigation: frame-busting scripts can no longer break out' }, sandboxCb, 'Sandbox the frame')),
    h('div', { class: 'csrf-panes' },
      h('div', { class: 'csrf-pane' }, h('div', { class: 'csrf-cap' }, 'Can it be framed?'), verdictEl, notesEl, h('div', { class: 'csrf-cap' }, 'Response headers that decide it'), headEl),
      h('div', { class: 'csrf-pane' }, h('div', { class: 'csrf-cap' }, 'PoC HTML ', h('span', { class: 'faint' }, '— editable')), outEl)));

  modal({
    title: 'Clickjacking PoC',
    width: 1180,
    body,
    actions: [
      { label: 'Add as issue', action: () => report() },
      { label: 'Copy test URL', action: () => copyUrl() },
      { label: 'Save .html', action: () => saveText('clickjacking-poc.html', outEl.value) },
      { label: 'Copy HTML', action: () => { copyText(outEl.value); toast('PoC copied', 'ok', 1500); } },
      { label: 'Test in browser', cls: 'primary', action: () => testInBrowser() },
    ],
  });
  regen();
  renderAnalysis();
  check(false);
  loadCookies();
}
