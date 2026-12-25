// Scanning › URL extraction: every URL of a web app. The crawler (katana / gospider style) follows
// links, forms, redirects, robots.txt and sitemaps and mines JavaScript for endpoints — optionally
// in headless Chrome to catch XHR / fetch calls. The archives (gau / urlfinder style) ask the
// Wayback Machine, Common Crawl, OTX, URLScan and VirusTotal what they have seen for the domain.
// Mounted by the Scanning page: it owns its own runs list (left) and main area.
import { h, toast, split, debounce, statusClass, toggleSwitch, confirmDialog, contextMenu, copyText, fmtBytes, formDialog } from '../util.js';
import * as es from '../emptystate.js';
import { iconEl } from '../icons.js';
import { createMessagePane } from '../editor.js';
import { VTable } from '../vtable.js';
import { invoke, listen } from '../api.js';
import { state } from '../store.js';
import { saveSettings, sendRequestToRepeater, sendRequestToIntruder, saveText, extractToWordlist } from '../actions.js';
import { viewerMenu } from '../menus.js';
import { openCsrfPoc } from '../csrfpoc.js';

const SRC = {
  seed: 'Start URL', html: 'HTML', js: 'JavaScript', json: 'JSON', form: 'Form', redirect: 'Redirect', header: 'Header',
  robots: 'robots.txt', sitemap: 'Sitemap', dom: 'Browser DOM', xhr: 'XHR / fetch',
  wayback: 'Wayback', commoncrawl: 'Common Crawl', otx: 'AlienVault OTX', urlscan: 'URLScan', virustotal: 'VirusTotal',
};
const PASSIVE = ['wayback', 'commoncrawl', 'otx', 'urlscan', 'virustotal'];
const SOURCE_INFO = {
  wayback: ['Wayback Machine', 'web.archive.org'],
  commoncrawl: ['Common Crawl', 'index.commoncrawl.org'],
  otx: ['AlienVault OTX', 'otx.alienvault.com'],
  urlscan: ['URLScan', 'urlscan.io — an API key raises the limits'],
  virustotal: ['VirusTotal', 'virustotal.com — needs an API key'],
};
const STATE = { running: ['Running', 'accent'], done: ['Done', 'green'], stopped: ['Stopped', ''], error: ['Error', 'red'] };
const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

let runs = [];
let cur = null; // UrlxRun of the selected run
let byId = new Map(); // url id → item
let curId = null;
let view = 'urls';
let srcFilter = new Set();
let query = '';
const opt = { scope: false, unique: false, params: false, status: 'any' };
let sel = null;
let keys = { urlscan: false, virustotal: false };
let headlessOk = false;

let runsEl, mainEl, formEl, resultEl, headEl, chipsEl, segEl, countEl, detailFacts, respPane;
let urlTable, paramTable, jsTable, formTable, hostTable;
const form = {};

// ---------------------------------------------------------------- helpers

const isRunning = (s) => s && s.state === 'running';

function fmtDur(s) {
  if (s < 60) return `${Math.max(1, Math.round(s))} s`;
  if (s < 3600) return `${Math.round(s / 60)} min`;
  return `${(s / 3600).toFixed(1)} h`;
}

function stateTag(st) {
  const [l, c] = STATE[st] || [st, ''];
  return h('span', { class: `tag ${c}${st === 'running' ? ' ap-pulse' : ''}` }, l);
}

function shortType(ct) {
  if (!ct) return '';
  const t = ct.split('/').pop();
  return t.replace(/^x-/, '').replace('javascript', 'js').slice(0, 14);
}

function hostOf(url) {
  try { return new URL(url).hostname; } catch { return ''; }
}

function targetOfUrl(url) {
  const u = new URL(url);
  const tls = u.protocol === 'https:';
  return { host: u.hostname.replace(/^\[|\]$/g, ''), port: u.port ? +u.port : tls ? 443 : 80, tls };
}

/** The run's extra headers (session cookies, Authorization) — the same ones the crawler sent. */
function runHeaders() {
  return (cur?.config.headers || '').split('\n').map((l) => l.trim()).filter((l) => /^[^:\s]+\s*:/.test(l) && !/^(host|content-length)\s*:/i.test(l));
}

function requestFor(method, url, body = '') {
  const u = new URL(url);
  const lines = [`${method} ${u.pathname}${u.search} HTTP/1.1`, `Host: ${u.host}`, `User-Agent: ${UA}`, 'Accept: */*', ...runHeaders()];
  if (method !== 'GET' && method !== 'HEAD') {
    const json = /^\s*[[{]/.test(body);
    lines.push(`Content-Type: ${json ? 'application/json' : 'application/x-www-form-urlencoded'}`);
  }
  lines.push('Connection: close');
  return `${lines.join('\n')}\n\n${body || ''}`;
}

function formRequest(f) {
  const q = f.inputs.map((i) => `${encodeURIComponent(i)}=`).join('&');
  if (f.method === 'GET') {
    const u = new URL(f.action);
    for (const i of f.inputs) if (!u.searchParams.has(i)) u.searchParams.set(i, '');
    return requestFor('GET', u.toString());
  }
  return requestFor(f.method, f.action, q);
}

/** `/item/123/edit?b=1&a=2` → `host/item/{n}/edit?a&b` (one row per URL "shape"). */
function shapeOf(x) {
  if (x._shape) return x._shape;
  try {
    const u = new URL(x.url);
    const path = u.pathname.split('/').map((s) => (/^\d+$/.test(s) || (s.length >= 16 && /^[0-9a-f-]+$/i.test(s)) ? '{n}' : s)).join('/');
    const names = [...new Set([...u.searchParams.keys()])].sort().join('&');
    x._shape = `${x.method} ${u.host}${path.replace(/\.(?:jpe?g|png|gif|svg|webp|ico|css|woff2?|ttf|eot|mp4|mp3)$/i, '.{static}')}?${names}`;
  } catch { x._shape = x.url; }
  return x._shape;
}

function statusOk(x) {
  switch (opt.status) {
    case 'any': return true;
    case 'live': return x.status >= 200 && x.status < 400;
    case 'none': return !x.status;
    default: return x.status && String(x.status)[0] === opt.status[0];
  }
}

function passes(x) {
  if (srcFilter.size && !srcFilter.has(x.source)) return false;
  if (opt.scope && !x.in_scope) return false;
  if (opt.params && !x.params.length) return false;
  if (!statusOk(x)) return false;
  if (query && !`${x.url} ${x.title} ${x.ctype} ${x.note} ${x.from}`.toLowerCase().includes(query)) return false;
  return true;
}

function filtered() {
  if (!cur) return [];
  const list = cur.urls.filter(passes);
  if (!opt.unique) return list;
  const seen = new Set();
  return list.filter((x) => {
    const k = shapeOf(x);
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}

// ---------------------------------------------------------------- runs list

function renderRuns() {
  runsEl.replaceChildren();
  runsEl.append(h('button', { class: 'sc-run sc-new' + (curId == null ? ' on' : ''), onclick: () => showForm() }, iconEl('plus'), 'New extraction'));
  for (const r of runs) {
    runsEl.append(h('div', { class: 'sc-run' + (r.id === curId ? ' on' : ''), onclick: () => openRun(r.id), oncontextmenu: (e) => { e.preventDefault(); runMenu(r, e); } },
      h('div', { class: 'sc-run-top' }, stateTag(r.state), h('span', { class: 'sc-run-name', title: r.name }, r.name)),
      h('div', { class: 'sc-run-meta faint' }, `${r.urls.toLocaleString()} URL${r.urls === 1 ? '' : 's'} · ${r.fetched.toLocaleString()} requested${isRunning(r) && r.phase ? ` · ${r.phase}` : ''}`)));
  }
}

function runMenu(r, e) {
  contextMenu(e.clientX, e.clientY, [
    { header: r.name },
    isRunning(r) && { label: 'Stop', action: () => invoke('urlx_stop', { id: r.id }) },
    { label: 'Run again', action: () => rerun(r.id) },
    { label: 'Delete', danger: true, action: () => removeRun(r.id) },
  ]);
}

async function removeRun(id) {
  if (!(await confirmDialog('Delete this extraction?', 'Its URLs and stored responses are removed. History entries stay.', { ok: 'Delete', danger: true }))) return;
  await invoke('urlx_delete', { id });
  runs = runs.filter((r) => r.id !== id);
  if (curId === id) showForm();
  renderRuns();
}

async function rerun(id) {
  const d = await invoke('urlx_run', { id });
  showForm(d ? d.config : null);
}

// ---------------------------------------------------------------- new extraction form

function showForm(prefill = null) {
  curId = null;
  cur = null;
  renderRuns();
  formEl.hidden = false;
  resultEl.hidden = true;
  if (prefill) applyForm(prefill);
  planSoon();
}

function applyForm(c) {
  form.name.value = c.name || '';
  form.seeds.value = c.seeds || '';
  form.crawl.set(c.crawl !== false);
  form.depth.value = c.depth || 3;
  form.pages.value = c.max_pages || 1000;
  form.conc.value = c.concurrency || 8;
  form.rate.value = c.rate ?? 20;
  form.timeout.value = Math.round((c.timeout_ms || 10000) / 1000);
  form.scope.value = c.scope || 'domain';
  form.js.set(c.js !== false);
  form.known.set(c.known_files !== false);
  form.headless.set(!!c.headless && headlessOk);
  form.logout.set(c.skip_logout !== false);
  form.history.set(c.record_history !== false);
  form.headers.value = c.headers || '';
  form.exclude.value = c.exclude || '';
  form.passive.set(c.passive !== false);
  for (const [id, cb] of Object.entries(form.sources)) cb.checked = (c.sources || []).includes(id);
  form.subs.set(c.subdomains !== false);
  form.limit.value = c.passive_limit || 20000;
  form.probe.set(!!c.probe);
  syncSections();
}

function config() {
  return {
    name: form.name.value.trim(),
    seeds: form.seeds.value,
    crawl: form.crawl.get(),
    depth: Math.max(1, Math.min(10, +form.depth.value || 3)),
    max_pages: Math.max(10, Math.min(50000, +form.pages.value || 1000)),
    concurrency: Math.max(1, Math.min(64, +form.conc.value || 8)),
    rate: Math.max(0, Math.min(1000, +form.rate.value || 0)),
    timeout_ms: Math.max(2, Math.min(60, +form.timeout.value || 10)) * 1000,
    scope: form.scope.value,
    js: form.js.get(),
    known_files: form.known.get(),
    headless: form.headless.get(),
    headers: form.headers.value,
    skip_logout: form.logout.get(),
    exclude: form.exclude.value.trim(),
    record_history: form.history.get(),
    passive: form.passive.get(),
    sources: Object.entries(form.sources).filter(([, cb]) => cb.checked).map(([id]) => id),
    subdomains: form.subs.get(),
    passive_limit: Math.max(100, Math.min(200000, +form.limit.value || 20000)),
    probe: form.probe.get(),
    authorized: form.authorized.checked,
  };
}

function syncSections() {
  form.crawlBox.classList.toggle('ux-off', !form.crawl.get());
  form.passiveBox.classList.toggle('ux-off', !form.passive.get());
}

let lastPlan = null;
const planSoon = debounce(async () => {
  if (!form.plan) return;
  form.plan.replaceChildren();
  form.scopeBox.hidden = true;
  lastPlan = null;
  if (!form.seeds.value.trim()) {
    form.plan.append(h('span', { class: 'faint' }, 'Enter start URLs or domains.'));
    form.start.disabled = true;
    return;
  }
  const c = config();
  try {
    const p = await invoke('urlx_plan', { config: c });
    lastPlan = p;
    const parts = [h('b', {}, `${p.seeds.length} start URL${p.seeds.length === 1 ? '' : 's'}`)];
    if (c.crawl) parts.push(` · crawl up to ${c.max_pages.toLocaleString()} pages, ${c.depth} level${c.depth === 1 ? '' : 's'} deep${c.headless ? ', in headless Chrome' : ''}`);
    if (c.passive && p.domains.length && c.sources.length) parts.push(' · archives for ', h('b', {}, p.domains.join(', ')), c.subdomains ? ' and subdomains' : '');
    form.plan.append(...parts);
    if (p.third_parties.length) form.plan.append(h('div', { class: 'ux-note faint' }, iconEl('globe'), h('span', {}, `The domain names are sent to ${p.third_parties.join(', ')} (nothing is sent to the target for this part${c.probe ? ' — except checking which archived URLs still answer' : ''}).`)));
    for (const w of p.warnings) form.plan.append(h('div', { class: 'sc-warn' }, iconEl('alert'), w));
    if (p.out_of_scope.length) {
      form.scopeBox.hidden = false;
      form.scopeList.textContent = p.out_of_scope.join(', ');
    }
    form.start.disabled = p.out_of_scope.length > 0 && !form.authorized.checked;
  } catch (e) {
    form.plan.append(h('span', { class: 'sc-err' }, String(e)));
    form.start.disabled = true;
  }
}, 250);

async function start() {
  try {
    const id = await invoke('urlx_start', { config: config() });
    form.authorized.checked = false;
    await loadRuns();
    openRun(id);
  } catch (e) { toast(String(e), 'error', 9000); }
}

async function editKeys() {
  const v = await formDialog('Source API keys', [
    { key: 'urlscan', label: `URLScan API key${keys.urlscan ? ' (saved — leave empty to keep, type - to remove)' : ' (optional)'}`, type: 'password', value: '' },
    { key: 'virustotal', label: `VirusTotal API key${keys.virustotal ? ' (saved — leave empty to keep, type - to remove)' : ''}`, type: 'password', value: '' },
  ], { ok: 'Save' });
  if (!v) return;
  const norm = (x) => (x === '-' ? '' : x ? x : null);
  await invoke('urlx_set_keys', { urlscan: norm(v.urlscan), virustotal: norm(v.virustotal) }).catch((e) => toast(String(e), 'error'));
  await loadKeys();
  toast('Keys saved (on this computer, for all projects)', 'ok', 2500);
  planSoon();
}

async function loadKeys() {
  keys = await invoke('urlx_keys').catch(() => keys);
  if (form.keyNote) form.keyNote.textContent = `Keys: URLScan ${keys.urlscan ? 'saved' : 'none'} · VirusTotal ${keys.virustotal ? 'saved' : 'none'}`;
}

function buildForm() {
  const field = (label, ...els) => h('label', { class: 'sc-field' }, h('span', {}, label), ...els);
  const num = (min, max, value, step = 1) => h('input', { class: 'input', type: 'number', min: String(min), max: String(max), step: String(step), value: String(value) });
  form.name = h('input', { class: 'input', placeholder: 'e.g. Shop — authenticated', spellcheck: 'false' });
  form.seeds = h('textarea', { class: 'input mono sc-targets', spellcheck: 'false', placeholder: 'https://app.example.com/\nexample.com\nhttps://api.example.com/v2/' });
  form.headers = h('textarea', { class: 'input mono ux-headers', spellcheck: 'false', placeholder: 'Cookie: session=…\nAuthorization: Bearer …\n(vault placeholders work too)' });
  form.exclude = h('input', { class: 'input mono', placeholder: 'regex, e.g. /static/|\\.pdf$', spellcheck: 'false' });

  form.crawl = toggleSwitch('Crawl the site (active)', true, () => { syncSections(); planSoon(); });
  form.depth = num(1, 10, 3);
  form.pages = num(10, 50000, 1000, 10);
  form.conc = num(1, 64, 8);
  form.rate = num(0, 1000, 20);
  form.timeout = num(2, 60, 10);
  form.scope = h('select', { class: 'select' },
    h('option', { value: 'domain' }, 'The start domains and their subdomains'),
    h('option', { value: 'host' }, 'Only the start hosts'),
    h('option', { value: 'project' }, 'The project scope'));
  form.js = toggleSwitch('Mine JavaScript for endpoints (inline and files)', true, () => {});
  form.known = toggleSwitch('Read robots.txt and sitemap.xml', true, () => {});
  form.headless = toggleSwitch('Headless browser — catches XHR / fetch calls and links built by scripts (slower)', false, () => planSoon());
  form.logout = toggleSwitch('Skip logout / sign-out links', true, () => {});
  form.history = toggleSwitch('Record the requests in History (passive checks and JS recon run on them)', true, () => {});
  form.crawlBox = h('div', { class: 'ux-box' },
    h('div', { class: 'sc-grid3' }, field('Depth', form.depth), field('Max pages', form.pages), field('Parallel', form.conc)),
    h('div', { class: 'sc-grid3' }, field('Requests / second', form.rate), field('Timeout (s)', form.timeout), h('span')),
    field('Stay within', form.scope),
    form.js, form.known, form.headless, form.logout, form.history);

  form.passive = toggleSwitch('Archived URLs (passive — nothing is sent to the target)', true, () => { syncSections(); planSoon(); });
  form.sources = {};
  const srcEls = Object.entries(SOURCE_INFO).map(([id, [label, hint]]) => {
    const cb = h('input', { type: 'checkbox' });
    cb.checked = id !== 'virustotal';
    cb.addEventListener('change', planSoon);
    form.sources[id] = cb;
    return h('label', { class: 'sc-check ux-src', title: hint }, cb, label);
  });
  form.subs = toggleSwitch('Include subdomains', true, () => planSoon());
  form.limit = num(100, 200000, 20000, 100);
  form.probe = toggleSwitch('Check which archived URLs still answer (one request per URL shape)', false, () => planSoon());
  form.keyNote = h('span', { class: 'faint' });
  form.passiveBox = h('div', { class: 'ux-box' },
    h('div', { class: 'ux-srcs' }, ...srcEls),
    h('div', { class: 'ux-keys' }, form.keyNote, h('button', { class: 'btn ghost sm', onclick: editKeys }, iconEl('key'), 'Source keys…')),
    form.subs,
    h('div', { class: 'sc-grid3' }, field('Max URLs per source', form.limit), h('span'), h('span')),
    form.probe);

  form.plan = h('div', { class: 'sc-plan' });
  form.authorized = h('input', { type: 'checkbox' });
  form.authorized.addEventListener('change', planSoon);
  form.scopeList = h('span', { class: 'mono' });
  form.scopeBox = h('div', { class: 'sc-scope', hidden: true },
    h('div', {}, iconEl('alert'), ' Not in the project scope: ', form.scopeList),
    h('div', { class: 'sc-scope-acts' },
      h('label', { class: 'sc-check' }, form.authorized, 'I am authorized to test these hosts'),
      h('button', { class: 'btn sm', title: 'Add these hosts to the project scope', onclick: addSeedsToScope }, 'Add to scope')));
  form.start = h('button', { class: 'btn primary', onclick: start }, iconEl('play'), 'Start extraction');
  for (const el of [form.seeds, form.depth, form.pages, form.exclude]) el.addEventListener('input', planSoon);
  form.scope.addEventListener('change', planSoon);

  formEl = h('div', { class: 'card sc-form ux-form' },
    h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'New URL extraction')),
    h('div', { class: 'card-body sc-form-body' },
      h('div', { class: 'sc-col' },
        field('Start URLs or domains', form.seeds),
        h('div', { class: 'faint sc-note' }, 'One per line. A bare domain starts at https:// (falling back to http://). Scope exclusions always apply.'),
        field('Name', form.name),
        field('Extra request headers', form.headers),
        h('div', { class: 'faint sc-note' }, 'Sent with every crawler request — crawl as a logged-in user. Also used when you send a URL to Repeater.'),
        field('Never request URLs matching', form.exclude)),
      h('div', { class: 'sc-col' },
        form.crawl, form.crawlBox,
        h('div', { class: 'ux-sep' }),
        form.passive, form.passiveBox)),
    h('div', { class: 'sc-form-foot' }, h('div', { class: 'sc-foot-main' }, form.plan, form.scopeBox), form.start));
  return formEl;
}

async function addSeedsToScope() {
  const add = lastPlan?.out_of_scope || [];
  const scope = [...new Set([...(state.settings.scope || []), ...add])];
  if (await saveSettings({ scope })) toast(`Added to scope: ${add.join(', ')}`, 'ok', 3000);
  planSoon();
}

// ---------------------------------------------------------------- a run

async function openRun(id) {
  curId = id;
  sel = null;
  srcFilter = new Set();
  cur = await invoke('urlx_run', { id }).catch(() => null);
  byId = new Map((cur?.urls || []).map((x) => [x.id, x]));
  formEl.hidden = true;
  resultEl.hidden = false;
  renderRuns();
  renderRun();
  showItem(null);
}

function stat(label, value) {
  return h('span', { class: 'sc-stat' }, h('b', {}, value), h('span', {}, label));
}

function renderHead() {
  if (!cur) return;
  const s = cur.summary;
  const running = isRunning(s);
  const elapsed = ((s.ended || Date.now()) - s.started) / 1000;
  const hosts = new Set(cur.urls.map((x) => hostOf(x.url))).size;
  const params = new Set(cur.urls.flatMap((x) => x.params)).size;
  const live = cur.urls.filter((x) => x.status >= 200 && x.status < 400).length;
  headEl.replaceChildren(
    h('div', { class: 'sc-head-top' },
      stateTag(s.state),
      h('span', { class: 'sc-title' }, s.name),
      running && s.phase ? h('span', { class: 'faint sc-ports' }, s.phase) : '',
      h('div', { class: 'spacer' }),
      running ? h('button', { class: 'btn sm danger', onclick: () => invoke('urlx_stop', { id: s.id }) }, iconEl('stop'), 'Stop') : '',
      h('button', { class: 'btn ghost sm', title: 'Start a new extraction with these settings', onclick: () => showForm(cur.config) }, iconEl('repeat'), 'Run again'),
      h('button', { class: 'btn ghost sm', onclick: (e) => exportMenu(e) }, iconEl('download'), 'Export'),
      h('button', { class: 'btn ghost sm icon', title: 'Delete', onclick: () => removeRun(s.id) }, iconEl('trash'))),
    h('div', { class: 'sc-progress' + (running ? ' on ux-indet' : '') }, h('div', { class: 'sc-progress-fill', style: { width: '100%' } })),
    h('div', { class: 'sc-stats' },
      stat('URLs', s.urls.toLocaleString()),
      stat('Requested', s.fetched.toLocaleString()),
      running && s.queued ? stat('Queued', s.queued.toLocaleString()) : '',
      stat('Answering', live.toLocaleString()),
      stat('Parameters', params.toLocaleString()),
      stat('Forms', s.forms.toLocaleString()),
      stat('Hosts', hosts.toLocaleString()),
      s.rendered ? stat('Rendered', s.rendered.toLocaleString()) : '',
      stat(running ? 'Elapsed' : 'Took', fmtDur(elapsed)),
      ...s.sources.map((x) => h('span', { class: `ux-srcstat ${x.state}`, title: x.error || SOURCE_INFO[x.name]?.[1] || '' },
        h('span', { class: 'ux-dot' }), `${SRC[x.name] || x.name} `, h('b', {}, x.state === 'error' || x.state === 'skipped' ? x.state : x.count.toLocaleString())))),
    s.error ? h('div', { class: 'sc-warn' }, iconEl('alert'), s.error) : '');
}

function renderChips() {
  chipsEl.replaceChildren();
  if (!cur || view !== 'urls') return;
  const counts = new Map();
  for (const x of cur.urls) counts.set(x.source, (counts.get(x.source) || 0) + 1);
  const order = Object.keys(SRC).filter((k) => counts.has(k));
  chipsEl.append(h('button', { class: 'chip-toggle sm' + (srcFilter.size ? '' : ' on'), onclick: () => { srcFilter = new Set(); renderRun(); } }, 'All ', h('span', { class: 'n' }, cur.urls.length.toLocaleString())));
  for (const k of order) {
    chipsEl.append(h('button', { class: 'chip-toggle sm' + (srcFilter.has(k) ? ' on' : ''), title: PASSIVE.includes(k) ? 'Archived URL source' : 'Found by the crawler', onclick: () => { srcFilter.has(k) ? srcFilter.delete(k) : srcFilter.add(k); renderRun(); } },
      SRC[k] || k, ' ', h('span', { class: 'n' }, counts.get(k).toLocaleString())));
  }
  const tog = (key, label, title) => h('button', { class: 'chip-toggle sm ux-opt' + (opt[key] ? ' on' : ''), title, onclick: () => { opt[key] = !opt[key]; renderRun(); } }, label);
  const status = h('select', { class: 'select sm ux-status', title: 'Status' },
    [['any', 'Any status'], ['live', 'Answering (2xx–3xx)'], ['2xx', '2xx'], ['3xx', '3xx'], ['4xx', '4xx'], ['5xx', '5xx'], ['none', 'Not requested']].map(([v, l]) => h('option', { value: v }, l)));
  status.value = opt.status;
  status.addEventListener('change', () => { opt.status = status.value; renderRun(); });
  chipsEl.append(h('span', { class: 'ux-gap' }),
    tog('scope', 'In scope', 'Only URLs within the crawl scope'),
    tog('params', 'With parameters', 'Only URLs with a query string'),
    tog('unique', 'Unique shapes', 'One URL per path shape: /item/1 and /item/2 count once, query values ignored (like uro)'),
    status);
}

/** The note of an empty result list. */
const gone = (what, all = 0) => (all || query ? es.noMatch() : isRunning(cur?.summary) ? es.busy(`${what[0].toUpperCase()}${what.slice(1)} are listed here as they are found.`) : es.done(`No ${what} found`, '', 'search'));

function renderRun() {
  if (!cur) return;
  renderHead();
  renderChips();
  segEl.querySelectorAll('button').forEach((b) => b.classList.toggle('on', b.dataset.v === view));
  for (const [v, t] of [['urls', urlTable], ['params', paramTable], ['js', jsTable], ['forms', formTable], ['hosts', hostTable]]) t.el.hidden = v !== view;
  if (view === 'urls') {
    const list = filtered();
    urlTable.setData(list);
    countEl.textContent = `${list.length.toLocaleString()} of ${cur.urls.length.toLocaleString()}`;
    urlTable.schedule();
  } else if (view === 'params') {
    const m = new Map();
    for (const x of cur.urls) {
      for (const p of x.params) {
        const e = m.get(p) || { id: m.size + 1, name: p, count: 0, example: x.url, sources: new Set(), item: x };
        e.count++;
        e.sources.add(SRC[x.source] || x.source);
        m.set(p, e);
      }
    }
    for (const f of cur.forms) {
      for (const p of f.inputs) {
        const e = m.get(p) || { id: m.size + 1, name: p, count: 0, example: f.action, sources: new Set(), form: f };
        e.count++;
        e.sources.add('Form');
        m.set(p, e);
      }
    }
    const list = [...m.values()].filter((e) => !query || e.name.toLowerCase().includes(query)).map((e) => ({ ...e, sources: [...e.sources].join(', ') }));
    paramTable.setData(list);
    countEl.textContent = `${list.length.toLocaleString()} parameters`;
    paramTable.schedule();
  } else if (view === 'js') {
    const found = new Map();
    for (const x of cur.urls) if (x.from) found.set(x.from, (found.get(x.from) || 0) + 1);
    const list = cur.urls.filter((x) => /\.(m?js|jsx|ts)(\?|$)/i.test(new URL(x.url).pathname + (x.url.includes('?') ? '?' : '')) || /javascript/.test(x.ctype))
      .filter((x) => !query || x.url.toLowerCase().includes(query))
      .map((x) => ({ ...x, found: found.get(x.url) || 0 }));
    jsTable.setData(list);
    countEl.textContent = `${list.length.toLocaleString()} scripts`;
    jsTable.schedule();
  } else if (view === 'forms') {
    const list = cur.forms.filter((f) => !query || `${f.action} ${f.inputs.join(' ')}`.toLowerCase().includes(query));
    formTable.setData(list);
    countEl.textContent = `${list.length.toLocaleString()} forms`;
    formTable.schedule();
  } else if (view === 'hosts') {
    const m = new Map();
    for (const x of cur.urls) {
      const host = hostOf(x.url);
      const e = m.get(host) || { id: m.size + 1, host, urls: 0, requested: 0, in_scope: x.in_scope, sources: new Set() };
      e.urls++;
      if (x.status) e.requested++;
      e.sources.add(SRC[x.source] || x.source);
      m.set(host, e);
    }
    const list = [...m.values()].filter((e) => !query || e.host.includes(query)).map((e) => ({ ...e, sources: [...e.sources].join(', ') }));
    hostTable.setData(list);
    countEl.textContent = `${list.length.toLocaleString()} hosts`;
    hostTable.schedule();
  }
}

function setView(v) {
  view = v;
  renderRun();
}

// ---------------------------------------------------------------- one URL

let token = 0;
async function showItem(x) {
  sel = x;
  const my = ++token;
  detailFacts.replaceChildren();
  if (!x) {
    detailFacts.append(es.note(cur?.urls.length ? 'Select a URL' : es.idle('Nothing to show yet')));
    respPane.setEmpty('Select a URL');
    return;
  }
  const kv = (k, v) => (v ? h('div', { class: 'sc-kv' }, h('span', {}, k), h('span', { class: 'mono' }, v)) : '');
  const actions = h('div', { class: 'sc-actions' },
    x.method === 'GET' ? h('button', { class: 'btn sm', title: 'Open it in the browser, through Belchy', onclick: () => invoke('launch_browser', { url: x.url }).catch((e) => toast(String(e), 'error')) }, iconEl('globe'), 'Open') : '',
    h('button', { class: 'btn sm', onclick: () => toRepeater(x) }, iconEl('repeater'), 'Repeater'),
    h('button', { class: 'btn ghost sm', onclick: () => sendRequestToIntruder(targetOfUrl(x.url), requestFor(x.method, x.url, x.body)) }, iconEl('intruder'), 'Intruder'),
    h('button', { class: 'btn ghost sm', title: 'Add this host to the project scope', onclick: () => addToScope(hostOf(x.url)) }, iconEl('scope'), 'Scope'),
    h('button', { class: 'btn ghost sm icon', title: 'Copy URL', onclick: () => { copyText(x.url); toast('Copied', 'ok', 1200); } }, iconEl('copy')));
  const from = x.from && byId.size ? cur.urls.find((u) => u.url === x.from) : null;
  detailFacts.append(
    h('div', { class: 'sc-dhead' }, h('span', { class: 'tag' }, SRC[x.source] || x.source), x.method !== 'GET' ? h('span', { class: 'tag accent' }, x.method) : '', x.in_scope ? '' : h('span', { class: 'faint' }, 'out of scope')),
    x.title ? h('div', { class: 'sc-dtitle' }, x.title) : '',
    h('a', { class: 'sc-durl mono', href: '#', onclick: (e) => { e.preventDefault(); copyText(x.url); toast('Copied', 'ok', 1200); } }, x.url),
    actions,
    kv('Status', x.status ? `${x.status} · ${x.ctype || '—'} · ${fmtBytes(x.length)}` : 'not requested'),
    x.note ? kv('Note', x.note) : '',
    x.from ? h('div', { class: 'sc-kv' }, h('span', {}, 'Found in'), from
      ? h('a', { class: 'mono ux-link', href: '#', onclick: (e) => { e.preventDefault(); select(from); } }, x.from)
      : h('span', { class: 'mono' }, x.from)) : '',
    kv('Depth', x.source === 'seed' ? '' : String(x.depth)),
    x.params.length ? kv('Parameters', x.params.join(', ')) : '',
    x.body ? kv('Body', x.body) : '',
    x.entry ? kv('History', `#${x.entry}`) : '');
  if (!x.status) {
    respPane.setEmpty(x.note || 'Not requested');
    return;
  }
  const v = await invoke('urlx_item', { run: cur.summary.id, id: x.id }).catch(() => null);
  if (my !== token) return;
  if (v && v.response) respPane.setMessage(v.response, { title: 'Response', meta: String(x.status), url: x.url });
  else respPane.setEmpty('No response stored');
}

function select(x) {
  if (view !== 'urls') setView('urls');
  if (!filtered().some((y) => y.id === x.id)) { srcFilter = new Set(); query = ''; renderRun(); }
  urlTable.select?.(x.id);
  showItem(x);
}

function toRepeater(x) {
  sendRequestToRepeater(targetOfUrl(x.url), requestFor(x.method, x.url, x.body), `${hostOf(x.url)}${new URL(x.url).pathname}`.slice(0, 60));
}

async function addToScope(host) {
  const scope = [...new Set([...(state.settings.scope || []), host])];
  if (await saveSettings({ scope })) toast(`${host} added to scope`, 'ok', 2000);
}

function urlMenu(x, e) {
  contextMenu(e.clientX, e.clientY, [
    { header: x.url },
    x.method === 'GET' && { label: 'Open in browser (through Belchy)', action: () => invoke('launch_browser', { url: x.url }) },
    { label: 'Send to Repeater', action: () => toRepeater(x) },
    { label: 'Send to Intruder', action: () => sendRequestToIntruder(targetOfUrl(x.url), requestFor(x.method, x.url, x.body)) },
    { label: 'Generate CSRF PoC…', action: () => openCsrfPoc(targetOfUrl(x.url), requestFor(x.method, x.url, x.body)) },
    { label: `Add ${hostOf(x.url)} to scope`, action: () => addToScope(hostOf(x.url)) },
    { label: `Show only ${SRC[x.source] || x.source}`, action: () => { srcFilter = new Set([x.source]); renderRun(); } },
    { label: 'Copy URL', action: () => copyText(x.url) },
    { label: 'Copy all URLs in this list', action: () => { const l = filtered(); copyText(l.map((y) => y.url).join('\n')); toast(`${l.length.toLocaleString()} URLs copied`, 'ok', 1500); } },
  ]);
}

// ---------------------------------------------------------------- export

function exportMenu(e) {
  const r = e.currentTarget.getBoundingClientRect();
  const base = `belchy-urls-${cur.summary.name.replace(/[^\w.-]+/g, '_').slice(0, 40)}`;
  contextMenu(r.left, r.bottom + 4, [
    { label: 'URLs in the current list (.txt)', action: () => saveText(`${base}.txt`, filtered().map((x) => x.url).join('\n')) },
    { label: 'All URLs (.txt)', action: () => saveText(`${base}-all.txt`, cur.urls.map((x) => x.url).join('\n')) },
    { label: 'Answering URLs (.txt)', action: () => saveText(`${base}-live.txt`, cur.urls.filter((x) => x.status >= 200 && x.status < 400).map((x) => x.url).join('\n')) },
    { label: 'Parameter names (.txt)', action: () => saveText(`${base}-params.txt`, [...new Set([...cur.urls.flatMap((x) => x.params), ...cur.forms.flatMap((f) => f.inputs)])].sort().join('\n')) },
    { label: 'JSON lines (.jsonl)', action: () => saveText(`${base}.jsonl`, cur.urls.map((x) => JSON.stringify({ url: x.url, method: x.method, source: x.source, status: x.status || null, type: x.ctype, length: x.length, title: x.title, from: x.from, in_scope: x.in_scope, body: x.body || undefined })).join('\n')) },
    { label: 'CSV', action: exportCsv },
  ]);
}

function exportCsv() {
  const q = (v) => {
    let x = String(v ?? '');
    if (/^[=+\-@]/.test(x)) x = "'" + x;
    return /[",\n]/.test(x) ? `"${x.replace(/"/g, '""')}"` : x;
  };
  const rows = [['url', 'method', 'source', 'status', 'type', 'length', 'title', 'found_in', 'depth', 'in_scope', 'parameters', 'note']];
  for (const x of cur.urls) rows.push([x.url, x.method, SRC[x.source] || x.source, x.status || '', x.ctype, x.length, x.title, x.from, x.depth, x.in_scope, x.params.join(' '), x.note]);
  saveText(`belchy-urls-${cur.summary.name.replace(/[^\w.-]+/g, '_').slice(0, 40)}.csv`, rows.map((r) => r.map(q).join(',')).join('\n'));
}

// ---------------------------------------------------------------- mount

async function loadRuns() {
  runs = await invoke('urlx_runs').catch(() => []);
  renderRuns();
}

const renderRunSoon = debounce(() => renderRun(), 400);

export function mount() {
  runsEl = h('div', { class: 'sc-runs' });
  invoke('estate_capabilities').then((c) => {
    headlessOk = !!c.screenshots;
    if (!headlessOk) {
      form.headless.set(false);
      form.headless.querySelector('input').disabled = true;
      form.headless.title = 'Needs Chrome, Edge or Chromium';
    }
  }).catch(() => {});

  headEl = h('div', { class: 'sc-head' });
  chipsEl = h('div', { class: 'sc-chips' });
  const seg = (v, label, title) => h('button', { 'data-v': v, title: title || '', onclick: () => setView(v) }, label);
  segEl = h('div', { class: 'seg sm' }, seg('urls', 'URLs'), seg('params', 'Parameters', 'Parameter names from URLs and forms'), seg('js', 'JavaScript', 'Script files and how many endpoints each one revealed'), seg('forms', 'Forms'), seg('hosts', 'Hosts'));
  countEl = h('span', { class: 'filter-summary' });
  const q = h('input', { class: 'input sm', placeholder: 'Filter: URL, title, type…', spellcheck: 'false', style: { width: '240px' } });
  q.addEventListener('input', debounce(() => { query = q.value.trim().toLowerCase(); renderRun(); }, 150));

  urlTable = new VTable({
    columns: [
      { key: 'url', label: 'URL', width: 420, cls: 'mono', title: (x) => x.url },
      { key: 'method', label: 'Method', width: 62, html: (x) => (x.method === 'GET' ? '<span class="faint">GET</span>' : `<b>${x.method}</b>`) },
      { key: 'status', label: 'Status', width: 58, html: (x) => (x.status ? `<span class="${statusClass(x.status)}">${x.status}</span>` : '<span class="faint">—</span>') },
      { key: 'ctype', label: 'Type', width: 80, get: (x) => shortType(x.ctype), title: (x) => x.ctype },
      { key: 'length', label: 'Length', width: 72, get: (x) => (x.status ? fmtBytes(x.length) : ''), sortGet: (x) => x.length },
      { key: 'source', label: 'Source', width: 104, get: (x) => SRC[x.source] || x.source },
      { key: 'title', label: 'Title', width: 200, title: (x) => x.title },
      { key: 'from', label: 'Found in', width: 260, cls: 'mono', title: (x) => x.from },
      { key: 'note', label: 'Note', width: 200, cls: 'faint', title: (x) => x.note },
    ],
    rowClass: (x) => (x.in_scope ? '' : 'ux-out'),
    storeKey: 'urlx-urls',
    empty: () => gone('URLs', cur?.urls.length),
    onSelect: (x) => showItem(x),
    onContext: (x, e) => urlMenu(x, e),
  });
  paramTable = new VTable({
    columns: [
      { key: 'name', label: 'Parameter', width: 200, cls: 'mono' },
      { key: 'count', label: 'Seen', width: 64 },
      { key: 'sources', label: 'Where', width: 200 },
      { key: 'example', label: 'Example', width: 460, cls: 'mono', title: (e) => e.example },
    ],
    sort: { key: 'count', dir: -1 },
    storeKey: 'urlx-params',
    empty: () => gone('parameters'),
    onSelect: (e) => (e.item ? showItem(e.item) : null),
    onContext: (e, ev) => contextMenu(ev.clientX, ev.clientY, [
      { header: e.name },
      { label: 'Send the example to Repeater', action: () => (e.form ? sendRequestToRepeater(targetOfUrl(e.form.action), formRequest(e.form), 'Form') : toRepeater(e.item)) },
      { label: 'Copy name', action: () => copyText(e.name) },
      { label: 'Copy all parameter names', action: () => copyText(paramTable.view.map((x) => x.name).join('\n')) },
      { label: 'Make a wordlist of all names…', action: () => extractToWordlist(paramTable.view.map((x) => x.name).join('\n')) },
    ]),
  });
  jsTable = new VTable({
    columns: [
      { key: 'url', label: 'Script', width: 460, cls: 'mono', title: (x) => x.url },
      { key: 'status', label: 'Status', width: 58, html: (x) => (x.status ? `<span class="${statusClass(x.status)}">${x.status}</span>` : '<span class="faint">—</span>') },
      { key: 'length', label: 'Size', width: 72, get: (x) => (x.status ? fmtBytes(x.length) : ''), sortGet: (x) => x.length },
      { key: 'found', label: 'URLs found in it', width: 110 },
      { key: 'source', label: 'Source', width: 104, get: (x) => SRC[x.source] || x.source },
    ],
    sort: { key: 'found', dir: -1 },
    storeKey: 'urlx-js',
    empty: () => gone('scripts'),
    onSelect: (x) => showItem(byId.get(x.id) || x),
    onContext: (x, e) => contextMenu(e.clientX, e.clientY, [
      { header: x.url },
      { label: 'Show the URLs found in it', action: () => { view = 'urls'; query = x.url.toLowerCase(); q.value = x.url; renderRun(); } },
      { label: 'Send to Repeater', action: () => toRepeater(x) },
      { label: 'Copy URL', action: () => copyText(x.url) },
    ]),
  });
  formTable = new VTable({
    columns: [
      { key: 'method', label: 'Method', width: 64 },
      { key: 'action', label: 'Action', width: 340, cls: 'mono', title: (f) => f.action },
      { key: 'inputs', label: 'Fields', width: 260, cls: 'mono', get: (f) => f.inputs.join(', ') },
      { key: 'from', label: 'Found on', width: 300, cls: 'mono', title: (f) => f.from },
    ],
    storeKey: 'urlx-forms',
    empty: () => gone('forms', cur?.forms.length),
    onActivate: (f) => sendRequestToRepeater(targetOfUrl(f.action), formRequest(f), `Form ${new URL(f.action).pathname}`.slice(0, 60)),
    onContext: (f, e) => contextMenu(e.clientX, e.clientY, [
      { header: `${f.method} ${f.action}` },
      { label: 'Send to Repeater', action: () => sendRequestToRepeater(targetOfUrl(f.action), formRequest(f), `Form ${new URL(f.action).pathname}`.slice(0, 60)) },
      { label: 'Send to Intruder', action: () => sendRequestToIntruder(targetOfUrl(f.action), formRequest(f)) },
      { label: 'Generate CSRF PoC…', action: () => openCsrfPoc(targetOfUrl(f.action), formRequest(f)) },
      { label: 'Copy action URL', action: () => copyText(f.action) },
    ]),
  });
  hostTable = new VTable({
    columns: [
      { key: 'host', label: 'Host', width: 280, cls: 'mono' },
      { key: 'urls', label: 'URLs', width: 70 },
      { key: 'requested', label: 'Requested', width: 84 },
      { key: 'in_scope', label: 'In scope', width: 74, html: (e) => (e.in_scope ? '<span class="green">yes</span>' : '<span class="faint">no</span>') },
      { key: 'sources', label: 'Sources', width: 320 },
    ],
    sort: { key: 'urls', dir: -1 },
    storeKey: 'urlx-hosts',
    empty: () => gone('hosts', cur?.urls.length),
    onContext: (e, ev) => contextMenu(ev.clientX, ev.clientY, [
      { header: e.host },
      { label: 'Show its URLs', action: () => { view = 'urls'; query = e.host; q.value = e.host; renderRun(); } },
      { label: 'Add to scope', action: () => addToScope(e.host) },
      { label: 'Extract its URLs (new run)', action: () => showForm({ ...(cur?.config || {}), name: '', seeds: e.host }) },
      { label: 'Copy', action: () => copyText(e.host) },
    ]),
  });

  const listCard = h('div', { class: 'card sc-list' },
    h('div', { class: 'card-head' }, segEl, h('div', { class: 'spacer' }), countEl, q),
    chipsEl,
    h('div', { class: 'sc-views' }, urlTable.el, paramTable.el, jsTable.el, formTable.el, hostTable.el));
  detailFacts = h('div', { class: 'sc-facts' });
  respPane = createMessagePane({ title: 'Response', empty: 'Select a URL', storeKey: 'urlx-resp', renderable: true, menu: (e) => viewerMenu(e, { pane: respPane, kind: 'response', target: () => (sel ? targetOfUrl(sel.url) : null) }) });
  const detail = h('div', { class: 'card sc-detail' }, h('div', { class: 'sc-detail-top' }, detailFacts), respPane.el);
  resultEl = h('div', { class: 'sc-result', hidden: true }, h('div', { class: 'card sc-headcard' }, headEl), split([listCard, detail], { dir: 'h', key: 'urlx-h', initial: 0.66 }));
  mainEl = h('div', { class: 'sc-main' }, buildForm(), resultEl);
  showForm();
  loadRuns();
  loadKeys();

  listen('urlx:progress', (s) => {
    const i = runs.findIndex((r) => r.id === s.id);
    if (i >= 0) runs[i] = s; else runs.unshift(s);
    renderRuns();
    if (cur && cur.summary.id === s.id) {
      cur.summary = s;
      if (s.state !== 'running') invoke('urlx_run', { id: s.id }).then((d) => { if (d && cur && cur.summary.id === s.id) { cur = d; byId = new Map(d.urls.map((x) => [x.id, x])); renderRun(); } });
      else renderHead();
    }
  });
  listen('urlx:urls', ({ run, urls, forms }) => {
    if (!cur || cur.summary.id !== run) return;
    for (const x of urls) {
      const old = byId.get(x.id);
      if (old) Object.assign(old, x, { _shape: undefined });
      else { cur.urls.push(x); byId.set(x.id, x); }
    }
    cur.forms.push(...forms);
    if (sel && urls.some((x) => x.id === sel.id)) showItem(byId.get(sel.id));
    renderRunSoon();
  });
  listen('project:changed', () => { showForm(); loadRuns(); });

  return { runs: runsEl, main: mainEl, open: openRun, show: () => { loadRuns(); if (!resultEl.hidden) renderRun(); } };
}
