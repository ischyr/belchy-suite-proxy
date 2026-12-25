// Scanning: network-level discovery tools. Left: the tools and the selected tool's runs. Main:
// a new run's settings, or a run's results.
//
// Web estate discovery — CIDR ranges in, every HTTP(S) service out: product, title, server,
// technology, TLS certificate names, screenshot; grouped by product; certificate host names that
// weren't in the targets listed separately.
import { h, toast, split, debounce, statusClass, esc, toggleSwitch, confirmDialog, contextMenu, copyText, fmtBytes, store, save } from '../util.js';
import * as es from '../emptystate.js';
import { mount as mountUrlx } from './urlextract.js';
import { iconEl } from '../icons.js';
import { createMessagePane } from '../editor.js';
import { VTable } from '../vtable.js';
import { invoke, listen } from '../api.js';
import { state, on } from '../store.js';
import { saveSettings, sendRequestToRepeater, saveText } from '../actions.js';
import { viewerMenu } from '../menus.js';

const TOOLS = [
  { id: 'estate', label: 'Web estate discovery', desc: 'Find every web service in address ranges', icon: 'radar' },
  { id: 'urlx', label: 'URL extraction', desc: 'Crawl a site and collect archived URLs (katana / gospider / gau style)', icon: 'sitemap' },
];
let tool = 'estate';
let urlx = null;
let runsCaption = null;
const PRESETS = [
  ['quick', 'Quick — 8 ports (80, 443, 8000, 8008, 8080, 8443, 8888, 9443)'],
  ['common', 'Common web — 148 ports (every 80xx / 84xx, admin UIs, app servers)'],
  ['all', 'All known web ports — 371 ports (vendor consoles, BMCs, APIs, IoT, SAP…)'],
  ['every', 'Every port — 1 to 65535 (single hosts and small ranges)'],
  ['custom', 'Only my ports…'],
];
const STATE = { running: ['Scanning', 'accent'], screenshots: ['Screenshots', 'accent'], done: ['Done', 'green'], stopped: ['Stopped', ''], error: ['Error', 'red'] };

let runs = [];
let cur = null; // RunData of the selected run
let curId = null;
let view = 'services';
let prodFilter = new Set();
let query = '';
let selService = null;
let caps = { screenshots: false };
const shotCache = new Map(); // `${run}/${file}` → data URL

let runsEl, mainEl, formEl, resultEl, headEl, chipsEl, svcTable, hostTable, galleryEl, detailEl, detailShot, detailFacts, respPane, segEl, countEl;

// ---------------------------------------------------------------- helpers

function fmtDur(s) {
  if (s < 60) return `${Math.max(1, Math.round(s))} s`;
  if (s < 3600) return `${Math.round(s / 60)} min`;
  return `${(s / 3600).toFixed(1)} h`;
}

function stateTag(st) {
  const [l, c] = STATE[st] || [st, ''];
  return h('span', { class: `tag ${c}${st === 'running' || st === 'screenshots' ? ' ap-pulse' : ''}` }, l);
}

async function shotUrl(run, file) {
  const key = `${run}/${file}`;
  if (shotCache.has(key)) return shotCache.get(key);
  const url = await invoke('estate_shot', { run, file }).catch(() => null);
  if (url) shotCache.set(key, url);
  return url;
}

function svcHost(s) {
  return s.host || s.ip;
}

function requestText(s) {
  const u = new URL(s.url);
  return `GET ${u.pathname}${u.search} HTTP/1.1\nHost: ${u.host}\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36\nAccept: */*\nConnection: close\n\n`;
}

function targetOf(s) {
  return { host: svcHost(s), port: s.port, tls: s.tls };
}

// ---------------------------------------------------------------- runs list

function renderRuns() {
  runsEl.replaceChildren();
  runsEl.append(h('button', { class: 'sc-run sc-new' + (curId == null ? ' on' : ''), onclick: () => showForm() }, iconEl('plus'), 'New discovery'));
  for (const r of runs) {
    const pct = r.probes ? Math.min(100, Math.round((r.done / r.probes) * 100)) : 0;
    runsEl.append(h('div', { class: 'sc-run' + (r.id === curId ? ' on' : ''), onclick: () => openRun(r.id), oncontextmenu: (e) => { e.preventDefault(); runMenu(r, e); } },
      h('div', { class: 'sc-run-top' }, stateTag(r.state), h('span', { class: 'sc-run-name', title: r.name }, r.name)),
      h('div', { class: 'sc-run-meta faint' }, `${r.services.toLocaleString()} service${r.services === 1 ? '' : 's'} · ${r.addresses.toLocaleString()} addresses${r.state === 'running' ? ` · ${pct}%` : ''}`)));
  }
}

function runMenu(r, e) {
  contextMenu(e.clientX, e.clientY, [
    { header: r.name },
    (r.state === 'running' || r.state === 'screenshots') && { label: 'Stop', action: () => invoke('estate_stop', { id: r.id }) },
    { label: 'Run again', action: () => rerun(r.id) },
    { label: 'Delete', danger: true, action: () => removeRun(r.id) },
  ]);
}

async function removeRun(id) {
  if (!(await confirmDialog('Delete this discovery?', 'Its results, responses and screenshots are removed.', { ok: 'Delete', danger: true }))) return;
  await invoke('estate_delete', { id });
  runs = runs.filter((r) => r.id !== id);
  if (curId === id) showForm();
  renderRuns();
}

async function rerun(id) {
  const d = await invoke('estate_run', { id });
  showForm(d ? d.config : null);
}

// ---------------------------------------------------------------- new discovery form

let form = {};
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
  form.targets.value = c.targets || '';
  const named = c.ports === 'extended' ? 'all' : c.ports;
  const preset = ['quick', 'common', 'all', 'every'].includes(named) ? named : 'custom';
  form.preset.value = preset;
  form.ports.value = preset === 'custom' ? c.ports : '';
  form.extra.value = c.extra_ports || '';
  syncPorts();
  form.conc.value = c.concurrency || 256;
  form.connect.value = c.connect_ms || 1200;
  form.read.value = c.read_ms || 6000;
  form.shots.set(c.screenshots !== false && caps.screenshots);
  form.redirects.set(c.follow_redirects !== false);
  form.certHosts.set(c.cert_hosts !== false);
}

function config() {
  return {
    name: form.name.value.trim(),
    targets: form.targets.value,
    ports: form.preset.value === 'custom' ? form.ports.value : form.preset.value,
    extra_ports: form.preset.value === 'custom' ? '' : form.extra.value,
    concurrency: Math.max(8, Math.min(1024, +form.conc.value || 256)),
    connect_ms: Math.max(200, Math.min(10000, +form.connect.value || 1200)),
    read_ms: Math.max(1000, Math.min(30000, +form.read.value || 6000)),
    screenshots: form.shots.get(),
    follow_redirects: form.redirects.get(),
    cert_hosts: form.certHosts.get(),
    authorized: form.authorized.checked,
  };
}

let lastPlan = null;
const planSoon = debounce(async () => {
  form.plan.replaceChildren();
  form.scopeBox.hidden = true;
  lastPlan = null;
  if (!form.targets.value.trim()) {
    form.plan.append(h('span', { class: 'faint' }, 'Enter ranges, addresses or host names.'));
    form.start.disabled = true;
    return;
  }
  try {
    const p = await invoke('estate_plan', { config: config() });
    lastPlan = p;
    form.plan.append(
      h('b', {}, `${p.addresses.toLocaleString()} address${p.addresses === 1 ? '' : 'es'}`),
      // (a DOM append() would print a null as the text "null")
      p.excluded ? h('span', { class: 'faint' }, ` (${p.excluded.toLocaleString()} excluded)`) : '',
      ` × ${p.ports.length} port${p.ports.length === 1 ? '' : 's'} = `,
      h('b', {}, `${p.probes.toLocaleString()} connection attempts`),
      h('span', { class: 'faint' }, ` · about ${fmtDur(p.eta_fast_s)}${p.eta_slow_s > p.eta_fast_s * 2 ? ` – ${fmtDur(p.eta_slow_s)} if a firewall drops closed ports` : ''}`));
    form.plan.append(portsLine(p.ports));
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

/** "Ports: 80, 81, … 8080, 8443 … (show all 148)" — exactly what the run will try. */
// the ports people look for first, shown first in the short form
const KEY_PORTS = [80, 443, 8080, 8443, 8000, 8008, 8081, 8088, 8888, 9443, 3000, 5000, 7001, 9000, 9090, 10000];

function portsLine(ports) {
  const all = ports.length > 4000 ? `1 – 65535 (${ports.length.toLocaleString()} ports)` : ports.join(', ');
  const set = new Set(ports);
  const lead = KEY_PORTS.filter((p) => set.has(p));
  const rest = ports.filter((p) => !KEY_PORTS.includes(p));
  const preview = [...lead, ...rest].slice(0, 24);
  const short = ports.length > 24 ? `${preview.join(', ')} … +${(ports.length - preview.length).toLocaleString()} more` : all;
  const text = h('span', { class: 'mono' }, short);
  const line = h('div', { class: 'sc-portlist faint' }, h('span', {}, 'Ports: '), text);
  if (ports.length > 24) {
    let open = false;
    const more = h('button', { class: 'linkish', onclick: () => { open = !open; text.textContent = open ? all : short; more.textContent = open ? 'show less' : `show all ${ports.length.toLocaleString()}`; } }, `show all ${ports.length.toLocaleString()}`);
    line.append(' ', more);
  }
  return line;
}

function syncPorts() {
  const custom = form.preset.value === 'custom';
  form.ports.hidden = !custom;
  form.extraWrap.hidden = custom;
}

async function start() {
  try {
    const id = await invoke('estate_start', { config: config() });
    form.authorized.checked = false;
    await loadRuns();
    openRun(id);
  } catch (e) { toast(String(e), 'error', 9000); }
}

function buildForm() {
  const field = (label, ...els) => h('label', { class: 'sc-field' }, h('span', {}, label), ...els);
  form.name = h('input', { class: 'input', placeholder: 'e.g. Server VLANs', spellcheck: 'false' });
  form.targets = h('textarea', { class: 'input mono sc-targets', spellcheck: 'false', placeholder: '10.20.0.0/16\n10.30.5.1-10.30.5.80\nintranet.corp.local\n!10.20.99.0/24      (a leading ! excludes)' });
  form.preset = h('select', { class: 'select' }, PRESETS.map(([v, l]) => h('option', { value: v }, l)));
  form.preset.value = 'common';
  form.ports = h('input', { class: 'input mono', placeholder: '80, 443, 8000-8100', hidden: true, spellcheck: 'false' });
  form.extra = h('input', { class: 'input mono', placeholder: 'e.g. 8765, 9999-10010 (optional)', spellcheck: 'false' });
  form.extraWrap = h('label', { class: 'sc-field' }, h('span', {}, 'Also scan these ports'), form.extra);
  form.preset.addEventListener('change', () => { syncPorts(); planSoon(); });
  form.conc = h('input', { class: 'input', type: 'number', min: '8', max: '1024', value: '256' });
  form.connect = h('input', { class: 'input', type: 'number', min: '200', max: '10000', step: '100', value: '1200' });
  form.read = h('input', { class: 'input', type: 'number', min: '1000', max: '30000', step: '500', value: '6000' });
  form.shots = toggleSwitch('Screenshots', caps.screenshots, () => {});
  form.redirects = toggleSwitch('Follow redirects (same service)', true, () => {});
  form.certHosts = toggleSwitch('Probe certificate host names as virtual hosts', true, () => {});
  form.shotNote = h('div', { class: 'faint sc-note' });
  form.plan = h('div', { class: 'sc-plan' });
  form.authorized = h('input', { type: 'checkbox' });
  form.authorized.addEventListener('change', planSoon);
  form.scopeList = h('span', { class: 'mono' });
  form.scopeBox = h('div', { class: 'sc-scope', hidden: true },
    h('div', {}, iconEl('alert'), ' Not in the project scope: ', form.scopeList),
    h('div', { class: 'sc-scope-acts' },
      h('label', { class: 'sc-check' }, form.authorized, 'I am authorized to scan these targets'),
      h('button', { class: 'btn sm', title: 'Add these ranges to the scope (CIDRs work in the scope too)', onclick: addTargetsToScope }, 'Add to scope')));
  form.start = h('button', { class: 'btn primary', onclick: start }, iconEl('play'), 'Start discovery');
  for (const el of [form.targets, form.ports, form.extra, form.conc, form.connect]) el.addEventListener('input', planSoon);

  formEl = h('div', { class: 'card sc-form' },
    h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'New web estate discovery')),
    h('div', { class: 'card-body sc-form-body' },
      h('div', { class: 'sc-col' },
        field('Targets', form.targets),
        h('div', { class: 'faint sc-note' }, 'CIDRs, ranges (10.0.0.1-50), addresses and host names — one per line or comma separated. Scope exclusions always apply.')),
      h('div', { class: 'sc-col' },
        field('Name', form.name),
        field('Ports', form.preset, form.ports),
        form.extraWrap,
        h('div', { class: 'sc-grid3' }, field('Parallel', form.conc), field('Connect timeout (ms)', form.connect), field('Read timeout (ms)', form.read)),
        form.shots, form.shotNote, form.redirects, form.certHosts)),
    h('div', { class: 'sc-form-foot' }, h('div', { class: 'sc-foot-main' }, form.plan, form.scopeBox), form.start));
  return formEl;
}

async function addTargetsToScope() {
  const add = (lastPlan?.out_of_scope || []).map((t) => {
    // a-b ranges aren't scope patterns: their /24 is close enough when it is one network
    const m = /^(\d+\.\d+\.\d+)\.\d+-/.exec(t);
    return m ? `${m[1]}.0/24` : t;
  });
  const scope = [...new Set([...(state.settings.scope || []), ...add])];
  if (await saveSettings({ scope })) toast(`Added to scope: ${add.join(', ')}`, 'ok', 3000);
  planSoon();
}

// ---------------------------------------------------------------- a run

async function openRun(id) {
  curId = id;
  selService = null;
  prodFilter = new Set();
  cur = await invoke('estate_run', { id }).catch(() => null);
  formEl.hidden = true;
  resultEl.hidden = false;
  renderRuns();
  renderRun();
  showService(null);
}

function renderHead() {
  if (!cur) return;
  const s = cur.summary;
  const pct = s.probes ? Math.min(100, (s.done / s.probes) * 100) : 0;
  const running = s.state === 'running' || s.state === 'screenshots';
  const elapsed = ((s.ended || Date.now()) - s.started) / 1000;
  const eta = s.state === 'running' && s.done > 50 ? (elapsed / s.done) * (s.probes - s.done) : 0;
  headEl.replaceChildren(
    h('div', { class: 'sc-head-top' },
      stateTag(s.state),
      h('span', { class: 'sc-title' }, s.name),
      h('span', { class: 'faint sc-ports', title: s.ports.join(', ') }, `${s.ports.length} ports`),
      h('div', { class: 'spacer' }),
      running ? h('button', { class: 'btn sm danger', onclick: () => invoke('estate_stop', { id: s.id }) }, iconEl('stop'), 'Stop') : null,
      h('button', { class: 'btn ghost sm', title: 'Start a new discovery with these settings', onclick: () => showForm(cur.config) }, iconEl('repeat'), 'Run again'),
      h('button', { class: 'btn ghost sm', onclick: exportCsv }, iconEl('download'), 'CSV'),
      h('button', { class: 'btn ghost sm icon', title: 'Delete', onclick: () => removeRun(s.id) }, iconEl('trash'))),
    h('div', { class: 'sc-progress' + (running ? ' on' : '') }, h('div', { class: 'sc-progress-fill', style: { width: `${s.state === 'running' ? pct : 100}%` } })),
    h('div', { class: 'sc-stats' },
      stat('Addresses', s.addresses.toLocaleString()),
      stat('Attempts', `${s.done.toLocaleString()} / ${s.probes.toLocaleString()}`),
      stat('Open ports', s.open.toLocaleString()),
      stat('Web services', s.services.toLocaleString()),
      s.shots_total ? stat('Screenshots', `${s.shots_done} / ${s.shots_total}`) : null,
      s.cert_hosts ? stat('Certificate names', s.cert_hosts.toLocaleString()) : null,
      stat(running ? 'Elapsed' : 'Took', fmtDur(elapsed)),
      eta ? stat('Left', `~${fmtDur(eta)}`) : null,
      s.error ? h('span', { class: 'sc-err' }, s.error) : null));
}

function stat(label, value) {
  return h('span', { class: 'sc-stat' }, h('b', {}, value), h('span', {}, label));
}

function renderChips() {
  chipsEl.replaceChildren();
  const prods = cur ? productCounts(cur.services) : [];
  if (!prods.length) return;
  chipsEl.append(h('button', { class: 'chip-toggle sm' + (prodFilter.size ? '' : ' on'), onclick: () => { prodFilter = new Set(); renderRun(); } }, 'All ', h('span', { class: 'n' }, String(cur.services.length))));
  for (const p of prods) {
    chipsEl.append(h('button', { class: 'chip-toggle sm sc-chip' + (prodFilter.has(p.product) ? ' on' : ''), title: p.category, onclick: () => { prodFilter.has(p.product) ? prodFilter.delete(p.product) : prodFilter.add(p.product); renderRun(); } },
      p.product, ' ', h('span', { class: 'n' }, `×${p.count}`)));
  }
}

function productCounts(list) {
  const m = new Map();
  for (const s of list) {
    const k = s.product;
    const e = m.get(k) || { product: k, category: s.category, count: 0 };
    e.count++;
    m.set(k, e);
  }
  return [...m.values()].sort((a, b) => b.count - a.count || a.product.localeCompare(b.product));
}

function passes(s) {
  if (prodFilter.size && !prodFilter.has(s.product)) return false;
  if (query && !`${s.url} ${s.title} ${s.product} ${s.server} ${s.tech.join(' ')} ${s.cert ? s.cert.cn + ' ' + s.cert.sans.join(' ') : ''}`.toLowerCase().includes(query)) return false;
  return true;
}

const live = () => ['running', 'screenshots'].includes(cur?.summary.state);
const noServices = () => (live() ? es.busy('Web services are listed here as they answer.') : es.done('No web services found', 'Nothing answered on the ports that were tried.', 'radar'));

function renderRun() {
  if (!cur) return;
  renderHead();
  renderChips();
  const list = cur.services.filter(passes);
  svcTable.setData(list);
  hostTable.setData(cur.hostnames.filter((x) => !query || x.name.includes(query)).map((x, i) => ({ ...x, id: i })));
  segEl.querySelector('[data-v="hosts"]').lastChild.textContent = String(cur.hostnames.length);
  countEl.textContent = `${list.length.toLocaleString()} of ${cur.services.length.toLocaleString()}`;
  if (view === 'gallery') renderGallery(list);
  setView(view, false);
}

function setView(v, rerender = true) {
  view = v;
  segEl.querySelectorAll('button').forEach((b) => b.classList.toggle('on', b.dataset.v === v));
  svcTable.el.hidden = v !== 'services';
  galleryEl.hidden = v !== 'gallery';
  hostTable.el.hidden = v !== 'hosts';
  if (rerender && v === 'gallery') renderGallery(cur.services.filter(passes));
  (v === 'hosts' ? hostTable : svcTable).schedule();
}

// gallery: screenshot cards, loaded as they scroll into view
let galleryObserver = null;
function renderGallery(list) {
  galleryEl.replaceChildren();
  galleryObserver?.disconnect();
  galleryObserver = new IntersectionObserver((entries) => {
    for (const en of entries) {
      if (!en.isIntersecting) continue;
      const card = en.target;
      galleryObserver.unobserve(card);
      const s = cur.services.find((x) => x.id === +card.dataset.id);
      if (s?.screenshot) shotUrl(cur.summary.id, s.screenshot).then((u) => { if (u) card.querySelector('.sc-thumb').style.backgroundImage = `url("${u}")`; });
    }
  }, { root: galleryEl, rootMargin: '200px' });
  for (const s of list.slice(0, 2000)) {
    const card = h('div', { class: 'sc-card' + (selService && selService.id === s.id ? ' on' : ''), 'data-id': String(s.id), onclick: () => { selService = s; galleryEl.querySelectorAll('.sc-card').forEach((c) => c.classList.toggle('on', c === card)); showService(s); } },
      h('div', { class: 'sc-thumb' + (s.screenshot ? '' : ' none') }, s.screenshot ? null : h('span', {}, s.status ? 'no screenshot' : s.note || '—')),
      h('div', { class: 'sc-card-body' },
        h('div', { class: 'sc-card-top' }, h('span', { class: 'tag' }, s.product), h('span', { class: statusClass(s.status) }, String(s.status || ''))),
        h('div', { class: 'sc-card-title', title: s.title }, s.title || h('span', { class: 'faint' }, '(no title)')),
        h('div', { class: 'sc-card-url mono faint', title: s.url }, s.url)));
    galleryEl.append(card);
    galleryObserver.observe(card);
  }
  if (!list.length) galleryEl.append(es.note(cur?.services.length ? es.noMatch() : noServices()));
}

// ---------------------------------------------------------------- one service

let token = 0;
async function showService(s) {
  selService = s;
  const my = ++token;
  detailShot.replaceChildren();
  detailFacts.replaceChildren();
  if (!s) {
    detailFacts.append(es.note(cur?.services.length ? 'Select a service' : es.idle('Nothing to show yet')));
    respPane.setEmpty('Select a service');
    return;
  }
  const actions = h('div', { class: 'sc-actions' },
    h('button', { class: 'btn sm', title: 'Open it in the browser, through Belchy', onclick: () => invoke('launch_browser', { url: s.url }).catch((e) => toast(String(e), 'error')) }, iconEl('globe'), 'Open'),
    h('button', { class: 'btn sm', onclick: () => sendRequestToRepeater(targetOf(s), requestText(s), `${s.product} ${svcHost(s)}`) }, iconEl('repeater'), 'Repeater'),
    h('button', { class: 'btn ghost sm', title: 'Add this address / host to the project scope', onclick: () => addToScope(svcHost(s)) }, iconEl('scope'), 'Scope'),
    h('button', { class: 'btn ghost sm icon', title: 'Copy URL', onclick: () => { copyText(s.url); toast('Copied', 'ok', 1200); } }, iconEl('copy')));
  const kv = (k, v) => (v ? h('div', { class: 'sc-kv' }, h('span', {}, k), h('span', { class: 'mono' }, v)) : null);
  const c = s.cert;
  detailFacts.append(...[
    h('div', { class: 'sc-dhead' }, h('span', { class: 'tag' }, s.product), s.version ? h('span', { class: 'faint' }, s.version) : null, h('span', { class: 'faint' }, s.category)),
    h('div', { class: 'sc-dtitle' }, s.title || '(no title)'),
    h('a', { class: 'sc-durl mono', href: '#', onclick: (e) => { e.preventDefault(); copyText(s.url); toast('Copied', 'ok', 1200); } }, s.url),
    actions,
    kv('Status', s.status ? `${s.status} · ${fmtBytes(s.length)} · ${s.ms} ms` : ''),
    kv('Address', `${s.ip}:${s.port}${s.host ? ` (as ${s.host})` : ''}`),
    kv('Server', s.server),
    kv('Technology', s.tech.join(', ')),
    s.note ? h('div', { class: 'sc-warn' }, iconEl('alert'), s.note) : null,
    c ? h('div', { class: 'sc-sec' }, 'TLS certificate') : null,
    c ? kv('Subject', [c.cn, c.org].filter(Boolean).join(' · ')) : null,
    c && c.sans.length ? kv('Names', c.sans.join(', ')) : null,
    c ? kv('Issuer', `${c.issuer}${c.self_signed ? ' (self-signed)' : ''}`) : null,
    c ? h('div', { class: 'sc-kv' }, h('span', {}, 'Expires'), h('span', { class: 'mono' + (c.expired ? ' red' : '') }, `${c.not_after}${c.expired ? ' — expired' : ''}`)) : null,
  ].filter(Boolean));
  if (s.screenshot && cur) {
    const url = await shotUrl(cur.summary.id, s.screenshot);
    if (my !== token) return;
    if (url) detailShot.append(h('img', { class: 'sc-shot', src: url, title: 'Click to enlarge', onclick: () => enlarge(url, s) }));
  } else {
    detailShot.append(h('div', { class: 'sc-shot none' }, s.status ? (caps.screenshots ? 'No screenshot (yet)' : 'Screenshots need Chrome or Edge') : '—'));
  }
  const v = await invoke('estate_service', { run: cur.summary.id, id: s.id }).catch(() => null);
  if (my !== token) return;
  if (v && v.response) respPane.setMessage(v.response, { title: 'Response', meta: `${s.status}`, url: s.url });
  else respPane.setEmpty(s.note || 'No response stored');
}

function enlarge(url, s) {
  const o = h('div', { class: 'sc-zoom', onclick: () => o.remove() }, h('img', { src: url }), h('div', { class: 'sc-zoom-cap mono' }, s.url));
  document.getElementById('overlay-root').append(o);
}

async function addToScope(host) {
  const scope = [...new Set([...(state.settings.scope || []), host])];
  if (await saveSettings({ scope })) toast(`${host} added to scope`, 'ok', 2000);
}

function exportCsv() {
  if (!cur) return;
  const q = (v) => {
    let x = String(v ?? '');
    if (/^[=+\-@]/.test(x)) x = "'" + x;
    return /[",\n]/.test(x) ? `"${x.replace(/"/g, '""')}"` : x;
  };
  const rows = [['product', 'category', 'version', 'url', 'ip', 'host', 'port', 'tls', 'status', 'title', 'server', 'technology', 'cert_cn', 'cert_names', 'cert_issuer', 'cert_expires', 'note']];
  for (const s of cur.services) rows.push([s.product, s.category, s.version, s.url, s.ip, s.host, s.port, s.tls, s.status, s.title, s.server, s.tech.join('; '), s.cert?.cn, s.cert?.sans.join(' '), s.cert?.issuer, s.cert?.not_after, s.note]);
  saveText(`belchy-estate-${cur.summary.name.replace(/[^\w.-]+/g, '_').slice(0, 40)}.csv`, rows.map((r) => r.map(q).join(',')).join('\n'));
}

// ---------------------------------------------------------------- init

async function loadRuns() {
  runs = await invoke('estate_runs').catch(() => []);
  renderRuns();
}

export function init(root) {
  invoke('estate_capabilities').then((c) => {
    caps = c;
    form.shots.set(caps.screenshots);
    form.shots.querySelector('input').disabled = !caps.screenshots;
    form.shotNote.textContent = caps.screenshots ? `Taken with ${c.browser.split(/[\\/]/).pop()} (headless), straight to the target.` : 'Screenshots need Chrome, Edge or Chromium installed.';
  }).catch(() => {});

  // left: tools + runs
  urlx = mountUrlx();
  const toolsEl = h('div', { class: 'sc-tools' }, h('div', { class: 'sc-caption' }, 'Tools'),
    TOOLS.map((t) => h('button', { class: 'sc-tool', 'data-tool': t.id, title: t.desc, onclick: () => setTool(t.id) }, iconEl(t.icon), h('span', {}, t.label))));
  runsEl = h('div', { class: 'sc-runs' });
  runsCaption = h('div', { class: 'sc-caption' }, 'Discoveries');
  urlx.runs.hidden = true;
  const left = h('div', { class: 'card sc-left' }, toolsEl, runsCaption, runsEl, urlx.runs);

  // results
  headEl = h('div', { class: 'sc-head' });
  chipsEl = h('div', { class: 'sc-chips' });
  segEl = h('div', { class: 'seg sm' },
    h('button', { 'data-v': 'services', class: 'on', onclick: () => setView('services') }, 'Services'),
    h('button', { 'data-v': 'gallery', onclick: () => setView('gallery') }, 'Gallery'),
    h('button', { 'data-v': 'hosts', title: 'Host names from TLS certificates', onclick: () => setView('hosts') }, 'Certificate names ', h('span', { class: 'n' }, '0')));
  countEl = h('span', { class: 'filter-summary' });
  const q = h('input', { class: 'input sm', placeholder: 'Filter: product, title, URL, certificate…', spellcheck: 'false', style: { width: '260px' } });
  q.addEventListener('input', debounce(() => { query = q.value.trim().toLowerCase(); renderRun(); }, 150));
  svcTable = new VTable({
    columns: [
      { key: 'product', label: 'Product', width: 170, html: (s) => `<span class="sc-prod">${esc(s.product)}</span>${s.version ? ` <span class="faint">${esc(s.version)}</span>` : ''}`, title: (s) => s.category },
      { key: 'url', label: 'URL', width: 300, cls: 'mono', title: (s) => s.url },
      { key: 'status', label: 'Status', width: 58, html: (s) => (s.status ? `<span class="${statusClass(s.status)}">${s.status}</span>` : '<span class="faint">—</span>') },
      { key: 'title', label: 'Title', width: 260, title: (s) => s.title },
      { key: 'server', label: 'Server', width: 150 },
      { key: 'tech', label: 'Technology', width: 170, get: (s) => s.tech.join(', ') },
      { key: 'cert', label: 'Certificate names', width: 240, cls: 'mono', get: (s) => (s.cert ? [s.cert.cn, ...s.cert.sans.filter((x) => x !== s.cert.cn)].filter(Boolean).join(', ') : ''), sortGet: (s) => (s.cert ? s.cert.cn : '') },
      { key: 'shot', label: '', width: 26, html: (s) => (s.screenshot ? '<span class="faint" title="Screenshot">▣</span>' : '') },
    ],
    sort: { key: 'product', dir: 1 },
    storeKey: 'estate-services',
    empty: () => (cur?.services.length ? es.noMatch() : noServices()),
    onSelect: (s) => showService(s),
    onContext: (s, e) => contextMenu(e.clientX, e.clientY, [
      { header: s.url },
      { label: 'Open in browser (through Belchy)', action: () => invoke('launch_browser', { url: s.url }) },
      { label: 'Send to Repeater', action: () => sendRequestToRepeater(targetOf(s), requestText(s), `${s.product} ${svcHost(s)}`) },
      { label: 'Add to scope', action: () => addToScope(svcHost(s)) },
      { label: `Show only ${s.product}`, action: () => { prodFilter = new Set([s.product]); renderRun(); } },
      { label: 'Copy URL', action: () => copyText(s.url) },
    ]),
  });
  hostTable = new VTable({
    columns: [
      { key: 'name', label: 'Host name', width: 280, cls: 'mono' },
      { key: 'resolves', label: 'Resolves to', width: 220, cls: 'mono', get: (x) => (x.wildcard ? '(wildcard)' : x.resolves.join(', ') || '— does not resolve') },
      { key: 'in_targets', label: 'In the ranges', width: 100, html: (x) => (x.wildcard ? '' : x.in_targets ? '<span class="green">yes</span>' : x.resolves.length ? '<span class="sc-new-tag">outside</span>' : '') },
      { key: 'seen_on', label: 'Seen on', width: 320, cls: 'mono', get: (x) => x.seen_on.join(', ') },
    ],
    sort: { key: 'name', dir: 1 },
    storeKey: 'estate-hosts',
    empty: () => (cur?.hostnames.length ? es.noMatch() : live() ? es.busy('Host names from TLS certificates are listed here.') : es.done('No certificate names', 'No certificate named a host.', 'radar')),
    onContext: (x, e) => contextMenu(e.clientX, e.clientY, [
      { header: x.name },
      { label: 'Add to scope', action: () => addToScope(x.name) },
      { label: 'Discover it (new run)', action: () => showForm({ targets: x.name, ports: cur?.config.ports || 'common' }) },
      { label: 'Copy', action: () => copyText(x.name) },
    ]),
  });
  galleryEl = h('div', { class: 'sc-gallery', hidden: true });
  const listCard = h('div', { class: 'card sc-list' },
    h('div', { class: 'card-head' }, segEl, h('div', { class: 'spacer' }), countEl, q),
    chipsEl,
    h('div', { class: 'sc-views' }, svcTable.el, galleryEl, hostTable.el));
  detailShot = h('div', { class: 'sc-shotbox' });
  detailFacts = h('div', { class: 'sc-facts' });
  respPane = createMessagePane({ title: 'Response', empty: 'Select a service', storeKey: 'estate-resp', renderable: true, menu: (e) => viewerMenu(e, { pane: respPane, kind: 'response', target: () => (selService ? targetOf(selService) : null) }) });
  detailEl = h('div', { class: 'card sc-detail' }, h('div', { class: 'sc-detail-top' }, detailShot, detailFacts), respPane.el);
  resultEl = h('div', { class: 'sc-result', hidden: true }, h('div', { class: 'card sc-headcard' }, headEl), split([listCard, detailEl], { dir: 'h', key: 'estate-h', initial: 0.66 }));

  mainEl = h('div', { class: 'sc-main' }, buildForm(), resultEl);
  urlx.main.hidden = true;
  root.append(h('div', { class: 'sc-page' }, split([left, h('div', { class: 'sc-mainwrap' }, mainEl, urlx.main)], { dir: 'h', key: 'scanning-h', initial: 0.17 })));
  setTool(store('scanning-tool', 'estate'));
  showForm();
  loadRuns();
  // from the Jobs list
  on('scanning:open', ({ kind, id }) => { setTool(kind); if (kind === 'urlx') urlx.open(id); else openRun(id); });

  // live updates
  listen('estate:progress', (s) => {
    const i = runs.findIndex((r) => r.id === s.id);
    if (i >= 0) runs[i] = s; else runs.unshift(s);
    renderRuns();
    if (cur && cur.summary.id === s.id) {
      cur.summary = s;
      renderHead();
      if (s.state === 'done' || s.state === 'stopped') invoke('estate_run', { id: s.id }).then((d) => { if (d && cur && cur.summary.id === s.id) { cur = d; renderRun(); } });
    }
  });
  listen('estate:services', ({ run, services }) => {
    if (!cur || cur.summary.id !== run) return;
    cur.services.push(...services);
    renderRunSoon();
  });
  listen('estate:shot', ({ run, id, file }) => {
    if (!cur || cur.summary.id !== run) return;
    const s = cur.services.find((x) => x.id === id);
    if (s) s.screenshot = file;
    if (view === 'gallery') {
      const card = galleryEl.querySelector(`.sc-card[data-id="${id}"] .sc-thumb`);
      if (card) shotUrl(run, file).then((u) => { if (u) { card.classList.remove('none'); card.textContent = ''; card.style.backgroundImage = `url("${u}")`; } });
    }
    if (selService && selService.id === id) showService(s);
  });
  listen('project:changed', () => { shotCache.clear(); showForm(); loadRuns(); });
}

const renderRunSoon = debounce(() => renderRun(), 400);

/** Switches the left list and the main area between the Scanning tools. */
function setTool(id) {
  tool = TOOLS.some((t) => t.id === id) ? id : 'estate';
  save('scanning-tool', tool);
  document.querySelectorAll('#view-scanning .sc-tool').forEach((b) => b.classList.toggle('on', b.dataset.tool === tool));
  const ux = tool === 'urlx';
  runsCaption.textContent = ux ? 'Extractions' : 'Discoveries';
  runsEl.hidden = ux;
  mainEl.hidden = ux;
  urlx.runs.hidden = !ux;
  urlx.main.hidden = !ux;
  if (ux) urlx.show(); else if (svcTable) svcTable.schedule();
}

export function show() {
  loadRuns();
  if (tool === 'urlx') urlx?.show();
  if (svcTable) svcTable.schedule();
}
