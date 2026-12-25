// Known vulnerabilities by version: the software this project's traffic names, looked up in the
// offline CVE list. The AI names products from strings Belchy does not know and reviews the matches
// (likely / worth a check / unlikely); the list decides what exists. See cvescan.rs.
import { h, split, esc, toast, debounce, copyText, contextMenu, modal, confirmDialog, toggleSwitch, store, save } from '../util.js';
import * as es from '../emptystate.js';
import { iconEl } from '../icons.js';
import { invoke, listen } from '../api.js';
import { emit, on } from '../store.js';
import { VTable } from '../vtable.js';
import { saveText } from '../actions.js';
import { stopJob } from '../jobs.js';

const VERDICT = { likely: ['Likely', 'The AI expects this to apply to a normal installation'], check: ['Check', 'Depends on something the traffic does not show'], unlikely: ['Unlikely', 'The AI does not expect this to apply here'] };
const SEV = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low' };
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

let root, findBtn, stopBtn, aiSw, whereSel, searchIn, phaseEl, listBtn, tabs, compTable, unkTable, compWrap, unkWrap, cveTable, headEl, detailEl;
let chips = {};
let data = { time: 0, rows: [], unknown: [], running: null, note: '', scanned: 0 };
let info = null; // the CVE list
let tab = 'known';
let comp = null; // the selected component
let cves = []; // its matches
let cve = null;
let templates = {}; // CVE → Nuclei template
let progress = null;
let reviewing = null; // id of the component being reviewed
let loaded = false;
let seq = 0;
const f = Object.assign({ q: '', kev: false, poc: false, likely: false, ai: true, where: 'all' }, store('cves.filter', {}));
const keep = () => save('cves.filter', { ...f, q: '' });

const fmt = (n) => Number(n || 0).toLocaleString('en-US');
const date = (d) => { const [y, m, dd] = (d || '').split('-'); return y ? `${+dd} ${MONTHS[m - 1]} ${y}` : ''; };
const sevChip = (s, score) => (score ? `<span class="sev sev-${s || 'info'} kv-score" title="CVSS ${score.toFixed(1)}, ${SEV[s] || 'not rated'}">${score.toFixed(1)}</span>` : '<span class="faint">–</span>');
const isRunning = () => !!data.running;

// ---------------------------------------------------------------------------- filters

function rowShown(r) {
  const c = r.counts;
  if (f.kev && !c.kev) return false;
  if (f.poc && !c.poc) return false;
  if (f.likely && !c.likely) return false;
  const q = f.q.toLowerCase();
  return !q || `${r.name} ${r.version} ${r.host} ${r.keys.join(' ')} ${r.ids}`.toLowerCase().includes(q);
}

function cveShown(m) {
  if (f.kev && !m.kev) return false;
  if (f.poc && !m.poc) return false;
  if (f.likely && m.review?.verdict !== 'likely') return false;
  const q = f.q.toLowerCase();
  // the search picks components; inside one it only narrows when it names CVEs or their text
  return !q || !/^cve-/i.test(q) || m.id.toLowerCase().includes(q);
}

function render() {
  const rows = data.rows.filter(rowShown);
  const q = f.q.toLowerCase();
  const unk = data.unknown.filter((r) => !q || `${r.name} ${r.version} ${r.host}`.toLowerCase().includes(q));
  compTable.setData(rows);
  unkTable.setData(unk);
  tabs.querySelector('[data-t=known] .seg-badge').textContent = fmt(data.rows.length);
  tabs.querySelector('[data-t=unknown] .seg-badge').textContent = fmt(data.unknown.length);
  tabs.querySelectorAll('button').forEach((b) => b.classList.toggle('on', b.dataset.t === tab));
  compWrap.hidden = tab !== 'known';
  unkWrap.hidden = tab !== 'unknown';
  for (const k of ['kev', 'poc', 'likely']) chips[k].classList.toggle('on', f[k]);
  cveTable.setData(cves.filter(cveShown));
  renderBar();
}

function renderBar() {
  const run = isRunning();
  findBtn.hidden = run;
  stopBtn.hidden = !run;
  if (run) {
    const p = progress;
    phaseEl.textContent = p ? `${p.phase}${p.total ? `: ${fmt(p.done)} of ${fmt(p.total)}` : ''}` : 'Starting…';
  } else if (data.time) {
    const t = new Date(data.time);
    phaseEl.textContent = data.note || `${fmt(data.scanned)} responses read, ${t.toLocaleDateString() === new Date().toLocaleDateString() ? '' : `${t.toLocaleDateString()} `}${t.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}`;
  } else phaseEl.textContent = '';
  phaseEl.classList.toggle('warn', !run && !!data.note);
  phaseEl.title = phaseEl.textContent;
  if (info) {
    const old = info.age > 30;
    listBtn.querySelector('.kv-list-t').textContent = info.updating ? (info.label || 'Updating…') : `${fmt(info.cves)} CVEs, ${date(info.date)}`;
    listBtn.classList.toggle('old', old && !info.updating);
    listBtn.title = `The offline CVE list: ${fmt(info.cves)} vulnerabilities in ${fmt(info.products)} products, ${fmt(info.exploits)} with a public exploit, ${fmt(info.kev)} exploited in the wild.${old ? ` It is ${info.age} days old.` : ''}`;
  }
}

// ---------------------------------------------------------------------------- loading

async function load() {
  const n = ++seq;
  try {
    const [v, i] = await Promise.all([invoke('cve_view'), invoke('cve_list')]);
    if (n !== seq) return;
    data = v;
    info = { ...i, label: info?.label };
    if (!data.running) progress = null;
  } catch (e) {
    if (n === seq) toast(String(e?.message || e), 'error');
    return;
  }
  loaded = true;
  const now = comp && data.rows.find((r) => r.id === comp.id);
  render();
  if (now) { comp = now; loadCves(cve?.id); } else {
    comp = null;
    cves = [];
    const first = data.rows.find(rowShown);
    if (first && tab === 'known') compTable.select(first.id, true);
    else { renderHead(); cveTable.setData([]); showCve(null); }
  }
}

async function loadCves(keepId = null) {
  const c = comp;
  renderHead();
  let list = [];
  try { list = c.source === undefined || !c.keys.length ? [] : await invoke('cve_matches', { id: c.id }); } catch { /* removed meanwhile */ }
  if (comp !== c) return;
  cves = list;
  cveTable.setData(cves.filter(cveShown));
  renderHead();
  const pick = (keepId && cves.find((m) => m.id === keepId)) || cves.find(cveShown);
  if (pick) cveTable.select(pick.id, true); else showCve(null);
  const ids = cves.map((m) => m.id).filter((id) => !(id in templates));
  if (!ids.length) return;
  const t = await invoke('cve_templates', { ids }).catch(() => ({}));
  for (const id of ids) templates[id] = t[id] || null;
  if (comp !== c || !Object.keys(t).length) return;
  cveTable.setData(cves.filter(cveShown));
  if (cve && t[cve.id]) showCve(cve);
}

function selectComp(r) {
  if (!r || comp?.id === r.id) return;
  comp = r;
  cves = [];
  cve = null;
  loadCves();
}

// ---------------------------------------------------------------------------- the component

const FLAGS = [
  ['distro', 'Distribution build', 'The version string comes from a Linux distribution, which fixes bugs without a new version number. Matches may already be fixed.'],
  ['partial', 'Version incomplete', 'The server gives only part of the version, so matches for later releases are included.'],
  ['weak', 'Version not certain', 'The number was next to the product (an address or a version range), and may belong to something else.'],
];

function renderHead() {
  if (!comp) {
    headEl.replaceChildren();
    headEl.hidden = true;
    return;
  }
  headEl.hidden = false;
  const c = comp;
  const n = c.counts || {};
  const left = cves.filter((m) => !m.any && !m.review).length;
  const evid = c.evidence.map((e) => h('div', { class: 'kv-ev' },
    e.entry ? h('button', { class: 'kv-lnk kv-ev-id', title: 'Show this request in History', onclick: () => { emit('navigate', 'history'); emit('history:reveal', e.entry); } }, `#${e.entry}`) : null,
    h('span', { class: 'kv-ev-p' }, e.place), h('code', { class: 'kv-ev-t', title: e.text }, e.text)));
  headEl.replaceChildren(
    h('div', { class: 'kv-h1' },
      h('b', {}, `${c.name} ${c.version}`),
      h('span', { class: 'faint kv-host' }, c.host),
      FLAGS.filter(([k]) => c[k]).map(([, l, t]) => h('span', { class: 'tag orange', title: t }, l)),
      c.source === 'ai' ? h('span', { class: 'tag', title: 'The AI recognised this product; the name was checked against the CVE list' }, 'Named by AI') : null,
      c.source === 'hand' ? h('span', { class: 'tag' }, 'Added by hand') : null,
      h('div', { class: 'spacer' }),
      left && c.keys.length ? h('button', { class: 'btn ghost sm', disabled: reviewing === c.id, title: `Ask the AI about the next ${Math.min(36, left)} CVEs it has not judged yet`, onclick: reviewMore }, iconEl('spark'), reviewing === c.id ? 'Reviewing…' : `Review ${n.reviewed ? 'more' : 'with AI'}`) : null,
      h('button', { class: 'btn ghost sm', title: 'Correct the product or the version', onclick: () => editComp(c) }, iconEl('edit'), 'Edit'),
      c.keys.length ? h('button', { class: 'btn sm', disabled: !cves.length, title: 'Raise one issue for this component', onclick: () => makeIssue(c) }, iconEl('alert'), 'Create issue') : null),
    h('div', { class: 'kv-evs', hidden: !evid.length }, evid));
}

async function reviewMore() {
  const c = comp;
  reviewing = c.id;
  renderHead();
  try {
    const n = await invoke('cve_review', { id: c.id });
    toast(n ? `${n} CVE${n === 1 ? '' : 's'} reviewed` : 'Everything is reviewed', 'ok', 2200);
  } catch (e) { toast(String(e?.message || e), 'error', 6000); }
  reviewing = null;
  load();
}

/** Picks the CVEs that go into the issue: the likely ones, else those with an exploit, else the worst five. */
function makeIssue(c, only = null) {
  if (only) return raise(c, only);
  const known = cves.filter((m) => !m.any && m.review?.verdict !== 'unlikely');
  const likely = known.filter((m) => m.review?.verdict === 'likely');
  const first = likely.length ? likely : known.filter((m) => m.kev || m.poc);
  const on = new Set((first.length ? first : known.slice(0, 5)).map((m) => m.id));
  const boxes = known.concat(cves.filter((m) => !known.includes(m) && !m.any)).map((m) => {
    const b = h('input', { type: 'checkbox', checked: on.has(m.id) || undefined, onchange: () => { b.checked ? on.add(m.id) : on.delete(m.id); count(); } });
    return h('label', { class: 'kv-pick' }, b, h('span', { html: sevChip(m.severity, m.score) }), h('b', {}, m.id), h('span', { class: 'kv-marks', html: marks(m) }), h('span', { class: 'kv-pick-t faint' }, m.text));
  });
  if (!boxes.length) return toast('None of these CVEs give a version, so there is nothing to base an issue on', 'info', 4000);
  const sum = h('div', { class: 'faint' });
  const count = () => { sum.textContent = `${on.size} of ${boxes.length} chosen`; };
  count();
  modal({
    title: `Create issue: ${c.name} ${c.version}`,
    width: 760,
    body: h('div', { class: 'kv-picks' }, sum, h('div', { class: 'kv-picklist' }, boxes)),
    actions: [{ label: 'Cancel', action: (x) => x() }, { label: 'Create issue', cls: 'primary', action: (x) => { if (!on.size) return toast('Choose at least one CVE', 'info'); x(); raise(c, [...on]); } }],
  });
}

async function raise(c, ids) {
  try {
    const id = await invoke('cve_issue', { id: c.id, cves: ids });
    if (id == null) return toast('This issue is already in the list', 'info', 3000);
    toast('Issue created', 'ok', 5000, { label: 'Open', action: () => { emit('navigate', 'checks'); emit('checks:open-issue', id); } });
  } catch (e) { toast(String(e?.message || e), 'error'); }
}

// ---------------------------------------------------------------------------- one CVE

const ACCESS = [{ N: 'over the network', A: 'from the same network', L: 'local access', P: 'physical access' }, { N: 'no login needed', L: 'needs an account', H: 'needs an admin account', S: 'needs an account', M: 'needs several logins' }, { R: 'a victim has to act', P: 'a victim has to act', A: 'a victim has to act' }];
const accessText = (a) => ACCESS.map((m, i) => m[a?.[i]]).filter(Boolean).join(', ');

function marks(m, long = false) {
  return (m.kev ? `<span class="kv-m kev" title="Exploited in the wild: on CISA’s list of exploited vulnerabilities">${long ? 'Exploited in the wild' : 'In the wild'}</span>` : '')
    + (m.poc ? `<span class="kv-m poc" title="A proof of concept or exploit is public">${long ? 'Public exploit' : 'Exploit'}</span>` : '')
    + (templates[m.id] ? '<span class="kv-m tpl" title="You have a Nuclei template for it">Nuclei</span>' : '');
}

const verdictHtml = (m) => (m.review ? `<span class="kv-v ${m.review.verdict}" title="${esc(m.review.why || VERDICT[m.review.verdict][1])}">${VERDICT[m.review.verdict][0]}</span>` : m.any ? '<span class="faint" title="The list gives no versions for this one">No version</span>' : '<span class="faint">–</span>');

const nvd = (id) => `https://nvd.nist.gov/vuln/detail/${id}`;
const openLink = (url) => invoke('open_link', { url }).catch((e) => toast(String(e?.message || e), 'error'));

function showCve(m) {
  cve = m;
  if (!m) {
    const empty = !comp ? es.idle('Select a component', 'Its known vulnerabilities are listed here.')
      : !comp.keys.length ? es.done('Not in the CVE list', 'No vulnerability is filed under this name. If the name is wrong, use Edit to pick the product.')
        : cves.length ? es.noMatch() : es.done('No known vulnerabilities', `Nothing in the list matches ${comp.name} ${comp.version}.`);
    detailEl.replaceChildren(es.note(empty));
    return;
  }
  const r = m.review;
  const kv = (k, v) => (v ? [h('dt', {}, k), h('dd', {}, v)] : null);
  detailEl.replaceChildren(...[
    h('div', { class: 'kv-d-head' },
      h('b', { class: 'kv-d-id' }, m.id),
      h('span', { html: sevChip(m.severity, m.score) }),
      h('span', { class: 'kv-marks', html: marks(m, true) }),
      h('div', { class: 'spacer' }),
      templates[m.id] ? h('button', { class: 'btn ghost sm', title: 'Opens the template on the Nuclei page with this host as target. Nothing is sent until you start it.', onclick: () => toNuclei(m) }, iconEl('nuclei'), 'Nuclei template') : null,
      h('button', { class: 'btn ghost sm', title: nvd(m.id), onclick: () => openLink(nvd(m.id)) }, iconEl('external'), 'NVD'),
      h('button', { class: 'btn ghost sm', onclick: () => makeIssue(comp, [m.id]) }, iconEl('alert'), 'Issue for this one')),
    h('p', { class: 'kv-d-text' }, m.text || 'No description.'),
    r ? h('div', { class: `kv-review ${r.verdict}` },
      h('div', {}, h('b', {}, VERDICT[r.verdict][0]), r.why ? `: ${r.why}` : ''),
      r.check ? h('div', { class: 'kv-check' }, h('b', {}, 'To confirm: '), r.check) : null) : null,
    h('dl', { class: 'kv-kv' },
      kv('Affected', m.any ? 'No versions given in the list, so this match says little' : m.range),
      kv('Fixed in', m.fixed),
      kv('Only with', m.with),
      kv('Reachable', accessText(m.access)),
      kv('Exploited since', m.kev ? `${date(m.kev)}${m.ransomware ? ', also by ransomware groups' : ''}` : ''),
      kv('Weakness', m.cwe),
      kv('Published', date(m.published)),
      kv('Listed as', m.product)),
    m.exploits.length ? h('div', { class: 'kv-links' }, h('div', { class: 'kv-sub' }, 'Public exploit'), m.exploits.map((u) => h('div', { class: 'kv-link' },
      h('button', { class: 'kv-lnk mono', title: 'Open in your browser', onclick: () => openLink(u) }, u),
      h('button', { class: 'btn ghost icon sm', title: 'Copy the link', onclick: () => copyText(u) }, iconEl('copy'))))) : null,
  ].filter(Boolean));
}

function toNuclei(m) {
  const e = comp.evidence.find((x) => x.entry);
  const go = (origin) => { emit('navigate', 'nuclei'); emit('send:nuclei', { targets: [origin], template: templates[m.id] }); };
  if (!e) return go(`https://${comp.host}`);
  invoke('history_get', { id: e.entry }).then((x) => {
    const t = x?.target;
    go(t ? `${t.tls ? 'https' : 'http'}://${t.host}${t.port === (t.tls ? 443 : 80) ? '' : `:${t.port}`}` : `https://${comp.host}`);
  }).catch(() => go(`https://${comp.host}`));
}

// ---------------------------------------------------------------------------- adding and correcting

function editComp(c = null) {
  const fix = !!c;
  let key = c?.keys?.[0] || '';
  const nameIn = h('input', { class: 'input', placeholder: 'For example: jquery, contact form 7, tomcat', spellcheck: 'false', value: c?.name || '' });
  const verIn = h('input', { class: 'input', placeholder: '2.4.49', spellcheck: 'false', value: c?.version || '' });
  const hostIn = h('input', { class: 'input', placeholder: 'shop.example', spellcheck: 'false', value: c?.host || '' });
  const listEl = h('div', { class: 'kv-cands' });
  const draw = (list) => {
    listEl.replaceChildren(...(list.length ? list.map((x) => h('button', { type: 'button', class: `kv-cand${x.key === key ? ' on' : ''}`, onclick: () => { key = x.key; draw(list); } },
      h('b', {}, x.name), h('span', { class: 'faint' }, `${x.vendor}${x.sw ? `, for ${x.sw}` : ''}`), h('span', { class: 'kv-cand-n' }, `${fmt(x.count)} CVE${x.count === 1 ? '' : 's'}`))) : [h('div', { class: 'faint kv-cand-none' }, nameIn.value.trim() ? 'No product with a name like this in the list.' : 'Type a product name to search the list.')]));
  };
  let n = 0;
  const find = async (first = false) => {
    const q = nameIn.value.trim();
    const mine = ++n;
    const list = q.length < 2 ? [] : await invoke('cve_search', { name: q }).catch(() => []);
    if (mine !== n) return;
    if (!list.some((x) => x.key === key)) key = first && c?.keys?.length ? key : list[0]?.key || '';
    draw(list);
  };
  nameIn.addEventListener('input', debounce(() => find(), 180));
  modal({
    title: !fix ? 'Add a component' : data.rows.some((r) => r.id === c.id) ? 'Correct this component' : 'Name this product',
    width: 600,
    body: h('div', { class: 'kv-edit' },
      h('label', { class: 'field' }, h('span', {}, 'Product'), nameIn), listEl,
      h('div', { class: 'kv-edit-2' }, h('label', { class: 'field' }, h('span', {}, 'Version'), verIn), h('label', { class: 'field' }, h('span', {}, 'Host'), hostIn))),
    actions: [{ label: 'Cancel', action: (x) => x() }, {
      label: fix ? 'Save' : 'Add', cls: 'primary', action: async (x) => {
        if (!key) return toast('Pick the product from the list', 'info');
        const id = c?.id || null;
        try {
          const now = await invoke('cve_put', { id: id && data.rows.some((r) => r.id === id) ? id : null, host: hostIn.value.trim(), name: nameIn.value.trim(), version: verIn.value.trim(), key });
          if (id && now !== id && !data.rows.some((r) => r.id === id)) await invoke('cve_remove', { ids: [id] });
          x();
          comp = { id: now };
          setTab('known');
          load();
        } catch (e) { toast(String(e?.message || e), 'error'); }
      },
    }],
  });
  setTimeout(() => (c?.keys?.length ? verIn : nameIn).focus(), 40);
  find(true);
}

async function removeComps(ids) {
  await invoke('cve_remove', { ids }).catch((e) => toast(String(e?.message || e), 'error'));
  load();
}

// ---------------------------------------------------------------------------- a run

async function find() {
  if (isRunning()) return;
  const where = whereSel.value;
  try {
    data.running = await invoke('cve_start', { options: { ai: f.ai, scope_only: where === 'scope', host: where.startsWith('host:') ? where.slice(5) : '' } });
    progress = null;
    render();
    if (!data.rows.length) showCve(null);
  } catch (e) { toast(String(e?.message || e), 'error', 7000, /No AI model/.test(String(e?.message || e)) ? { label: 'Open Assistant', action: () => emit('navigate', 'assistant') } : null); }
}

async function fillWhere() {
  const hosts = [...new Set(data.rows.concat(data.unknown).map((r) => r.host).filter(Boolean))].sort();
  whereSel.replaceChildren(h('option', { value: 'all' }, 'All hosts'), h('option', { value: 'scope' }, 'In scope only'),
    ...hosts.slice(0, 200).map((x) => h('option', { value: `host:${x}` }, x)));
  whereSel.value = f.where;
  if (!whereSel.value) whereSel.value = 'all';
}

function listMenu(e) {
  const b = e.currentTarget.getBoundingClientRect();
  const full = info?.next !== 'recent';
  contextMenu(b.right, b.bottom + 4, [
    { header: info ? `${info.kind === 'full' ? 'Full list' : 'Built-in list: web software only'}, ${date(info.date)}` : 'CVE list' },
    info?.updating ? { label: 'Stop the update', action: () => stopJob(`cvelist:${info.updating}`) }
      : { label: full ? 'Download the full list (about 250 MB)' : 'Download recent changes (about 5 MB)', action: updateList },
    { sep: true },
    { label: 'Import a list from a file…', action: importList },
    { label: 'Save the list to a file…', action: () => invoke('cve_list_export', { path: null }).then((ok) => ok && toast('Saved. Import this file on a computer without internet access.', 'ok', 5000)).catch((x) => toast(String(x?.message || x), 'error')) },
  ]);
}

async function updateList() {
  if (info?.next !== 'recent' && !(await confirmDialog('Download the full CVE list?', 'Belchy downloads all published vulnerabilities (about 250 MB) from nvd.nist.gov and the list of exploited ones from cisa.gov, and keeps about 26 MB. It takes a few minutes and runs in the background. Nothing about your project is sent.', { ok: 'Download' }))) return;
  try {
    info.updating = await invoke('cve_list_update');
    info.label = 'Starting…';
    renderBar();
  } catch (e) { toast(String(e?.message || e), 'error'); }
}

async function importList() {
  try {
    if (!(await invoke('cve_list_import', { path: null }))) return;
    toast('CVE list imported', 'ok', 2500);
    load();
  } catch (e) { toast(String(e?.message || e), 'error', 6000); }
}

function exportCsv() {
  const q = (s) => `"${String(s ?? '').replace(/"/g, '""').replace(/^([=+\-@])/, "'$1")}"`;
  const lines = [['Host', 'Product', 'Version', 'CVEs', 'Exploited in the wild', 'Public exploit', 'Likely', 'Highest score', 'CVE ids', 'Seen in'].map(q).join(',')];
  for (const r of data.rows.filter(rowShown)) lines.push([r.host, r.name, r.version, r.counts.total, r.counts.kev, r.counts.poc, r.counts.likely, r.counts.score ? r.counts.score.toFixed(1) : '', r.ids, r.evidence[0] ? `${r.evidence[0].place}: ${r.evidence[0].text}` : ''].map(q).join(','));
  saveText('known-vulnerabilities.csv', lines.join('\r\n'));
}

// ---------------------------------------------------------------------------- page

function setTab(t) {
  tab = t;
  render();
  if (t === 'unknown') { comp = null; cves = []; renderHead(); cveTable.setData([]); showCve(null); if (unkTable.selectedId) selectUnknown(data.unknown.find((r) => r.id === unkTable.selectedId)); }
  else if (compTable.selectedId) { const r = data.rows.find((x) => x.id === compTable.selectedId); if (r) { comp = null; selectComp(r); } }
}

function selectUnknown(r) {
  if (!r) return;
  comp = r;
  cves = [];
  cveTable.setData([]);
  renderHead();
  showCve(null);
  detailEl.replaceChildren(es.note({ state: 'none', title: 'Not recognised', hint: 'This text has a version in it, but no product Belchy or the AI knows. If you know what it is, name it to see its vulnerabilities.', actions: h('button', { class: 'btn sm', onclick: () => editComp({ ...r, name: r.name }) }, iconEl('edit'), 'Name this product') }));
}

export function init(el) {
  root = el;
  findBtn = h('button', { class: 'btn primary', onclick: find, title: 'Reads the versions in HTTP History and looks them up. Sends nothing to the target.' }, iconEl('search'), 'Find vulnerabilities');
  stopBtn = h('button', { class: 'btn', hidden: true, onclick: () => stopJob(`cve:${data.running}`) }, iconEl('stop'), 'Stop');
  aiSw = toggleSwitch('Use AI', f.ai, (v) => { f.ai = v; keep(); });
  aiSw.title = 'On: the AI names products Belchy does not know and judges which matches apply. It gets product names, versions and CVE texts, never host names or messages. Off: only the offline list is used.';
  whereSel = h('select', { class: 'select sm', title: 'Which traffic to read', onchange: () => { f.where = whereSel.value; keep(); } });
  searchIn = h('input', { class: 'input sm kv-search', placeholder: 'Filter by product, host or CVE', spellcheck: 'false', oninput: debounce(() => { f.q = searchIn.value.trim(); render(); }, 130) });
  const chip = (k, label, title) => (chips[k] = h('button', { class: 'chip-toggle sm', title, onclick: () => { f[k] = !f[k]; keep(); render(); } }, label));
  phaseEl = h('span', { class: 'kv-phase' });
  listBtn = h('button', { class: 'btn ghost sm kv-list', onclick: listMenu }, iconEl('database'), h('span', { class: 'kv-list-t' }, 'CVE list'));
  const bar = h('div', { class: 'toolbar kv-bar' }, findBtn, stopBtn, aiSw, whereSel, h('div', { class: 'sep' }), searchIn,
    chip('kev', 'In the wild', 'Only what CISA lists as exploited'),
    chip('poc', 'Public exploit', 'Only what has a public exploit or proof of concept'),
    chip('likely', 'Likely', 'Only what the AI expects to apply'),
    h('div', { class: 'spacer' }), listBtn,
    h('button', { class: 'btn ghost sm icon', title: 'More', 'aria-label': 'More', onclick: (e) => { const b = e.currentTarget.getBoundingClientRect(); contextMenu(b.right, b.bottom + 4, [{ label: 'Add a component by hand…', action: () => editComp() }, { label: 'Export the list as CSV…', action: exportCsv }]); } }, iconEl('more')));

  compTable = new VTable({
    storeKey: 'cves-comp',
    empty: () => (isRunning() ? es.busy('Components appear here when the traffic is read.', 'Reading History…')
      : data.rows.length ? es.noMatch()
        : data.time ? es.done('No versions found', 'None of the responses names a product with its version. You can add one by hand from the menu on the right.')
          : es.idle('Not started yet', 'Finds product names and versions in headers, error pages, scripts and file names in your HTTP History, and lists the published vulnerabilities for them. Nothing is sent to the target.', 'bug')),
    onSelect: selectComp,
    onContext: (r, e) => contextMenu(e.clientX, e.clientY, [
      { header: `${r.name} ${r.version}` },
      { label: 'Create issue…', action: () => { if (comp?.id === r.id) makeIssue(r); else { comp = r; loadCves().then(() => makeIssue(r)); } } },
      { label: 'Edit…', action: () => editComp(r) },
      { label: 'Copy CVE ids', disabled: !r.ids, action: () => copyText(r.ids.split(' ').join('\n')) },
      r.evidence[0]?.entry ? { label: 'Show in History', action: () => { emit('navigate', 'history'); emit('history:reveal', r.evidence[0].entry); } } : null,
      { sep: true },
      { label: 'Remove', danger: true, action: () => removeComps([r.id]) },
    ].filter(Boolean)),
    rowClass: (r) => (r.counts.kev && r.counts.kev > 0 ? 'kv-row-kev' : r.counts.total ? '' : 'kv-row-none'),
    columns: [
      { key: 'name', label: 'Product', width: 160, html: (r) => esc(r.name) + (r.source === 'ai' ? ' <span class="kv-ai" title="Named by the AI">AI</span>' : ''), title: (r) => r.keys.join(', ') || 'Not in the CVE list' },
      { key: 'version', label: 'Version', width: 82, cls: 'mono', html: (r) => `${esc(r.version)}${r.partial || r.weak || r.distro ? '<span class="kv-unsure" title="' + esc(FLAGS.filter(([k]) => r[k]).map(([, l]) => l).join(', ')) + '"> ?</span>' : ''}` },
      { key: 'score', label: 'Score', width: 60, html: (r) => sevChip(r.counts.severity, r.counts.score), sortGet: (r) => r.counts.score },
      { key: 'cves', label: 'CVEs', width: 58, align: 'right', get: (r) => (r.counts.total ? fmt(r.counts.total) : '–'), sortGet: (r) => r.counts.total },
      { key: 'poc', label: 'Exploits', width: 86, align: 'right', html: (r) => (r.counts.poc || r.counts.kev ? `<span title="${r.counts.poc} with a public exploit, ${r.counts.kev} exploited in the wild">${r.counts.kev ? '<span class="kv-dot"></span>' : ''}${r.counts.poc}</span>` : '<span class="faint">–</span>'), sortGet: (r) => r.counts.kev * 1000 + r.counts.poc },
      { key: 'likely', label: 'Likely', width: 62, align: 'right', html: (r) => (r.counts.reviewed ? `<span title="${r.counts.likely} likely, ${r.counts.check} to check, ${r.counts.unlikely} unlikely">${r.counts.likely || '0'}</span>` : '<span class="faint" title="Not reviewed">–</span>'), sortGet: (r) => (r.counts.reviewed ? r.counts.likely : -1) },
      { key: 'host', label: 'Host', width: 140, fill: true },
    ],
  });
  unkTable = new VTable({
    storeKey: 'cves-unk',
    empty: () => (data.unknown.length ? es.noMatch() : data.time ? es.done('Nothing left over', 'Every text with a version in it was recognised.') : es.idle()),
    onSelect: (r) => { if (r) selectUnknown(r); },
    onActivate: (r) => editComp(r),
    onContext: (r, e) => contextMenu(e.clientX, e.clientY, [{ header: `${r.name} ${r.version}` }, { label: 'Name this product…', action: () => editComp(r) }, { label: 'Remove', danger: true, action: () => removeComps([r.id]) }]),
    columns: [
      { key: 'name', label: 'Text', width: 180 },
      { key: 'version', label: 'Version', width: 90, cls: 'mono' },
      { key: 'place', label: 'Seen in', width: 120, get: (r) => r.evidence[0]?.place || '' },
      { key: 'host', label: 'Host', width: 150, fill: true },
    ],
  });
  cveTable = new VTable({
    storeKey: 'cves-list',
    empty: () => (cves.length ? es.noMatch() : comp ? es.done('No known vulnerabilities') : data.rows.length || data.time ? es.done('No product selected') : es.idle()),
    onSelect: (m) => { if (m) showCve(m); },
    onActivate: (m) => openLink(nvd(m.id)),
    onContext: (m, e) => contextMenu(e.clientX, e.clientY, [
      { header: m.id },
      { label: 'Create issue for this one', action: () => makeIssue(comp, [m.id]) },
      templates[m.id] ? { label: 'Open the Nuclei template', action: () => toNuclei(m) } : null,
      { label: 'Open on nvd.nist.gov', action: () => openLink(nvd(m.id)) },
      { label: 'Copy CVE id', action: () => copyText(m.id) },
    ].filter(Boolean)),
    rowClass: (m) => (m.review?.verdict === 'unlikely' || m.any ? 'kv-row-none' : ''),
    columns: [
      { key: 'id', label: 'CVE', width: 128, cls: 'mono', sortGet: (m) => m.published },
      { key: 'score', label: 'Score', width: 60, html: (m) => sevChip(m.severity, m.score), sortGet: (m) => m.score },
      { key: 'verdict', label: 'Applies', width: 84, html: verdictHtml, sortGet: (m) => ({ likely: 3, check: 2, unlikely: 0 }[m.review?.verdict] ?? 1) },
      { key: 'marks', label: 'Exploit', width: 178, rigid: true, html: (m) => marks(m), sortGet: (m) => (m.kev ? 2 : 0) + (m.poc ? 1 : 0) },
      { key: 'text', label: 'Description', width: 260, fill: true },
    ],
  });

  tabs = h('div', { class: 'seg kv-tabs' },
    h('button', { 'data-t': 'known', onclick: () => setTab('known') }, 'Components', h('span', { class: 'seg-badge' }, '0')),
    h('button', { 'data-t': 'unknown', title: 'Texts with a version in them that nobody recognised', onclick: () => setTab('unknown') }, 'Not recognised', h('span', { class: 'seg-badge' }, '0')));
  compWrap = h('div', { class: 'kv-tablewrap' }, compTable.el);
  unkWrap = h('div', { class: 'kv-tablewrap', hidden: true }, unkTable.el);
  const left = h('div', { class: 'card kv-left' }, h('div', { class: 'card-head' }, tabs, phaseEl), compWrap, unkWrap);
  headEl = h('div', { class: 'kv-head', hidden: true });
  detailEl = h('div', { class: 'kv-detail' });
  const right = h('div', { class: 'card kv-right' }, headEl, split([h('div', { class: 'kv-tablewrap' }, cveTable.el), detailEl], { dir: 'v', key: 'cves-v', initial: 0.48, min: 90 }));
  root.append(h('div', { class: 'kv-page' }, bar, split([left, right], { dir: 'h', key: 'cves-h', initial: 0.47, min: 300 })));
  fillWhere();
  render();
  showCve(null);

  listen('cve:progress', (p) => {
    data.running = p.id;
    progress = p;
    if (root.closest('.view.active')) renderBar();
  });
  listen('cve:done', async (r) => {
    data.running = null;
    progress = null;
    await load();
    fillWhere();
    if (r.error) toast(r.error, 'error', 7000);
  });
  listen('cve:list', (r) => {
    if (!info) return;
    if (!r.done) {
      info.label = r.label;
      info.updating = info.updating || true;
      return renderBar();
    }
    info.label = '';
    info.updating = null;
    if (r.error) toast(`The CVE list was not updated: ${r.error}`, 'error', 8000);
    else if (!r.stopped) toast('The CVE list is up to date', 'ok', 3000);
    load();
  });
  listen('project:changed', () => { loaded = false; comp = null; cves = []; templates = {}; if (root.closest('.view.active')) show(); });
  on('cves:find', () => find());
}

export async function show() {
  if (loaded) return;
  await load();
  fillWhere();
}

export function paletteActions() {
  return [
    { label: 'Find known vulnerabilities in HTTP History', keywords: 'cve version outdated', action: () => { emit('navigate', 'cves'); find(); } },
    { label: 'Look up a product and version…', keywords: 'cve add component', action: () => { emit('navigate', 'cves'); editComp(); } },
  ];
}
