// Coverage map: every endpoint from your traffic (and endpoints JS recon found but nobody visited),
// with a status — untested, tested, finding, not applicable — worked out from what the tools did
// and overridable by hand. Per-host coverage bars show progress at a glance; export feeds the report.
import { h, toast, split, debounce, esc, toggleSwitch, contextMenu, copyText, confirmDialog } from '../util.js';
import * as es from '../emptystate.js';
import { iconEl, icon } from '../icons.js';
import { VTable } from '../vtable.js';
import { invoke } from '../api.js';
import { emit } from '../store.js';
import { sendToRepeater, runActiveChecksOnEntry, runAuthMatrix, saveText } from '../actions.js';

const ST = {
  untested: ['Untested', 'cv-untested'],
  tested: ['Tested', 'cv-tested'],
  finding: ['Finding', 'cv-finding'],
  na: ['N/A', 'cv-na'],
};
const SOURCE = { traffic: 'browsed', 'js-recon': 'found in JavaScript' };

let map = null;
let inScope = true;
let filter = new Set();
let hostFilter = null;
let query = '';
let selected = null;
let table, summaryEl, hostsEl, detailEl, countsEl, scopeSw;

async function load() {
  try {
    map = await invoke('coverage_map', { inScopeOnly: inScope });
  } catch (e) {
    toast(String(e), 'error');
    return;
  }
  renderSummary();
  renderRows();
  if (selected) {
    selected = map.rows.find((r) => r.key === selected.key) || null;
    renderDetail();
  }
}

function bar(s) {
  const t = Math.max(1, s.total);
  const seg = (n, cls, title) => (n ? h('span', { class: 'cv-seg ' + cls, style: { width: `${(n / t) * 100}%` }, title: `${n} ${title}` }) : null);
  return h('div', { class: 'cv-bar' }, seg(s.tested, 'cv-tested', 'tested'), seg(s.finding, 'cv-finding', 'with findings'), seg(s.na, 'cv-na', 'not applicable'), seg(s.untested, 'cv-untested', 'untested'));
}

function renderSummary() {
  const o = map.overall;
  summaryEl.replaceChildren(
    h('div', { class: 'cv-big' }, h('span', { class: 'cv-pct' }, `${o.percent}%`), h('span', { class: 'cv-big-l' }, 'covered')),
    h('div', { class: 'cv-big-side' },
      bar(o),
      h('div', { class: 'cv-legend' },
        ...['tested', 'finding', 'na', 'untested'].map((k) => h('span', { class: 'cv-leg' }, h('i', { class: 'cv-dot ' + ST[k][1] }), `${ST[k][0]} ${o[k]}`)),
        h('span', { class: 'faint' }, `· ${o.total} endpoint${o.total === 1 ? '' : 's'} · coverage = (tested + finding) / (all − N/A)`))));
  hostsEl.replaceChildren();
  if (!map.hosts.length) {
    hostsEl.append(h('div', { class: 'cv-empty' }, inScope ? 'No in-scope traffic yet. Add the target to the scope and browse it through Belchy.' : 'No traffic yet.'));
    return;
  }
  for (const s of map.hosts) {
    const row = h('button', { class: 'cv-host' + (hostFilter === s.origin ? ' on' : ''), title: 'Show only this host' },
      h('span', { class: 'cv-host-name mono' }, s.origin),
      bar(s),
      h('span', { class: 'cv-host-pct' }, `${s.percent}%`),
      h('span', { class: 'cv-host-n faint' }, `${s.tested + s.finding}/${s.total - s.na}`));
    row.addEventListener('click', () => { hostFilter = hostFilter === s.origin ? null : s.origin; renderSummary(); renderRows(); });
    hostsEl.append(row);
  }
}

function visible() {
  if (!map) return [];
  return map.rows.filter((r) => (!filter.size || filter.has(r.status)) && (!hostFilter || r.origin === hostFilter) && (!query || `${r.method} ${r.origin}${r.path} ${r.note}`.toLowerCase().includes(query)));
}

function renderRows() {
  const rows = visible().map((r) => ({ ...r, id: r.key }));
  table.setData(rows);
  const c = { untested: 0, tested: 0, finding: 0, na: 0 };
  for (const r of map?.rows || []) if (!hostFilter || r.origin === hostFilter) c[r.status]++;
  countsEl.forEach((b) => (b.querySelector('.n').textContent = c[b.dataset.s] || 0));
}

async function setStatus(keys, status) {
  try {
    await invoke('coverage_set', { keys, status, note: null });
    await load();
  } catch (e) { toast(String(e), 'error'); }
}

function renderDetail() {
  detailEl.textContent = '';
  const r = selected;
  if (!r) { detailEl.append(es.note(map?.rows.length ? 'Select an endpoint' : es.idle('Nothing to show yet'))); return; }
  const seg = h('div', { class: 'seg cv-stseg' },
    h('button', { class: r.manual ? '' : 'on', title: `Let Belchy decide (now: ${ST[r.auto][0]})`, onclick: () => setStatus([r.key], '') }, `Auto · ${ST[r.auto][0]}`),
    ...['untested', 'tested', 'finding', 'na'].map((k) => h('button', { class: r.manual === k ? 'on' : '', onclick: () => setStatus([r.key], k) }, ST[k][0])));
  const note = h('textarea', { class: 'textarea cv-note', spellcheck: 'true', placeholder: 'What you tested, why it doesn’t apply, ticket numbers… (goes into the report)' });
  note.value = r.note || '';
  note.addEventListener('change', async () => { await invoke('coverage_set', { keys: [r.key], status: null, note: note.value }); load(); });
  const last = r.history_ids[r.history_ids.length - 1];
  detailEl.append(
    h('div', { class: 'cv-d-head' }, h('span', { class: 'cv-chip ' + ST[r.status][1] }, ST[r.status][0]), h('span', { class: 'as-m' }, r.method), h('span', { class: 'mono cv-d-path' }, r.path)),
    h('div', { class: 'faint mono cv-d-origin' }, r.origin),
    h('div', { class: 'cv-sec-h' }, 'Status'), seg,
    h('div', { class: 'cv-hint' }, r.manual ? 'Set by hand.' : r.auto === 'finding' ? 'Automatic: an issue was found on this endpoint.' : r.auto === 'tested' ? 'Automatic: testing tools sent requests to it.' : r.source === 'js-recon' ? 'Automatic: found in JavaScript, never requested.' : 'Automatic: browsed only — no testing tool has touched it yet.'),
    h('div', { class: 'cv-sec-h' }, 'How it was tested'),
    h('div', { class: 'cv-tools' }, r.tools.length ? r.tools.map((t) => h('span', { class: 'tag' }, t)) : h('span', { class: 'faint' }, 'No testing tool yet'), r.tool_requests ? h('span', { class: 'faint' }, ` ${r.tool_requests} request${r.tool_requests === 1 ? '' : 's'}`) : null),
    h('div', { class: 'cv-sec-h' }, `Parameters (${r.params.length})`),
    h('div', { class: 'cv-params' }, r.params.length ? r.params.map((p) => h('span', { class: 'cv-param mono', title: p.location }, p.name, h('span', { class: 'faint' }, ` ${p.location}`))) : h('span', { class: 'faint' }, 'None seen')),
    h('div', { class: 'cv-sec-h' }, `Findings (${r.findings.length})`),
    h('div', { class: 'cv-findings' }, r.findings.length ? r.findings.map((f) => h('button', { class: 'cv-finding-row', onclick: () => emit('navigate', 'checks') }, h('span', { class: 'cv-sev cv-sev-' + f.severity }, f.severity), f.name)) : h('span', { class: 'faint' }, 'None')),
    h('div', { class: 'cv-sec-h' }, 'Note'), note,
    h('div', { class: 'row cv-acts' },
      h('button', { class: 'btn sm', disabled: !last, onclick: () => sendToRepeater(last) }, iconEl('repeater'), 'Repeater'),
      h('button', { class: 'btn sm', disabled: !last, onclick: () => runActiveChecksOnEntry(last).then(() => setTimeout(load, 1500)) }, iconEl('shieldcheck'), 'Active checks'),
      h('button', { class: 'btn sm', disabled: !last, onclick: () => runAuthMatrix([last]) }, iconEl('matrix'), 'Auth matrix'),
      h('button', { class: 'btn ghost sm', onclick: () => { copyText(r.origin + r.path); toast('Copied', 'ok', 900); } }, iconEl('copy'), 'Copy URL')),
    h('div', { class: 'faint cv-src' }, `${SOURCE[r.source] || r.source}${r.seen ? ` · ${r.seen} request${r.seen === 1 ? '' : 's'} in history` : ''}`),
  );
}

function rowMenu(r, ev) {
  const keys = [r.key];
  contextMenu(ev.clientX, ev.clientY, [
    { header: `${r.method} ${r.path}` },
    ...['tested', 'finding', 'na', 'untested'].map((k) => ({ label: `Mark as ${ST[k][0]}`, action: () => setStatus(keys, k) })),
    { label: 'Back to automatic', action: () => setStatus(keys, '') },
    { sep: true },
    { label: 'Send to Repeater', disabled: !r.history_ids.length, action: () => sendToRepeater(r.history_ids[r.history_ids.length - 1]) },
    { label: 'Copy URL', action: () => copyText(r.origin + r.path) },
  ]);
}

async function bulk(ev) {
  const rows = visible();
  const b = ev.currentTarget.getBoundingClientRect();
  contextMenu(b.left, b.bottom + 4, [
    { header: `${rows.length} endpoint${rows.length === 1 ? '' : 's'} shown` },
    ...['tested', 'na', 'untested'].map((k) => ({
      label: `Mark all shown as ${ST[k][0]}`,
      action: async () => { if (await confirmDialog(`Mark ${rows.length} endpoints as ${ST[k][0]}?`, 'They stay that way until you change them (or set them back to automatic).', { ok: 'Mark' })) setStatus(rows.map((r) => r.key), k); },
    })),
    { label: 'Set all shown back to automatic', action: () => setStatus(rows.map((r) => r.key), '') },
  ]);
}

async function exportAs(format) {
  try {
    const text = await invoke('coverage_export', { format, inScopeOnly: inScope, title: 'Test coverage' });
    saveText(format === 'csv' ? 'belchy-coverage.csv' : 'belchy-coverage.md', text);
  } catch (e) { toast(String(e), 'error'); }
}

export function init(root) {
  summaryEl = h('div', { class: 'cv-summary' });
  hostsEl = h('div', { class: 'cv-hosts' });
  scopeSw = toggleSwitch('In-scope only', inScope, (v) => { inScope = v; hostFilter = null; load(); });
  const top = h('div', { class: 'card cv-top' },
    h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Coverage'), h('div', { class: 'spacer' }), scopeSw,
      h('button', { class: 'btn ghost sm', onclick: load, title: 'Recalculate' }, iconEl('refresh')),
      h('button', { class: 'btn ghost sm', onclick: () => exportAs('markdown'), title: 'Coverage tables for the report (Markdown)' }, iconEl('download'), 'Markdown'),
      h('button', { class: 'btn ghost sm', onclick: () => exportAs('csv') }, iconEl('download'), 'CSV')),
    h('div', { class: 'card-body cv-top-body' }, summaryEl, hostsEl));

  countsEl = ['untested', 'tested', 'finding', 'na'].map((s) => {
    const b = h('button', { class: `chip-toggle sm`, 'data-s': s }, h('i', { class: 'cv-dot ' + ST[s][1] }), ST[s][0], ' ', h('span', { class: 'n' }, '0'));
    b.addEventListener('click', () => { filter.has(s) ? filter.delete(s) : filter.add(s); b.classList.toggle('on', filter.has(s)); renderRows(); });
    return b;
  });
  const searchIn = h('input', { class: 'input sm', placeholder: 'Filter endpoints or notes', spellcheck: 'false', style: { width: '240px' } });
  searchIn.addEventListener('input', debounce(() => { query = searchIn.value.trim().toLowerCase(); renderRows(); }, 120));
  table = new VTable({
    columns: [
      { key: 'status', label: 'Status', width: 96, html: (r) => `<span class="cv-chip ${ST[r.status][1]}${r.manual ? ' manual' : ''}" title="${r.manual ? 'set by hand' : 'automatic'}">${ST[r.status][0]}</span>`, sortGet: (r) => ['untested', 'finding', 'tested', 'na'].indexOf(r.status) },
      { key: 'method', label: 'Method', width: 70, html: (r) => `<span class="as-m">${esc(r.method)}</span>` },
      { key: 'path', label: 'Endpoint', width: 330, html: (r) => esc(r.path).replace(/\{([^}]+)\}/g, '<span class="as-param">{$1}</span>') + (r.source === 'js-recon' ? ' <span class="cv-js" title="found in JavaScript, never requested">JS</span>' : '') + (r.tags || []).filter((t) => t === 'admin' || t === 'gated' || t === 'write' || t === 'lazy').map((t) => ` <span class="ja-tag ja-t-${t}">${t}</span>`).join(''), title: (r) => r.origin + r.path + (r.tags && r.tags.length ? ' · ' + r.tags.join(', ') : '') },
      { key: 'origin', label: 'Host', width: 190 },
      { key: 'params', label: 'Params', width: 64, align: 'right', get: (r) => r.params.length, title: (r) => r.params.map((p) => `${p.name} (${p.location})`).join(', ') },
      { key: 'seen', label: 'Seen', width: 56, align: 'right' },
      { key: 'tools', label: 'Tested with', width: 200, get: (r) => r.tools.join(', ') },
      { key: 'findings', label: 'Findings', width: 72, align: 'right', get: (r) => r.findings.length || '' },
      { key: 'note', label: 'Note', width: 200 },
    ],
    sort: { key: 'path', dir: 1 },
    storeKey: 'coverage',
    empty: () => (map?.rows.length ? es.noMatch()
      : es.idle('No endpoints yet', inScope ? 'Add the target to the scope and browse it through Belchy: every endpoint is listed here with what was tested.' : 'Browse the target through Belchy: every endpoint is listed here with what was tested.', 'pie')),
    onSelect: (r) => { selected = map.rows.find((x) => x.key === r.key); renderDetail(); },
    onContext: (r, ev) => rowMenu(map.rows.find((x) => x.key === r.key), ev),
  });
  const list = h('div', { class: 'card' },
    h('div', { class: 'filter-bar' }, h('span', { class: 'filter-icon', html: icon('scope') }), searchIn, h('div', { class: 'sep' }), countsEl, h('div', { class: 'spacer' }), h('button', { class: 'btn ghost sm', onclick: bulk }, 'Bulk…')),
    table.el);
  detailEl = h('div', { class: 'cv-detail' });
  table.link(() => { if (!selected) renderDetail(); });
  const right = h('div', { class: 'card cv-right' }, h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Endpoint')), detailEl);
  root.append(h('div', { class: 'cv-page' }, top, split([list, right], { dir: 'h', key: 'coverage-h', initial: 0.66 })));
  renderDetail();
}

export function show() {
  load();
  if (table) table.schedule();
}
