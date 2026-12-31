// Checks: custom security tests written in YAML (like Burp's BChecks) and the issues they find.
//  • Checks tab — list (passive / active, enabled toggles) + YAML editor with live validation
//  • Issues tab — everything found by passive checks on proxy traffic, active scans and extensions
import { h, toast, split, debounce, contextMenu, confirmDialog, statusClass, esc, fmtBytes, toggleSwitch, copyText, masonry } from '../util.js';
import * as es from '../emptystate.js';
import { iconEl, icon } from '../icons.js';
import { createEditor, createMessagePane } from '../editor.js';
import { VTable } from '../vtable.js';
import { invoke, listen } from '../api.js';
import { on, emit, state } from '../store.js';
import { saveSettings, sendRequestToRepeater, sendRequestToFuzzer, saveText, draftCheck } from '../actions.js';
import { viewerMenu } from '../menus.js';
import { openSnapshotDialog, evidenceBlock, highlightFor } from '../snapshot.js';
import { saveIssue } from '../findingsave.js';
import { buildCoverage, TOOL_LABEL } from '../audit-coverage.js';
import { noteView, registerKind, registerSource, sevBadge } from '../recent.js';

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
const SEV_LABEL = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Info' };

const TEMPLATE = `# A custom security check. Save to add it; it is stored as <id>.yaml in the checks folder.
id: my-check
name: My check
type: active            # passive: inspects proxied traffic · active: sends requests (right-click → Run active checks)
run_for: parameter      # parameter: every query / body / cookie / JSON value · request · host
severity: medium        # info | low | medium | high | critical
confidence: firm        # tentative | firm | certain
description: What the issue is and why it matters.
remediation: How to fix it.
payloads:
  - "belchy{{random}}'\\""
insert: append          # replace | append | prepend (the parameter's value)
match:                  # all must hold (add "condition: any" for one-of)
  - where: response.body
    contains: "{{payload}}"
    absent_in_baseline: true
report: "{{payload}} was reflected by {{param}}"
`;

let mode = 'audit';
let checks = [];
let auditEl, offlineEl, auditGrid;
let selected = null; // file of the check in the editor
let dirty = false;
let issues = [];
let sevFilter = new Set();
let issueQuery = '';
let addressHits = new Set(); // issues with an address that matches the search (the backend knows them all)
const scans = new Map(); // id -> { done, total, finished, issues, label }

let modeSeg, issuesBadge, listEl, filterIn, editor, edTitle, edStatus, saveBtn, delBtn, subviews;
let table, detailEl, reqPane, respPane, scanBar, scanText, stopBtn, issueCount, sevChips, dockBadge;
// live Scan log: every request the active scans send
let logRows = [];
let logTable, logReqPane, logRespPane, logCount, logScanText, logStopBtn, liveDot, logMeta;
let logQuery = '';
let logHitsOnly = false;

// ---------------------------------------------------------------- checks list + editor
async function loadChecks(keep = true) {
  try {
    checks = await invoke('checks_list');
  } catch (e) {
    toast(String(e), 'error');
    checks = [];
  }
  // Never re-point `selected` while the editor has unsaved work: for a NEW check selected is null,
  // and re-selecting another check here would make Save treat the draft as a rename of it (and
  // delete that check's file).
  if (!dirty && (!keep || !checks.some((c) => c.file === selected))) selected = checks.length ? checks[0].file : null;
  renderList();
  if (mode === 'audit') renderAudit();
  if (!dirty) openCheck(selected);
}

// ---------------------------------------------------------------- audit coverage (the cockpit)
const COV_STATUS = {
  live: ['Automatic', 'Enabled passive / active check — runs on in-scope traffic'],
  off: ['Check off', 'A check exists but is disabled'],
  tool: ['Tool', 'Covered by a tester you run yourself'],
  gap: ['Gap', 'Not built yet — on the roadmap'],
};

function renderAudit() {
  if (!auditEl) return;
  const { groups, tally } = buildCoverage(checks);
  const real = checks.filter((c) => !c.error);
  const onCount = real.filter((c) => c.enabled).length;
  const total = real.length;
  const allOn = total > 0 && onCount === total;
  const la = !!(state.settings && state.settings.live_audit);
  const passive = state.settings ? state.settings.passive_checks !== false : true;
  const scroll = auditEl.scrollTop;

  // master control
  const liveSw = toggleSwitch('Scan everything in scope as you browse', la, async (v) => {
    if (await saveSettings({ live_audit: v })) { toast(v ? 'Live audit on — in-scope traffic is scanned as it arrives' : 'Live audit off', v ? 'ok' : 'info', 2600); renderAudit(); }
  });
  const enableAll = h('button', { class: 'btn sm' + (allOn ? ' ghost' : ' primary'), onclick: async () => {
    await invoke('checks_enable_all', { enabled: !allOn });
    await loadChecks();
    toast(allOn ? 'All checks turned off' : `All ${total} checks turned on`, allOn ? 'info' : 'ok', 2400);
  } }, allOn ? 'Turn all checks off' : `Turn all ${total} checks on`);
  const stat = (n, label, cls) => h('span', { class: 'cov-stat' }, h('b', { class: cls }, String(n)), label);
  const master = h('div', { class: 'card cov-master' },
    h('div', { class: 'cov-master-top' },
      h('div', { class: 'cov-master-sw' }, liveSw, h('div', { class: 'cov-master-hint' }, 'Passive checks flag issues on every in-scope response. With this on, active checks also fire automatically on each new request — no manual scanning.')),
      h('div', { class: 'spacer' }), enableAll),
    h('div', { class: 'cov-master-stats' },
      stat(onCount, `of ${total} checks on`, onCount ? 'cov-c-live' : 'cov-c-gap'),
      h('span', { class: 'cov-sep' }, '·'),
      stat(tally.live, 'automatic', 'cov-c-live'),
      stat(tally.tool, 'via tools', 'cov-c-tool'),
      stat(tally.off, 'off', tally.off ? 'cov-c-off' : ''),
      stat(tally.gap, 'gaps', tally.gap ? 'cov-c-gap' : ''),
      h('span', { class: 'cov-sep' }, '·'),
      h('span', { class: 'cov-stat faint' }, `${tally.total} issue classes`),
      h('div', { class: 'spacer' }),
      h('span', { class: 'cov-legend' },
        h('span', {}, h('i', { class: 'cov-dot cov-live' }), 'automatic'),
        h('span', {}, h('i', { class: 'cov-dot cov-tool' }), 'tool'),
        h('span', {}, h('i', { class: 'cov-dot cov-off' }), 'off'),
        h('span', {}, h('i', { class: 'cov-dot cov-gap' }), 'gap'))));

  // offline readiness
  // (one element for good: rebuilding it on every change made the page jump)
  offlineEl ||= h('div', { class: 'card cov-offline' });

  // catalog
  auditGrid ||= masonry({ min: 600, max: 3 });
  auditGrid.set(groups.map((g) => h('div', { class: 'cov-catalog' },
    h('div', { class: 'cov-group' }, g.group, h('span', { class: 'cov-group-n' }, `${g.items.filter((it) => it.status === 'live').length}/${g.items.length}`)),
    g.items.map(covRow))));
  auditEl.replaceChildren(h('div', { class: 'cov-top' }, master, offlineEl), auditGrid);
  auditEl.scrollTop = scroll; // "Turn on" far down the list must not jump back to the top
  updateOffline(offlineEl);
}

async function updateOffline(el) {
  let st = null;
  try { st = await invoke('oob_status'); } catch { /* ignore */ }
  if (!el.isConnected) return;
  el.textContent = '';
  const oobOk = !!(st && st.enabled && st.listening);
  const mark = (ok) => h('span', { class: ok ? 'cov-ok' : 'cov-warn' }, ok ? '✓' : '⚠');
  const testBtn = h('button', { class: 'btn ghost sm', title: 'Confirm a target on the network can reach the OOB listener', onclick: async () => {
    testBtn.disabled = true;
    try { const r = await invoke('oob_selftest'); toast(r.detail, r.ok ? 'ok' : 'warn', r.ok ? 5000 : 8000); } catch (e) { toast(String(e), 'error'); }
    testBtn.disabled = false;
  } }, 'Test reachability');
  el.append(
    h('div', { class: 'cov-off-title' }, iconEl('shield'), 'Offline readiness', h('span', { class: 'faint' }, ' — built to run on an air-gapped engagement laptop')),
    h('div', { class: 'cov-off-line' }, mark(oobOk), h('b', {}, 'Out-of-band listener'),
      oobOk ? h('span', {}, ' — blind SSRF / XXE / RCE call back to ', h('span', { class: 'mono' }, st.callback_host), st.auto_lan ? h('span', { class: 'faint' }, ' (auto-detected LAN IP)') : null) : h('span', {}, ' — off; turn it on in Settings so blind bugs can call back'),
      oobOk ? testBtn : null),
    h('div', { class: 'cov-off-line' }, mark(true), h('b', {}, 'Scans contact only the target'), ' and your own OOB listener — no internet required'),
    h('div', { class: 'cov-off-line' }, mark(true), h('b', {}, 'No telemetry or update calls'), ' — payloads, checks and the version list are all bundled'),
    h('div', { class: 'cov-off-note' }, 'Optional archive sources in Scanning (Wayback, CommonCrawl, VirusTotal…) need internet and are skipped automatically when unreachable.'));
}

function covRow(it) {
  const [stLabel, stTip] = COV_STATUS[it.status];
  let by, action = null;
  if (it.status === 'live' || it.status === 'off') {
    const n = it.matched.length;
    by = h('span', { class: 'cov-by' + (it.status === 'off' ? ' cov-muted' : ''), title: it.matched.slice(0, 20).map((c) => c.name).join(', ') + (it.matched.length > 20 ? `, and ${it.matched.length - 20} more` : '') },
      `${n} check${n === 1 ? '' : 's'}`,
      it.tool ? h('a', { class: 'cov-link', onclick: () => emit('navigate', it.tool) }, ` · ${TOOL_LABEL[it.tool] || it.tool}`) : null,
      it.note ? h('span', { class: 'cov-note' }, ' — ' + it.note) : null);
    if (it.status === 'off') action = h('button', { class: 'btn ghost sm', onclick: async () => { await invoke('checks_set_many', { ids: it.matched.map((c) => c.id), enabled: true }); await loadChecks(); } }, 'Turn on');
    else action = h('a', { class: 'cov-link cov-view', onclick: () => { setMode('checks'); filterIn.value = it.matched[0].name; renderList(); } }, 'View');
  } else if (it.status === 'tool') {
    by = h('span', { class: 'cov-by' }, h('a', { class: 'cov-link', onclick: () => emit('navigate', it.tool) }, TOOL_LABEL[it.tool] || it.tool), it.note ? h('span', { class: 'cov-note' }, ' — ' + it.note) : null);
    action = h('button', { class: 'btn ghost sm', onclick: () => emit('navigate', it.tool) }, 'Open');
  } else {
    by = h('span', { class: 'cov-gap-note' }, it.note || 'Planned');
  }
  return h('div', { class: 'cov-row cov-' + it.status, title: stTip },
    h('span', { class: `cov-dot cov-${it.status}` }),
    h('span', { class: 'cov-name' }, it.name),
    by,
    h('span', { class: `sev cov-sev sev-${it.sev}` }, SEV_LABEL[it.sev] || it.sev),
    h('div', { class: 'cov-act' }, action));
}

/** Groups the user opened ({ key: true | false }); all start closed. */
const OPEN_KEY = 'checks-open';
let openGroups = {};
try { openGroups = JSON.parse(localStorage.getItem(OPEN_KEY)) || {}; } catch { /* first run */ }

function checkRow(c, onToggle) {
  const on = h('input', { type: 'checkbox', title: c.error ? 'Fix the errors to enable' : 'Enabled', disabled: !!c.error });
  on.checked = c.enabled && !c.error;
  on.addEventListener('click', (e) => e.stopPropagation());
  on.addEventListener('change', async () => {
    await invoke('checks_set_enabled', { id: c.id, enabled: on.checked });
    c.enabled = on.checked;
    row.classList.toggle('off', !on.checked);
    onToggle();
  });
  const from = { file: '', native: ' · built-in', pack: ' · built-in' }[c.origin] ?? ' · from ' + c.origin.replace(/^ext:/, '');
  const row = h('div', { class: 'chk-row' + (c.file === selected ? ' sel' : '') + (c.enabled && !c.error ? '' : ' off'), title: c.error || c.description || c.id },
    on,
    h('div', { class: 'chk-text' },
      h('div', { class: 'chk-name' }, h('span', { class: 'chk-name-t' }, c.name)),
      h('div', { class: 'chk-sub' }, c.error ? c.error : `${c.id}${c.kind === 'active' ? ' · per ' + c.run_for : ''}${from}`)),
    c.severity ? h('span', { class: `sev sev-${c.severity}` }, SEV_LABEL[c.severity]) : h('span', { class: 'sev sev-error' }, 'error'));
  row.addEventListener('click', () => select(c.file));
  return row;
}

function renderList() {
  const q = filterIn.value.trim().toLowerCase();
  const top = listEl.scrollTop;
  listEl.textContent = '';
  const packs = [...new Set(checks.filter((c) => c.pack).map((c) => c.pack))];
  const groups = [
    ['passive', 'Passive: run on proxy traffic', (c) => c.kind === 'passive' && !c.error && !c.pack],
    ['active', 'Active: send payloads', (c) => c.kind === 'active' && !c.error],
    ['error', 'With errors', (c) => !!c.error],
    ...packs.map((p) => [p, `Passive: ${p}`, (c) => c.pack === p]),
  ];
  for (const [key, title, test] of groups) {
    const all = checks.filter(test);
    const items = q ? all.filter((c) => `${c.name} ${c.id} ${(c.tags || []).join(' ')} ${c.severity}`.toLowerCase().includes(q)) : all;
    if (!items.length) continue;
    const open = q ? true : openGroups[key] ?? false;
    const n = h('span', { class: 'insp-count' });
    const sw = h('input', { type: 'checkbox', disabled: key === 'error' });
    const count = () => {
      const on = items.filter((c) => c.enabled && !c.error).length;
      n.textContent = on === items.length ? String(on) : `${on} of ${items.length} on`;
      sw.checked = on === items.length;
      sw.indeterminate = on > 0 && on < items.length;
      sw.title = on === items.length ? 'Turn this group off' : 'Turn this whole group on';
    };
    count();
    sw.addEventListener('click', (e) => e.stopPropagation());
    sw.addEventListener('change', async () => {
      await invoke('checks_set_many', { ids: items.map((c) => c.id), enabled: sw.checked });
      items.forEach((c) => (c.enabled = sw.checked));
      renderList();
    });
    const head = h('div', { class: 'chk-group' + (open ? ' open' : ''), role: 'button', tabindex: '0', 'aria-expanded': String(open) },
      key === 'error' ? null : sw, h('span', { class: 'chk-caret', html: icon('chevron') }), h('span', { class: 'chk-group-t' }, title), n);
    const toggle = () => { if (q) return; openGroups[key] = !open; localStorage.setItem(OPEN_KEY, JSON.stringify(openGroups)); renderList(); };
    head.addEventListener('click', toggle);
    head.addEventListener('keydown', (e) => { if (e.target === head && (e.key === 'Enter' || e.key === ' ')) { e.preventDefault(); toggle(); } });
    listEl.append(head);
    if (open) for (const c of items) listEl.append(checkRow(c, count));
  }
  if (!listEl.childNodes.length) listEl.append(es.note(q ? es.noMatch('') : es.idle('No checks yet', 'Press New check to write one.'), 'sm'));
  listEl.scrollTop = top;
}

async function select(file) {
  if (file === selected) return;
  if (dirty && !(await confirmDialog('Discard changes?', 'The check in the editor has unsaved changes.', { ok: 'Discard', danger: true }))) return;
  dirty = false;
  selected = file;
  renderList();
  openCheck(file);
}

let openToken = 0;
async function openCheck(file) {
  const my = ++openToken;
  const c = checks.find((x) => x.file === file);
  const readOnly = !!c && c.origin !== 'file';
  // hundreds of built-in checks: their text is only fetched when one is opened
  if (c && c.origin === 'pack' && !c.source) {
    c.source = await invoke('checks_source', { id: c.id }).catch(String);
    if (my !== openToken || dirty) return;
  }
  editor.setReadOnly(readOnly);
  editor.value = c ? c.source : '';
  edTitle.textContent = c ? c.name : 'No check selected';
  saveBtn.disabled = readOnly || !c;
  delBtn.disabled = readOnly || !c;
  dirty = false;
  if (readOnly) {
    setStatus('info', c.origin === 'native' ? 'Built-in check (read-only)' : c.origin === 'pack' ? 'Built-in check (read-only). Copy it to change it: your copy then replaces it.' : 'Provided by an extension (read-only)');
  } else {
    validate();
  }
}

function setStatus(kind, text) {
  edStatus.className = 'chk-status ' + kind;
  edStatus.textContent = text;
}

const validate = debounce(async () => {
  const src = editor.value;
  if (!src.trim()) return setStatus('', '');
  try {
    const name = await invoke('checks_validate', { source: src });
    if (editor.value !== src) return; // stale: the editor changed while validating
    setStatus('ok', dirty ? `Valid — “${name}” (unsaved)` : `Valid — “${name}”`);
  } catch (e) {
    if (editor.value !== src) return;
    setStatus('err', String(e));
  }
}, 250);

async function saveCheck() {
  try {
    const info = await invoke('checks_save', { source: editor.value, previousFile: selected && !selected.includes('#') ? selected : null });
    dirty = false;
    selected = info.file;
    openGroups[info.kind] = true;
    toast(`Saved ${info.name}`, 'ok', 1600);
    await loadChecks();
  } catch (e) {
    setStatus('err', String(e));
    toast(String(e), 'error', 5000);
  }
}

async function newCheck() {
  if (dirty && !(await confirmDialog('Discard changes?', 'The check in the editor has unsaved changes.', { ok: 'Discard', danger: true }))) return;
  selected = null;
  renderList();
  editor.setReadOnly(false);
  editor.value = TEMPLATE;
  edTitle.textContent = 'New check';
  saveBtn.disabled = false;
  delBtn.disabled = true;
  dirty = true;
  validate();
  editor.focus();
}

async function deleteCheck() {
  const c = checks.find((x) => x.file === selected);
  if (!c || !(await confirmDialog(`Delete “${c.name}”?`, `${c.file} is removed from the checks folder.`, { ok: 'Delete', danger: true }))) return;
  try {
    await invoke('checks_delete', { file: c.file });
    dirty = false;
    selected = null;
    await loadChecks(false);
  } catch (e) {
    toast(String(e), 'error');
  }
}

function importCheck() {
  const input = h('input', { type: 'file', accept: '.yaml,.yml', multiple: true });
  input.addEventListener('change', async () => {
    let n = 0;
    for (const f of input.files) {
      try {
        await invoke('checks_save', { source: await f.text(), previousFile: null });
        n++;
      } catch (e) {
        toast(`${f.name}: ${e}`, 'error', 6000);
      }
    }
    if (n) toast(`Imported ${n} check${n > 1 ? 's' : ''}`, 'ok');
    loadChecks();
  });
  input.click();
}

function reference() {
  const row = (a, b) => h('tr', {}, h('td', { class: 'mono' }, a), h('td', {}, b));
  return h('details', { class: 'chk-ref' },
    h('summary', {}, 'Reference'),
    h('div', { class: 'chk-ref-grid' },
      h('table', {},
        h('tr', {}, h('th', { colspan: 2 }, 'Fields (where:)')),
        row('response.body', 'decoded body'), row('response.headers', 'all headers'), row('response.header.<name>', 'one header (every value)'),
        row('response.status', 'status code'), row('response.time', 'ms until complete'), row('response.length', 'decoded body size'),
        row('request.url / path / query', 'the request line'), row('request.body', 'request body'), row('request.header.<name>', 'request header'), row('request.params', 'every parameter, decoded: name=value lines')),
      h('table', {},
        h('tr', {}, h('th', { colspan: 2 }, 'Operators (one per matcher)')),
        row('contains / not_contains', 'text, case-insensitive unless case_sensitive: true'), row('regex / not_regex', 'Rust regex; group 1 → {{match}}'),
        row('equals / not_equals', 'whole value'), row('greater_than / less_than', 'numbers'), row('exists', 'true / false'),
        row('absent_in_baseline: true', 'only if the original response did not match'),
        row('valid: iban', 'after a regex: the match must pass a checksum or test'), row('once: match', 'top level: one issue per value found (otherwise one per host, with every address)'),
        h('tr', {}, h('th', { colspan: 2 }, 'Variables')),
        row('{{payload}} {{random}}', 'current payload · random token per check'), row('{{param}} {{original}}', 'insertion point · its original value'), row('{{host}} {{match}}', 'origin · text that matched'))));
}

// ---------------------------------------------------------------- issues
function sevRank(s) {
  return SEVERITIES.length - SEVERITIES.indexOf(s);
}

function renderIssues() {
  const q = issueQuery.toLowerCase();
  const rows = issues.filter((i) => (!sevFilter.size || sevFilter.has(i.severity)) && (!q || addressHits.has(i.id) || `${i.name} ${i.url} ${i.param || ''} ${i.detail}`.toLowerCase().includes(q)));
  table.setData(rows);
  const counts = Object.fromEntries(SEVERITIES.map((s) => [s, issues.filter((i) => i.severity === s).length]));
  sevChips.forEach((b) => (b.querySelector('.n').textContent = counts[b.dataset.sev]));
  const places = rows.reduce((n, i) => n + i.addresses, 0);
  issueCount.textContent = (rows.length === issues.length ? `${issues.length.toLocaleString()} issue${issues.length === 1 ? '' : 's'}` : `${rows.length.toLocaleString()} of ${issues.length.toLocaleString()}`)
    + (places > rows.length ? ` · ${places.toLocaleString()} addresses` : '');
  const top = issues.filter((i) => i.severity === 'critical' || i.severity === 'high').length;
  issuesBadge.hidden = !issues.length;
  issuesBadge.textContent = issues.length;
  dockBadge.hidden = !top;
  dockBadge.textContent = top;
}

let issueToken = 0;
/** Ctrl+E recently viewed: an issue. */
const recentIssue = (i) => ({ key: 'issue:' + i.id, k: 'issue', s: { label: i.name, sub: i.url || '', badge: sevBadge(i.severity) }, x: { id: i.id } });

const addressCount = (i) => i.addresses.toLocaleString() + (i.more ? '+' : '');
/** The address without its origin: all addresses of an issue are on one host. */
const pathOf = (i, url) => { const o = /^[a-z]+:\/\/[^/?#]+/i.exec(i.url)?.[0] || ''; return url.startsWith(o) ? url.slice(o.length) || '/' : url; };

const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: 'base' });
const fetchPlaces = async (row) => (await invoke('issue_places', { id: row.id })).sort((a, b) => collator.compare(a.url, b.url));

let shown = null; // { row, place, list } — what the detail panel shows

/** Opens an issue at its first address, or at the one with the id `at`. */
async function showIssue(row, at = null) {
  noteView('checks', recentIssue(row));
  const my = ++issueToken;
  const [v, places] = await Promise.all([invoke('issue_get', { id: at ?? row.id }), row.addresses > 1 ? fetchPlaces(row) : []]);
  if (my !== issueToken || !v) return;
  const i = v.issue;
  shown = { row, place: i.id, list: places.length ? addressList(row, places) : null };
  shown.body = h('div', {});
  detailEl.replaceChildren(
    h('div', { class: 'iss-head' }, h('span', { class: `sev sev-${i.severity}` }, SEV_LABEL[i.severity]), h('span', { class: 'iss-name' }, i.name), h('div', { class: 'spacer' }),
      h('button', { class: 'btn sm', title: 'You checked it: keep it, with its request, on the Findings page', onclick: () => saveIssue(shown.place) }, iconEl('proof'), 'Save as finding'),
      h('button', { class: 'btn sm', title: 'Have the AI write a YAML check from this finding so future scans catch it', onclick: () => draftCheck({ issueId: shown.place, title: i.name }) }, iconEl('spark'), 'Turn into check')),
    ...(shown.list ? [shown.list.el] : []), shown.body);
  showPlace(v);
}

/** The part of the panel, and the two messages, that belong to one address. */
function showPlace(v) {
  const i = v.issue;
  shown.place = i.id;
  shown.list?.mark(i.id);
  // DOM append() would print a null argument as the text "null": drop the empty parts
  shown.body.replaceChildren(...[
    h('div', { class: 'iss-meta' }, `${i.confidence} confidence · ${i.source} · ${new Date(i.time).toLocaleTimeString()}`),
    h('div', { class: 'iss-url mono' }, i.url),
    i.param ? h('div', { class: 'iss-kv' }, h('b', {}, 'Insertion point '), h('span', { class: 'mono' }, i.param)) : null,
    i.payload ? h('div', { class: 'iss-kv' }, h('b', {}, 'Payload '), h('span', { class: 'mono' }, i.payload)) : null,
    i.detail ? h('div', { class: 'iss-sec' }, h('div', { class: 'iss-label' }, 'Detail'), h('p', {}, i.detail)) : null,
    i.description ? h('div', { class: 'iss-sec' }, h('div', { class: 'iss-label' }, 'Issue'), h('p', {}, i.description)) : null,
    i.remediation ? h('div', { class: 'iss-sec' }, h('div', { class: 'iss-label' }, 'Remediation'), h('p', {}, i.remediation)) : null,
    evidenceBlock({ issueId: i.id, title: i.name, highlight: highlightFor(i.payload) }),
  ].filter(Boolean));
  if (v.request.size) reqPane.setMessage(v.request, { title: 'Request', meta: fmtBytes(v.request.size) });
  else reqPane.setEmpty('This request is no longer in History');
  if (v.response) respPane.setMessage(v.response, { title: 'Response', meta: fmtBytes(v.response.size), url: i.url });
  else respPane.setEmpty(v.request.size ? 'No response' : 'This response is no longer in History');
}

async function openPlace(id) {
  const my = ++issueToken;
  const v = await invoke('issue_get', { id });
  if (my === issueToken && v && shown) showPlace(v);
}

/** "80 addresses": click or arrow keys show the exchange of one of them. */
function addressList(row, places) {
  let all = places;
  let view = places;
  let cur = null;
  const label = h('div', { class: 'iss-label' });
  const box = h('div', { class: 'iss-addr-list', tabindex: '0', role: 'listbox', 'aria-label': 'Addresses of this issue' });
  const filter = h('input', { class: 'input sm', placeholder: 'Filter addresses', spellcheck: 'false' });
  const mark = (id) => {
    cur = id;
    for (const el of box.children) el.classList.toggle('sel', +el.dataset.id === id);
  };
  const render = () => {
    const q = filter.value.trim().toLowerCase();
    view = q ? all.filter((p) => `${p.url} ${p.param || ''} ${p.note}`.toLowerCase().includes(q)) : all;
    label.textContent = `${q ? `${view.length.toLocaleString()} of ` : ''}${addressCount(row)} addresses`;
    label.title = row.more ? `Seen at more addresses than these: Belchy lists the first ${all.length.toLocaleString()}.` : '';
    filter.hidden = all.length < 8 && !q;
    const top = box.scrollTop;
    box.replaceChildren(...(view.length ? view.map((p) => h('div', { class: 'iss-addr', role: 'option', 'data-id': p.id, title: p.url + (p.note ? '\n' + p.note : '') },
      h('span', { class: 'iss-addr-p mono' }, pathOf(row, p.url)),
      p.param || p.note ? h('span', { class: 'iss-addr-n' }, p.param || p.note) : null)) : [es.note(es.noMatch(''), 'sm')]));
    box.scrollTop = top;
    mark(cur);
  };
  filter.addEventListener('input', debounce(render, 120));
  const at = (e) => { const el = e.target.closest('.iss-addr'); return el && all.find((p) => p.id === +el.dataset.id); };
  box.addEventListener('click', (e) => { const p = at(e); if (p) openPlace(p.id); });
  box.addEventListener('contextmenu', (e) => { const p = at(e); if (p) { e.preventDefault(); openPlace(p.id); placeMenu(row, p, e); } });
  box.addEventListener('keydown', (e) => {
    const step = { ArrowDown: 1, ArrowUp: -1 }[e.key];
    if (!step || !view.length) return;
    e.preventDefault();
    const n = Math.max(0, Math.min(view.length - 1, view.findIndex((p) => p.id === cur) + step));
    mark(view[n].id);
    box.children[n].scrollIntoView({ block: 'nearest' });
    openPlace(view[n].id);
  });
  render();
  return {
    el: h('div', { class: 'iss-sec' }, h('div', { class: 'iss-addr-head' }, label, h('div', { class: 'spacer' }), filter,
      h('button', { class: 'btn ghost sm', title: 'Copy these addresses, one per line', onclick: () => copyText(view.map((p) => p.url).join('\n')) }, iconEl('copy'), 'Copy')), box),
    mark: (id) => { mark(id); box.querySelector('.sel')?.scrollIntoView({ block: 'nearest' }); },
    set: (list) => { all = list; render(); },
  };
}

function placeMenu(row, p, e) {
  contextMenu(e.clientX, e.clientY, [
    { header: pathOf(row, p.url) },
    { label: 'Send to Repeater', action: async () => { const v = await invoke('issue_get', { id: p.id }); v && sendRequestToRepeater(v.issue.target, v.request.raw, row.name); } },
    { label: 'Send to Fuzzer', action: async () => { const v = await invoke('issue_get', { id: p.id }); v && sendRequestToFuzzer(v.issue.target, v.request.raw); } },
    { label: 'Save as finding…', action: () => saveIssue(p.id) },
    p.entry_id != null && { label: 'Show in History', action: () => { emit('navigate', 'history'); emit('history:reveal', p.entry_id); } },
    { label: 'Copy URL', action: () => copyText(p.url) },
    { sep: true },
    { label: 'Remove this address', danger: true, action: async () => { await invoke('issue_places_delete', { ids: [p.id] }); await reloadIssues(); const r = issues.find((x) => x.id === row.id); if (r) showIssue(r); } },
  ]);
}

/** New addresses were found for issues that are already listed. */
function growIssues(list) {
  for (const g of list) {
    const i = issues.find((x) => x.id === g.id);
    if (i) Object.assign(i, { addresses: g.addresses, more: g.more });
  }
  renderIssues();
  if (shown && table.selectedId === shown.row.id && list.some((g) => g.id === shown.row.id)) refreshPlaces();
}
const refreshPlaces = debounce(async () => {
  const s = shown;
  const row = issues.find((x) => x.id === s?.row.id);
  if (!row) return;
  if (!s.list) return row.addresses > 1 && showIssue(row, s.place); // the second address: the list appears
  const places = await fetchPlaces(row);
  if (shown !== s) return;
  Object.assign(s.row, { addresses: row.addresses, more: row.more });
  s.list.set(places);
}, 250);

async function deleteIssue(row) {
  await invoke('issues_delete', { ids: [row.id] });
  issues = issues.filter((x) => x.id !== row.id);
  if (row.source === 'passive') toast('Deleted. It is not reported again for this host until you clear the list.', 'info', 3000);
  renderIssues();
}

function issueMenu(row, e) {
  contextMenu(e.clientX, e.clientY, [
    { header: row.name },
    { label: 'Send to Repeater', action: async () => { const v = await invoke('issue_get', { id: row.id }); v && sendRequestToRepeater(v.issue.target, v.request.raw, row.name); } },
    { label: 'Send to Fuzzer', action: async () => { const v = await invoke('issue_get', { id: row.id }); v && sendRequestToFuzzer(v.issue.target, v.request.raw); } },
    row.addresses > 1 ? { label: `Copy all ${addressCount(row)} URLs`, action: async () => copyText((await fetchPlaces(row)).map((p) => p.url).join('\n')) } : { label: 'Copy URL', action: () => copyText(row.url) },
    { label: 'Save as finding…', action: () => saveIssue(row.id) },
    { label: 'Turn into check (AI)…', action: () => draftCheck({ issueId: row.id, title: row.name }) },
    { label: 'Evidence snapshot…', action: async () => { if (await openSnapshotDialog({ issueId: row.id, title: row.name, highlight: highlightFor(row.payload) }) && table.selected()?.id === row.id) showIssue(row); } },
    { sep: true },
    { label: 'Delete issue', danger: true, action: () => deleteIssue(row) },
  ]);
}

/** A Markdown image link to a local PNG (file URL; spaces and parens escaped). */
function mdImage(s) {
  const url = 'file:///' + s.file.replace(/\\/g, '/').replace(/^\/+/, '').split('/').map(encodeURIComponent).join('/').replace(/^([A-Za-z])%3A/, '$1:');
  return `![${s.mode === 'page' ? 'Rendered response' : 'Request / response'}](${url})`;
}

/** The issue list as Markdown (exported for the tests). */
export async function issuesMarkdown() {
  let snaps = [];
  try { snaps = await invoke('snapshot_list', { issueId: null }); } catch { /* none */ }
  const sorted = [...issues].sort((a, b) => sevRank(b.severity) - sevRank(a.severity));
  const total = issues.reduce((n, i) => n + i.addresses, 0);
  const md = ['# Belchy issues', '', `${issues.length} issue(s)${total > issues.length ? ` at ${total} addresses` : ''}, exported ${new Date().toLocaleString()}`, ''];
  for (const i of sorted) {
    const places = i.addresses > 1 ? await fetchPlaces(i) : [];
    md.push(`## [${SEV_LABEL[i.severity]}] ${i.name}`, '');
    if (places.length) md.push(`- **Addresses (${addressCount(i)}):**`, ...places.map((p) => `  - ${p.url}${p.param ? ` (\`${p.param}\`)` : ''}`));
    else md.push(`- **URL:** ${i.url}`);
    md.push(`- **Confidence:** ${i.confidence}`, `- **Found by:** ${i.source}`);
    if (i.param && !places.length) md.push(`- **Insertion point:** \`${i.param}\``);
    if (i.payload) md.push(`- **Payload:** \`${i.payload}\``);
    md.push('');
    if (i.detail) md.push(i.detail, '');
    if (i.description) md.push(`**Issue.** ${i.description}`, '');
    if (i.remediation) md.push(`**Remediation.** ${i.remediation}`, '');
    const ev = snaps.filter((s) => s.issue_id === i.id || places.some((p) => p.id === s.issue_id)).reverse();
    if (ev.length) md.push('**Evidence.**', '', ...ev.map(mdImage), '');
  }
  return md.join('\n');
}

async function exportMarkdown() {
  if (!issues.length) return toast('No issues to export', 'info');
  saveText('belchy-issues.md', await issuesMarkdown());
}

function renderScans() {
  const running = [...scans.values()].filter((s) => !s.finished);
  const last = [...scans.values()].pop();
  stopBtn.disabled = !running.length;
  logStopBtn.disabled = !running.length;
  liveDot.hidden = !running.length;
  logTable?.refreshEmpty();
  if (!last) {
    scanBar.style.width = '0';
    scanText.textContent = 'Passive checks run on proxy traffic. Right-click a request → Run active checks.';
    logScanText.textContent = 'Every request an active scan sends appears here as it goes.';
    return;
  }
  // a finished scan is complete: its estimate (total) no longer matters
  scanBar.style.width = (last.finished ? 100 : last.total ? (last.done / last.total) * 100 : 0) + '%';
  scanBar.parentElement.classList.toggle('done', last.finished);
  const t = running.length
    ? `Scanning · ${last.done.toLocaleString()} / ~${last.total.toLocaleString()} requests · ${last.issues} new finding${last.issues === 1 ? '' : 's'} · ${last.label}`
    : `Scan ${last.label === 'Stopped' ? 'stopped' : 'finished'} · ${last.done.toLocaleString()} requests · ${last.issues} new finding${last.issues === 1 ? '' : 's'}`;
  scanText.textContent = t;
  logScanText.textContent = t;
}

async function reloadIssues() {
  try {
    issues = (await invoke('issues_list')).map((i) => ({ ...i }));
    renderIssues();
  } catch { /* keep the old list */ }
}

// ---------------------------------------------------------------- scan log
function logPasses(r) {
  if (logHitsOnly && r.issue == null) return false;
  if (logQuery && !`${r.check} ${r.param} ${r.payload} ${r.url}`.toLowerCase().includes(logQuery)) return false;
  return true;
}

const renderLog = debounce(() => {
  if (!logTable) return;
  logTable.setData(logRows.filter(logPasses));
  const hits = logRows.filter((r) => r.issue != null).length;
  logCount.textContent = `${logRows.length.toLocaleString()} request${logRows.length === 1 ? '' : 's'}${hits ? ` · ${hits} raised an issue` : ''}`;
}, 120);

let logToken = 0;
async function showLogRow(r) {
  const my = ++logToken;
  const v = await invoke('checks_log_item', { id: r.id }).catch(() => null);
  if (my !== logToken) return;
  if (!v) { logReqPane.setEmpty('No longer in the log'); logRespPane.setEmpty('No response'); return; }
  logMeta.textContent = `${v.row.check}${v.row.param ? ' · ' + v.row.param : ''}${v.row.payload ? ' · ' + v.row.payload : ''}`;
  logReqPane.setMessage(v.request, { title: 'Request', meta: fmtBytes(v.request.size) });
  if (v.row.payload) logReqPane.setSearch(v.row.payload);
  if (v.response) logRespPane.setMessage(v.response, { title: 'Response', meta: `${v.row.status ?? ''} · ${v.row.ms} ms`, url: v.row.url });
  else logRespPane.setEmpty(v.row.error || 'No response', !!v.row.error);
}

// ---------------------------------------------------------------- mode
function setMode(m) {
  mode = m;
  modeSeg.querySelectorAll('button').forEach((b) => b.classList.toggle('on', b.dataset.m === m));
  subviews.forEach((sv) => sv.classList.toggle('active', sv.dataset.m === m));
  if (m === 'audit') renderAudit();
  if (m === 'issues') { table.schedule(); reloadIssues(); }
  if (m === 'log') { renderLog(); logTable.schedule(); }
}

export function init(root) {
  dockBadge = document.getElementById('checks-badge');
  issuesBadge = h('span', { class: 'seg-badge', hidden: true });
  modeSeg = h('div', { class: 'seg seg-lg' },
    h('button', { 'data-m': 'audit', title: 'What a live audit covers, mapped to your issue list', onclick: () => setMode('audit') }, iconEl('shield'), 'Audit'),
    h('button', { 'data-m': 'checks', onclick: () => setMode('checks') }, iconEl('list'), 'Checks'),
    h('button', { 'data-m': 'issues', onclick: () => setMode('issues') }, iconEl('alert'), 'Issues', issuesBadge),
    h('button', { 'data-m': 'log', title: 'Every request the active scans send, live', onclick: () => setMode('log') }, iconEl('history'), 'Scan log', (liveDot = h('span', { class: 'chk-live', hidden: true, title: 'A scan is running' }))));
  const passiveSw = toggleSwitch('Passive checks on proxy traffic', state.settings.passive_checks !== false, (v) => saveSettings({ passive_checks: v }));
  const scopeSw = toggleSwitch('In-scope only', state.settings.checks_in_scope_only !== false, (v) => saveSettings({ checks_in_scope_only: v }));
  // settings can change elsewhere (Settings page, a proxy profile, another window): keep the switches true
  on('settings', (s) => { passiveSw.set(s.passive_checks !== false); scopeSw.set(s.checks_in_scope_only !== false); });
  const toolbar = h('div', { class: 'toolbar' }, modeSeg, h('div', { class: 'sep' }),
    h('button', { class: 'btn sm', onclick: newCheck }, iconEl('plus'), 'New check'),
    h('button', { class: 'btn ghost sm', onclick: importCheck }, iconEl('upload'), 'Import…'),
    h('button', { class: 'btn ghost sm', title: 'Open the folder with the .yaml files', onclick: () => invoke('checks_open_folder').catch((e) => toast(String(e), 'error')) }, iconEl('folder'), 'Folder'),
    h('div', { class: 'spacer' }), passiveSw, scopeSw);

  // ---- checks tab
  filterIn = h('input', { class: 'input sm', placeholder: 'Filter checks', spellcheck: 'false' });
  filterIn.addEventListener('input', renderList);
  listEl = h('div', { class: 'chk-list' });
  const listCard = h('div', { class: 'card' }, h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Checks'), h('div', { class: 'spacer' }), filterIn), listEl);
  editor = createEditor({ mode: 'code:yaml', placeholder: 'YAML check', onInput: () => { dirty = true; validate(); } });
  edTitle = h('span', { class: 'pane-title' }, 'Check');
  edStatus = h('div', { class: 'chk-status' });
  saveBtn = h('button', { class: 'btn primary sm', title: 'Save (Ctrl+S)', onclick: saveCheck }, iconEl('check'), 'Save');
  delBtn = h('button', { class: 'btn ghost sm icon', title: 'Delete check', html: icon('trash'), onclick: deleteCheck });
  const dupBtn = h('button', { class: 'btn ghost sm icon', title: 'Duplicate as a new check', html: icon('copy'), onclick: () => {
    // the copy of a built-in pack check keeps its id, so it takes the place of the original
    const pack = checks.find((x) => x.file === selected)?.origin === 'pack';
    const src = pack ? editor.value : editor.value.replace(/^id:\s*(.+)$/m, (_, id) => `id: ${id.trim()}-copy`).replace(/^name:\s*(.+)$/m, (_, n) => `name: ${n.trim()} (copy)`);
    selected = null; renderList(); editor.setReadOnly(false); editor.value = src; dirty = true; saveBtn.disabled = false; delBtn.disabled = true; edTitle.textContent = 'New check'; validate();
  } });
  const edCard = h('div', { class: 'pane' },
    h('div', { class: 'pane-head' }, edTitle, h('div', { class: 'spacer' }), dupBtn, delBtn, saveBtn),
    h('div', { class: 'pane-body' }, editor.el),
    h('div', { class: 'chk-foot' }, edStatus, reference()));
  edCard.addEventListener('keydown', (e) => { if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 's') { e.preventDefault(); if (!saveBtn.disabled) saveCheck(); } });
  const checksView = h('div', { class: 'subview', 'data-m': 'checks' }, split([listCard, edCard], { dir: 'h', key: 'checks-h', initial: 0.34 }));

  // ---- issues tab
  scanBar = h('div');
  scanText = h('span', { class: 'progress-text' });
  stopBtn = h('button', { class: 'btn sm danger', disabled: true, onclick: () => { for (const [id, s] of scans) if (!s.finished) invoke('checks_scan_stop', { id }); } }, iconEl('stop'), 'Stop');
  issueCount = h('span', { class: 'filter-summary' });
  sevChips = SEVERITIES.map((s) => {
    const b = h('button', { class: `chip-toggle sm sev-chip sev-${s}`, 'data-sev': s }, SEV_LABEL[s], ' ', h('span', { class: 'n' }, '0'));
    b.addEventListener('click', () => { sevFilter.has(s) ? sevFilter.delete(s) : sevFilter.add(s); b.classList.toggle('on', sevFilter.has(s)); renderIssues(); });
    return b;
  });
  const q = h('input', { class: 'input sm', placeholder: 'Search issues', spellcheck: 'false', style: { width: '220px' } });
  q.addEventListener('input', debounce(async () => {
    const text = q.value.trim();
    const hits = text ? await invoke('issues_search', { q: text }).catch(() => []) : [];
    if (text !== q.value.trim()) return; // typed on: the next search is on its way
    issueQuery = text;
    addressHits = new Set(hits);
    renderIssues();
  }, 200));
  table = new VTable({
    columns: [
      { key: 'severity', label: 'Severity', width: 90, html: (r) => `<span class="sev sev-${r.severity}">${SEV_LABEL[r.severity]}</span>`, sortGet: (r) => sevRank(r.severity) },
      { key: 'name', label: 'Issue', width: 260 },
      { key: 'addresses', label: 'Addresses', width: 104, align: 'right', html: (r) => (r.addresses > 1 ? `<b>${addressCount(r)}</b>` : '<span class="faint">1</span>'), sortGet: (r) => r.addresses },
      { key: 'url', label: 'URL', width: 360, title: (r) => r.url },
      { key: 'param', label: 'Insertion point', width: 150, get: (r) => r.param || '' },
      { key: 'confidence', label: 'Confidence', width: 96 },
      { key: 'source', label: 'Found by', width: 110 },
      { key: 'time', label: 'Time', width: 96, get: (r) => new Date(r.time).toLocaleTimeString(), sortGet: (r) => r.time },
    ],
    sort: { key: 'severity', dir: -1 },
    storeKey: 'issues',
    empty: () => (issues.length ? es.noMatch() : es.idle('No issues yet', 'Browse with passive checks on, or right-click a request › Run active checks. What they find is listed here.', 'shieldcheck')),
    onSelect: (r) => showIssue(r),
    onContext: issueMenu,
  });
  const issuesCard = h('div', { class: 'card' },
    h('div', { class: 'card-head results-head' }, h('span', { class: 'card-title' }, 'Issues'), h('div', { class: 'progress' }, scanBar), scanText, h('div', { class: 'spacer' }),
      h('button', { class: 'btn ghost sm', title: 'Watch the requests the scan sends', onclick: () => setMode('log') }, iconEl('history'), 'Scan log'), stopBtn),
    h('div', { class: 'filter-bar' }, q, h('div', { class: 'sep' }), sevChips, h('div', { class: 'spacer' }), issueCount,
      h('button', { class: 'btn ghost sm', onclick: exportMarkdown }, iconEl('download'), 'Export'),
      h('button', { class: 'btn ghost sm', onclick: async () => { if (await confirmDialog('Clear all issues?', 'Issues found so far are removed.', { ok: 'Clear', danger: true })) { await invoke('issues_clear'); issues = []; renderIssues(); } } }, iconEl('trash'), 'Clear')),
    table.el);
  detailEl = h('div', { class: 'iss-detail' }, es.note('No issue to show yet'));
  table.link((s) => { if (table.selectedId == null) { detailEl.replaceChildren(es.note(s === 'idle' ? 'No issue to show yet' : 'Select an issue')); shown = null; } });
  reqPane = createMessagePane({ title: 'Request', waiting: 'No request yet', empty: 'Select an issue', storeKey: 'iss-req', menu: (e) => viewerMenu(e, { pane: reqPane, kind: 'request', pair: () => respPane, target: () => (table.selected() || {}).target }) });
  respPane = createMessagePane({ title: 'Response', empty: 'Select an issue', storeKey: 'iss-resp', renderable: true, menu: (e) => viewerMenu(e, { pane: respPane, kind: 'response', pair: () => reqPane, request: () => reqPane.text(), target: () => (table.selected() || {}).target }) });
  table.link(reqPane, respPane);
  const bottom = split([h('div', { class: 'card iss-card' }, detailEl), split([reqPane.el, respPane.el], { dir: 'h', key: 'iss-msg' })], { dir: 'h', key: 'iss-h', initial: 0.3 });
  const issuesView = h('div', { class: 'subview', 'data-m': 'issues' }, split([issuesCard, bottom], { dir: 'v', key: 'iss-v', initial: 0.45 }));

  // ---- scan log tab
  logScanText = h('span', { class: 'progress-text' });
  logStopBtn = h('button', { class: 'btn sm danger', disabled: true, onclick: () => { for (const [id, sc] of scans) if (!sc.finished) invoke('checks_scan_stop', { id }); } }, iconEl('stop'), 'Stop');
  logCount = h('span', { class: 'filter-summary' });
  logMeta = h('span', { class: 'chk-log-meta' }, 'Select a request to see what was sent and what came back');
  const lq = h('input', { class: 'input sm', placeholder: 'Filter: check, parameter, payload, URL', spellcheck: 'false', style: { width: '280px' } });
  lq.addEventListener('input', debounce(() => { logQuery = lq.value.trim().toLowerCase(); renderLog(); }, 150));
  const hitsSw = toggleSwitch('Only requests that raised an issue', false, (v) => { logHitsOnly = v; renderLog(); });
  logTable = new VTable({
    columns: [
      { key: 'time', label: 'Time', width: 96, get: (r) => new Date(r.time).toLocaleTimeString(), sortGet: (r) => r.id },
      { key: 'scan', label: 'Scan', width: 50, get: (r) => `#${r.scan}` },
      { key: 'check', label: 'Check', width: 220, title: (r) => r.check },
      { key: 'param', label: 'Insertion point', width: 150, title: (r) => r.param },
      { key: 'payload', label: 'Payload', width: 220, cls: 'mono', title: (r) => r.payload },
      { key: 'method', label: 'Method', width: 64 },
      { key: 'url', label: 'URL', width: 340, cls: 'mono', title: (r) => r.url },
      { key: 'status', label: 'Status', width: 58, html: (r) => (r.status != null ? `<span class="${statusClass(r.status)}">${r.status}</span>` : `<span class="red" title="${esc(r.error || '')}">error</span>`) },
      { key: 'length', label: 'Length', width: 70, align: 'right', get: (r) => (r.length != null ? r.length.toLocaleString() : '') },
      { key: 'ms', label: 'ms', width: 56, align: 'right' },
      { key: 'issue', label: 'Result', width: 90, html: (r) => (r.issue != null ? `<span class="sev sev-high">Issue #${r.issue}</span>` : '') , sortGet: (r) => (r.issue != null ? 1 : 0) },
    ],
    sort: { key: 'time', dir: -1 },
    storeKey: 'scanlog',
    empty: () => (logRows.length ? es.noMatch() : [...scans.values()].some((s) => !s.finished) ? es.busy('Every request the scan sends is listed here.')
      : es.idle('Not started yet', 'Right-click requests › Run active checks. Every request the scan sends is listed here.', 'history')),
    onSelect: showLogRow,
    onContext: (r, e) => contextMenu(e.clientX, e.clientY, [
      { header: `${r.check}${r.param ? ' · ' + r.param : ''}` },
      r.issue != null && { label: `Open issue #${r.issue}`, action: () => emit('checks:open-issue', r.issue) },
      { label: 'Send to Repeater', action: async () => { const v = await invoke('checks_log_item', { id: r.id }); if (v) sendRequestToRepeater(r.target, v.request.raw, r.check); } },
      { label: 'Copy URL', action: () => copyText(r.url) },
    ]),
    rowClass: (r) => (r.issue != null ? 'chk-log-hit' : r.status == null ? 'chk-log-err' : ''),
  });
  logReqPane = createMessagePane({ title: 'Request', empty: 'Select a request', storeKey: 'scanlog-req', menu: (e) => viewerMenu(e, { pane: logReqPane, kind: 'request', pair: () => logRespPane, target: () => (logTable.selected() || {}).target }) });
  logRespPane = createMessagePane({ title: 'Response', empty: 'Select a request', storeKey: 'scanlog-resp', renderable: true, menu: (e) => viewerMenu(e, { pane: logRespPane, kind: 'response', pair: () => logReqPane, request: () => logReqPane.text(), target: () => (logTable.selected() || {}).target }) });
  logTable.link(logReqPane, logRespPane);
  const logCard = h('div', { class: 'card' },
    h('div', { class: 'card-head results-head' }, h('span', { class: 'card-title' }, 'Scan log'), logScanText, h('div', { class: 'spacer' }), logStopBtn),
    h('div', { class: 'filter-bar' }, lq, h('div', { class: 'sep' }), hitsSw, h('div', { class: 'spacer' }), logCount,
      h('button', { class: 'btn ghost sm', onclick: async () => { await invoke('checks_log_clear'); logRows = []; renderLog(); } }, iconEl('trash'), 'Clear')),
    logTable.el);
  const logDetail = h('div', { class: 'card chk-log-detail' }, h('div', { class: 'card-head' }, logMeta), split([logReqPane.el, logRespPane.el], { dir: 'h', key: 'scanlog-msg' }));
  const logView = h('div', { class: 'subview', 'data-m': 'log' }, split([logCard, logDetail], { dir: 'v', key: 'scanlog-v', initial: 0.55 }));

  auditEl = h('div', { class: 'cov-page' });
  const auditView = h('div', { class: 'subview', 'data-m': 'audit' }, auditEl);
  subviews = [auditView, checksView, issuesView, logView];
  root.append(toolbar, h('div', { class: 'subviews' }, auditView, checksView, issuesView, logView));
  setMode('audit');
  loadChecks(false);
  invoke('issues_list').then((list) => { issues = list.map((i) => ({ ...i })); renderIssues(); }).catch(() => {});
  invoke('checks_log').then((rows) => { logRows = rows; renderLog(); }).catch(() => {});
  renderScans();
  listen('checks:log', (rows) => {
    logRows.push(...rows);
    if (logRows.length > 3000) logRows.splice(0, logRows.length - 3000);
    renderLog();
  });
  listen('checks:log-issue', ({ id, issue }) => {
    const r = logRows.find((x) => x.id === id);
    if (r) { r.issue = issue; renderLog(); }
  });
  listen('project:changed', () => reloadIssues());

  listen('issues:new', (list) => {
    for (const i of list) issues.push({ ...i });
    renderIssues();
  });
  listen('issues:grown', growIssues);
  listen('checks:progress', (p) => {
    scans.set(p.id, p);
    renderScans();
    if (p.finished) {
      reloadIssues();
      toast(`Active scan finished: ${p.issues} new finding${p.issues === 1 ? '' : 's'}`, p.issues ? 'warn' : 'ok', 4000, p.issues ? { label: 'Show', onClick: () => { emit('navigate', 'checks'); setMode('issues'); } } : null);
    }
  });
  on('checks-changed', () => loadChecks());
  registerSource('checks', () => { const r = mode === 'issues' && table.selected(); return r ? recentIssue(r) : null; });
  registerKind('issue', {
    view: 'checks',
    // the backend list (fetched when Ctrl+E opens) is the truth; until it arrives, what this page has loaded
    resolve: (it, ctx) => {
      const i = ctx.issues ? ctx.issues.get(it.x.id) : issues.find((x) => x.id === it.x.id);
      if (i) return recentIssue(i).s;
      return ctx.issues ? { gone: 'deleted' } : {};
    },
    open: (it) => emit('checks:open-issue', it.x.id),
  });
  on('show-issues', () => setMode('issues'));
  on('show-scanlog', () => setMode('log'));
  // another page (IDOR watch, Autopilot) opens one of its issues
  on('checks:open-issue', async (id) => {
    setMode('issues');
    // the id may be that of one address: open its issue there
    const v = await invoke('issue_get', { id }).catch(() => null);
    const find = () => v && issues.find((i) => i.id === v.row);
    if (!find()) issues = (await invoke('issues_list').catch(() => issues)).map((i) => ({ ...i }));
    renderIssues();
    const row = find();
    if (!row) return toast('That issue was deleted', 'info');
    table.select(row.id, false);
    showIssue(row, id);
  });
  // an AI-drafted check ("Turn into check") opens here unsaved, for review
  on('checks:draft', async (d) => {
    setMode('checks');
    if (dirty && !(await confirmDialog('Discard changes?', 'The check in the editor has unsaved changes.', { ok: 'Discard', danger: true }))) return;
    dirty = false;
    await loadChecks(); // let the list settle first, so no late reload lands on top of the draft
    selected = null;
    renderList();
    editor.setReadOnly(false);
    editor.value = d.yaml;
    edTitle.textContent = `AI draft · ${d.name || 'new check'}`;
    saveBtn.disabled = false;
    delBtn.disabled = true;
    dirty = true;
    validate();
    toast(`${d.note} Review it, then Save.`, d.valid && d.matched !== false ? 'ok' : 'info', 9000);
  });
}

export function show() {
  if (mode === 'issues') { table.schedule(); reloadIssues(); }
  if (mode === 'log') logTable.schedule();
  else if (!dirty) loadChecks();
}
