// Findings: what you have proven, with the requests that prove it. Right-click a request anywhere ›
// Save as finding…; here you order the proofs, write it up, send the requests again to see whether
// the problem is still there, and make a report. Storage and sending: proofs.rs.
import { h, toast, store, save, confirmDialog, split, debounce, contextMenu, copyText, statusClass, fmtBytes } from '../util.js';
import * as es from '../emptystate.js';
import { iconEl } from '../icons.js';
import { createMessagePane } from '../editor.js';
import { VTable } from '../vtable.js';
import { invoke, listen } from '../api.js';
import { on, emit, state, rowById } from '../store.js';
import { onProjectFlush } from '../pstore.js';
import { addToScope, sendRequestToRepeater } from '../actions.js';
import { viewerMenu } from '../menus.js';
import { openSnapshotDialog } from '../snapshot.js';
import { inScope } from '../scopematch.js';
import { whoSelect, createRun, runButton, badge, plural, isRead } from '../apictx.js';
import { noteView, registerKind, registerSource, sevBadge } from '../recent.js';
import { saveFinding, vulnOf, locate, sevHtml, options, SEVERITIES, SEV_LABEL, STATUS_LABEL } from '../findingsave.js';
import { openReport } from '../findingreport.js';

const STATUS_CLS = { to_check: 'warn', confirmed: 'bad', reported: 'info', fixed: 'ok', accepted: '', not_a_bug: '' };
const VERDICT = { there: ['bad', 'Still there'], gone: ['ok', 'Gone'], changed: ['warn', 'Changed'], login: ['warn', 'Login needed'], error: ['', 'Failed'] };
const OPEN = new Set(['to_check', 'confirmed', 'reported']);
const PARTS = [
  ['what', 'What it is', 'What is wrong, and where. The Guide can fill this in when the title names a known vulnerability.'],
  ['impact', 'Impact', 'What somebody could do with it'],
  ['steps', 'Steps to reproduce', '1. Log in as a normal user\n2. Send request 1'],
  ['fix', 'How to fix it', 'What to change'],
  ['notes', 'Private notes', 'Only for you: never part of a report'],
];
const IMAGE = /^image\/(png|jpeg|webp|gif)$/;

let list = [];
let cur = null; // the finding on the right
let proof = null; // its proof on screen (id)
let view = null; // { proof, request, response, image }
let tab = 'proof';
let query = '';
let statusFilter = 'all';
const sevFilter = new Set();
let who = 'asis';
let pending = { id: null, patch: {} };
let sending = []; // written, not confirmed yet
let ready = false;

let table, countEl, sevChips, statusSel, detail, emptyEl, headEl, sevSel, stateSel, titleIn, urlIn, metaEl, tabSeg, proofView, writeView, proofList, panesEl, imageEl, imgTag, reqPane, respPane;
let captionIn, markerIn, markerRow, markerNote, checkEl, runBtn, statusEl, guideBtn, reportBtn, againAllBtn, openHist, repBtn;
const areas = {};

const shown = () => document.getElementById('view-findings').classList.contains('active');
const lastCheck = (f) => f.proofs.flatMap((p) => p.checks.slice(-1)).sort((a, b) => b.time - a.time)[0] || null;
/** The worst of the last answers: one request that still works means it is still there. */
const standing = (f) => { const v = f.proofs.map((p) => p.checks.at(-1)?.verdict).filter(Boolean); return ['there', 'login', 'changed', 'error', 'gone'].find((x) => v.includes(x)) || null; };
const when = (t) => new Date(t).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' });
const verdictHtml = (v, title) => (v ? badge(VERDICT[v][0], VERDICT[v][1], title) : '');
const curProof = () => cur?.proofs.find((p) => p.id === proof) || null;

// ---------------------------------------------------------------- data

let token = 0;
async function load() {
  const my = ++token;
  const l = await invoke('finding_list').catch(() => []);
  if (my !== token) return;
  // what is being typed is newer than what was read
  for (const p of [...sending, pending]) Object.assign(l.find((f) => f.id === p.id) || {}, p.patch);
  for (const f of l) for (const p of f.proofs) if (proofPatch?.proof === p.id) Object.assign(p, proofPatch);
  list = l;
  ready = true;
  cur = cur ? list.find((f) => f.id === cur.id) || null : null;
  render();
}

const flush = () => {
  if (pending.id == null) return Promise.resolve();
  const p = pending;
  pending = { id: null, patch: {} };
  sending.push(p);
  return invoke('finding_update', { ids: [p.id], patch: p.patch }).catch((e) => toast(String(e), 'error', 5000)).finally(() => { sending = sending.filter((x) => x !== p); });
};
const saveSoon = debounce(() => flush(), 500);

function edit(key, value) {
  if (!cur) return;
  if (pending.id !== cur.id) { flush(); pending = { id: cur.id, patch: {} }; }
  pending.patch[key] = value;
  cur[key] = value;
  saveSoon();
  if (key === 'title' || key === 'url') table.refresh();
  if (key === 'title') renderGuide();
}

/** Changes one or many findings at once. */
const patchMany = (ids, patch) => flush().then(() => invoke('finding_update', { ids, patch })).catch((e) => toast(String(e), 'error', 5000));

// ---------------------------------------------------------------- the list

const passes = (f) => (!sevFilter.size || sevFilter.has(f.severity))
  && (statusFilter === 'all' || (statusFilter === 'open' ? OPEN.has(f.status) : f.status === statusFilter))
  && (!query || `${f.title} ${f.url} ${f.what} ${f.notes} ${f.proofs.map((p) => `${p.method} ${p.url} ${p.caption}`).join(' ')}`.toLowerCase().includes(query));

function render() {
  const rows = list.filter(passes);
  table.setData(rows);
  countEl.textContent = !list.length ? '' : rows.length === list.length ? plural(list.length, 'finding') : `${rows.length} of ${list.length}`;
  for (const b of sevChips) b.querySelector('.n').textContent = list.filter((f) => f.severity === b.dataset.sev).length;
  reportBtn.disabled = !rows.length;
  againAllBtn.disabled = !rows.length || run.running();
  if (!cur || !rows.some((f) => f.id === cur.id)) {
    const next = rows.find((f) => f.id === table.selectedId) || (cur && list.find((f) => f.id === cur.id)) || table.view[0] || null;
    if (next && rows.includes(next)) table.select(next.id, false);
    select(next, true);
  } else {
    if (table.selectedId !== cur.id) table.select(cur.id, false);
    renderDetail();
  }
}

function select(f, quiet = false) {
  if (pending.id != null && pending.id !== f?.id) flush();
  const other = f?.id !== cur?.id;
  cur = f || null;
  if (other || !curProof()) proof = cur?.proofs[0]?.id ?? null;
  if (other) view = null;
  renderDetail();
  if (cur && !quiet) noteView('findings', recentFinding(cur));
}

const recentFinding = (f) => ({ key: 'finding:' + f.id, k: 'finding', s: { label: f.title, sub: f.url, badge: sevBadge(f.severity) }, x: { id: f.id } });

// ---------------------------------------------------------------- one finding

/** Never under the cursor of somebody typing, unless another finding or proof is shown now. */
const put = (el, v, key = cur?.id) => { if (el.value !== v && (el !== document.activeElement || el.shownFor !== key)) el.value = v; el.shownFor = key; };

function renderDetail() {
  detail.hidden = !cur;
  emptyEl.hidden = !!cur;
  if (!cur) {
    es.fillNote(emptyEl, list.length ? 'Select a finding' : {
      ...es.idle('Nothing saved yet', 'Found something? Right-click the request in History, Repeater or on any other page and choose “Save as finding…” (Ctrl+Shift+S). The request and its response are kept here as proof.', 'proof'),
      actions: [h('button', { class: 'btn sm', onclick: () => emit('navigate', 'history') }, iconEl('history'), 'Open History')],
    });
    return;
  }
  put(sevSel, cur.severity);
  put(stateSel, cur.status);
  put(titleIn, cur.title);
  put(urlIn, cur.url);
  for (const [k] of PARTS) put(areas[k], cur[k]);
  metaEl.textContent = `Saved ${when(cur.created)}${cur.updated - cur.created > 60000 ? ` · changed ${when(cur.updated)}` : ''}`;
  tabSeg.querySelector('[data-t="proof"] .seg-badge').textContent = cur.proofs.length;
  renderGuide();
  renderProofs();
  showProof();
  setTab(tab);
}

function renderGuide() {
  const v = cur && vulnOf(cur.title);
  guideBtn.hidden = !v || (!!cur.what.trim() && !!cur.fix.trim());
  if (v) guideBtn.lastChild.textContent = `Fill in from the Guide: ${v.name}`;
}

function setTab(t) {
  tab = t;
  tabSeg.querySelectorAll('button').forEach((b) => b.classList.toggle('on', b.dataset.t === t));
  proofView.hidden = t !== 'proof';
  writeView.hidden = t !== 'write';
}

/** Numbered steps from the saved requests, in their order. */
function stepsFromProofs() {
  const lines = cur.proofs.map((p, i) => {
    const what = p.caption.trim();
    if (p.kind === 'image') return `${i + 1}. ${what || 'See the picture'} (proof ${i + 1})`;
    const marker = p.marker.trim() ? `\n   The response contains: ${p.marker.trim().replace(/\s+/g, ' ').slice(0, 200)}` : '';
    return `${i + 1}. Send ${p.method} ${p.url} (proof ${i + 1})${what ? `: ${what}` : ''}${marker}`;
  });
  const text = [areas.steps.value.trim(), lines.join('\n')].filter(Boolean).join('\n\n');
  areas.steps.value = text;
  edit('steps', text);
}

function fillFromGuide() {
  const v = vulnOf(cur.title);
  if (!v) return;
  if (!cur.what.trim()) { areas.what.value = v.summary; edit('what', v.summary); }
  if (!cur.fix.trim()) { areas.fix.value = v.fix; edit('fix', v.fix); }
  renderGuide();
}

// ---------------------------------------------------------------- its proofs

const pathOf = (u) => u.replace(/^[a-z]+:\/\/[^/?#]+/i, '') || '/';
const manyHosts = () => new Set(cur.proofs.filter((p) => p.target).map((p) => p.target.host)).size > 1;

function renderProofs() {
  const top = proofList.scrollTop;
  const hosts = manyHosts();
  proofList.replaceChildren(...cur.proofs.map((p, i) => {
    const c = p.checks.at(-1);
    const el = h('div', { class: 'fnd-proof' + (p.id === proof ? ' sel' : ''), role: 'option', 'aria-selected': String(p.id === proof), draggable: 'true', 'data-id': p.id, title: p.url },
      h('div', { class: 'fnd-proof-top' }, h('span', { class: 'fnd-n' }, String(i + 1)),
        p.kind === 'image' ? h('span', { class: 'fnd-u' }, 'Picture') : h('span', { class: 'fnd-u mono' }, h('b', {}, p.method), ' ', hosts ? p.url : pathOf(p.url)),
        p.kind === 'image' ? null : p.status ? h('span', { class: 'mono ' + statusClass(p.status) }, String(p.status)) : h('span', { class: 'faint' }, '–')),
      p.caption || c ? h('div', { class: 'fnd-proof-sub' }, h('span', { class: 'fnd-cap' }, p.caption), c ? h('span', { html: verdictHtml(c.verdict, `${c.why}\n${when(c.time)}`) }) : null) : null);
    return el;
  }), ...(cur.proofs.length ? [] : [es.note(es.idle('No proof yet', 'Right-click a request anywhere › Save as finding… › Add to a finding. Or paste a screenshot here (Ctrl+V).', 'proof'), 'sm')]));
  proofList.scrollTop = top;
}

let viewToken = 0;
async function showProof() {
  const p = curProof();
  panesEl.hidden = p?.kind === 'image';
  imageEl.hidden = p?.kind !== 'image';
  captionIn.disabled = !p;
  markerRow.hidden = !p || p.kind === 'image';
  openHist.hidden = p?.entry == null || !rowById(p.entry);
  repBtn.hidden = p?.kind !== 'http';
  put(captionIn, p?.caption || '', p?.id);
  put(markerIn, p?.marker || '', p?.id);
  renderCheck();
  if (!p) {
    view = null;
    reqPane.setEmpty(cur?.proofs.length ? 'Select a proof' : 'No request saved');
    respPane.setEmpty(cur?.proofs.length ? 'Select a proof' : 'No response saved');
    return;
  }
  if (view?.proof.id === p.id) { view.proof = p; renderMarker(); return; }
  const my = ++viewToken;
  const v = await invoke('finding_proof', { proof: p.id }).catch(() => null);
  if (my !== viewToken) return;
  if (!v) return reqPane.setEmpty('This proof can’t be read', true);
  view = v;
  if (v.image) imgTag.src = v.image;
  else {
    reqPane.setMessage(v.request, { title: 'Request', meta: fmtBytes(v.request.size) });
    if (v.response) respPane.setMessage(v.response, { title: 'Response', meta: `${p.status ?? ''} · ${fmtBytes(p.size || 0)}${p.cut ? ' (cut)' : ''}`, url: p.url });
    else respPane.setEmpty('This request was saved without a response');
  }
  renderMarker();
}

function renderMarker() {
  const m = markerIn.value;
  const text = view?.response ? [view.response.pretty, view.response.raw] : [];
  const hit = text.map((t) => locate(t, m)).find(Boolean) || '';
  const ok = !!hit;
  markerNote.className = 'fnd-hint' + (!m.trim() || !text.length ? '' : ok ? ' ok' : ' bad');
  markerNote.textContent = !m.trim() ? '' : !text.length ? '' : ok ? 'In the saved response' : 'Not in the saved response';
  const line = hit.split('\n')[0].trim();
  if (respPane.shownMark !== `${proof}|${line}`) { respPane.shownMark = `${proof}|${line}`; respPane.setSearch(line); }
}

function renderCheck() {
  const c = curProof()?.checks.at(-1);
  checkEl.hidden = !c;
  if (!c) return;
  const n = curProof().checks.length;
  checkEl.replaceChildren(...[
    h('span', { html: verdictHtml(c.verdict) }), h('span', { class: 'fnd-why' }, c.why), h('span', { class: 'faint' }, `Sent ${when(c.time)}`),
    n > 1 ? h('button', { class: 'btn ghost sm', onclick: (e) => earlier(e.currentTarget) }, `All ${n}`) : null,
    c.entry != null && rowById(c.entry) ? h('button', { class: 'btn ghost sm', onclick: () => reveal(c.entry) }, 'See the new answer') : null].filter(Boolean));
}

function earlier(at) {
  const r = at.getBoundingClientRect();
  contextMenu(r.left, r.bottom + 4, [{ header: 'Sent again' }, ...[...curProof().checks].reverse().map((c) => ({ label: `${when(c.time)}: ${VERDICT[c.verdict][1]}${c.status ? ` (${c.status})` : ''}`, disabled: c.entry == null || !rowById(c.entry), action: () => reveal(c.entry) }))]);
}

const reveal = (id) => { emit('navigate', 'history'); emit('history:reveal', id); };

const saveProof = debounce(() => flushProof(), 500);
let proofPatch = null; // { proof, caption, marker }
function editProof(key, value) {
  const p = curProof();
  if (!p) return;
  if (proofPatch && proofPatch.proof !== p.id) flushProof();
  proofPatch = { ...(proofPatch || { proof: p.id }), [key]: value };
  p[key] = value;
  if (key === 'caption') renderProofs(); else renderMarker();
  saveProof();
}
function flushProof() {
  if (!proofPatch) return Promise.resolve();
  const p = proofPatch;
  proofPatch = null;
  return invoke('finding_proof_update', { caption: null, marker: null, ...p }).catch((e) => toast(String(e), 'error', 5000));
}

function selectProof(id) {
  flushProof();
  proof = id;
  renderProofs();
  showProof();
}

function move(id, to) {
  const ids = cur.proofs.map((p) => p.id);
  const from = ids.indexOf(id);
  to = Math.max(0, Math.min(ids.length - 1, to));
  if (from < 0 || from === to) return;
  ids.splice(to, 0, ...ids.splice(from, 1));
  cur.proofs.sort((a, b) => ids.indexOf(a.id) - ids.indexOf(b.id));
  renderProofs();
  patchMany([cur.id], { order: ids });
}

const undoable = (msg) => toast(msg, 'info', 8000, { label: 'Undo', onClick: () => invoke('finding_undo').then((ok) => { if (!ok) toast('There is nothing to bring back', 'info'); }).catch((e) => toast(String(e), 'error')) });

async function dropProof(id) {
  await flushProof();
  const i = cur.proofs.findIndex((p) => p.id === id);
  if (proof === id) proof = (cur.proofs[i + 1] || cur.proofs[i - 1])?.id ?? null;
  await invoke('finding_proof_delete', { proof: id });
  undoable('Proof deleted');
}

function proofMenu(p, e) {
  const i = cur.proofs.indexOf(p);
  const http = p.kind === 'http';
  const get = async () => (view?.proof.id === p.id ? view : invoke('finding_proof', { proof: p.id }));
  contextMenu(e.clientX, e.clientY, [
    { header: `Proof ${i + 1}` },
    http && { label: 'Send to Repeater', action: async () => { const v = await get(); sendRequestToRepeater(p.target, v.request.raw, cur.title); } },
    http && { label: 'Send again', action: () => again([cur.id], p.id) },
    http && p.entry != null && { label: 'Show in History', disabled: !rowById(p.entry), action: () => reveal(p.entry) },
    http && p.status && { label: 'Add a picture of this answer…', action: () => snapshot(p) },
    http && { label: 'Copy URL', action: () => copyText(p.url) },
    { sep: true },
    { label: 'Move up', hint: 'Alt+↑', disabled: i === 0, action: () => move(p.id, i - 1) },
    { label: 'Move down', hint: 'Alt+↓', disabled: i === cur.proofs.length - 1, action: () => move(p.id, i + 1) },
    { sep: true },
    { label: 'Delete proof', danger: true, action: () => dropProof(p.id) },
  ]);
}

// ---------------------------------------------------------------- pictures

async function snapshot(p) {
  const into = cur.id;
  const v = await invoke('finding_proof', { proof: p.id });
  const snap = await openSnapshotDialog({ target: p.target, request: v.request.raw, response: v.response?.raw, title: cur.title, highlight: p.marker.trim().split('\n')[0] });
  if (!snap) return;
  await invoke('finding_save', { req: { finding: into, proofs: [{ snapshot: snap.id, caption: p.caption }] } }).then(() => { toast('The picture was added', 'ok', 1800); }, (e) => toast(String(e), 'error', 5000));
}

async function addPictures(files) {
  const pics = [...files].filter((f) => IMAGE.test(f.type));
  if (!cur) return;
  if (!pics.length) return toast('Only PNG, JPEG, WebP and GIF pictures can be added', 'warn', 4000);
  const proofs = [];
  for (const f of pics) {
    const url = await new Promise((ok, no) => { const r = new FileReader(); r.onload = () => ok(r.result); r.onerror = no; r.readAsDataURL(f); });
    proofs.push({ image: [f.type, url.slice(url.indexOf(',') + 1)], caption: /^(image|clipboard)?\.?\w*$/i.test(f.name || '') ? '' : f.name.replace(/\.\w+$/, '') });
  }
  try {
    await invoke('finding_save', { req: { finding: cur.id, proofs } });
    const l = await invoke('finding_list');
    proof = l.find((f) => f.id === cur.id)?.proofs.at(-1)?.id ?? proof;
    setTab('proof');
    toast(pics.length === 1 ? 'Picture added' : `${pics.length} pictures added`, 'ok', 1500);
    load();
  } catch (e) {
    toast(String(e), 'error', 5000);
  }
}

function pictureFile() {
  const input = h('input', { type: 'file', accept: 'image/png,image/jpeg,image/webp,image/gif', multiple: true });
  input.addEventListener('change', () => addPictures(input.files));
  input.click();
}

// ---------------------------------------------------------------- send again

const run = createRun({
  'finding:step': () => {},
  'finding:done': (d) => {
    const parts = [[d.there, 'still there'], [d.gone, 'no longer there'], [d.changed, 'answered differently'], [d.login, 'need a login'], [d.failed, 'failed']].filter(([n]) => n).map(([n, l]) => `${n} ${l}`);
    statusEl.textContent = `${d.stopped ? 'Stopped' : 'Sent'}: ${parts.join(', ') || 'nothing'}`;
    const f = askedFor;
    const fixed = f && !d.stopped && d.gone && !d.there && !d.changed && !d.login && !d.failed && OPEN.has(list.find((x) => x.id === f)?.status);
    if (fixed) toast('The proof is no longer there', 'ok', 9000, { label: 'Mark as fixed', onClick: () => patchMany([f], { status: 'fixed' }) });
  },
}, (going) => {
  runBtn?.set(going);
  if (againAllBtn) againAllBtn.disabled = going || !table.view.length;
  if (going) statusEl.textContent = 'Sending…';
});
let askedFor = null; // the one finding this run is about

async function again(ids, only = null) {
  if (run.running()) return;
  await Promise.all([flush(), flushProof()]);
  const reqs = list.filter((f) => ids.includes(f.id)).flatMap((f) => f.proofs).filter((p) => p.kind === 'http' && (only == null || p.id === only));
  if (!reqs.length) return toast('There is no request to send again', 'info');
  const out = [...new Set(reqs.map((p) => p.target.host))].filter((x) => !inScope(state.settings.scope || [], x));
  if (out.length) return toast(`${out.slice(0, 3).join(', ')}${out.length > 3 ? ` and ${out.length - 3} more` : ''} ${out.length === 1 ? 'is' : 'are'} not in scope, so nothing was sent`, 'warn', 9000, { label: 'Add to scope', onClick: async () => { for (const x of out) await addToScope(x); } });
  const writes = reqs.filter((p) => !isRead(p.method));
  if (writes.length || reqs.length > 20) {
    const kinds = Object.entries(writes.reduce((a, p) => ({ ...a, [p.method]: (a[p.method] || 0) + 1 }), {})).map(([m, n]) => `${n} ${m}`).join(', ');
    const hosts = [...new Set(reqs.map((p) => p.target.host))].join(', ');
    if (!(await confirmDialog(`Send ${plural(reqs.length, 'request')} again?`, `${writes.length ? `${kinds} can change data on ${hosts}.` : `They go to ${hosts}, one after the other.`}`, { ok: 'Send' }))) return;
  }
  askedFor = ids.length === 1 ? ids[0] : null;
  run.start('finding_retest', { ids, proof: only, who });
}

// ---------------------------------------------------------------- menus

async function remove(ids) {
  await flush();
  await invoke('finding_delete', { ids });
  undoable(ids.length === 1 ? 'Finding deleted' : `${ids.length} findings deleted`);
}

function findingMenu(row, e) {
  const ids = table.shownPicks().length > 1 ? table.shownPicks() : [row.id];
  const many = ids.length > 1;
  const same = (k) => { const v = new Set(list.filter((f) => ids.includes(f.id)).map((f) => f[k])); return v.size === 1 ? [...v][0] : null; };
  contextMenu(e.clientX, e.clientY, [
    { header: many ? plural(ids.length, 'finding') : row.title },
    { label: 'Send the requests again', disabled: run.running(), action: () => again(ids) },
    { label: 'Report…', action: () => flush().then(() => openReport(ids)) },
    { label: 'Status', submenu: Object.entries(STATUS_LABEL).map(([v, l]) => ({ label: l, checked: same('status') === v, action: () => patchMany(ids, { status: v }) })) },
    { label: 'Severity', submenu: SEVERITIES.map((v) => ({ label: SEV_LABEL[v], checked: same('severity') === v, action: () => patchMany(ids, { severity: v }) })) },
    !many && { label: 'Copy address', action: () => copyText(row.url) },
    { sep: true },
    { label: many ? `Delete ${ids.length} findings` : 'Delete finding', danger: true, action: () => remove(ids) },
  ]);
}

/** What the buttons above the list act on: the selected rows, or everything the filter shows. */
const chosen = () => (table.shownPicks().length > 1 ? table.shownPicks() : table.view.map((f) => f.id));

// ---------------------------------------------------------------- the page

function buildList() {
  const q = h('input', { class: 'input sm fnd-search', placeholder: 'Search findings', spellcheck: 'false' });
  q.addEventListener('input', debounce(() => { query = q.value.trim().toLowerCase(); render(); }, 150));
  statusSel = h('select', { class: 'select sm', 'aria-label': 'Status', onchange: () => { statusFilter = statusSel.value; save('findings.status', statusFilter); render(); } },
    options({ all: 'Every status', open: 'Not fixed yet', ...STATUS_LABEL }, statusFilter));
  sevChips = SEVERITIES.map((s) => {
    const b = h('button', { class: `chip-toggle sm sev-chip sev-${s}`, 'data-sev': s }, SEV_LABEL[s], ' ', h('span', { class: 'n' }, '0'));
    b.addEventListener('click', () => { sevFilter.has(s) ? sevFilter.delete(s) : sevFilter.add(s); b.classList.toggle('on', sevFilter.has(s)); render(); });
    return b;
  });
  countEl = h('span', { class: 'filter-summary' });
  reportBtn = h('button', { class: 'btn sm', title: 'HTML or Markdown, for the selected findings or all that are listed', onclick: () => flush().then(() => openReport(chosen())) }, iconEl('download'), 'Report…');
  againAllBtn = h('button', { class: 'btn ghost sm', title: 'Send the saved requests of the selected findings, or all that are listed, and see which problems are still there', onclick: () => again(chosen()) }, iconEl('refresh'), 'Send all again');
  table = new VTable({
    multi: true,
    storeKey: 'findings',
    sort: { key: 'severity', dir: -1 },
    columns: [
      { key: 'severity', label: 'Severity', width: 98, html: (f) => sevHtml(f.severity), sortGet: (f) => -SEVERITIES.indexOf(f.severity) },
      { key: 'title', label: 'Finding', width: 200, title: (f) => f.title },
      { key: 'status', label: 'Status', width: 104, html: (f) => badge(STATUS_CLS[f.status], STATUS_LABEL[f.status]), sortGet: (f) => Object.keys(STATUS_LABEL).indexOf(f.status) },
      { key: 'proofs', label: 'Proofs', width: 74, align: 'right', get: (f) => f.proofs.length || '', sortGet: (f) => f.proofs.length, hidden: true },
      { key: 'again', label: 'Sent again', width: 108, html: (f) => { const c = lastCheck(f); return c ? verdictHtml(standing(f), `Last sent ${when(c.time)}`) : ''; }, sortGet: (f) => lastCheck(f)?.time || 0 },
      { key: 'url', label: 'Address', width: 260, cls: 'mono', title: (f) => f.url, hidden: true },
      { key: 'updated', label: 'Changed', width: 130, get: (f) => when(f.updated), sortGet: (f) => f.updated, hidden: true },
    ],
    empty: () => (list.length ? es.noMatch() : ready ? es.idle('No findings yet', '', 'proof') : ''),
    onSelect: (f) => select(f),
    onContext: findingMenu,
  });
  table.el.addEventListener('keydown', (e) => {
    if (e.key !== 'Delete' || !table.shownPicks().length) return;
    e.preventDefault();
    remove(table.shownPicks());
  });
  return h('div', { class: 'card fnd-side' },
    h('div', { class: 'fnd-bar' }, q, statusSel, h('div', { class: 'spacer' }), countEl),
    h('div', { class: 'fnd-bar' }, sevChips),
    table.el,
    h('div', { class: 'fnd-bar fnd-foot' }, h('button', { class: 'btn ghost sm', title: 'Write one down without a request', onclick: newFinding }, iconEl('plus'), 'New'), h('div', { class: 'spacer' }), againAllBtn, reportBtn));
}

async function newFinding() {
  const id = await saveFinding([]);
  if (id != null) openById(id, 'write');
}

function buildDetail() {
  sevSel = h('select', { class: 'select', 'aria-label': 'Severity', onchange: () => patchMany([cur.id], { severity: sevSel.value }) }, options(SEV_LABEL, 'medium'));
  stateSel = h('select', { class: 'select', 'aria-label': 'Status', onchange: () => patchMany([cur.id], { status: stateSel.value }) }, options(STATUS_LABEL, 'confirmed'));
  titleIn = h('input', { class: 'input fnd-title', 'aria-label': 'Title', placeholder: 'Title', spellcheck: 'false', oninput: () => edit('title', titleIn.value) });
  urlIn = h('input', { class: 'input sm mono fnd-url', 'aria-label': 'Address', placeholder: 'Address', spellcheck: 'false', oninput: () => edit('url', urlIn.value) });
  metaEl = h('span', { class: 'fnd-meta' });
  tabSeg = h('div', { class: 'seg' },
    h('button', { 'data-t': 'proof', onclick: () => setTab('proof') }, 'Proof ', h('span', { class: 'seg-badge' }, '0')),
    h('button', { 'data-t': 'write', onclick: () => setTab('write') }, 'Write-up'));
  statusEl = h('span', { class: 'fnd-hint fnd-run', role: 'status' });
  runBtn = runButton('Send again', 'refresh', () => again([cur.id]), () => run.stop());
  runBtn.title = 'Send the saved requests again, in order, and see whether they still prove it';
  runBtn.set(false);
  const whoSel = whoSelect(() => who, (v) => { who = v; save('findings.who', v); }, { asis: true });
  const addBtn = h('button', { class: 'btn sm', onclick: (e) => { const r = e.currentTarget.getBoundingClientRect(); contextMenu(r.left, r.bottom + 4, [
    { header: 'Requests: right-click them on any page › Save as finding…' },
    { label: 'Picture file…', action: pictureFile },
    { label: 'Picture from the clipboard', hint: 'Ctrl+V', action: pastePicture },
    curProof()?.status ? { label: 'Picture of the answer on screen…', action: () => snapshot(curProof()) } : null,
  ].filter(Boolean)); } }, iconEl('plus'), 'Add proof');
  headEl = h('div', { class: 'fnd-head' },
    h('div', { class: 'fnd-line' }, sevSel, titleIn, stateSel),
    h('div', { class: 'fnd-line' }, urlIn, metaEl),
    h('div', { class: 'fnd-line fnd-acts' }, tabSeg, addBtn, h('div', { class: 'spacer' }), statusEl, whoSel.el, runBtn,
      h('button', { class: 'btn sm', onclick: () => flush().then(() => openReport([cur.id])) }, iconEl('download'), 'Report…'),
      h('button', { class: 'btn ghost sm icon', title: 'Delete finding', 'aria-label': 'Delete finding', onclick: () => remove([cur.id]) }, iconEl('trash'))));

  // ---- proof
  proofList = h('div', { class: 'fnd-proofs', tabindex: '0', role: 'listbox', 'aria-label': 'Proofs' });
  const at = (e) => { const el = e.target.closest?.('.fnd-proof'); return el && cur.proofs.find((p) => p.id === +el.dataset.id); };
  proofList.addEventListener('click', (e) => { const p = at(e); if (p) selectProof(p.id); });
  proofList.addEventListener('contextmenu', (e) => { const p = at(e); if (p) { e.preventDefault(); selectProof(p.id); proofMenu(p, e); } });
  proofList.addEventListener('keydown', (e) => {
    const i = cur?.proofs.findIndex((p) => p.id === proof) ?? -1;
    if (i < 0) return;
    const step = { ArrowDown: 1, ArrowUp: -1 }[e.key];
    if (step) {
      e.preventDefault();
      e.stopPropagation();
      if (e.altKey) move(proof, i + step);
      else if (cur.proofs[i + step]) selectProof(cur.proofs[i + step].id);
      proofList.querySelector('.sel')?.scrollIntoView({ block: 'nearest' });
    } else if (e.key === 'Delete') { e.preventDefault(); dropProof(proof); }
  });
  let dragged = null;
  proofList.addEventListener('dragstart', (e) => { const p = at(e); if (!p) return; dragged = p.id; e.dataTransfer.effectAllowed = 'move'; e.dataTransfer.setData('text/plain', p.url); });
  proofList.addEventListener('dragend', () => { dragged = null; mark(null); });
  const mark = (el, after) => proofList.querySelectorAll('.fnd-proof').forEach((x) => { x.classList.toggle('drop-before', x === el && !after); x.classList.toggle('drop-after', x === el && after); });
  const spot = (e) => { const el = e.target.closest?.('.fnd-proof'); if (!el) return null; const r = el.getBoundingClientRect(); return { el, after: e.clientY > r.top + r.height / 2 }; };
  proofList.addEventListener('dragover', (e) => { if (dragged == null) return; e.preventDefault(); const s = spot(e); mark(s?.el, s?.after); });
  proofList.addEventListener('drop', (e) => {
    if (dragged == null) return;
    e.preventDefault();
    e.stopPropagation();
    const s = spot(e);
    const from = cur.proofs.findIndex((p) => p.id === dragged);
    let to = s ? cur.proofs.findIndex((p) => p.id === +s.el.dataset.id) + (s.after ? 1 : 0) : cur.proofs.length;
    if (to > from) to--;
    move(dragged, to);
  });

  captionIn = h('input', { class: 'input sm', placeholder: 'What does this proof show?', 'aria-label': 'Caption', spellcheck: 'false', oninput: () => editProof('caption', captionIn.value) });
  markerIn = h('input', { class: 'input sm mono fnd-val', placeholder: 'Text in the response that proves it', 'aria-label': 'Text in the response that proves it', spellcheck: 'false', oninput: () => editProof('marker', markerIn.value) });
  markerNote = h('span', { class: 'fnd-hint' });
  const useSel = h('button', { class: 'btn ghost sm', title: 'Select the text in the response first', onmousedown: (e) => e.preventDefault(), onclick: () => {
    const s = respPane.editor.selection().text.trim();
    if (!s) return toast('Select the text in the response first', 'info');
    markerIn.value = s.replace(/\s*\n\s*/g, ' ');
    editProof('marker', s);
  } }, 'Use selection');
  markerRow = h('div', { class: 'fnd-line' }, h('span', { class: 'label' }, 'Proven by'), markerIn, markerNote, useSel);
  openHist = h('button', { class: 'btn ghost sm', onclick: () => reveal(curProof().entry) }, iconEl('history'), 'History');
  repBtn = h('button', { class: 'btn ghost sm', onclick: () => view?.request && sendRequestToRepeater(curProof().target, view.request.raw, cur.title) }, iconEl('repeater'), 'Repeater');
  checkEl = h('div', { class: 'fnd-check' });
  const target = () => curProof()?.target || null;
  reqPane = createMessagePane({ title: 'Request', waiting: 'No request to show yet', empty: 'Select a proof', storeKey: 'fnd-req', menu: (e) => viewerMenu(e, { pane: reqPane, kind: 'request', pair: () => respPane, target }) });
  respPane = createMessagePane({ title: 'Response', empty: 'Select a proof', storeKey: 'fnd-resp', renderable: true, menu: (e) => viewerMenu(e, { pane: respPane, kind: 'response', pair: () => reqPane, request: () => reqPane.text(), target }) });
  imgTag = h('img', { alt: 'Picture', class: 'fnd-img' });
  imageEl = h('div', { class: 'fnd-image' }, imgTag);
  panesEl = h('div', { class: 'fnd-panes' }, split([reqPane.el, respPane.el], { dir: 'h', key: 'fnd-msg' }));
  const right = h('div', { class: 'fnd-right' },
    h('div', { class: 'fnd-tools' }, h('div', { class: 'fnd-line' }, h('span', { class: 'label' }, 'Shows'), captionIn, openHist, repBtn), markerRow, checkEl),
    panesEl, imageEl);
  proofView = h('div', { class: 'fnd-proofview' }, split([proofList, right], { dir: 'h', key: 'fnd-proof', initial: 0.24 }));

  // ---- write-up
  guideBtn = h('button', { class: 'btn sm', onclick: fillFromGuide }, iconEl('book'), h('span', {}, ''));
  writeView = h('div', { class: 'fnd-write' }, guideBtn, h('div', { class: 'fnd-parts' }, PARTS.map(([k, label, hint]) => {
    areas[k] = h('textarea', { class: 'textarea fnd-area', placeholder: hint, 'aria-label': label, spellcheck: 'true', oninput: () => { edit(k, areas[k].value); if (k === 'what' || k === 'fix') renderGuide(); } });
    return h('div', { class: `field fnd-part fnd-${k}` }, h('div', { class: 'fnd-part-h' }, h('label', {}, label),
      k === 'steps' ? h('button', { class: 'btn ghost sm', title: 'Add a numbered step for every proof, in order', onclick: stepsFromProofs }, 'From the proofs') : null), areas[k]);
  })));
  detail = h('div', { class: 'card fnd-detail', hidden: true }, headEl, proofView, writeView);
  emptyEl = h('div', { class: 'es-fill' });
  return h('div', { class: 'fnd-main' }, detail, emptyEl);
}

async function pastePicture() {
  try {
    for (const it of await navigator.clipboard.read()) {
      const type = it.types.find((t) => IMAGE.test(t));
      if (type) return addPictures([await it.getType(type)]);
    }
    toast('There is no picture in the clipboard', 'info');
  } catch {
    toast('Press Ctrl+V on this page to add the picture', 'info', 4000);
  }
}

export function init(root) {
  statusFilter = store('findings.status', 'all');
  who = store('findings.who', 'asis');
  const main = split([buildList(), buildDetail()], { dir: 'h', key: 'fnd-main', initial: 0.35, min: 260 });
  root.append(h('div', { class: 'fnd-page' }, main));
  root.addEventListener('paste', (e) => {
    const files = [...(e.clipboardData?.files || [])].filter((f) => f.type.startsWith('image/'));
    if (!files.length || !cur) return;
    e.preventDefault();
    addPictures(files);
  });
  // the page has no field in focus: the paste event goes to the document
  document.addEventListener('paste', (e) => { if (!e.defaultPrevented && shown() && cur && !root.contains(e.target) && !e.target.closest?.('.modal-overlay, input, textarea, .view')) { const f = [...(e.clipboardData?.files || [])].filter((x) => x.type.startsWith('image/')); if (f.length) { e.preventDefault(); addPictures(f); } } });
  const files = (e) => [...(e.dataTransfer?.types || [])].includes('Files') && cur;
  detail.addEventListener('dragover', (e) => { if (files(e)) { e.preventDefault(); detail.classList.add('fnd-drop'); } });
  detail.addEventListener('dragleave', (e) => { if (!detail.contains(e.relatedTarget)) detail.classList.remove('fnd-drop'); });
  detail.addEventListener('drop', (e) => { detail.classList.remove('fnd-drop'); if (files(e)) { e.preventDefault(); e.stopPropagation(); addPictures(e.dataTransfer.files); } });

  render();
  const soon = debounce(load, 60);
  listen('findings:changed', soon);
  listen('project:changed', () => { cur = null; view = null; pending = { id: null, patch: {} }; load(); });
  on('finding:open', (id) => openById(id));
  onProjectFlush(() => { flush(); flushProof(); });
  registerSource('findings', () => (cur ? recentFinding(cur) : null));
  registerKind('finding', {
    view: 'findings',
    resolve: (it) => { const f = list.find((x) => x.id === it.x.id); return f ? recentFinding(f).s : ready ? { gone: 'deleted' } : {}; },
    open: (it) => openById(it.x.id),
  });
  load();
}

async function openById(id, on_ = null) {
  await load();
  const f = list.find((x) => x.id === id);
  if (!f) return toast('That finding was deleted', 'info');
  if (!passes(f)) {
    query = '';
    detail.closest('.fnd-page').querySelector('.fnd-search').value = '';
    sevFilter.clear();
    sevChips.forEach((b) => b.classList.remove('on'));
    statusSel.value = statusFilter = 'all';
    statusSel.dispatchEvent(new Event('change'));
    render();
  }
  table.select(id, true);
  if (on_) setTab(on_);
  if (on_ === 'write') areas.what.focus();
}

export function show() {
  if (!ready) load();
  else if (cur) showProof(); // “Show in History” depends on what is still there
}

export function hide() {
  flush();
  flushProof();
}

export function onKey(e) {
  if ((e.ctrlKey || e.metaKey) && !e.shiftKey && !e.altKey && e.key.toLowerCase() === 'r' && view?.request) {
    e.preventDefault();
    sendRequestToRepeater(curProof().target, view.request.raw, cur.title);
  }
}


export function paletteActions() {
  return [
    { label: 'New finding without a request…', keywords: 'write down vulnerability', action: newFinding },
    ...(list.length ? [
      { label: 'Report of the findings…', keywords: 'export html markdown pdf', action: () => flush().then(() => openReport(chosen())) },
      { label: 'Send the requests of all findings again', keywords: 'retest verify fixed', action: () => again(chosen()) }] : []),
  ];
}
