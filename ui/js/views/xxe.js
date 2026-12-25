// XXE workbench, in three steps like Intruder:
//   1 · Target & XML  — the request (with {{xml}} where the document goes), the document, and what
//                       Belchy reads from it: root, schema, and the fields you can inject into.
//   2 · Payload       — the payload library, what the chosen payload does and proves, the target
//                       file, and the final document (editable) plus the DTD served for blind probes.
//   3 · Results       — every probe sent (one row each, with a verdict), the response, the text of a
//                       generated PDF, and out-of-band callbacks with any exfiltrated data.
// "Try every file" sends the chosen payload once per file in the list, to find one that renders.
import { h, toast, split, parseUrlTarget, debounce, store, save, esc, copyText, statusClass, fmtBytes } from '../util.js';
import * as es from '../emptystate.js';
import { iconEl } from '../icons.js';
import { createEditorPane, createMessagePane } from '../editor.js';
import { invoke, listen } from '../api.js';
import { on, emit } from '../store.js';
import { requestEditorMenu, viewerMenu } from '../menus.js';
import { VTable } from '../vtable.js';
import { CATEGORIES, BY_ID, FILES } from '../xxepayloads.js';
import { analyze, bodyOf, subsetOf, bestInjection, buildXml, buildDtd, usesFile, assess, locateXml, VERDICT_RANK } from '../xmlanalyze.js';

const DEFAULT_REQ = 'POST /upload HTTP/1.1\nHost: example.com\nContent-Type: application/xml\nContent-Length: 0\nConnection: close\n\n{{xml}}';
const SAMPLE_XML = '<?xml version="1.0" encoding="UTF-8"?>\n<order>\n  <item>Widget</item>\n  <note>Leave at the front door</note>\n</order>';
const ENCODINGS = [['utf-8', 'UTF-8'], ['utf-16le', 'UTF-16 LE'], ['utf-16be', 'UTF-16 BE'], ['latin1', 'Latin-1 bytes']];
const WRAPS = [['raw', 'Raw'], ['url', 'URL-encoded'], ['base64', 'Base64'], ['url-base64', 'URL + Base64'], ['json', 'JSON string']];
const KIND_TAG = { expanded: 'green', leak: 'green', callback: 'green', resolves: 'orange', null: 'orange', error: 'orange', blocked: 'red' };

// ---- state
let target = { host: 'example.com', port: 443, tls: true };
let doc = { raw: SAMPLE_XML, body: '', subset: '', info: null, inject: null, where: 'the sample request' };
let selId = store('xxe-payload', 'detect:internal');
let rows = [];
let seq = 0;
let running = false;
let stopFlag = false;
let oobOn = false;
let hits = [];
let step = 'source';
let respSide = 'response';

// ---- elements
let schemeSel, hostIn, portIn, sendBtn, stopBtn, statusEl, stepSeg, resultBadge, subviews;
let reqPane, xmlPane, structEl, fieldsTable, fieldsCount;
let payloadListEl, infoEl, osSel, fileSel, injectSel, encSel, wrapSel, fileOpt, injectOpt, finalPane, dtdPane, dtdWrap, tryFilesBtn, runCatBtn;
let table, countEl, respPane, textPane, hitsEl, sideSeg;

// ---------------------------------------------------------------- target

function readTarget() {
  const parsed = parseUrlTarget(hostIn.value.trim());
  if (parsed) { target = parsed; renderTarget(); }
  else target = { host: hostIn.value.trim(), tls: schemeSel.value === 'https', port: parseInt(portIn.value, 10) || (schemeSel.value === 'https' ? 443 : 80) };
}
function renderTarget() { schemeSel.value = target.tls ? 'https' : 'http'; hostIn.value = target.host; portIn.value = target.port; }

// ---------------------------------------------------------------- steps

function setStep(s) {
  step = s;
  stepSeg.querySelectorAll('button').forEach((b) => b.classList.toggle('on', b.dataset.s === s));
  subviews.forEach((sv) => sv.classList.toggle('active', sv.dataset.s === s));
  if (s === 'results') table.schedule();
  if (s === 'source') fieldsTable.schedule();
}

// ---------------------------------------------------------------- step 1: request + document

/**
 * Takes a request (History / Repeater / a paste) or a bare document. The XML the request carries
 * (raw body, multipart file, form field, JSON string — plain or base64) becomes the document, its
 * place in the request becomes {{xml}}, and the body wrap is set to match.
 */
function loadFromRequest(text) {
  const t = String(text || '').replace(/\r\n/g, '\n');
  const loc = locateXml(t);
  if (loc) {
    reqPane.editor.value = loc.template;
    if (loc.xml != null) {
      xmlPane.editor.value = loc.xml.trim();
      wrapSel.value = loc.wrap;
      wrapSel.dispatchEvent(new Event('change'));
    }
    doc.where = loc.where;
    analyzeDoc();
    return;
  }
  if (/^[A-Z]+\s+\S+\s+HTTP\/[\d.]+/i.test(t)) {
    reqPane.editor.value = t;
    doc.where = null;
    renderStructure();
    toast('No XML found in this request: put {{xml}} where the document goes', 'warn', 5000);
    return;
  }
  if (/^\s*﻿?\s*</.test(t)) {
    xmlPane.editor.value = t.trim();
    if (!/\{\{xml\}\}/.test(reqPane.editor.value)) reqPane.editor.value = DEFAULT_REQ;
    analyzeDoc();
  } else reqPane.editor.value = t;
}

function analyzeDoc() {
  doc.raw = xmlPane.editor.value;
  doc.body = bodyOf(doc.raw);
  doc.subset = subsetOf(doc.raw);
  doc.info = analyze(doc.raw);
  const prev = doc.inject;
  if (!prev || !doc.info.elements.some((e) => e.leaf && e.tag === prev.tag && e.index === prev.index)) doc.inject = bestInjection(doc.info.elements);
  renderStructure();
  renderInjectOptions();
  rebuild();
}

function renderStructure() {
  const i = doc.info;
  structEl.textContent = '';
  if (!i) return;
  const kv = (k, v, cls = '', title = '') => structEl.append(h('div', { class: 'xxe-kv' }, h('span', { class: 'xxe-k' }, k), h('span', { class: `xxe-v ${cls}`, title: title || (typeof v === 'string' ? v : '') }, v)));
  const marked = /\{\{xml\}\}/.test(reqPane.editor.value);
  kv('Location', marked ? (doc.where || 'where you put {{xml}}') : 'no {{xml}} in the request yet', marked ? '' : 'bad');
  kv('Well-formed', i.ok ? 'yes' : (i.error || 'no'), i.ok ? 'ok' : 'bad');
  if (i.root) kv('Root', i.root, 'mono', i.rootNs ? `namespace ${i.rootNs}` : '');
  if (i.rootNs) kv('Namespace', i.rootNs, 'mono');
  kv('Encoding', i.encoding || 'not declared (UTF-8)', 'mono');
  kv('DOCTYPE', i.hasDoctype ? `present${i.entities.length ? ` · ${i.entities.map((e) => (e.param ? '%' : '') + e.name).join(', ')}` : ''}` : 'none', i.hasDoctype ? 'warn' : '');
  if (i.schemaLocation) kv('Schema', i.schemaLocation, 'mono');
  const leaves = i.elements.filter((e) => e.leaf);
  kv('Fields', `${leaves.length} (${leaves.filter((e) => e.printed).length} look printed ★)`);
  const notes = [];
  if (i.hasDoctype) notes.push(`The document already carries a DOCTYPE: the parser accepts DTDs at least for this endpoint.${doc.subset ? ' Its own declarations are kept in every payload.' : ''}`);
  if (i.schemaLocation) notes.push('xsi:schemaLocation is set: point it at your listener to test schema fetching (SSRF) without any DOCTYPE.');
  if (/^[a-zA-Z]:\\|\\\\/.test(i.schemaLocation || '')) notes.push('The schema path is a Windows path from the tool that produced this file.');
  if (i.rootNs) notes.push('Payloads keep your root element and its namespaces, so the document still validates.');
  for (const n of notes) structEl.append(h('div', { class: 'xxe-note' }, n));
  fieldsTable.setData(leaves.map((e, k) => ({ ...e, id: `${e.tag}#${e.index}`, k })));
  fieldsCount.textContent = `${leaves.length}`;
  markInjectRow();
}

function markInjectRow() {
  if (doc.inject) fieldsTable.select(`${doc.inject.tag}#${doc.inject.index}`);
}

function setInject(tag, index) {
  doc.inject = (doc.info?.elements || []).find((e) => e.leaf && e.tag === tag && e.index === index) || doc.inject;
  injectSel.value = `${tag}#${index}`;
  markInjectRow();
  rebuild();
}

function renderInjectOptions() {
  injectSel.textContent = '';
  for (const e of (doc.info?.elements || []).filter((x) => x.leaf)) {
    const short = e.path.split(' › ').slice(-2).join(' › ');
    injectSel.append(h('option', { value: `${e.tag}#${e.index}`, title: e.path }, `${e.printed ? '★ ' : ''}${short}${e.value ? `  =  ${e.value.slice(0, 24)}` : ''}`));
  }
  if (doc.inject) injectSel.value = `${doc.inject.tag}#${doc.inject.index}`;
}

// ---------------------------------------------------------------- step 2: payload

function renderPayloadList() {
  payloadListEl.textContent = '';
  for (const cat of CATEGORIES) {
    payloadListEl.append(h('div', { class: 'xxe-cat', title: cat.hint }, cat.name));
    for (const p of cat.payloads) {
      const id = `${cat.id}:${p.id}`;
      payloadListEl.append(h('div', { class: 'xxe-p' + (id === selId ? ' sel' : ''), 'data-id': id, title: p.desc, onclick: () => selectPayload(id) },
        h('span', { class: 'xxe-p-n' }, p.name),
        p.oob ? h('span', { class: 'tag xxe-oob', title: 'Needs the OOB listener' }, 'OOB') : null));
    }
  }
}

function selectPayload(id) {
  if (!BY_ID[id]) id = 'detect:internal';
  selId = id;
  save('xxe-payload', id);
  payloadListEl.querySelectorAll('.xxe-p').forEach((el) => el.classList.toggle('sel', el.dataset.id === id));
  rebuild();
}

const selected = () => BY_ID[selId] || BY_ID['detect:internal'];
/** What buildXml needs from the loaded document. */
const docArgs = (file) => ({ root: doc.info?.root, body: doc.body, file, inject: doc.inject, subset: doc.subset });
const catOf = (p) => CATEGORIES.find((c) => c.id === p.cat);

function rebuild() {
  if (!finalPane) return;
  const p = selected();
  const file = fileSel.value;
  finalPane.editor.value = buildXml(p, docArgs(file));
  const dtd = buildDtd(p, file);
  dtdWrap.hidden = !dtd;
  if (dtd) dtdPane.editor.value = dtd;
  // controls that don't apply to this payload are greyed out, not hidden (the layout stays put)
  fileOpt.classList.toggle('off', !usesFile(p));
  injectOpt.classList.toggle('off', p.inject == null || !injectSel.options.length);
  tryFilesBtn.disabled = !usesFile(p);
  renderInfo();
}

function renderInfo() {
  const p = selected();
  const cat = catOf(p);
  infoEl.textContent = '';
  const proof = p.marker ? `the marker "${p.marker}" appears in the response or the PDF`
    : p.oob ? 'a callback arrives on the OOB listener (Results › Out-of-band)'
      : p.cat === 'break' ? 'an error that names the parser, the PDF engine or file paths'
        : usesFile(p) ? 'the file content shows in the response or the PDF text' : 'the server reaches the URL';
  const chips = [];
  if (p.oob) {
    chips.push(oobOn
      ? h('span', { class: 'tag green', title: 'Belchy serves the DTD and records the callback' }, 'OOB listener on')
      : h('span', { class: 'xxe-oobwarn' }, h('span', { class: 'tag red' }, 'OOB listener off'),
        h('button', { class: 'btn ghost sm', onclick: openOobSettings }, 'Turn it on')));
  }
  if (usesFile(p)) chips.push(h('span', { class: 'tag' }, `reads ${fileSel.value.length > 46 ? fileSel.value.slice(0, 46) + '…' : fileSel.value}`));
  if (p.inject != null && doc.inject) chips.push(h('span', { class: 'tag' }, `in <${doc.inject.tag}>`));
  infoEl.append(
    h('div', { class: 'xxe-info-top' },
      h('span', { class: 'xxe-info-cat' }, cat ? cat.name : ''),
      h('span', { class: 'xxe-info-name' }, p.name),
      h('div', { class: 'spacer' }), tryFilesBtn, runCatBtn),
    h('div', { class: 'xxe-info-desc' }, p.desc),
    h('div', { class: 'xxe-info-proof' }, h('span', {}, h('b', {}, 'Proof: '), proof), ...chips));
}

function openOobSettings() {
  emit('navigate', 'settings');
  setTimeout(() => document.getElementById('oob')?.scrollIntoView({ block: 'start', behavior: 'smooth' }), 250);
}

function fillFiles() {
  fileSel.textContent = '';
  for (const grp of FILES[osSel.value]) {
    const og = h('optgroup', { label: grp.group });
    for (const [uri, label] of grp.items) og.append(h('option', { value: uri, title: label }, `${uri}   —   ${label}`));
    fileSel.append(og);
  }
}

const allFiles = () => FILES[osSel.value].flatMap((g) => g.items.map(([uri]) => uri)).filter((u) => !/ATTACKER/.test(u));

// ---------------------------------------------------------------- sending

function checkReady() {
  readTarget();
  if (!target.host) { toast('Set the target host', 'warn'); return false; }
  if (!/\{\{xml\}\}/.test(reqPane.editor.value)) {
    toast('Put {{xml}} in the request where the document goes', 'warn');
    setStep('source');
    reqPane.editor.focus?.();
    return false;
  }
  return true;
}

async function sendOne({ pid, file, xml, dtd }) {
  const p = BY_ID[pid];
  const req = { target, text: reqPane.editor.value, xml, encoding: encSel.value, wrap: wrapSel.value, dtd: dtd || null };
  const row = { id: ++seq, n: seq, pid, name: p.name, file: usesFile(p) ? file : '', xml, dtd, inject: p.inject != null && doc.inject ? doc.inject.tag : '' };
  try {
    row.r = await invoke('xxe_send', { req });
  } catch (e) {
    // refused before anything left Belchy (no target, OOB listener off…)
    row.r = { error: String(e), text: '', notSent: true };
  }
  row.status = row.r.status || 0;
  row.size = row.r.size || 0;
  row.ms = row.r.ms || 0;
  row.token = row.r.token || null;
  row.v = assess(row.r, p);
  const hit = row.token && hits.find((x) => x.token === row.token);
  if (hit) markCallback(row, hit);
  return row;
}

/** Sends a list of probes one after another (Stop ends it after the current one). */
async function run(items, label) {
  if (running || !items.length) return;
  if (!checkReady()) return;
  const oobNeeded = items.filter((it) => /\{\{(oob|dtd)\}\}/.test(`${it.xml}${it.dtd || ''}`)).length;
  if (oobNeeded && !oobOn) {
    const action = { label: 'Turn it on', onClick: openOobSettings };
    if (oobNeeded === items.length) return toast('This payload calls back to Belchy: turn on the OOB listener first', 'warn', 6000, action);
    toast(`${oobNeeded} of these payloads need the OOB listener, which is off: they will be listed as Not sent`, 'warn', 6000, action);
  }
  running = true;
  stopFlag = false;
  table.refreshEmpty();
  sendBtn.hidden = true;
  stopBtn.hidden = false;
  tryFilesBtn.disabled = runCatBtn.disabled = true;
  setStep('results');
  const first = rows.length;
  try {
    for (let i = 0; i < items.length && !stopFlag; i++) {
      statusEl.textContent = items.length > 1 ? `${label} · ${i + 1} / ${items.length}` : 'Sending…';
      const row = await sendOne(items[i]);
      rows.push(row);
      table.setData(rows);
      if (i === 0) showRow(row);
      updateBadge();
    }
  } finally {
    running = false;
    sendBtn.hidden = false;
    stopBtn.hidden = true;
    runCatBtn.disabled = false;
    tryFilesBtn.disabled = !usesFile(selected());
  }
  const batch = rows.slice(first);
  const best = batch.reduce((a, b) => ((VERDICT_RANK[b.v.kind] || 0) > (VERDICT_RANK[a.v.kind] || 0) ? b : a), batch[0]);
  if (best) { table.select(best.id); showRow(best); table.scrollTo(rows.indexOf(best)); }
  const good = batch.filter((r) => ['leak', 'expanded', 'callback'].includes(r.v.kind)).length;
  const sent = batch.filter((r) => !r.r.notSent).length;
  const skipped = batch.length - sent;
  statusEl.textContent = `${sent} sent${skipped ? ` · ${skipped} not sent` : ''}${stopFlag ? ' (stopped)' : ''}${good ? ` · ${good} with proof` : ''}`;
  if (batch.some((r) => r.token)) pollHits();
}

function sendSelected() {
  const p = selected();
  run([{ pid: selId, file: fileSel.value, xml: finalPane.editor.value, dtd: p.dtd ? dtdPane.editor.value : null }], 'Send');
}

function tryEveryFile() {
  const p = selected();
  const files = allFiles();
  run(files.map((file) => ({ pid: selId, file, xml: buildXml(p, docArgs(file)), dtd: buildDtd(p, file) })), `${p.name} × ${files.length} files`);
}

function runCategory() {
  const p = selected();
  const cat = catOf(p);
  const file = fileSel.value;
  const items = cat.payloads.map((q) => {
    const full = BY_ID[`${cat.id}:${q.id}`];
    return { pid: `${cat.id}:${q.id}`, file, xml: buildXml(full, docArgs(file)), dtd: buildDtd(full, file) };
  });
  run(items, cat.name);
}

// ---------------------------------------------------------------- step 3: results

function updateBadge() {
  resultBadge.hidden = !rows.length;
  resultBadge.textContent = String(rows.length);
  resultBadge.classList.toggle('good', rows.some((r) => ['leak', 'expanded', 'callback'].includes(r.v.kind)));
  countEl.textContent = rows.length ? `${rows.length} probe${rows.length === 1 ? '' : 's'}` : '';
}

let shown = null;
function showRow(row) {
  shown = row;
  if (!row) { respPane.setTitle(''); respPane.setEmpty('Pick a probe'); textPane.setEmpty('Decoded response / PDF text appears here'); return; }
  showSide(respSide);
  const r = row.r;
  if (r.error && !r.response) textPane.setEmpty(r.error, true);
  else {
    const title = r.pdf ? `PDF text${r.producer ? ` · ${r.producer}` : ''}` : 'Response body (decoded)';
    textPane.setMessage(plainView(r.text || '(empty body)'), { title, animate: false });
    const needle = (row.v.kind === 'expanded' && BY_ID[row.pid].marker) || leakNeedle(r.text);
    textPane.setSearch?.(needle || '', { scroll: !!needle });
  }
}

function showSide(side) {
  respSide = side;
  sideSeg.querySelectorAll('button').forEach((b) => b.classList.toggle('on', b.dataset.m === side));
  const row = shown;
  if (!row) { respPane.setTitle(''); respPane.setEmpty('Pick a probe'); return; }
  const r = row.r;
  if (side === 'request') {
    if (r.request) respPane.setMessage(r.request, { title: `Request sent · #${row.n} ${row.name}`, animate: false });
    else respPane.setEmpty(r.error || 'Not sent', true);
  } else if (r.response) {
    respPane.setMessage(r.response, { title: `Response · ${r.status} · ${r.ms} ms · ${fmtBytes(r.size)}`, reflectFrom: r.request?.raw, animate: false });
  } else respPane.setEmpty(r.error || 'No response', true);
}

function leakNeedle(text) {
  const m = /root:[^:\n]*:0:0:|\[fonts\]|\[extensions\]|Linux version|BEGIN [A-Z ]*PRIVATE KEY|<connectionStrings|FileNotFoundException|No such file or directory|null/.exec(text || '');
  return m ? m[0] : null;
}

const plainView = (s) => ({ raw: s, pretty: s, b64: '', size: s.length, truncated: false, notes: [] });

function exportResults() {
  if (!rows.length) return toast('Nothing to export yet', 'info');
  const lines = rows.map((r) => [r.n, r.name, r.file, r.status, r.size, r.ms, r.v.label, r.v.detail].map((x) => `"${String(x ?? '').replace(/"/g, '""')}"`).join(','));
  copyText(['#,payload,file,status,length,ms,verdict,detail', ...lines].join('\n'));
  toast('Results copied as CSV', 'ok', 1800);
}

// ---------------------------------------------------------------- out-of-band

function markCallback(row, hit) {
  const leak = decodeLeak(hit.path);
  row.v = { kind: 'callback', label: leak ? 'Exfiltrated' : 'Callback', detail: leak ? leak.slice(0, 200) : `${hit.method} ${hit.path} from ${hit.remote}` };
}

async function pollHits(n = 0) {
  const toks = rows.map((r) => r.token).filter(Boolean);
  if (!toks.length) return;
  try { applyHits(await invoke('xxe_hits', { tokens: toks })); } catch { /* */ }
  if (n < 5) setTimeout(() => pollHits(n + 1), 1500);
}

function applyHits(list) {
  hits = list;
  let changed = false;
  for (const row of rows) {
    if (!row.token || row.v.kind === 'callback') continue;
    const hit = [...hits].reverse().find((x) => x.token === row.token && /[?&]x=/.test(x.path)) || hits.find((x) => x.token === row.token && !/\.dtd(\?|$)/.test(x.path)) || hits.find((x) => x.token === row.token);
    if (hit) { markCallback(row, hit); changed = true; }
  }
  if (changed) { table.refresh(); updateBadge(); if (shown) showRow(shown); }
  renderHits();
}

function renderHits() {
  hitsEl.textContent = '';
  if (!hits.length) {
    hitsEl.append(es.note(oobOn ? es.idle('No callbacks yet', 'Blind probes (OOB) show up here, with any data they carried.') : es.done('The OOB listener is off', 'Blind probes cannot call back.'), 'sm'));
    return;
  }
  for (const i of [...hits].reverse().slice(0, 60)) {
    const row = rows.find((r) => r.token === i.token);
    const leak = decodeLeak(i.path);
    hitsEl.append(h('div', { class: 'xxe-hit' },
      h('span', { class: 'xxe-hit-n' }, row ? `#${row.n}` : ''),
      h('span', { class: 'xxe-hit-m' }, i.method),
      h('span', { class: 'xxe-hit-p', title: i.path }, /\.dtd(\?|$)/.test(i.path) ? `${i.path}  (DTD fetched)` : i.path),
      h('span', { class: 'xxe-hit-r' }, i.remote),
      leak ? h('div', { class: 'xxe-hit-leak', title: 'Data carried by the callback' }, leak) : null));
  }
}

function decodeLeak(path) {
  const m = /[?&]x=([^&]*)/.exec(path || '');
  if (!m || !m[1]) return null;
  try { return decodeURIComponent(m[1].replace(/\+/g, ' ')).trim().slice(0, 2000); } catch { return m[1]; }
}

async function refreshOob() {
  try { const s = await invoke('oob_status'); oobOn = !!(s.enabled && s.listening); } catch { oobOn = false; }
  renderInfo();
  renderHits();
}

// ---------------------------------------------------------------- export payload files

async function exportAll() {
  const file = fileSel.value;
  const files = CATEGORIES.flatMap((cat) => cat.payloads.map((q) => {
    const p = BY_ID[`${cat.id}:${q.id}`];
    return { name: `${cat.id}-${q.id}`, xml: buildXml(p, docArgs(file)), encoding: encSel.value, dtd: buildDtd(p, file) };
  }));
  const index = CATEGORIES.flatMap((c) => c.payloads.map((q) => `${`${c.id}-${q.id}`.padEnd(30)}${q.name}`)).join('\n');
  try {
    const msg = await invoke('xxe_export', { files, index: `XXE payloads built from your document (root <${doc.info?.root || '?'}>, file ${file}).\nReplace {{oob}} / {{dtd}} with your own listener, and ATTACKER with your host.\n\n${index}\n` });
    if (msg) toast(`Saved ${msg}`, 'ok', 5000);
  } catch (e) { toast(String(e), 'error'); }
}

// ---------------------------------------------------------------- UI

export function init(root) {
  // toolbar: steps · send · target · status
  resultBadge = h('span', { class: 'seg-badge', hidden: true });
  stepSeg = h('div', { class: 'seg seg-lg' },
    h('button', { 'data-s': 'source', onclick: () => setStep('source'), title: 'The request, the XML document and its structure' }, iconEl('xml'), '1 · Target & XML'),
    h('button', { 'data-s': 'build', onclick: () => setStep('build'), title: 'Choose the payload, the file to read and the field to inject into' }, iconEl('wand'), '2 · Payload'),
    h('button', { 'data-s': 'results', onclick: () => setStep('results'), title: 'Every probe sent, with its verdict and response' }, iconEl('list'), '3 · Results', resultBadge));
  sendBtn = h('button', { class: 'btn primary', onclick: sendSelected, title: 'Send the payload shown in step 2 (Ctrl+Enter)' }, iconEl('send'), h('span', {}, 'Send'));
  stopBtn = h('button', { class: 'btn danger', hidden: true, onclick: () => { stopFlag = true; statusEl.textContent = 'Stopping…'; } }, iconEl('stop'), h('span', {}, 'Stop'));
  schemeSel = h('select', { class: 'select', onchange: readTarget }, h('option', { value: 'https' }, 'https'), h('option', { value: 'http' }, 'http'));
  hostIn = h('input', { class: 'input host', placeholder: 'host, or paste a URL', spellcheck: 'false', onchange: readTarget });
  portIn = h('input', { class: 'input port', type: 'number', min: '1', max: '65535', onchange: readTarget });
  statusEl = h('span', { class: 'xxe-status' });
  const toolbar = h('div', { class: 'toolbar' },
    stepSeg, h('div', { class: 'sep' }), sendBtn, stopBtn,
    h('span', { class: 'label' }, 'Target'), h('div', { class: 'target' }, schemeSel, hostIn, portIn),
    h('div', { class: 'spacer' }), statusEl);

  // ---- step 1
  reqPane = createEditorPane({ title: 'Request', storeKey: 'xxe-req', placeholder: 'Paste a request, or send one here from History (right-click › Send to XXE workbench)', menu: (e) => requestEditorMenu(e, { editor: reqPane.editor, getTarget: () => { readTarget(); return target; } }) });
  reqPane.editor.value = DEFAULT_REQ;
  // pasting a whole request replaces the editor (and pulls the XML out), wherever the caret was
  reqPane.editor.el.addEventListener('paste', (e) => {
    const txt = (e.clipboardData && e.clipboardData.getData('text')) || '';
    if (/^[A-Z]+\s+\S+\s+HTTP\/[\d.]+/i.test(txt.trimStart())) {
      e.preventDefault();
      loadFromRequest(txt.trimStart());
    }
  });
  reqPane.editor.el.addEventListener('input', debounce(() => { if (doc.info) renderStructure(); }, 300));
  reqPane.setMeta(h('span', { class: 'faint' }, h('code', { class: 'xxe-code' }, '{{xml}}'), ' marks where the document goes'));

  xmlPane = createEditorPane({ title: 'XML document', mode: 'code:xml', storeKey: 'xxe-xml' });
  xmlPane.editor.value = SAMPLE_XML;
  xmlPane.editor.el.addEventListener('input', debounce(analyzeDoc, 300));

  structEl = h('div', { class: 'xxe-struct' });
  fieldsCount = h('span', { class: 'seg-badge' });
  fieldsTable = new VTable({
    storeKey: 'xxe-fields',
    empty: es.idle('No fields yet', 'Paste an XML document to see its fields.'),
    rowClass: (r) => (doc.inject && r.tag === doc.inject.tag && r.index === doc.inject.index ? 'xxe-injrow' : ''),
    onSelect: (r) => setInject(r.tag, r.index),
    columns: [
      { key: 'printed', label: '★', width: 38, html: (r) => (r.printed ? '<span class="xxe-star" title="Looks printed on the output">★</span>' : '') },
      { key: 'tag', label: 'Field', width: 150, cls: 'mono', get: (r) => r.tag + (r.index ? ` [${r.index}]` : ''), title: (r) => r.path },
      { key: 'value', label: 'Value', width: 260, cls: 'mono', title: (r) => r.value },
      { key: 'type', label: 'Type', width: 64, cls: (r) => `xxe-type ${r.type}` },
    ],
  });
  const structCard = h('div', { class: 'card xxe-struct-card' },
    h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Structure')),
    structEl,
    h('div', { class: 'xxe-subhead' }, h('span', {}, 'Fields'), fieldsCount, h('span', { class: 'faint' }, 'click one to inject the payload there')),
    fieldsTable.el);
  const sourceView = h('div', { class: 'subview', 'data-s': 'source' },
    split([split([reqPane.el, xmlPane.el], { dir: 'v', key: 'xxe-src-l', initial: 0.42 }), structCard], { dir: 'h', key: 'xxe-src', initial: 0.58 }));

  // ---- step 2
  payloadListEl = h('div', { class: 'xxe-plist' });
  const libCard = h('div', { class: 'card xxe-lib' }, h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Payloads')), payloadListEl);

  infoEl = h('div', { class: 'xxe-info' });
  osSel = h('select', { class: 'select sm', onchange: () => { fillFiles(); rebuild(); } }, h('option', { value: 'linux' }, 'Linux'), h('option', { value: 'windows' }, 'Windows'));
  fileSel = h('select', { class: 'select sm xxe-filesel', onchange: rebuild });
  injectSel = h('select', { class: 'select sm xxe-injsel', onchange: () => { const [tag, idx] = injectSel.value.split('#'); setInject(tag, +idx); } });
  encSel = h('select', { class: 'select sm xxe-encsel', title: 'UTF-16 slips past keyword filters; Latin-1 bytes break a UTF-8 parser on purpose' }, ENCODINGS.map(([v, l]) => h('option', { value: v }, l)));
  wrapSel = h('select', { class: 'select sm xxe-wrapsel', title: 'How the request carries the XML' }, WRAPS.map(([v, l]) => h('option', { value: v }, l)));
  fillFiles();
  fileOpt = h('label', { class: 'xxe-opt' }, h('span', {}, 'File'), osSel, fileSel);
  injectOpt = h('label', { class: 'xxe-opt' }, h('span', {}, 'Inject into'), injectSel);
  tryFilesBtn = h('button', { class: 'btn sm', onclick: tryEveryFile, title: 'Send this payload once per file in the list, to find one that renders (empty / null means: try another file)' }, iconEl('repeat'), h('span', {}, 'Try every file'));
  runCatBtn = h('button', { class: 'btn sm', onclick: runCategory, title: 'Send every payload of this category' }, iconEl('play'), h('span', {}, 'Run category'));
  const optRow = h('div', { class: 'xxe-optrow' }, fileOpt, injectOpt,
    h('label', { class: 'xxe-opt' }, h('span', {}, 'Encoding'), encSel),
    h('label', { class: 'xxe-opt' }, h('span', {}, 'Body'), wrapSel));

  finalPane = createEditorPane({ title: 'Payload document', mode: 'code:xml', storeKey: 'xxe-final' });
  finalPane.setMeta(h('span', { class: 'faint' }, 'edit freely before Send'));
  finalPane.headRight.append(
    h('button', { class: 'btn ghost sm', title: 'Copy the payload document', onclick: () => { copyText(finalPane.editor.value); toast('Payload copied', 'ok', 1400); } }, iconEl('copy')),
    h('button', { class: 'btn ghost sm', title: 'Write every payload, built from your document, to a folder', onclick: exportAll }, iconEl('download'), h('span', {}, 'Export all')));
  dtdPane = createEditorPane({ title: 'DTD served by Belchy', mode: 'code:xml', storeKey: 'xxe-dtd' });
  dtdPane.setMeta(h('span', { class: 'faint' }, '{{oob}} becomes your callback URL'));
  dtdWrap = h('div', { class: 'xxe-dtd', hidden: true }, dtdPane.el);
  const buildRight = h('div', { class: 'xxe-build' }, infoEl, optRow, h('div', { class: 'xxe-docs' }, finalPane.el, dtdWrap));
  const buildView = h('div', { class: 'subview', 'data-s': 'build' }, split([libCard, buildRight], { dir: 'h', key: 'xxe-build', initial: 0.24 }));

  // ---- step 3
  countEl = h('span', { class: 'faint' });
  table = new VTable({
    storeKey: 'xxe-results',
    empty: () => (running ? es.busy() : es.idle('Not started yet', 'Pick a payload in step 2, then press Send or Try every file. Every probe is listed here.', 'xml')),
    onSelect: (r) => showRow(r),
    rowClass: (r) => `xxe-v-${r.v.kind}`,
    columns: [
      { key: 'n', label: '#', width: 44, align: 'right' },
      { key: 'name', label: 'Payload', width: 230, title: (r) => r.name },
      { key: 'file', label: 'File', width: 260, cls: 'mono', title: (r) => r.file },
      { key: 'status', label: 'Status', width: 68, html: (r) => (r.status ? `<span class="${statusClass(r.status)}">${r.status}</span>` : '<span class="faint">—</span>') },
      { key: 'size', label: 'Length', width: 72, align: 'right', get: (r) => (r.size ? r.size : '') },
      { key: 'ms', label: 'ms', width: 56, align: 'right' },
      { key: 'verdict', label: 'Verdict', width: 420, sortGet: (r) => -(VERDICT_RANK[r.v.kind] || 0), html: (r) => `<span class="tag ${KIND_TAG[r.v.kind] || ''}">${esc(r.v.label)}</span> <span class="faint">${esc(r.v.detail)}</span>`, title: (r) => r.v.detail },
    ],
  });
  const resultsCard = h('div', { class: 'card xxe-results' },
    h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Probes'), countEl, h('div', { class: 'spacer' }),
      h('button', { class: 'btn ghost sm', title: 'Copy the table as CSV', onclick: exportResults }, iconEl('copy'), h('span', {}, 'CSV')),
      h('button', { class: 'btn ghost sm', onclick: () => { rows = []; shown = null; table.setData(rows); updateBadge(); showRow(null); statusEl.textContent = ''; } }, 'Clear')),
    table.el);

  respPane = createMessagePane({ title: 'Response', empty: 'Pick a probe', storeKey: 'xxe-resp', renderable: true, menu: (e) => viewerMenu(e, { pane: respPane, kind: respSide === 'request' ? 'request' : 'response', target: () => target }) });
  sideSeg = h('div', { class: 'seg xxe-side', title: 'Show the response, or the exact request that was sent' },
    h('button', { 'data-m': 'response', class: 'on', onclick: () => showSide('response') }, 'Response'),
    h('button', { 'data-m': 'request', onclick: () => showSide('request') }, 'Request'));
  const respHead = respPane.el.querySelector('.pane-head');
  respHead.insertBefore(sideSeg, respHead.firstChild);
  textPane = createMessagePane({ title: 'Response text', waiting: 'No response yet', empty: 'Decoded response / PDF text appears here', storeKey: 'xxe-text', menu: (e) => viewerMenu(e, { pane: textPane, kind: 'response' }) });
  table.link(respPane, textPane);
  hitsEl = h('div', { class: 'xxe-hits' });
  const hitsCard = h('div', { class: 'card xxe-hits-card' }, h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Out-of-band')), hitsEl);
  const detail = split([respPane.el, split([textPane.el, hitsCard], { dir: 'v', key: 'xxe-tx', initial: 0.64 })], { dir: 'h', key: 'xxe-detail', initial: 0.5 });
  const resultsView = h('div', { class: 'subview', 'data-s': 'results' }, split([resultsCard, detail], { dir: 'v', key: 'xxe-res', initial: 0.36 }));

  subviews = [sourceView, buildView, resultsView];
  root.append(toolbar, h('div', { class: 'subviews' }, sourceView, buildView, resultsView));
  root.addEventListener('keydown', (e) => { if (e.ctrlKey && e.key === 'Enter' && !running) { e.preventDefault(); sendSelected(); } });

  renderTarget();
  renderPayloadList();
  analyzeDoc();
  selectPayload(selId);
  showRow(null);
  setStep('source');
  refreshOob();
  listen('oob:status', (s) => { oobOn = !!(s && s.enabled && s.listening); renderInfo(); renderHits(); });
  listen('oob:hit', (hit) => { if (rows.some((r) => r.token === hit.token)) applyHits([...hits, hit]); });

  on('send:xxe', ({ target: t, text }) => {
    if (t) { target = { ...t }; renderTarget(); }
    if (text) loadFromRequest(text);
    setStep('source');
  });
}

export function show() { refreshOob(); }
