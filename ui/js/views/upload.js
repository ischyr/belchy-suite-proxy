// File upload tester, in three steps like Intruder:
//   1 · Request — the upload request with {{filename}} / {{ctype}} / {{file}} on the file part (placed
//                 automatically on a multipart request), the original file kept byte-exact as the
//                 sample, and where uploaded files are served (learnt from a baseline upload, or set).
//   2 · Matrix  — payload families (PHP, JSP, ASP, ASP.NET, SSI, CGI; HTML, SVG, XML, PDF) × filename
//                 tricks × Content-Type × magic bytes, plus ../ filenames and .htaccess / web.config
//                 chains; every probe listed before anything is sent.
//   3 · Results — per probe: accepted or rejected, where it was found, what it is served as, and the
//                 verdict (executed, stored XSS, traversal, …) with the upload and fetch exchanges.
import { h, toast, split, parseUrlTarget, store, save, esc, copyText, statusClass, fmtBytes, contextMenu, originOf } from '../util.js';
import * as es from '../emptystate.js';
import { iconEl } from '../icons.js';
import { createEditorPane, createMessagePane } from '../editor.js';
import { invoke } from '../api.js';
import { on } from '../store.js';
import { requestEditorMenu, viewerMenu } from '../menus.js';
import { VTable } from '../vtable.js';
import { sendRequestToRepeater } from '../actions.js';
import { startJob } from '../jobs.js';
import {
  toTemplate, hasMarkers, render, buildProbes, runUploads, FAMILIES, TRICKS, CTYPES, MAGICS, RANK, extOf,
  toB64, fromB64, bytesToLatin1, latin1ToBytes, urlsWith,
} from '../uploadlab.js';

const DEFAULT_REQ = 'POST /upload HTTP/1.1\nHost: example.com\nContent-Type: multipart/form-data; boundary=----BelchyBoundary\nConnection: close\n\n------BelchyBoundary\nContent-Disposition: form-data; name="file"; filename="{{filename}}"\nContent-Type: {{ctype}}\n\n{{file}}\n------BelchyBoundary--\n';
const KIND_TAG = { exec: 'red', config: 'red', traversal: 'red', xss: 'red', sniff: 'orange', pdf: 'orange', source: 'orange', stored: '', accepted: '', rewritten: '', notfound: '', rejected: 'faint', error: 'faint' };
const ISSUE = {
  exec: ['critical', (r) => `Unrestricted file upload: code execution (.${r.ext})`],
  config: ['critical', (r) => `File upload: ${r.trick} upload enables code execution`],
  traversal: ['high', () => 'File upload: path traversal in the filename'],
  xss: ['high', (r) => `Stored XSS through an uploaded ${r.family.toUpperCase()} file`],
  sniff: ['medium', () => 'Uploaded files served without Content-Type or nosniff'],
  pdf: ['low', () => 'Uploaded PDF with JavaScript served inline'],
  source: ['low', (r) => `Dangerous file type accepted and served (.${r.ext})`],
};
const dec = new TextDecoder('utf-8');
const enc = new TextEncoder();
const plainView = (s) => ({ raw: s, pretty: s, b64: '', size: s.length, truncated: false, notes: [] });
const showName = (n) => String(n).replace(/\u0000/g, '␀');

let opts = store('upl-opts', {
  families: ['php', 'jsp', 'asp', 'aspx', 'html', 'svg'], exts: 'alt', tricks: ['plain', 'case', 'double', 'reverse', 'null', 'semicolon', 'dot'],
  ctypes: ['original'], magics: ['none', 'gif'], traversal: true, htaccess: false, webconfig: false, allowed: '', concurrency: 2, delay: 0,
  storedAt: '', findOn: false,
});
let target = { host: 'example.com', port: 443, tls: true };
let sample = { filename: 'image.jpg', ctype: 'image/jpeg', bytes: fromB64('/9j/4AAQSkZJRgABAQEASABIAAD/2wBDAP//////////////////////////////////////////////////////////////////////////////////////wgALCAABAAEBAREA/8QAFBABAAAAAAAAAAAAAAAAAAAAAP/aAAgBAQABPxA='), field: 'file' };
let files = [];
let rows = [];
let running = false;
let stopFlag = false;
let shown = null;
let upSide = 'response';
let fSide = 'response';

let stepSeg, subviews, startBtn, stopBtn, schemeSel, hostIn, portIn, statusEl, resultBadge;
let reqPane, infoEl, storedIn, findWrap, findPane, findChk, baseEl;
let matrixEl, countEl, previewTable;
let table, upPane, fetchPane, verdictEl, runCount, notesEl;

// ---------------------------------------------------------------- target / steps

function readTarget() {
  const parsed = parseUrlTarget(hostIn.value.trim());
  if (parsed) { target = parsed; renderTarget(); }
  else target = { host: hostIn.value.trim(), tls: schemeSel.value === 'https', port: parseInt(portIn.value, 10) || (schemeSel.value === 'https' ? 443 : 80) };
}
function renderTarget() { schemeSel.value = target.tls ? 'https' : 'http'; hostIn.value = target.host; portIn.value = target.port; }
const persist = () => save('upl-opts', opts);

function setStep(s) {
  stepSeg.querySelectorAll('button').forEach((b) => b.classList.toggle('on', b.dataset.s === s));
  subviews.forEach((sv) => sv.classList.toggle('active', sv.dataset.s === s));
  if (s === 'matrix') { renderMatrix(); previewTable.schedule(); }
  if (s === 'results') table.schedule();
}

// ---------------------------------------------------------------- step 1: request + sample

function saveSample() {
  if (sample.bytes.length <= 300000) save('upl-sample', { filename: sample.filename, ctype: sample.ctype, field: sample.field, b64: toB64(sample.bytes) });
}

/** Takes a request as a latin-1 byte string (exact bytes) or plain text. */
function loadRequest(bin) {
  const t = toTemplate(bin);
  if (t) {
    reqPane.editor.value = t.template;
    sample = t.sample;
    files = t.files;
    if (!sample.bytes.length) toast('The file part is empty: load a sample file (step 1, right)', 'warn', 5000);
    saveSample();
  } else {
    reqPane.editor.value = dec.decode(latin1ToBytes(bin)).replace(/\r\n/g, '\n');
    files = [];
    if (!hasMarkers(reqPane.editor.value)) toast('No multipart file part found: put {{filename}}, {{ctype}} and {{file}} (or {{file:b64}}) where the file goes', 'warn', 6000);
  }
  renderInfo();
}

function renderInfo() {
  infoEl.textContent = '';
  const kv = (k, v, cls = '') => infoEl.append(h('div', { class: 'xxe-kv' }, h('span', { class: 'xxe-k' }, k), h('span', { class: `xxe-v ${cls}`, title: typeof v === 'string' ? v : '' }, v)));
  const t = reqPane.editor.value;
  const marks = ['{{filename}}', '{{ctype}}', /\{\{file(?::b64)?\}\}/].map((m) => (typeof m === 'string' ? t.includes(m) : m.test(t)));
  kv('Markers', marks[2] ? `${marks[0] ? 'filename ✓ ' : 'filename ✗ '}${marks[1] ? 'type ✓ ' : 'type ✗ '}file ✓` : 'no {{file}} in the request', marks[2] && marks[0] ? 'ok' : 'bad');
  if (sample.field) kv('Field', sample.field, 'mono');
  kv('Sample', `${sample.filename} · ${sample.ctype || 'no type'} · ${fmtBytes(sample.bytes.length)}`, 'mono');
  if (files.length > 1) kv('Other files', files.filter((f) => f.filename !== sample.filename).map((f) => `${f.field}: ${f.filename}`).join(', '), 'mono');
  const head = bytesToLatin1(sample.bytes.subarray(0, 8));
  const kind = /^\xff\xd8\xff/.test(head) ? 'JPEG' : /^\x89PNG/.test(head) ? 'PNG' : /^GIF8/.test(head) ? 'GIF' : /^%PDF/.test(head) ? 'PDF' : /^PK/.test(head) ? 'ZIP / Office' : sample.bytes.length ? 'other' : 'empty';
  kv('Content', kind, kind === 'empty' ? 'bad' : '');
  infoEl.append(h('div', { class: 'xxe-note' }, '“Your file + payload” in step 2 appends the payload to this file, so it still passes image checks.'));
}

async function pickSample(e) {
  const f = e.target.files && e.target.files[0];
  if (!f) return;
  sample = { filename: f.name, ctype: f.type || 'application/octet-stream', bytes: new Uint8Array(await f.arrayBuffer()), field: sample.field };
  e.target.value = '';
  saveSample();
  renderInfo();
  renderMatrix();
  toast(`Sample: ${f.name} (${fmtBytes(sample.bytes.length)})`, 'ok', 2000);
}

// ---------------------------------------------------------------- sending

const viewText = (v) => (v.notes && v.notes.length ? v.pretty : v.raw);

async function sendBytes(bytes) {
  const r = await invoke('raw_send', { target, b64: toB64(bytes) });
  return { status: r.status, ms: r.ms, raw: viewText(r.response) };
}

function requestPath() {
  const first = reqPane.editor.value.split('\n')[0] || '';
  return (first.split(/\s+/)[1] || '/');
}

/** GET a stored file, with the upload's cookies / Authorization when it's the same host. */
async function fetchUrl(u) {
  const base = `${originOf(target)}${requestPath()}`;
  let url;
  try { url = new URL(u, base); } catch { throw new Error(`bad URL ${u}`); }
  const t = parseUrlTarget(url.origin) || target;
  const same = t.host === target.host;
  const auth = same ? reqPane.editor.value.split('\n\n')[0].split('\n').filter((l) => /^(cookie|authorization):/i.test(l)) : [];
  const text = `GET ${url.pathname}${url.search} HTTP/1.1\nHost: ${url.host}\n${auth.join('\n')}${auth.length ? '\n' : ''}User-Agent: Mozilla/5.0\nAccept: */*\nConnection: close\n\n`;
  const r = await invoke('repeater_send', { req: { target: t, text, update_cl: false } });
  return { status: r.status, ms: r.ms, raw: viewText(r.response), url: url.href, text };
}

async function findInPage() {
  const text = findPane.editor.value.trim();
  if (!text) return null;
  const r = await invoke('repeater_send', { req: { target, text: text + '\n\n', update_cl: true } });
  return { raw: viewText(r.response) };
}

async function testBaseline() {
  readTarget();
  baseEl.textContent = 'Uploading the sample…';
  const name = `belchy${Math.random().toString(36).slice(2, 7)}.${extOf(sample.filename) || 'jpg'}`;
  try {
    const r = await sendBytes(render(reqPane.editor.value, { filename: name, ctype: sample.ctype || 'application/octet-stream', bytes: sample.bytes }));
    let url = urlsWith(r.raw, name.replace(/\.[^.]+$/, ''))[0] || null;
    if (!url && opts.findOn) { const f = await findInPage().catch(() => null); if (f) url = urlsWith(f.raw, name.replace(/\.[^.]+$/, ''))[0] || null; }
    baseEl.textContent = '';
    baseEl.append(h('span', { class: r.status < 400 ? 'ok' : 'bad' }, `${r.status}`), ` · ${r.ms} ms · `);
    if (url) {
      const pattern = url.replace(new RegExp(`${name.replace('.', '\\.')}.*$`), '{filename}');
      baseEl.append('served at ', h('code', { class: 'xxe-code' }, url));
      if (pattern.includes('{filename}') && !storedIn.value.trim()) { storedIn.value = pattern; opts.storedAt = pattern; persist(); }
    } else baseEl.append(h('span', { class: 'faint' }, 'the response doesn\'t say where the file went: set Stored at, or a page that links uploads'));
  } catch (e) { baseEl.textContent = String(e); }
}

// ---------------------------------------------------------------- step 2: matrix

function probeOpts() {
  return {
    families: opts.families, allExts: opts.exts === 'full', altExts: opts.exts !== 'main', tricks: opts.tricks, ctypes: opts.ctypes, magics: opts.magics,
    traversal: opts.traversal, htaccess: opts.htaccess, webconfig: opts.webconfig,
    allowed: opts.allowed || extOf(sample.filename) || 'jpg', sampleCtype: sample.ctype,
  };
}

function chips(list, key, title) {
  return h('div', { class: 'pm-kinds' }, list.map((it) => {
    const on = opts[key].includes(it.id);
    return h('button', { class: `chip-toggle${on ? ' on' : ''}`, title: it.title || title || '', onclick: () => {
      opts[key] = on ? opts[key].filter((x) => x !== it.id) : [...opts[key], it.id];
      persist(); renderMatrix();
    } }, it.label);
  }));
}

function toggle(key, label, title) {
  return h('button', { class: `chip-toggle${opts[key] ? ' on' : ''}`, title, onclick: () => { opts[key] = !opts[key]; persist(); renderMatrix(); } }, label);
}

function renderMatrix() {
  if (!matrixEl) return;
  matrixEl.textContent = '';
  const row = (label, ...els) => h('div', { class: 'pm-row ul-row' }, h('span', { class: 'pm-k' }, label), h('div', { class: 'pm-v' }, ...els));
  const fam = (g) => FAMILIES.filter((f) => f.group === g).map((f) => ({ id: f.id, label: f.label, title: `.${f.exts.join(' .')}` }));
  const extSeg = h('div', { class: 'seg' }, ...[['main', 'Main only', 'One extension per family (.php, .jsp…)'], ['alt', '+ alternates', 'Also .phtml .php5 .phar .jspx .cer… (plain and mixed-case names)'], ['full', 'Full matrix', 'Every alternate extension × every filename trick']].map(([v, l, t]) =>
    h('button', { class: opts.exts === v ? 'on' : '', title: t, onclick: () => { opts.exts = v; persist(); renderMatrix(); } }, l)));
  const allowedIn = h('input', { class: 'input sm', style: 'width:76px', value: opts.allowed, placeholder: extOf(sample.filename) || 'jpg', title: 'An extension the server accepts (used by double-extension and null-byte names)', onchange: (e) => { opts.allowed = e.target.value.trim().replace(/^\./, ''); persist(); renderMatrix(); } });
  const num = (key, min, max, w, title) => h('input', { class: 'input sm', type: 'number', min: String(min), max: String(max), value: String(opts[key]), style: `width:${w}px`, title, onchange: (e) => { opts[key] = Math.max(min, Math.min(max, parseInt(e.target.value, 10) || min)); e.target.value = opts[key]; persist(); } });
  matrixEl.append(
    row('Server-side', chips(fam('server'), 'families')),
    row('Browser', chips(fam('client'), 'families')),
    row('Extensions', extSeg, h('span', { class: 'pm-k2' }, 'Allowed'), allowedIn),
    row('Filename', chips(TRICKS.map((t) => ({ id: t.id, label: t.label, title: t.ex })), 'tricks')),
    row('Content-Type', chips(CTYPES.map((c) => ({ id: c.id, label: c.label, title: c.id === 'original' ? `${sample.ctype || 'the sample\'s type'}` : c.id === 'family' ? 'application/x-httpd-php for PHP, image/svg+xml for SVG…' : c.id })), 'ctypes')),
    row('Magic bytes', chips(MAGICS.map((m) => ({ id: m.id, label: m.label, title: m.id === 'original' ? 'The payload appended to your sample file (passes image checks)' : m.id === 'none' ? 'Just the payload' : `A real 1×1 ${m.label} before the payload` })), 'magics')),
    row('Extras',
      toggle('traversal', 'Path traversal', '../name.jpg, ..%2f, ....//, ..\\, ..;/ (your file, allowed extension) — looked for in the parent folder'),
      toggle('htaccess', '.htaccess chain', 'Uploads .htaccess mapping a random extension to PHP, then a file with that extension (changes the upload folder\'s config)'),
      toggle('webconfig', 'web.config chain', 'Uploads web.config mapping a random extension to ASP (IIS), then a file with that extension')),
    row('Speed', h('span', { class: 'pm-k2', style: 'margin-left:0' }, 'Threads'), num('concurrency', 1, 8, 54, 'Uploads in flight'), h('span', { class: 'pm-k2' }, 'Delay'), num('delay', 0, 10000, 70, 'ms before each request'), h('span', { class: 'faint' }, 'ms')),
  );
  const probes = buildProbes(probeOpts());
  const fetches = probes.length * (opts.storedAt || opts.findOn ? 2 : 1);
  countEl.textContent = probes.length ? `${probes.length} probes · ≈ ${probes.length + fetches + 3} requests` : 'Pick at least one family, filename trick, Content-Type and magic';
  previewTable.setData(probes.map((p, i) => ({ ...p, n: i + 1 })));
  startBtn.disabled = running || !probes.length;
}

// ---------------------------------------------------------------- run

function addNote(level, text) { notesEl.append(h('div', { class: `pm-note ${level}` }, text)); notesEl.hidden = false; }

async function start() {
  if (running) return;
  readTarget();
  if (!target.host) return toast('Set a target host first', 'warn');
  const template = reqPane.editor.value;
  if (!hasMarkers(template)) return toast('Put {{file}} (and {{filename}}) where the file goes in step 1', 'warn');
  const probes = buildProbes(probeOpts());
  if (!probes.length) return toast('The matrix is empty', 'warn');
  running = true;
  stopFlag = false;
  startBtn.hidden = true;
  stopBtn.hidden = false;
  rows = [];
  shown = null;
  table.setData(rows);
  notesEl.textContent = '';
  notesEl.hidden = true;
  showRow(null);
  setStep('results');
  statusEl.textContent = 'Baseline upload…';
  const t0 = Date.now();
  const job = startJob({ kind: 'upload', title: 'File upload tester', target: originOf(target), view: 'upload', total: probes.length, unit: 'probes', onStop: () => { stopFlag = true; statusEl.textContent = 'Stopping…'; }, stopped: () => stopFlag });
  const res = await runUploads({
    template, sample, probes, send: sendBytes, get: fetchUrl, findIn: opts.findOn && findPane.editor.value.trim() ? findInPage : null,
    storedAt: (opts.storedAt || '').trim(), concurrency: opts.concurrency, delay: opts.delay, stopped: () => stopFlag, gate: job.gate,
    emit: (ev) => {
      if (ev.type === 'note') addNote(ev.level, ev.text);
      else if (ev.type === 'result') {
        rows.push(ev.row);
        job.progress(ev.stats.done, ev.stats.total);
        job.found(rows.filter((r) => RANK[r.verdict.kind] >= 4).length);
        statusEl.textContent = `${ev.stats.done}/${ev.stats.total} probes · ${ev.stats.accepted} accepted · ${ev.stats.found} found · ${ev.stats.sent} requests`;
        scheduleTable();
      }
    },
  });
  if (res.pattern && !storedIn.value.trim()) { storedIn.value = res.pattern; opts.storedAt = res.pattern; persist(); }
  job.end({ error: res.error });
  running = false;
  scheduleTable(true);
  table.refreshEmpty();
  startBtn.hidden = false;
  stopBtn.hidden = true;
  const hits = rows.filter((r) => RANK[r.verdict.kind] >= 4);
  statusEl.textContent = `${res.error ? 'Failed' : res.stopped ? 'Stopped' : 'Finished'} · ${rows.length} probes in ${Math.round((Date.now() - t0) / 1000)}s · ${hits.length} finding${hits.length === 1 ? '' : 's'}`;
  if (!res.error && !res.stopped) toast(hits.length ? `Upload tester: ${hits.length} finding${hits.length === 1 ? '' : 's'}` : 'Upload tester finished: nothing dangerous got through', hits.length ? 'ok' : 'info', 4500);
}

let tt = 0;
function scheduleTable(now = false) {
  const go = () => {
    tt = 0;
    table.setData(rows);
    const hits = rows.filter((r) => RANK[r.verdict.kind] >= 4).length;
    resultBadge.textContent = hits ? String(hits) : String(rows.length);
    resultBadge.classList.toggle('hot', !!hits);
    resultBadge.hidden = !rows.length;
    runCount.textContent = rows.length ? `${rows.length} probes · ${rows.filter((r) => r.accepted).length} accepted · ${hits} findings` : '';
    if (!shown && rows.length && !running) { const best = [...rows].sort((a, b) => RANK[b.verdict.kind] - RANK[a.verdict.kind])[0]; table.select(best.id, true); }
  };
  if (now) { clearTimeout(tt); go(); return; }
  if (!tt) tt = setTimeout(go, 150);
}

// ---------------------------------------------------------------- results detail

function seg(cb, init) {
  const s = h('div', { class: 'seg ul-side' },
    h('button', { 'data-m': 'request', onclick: () => cb('request') }, 'Request'),
    h('button', { 'data-m': 'response', onclick: () => cb('response') }, 'Response'));
  s.querySelectorAll('button').forEach((b) => b.classList.toggle('on', b.dataset.m === init));
  return s;
}

function showRow(r) {
  shown = r;
  verdictEl.textContent = '';
  if (!r) { upPane.setEmpty('Pick a probe'); fetchPane.setEmpty(''); return; }
  verdictEl.append(
    h('span', { class: `tag ${KIND_TAG[r.verdict.kind] || ''}` }, r.verdict.label),
    h('span', { class: 'mono ul-fn' }, showName(r.filename)),
    h('span', { class: 'faint' }, r.verdict.detail),
    r.tried && r.tried.length ? h('span', { class: 'faint ul-tried', title: r.tried.map((t) => `${t.status ?? 'error'}  ${t.url}`).join('\n') }, `· ${r.tried.length} location${r.tried.length === 1 ? '' : 's'} tried`) : null,
  );
  showUp(upSide);
  showFetch(fSide);
}

function showUp(side) {
  upSide = side;
  upPane.el.querySelectorAll('.ul-side button').forEach((b) => b.classList.toggle('on', b.dataset.m === side));
  const r = shown;
  if (!r) return;
  if (side === 'request') upPane.setMessage(plainView(r.upReq ? dec.decode(r.upReq) : ''), { title: `Upload · #${r.n}`, animate: false });
  else if (r.upRaw) upPane.setMessage(plainView(r.upRaw), { title: `Upload response · ${r.upStatus} · ${r.ms} ms`, animate: false });
  else upPane.setEmpty(r.verdict.detail || 'No response', true);
  upPane.setSearch && upPane.setSearch(side === 'request' ? `filename="${r.filename.replace(/\u0000.*$/, '')}` : r.token);
}

function showFetch(side) {
  fSide = side;
  fetchPane.el.querySelectorAll('.ul-side button').forEach((b) => b.classList.toggle('on', b.dataset.m === side));
  const r = shown;
  if (!r) return;
  if (!r.fetchRaw) return fetchPane.setEmpty(r.accepted ? 'Not found where it was looked for (Stored at / links in the response)' : 'Rejected: nothing to fetch');
  if (side === 'request') fetchPane.setMessage(plainView(r.fetchReq || ''), { title: `Fetch · ${r.fetchUrl}`, animate: false });
  else fetchPane.setMessage(plainView(r.fetchRaw), { title: `Fetched · ${r.fetchUrl}`, animate: false });
  fetchPane.setSearch && fetchPane.setSearch(r.verdict.kind === 'exec' || r.verdict.kind === 'config' ? `${r.token}-1337` : r.token);
}

// ---------------------------------------------------------------- issues / export

async function addIssues(list) {
  const seen = new Set();
  let n = 0;
  for (const r of list.sort((a, b) => RANK[b.verdict.kind] - RANK[a.verdict.kind])) {
    const def = ISSUE[r.verdict.kind];
    if (!def) continue;
    const name = def[1](r);
    if (seen.has(name)) continue;
    seen.add(name);
    const same = rows.filter((x) => x.verdict.kind === r.verdict.kind && ISSUE[x.verdict.kind][1](x) === name);
    const detail = [
      `${r.verdict.label}: ${r.verdict.detail}.`, '',
      `Uploaded as: ${showName(r.filename)} (Content-Type ${r.ctype}${r.magic !== 'none' ? `, ${r.magic} magic bytes` : ''})`,
      r.fetchUrl ? `Served at: ${r.fetchUrl}${r.verdict.ct ? ` as ${r.verdict.ct}` : ''}` : '',
      same.length > 1 ? `\nAlso worked: ${same.slice(1, 12).map((x) => showName(x.filename)).join(', ')}${same.length > 12 ? ' …' : ''}` : '',
      '\nFix: allow-list extensions on the final name, generate the stored name server-side, store outside the web root or on a separate domain, serve with Content-Disposition: attachment and X-Content-Type-Options: nosniff.',
    ].filter(Boolean).join('\n');
    try {
      await invoke('issue_add', { source: 'upload-tester', name, severity: def[0], detail, target, request: r.upReq ? dec.decode(r.upReq) : '', response: r.fetchRaw || r.upRaw || null });
      n++;
    } catch (e) { toast(String(e), 'error'); return; }
  }
  toast(n ? `Added ${n} issue${n === 1 ? '' : 's'}` : 'No findings to add', n ? 'ok' : 'info', 2500);
}

function exportCsv() {
  if (!rows.length) return toast('Nothing to export yet', 'info');
  const q = (x) => `"${String(x ?? '').replace(/"/g, '""')}"`;
  copyText(['#,filename,family,content_type,magic,upload_status,verdict,detail,url', ...rows.map((r) => [r.n, showName(r.filename), r.family, r.ctype, r.magic, r.upStatus, r.verdict.label, r.verdict.detail, r.fetchUrl].map(q).join(','))].join('\n'));
  toast('Copied as CSV', 'ok', 1400);
}

function rowMenu(r, e) {
  contextMenu(e.clientX, e.clientY, [
    { header: showName(r.filename) },
    { label: 'Send upload to Repeater', disabled: !r.upReq, action: () => sendRequestToRepeater(target, dec.decode(r.upReq), showName(r.filename)) },
    { label: 'Send fetch to Repeater', disabled: !r.fetchReq, action: () => { try { const u = new URL(r.fetchUrl); sendRequestToRepeater(parseUrlTarget(u.origin) || target, r.fetchReq, 'fetch ' + r.token); } catch { /* bad url */ } } },
    { label: 'Copy stored URL', disabled: !r.fetchUrl, action: () => copyText(r.fetchUrl) },
    { label: 'Add as issue', disabled: !ISSUE[r.verdict.kind], action: () => addIssues([r]) },
  ]);
}

// ---------------------------------------------------------------- init

export function init(root) {
  resultBadge = h('span', { class: 'seg-badge', hidden: true });
  stepSeg = h('div', { class: 'seg seg-lg' },
    h('button', { 'data-s': 'source', onclick: () => setStep('source'), title: 'The upload request, the sample file and where uploads are served' }, iconEl('upload'), '1 · Request'),
    h('button', { 'data-s': 'matrix', onclick: () => setStep('matrix'), title: 'Extensions × filename tricks × Content-Type × magic bytes' }, iconEl('matrix'), '2 · Matrix'),
    h('button', { 'data-s': 'results', onclick: () => setStep('results'), title: 'Every probe with its verdict' }, iconEl('list'), '3 · Results', resultBadge));
  startBtn = h('button', { class: 'btn primary', onclick: start, title: 'Upload every probe of the matrix (Ctrl+Enter)' }, iconEl('play'), h('span', {}, 'Start'));
  stopBtn = h('button', { class: 'btn danger', hidden: true, onclick: () => { stopFlag = true; statusEl.textContent = 'Stopping…'; } }, iconEl('stop'), h('span', {}, 'Stop'));
  schemeSel = h('select', { class: 'select', onchange: readTarget }, h('option', { value: 'https' }, 'https'), h('option', { value: 'http' }, 'http'));
  hostIn = h('input', { class: 'input host', placeholder: 'host, or paste a URL', spellcheck: 'false', onchange: readTarget });
  portIn = h('input', { class: 'input port', type: 'number', min: '1', max: '65535', onchange: readTarget });
  statusEl = h('span', { class: 'pm-status' });
  const toolbar = h('div', { class: 'toolbar' }, stepSeg, h('div', { class: 'sep' }), startBtn, stopBtn,
    h('span', { class: 'label' }, 'Target'), h('div', { class: 'target' }, schemeSel, hostIn, portIn), h('div', { class: 'spacer' }), statusEl);

  // ---- step 1
  reqPane = createEditorPane({ title: 'Upload request', storeKey: 'upl-req', placeholder: 'Send an upload request here (right-click it › Send to Upload tester), or paste one', menu: (e) => requestEditorMenu(e, { editor: reqPane.editor, getTarget: () => { readTarget(); return target; } }) });
  reqPane.editor.value = store('upl-template', DEFAULT_REQ);
  reqPane.setMeta(h('span', { class: 'faint' }, h('code', { class: 'xxe-code' }, '{{filename}} {{ctype}} {{file}}'), ' mark the file'));
  let it = 0;
  reqPane.editor.el.addEventListener('input', () => { clearTimeout(it); it = setTimeout(() => { if (reqPane.editor.value.length < 200000) save('upl-template', reqPane.editor.value); renderInfo(); }, 300); });
  reqPane.editor.el.addEventListener('paste', (e) => {
    const txt = (e.clipboardData && e.clipboardData.getData('text')) || '';
    if (/^[A-Z]+\s+\S+\s+HTTP\/[\d.]+/i.test(txt.trimStart()) && /multipart\/form-data/i.test(txt)) {
      e.preventDefault();
      loadRequest(bytesToLatin1(enc.encode(txt.trimStart())));
    }
  });
  infoEl = h('div', { class: 'xxe-struct ul-info' });
  const fileIn = h('input', { type: 'file', hidden: true, onchange: pickSample });
  storedIn = h('input', { class: 'input ul-stored', value: opts.storedAt, placeholder: '/uploads/{filename}  or  https://cdn.example.com/files/{filename}', spellcheck: 'false', onchange: () => { opts.storedAt = storedIn.value.trim(); persist(); renderMatrix(); } });
  findPane = createEditorPane({ title: 'Page that links uploads', storeKey: 'upl-find', placeholder: 'GET /account/files HTTP/1.1\nHost: …' });
  findPane.editor.value = store('upl-find-text', '');
  findPane.editor.el.addEventListener('input', () => save('upl-find-text', findPane.editor.value.slice(0, 20000)));
  findChk = h('input', { type: 'checkbox', checked: !!opts.findOn, onchange: (e) => { opts.findOn = e.target.checked; findWrap.hidden = !opts.findOn; persist(); renderMatrix(); } });
  findWrap = h('div', { class: 'ul-find', hidden: !opts.findOn }, findPane.el);
  baseEl = h('div', { class: 'ul-base faint' }, 'Upload the sample once to check the request works and learn where files go.');
  const sideCard = h('div', { class: 'card ul-side-card' },
    h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'File'), h('div', { class: 'spacer' }),
      h('button', { class: 'btn ghost sm', title: 'Use a file from disk as the sample (its bytes are kept exactly)', onclick: () => fileIn.click() }, iconEl('folder'), h('span', {}, 'Load sample…')), fileIn),
    infoEl,
    h('div', { class: 'xxe-subhead' }, h('span', {}, 'Where uploads are served')),
    h('div', { class: 'ul-where' },
      h('label', { class: 'ul-lbl' }, 'Stored at'), storedIn,
      h('div', { class: 'faint ul-hint' }, '{filename} becomes each probe\'s name. Leave empty to learn it from the baseline upload, if the response links the file.'),
      h('label', { class: 'grep-chk' }, findChk, 'Also look for the link on another page (when the upload response doesn\'t give it)'),
      h('div', { class: 'ul-baserow' }, h('button', { class: 'btn sm', onclick: testBaseline }, iconEl('send'), h('span', {}, 'Test baseline')), baseEl)),
    findWrap);
  const sourceView = h('div', { class: 'subview', 'data-s': 'source' }, split([reqPane.el, sideCard], { dir: 'h', key: 'upl-src', initial: 0.56 }));

  // ---- step 2
  matrixEl = h('div', { class: 'pm-form ul-matrix' });
  countEl = h('span', { class: 'pm-est ul-count' });
  previewTable = new VTable({
    storeKey: 'upl-preview',
    empty: es.idle('The matrix is empty', 'Tick at least one payload family, filename trick, Content-Type and magic.', 'upload'),
    columns: [
      { key: 'n', label: '#', width: 48, align: 'right' },
      { key: 'filename', label: 'Filename', width: 230, cls: 'mono', get: (r) => showName(r.filename), title: (r) => showName(r.filename) },
      { key: 'family', label: 'Payload', width: 84 },
      { key: 'trick', label: 'Trick', width: 92 },
      { key: 'ctype', label: 'Content-Type', width: 170, cls: 'mono' },
      { key: 'magic', label: 'Magic', width: 74 },
    ],
  });
  const matrixCard = h('div', { class: 'card ul-matrix-card' }, h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Matrix'), h('div', { class: 'spacer' }), countEl), matrixEl);
  const previewCard = h('div', { class: 'card ul-preview' }, h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Probes'), h('span', { class: 'faint' }, 'what will be uploaded, in order')), previewTable.el);
  const matrixView = h('div', { class: 'subview', 'data-s': 'matrix' }, split([matrixCard, previewCard], { dir: 'h', key: 'upl-matrix', initial: 0.55 }));

  // ---- step 3
  runCount = h('span', { class: 'faint' });
  notesEl = h('div', { class: 'pm-notes ul-notes', hidden: true });
  table = new VTable({
    storeKey: 'upl-results',
    empty: () => (running ? es.busy() : es.idle('Not started yet', 'Check the matrix in step 2, then press Start. Every upload is listed here.', 'upload')),
    sort: null,
    onSelect: (r) => showRow(r),
    onContext: (r, e) => rowMenu(r, e),
    rowClass: (r) => `ul-v-${r.verdict.kind}`,
    columns: [
      { key: 'n', label: '#', width: 48, align: 'right' },
      { key: 'filename', label: 'Filename', width: 210, cls: 'mono', get: (r) => showName(r.filename), title: (r) => showName(r.filename) },
      { key: 'family', label: 'Payload', width: 76 },
      { key: 'ctype', label: 'Content-Type', width: 150, cls: 'mono' },
      { key: 'magic', label: 'Magic', width: 66 },
      { key: 'upStatus', label: 'Upload', width: 70, html: (r) => (r.upStatus ? `<span class="${statusClass(r.upStatus)}">${r.upStatus}</span>${r.accepted ? '' : ' <span class="faint">✗</span>'}` : '<span class="faint">—</span>'), sortGet: (r) => (r.accepted ? 1 : 0) },
      { key: 'storedAs', label: 'Stored as', width: 170, cls: 'mono', get: (r) => (r.storedAs ? showName(r.storedAs) + (r.renamed ? '  (renamed)' : '') : ''), title: (r) => r.fetchUrl || '' },
      { key: 'served', label: 'Served as', width: 130, cls: 'mono', get: (r) => (r.verdict.ct && r.fetchRaw ? `${r.verdict.ct}${r.verdict.attachment ? ' ⤓' : ''}` : '') },
      { key: 'verdict', label: 'Verdict', width: 380, sortGet: (r) => -RANK[r.verdict.kind], html: (r) => `<span class="tag ${KIND_TAG[r.verdict.kind] || ''}">${esc(r.verdict.label)}</span> <span class="faint">${esc(r.verdict.detail)}</span>`, title: (r) => r.verdict.detail },
    ],
  });
  const resultsCard = h('div', { class: 'card xxe-results' },
    h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Probes'), runCount, h('div', { class: 'spacer' }),
      h('button', { class: 'btn ghost sm', title: 'File every finding in Checks & Issues', onclick: () => addIssues(rows.filter((r) => ISSUE[r.verdict.kind])) }, iconEl('bug'), h('span', {}, 'Add issues')),
      h('button', { class: 'btn ghost sm', title: 'Copy the table as CSV', onclick: exportCsv }, iconEl('copy'), h('span', {}, 'CSV')),
      h('button', { class: 'btn ghost sm', onclick: () => { rows = []; shown = null; scheduleTable(true); showRow(null); notesEl.hidden = true; statusEl.textContent = ''; } }, 'Clear')),
    notesEl, table.el);
  verdictEl = h('div', { class: 'ul-verdict' });
  upPane = createMessagePane({ title: 'Upload', empty: 'Pick a probe', storeKey: 'upl-up', menu: (e) => viewerMenu(e, { pane: upPane, kind: upSide, target: () => target }) });
  fetchPane = createMessagePane({ title: 'Fetched file', waiting: 'Nothing fetched yet', empty: 'Pick a probe', storeKey: 'upl-fetch', renderable: true, menu: (e) => viewerMenu(e, { pane: fetchPane, kind: fSide, target: () => target }) });
  for (const [pane, cb, init0] of [[upPane, showUp, upSide], [fetchPane, showFetch, fSide]]) {
    const head = pane.el.querySelector('.pane-head');
    head.insertBefore(seg(cb, init0), head.firstChild);
  }
  table.link(upPane, fetchPane);
  const detail = h('div', { class: 'ul-detail' }, verdictEl, split([upPane.el, fetchPane.el], { dir: 'h', key: 'upl-detail', initial: 0.5 }));
  const resultsView = h('div', { class: 'subview', 'data-s': 'results' }, split([resultsCard, detail], { dir: 'v', key: 'upl-res', initial: 0.45 }));

  subviews = [sourceView, matrixView, resultsView];
  root.append(toolbar, h('div', { class: 'subviews' }, sourceView, matrixView, resultsView));
  root.addEventListener('keydown', (e) => { if (e.ctrlKey && e.key === 'Enter' && !running) { e.preventDefault(); start(); } });

  const saved = store('upl-sample', null);
  if (saved && saved.b64) sample = { filename: saved.filename, ctype: saved.ctype, field: saved.field, bytes: fromB64(saved.b64) };
  renderTarget();
  renderInfo();
  renderMatrix();
  showRow(null);
  setStep('source');

  on('send:upload', ({ target: t, b64, text }) => {
    if (t) { target = { host: t.host, port: t.port, tls: t.tls }; renderTarget(); }
    const bin = b64 ? bytesToLatin1(fromB64(b64)) : bytesToLatin1(enc.encode(String(text || '').replace(/\r?\n/g, '\r\n')));
    loadRequest(bin);
    setStep('source');
  });
}

export function show() {}

/** The current run's rows (tests, exports). */
export const results = () => rows;
