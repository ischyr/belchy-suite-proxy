// CORS tester: fire one request with a matrix of Origin values and show which ones the server
// reflects into Access-Control-Allow-Origin (and whether credentials are allowed). HTTP goes
// through the Repeater send; verdicts are computed from the response's ACA-* headers.
import { h, toast, split, parseUrlTarget, statusClass, originOf } from '../util.js';
import * as es from '../emptystate.js';
import { iconEl } from '../icons.js';
import { createEditorPane, createMessagePane } from '../editor.js';
import { invoke } from '../api.js';
import { on } from '../store.js';
import { requestEditorMenu, viewerMenu } from '../menus.js';
import { startJob } from '../jobs.js';

const DEFAULT_REQ = 'GET /api/data HTTP/1.1\nHost: example.com\nAccept: */*\nConnection: close\n\n';
let reqPane, respPane, sentPane, hostIn, portIn, schemeSel, customTa, preflightCb, tableEl, countEl, runBtn;
let target = { host: 'example.com', port: 443, tls: true };
let rows = [];
let selIdx = -1;
let running = false;
let stop = false;
const PICK = 'Select a result';

const SEV = { crit: ['Critical', 'red'], high: ['High', 'red'], med: ['Medium', 'yellow'], info: ['Info', 'blue'], none: ['—', ''] };

function readTarget() {
  const parsed = parseUrlTarget(hostIn.value.trim());
  if (parsed) { target = parsed; renderTarget(); }
  else { target = { host: hostIn.value.trim(), tls: schemeSel.value === 'https', port: parseInt(portIn.value, 10) || (schemeSel.value === 'https' ? 443 : 80) }; }
}
function renderTarget() { schemeSel.value = target.tls ? 'https' : 'http'; hostIn.value = target.host; portIn.value = target.port; }

function variants() {
  const host = target.host;
  const scheme = target.tls ? 'https' : 'http';
  const v = [
    [`${scheme}://${host}`, 'legit', 'The legitimate origin (baseline)'],
    ['null', 'null', '"null" — sandboxed iframe, data:/file: documents'],
    ['https://belchy-attacker.example', 'arbitrary', 'An unrelated attacker origin'],
    [`https://${host}.belchy-attacker.example`, 'prefix', 'Target host as a prefix (startsWith bypass)'],
    [`https://not${host}`, 'suffix', 'Target host as a suffix (endsWith bypass)'],
    [`https://attacker.${host}`, 'subdomain', 'An attacker subdomain (*.host trust)'],
    [`${scheme}://${host}:1337`, 'port', 'A different port on the same host'],
  ];
  if (target.tls) v.push([`http://${host}`, 'scheme', 'Scheme downgrade to http://']);
  for (const line of (customTa.value || '').split('\n')) { const o = line.trim(); if (o) v.push([o, 'custom', 'Custom origin']); }
  return v;
}

function setHeader(text, name, value) {
  const sep = text.indexOf('\n\n');
  const head = sep === -1 ? text : text.slice(0, sep);
  const body = sep === -1 ? '' : text.slice(sep);
  const lines = head.split('\n');
  const re = new RegExp('^' + name + '\\s*:', 'i');
  let found = false;
  for (let i = 1; i < lines.length; i++) if (re.test(lines[i])) { lines[i] = `${name}: ${value}`; found = true; break; }
  if (!found) lines.push(`${name}: ${value}`);
  return lines.join('\n') + body;
}
const getHeader = (head, name) => { const m = new RegExp('^' + name + '\\s*:\\s*(.*)$', 'im').exec(head || ''); return m ? m[1].trim() : null; };

function classify(row) {
  const acao = row.acao;
  const creds = (row.acac || '').toLowerCase() === 'true';
  row.creds = creds;
  row.reflected = acao != null && acao.toLowerCase() === row.origin.toLowerCase();
  if (acao == null) { row.verdict = 'No CORS headers'; row.sev = 'none'; return; }
  if (acao === '*') { row.verdict = creds ? 'Wildcard * with credentials (browsers block, but misconfigured)' : 'Wildcard * — world-readable'; row.sev = creds ? 'med' : 'info'; return; }
  if (row.reflected) {
    if (row.kind === 'legit') { row.verdict = creds ? 'Reflects the legitimate origin + credentials' : 'Reflects the legitimate origin'; row.sev = 'info'; return; }
    if (row.origin === 'null') { row.verdict = creds ? '"null" origin allowed WITH credentials — exploitable from a sandboxed iframe' : '"null" origin allowed'; row.sev = creds ? 'high' : 'med'; return; }
    row.verdict = creds ? 'Arbitrary origin reflected + credentials — cross-origin account takeover' : 'Arbitrary origin reflected (no credentials)';
    row.sev = creds ? 'crit' : 'med';
    return;
  }
  row.verdict = `Fixed ACAO: ${acao}`;
  row.sev = 'none';
}

async function probe(origin, kind, desc) {
  const row = { origin, kind, desc };
  const text = setHeader(reqPane.editor.value, 'Origin', origin);
  row.reqText = text;
  try {
    const r = await invoke('repeater_send', { req: { target, text, update_cl: true } });
    const head = (r.response.pretty || '').split(/\r?\n\r?\n/)[0];
    row.status = r.status;
    row.acao = getHeader(head, 'access-control-allow-origin');
    row.acac = getHeader(head, 'access-control-allow-credentials');
    row.methods = getHeader(head, 'access-control-allow-methods');
    row.respView = r.response;
    classify(row);
  } catch (e) { row.error = String(e); row.verdict = 'request failed'; row.sev = 'none'; }
  return row;
}

async function run() {
  if (running) { stop = true; return; }
  readTarget();
  if (!target.host) return toast('Set a target host', 'warn');
  running = true;
  stop = false;
  runBtn.replaceChild(iconEl('stop'), runBtn.firstChild);
  runBtn.querySelector('span').textContent = 'Stop';
  rows = [];
  selIdx = -1;
  sentPane.setEmpty(PICK);
  respPane.setEmpty(PICK);
  render();
  const list = variants();
  const job = startJob({ kind: 'cors', title: 'CORS test', target: originOf(target), view: 'cors', total: list.length, unit: 'origins', onStop: () => { stop = true; }, stopped: () => stop });
  let done = 0;
  try {
    for (const [origin, kind, desc] of list) {
      job.label(origin);
      await job.gate();
      if (stop) break;
      rows.push(await probe(origin, kind, desc));
      if (preflightCb.checked && kind !== 'legit' && !stop) {
        await job.gate();
        if (stop) break;
        const pf = await probePreflight(origin, kind);
        if (pf) rows.push(pf);
      }
      job.progress(++done);
      job.found(rows.filter((r) => ['crit', 'high', 'med'].includes(r.sev)).length);
      render();
    }
  } finally {
    job.end();
    running = false;
    runBtn.replaceChild(iconEl('globe'), runBtn.firstChild);
    runBtn.querySelector('span').textContent = 'Run CORS test';
    if (!rows.length) render();
    selectWorst();
  }
}

async function probePreflight(origin, kind) {
  // OPTIONS preflight with the request-method/headers the browser would ask for
  let base = reqPane.editor.value;
  const method = (base.split('\n', 1)[0].split(' ')[0] || 'GET');
  base = base.replace(/^\S+/, 'OPTIONS');
  base = setHeader(base, 'Access-Control-Request-Method', method);
  base = setHeader(base, 'Access-Control-Request-Headers', 'authorization,content-type');
  const row = { origin, kind, desc: 'Preflight (OPTIONS)', preflight: true };
  const text = setHeader(base, 'Origin', origin);
  row.reqText = text;
  try {
    const r = await invoke('repeater_send', { req: { target, text, update_cl: true } });
    const head = (r.response.pretty || '').split(/\r?\n\r?\n/)[0];
    row.status = r.status;
    row.acao = getHeader(head, 'access-control-allow-origin');
    row.acac = getHeader(head, 'access-control-allow-credentials');
    row.methods = getHeader(head, 'access-control-allow-methods');
    row.respView = r.response;
    classify(row);
  } catch (e) { return null; }
  return row;
}

function render() {
  tableEl.textContent = '';
  const wait = rows.length ? null : running ? 'busy' : 'idle';
  sentPane.setWaiting(wait);
  respPane.setWaiting(wait);
  const vuln = rows.filter((r) => r.sev === 'crit' || r.sev === 'high' || r.sev === 'med').length;
  countEl.textContent = rows.length ? `${rows.length} tested${vuln ? ` · ${vuln} issue${vuln === 1 ? '' : 's'}` : ''}` : '';
  const head = h('div', { class: 'cors-thead' },
    h('span', { class: 'cors-origin' }, 'Origin'), h('span', { class: 'cors-badge' }, 'Status'),
    h('span', { class: 'cors-acao' }, 'ACA-Origin'), h('span', { class: 'cors-creds' }, 'Creds'), h('span', { class: 'cors-verdict' }, 'Verdict'));
  if (wait) {
    tableEl.append(es.note(running ? es.busy() : es.idle('Not started yet', 'Press Run CORS test to see which Origins the server reflects into Access-Control-Allow-Origin.', 'globe')));
    return;
  }
  tableEl.append(head);
  rows.forEach((r, i) => {
    const row = h('div', { class: 'cors-row sev-' + (r.sev || 'none') + (i === selIdx ? ' sel' : ''), title: r.desc },
      h('span', { class: 'cors-origin mono' + (r.preflight ? ' pf' : ''), title: r.origin }, (r.preflight ? '⟲ ' : '') + r.origin),
      r.status ? h('span', { class: 'cors-badge ' + statusClass(r.status) }, String(r.status)) : h('span', { class: 'cors-badge err' }, 'ERR'),
      h('span', { class: 'cors-acao mono' + (r.reflected && r.kind !== 'legit' ? ' hit' : ''), title: r.acao ?? '' }, r.acao == null ? '—' : r.acao),
      h('span', { class: 'cors-creds' }, r.creds ? h('span', { class: 'cors-credflag' }, 'yes') : '—'),
      h('span', { class: 'cors-verdict', title: r.verdict || '' }, r.verdict || ''));
    row.addEventListener('click', () => select(i));
    tableEl.append(row);
  });
}

const SEV_RANK = { crit: 4, high: 3, med: 2, info: 1, none: 0 };

/** The exact request text that was sent, as a message-pane view (raw / pretty / hex). */
function textView(text) {
  const raw = text.replace(/\r?\n/g, '\r\n');
  const bytes = new TextEncoder().encode(raw);
  let bin = '';
  for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return { raw, pretty: raw, b64: btoa(bin), size: bytes.length, truncated: false, notes: [] };
}

function select(i) {
  const r = rows[i];
  if (!r) return;
  selIdx = i;
  tableEl.querySelectorAll('.cors-row').forEach((x, j) => x.classList.toggle('sel', j === i));
  tableEl.querySelectorAll('.cors-row')[i]?.scrollIntoView({ block: 'nearest' });
  sentPane.setMessage(textView(r.reqText || ''), { title: `${r.preflight ? 'Preflight sent' : 'Request sent'} · Origin: ${r.origin}`, animate: false });
  sentPane.setSearch?.(`Origin: ${r.origin}`, { scroll: false });
  if (r.respView) {
    respPane.setMessage(r.respView, { title: `Response · ${r.verdict || ''}`, reflectFrom: r.reqText, animate: false });
    respPane.setSearch?.('access-control-allow', { scroll: false });
  } else respPane.setEmpty(r.error || 'No response', true);
}

/** After a run, land on the most severe result. */
function selectWorst() {
  if (!rows.length) return;
  let best = 0;
  rows.forEach((r, i) => { if ((SEV_RANK[r.sev] || 0) > (SEV_RANK[rows[best].sev] || 0)) best = i; });
  select(best);
}

export function init(root) {
  schemeSel = h('select', { class: 'select' }, h('option', { value: 'https' }, 'https'), h('option', { value: 'http' }, 'http'));
  hostIn = h('input', { class: 'input host', placeholder: 'host or paste a URL', spellcheck: 'false' });
  portIn = h('input', { class: 'input port', type: 'number', min: '1', max: '65535' });
  schemeSel.addEventListener('change', readTarget);
  hostIn.addEventListener('change', readTarget);
  portIn.addEventListener('change', readTarget);
  preflightCb = h('input', { type: 'checkbox' });
  runBtn = h('button', { class: 'btn primary', onclick: run }, iconEl('globe'), h('span', {}, 'Run CORS test'));
  countEl = h('span', { class: 'dim', style: { fontSize: '12px' } });

  const toolbar = h('div', { class: 'toolbar' },
    runBtn, h('div', { class: 'sep' }),
    h('span', { class: 'label' }, 'Target'), h('div', { class: 'target' }, schemeSel, hostIn, portIn),
    h('label', { class: 'row', style: { gap: '6px', alignItems: 'center' } }, preflightCb, h('span', { class: 'dim', style: { fontSize: '12px' } }, 'Also send preflight (OPTIONS)')),
    h('div', { class: 'spacer' }), countEl);

  reqPane = createEditorPane({ title: 'Request', storeKey: 'cors-req', menu: (e) => requestEditorMenu(e, { editor: reqPane.editor, getTarget: () => { readTarget(); return target; } }) });
  reqPane.editor.value = DEFAULT_REQ;
  customTa = h('textarea', { class: 'textarea mono', rows: '4', spellcheck: 'false', placeholder: 'Extra Origins to test (one per line)\nhttps://staging.example.com' });
  const originsCard = h('div', { class: 'card cors-origins' },
    h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Extra origins')),
    h('div', { class: 'card-body' },
      h('div', { class: 'dim', style: { fontSize: '12px', marginBottom: '6px' } }, 'Belchy auto-tests: legit, null, arbitrary, prefix/suffix, subdomain, port and scheme variants of the target host.'),
      customTa));

  tableEl = h('div', { class: 'cors-table', tabindex: '0' });
  tableEl.addEventListener('keydown', (e) => {
    if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return;
    e.preventDefault();
    select(Math.max(0, Math.min(rows.length - 1, selIdx + (e.key === 'ArrowDown' ? 1 : -1))));
  });
  // what was actually sent for the selected probe (Origin set, preflight method/headers), above its response
  sentPane = createMessagePane({ title: 'Request sent', empty: PICK, storeKey: 'cors-sent',
    menu: (e) => viewerMenu(e, { pane: sentPane, kind: 'request', pair: () => respPane, target: () => target }) });
  respPane = createMessagePane({ title: 'Response', empty: PICK, storeKey: 'cors-resp', renderable: true,
    menu: (e) => viewerMenu(e, { pane: respPane, kind: 'response', pair: () => sentPane, target: () => target }) });

  render();

  const top = split([reqPane.el, originsCard], { dir: 'h', key: 'cors-top', initial: 0.62 });
  const exchange = split([sentPane.el, respPane.el], { dir: 'v', key: 'cors-exchange', initial: 0.46 });
  const bottom = split([h('div', { class: 'card cors-results' }, h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Results'), h('span', { class: 'faint cors-keys' }, '↑ ↓ to browse')), tableEl), exchange], { dir: 'h', key: 'cors-bottom', initial: 0.5 });
  root.append(toolbar, split([top, bottom], { dir: 'v', key: 'cors-v', initial: 0.4 }));
  renderTarget();

  on('send:cors', ({ target: t, text }) => {
    if (t) { target = { ...t }; renderTarget(); }
    if (text) reqPane.editor.value = text;
  });
}
