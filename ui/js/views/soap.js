// SOAP workbench (SoapUI-style): WSDL projects → interfaces → operations → requests, generated
// sample envelopes, endpoints, HTTP auth / WS-Security (UsernameToken, Timestamp, X.509
// signatures) / mutual TLS, assertions, SOAP security probes, and test cases with property
// transfers and data-driven loops. State lives in the project store (pstore key "soap").
import { h, toast, split, modal, contextMenu, formDialog, confirmDialog, debounce, esc, copyText, store, save } from '../util.js';
import * as es from '../emptystate.js';
import { iconEl, icon } from '../icons.js';
import { createEditor, createMessagePane } from '../editor.js';
import { invoke } from '../api.js';
import { on, emit, state } from '../store.js';
import { pget, pset } from '../pstore.js';
import { sendRequestToRepeater, sendRequestToIntruder, sendRequestToFuzzer, runActiveChecks } from '../actions.js';
import { viewerMenu } from '../menus.js';
import { startJob } from '../jobs.js';
import { inScope } from '../scopematch.js';
import { vaultAccounts, refreshVault } from '../vault.js';
import { importClientCert } from '../netsettings.js';

const uid = () => Math.random().toString(36).slice(2, 10);
const defaultAuth = () => ({ kind: 'none', username: '', password: '', token: '', ws: { username_token: false, username: '', password: '', password_type: 'digest', nonce: true, created: true, timestamp: false, ttl: 300, sign: false, cert_id: '', algorithm: 'sha256', sign_timestamp: true, sign_username_token: false, must_understand: true } });
const ASSERTIONS = [
  ['valid', 'Valid SOAP response', null],
  ['not_fault', 'Not a SOAP Fault', null],
  ['fault', 'Is a SOAP Fault', null],
  ['status', 'HTTP status is', '200'],
  ['contains', 'Contains', 'text'],
  ['not_contains', 'Does not contain', 'text'],
  ['regex', 'Matches regex', 'pattern'],
  ['xpath', 'XPath', '//*[local-name()="sessionid"]'],
  ['time', 'Response time ≤ (ms)', '2000'],
];

let root, treeEl, mainEl, searchIn;
let data = { v: 1, projects: [] };
let sel = null;
let expanded = new Set(store('soap.expanded', []));
let q = '';

const persist = debounce(() => pset('soap', data), 300);
const proj = (pid) => data.projects.find((p) => p.id === pid);
const reqOf = (p, rid) => p?.requests.find((r) => r.id === rid);
const ifaceOf = (p, name) => p?.def?.interfaces.find((i) => i.name === name);
const opOf = (p, iface, op) => ifaceOf(p, iface)?.operations.find((o) => o.name === op);
function endpointsOf(p, iface) {
  const own = (p.endpoints && p.endpoints[iface]) || [];
  const def = ifaceOf(p, iface)?.endpoints || [];
  return [...new Set([...own, ...def])];
}

// ---------------------------------------------------------------------------- import

async function importUrl() {
  const r = await formDialog('Import WSDL from a URL', [
    { key: 'url', label: 'WSDL URL (e.g. https://api.example.com/Service.svc?wsdl)', value: '' },
    { key: 'headers', label: 'Extra request headers, if the WSDL needs auth (one per line, e.g. Authorization: Basic …)', type: 'textarea', value: '' },
  ], { ok: 'Import' });
  if (!r?.url?.trim()) return;
  await importWith(() => invoke('soap_load_url', { url: r.url.trim(), headers: r.headers.split('\n').map((x) => x.trim()).filter(Boolean) }), r.headers);
}

async function importFile() {
  await importWith(() => invoke('soap_load_file'));
}

async function importHistory() {
  const rows = (state.rows || []).filter((r) => /wsdl/i.test(`${r.path}?${r.query}`) && (r.status === 200)).slice(-200).reverse();
  if (!rows.length) return toast('No WSDL responses in History yet (URLs containing "wsdl" with a 200 response)', 'info', 5000);
  const list = h('div', { class: 'sp-pick' }, rows.map((r) => h('button', { class: 'sp-pick-row', onclick: () => { close(); importWith(() => invoke('soap_load_history', { id: r.id })); } },
    h('span', { class: 'mono' }, `#${r.id}`), h('span', { class: 'mono sp-pick-url' }, `${r.host}${r.path}${r.query ? '?' + r.query : ''}`))));
  const close = modal({ title: 'Import a WSDL captured in History', body: list, width: 760, actions: [{ label: 'Cancel', action: (c) => c() }] });
}

async function importWith(fn, headers = '') {
  const t = toast('Loading the WSDL and its imports…', 'info', 30000);
  try {
    const def = await fn();
    document.querySelectorAll('#toasts .toast').forEach((x) => x.textContent.startsWith('Loading the WSDL') && x.remove());
    if (!def) return;
    addProject(def, headers);
  } catch (e) {
    document.querySelectorAll('#toasts .toast').forEach((x) => x.textContent.startsWith('Loading the WSDL') && x.remove());
    toast(String(e), 'error', 8000);
  }
  return t;
}

function addProject(def, headers = '') {
  const p = { id: uid(), name: def.name || 'Service', kind: 'wsdl', def, source: def.source, auth: defaultAuth(), headers: headers.split('\n').map((x) => x.trim()).filter(Boolean), endpoints: {}, requests: [], tests: [] };
  data.projects.push(p);
  expanded.add(`p:${p.id}`);
  for (const i of def.interfaces) expanded.add(`i:${p.id}:${i.name}`);
  save('soap.expanded', [...expanded]);
  persist();
  const ops = def.interfaces.reduce((n, i) => n + i.operations.length, 0);
  toast(`${p.name}: ${def.interfaces.length} interface${def.interfaces.length === 1 ? '' : 's'}, ${ops} operations${def.warnings.length ? ` · ${def.warnings.length} warning${def.warnings.length === 1 ? '' : 's'}` : ''}`, def.warnings.length ? 'info' : 'ok', 5000);
  select({ kind: 'project', pid: p.id });
}

async function refreshProject(p) {
  if (!p.source) return;
  try {
    const def = /^https?:/i.test(p.source) ? await invoke('soap_load_url', { url: p.source, headers: p.headers || [] }) : await invoke('soap_load_path', { path: p.source });
    p.def = def;
    persist();
    renderTree();
    renderMain();
    toast('Definition reloaded: existing requests are kept', 'ok', 2500);
  } catch (e) { toast(String(e), 'error', 6000); }
}

/** A captured SOAP request (from History / anywhere) → the "Captured requests" project. */
export function openCaptured({ target, text, name }) {
  const [head, ...rest] = text.replace(/\r\n/g, '\n').split('\n\n');
  const body = rest.join('\n\n');
  const lines = head.split('\n');
  const [, path = '/'] = (lines[0] || '').split(' ');
  const hdr = (n) => lines.slice(1).find((l) => l.toLowerCase().startsWith(n.toLowerCase() + ':'))?.slice(n.length + 1).trim() || '';
  const ct = hdr('Content-Type');
  const version = /application\/soap\+xml/i.test(ct) || /soap-envelope"/.test(body) && body.includes('2003/05') ? '1.2' : '1.1';
  const action = (hdr('SOAPAction') || (/action="([^"]*)"/i.exec(ct) || [])[1] || '').replace(/^"|"$/g, '');
  const origin = `${target.tls ? 'https' : 'http'}://${target.host}${(target.tls && target.port === 443) || (!target.tls && target.port === 80) ? '' : ':' + target.port}`;
  let p = data.projects.find((x) => x.kind === 'captured');
  if (!p) { p = { id: uid(), name: 'Captured requests', kind: 'captured', def: null, auth: defaultAuth(), headers: [], endpoints: {}, requests: [], tests: [] }; data.projects.unshift(p); }
  const op = (/<(?:[\w.-]+:)?Body[^>]*>\s*<(?:[\w.-]+:)?([\w.-]+)/.exec(body) || [])[1] || 'request';
  const skip = /^(host|content-length|content-type|soapaction|connection|accept-encoding|user-agent)$/i;
  const r = { id: uid(), iface: '', op, name: name || op, endpoint: origin + path, version, action, xml: body.trim(), headers: lines.slice(1).filter((l) => l.includes(':') && !skip.test(l.split(':')[0].trim())), inherit: true, auth: defaultAuth(), assertions: [], last: null };
  p.requests.push(r);
  expanded.add(`p:${p.id}`);
  persist();
  emit('navigate', 'soap');
  select({ kind: 'request', pid: p.id, rid: r.id });
}

// ---------------------------------------------------------------------------- tree

function toggle(key) {
  expanded.has(key) ? expanded.delete(key) : expanded.add(key);
  save('soap.expanded', [...expanded]);
  renderTree();
}

function node(key, depth, ic, label, { selected = false, onclick, oncontext, ondbl, badge = null, leaf = false, title = '' } = {}) {
  const open = expanded.has(key);
  const el = h('div', { class: 'sp-node' + (selected ? ' sel' : ''), style: { paddingLeft: `${6 + depth * 16}px` }, title },
    leaf ? h('span', { class: 'sp-tw' }) : h('span', { class: 'sp-tw' + (open ? ' open' : ''), html: icon('chevron'), onclick: (e) => { e.stopPropagation(); toggle(key); } }),
    h('span', { class: 'sp-ic', html: icon(ic) }), h('span', { class: 'sp-lbl' }, label), badge);
  el.addEventListener('click', () => onclick?.());
  if (ondbl) el.addEventListener('dblclick', ondbl);
  if (oncontext) el.addEventListener('contextmenu', (e) => { e.preventDefault(); oncontext(e); });
  return el;
}

const isSel = (s) => sel && Object.keys(s).every((k) => sel[k] === s[k]);
const matchQ = (...xs) => !q || xs.some((x) => String(x || '').toLowerCase().includes(q));

function renderTree() {
  treeEl.replaceChildren();
  if (!data.projects.length) {
    treeEl.append(h('div', { class: 'sp-empty' },
      h('div', { class: 'sp-empty-t' }, 'No SOAP projects yet'),
      h('p', {}, 'Import a WSDL to get every operation with a ready-made request, or send a captured SOAP request here from History.'),
      h('div', { class: 'sp-empty-a' },
        h('button', { class: 'btn primary sm', onclick: importUrl }, iconEl('globe'), 'From URL…'),
        h('button', { class: 'btn sm', onclick: importFile }, iconEl('file'), 'From file…'),
        h('button', { class: 'btn sm', onclick: importHistory }, iconEl('history'), 'From History…'))));
    return;
  }
  for (const p of data.projects) {
    const pk = `p:${p.id}`;
    treeEl.append(node(pk, 0, 'folder', p.name, { selected: isSel({ kind: 'project', pid: p.id }), onclick: () => select({ kind: 'project', pid: p.id }), oncontext: (e) => projectMenu(p, e) }));
    if (!expanded.has(pk)) continue;
    for (const i of p.def?.interfaces || []) {
      const ik = `i:${p.id}:${i.name}`;
      const ops = i.operations.filter((o) => matchQ(o.name, o.soap_action, i.name) || p.requests.some((r) => r.iface === i.name && r.op === o.name && matchQ(r.name)));
      if (q && !ops.length) continue;
      treeEl.append(node(ik, 1, 'envelope', i.name, { selected: isSel({ kind: 'iface', pid: p.id, iface: i.name }), onclick: () => select({ kind: 'iface', pid: p.id, iface: i.name }), badge: h('span', { class: 'sp-badge' }, `SOAP ${i.soap_version}`) }));
      if (!expanded.has(ik) && !q) continue;
      for (const o of ops) {
        const ok = `o:${p.id}:${i.name}:${o.name}`;
        const reqs = p.requests.filter((r) => r.iface === i.name && r.op === o.name);
        treeEl.append(node(ok, 2, 'send', o.name, {
          selected: isSel({ kind: 'op', pid: p.id, iface: i.name, op: o.name }),
          onclick: () => openOperation(p, i.name, o.name),
          oncontext: (e) => opMenu(p, i, o, e),
          leaf: !reqs.length,
          title: o.soap_action,
        }));
        if (expanded.has(ok) || q) for (const r of reqs) treeEl.append(requestNode(p, r, 3));
      }
    }
    // captured requests (no interface)
    for (const r of p.requests.filter((x) => !x.iface && matchQ(x.name, x.endpoint))) treeEl.append(requestNode(p, r, 1));
    // test cases
    const tk = `t:${p.id}`;
    treeEl.append(node(tk, 1, 'checklist', `Test cases (${(p.tests || []).length})`, { onclick: () => toggle(tk), oncontext: (e) => contextMenu(e.clientX, e.clientY, [{ label: 'New test case', action: () => newTest(p) }]), leaf: !(p.tests || []).length }));
    if (expanded.has(tk)) for (const t of p.tests || []) {
      treeEl.append(node(`tc:${t.id}`, 2, 'play', t.name, { leaf: true, selected: isSel({ kind: 'test', pid: p.id, tid: t.id }), onclick: () => select({ kind: 'test', pid: p.id, tid: t.id }),
        oncontext: (e) => contextMenu(e.clientX, e.clientY, [{ label: 'Rename', action: async () => { const r = await formDialog('Rename test case', [{ key: 'n', label: 'Name', value: t.name }]); if (r?.n) { t.name = r.n; persist(); renderTree(); } } }, { label: 'Delete', danger: true, action: () => { p.tests = p.tests.filter((x) => x !== t); persist(); if (sel?.tid === t.id) select({ kind: 'project', pid: p.id }); else renderTree(); } }]) }));
    }
  }
}

function requestNode(p, r, depth) {
  const last = r.last;
  const badge = last ? h('span', { class: 'sp-st ' + (last.fault || last.status >= 400 || !last.status ? 'bad' : 'ok') }, last.status || 'ERR') : null;
  return node(`r:${r.id}`, depth, 'file', r.name, { leaf: true, badge, selected: isSel({ kind: 'request', pid: p.id, rid: r.id }), onclick: () => select({ kind: 'request', pid: p.id, rid: r.id }), oncontext: (e) => requestMenu(p, r, e) });
}

function projectMenu(p, e) {
  contextMenu(e.clientX, e.clientY, [
    { header: p.name },
    p.def ? { label: 'Reload definition', action: () => refreshProject(p) } : null,
    { label: 'Auth & headers…', action: () => select({ kind: 'project', pid: p.id }) },
    { label: 'New test case', action: () => newTest(p) },
    { label: 'Rename', action: async () => { const r = await formDialog('Rename project', [{ key: 'n', label: 'Name', value: p.name }]); if (r?.n) { p.name = r.n; persist(); renderTree(); renderMain(); } } },
    { sep: true },
    { label: 'Delete project', danger: true, action: async () => { if (await confirmDialog('Delete project?', `${p.name} with its ${p.requests.length} requests and ${(p.tests || []).length} test cases.`, { ok: 'Delete', danger: true })) { data.projects = data.projects.filter((x) => x !== p); persist(); sel = null; renderTree(); renderMain(); } } },
  ].filter(Boolean));
}

function opMenu(p, i, o, e) {
  contextMenu(e.clientX, e.clientY, [
    { header: o.name },
    { label: 'New request', action: () => newRequest(p, i, o) },
    { label: 'Copy SOAPAction', action: () => copyText(o.soap_action) },
  ]);
}

function requestMenu(p, r, e) {
  contextMenu(e.clientX, e.clientY, [
    { header: r.name },
    { label: 'Rename', action: async () => { const x = await formDialog('Rename request', [{ key: 'n', label: 'Name', value: r.name }]); if (x?.n) { r.name = x.n; persist(); renderTree(); renderMain(); } } },
    { label: 'Clone', action: () => { const c = { ...structuredClone(r), id: uid(), name: `${r.name} copy`, last: null }; p.requests.push(c); persist(); select({ kind: 'request', pid: p.id, rid: c.id }); } },
    { label: 'Add to a test case', action: () => addToTest(p, r) },
    { sep: true },
    { label: 'Delete', danger: true, action: () => { p.requests = p.requests.filter((x) => x !== r); persist(); if (sel?.rid === r.id) select({ kind: 'project', pid: p.id }); else renderTree(); } },
  ]);
}

function newRequest(p, i, o) {
  const n = p.requests.filter((r) => r.iface === i.name && r.op === o.name).length + 1;
  const r = { id: uid(), iface: i.name, op: o.name, name: `Request ${n}`, endpoint: endpointsOf(p, i.name)[0] || '', version: i.soap_version, action: o.soap_action, xml: o.request, headers: [], inherit: true, auth: defaultAuth(), assertions: [{ id: uid(), type: 'valid' }, { id: uid(), type: 'not_fault' }], last: null };
  p.requests.push(r);
  expanded.add(`o:${p.id}:${i.name}:${o.name}`);
  save('soap.expanded', [...expanded]);
  persist();
  select({ kind: 'request', pid: p.id, rid: r.id });
  return r;
}

function openOperation(p, iface, op) {
  const first = p.requests.find((r) => r.iface === iface && r.op === op);
  if (first) { expanded.add(`o:${p.id}:${iface}:${op}`); select({ kind: 'request', pid: p.id, rid: first.id }); return; }
  newRequest(p, ifaceOf(p, iface), opOf(p, iface, op));
}

function select(s) {
  sel = s;
  data.sel = s;
  persist();
  renderTree();
  renderMain();
}

// ---------------------------------------------------------------------------- shared: auth panel

function authPanel(auth, onChange, { endpoint = '', inherit = null } = {}) {
  const el = h('div', { class: 'sp-auth' });
  const ch = () => { onChange(); draw(); };
  const inp = (obj, key, attrs = {}) => {
    const i = h('input', { class: 'input sm' + (attrs.mono ? ' mono' : ''), spellcheck: 'false', autocomplete: 'off', type: attrs.type || 'text', placeholder: attrs.placeholder || '' });
    i.value = obj[key] ?? '';
    i.addEventListener('input', () => { obj[key] = attrs.num ? (parseInt(i.value, 10) || 0) : i.value; onChange(); });
    return i;
  };
  const cb = (obj, key, label, redraw = false) => {
    const c = h('input', { type: 'checkbox' });
    c.checked = !!obj[key];
    c.addEventListener('change', () => { obj[key] = c.checked; redraw ? ch() : onChange(); });
    return h('label', { class: 'sp-cb' }, c, label);
  };
  const vaultBtn = (target, ukey, pkey) => h('button', { class: 'btn ghost sm', title: 'Fill from a test account in the vault (placeholders, filled in when sent)', onclick: async (e) => {
    await refreshVault();
    const accs = vaultAccounts();
    const r = e.currentTarget.getBoundingClientRect();
    contextMenu(r.left, r.bottom + 4, accs.length ? accs.map((a) => ({ label: `${a.label}${a.role ? ` · ${a.role}` : ''}`, action: () => { target[ukey] = `{{vault:${a.label}:username}}`; target[pkey] = `{{vault:${a.label}:password}}`; ch(); } })) : [{ header: 'No accounts in the vault yet' }, { label: 'Open Accounts', action: () => emit('navigate', 'accounts') }]);
  } }, iconEl('key'), 'From vault');
  function draw() {
    el.replaceChildren();
    if (inherit) {
      const c = h('input', { type: 'checkbox' });
      c.checked = inherit.get();
      c.addEventListener('change', () => { inherit.set(c.checked); draw(); });
      el.append(h('label', { class: 'sp-cb sp-inherit' }, c, 'Use the project\'s auth & headers'));
      if (inherit.get()) { el.append(h('div', { class: 'sp-faint' }, 'Change them on the project (click the project in the tree).')); return; }
    }
    const kind = h('select', { class: 'select sm' }, [['none', 'No HTTP auth'], ['basic', 'Basic'], ['bearer', 'Bearer token'], ['digest', 'Digest']].map(([v, l]) => h('option', { value: v }, l)));
    kind.value = auth.kind || 'none';
    kind.addEventListener('change', () => { auth.kind = kind.value; ch(); });
    const httpRow = h('div', { class: 'sp-row' }, h('span', { class: 'sp-k' }, 'HTTP'), kind);
    if (auth.kind === 'basic' || auth.kind === 'digest') httpRow.append(inp(auth, 'username', { placeholder: 'username' }), inp(auth, 'password', { placeholder: 'password', type: 'password' }), vaultBtn(auth, 'username', 'password'));
    if (auth.kind === 'bearer') httpRow.append(inp(auth, 'token', { placeholder: 'token or {{vault:label:api_key}}', mono: true }));
    el.append(httpRow);
    // WS-Security
    const ws = auth.ws;
    el.append(h('div', { class: 'sp-sub' }, 'WS-Security'));
    const ut = h('div', { class: 'sp-row' }, cb(ws, 'username_token', 'UsernameToken', true));
    if (ws.username_token) {
      const pt = h('select', { class: 'select sm' }, h('option', { value: 'digest' }, 'PasswordDigest'), h('option', { value: 'text' }, 'PasswordText'));
      pt.value = ws.password_type || 'digest';
      pt.addEventListener('change', () => { ws.password_type = pt.value; onChange(); });
      ut.append(inp(ws, 'username', { placeholder: 'username' }), inp(ws, 'password', { placeholder: 'password', type: 'password' }), pt, cb(ws, 'nonce', 'Nonce'), cb(ws, 'created', 'Created'), vaultBtn(ws, 'username', 'password'));
    }
    el.append(ut);
    const ts = h('div', { class: 'sp-row' }, cb(ws, 'timestamp', 'Timestamp', true));
    if (ws.timestamp) ts.append(h('span', { class: 'sp-faint' }, 'valid for'), inp(ws, 'ttl', { num: true }), h('span', { class: 'sp-faint' }, 'seconds'));
    el.append(ts);
    const sg = h('div', { class: 'sp-row' }, cb(ws, 'sign', 'X.509 signature', true));
    if (ws.sign) {
      const certs = state.settings?.client_certs || [];
      const cs = h('select', { class: 'select sm' }, h('option', { value: '' }, certs.length ? 'Choose a certificate…' : 'No certificates yet'), certs.map((c) => h('option', { value: c.id }, `${c.label}${c.hosts ? ` (${c.hosts})` : ''}`)));
      cs.value = ws.cert_id || '';
      cs.addEventListener('change', () => { ws.cert_id = cs.value; onChange(); });
      const alg = h('select', { class: 'select sm', title: 'Signature is RSA-SHA256 (or ECDSA-P256-SHA256); this picks the reference digests' }, h('option', { value: 'sha256' }, 'SHA-256 digests'), h('option', { value: 'sha1' }, 'SHA-1 digests (legacy)'));
      alg.value = ws.algorithm || 'sha256';
      alg.addEventListener('change', () => { ws.algorithm = alg.value; onChange(); });
      sg.append(cs, h('button', { class: 'btn ghost sm', onclick: () => importClientCert(() => draw(), hostOf(endpoint)) }, iconEl('upload'), 'Import…'), alg,
        h('span', { class: 'sp-faint' }, 'signs:'), h('span', { class: 'sp-cb sp-on' }, 'Body'), cb(ws, 'sign_timestamp', 'Timestamp'), cb(ws, 'sign_username_token', 'UsernameToken'));
    }
    el.append(sg);
    if (ws.username_token || ws.timestamp || ws.sign) el.append(h('div', { class: 'sp-row' }, cb(ws, 'must_understand', 'mustUnderstand="1" on the Security header')));
    // mutual TLS
    el.append(h('div', { class: 'sp-sub' }, 'TLS client certificate (mutual TLS)'));
    const host = hostOf(endpoint);
    const certs = state.settings?.client_certs || [];
    const m = certs.find((c) => c.enabled && host && inScope(c.hosts.split(',').map((x) => x.trim()).filter(Boolean), host));
    el.append(h('div', { class: 'sp-row' },
      m ? h('span', { class: 'sp-ok' }, iconEl('shieldcheck'), `“${m.label}” is presented to ${host}`) : h('span', { class: 'sp-faint' }, host ? `No client certificate is set up for ${host}.` : 'Set an endpoint first.'),
      h('button', { class: 'btn ghost sm', onclick: () => importClientCert(() => draw(), host) }, iconEl('upload'), m ? 'Add another…' : 'Import certificate…')));
  }
  draw();
  return el;
}

function hostOf(url) { try { return new URL(url).hostname; } catch { return ''; } }

// ---------------------------------------------------------------------------- shared: build / send

function substitute(s, props) {
  if (!props || !s) return s;
  return String(s).replace(/\$\{(?:#(?:TestCase|Project|TestSuite)#)?([\w.-]+)\}/g, (m, k) => (k in props ? props[k] : m));
}

function soapReq(p, r, props = null) {
  const inherit = r.inherit !== false;
  const auth = structuredClone(inherit ? p.auth : r.auth);
  if (props) {
    for (const k of ['username', 'password', 'token']) auth[k] = substitute(auth[k], props);
    for (const k of ['username', 'password']) auth.ws[k] = substitute(auth.ws[k], props);
  }
  return {
    endpoint: substitute(r.endpoint, props),
    version: r.version || '1.1',
    action: substitute(r.action, props),
    xml: substitute(r.xml, props),
    headers: [...(p.headers || []), ...(r.headers || [])].map((x) => substitute(x, props)),
    auth,
    name: `${r.op ? r.op + ' · ' : ''}${r.name}`,
  };
}

function bodyOf(view) {
  const raw = view?.raw || '';
  const i = raw.search(/\r?\n\r?\n/);
  return i < 0 ? '' : raw.slice(i).replace(/^\r?\n\r?\n/, '');
}

function nsResolver(doc) {
  const map = {};
  const walk = (n) => { for (const a of n.attributes || []) { if (a.name.startsWith('xmlns:')) map[a.name.slice(6)] = a.value; } for (const c of n.children || []) walk(c); };
  if (doc.documentElement) walk(doc.documentElement);
  map.soapenv ||= 'http://schemas.xmlsoap.org/soap/envelope/';
  map.soap ||= map.soapenv;
  map.soap12 ||= 'http://www.w3.org/2003/05/soap-envelope';
  return (prefix) => map[prefix] || null;
}

function xpathValue(xml, expr) {
  const doc = new DOMParser().parseFromString(xml, 'text/xml');
  if (doc.querySelector('parsererror')) throw new Error('The response is not XML');
  const r = doc.evaluate(expr, doc, nsResolver(doc), XPathResult.ANY_TYPE, null);
  if (r.resultType === XPathResult.STRING_TYPE) return { found: true, value: r.stringValue };
  if (r.resultType === XPathResult.NUMBER_TYPE) return { found: true, value: String(r.numberValue) };
  if (r.resultType === XPathResult.BOOLEAN_TYPE) return { found: r.booleanValue, value: String(r.booleanValue) };
  const n = r.iterateNext();
  return n ? { found: true, value: n.textContent } : { found: false, value: '' };
}

function runAssertion(a, res) {
  const body = bodyOf(res.response);
  try {
    switch (a.type) {
      case 'valid': {
        const doc = new DOMParser().parseFromString(body, 'text/xml');
        const ok = !doc.querySelector('parsererror') && doc.documentElement?.localName === 'Envelope';
        return [ok, ok ? 'SOAP envelope' : 'Not a SOAP envelope'];
      }
      case 'not_fault': return [!res.fault, res.fault ? `Fault: ${res.fault}` : 'No fault'];
      case 'fault': return [!!res.fault, res.fault ? `Fault: ${res.fault}` : 'No fault'];
      case 'status': { const want = String(a.arg || '200').split(/[\s,]+/).filter(Boolean); return [want.includes(String(res.status)), `HTTP ${res.status}`]; }
      case 'contains': return [!!a.arg && body.includes(a.arg), body.includes(a.arg) ? 'found' : 'not found'];
      case 'not_contains': return [!a.arg || !body.includes(a.arg), body.includes(a.arg) ? 'found' : 'not found'];
      case 'regex': { const m = new RegExp(a.arg || '').exec(body); return [!!m, m ? `matched “${m[0].slice(0, 60)}”` : 'no match']; }
      case 'xpath': {
        const r = xpathValue(body, a.arg || '/');
        if (a.arg2) return [r.value === a.arg2, `= “${r.value.slice(0, 80)}”`];
        return [r.found, r.found ? `= “${r.value.slice(0, 80)}”` : 'no match'];
      }
      case 'time': return [res.ms <= (parseInt(a.arg, 10) || 0), `${res.ms} ms`];
      default: return [true, ''];
    }
  } catch (e) { return [false, String(e.message || e)]; }
}

async function showExchange(id) {
  let e;
  try { e = await invoke('history_get', { id: +id }); } catch (err) { return toast(String(err), 'error'); }
  if (!e) return toast(`History item #${id} not found`, 'error');
  const req = createMessagePane({ title: 'Request', storeKey: 'soap-x-req' });
  const resp = createMessagePane({ title: 'Response', storeKey: 'soap-x-resp', renderable: true });
  req.setMessage(e.request);
  if (e.response) resp.setMessage(e.response, { reflectFrom: e.request.raw });
  modal({ title: `#${id}  ${e.summary.method} ${e.url}`, width: 1150, body: h('div', { class: 'sp-xmodal' }, split([req.el, resp.el], { dir: 'h', key: 'soap-x' })),
    actions: [{ label: 'Send to Repeater', cls: 'primary', action: (c) => { sendRequestToRepeater(e.target, e.request.raw); c(); } }, { label: 'Close', action: (c) => c() }] });
}

// ---------------------------------------------------------------------------- main views

function renderMain() {
  mainEl.replaceChildren();
  const p = sel && proj(sel.pid);
  if (!p) { mainEl.append(es.note(data.projects.length ? 'Select an interface, operation or request' : es.idle('Nothing imported yet', 'Operations, requests, probes and test cases of the imported WSDL open here.', 'envelope'))); return; }
  if (sel.kind === 'project') return projectView(p);
  if (sel.kind === 'iface') return ifaceView(p, ifaceOf(p, sel.iface));
  if (sel.kind === 'request') { const r = reqOf(p, sel.rid); return r ? requestView(p, r) : projectView(p); }
  if (sel.kind === 'test') { const t = (p.tests || []).find((x) => x.id === sel.tid); return t ? testView(p, t) : projectView(p); }
  projectView(p);
}

function projectView(p) {
  const def = p.def;
  const ops = def ? def.interfaces.reduce((n, i) => n + i.operations.length, 0) : 0;
  const hdr = h('textarea', { class: 'input mono sp-hdrs', placeholder: 'X-Api-Key: {{vault:svc:api_key}}', spellcheck: 'false' });
  hdr.value = (p.headers || []).join('\n');
  hdr.addEventListener('input', () => { p.headers = hdr.value.split('\n').map((x) => x.trim()).filter(Boolean); persist(); });
  const firstEndpoint = def?.interfaces.flatMap((i) => endpointsOf(p, i.name))[0] || p.requests[0]?.endpoint || '';
  mainEl.append(h('div', { class: 'sp-page' },
    h('div', { class: 'sp-ph' }, h('span', { class: 'sp-title' }, p.name), h('div', { class: 'spacer' }),
      def ? h('button', { class: 'btn ghost sm', onclick: () => refreshProject(p) }, iconEl('refresh'), 'Reload definition') : null),
    def ? h('div', { class: 'sp-kv' },
      h('span', {}, 'Source'), h('span', { class: 'mono sp-sel' }, def.source),
      h('span', {}, 'Namespace'), h('span', { class: 'mono sp-sel' }, def.target_ns || '—'),
      h('span', {}, 'Contents'), h('span', {}, `${def.interfaces.length} interfaces · ${ops} operations · ${def.docs.length} documents · ${p.requests.length} requests · ${(p.tests || []).length} test cases`)) : h('div', { class: 'sp-faint' }, 'Requests sent here from History. They have no WSDL, but everything else works: auth, WS-Security, assertions, probes and test cases.'),
    def?.warnings.length ? h('div', { class: 'sp-warn' }, def.warnings.map((w) => h('div', {}, iconEl('alert'), w))) : null,
    h('div', { class: 'sp-sec' }, 'Authentication (default for every request in this project)'),
    authPanel(p.auth, persist, { endpoint: firstEndpoint }),
    h('div', { class: 'sp-sec' }, 'Extra HTTP headers (every request)'),
    hdr));
}

function ifaceView(p, i) {
  if (!i) return projectView(p);
  let tab = store('soap.itab', 'overview');
  const body = h('div', { class: 'sp-ibody' });
  const seg = h('div', { class: 'seg' }, [['overview', 'Overview'], ['endpoints', 'Service endpoints'], ['wsdl', 'WSDL content']].map(([k, l]) => h('button', { 'data-m': k, onclick: () => { tab = k; save('soap.itab', k); draw(); } }, l)));
  function draw() {
    seg.querySelectorAll('button').forEach((b) => b.classList.toggle('on', b.dataset.m === tab));
    body.replaceChildren();
    if (tab === 'overview') {
      body.append(h('div', { class: 'sp-kv' },
        h('span', {}, 'Binding'), h('span', { class: 'mono' }, i.name),
        h('span', {}, 'Port type'), h('span', { class: 'mono' }, i.port_type),
        h('span', {}, 'SOAP version'), h('span', {}, i.soap_version),
        h('span', {}, 'Style'), h('span', {}, i.style)),
      h('table', { class: 'sp-table' }, h('thead', {}, h('tr', {}, ['Operation', 'SOAPAction', 'Style', 'Input', 'Output', 'Requests'].map((c) => h('th', {}, c)))),
        h('tbody', {}, i.operations.map((o) => h('tr', { class: 'clickable', onclick: () => openOperation(p, i.name, o.name), title: o.doc || '' },
          h('td', { class: 'mono' }, o.name), h('td', { class: 'mono sp-dim' }, o.soap_action || '—'), h('td', {}, o.style), h('td', { class: 'mono sp-dim' }, o.input), h('td', { class: 'mono sp-dim' }, o.output),
          h('td', {}, String(p.requests.filter((r) => r.iface === i.name && r.op === o.name).length)))))));
    } else if (tab === 'endpoints') {
      const list = h('div', { class: 'sp-eps' });
      const drawEps = () => {
        list.replaceChildren(...endpointsOf(p, i.name).map((ep) => h('div', { class: 'sp-ep' }, h('span', { class: 'mono' }, ep),
          (p.endpoints?.[i.name] || []).includes(ep) ? h('button', { class: 'btn ghost sm icon', html: icon('x'), title: 'Remove', onclick: () => { p.endpoints[i.name] = p.endpoints[i.name].filter((x) => x !== ep); persist(); drawEps(); } }) : h('span', { class: 'sp-faint' }, 'from the WSDL'),
          h('button', { class: 'btn ghost sm', onclick: () => { for (const r of p.requests.filter((r) => r.iface === i.name)) r.endpoint = ep; persist(); toast(`All ${i.name} requests now use ${ep}`, 'ok', 2000); } }, 'Use for all requests'))));
      };
      drawEps();
      body.append(h('div', { class: 'sp-faint' }, 'WSDLs often point at internal hosts: add the real endpoint you are testing and use it for all requests.'), list,
        h('button', { class: 'btn sm', onclick: async () => { const r = await formDialog('Add endpoint', [{ key: 'u', label: 'Endpoint URL', value: 'https://' }]); if (r?.u && /^https?:\/\//i.test(r.u)) { p.endpoints ||= {}; p.endpoints[i.name] = [...(p.endpoints[i.name] || []), r.u.trim()]; persist(); drawEps(); } } }, iconEl('plus'), 'Add endpoint'));
    } else {
      wsdlContent(p, body);
    }
  }
  mainEl.append(h('div', { class: 'sp-page sp-iface' }, h('div', { class: 'sp-ph' }, h('span', { class: 'sp-title' }, i.name), h('span', { class: 'sp-badge' }, `SOAP ${i.soap_version}`), h('div', { class: 'spacer' }), seg), body));
  draw();
}

function wsdlContent(p, body) {
  const def = p.def;
  const ed = createEditor({ mode: 'code:xml', readOnly: true });
  let doc = 0;
  const show = (i, term = '') => { doc = i; ed.value = def.docs[i]?.text || ''; title.textContent = def.docs[i]?.url || ''; if (term) setTimeout(() => ed.setSearch(term), 30); docList.querySelectorAll('.sp-doc').forEach((d, j) => d.classList.toggle('sel', j === i)); };
  const title = h('div', { class: 'sp-doc-title mono' });
  const docList = h('div', {}, def.docs.map((d, i) => h('div', { class: 'sp-doc', onclick: () => show(i) }, h('span', { class: 'sp-badge' }, d.kind.toUpperCase()), h('span', { class: 'mono' }, d.url.split(/[\\/]/).pop() || d.url))));
  const c = def.components;
  const group = (label, list) => list.length ? h('details', { class: 'sp-comp', open: list.length < 25 }, h('summary', {}, `${label} (${list.length})`),
    list.map((n) => h('div', { class: 'sp-comp-i mono', onclick: () => { const i = def.docs.findIndex((d) => d.text.includes(`name="${n}"`)); show(i < 0 ? doc : i, `name="${n}"`); } }, n))) : null;
  const left = h('div', { class: 'sp-wsdl-left' }, h('div', { class: 'sp-sub' }, 'Documents'), docList, h('div', { class: 'sp-sub' }, 'Components'),
    group('Complex types', c.complex_types), group('Simple types', c.simple_types), group('Global elements', c.elements), group('Messages', c.messages), group('Port types', c.port_types), group('Bindings', c.bindings), group('Services', c.services), group('Schemas', c.schemas));
  body.append(h('div', { class: 'sp-wsdl' }, split([left, h('div', { class: 'pane' }, h('div', { class: 'pane-head' }, title), h('div', { class: 'pane-body' }, ed.el))], { dir: 'h', key: 'soap-wsdl', initial: 0.28 })));
  show(0);
}

// ---------------------------------------------------------------------------- request editor

let probeOpts = { dos: false };

function requestView(p, r) {
  const op = r.iface ? opOf(p, r.iface, r.op) : null;
  const iface = r.iface ? ifaceOf(p, r.iface) : null;
  r.auth ||= defaultAuth();
  r.assertions ||= [];
  r.headers ||= [];
  // ---- toolbar
  const epIn = h('input', { class: 'input sm mono sp-ep-in', list: `sp-eps-${r.id}`, spellcheck: 'false', placeholder: 'https://host/service' });
  epIn.value = r.endpoint || '';
  epIn.addEventListener('input', () => { r.endpoint = epIn.value.trim(); persist(); });
  const dl = h('datalist', { id: `sp-eps-${r.id}` }, (iface ? endpointsOf(p, iface.name) : []).map((e) => h('option', { value: e })));
  const ver = h('select', { class: 'select sm', title: 'SOAP version' }, h('option', { value: '1.1' }, 'SOAP 1.1'), h('option', { value: '1.2' }, 'SOAP 1.2'));
  ver.value = r.version || '1.1';
  ver.addEventListener('change', () => { r.version = ver.value; persist(); });
  const act = h('input', { class: 'input sm mono sp-act', spellcheck: 'false', placeholder: 'SOAPAction', title: 'SOAPAction' });
  act.value = r.action || '';
  act.addEventListener('input', () => { r.action = act.value; persist(); });
  const sendBtn = h('button', { class: 'btn primary sm', title: 'Send (Ctrl+Enter)', onclick: () => send() }, iconEl('play'), 'Send');
  const statusEl = h('div', { class: 'sp-status' });
  // ---- editors
  const ed = createEditor({ mode: 'code:xml', placeholder: 'SOAP envelope', onInput: () => { r.xml = ed.value; persist(); } });
  ed.value = r.xml || '';
  const reqPane = h('div', { class: 'pane' },
    h('div', { class: 'pane-head' }, h('span', { class: 'pane-title' }, 'Request'), h('div', { class: 'spacer' }),
      h('button', { class: 'btn ghost sm', title: 'Pretty-print the XML', onclick: async () => { ed.setValueUndoable ? ed.setValueUndoable(await invoke('soap_format', { xml: ed.value })) : (ed.value = await invoke('soap_format', { xml: ed.value })); r.xml = ed.value; persist(); } }, 'Format'),
      op ? h('button', { class: 'btn ghost sm', title: 'Replace with the sample generated from the WSDL', onclick: async () => { if (await confirmDialog('Reset the request?', 'Replace this envelope with the sample generated from the WSDL.', { ok: 'Reset' })) { ed.value = op.request; r.xml = op.request; persist(); } } }, 'Reset') : null),
    h('div', { class: 'pane-body' }, ed.el));
  ed.textarea.addEventListener('keydown', (e) => { if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') { e.preventDefault(); send(); } });
  const respPane = createMessagePane({ title: 'Response', empty: es.idle('Not sent yet', 'Press Send to see the response here.', 'send'), storeKey: 'soap-resp', renderable: true, menu: (e) => viewerMenu(e, { pane: respPane, kind: 'response' }) });
  if (r.lastView) respPane.setMessage(r.lastView);
  // ---- bottom tabs
  let tab = store('soap.rtab', 'auth');
  const panel = h('div', { class: 'sp-panel' });
  const tabs = [['auth', 'Auth'], ['headers', 'Headers'], ['assertions', 'Assertions'], ['probes', 'Security probes'], ['sent', 'Sent request']];
  const seg = h('div', { class: 'seg' }, tabs.map(([k, l]) => h('button', { 'data-m': k, onclick: () => { tab = k; save('soap.rtab', k); drawPanel(); } }, l)));
  let lastResult = null;
  let lastSent = null;
  let probes = null;
  function drawPanel() {
    seg.querySelectorAll('button').forEach((b) => b.classList.toggle('on', b.dataset.m === tab));
    panel.replaceChildren();
    if (tab === 'auth') {
      panel.append(authPanel(r.auth, persist, { endpoint: r.endpoint, inherit: { get: () => r.inherit !== false, set: (v) => { r.inherit = v; persist(); } } }));
    } else if (tab === 'headers') {
      const t = h('textarea', { class: 'input mono sp-hdrs', placeholder: 'X-Request-Id: 1\nAuthorization: Bearer {{vault:alice:api_key}}', spellcheck: 'false' });
      t.value = r.headers.join('\n');
      t.addEventListener('input', () => { r.headers = t.value.split('\n').map((x) => x.trim()).filter(Boolean); persist(); });
      panel.append(h('div', { class: 'sp-faint' }, 'Added to this request (after the project headers). Content-Type and SOAPAction are set for you.'), t);
    } else if (tab === 'assertions') {
      drawAssertions();
    } else if (tab === 'probes') {
      drawProbes();
    } else {
      const v = createMessagePane({ title: 'As sent (with WS-Security)', empty: es.idle('Not sent yet', 'Send once to see the exact request.'), storeKey: 'soap-sent' });
      if (lastSent) v.setMessage(lastSent);
      panel.append(h('div', { class: 'sp-sentwrap' }, v.el));
    }
  }
  function drawAssertions() {
    const rows = r.assertions.map((a) => {
      const def = ASSERTIONS.find((x) => x[0] === a.type) || ASSERTIONS[0];
      const res = lastResult ? runAssertion(a, lastResult) : null;
      const arg = def[2] != null ? h('input', { class: 'input sm mono', value: a.arg ?? def[2], spellcheck: 'false' }) : null;
      if (arg) { if (a.arg == null) a.arg = def[2]; arg.addEventListener('input', () => { a.arg = arg.value; persist(); }); }
      const arg2 = a.type === 'xpath' ? h('input', { class: 'input sm mono', placeholder: 'expected value (optional)', value: a.arg2 || '' }) : null;
      if (arg2) arg2.addEventListener('input', () => { a.arg2 = arg2.value; persist(); });
      return h('div', { class: 'sp-as' + (res ? (res[0] ? ' pass' : ' fail') : '') },
        h('span', { class: 'sp-as-r' }, res ? (res[0] ? '✓' : '✗') : '·'), h('span', { class: 'sp-as-t' }, def[1]), arg, arg2,
        h('span', { class: 'sp-as-m' }, res ? res[1] : ''),
        h('button', { class: 'btn ghost sm icon', html: icon('x'), title: 'Remove', onclick: () => { r.assertions = r.assertions.filter((x) => x !== a); persist(); drawAssertions(); } }));
    });
    const add = h('button', { class: 'btn sm', onclick: (e) => { const b = e.currentTarget.getBoundingClientRect(); contextMenu(b.left, b.bottom + 4, ASSERTIONS.map(([t, l]) => ({ label: l, action: () => { r.assertions.push({ id: uid(), type: t }); persist(); drawAssertions(); } }))); } }, iconEl('plus'), 'Add assertion');
    panel.replaceChildren(h('div', { class: 'sp-asl' }, rows.length ? rows : h('div', { class: 'sp-faint' }, 'No assertions. They are checked after every send and in test cases.')), add);
  }
  function drawProbes() {
    const dos = h('input', { type: 'checkbox' });
    dos.checked = probeOpts.dos;
    dos.addEventListener('change', () => (probeOpts.dos = dos.checked));
    const runBtn = h('button', { class: 'btn primary sm', onclick: runProbes }, iconEl('crosshair'), 'Run SOAP probes');
    const list = h('div', { class: 'sp-probes' });
    if (probes) {
      list.append(h('div', { class: 'sp-pr sp-pr-h' }, h('span', {}, 'Result'), h('span', {}, 'Probe'), h('span', {}, 'Status'), h('span', {}, 'ms'), h('span', {}, 'What happened')));
      for (const pr of probes) list.append(h('div', { class: 'sp-pr clickable', title: pr.fault || '', onclick: () => pr.history_id && showExchange(pr.history_id) },
        h('span', { class: `sp-verdict v-${pr.verdict}` }, pr.verdict), h('span', { class: 'sp-pr-n' }, pr.name), h('span', { class: 'mono' }, pr.status || '—'), h('span', { class: 'mono' }, pr.ms), h('span', { class: 'sp-pr-d' }, pr.detail)));
    }
    panel.append(h('div', { class: 'sp-row' }, runBtn, h('label', { class: 'sp-cb' }, dos, 'Include the small entity-expansion (DoS) probe'),
      h('span', { class: 'sp-faint' }, 'Tests auth bypass, WS-Security enforcement, SOAPAction spoofing, XXE (incl. OOB), verbose faults and WSDL exposure. Findings go to Issues.')),
    h('div', { class: 'sp-row' },
      h('button', { class: 'btn ghost sm', onclick: () => build((b) => runActiveChecks([{ target: b.target, request: b.text }])) }, iconEl('shieldcheck'), 'Run active checks on every value'),
      h('button', { class: 'btn ghost sm', onclick: () => build((b) => sendRequestToFuzzer(b.target, markValues(b.text))) }, 'Fuzzer (values marked)'),
      h('button', { class: 'btn ghost sm', onclick: () => build((b) => sendRequestToIntruder(b.target, markValues(b.text))) }, 'Intruder (values marked)'),
      h('button', { class: 'btn ghost sm', onclick: () => build((b) => sendRequestToRepeater(b.target, b.text, `${r.op || 'SOAP'} ${r.name}`)) }, 'Repeater')),
    list);
  }
  async function runProbes() {
    const others = iface ? iface.operations.filter((o) => o.name !== r.op).map((o) => [o.name, o.soap_action]) : [];
    panel.querySelector('.btn.primary').disabled = true;
    panel.querySelector('.btn.primary').textContent = 'Running…';
    try {
      probes = await invoke('soap_attack', { req: soapReq(p, r), opts: { others, dos: probeOpts.dos } });
      const bad = probes.filter((x) => x.verdict === 'vulnerable').length;
      toast(bad ? `${bad} probe${bad === 1 ? '' : 's'} found a problem (added to Issues)` : 'No probe found a problem', bad ? 'error' : 'ok', 4000);
    } catch (e) { toast(String(e), 'error', 6000); }
    if (tab === 'probes') drawPanel();
  }
  async function build(fn) {
    try { fn(await invoke('soap_build', { req: soapReq(p, r) })); } catch (e) { toast(String(e), 'error', 6000); }
  }
  async function send() {
    sendBtn.disabled = true;
    statusEl.replaceChildren(h('span', { class: 'sp-faint' }, 'Sending…'));
    try {
      const res = await invoke('soap_send', { req: soapReq(p, r) });
      lastResult = res;
      lastSent = res.request;
      if (res.response) { respPane.setMessage(res.response); r.lastView = res.response.raw.length < 200000 ? res.response : null; } else respPane.setEmpty(res.error || 'No response', true);
      r.last = { status: res.status, ms: res.ms, size: res.size, fault: res.fault, history_id: res.history_id, time: Date.now() };
      persist();
      const results = r.assertions.map((a) => runAssertion(a, res));
      const failed = results.filter((x) => !x[0]).length;
      statusEl.replaceChildren(...[
        h('span', { class: 'sp-st ' + (res.fault || !res.status || res.status >= 400 ? 'bad' : 'ok') }, res.status ? `HTTP ${res.status}` : 'error'),
        h('span', {}, `${res.ms} ms`), h('span', {}, `${res.size.toLocaleString()} bytes`),
        res.fault ? h('span', { class: 'sp-fault', title: res.fault }, `Fault: ${res.fault}`) : null,
        res.error ? h('span', { class: 'sp-fault' }, res.error) : null,
        r.assertions.length ? h('span', { class: failed ? 'sp-fault' : 'sp-okt' }, failed ? `${failed} of ${results.length} assertions failed` : `${results.length} assertions passed`) : null,
        res.history_id ? h('button', { class: 'db-link', onclick: () => showExchange(res.history_id) }, `#${res.history_id}`) : null].filter(Boolean));
      renderTree();
      if (tab === 'assertions' || tab === 'sent') drawPanel();
    } catch (e) {
      statusEl.replaceChildren(h('span', { class: 'sp-fault' }, String(e)));
    } finally { sendBtn.disabled = false; }
  }
  const more = h('button', { class: 'btn ghost sm icon', title: 'More', html: icon('chevronDown'), onclick: (e) => { const b = e.currentTarget.getBoundingClientRect(); contextMenu(b.left - 180, b.bottom + 4, [
    { label: 'Send to Repeater', action: () => build((b2) => sendRequestToRepeater(b2.target, b2.text, `${r.op || 'SOAP'} ${r.name}`)) },
    { label: 'Send to Intruder (values marked)', action: () => build((b2) => sendRequestToIntruder(b2.target, markValues(b2.text))) },
    { label: 'Send to Fuzzer (values marked)', action: () => build((b2) => sendRequestToFuzzer(b2.target, markValues(b2.text))) },
    { label: 'Run active checks', action: () => build((b2) => runActiveChecks([{ target: b2.target, request: b2.text }])) },
    { label: 'Copy as curl', action: () => build((b2) => copyText(toCurl(b2))) },
    { sep: true },
    { label: 'Add to a test case', action: () => addToTest(p, r) },
    { label: 'Clone request', action: () => { const c = { ...structuredClone(r), id: uid(), name: `${r.name} copy`, last: null, lastView: null }; p.requests.push(c); persist(); select({ kind: 'request', pid: p.id, rid: c.id }); } },
  ]); } });
  const top = h('div', { class: 'sp-rtop' }, sendBtn, epIn, dl, ver, act, more);
  const opInfo = op?.doc ? h('div', { class: 'sp-opdoc' }, op.doc) : null;
  const editors = split([reqPane, respPane.el], { dir: 'h', key: 'soap-rr', initial: 0.5 });
  const bottom = h('div', { class: 'sp-bottom' }, h('div', { class: 'sp-btabs' }, seg, h('div', { class: 'spacer' }), statusEl), panel);
  mainEl.append(h('div', { class: 'sp-req' }, h('div', { class: 'sp-ph' }, h('span', { class: 'sp-title' }, r.name), h('span', { class: 'sp-dim mono' }, r.iface ? `${r.iface} › ${r.op}` : r.op), h('div', { class: 'spacer' })),
    top, opInfo, split([editors, bottom], { dir: 'v', key: 'soap-rv', initial: 0.62 })));
  drawPanel();
  if (r.last) statusEl.append(...[h('span', { class: 'sp-faint' }, `last: HTTP ${r.last.status || 'error'} · ${r.last.ms} ms`), r.last.history_id ? h('button', { class: 'db-link', onclick: () => showExchange(r.last.history_id) }, `#${r.last.history_id}`) : null].filter(Boolean));
}

/** Wraps every leaf value of the SOAP body in §…§ for Intruder / Fuzzer. */
function markValues(text) {
  const [head, ...rest] = text.split('\n\n');
  const body = rest.join('\n\n');
  const i = body.search(/<(?:[\w.-]+:)?Body[\s>]/);
  if (i < 0) return text;
  const pre = body.slice(0, i);
  const post = body.slice(i).replace(/(<(?:[\w.-]+:)?[\w.-]+(?:\s[^<>]*)?>)([^<]+)(<\/)/g, (m, a, v, c) => (v.trim() ? `${a}§${v}§${c}` : m));
  return `${head}\n\n${pre}${post}`;
}

function toCurl(b) {
  const [head, ...rest] = b.text.split('\n\n');
  const lines = head.split('\n');
  const [method, path] = lines[0].split(' ');
  const url = `${b.target.tls ? 'https' : 'http'}://${b.target.host}${(b.target.tls && b.target.port === 443) || (!b.target.tls && b.target.port === 80) ? '' : ':' + b.target.port}${path}`;
  const hs = lines.slice(1).filter((l) => !/^(host|content-length):/i.test(l)).map((l) => ` -H '${l.replace(/'/g, "'\\''")}'`).join('');
  return `curl -X ${method} '${url}'${hs} --data-binary '${rest.join('\n\n').replace(/'/g, "'\\''")}'`;
}

// ---------------------------------------------------------------------------- test cases

function newTest(p, first = null) {
  p.tests ||= [];
  const t = { id: uid(), name: `TestCase ${p.tests.length + 1}`, steps: first ? [{ id: uid(), type: 'request', requestId: first.id, name: first.op ? `${first.op} · ${first.name}` : first.name }] : [], data: '' };
  p.tests.push(t);
  expanded.add(`t:${p.id}`);
  persist();
  select({ kind: 'test', pid: p.id, tid: t.id });
  return t;
}

function addToTest(p, r) {
  const tests = p.tests || [];
  if (!tests.length) return newTest(p, r);
  const items = [...tests.map((t) => ({ label: t.name, action: () => { t.steps.push({ id: uid(), type: 'request', requestId: r.id, name: r.op ? `${r.op} · ${r.name}` : r.name }); persist(); toast(`Added to ${t.name}`, 'ok', 1400); } })), { sep: true }, { label: 'New test case', action: () => newTest(p, r) }];
  contextMenu(innerWidth / 2 - 100, innerHeight / 3, items);
}

function parseCsv(text) {
  const lines = text.split(/\r?\n/).filter((l) => l.trim());
  if (lines.length < 2) return [];
  const split1 = (l) => { const out = []; let cur = ''; let qd = false; for (let i = 0; i < l.length; i++) { const c = l[i]; if (qd) { if (c === '"' && l[i + 1] === '"') { cur += '"'; i++; } else if (c === '"') qd = false; else cur += c; } else if (c === '"') qd = true; else if (c === ',') { out.push(cur); cur = ''; } else cur += c; } out.push(cur); return out; };
  const head = split1(lines[0]).map((x) => x.trim());
  return lines.slice(1).map((l) => { const v = split1(l); return Object.fromEntries(head.map((k, i) => [k, (v[i] ?? '').trim()])); });
}

const STEP_LABEL = { request: 'Request', transfer: 'Property transfer', delay: 'Delay', props: 'Properties' };

function testView(p, t) {
  let selStep = t.steps[0]?.id || null;
  let results = [];
  let running = false;
  let stopFlag = false;
  const stepsEl = h('div', { class: 'sp-steps' });
  const stepEd = h('div', { class: 'sp-stepedit' });
  const resEl = h('div', { class: 'sp-results' });
  const runBtn = h('button', { class: 'btn primary sm', onclick: () => run() }, iconEl('play'), 'Run');
  const stopBtn = h('button', { class: 'btn ghost sm danger', disabled: true, onclick: () => (stopFlag = true) }, iconEl('stop'), 'Stop');
  const sumEl = h('span', { class: 'sp-faint' });
  const dataIn = h('textarea', { class: 'input mono sp-data', placeholder: 'username,password\nalice,Secret1\nbob,Secret2', spellcheck: 'false' });
  dataIn.value = t.data || '';
  dataIn.addEventListener('input', () => { t.data = dataIn.value; persist(); });

  const addStep = (e) => {
    const b = e.currentTarget.getBoundingClientRect();
    contextMenu(b.left, b.bottom + 4, [
      { label: 'Request', submenu: p.requests.length ? p.requests.map((r) => ({ label: `${r.op ? r.op + ' · ' : ''}${r.name}`, action: () => push({ type: 'request', requestId: r.id, name: r.op ? `${r.op} · ${r.name}` : r.name }) })) : [{ header: 'Create a request first' }] },
      { label: 'Property transfer', action: () => push({ type: 'transfer', name: 'Transfer', from: 'previous', source: 'xpath', expr: '//*[local-name()="sessionid"]', target: 'sessionid' }) },
      { label: 'Delay', action: () => push({ type: 'delay', name: 'Delay', ms: 1000 }) },
      { label: 'Properties', action: () => push({ type: 'props', name: 'Properties', text: 'key=value' }) },
    ]);
  };
  const push = (s) => { s.id = uid(); s.enabled = true; t.steps.push(s); selStep = s.id; persist(); drawSteps(); drawStep(); };
  function drawSteps() {
    stepsEl.replaceChildren(...t.steps.map((s, i) => {
      const res = results.filter((x) => x.step === s.id);
      const last = res[res.length - 1];
      const row = h('div', { class: 'sp-step' + (s.id === selStep ? ' sel' : '') + (s.enabled === false ? ' off' : ''), onclick: () => { selStep = s.id; drawSteps(); drawStep(); } },
        h('span', { class: 'sp-step-n' }, String(i + 1)), h('span', { class: 'sp-step-ic', html: icon(s.type === 'request' ? 'send' : s.type === 'transfer' ? 'swap' : s.type === 'delay' ? 'history' : 'list') }),
        h('span', { class: 'sp-step-l' }, s.name || STEP_LABEL[s.type]), h('span', { class: 'sp-dim' }, STEP_LABEL[s.type]),
        last ? h('span', { class: 'sp-as-r ' + (last.ok ? 'pass' : 'fail') }, last.ok ? '✓' : '✗') : null);
      row.addEventListener('contextmenu', (e) => { e.preventDefault(); contextMenu(e.clientX, e.clientY, [
        { label: s.enabled === false ? 'Enable' : 'Disable', action: () => { s.enabled = s.enabled === false; persist(); drawSteps(); } },
        i > 0 ? { label: 'Move up', action: () => { t.steps.splice(i - 1, 0, t.steps.splice(i, 1)[0]); persist(); drawSteps(); } } : null,
        i < t.steps.length - 1 ? { label: 'Move down', action: () => { t.steps.splice(i + 1, 0, t.steps.splice(i, 1)[0]); persist(); drawSteps(); } } : null,
        { label: 'Delete', danger: true, action: () => { t.steps.splice(i, 1); persist(); drawSteps(); drawStep(); } },
      ].filter(Boolean)); });
      return row;
    }), ...(t.steps.length ? [] : [h('div', { class: 'sp-faint' }, 'Add steps: requests from this project, property transfers (XPath / regex from a response into ${property}), delays and properties.')]));
  }
  function drawStep() {
    stepEd.replaceChildren();
    const s = t.steps.find((x) => x.id === selStep);
    if (!s) return;
    const fld = (label, el) => h('label', { class: 'sp-fld' }, h('span', {}, label), el);
    const inp = (key, attrs = {}) => { const i = h('input', { class: 'input sm' + (attrs.mono ? ' mono' : ''), value: s[key] ?? '', spellcheck: 'false', placeholder: attrs.placeholder || '' }); i.addEventListener('input', () => { s[key] = attrs.num ? (parseInt(i.value, 10) || 0) : i.value; persist(); if (key === 'name') drawSteps(); }); return i; };
    stepEd.append(fld('Name', inp('name')));
    if (s.type === 'request') {
      const r = reqOf(p, s.requestId);
      stepEd.append(h('div', { class: 'sp-faint' }, r ? `Sends “${r.name}” (${r.op || 'captured'}) with its auth and assertions. Use \${property} anywhere in its envelope, endpoint or headers.` : 'The request was deleted.'),
        ...(r ? [h('button', { class: 'btn ghost sm', onclick: () => select({ kind: 'request', pid: p.id, rid: r.id }) }, 'Open the request')] : []));
    } else if (s.type === 'transfer') {
      const from = h('select', { class: 'select sm' }, h('option', { value: 'previous' }, 'Previous request'), t.steps.filter((x) => x.type === 'request').map((x) => h('option', { value: x.id }, x.name)));
      from.value = s.from || 'previous';
      from.addEventListener('change', () => { s.from = from.value; persist(); });
      const src = h('select', { class: 'select sm' }, h('option', { value: 'xpath' }, 'XPath (response body)'), h('option', { value: 'regex' }, 'Regex group 1 (response)'), h('option', { value: 'header' }, 'Response header'));
      src.value = s.source || 'xpath';
      src.addEventListener('change', () => { s.source = src.value; persist(); });
      stepEd.append(fld('From', from), fld('Source', src), fld('Expression', inp('expr', { mono: true, placeholder: '//*[local-name()="sessionid"]' })), fld('Into property', inp('target', { mono: true, placeholder: 'sessionid' })),
        h('div', { class: 'sp-faint' }, 'Later requests use it as ${sessionid} (or ${#TestCase#sessionid}).'));
    } else if (s.type === 'delay') {
      stepEd.append(fld('Milliseconds', inp('ms', { num: true })));
    } else {
      const ta = h('textarea', { class: 'input mono sp-hdrs', spellcheck: 'false' });
      ta.value = s.text || '';
      ta.addEventListener('input', () => { s.text = ta.value; persist(); });
      stepEd.append(fld('name=value per line', ta));
    }
  }
  function drawResults() {
    const ok = results.filter((r) => r.ok).length;
    sumEl.textContent = results.length ? `${ok} / ${results.length} steps passed${running ? ' · running…' : ''}` : '';
    resEl.replaceChildren(...results.map((x) => h('div', { class: 'sp-rrow' + (x.history_id ? ' clickable' : ''), onclick: () => x.history_id && showExchange(x.history_id) },
      h('span', { class: 'sp-as-r ' + (x.ok ? 'pass' : 'fail') }, x.ok ? '✓' : '✗'), h('span', { class: 'mono sp-dim' }, x.row != null ? `row ${x.row + 1}` : ''),
      h('span', { class: 'sp-rrow-n' }, x.name), h('span', { class: 'mono' }, x.status ?? ''), h('span', { class: 'mono sp-dim' }, x.ms != null ? `${x.ms} ms` : ''), h('span', { class: 'sp-rrow-m', title: x.msg }, x.msg))));
  }
  async function run() {
    if (running) return;
    running = true;
    stopFlag = false;
    runBtn.disabled = true;
    stopBtn.disabled = false;
    results = [];
    const rows = parseCsv(t.data || '');
    const iterations = rows.length ? rows : [null];
    const steps = t.steps.filter((s) => s.enabled !== false).length;
    const job = startJob({ kind: 'soaptest', title: `SOAP test “${t.name}”`, target: p.name || '', view: 'soap', total: steps * iterations.length, unit: 'steps', onStop: () => { stopFlag = true; }, stopped: () => stopFlag });
    for (let ri = 0; ri < iterations.length && !stopFlag; ri++) {
      const props = { ...(iterations[ri] || {}) };
      const responses = {};
      let prev = null;
      for (const s of t.steps) {
        await job.gate();
        if (stopFlag) break;
        if (s.enabled === false) continue;
        job.progress(results.length);
        job.label(s.name || STEP_LABEL[s.type]);
        const base = { step: s.id, name: s.name || STEP_LABEL[s.type], row: rows.length ? ri : null };
        if (s.type === 'props') {
          for (const line of (s.text || '').split('\n')) { const i = line.indexOf('='); if (i > 0) props[line.slice(0, i).trim()] = substitute(line.slice(i + 1).trim(), props); }
          results.push({ ...base, ok: true, msg: 'properties set' });
        } else if (s.type === 'delay') {
          await new Promise((res) => setTimeout(res, s.ms || 0));
          results.push({ ...base, ok: true, msg: `waited ${s.ms} ms` });
        } else if (s.type === 'transfer') {
          const src = s.from === 'previous' ? prev : responses[s.from];
          if (!src) { results.push({ ...base, ok: false, msg: 'no response to read from' }); continue; }
          try {
            let v = null;
            const body = bodyOf(src.response);
            if (s.source === 'xpath') { const x = xpathValue(body, s.expr); v = x.found ? x.value : null; }
            else if (s.source === 'regex') { const m = new RegExp(s.expr).exec(src.response?.raw || ''); v = m ? (m[1] ?? m[0]) : null; }
            else { const m = new RegExp(`^${s.expr.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}:\\s*(.*)$`, 'im').exec((src.response?.raw || '').split(/\r?\n\r?\n/)[0]); v = m ? m[1].trim() : null; }
            if (v == null) results.push({ ...base, ok: false, msg: `nothing matched ${s.expr}` });
            else { props[s.target] = v; results.push({ ...base, ok: true, msg: `${s.target} = ${v.slice(0, 120)}` }); }
          } catch (e) { results.push({ ...base, ok: false, msg: String(e.message || e) }); }
        } else {
          const r = reqOf(p, s.requestId);
          if (!r) { results.push({ ...base, ok: false, msg: 'request deleted' }); continue; }
          try {
            const res = await invoke('soap_send', { req: { ...soapReq(p, r, props), name: `${t.name} · ${s.name || r.name}` } });
            prev = res;
            responses[s.id] = res;
            const ar = (r.assertions || []).map((a) => runAssertion(a, res));
            const fails = ar.filter((x) => !x[0]);
            results.push({ ...base, ok: !res.error && !fails.length, status: res.status || 'ERR', ms: res.ms, history_id: res.history_id, msg: res.error || (fails.length ? fails.map((x) => x[1]).join(' · ') : `${ar.length} assertions passed${res.fault ? ` · fault: ${res.fault}` : ''}`) });
          } catch (e) { results.push({ ...base, ok: false, msg: String(e) }); }
        }
        drawResults();
        drawSteps();
      }
    }
    job.progress(results.length);
    job.end();
    running = false;
    runBtn.disabled = false;
    stopBtn.disabled = true;
    drawResults();
    drawSteps();
    const bad = results.filter((r) => !r.ok).length;
    toast(bad ? `${t.name}: ${bad} step${bad === 1 ? '' : 's'} failed` : `${t.name}: all ${results.length} steps passed`, bad ? 'error' : 'ok', 3000);
  }
  const left = h('div', { class: 'sp-tleft' },
    h('div', { class: 'sp-sub' }, 'Steps', h('div', { class: 'spacer' }), h('button', { class: 'btn ghost sm', onclick: addStep }, iconEl('plus'), 'Add step')),
    stepsEl, h('div', { class: 'sp-sub' }, 'Data source (CSV, header row = property names): the case runs once per row'), dataIn);
  const right = h('div', { class: 'sp-tright' }, h('div', { class: 'sp-sub' }, 'Step'), stepEd, h('div', { class: 'sp-sub' }, 'Results', h('div', { class: 'spacer' }), sumEl), resEl);
  mainEl.append(h('div', { class: 'sp-page sp-test' },
    h('div', { class: 'sp-ph' }, h('span', { class: 'sp-title' }, t.name), h('div', { class: 'spacer' }), runBtn, stopBtn),
    split([left, right], { dir: 'h', key: 'soap-test', initial: 0.45 })));
  drawSteps();
  drawStep();
  drawResults();
}

// ---------------------------------------------------------------------------- page

export function init(el) {
  root = el;
  data = pget('soap', { v: 1, projects: [] });
  data.projects ||= [];
  sel = data.sel || null;
  searchIn = h('input', { class: 'input sm', placeholder: 'Filter operations', spellcheck: 'false', style: { width: '200px' } });
  searchIn.addEventListener('input', debounce(() => { q = searchIn.value.trim().toLowerCase(); renderTree(); }, 120));
  const importBtn = h('button', { class: 'btn primary sm', onclick: (e) => { const b = e.currentTarget.getBoundingClientRect(); contextMenu(b.left, b.bottom + 4, [
    { label: 'From URL…', action: importUrl }, { label: 'From file…', action: importFile }, { label: 'From History…', action: importHistory }]); } }, iconEl('download'), 'Import WSDL', h('span', { html: icon('chevronDown') }));
  treeEl = h('div', { class: 'sp-tree' });
  mainEl = h('div', { class: 'sp-main' });
  root.append(h('div', { class: 'toolbar' }, importBtn, searchIn, h('div', { class: 'spacer' }),
    h('span', { class: 'sp-faint' }, 'Send any captured SOAP request here from History: right-click → Send to SOAP workbench')),
  h('div', { class: 'sp-body' }, split([h('div', { class: 'card sp-left' }, h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Projects')), treeEl), h('div', { class: 'card sp-right' }, mainEl)], { dir: 'h', key: 'soap-h', initial: 0.24 })));
  on('send:soap', (x) => openCaptured(x));
  on('soap:import-history', ({ id }) => importWith(() => invoke('soap_load_history', { id })));
  on('settings', () => { if (sel && sel.kind === 'project') renderMain(); });
  renderTree();
  renderMain();
}
