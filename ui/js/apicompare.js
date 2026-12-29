// API spec ▸ Compare: the client's API file against the traffic (backend: apidoc.rs). Three lists:
// documented but never called, called but not documented, answers that differ from the document.
// A fourth one sends requests again without the login the document asks for (apichain.rs).
import { h, toast, split, esc, contextMenu, copyText, statusClass, fmtBytes, debounce, confirmDialog } from './util.js';
import * as es from './emptystate.js';
import { iconEl } from './icons.js';
import { invoke } from './api.js';
import { VTable } from './vtable.js';
import { createMessagePane } from './editor.js';
import { getEntry, sendToRepeater, sendRequestToRepeater, sendToFuzzer, saveText } from './actions.js';
import { ctx, onCtx, openFile, modelOptions, methodHtml, pathHtml, badge, plural, createRun, runButton } from './apictx.js';

const KIND = {
  extra: ['Extra field', 'The answer has a field the document doesn’t mention.'],
  secret: ['Secret in answer', 'The document says this field is never sent back, but it is.'],
  status: ['Other status', 'The server answered with a status code the document doesn’t list.'],
  login: ['Login', 'The document and the server don’t agree about the login.'],
  type: ['Other type', 'The value has another type than the document says.'],
  missing: ['Missing field', 'The document promises this field, the answer doesn’t have it.'],
  value: ['Other value', 'The value is not in the document’s list of values.'],
  format: ['Other format', 'The answer has another content type than the document says.'],
  sent: ['Sent, not documented', 'The app sends an input the document doesn’t mention. The server may accept more than the client knows.'],
  deprecated: ['Deprecated', 'The document says this endpoint is old. It still works.'],
  gone: ['Not on the server', 'The document has this endpoint, the server doesn’t know it.'],
};
const LEVEL = { high: ['bad', 'High', 0], medium: ['warn', 'Medium', 1], low: ['dim', 'Low', 2] };
const LOGIN = { open: ['bad', 'Open', 0], other: ['warn', 'Look', 1], error: ['warn', 'Failed', 2], closed: ['ok', 'Closed', 3] };
const asView = (text) => ({ raw: text, pretty: text, b64: btoa(unescape(encodeURIComponent(text))), size: text.length, truncated: false, notes: [] });

/** go.learn(target, request) and go.order(keys) open the other tabs. */
export function createCompareView(go) {
  let res = null;
  let busy = false;
  let stale = false;
  let list = 'never';
  let query = '';
  let logins = [];
  let loginDone = false;
  let shown = 0; // guards against answers of an older selection

  const status = h('span', { class: 'apx-status' });
  const cmpBtn = h('button', { class: 'btn primary sm', onclick: compare }, iconEl('play'), h('span', {}, 'Compare'));
  const search = h('input', { class: 'input sm apx-search', placeholder: 'Filter', spellcheck: 'false' });
  search.addEventListener('input', debounce(() => { query = search.value.trim().toLowerCase(); refresh(); }, 120));
  const TABS = [['never', 'Never called'], ['extra', 'Not documented'], ['diffs', 'Different answers'], ['login', 'Without login']];
  const seg = h('div', { class: 'seg' }, TABS.map(([k, l]) => h('button', { 'data-t': k, onclick: () => pick(k) }, l, h('span', { class: 'seg-badge', hidden: true }))));

  const run = createRun({
    'apilogin:row': (r) => { logins.push({ ...r, id: r.key, entry: r.id }); refresh(); },
    'apilogin:done': (stopped) => { loginDone = true; refresh(); const n = logins.filter((r) => r.verdict === 'open').length; toast(`${stopped ? 'Stopped' : 'Finished'}: ${n ? `${plural(n, 'endpoint')} answered without a login` : 'no endpoint answered without a login'}`, n ? 'warn' : 'ok', 5000); },
  }, (on) => { loginBtn.set(on); table.refreshEmpty(); });
  const loginBtn = runButton('Check without login', 'play', checkLogins, () => run.stop());

  // the columns of each list
  const COLS = {
    never: [
      { key: 'method', label: 'Method', width: 74, html: (r) => methodHtml(r.method) },
      { key: 'path', label: 'Path', width: 300, html: (r) => pathHtml(r.path), title: (r) => r.path },
      { key: 'summary', label: 'What it does', width: 240, cls: 'dim', title: (r) => r.summary },
      { key: 'login', label: 'Login', width: 64, get: (r) => (r.login === true ? 'yes' : r.login === false ? 'no' : ''), title: (r) => (r.login == null ? 'The document doesn’t say' : '') },
      { key: 'needs', label: 'Required', width: 88, align: 'right', get: (r) => r.needs || '', sortGet: (r) => r.needs, title: () => 'Inputs the document says are required' },
      { key: 'deprecated', label: 'Note', width: 90, get: (r) => (r.deprecated ? 'deprecated' : ''), cls: 'dim' },
    ],
    extra: [
      { key: 'method', label: 'Method', width: 74, html: (r) => methodHtml(r.method) },
      { key: 'path', label: 'Path', width: 280, html: (r) => pathHtml(r.path), title: (r) => r.origin + r.path },
      { key: 'why', label: 'Why it is here', width: 260, cls: 'dim', title: (r) => r.why },
      { key: 'statuses', label: 'Statuses', width: 90, get: (r) => r.statuses.join(', ') },
      { key: 'samples', label: 'Requests', width: 74, align: 'right' },
      { key: 'login', label: 'Login sent', width: 78, get: (r) => (r.login ? 'yes' : 'no') },
    ],
    diffs: [
      { key: 'level', label: 'Level', width: 74, html: (r) => badge(LEVEL[r.level][0], LEVEL[r.level][1]), sortGet: (r) => LEVEL[r.level][2] },
      { key: 'kind', label: 'What', width: 138, get: (r) => KIND[r.kind]?.[0] || r.kind, title: (r) => KIND[r.kind]?.[1] },
      { key: 'method', label: 'Method', width: 74, html: (r) => methodHtml(r.method) },
      { key: 'path', label: 'Path', width: 190, html: (r) => pathHtml(r.path), title: (r) => r.path },
      { key: 'place', label: 'Where', width: 180, cls: 'mono', title: (r) => r.place },
      { key: 'doc', label: 'Document', width: 170, cls: 'dim', title: (r) => r.doc },
      { key: 'seen', label: 'Seen', width: 190, html: (r) => `<span class="apx-seen">${esc(r.seen)}</span>`, title: (r) => r.seen },
      { key: 'count', label: 'Times', width: 58, align: 'right' },
    ],
    login: [
      { key: 'verdict', label: 'Result', width: 76, html: (r) => badge(LOGIN[r.verdict]?.[0] || 'dim', LOGIN[r.verdict]?.[1] || r.verdict), sortGet: (r) => LOGIN[r.verdict]?.[2] ?? 9 },
      { key: 'method', label: 'Method', width: 74, html: (r) => methodHtml(r.method) },
      { key: 'path', label: 'Path', width: 260, html: (r) => pathHtml(r.path), title: (r) => r.path },
      { key: 'before', label: 'With login', width: 82, html: (r) => `<span class="${statusClass(r.before)}">${r.before}</span>` },
      { key: 'status', label: 'Without', width: 72, html: (r) => (r.status ? `<span class="${statusClass(r.status)}">${r.status}</span>` : '') },
      { key: 'size', label: 'Size', width: 70, align: 'right', get: (r) => (r.status ? fmtBytes(r.size) : ''), sortGet: (r) => r.size },
      { key: 'note', label: 'Why', width: 260, cls: 'dim', title: (r) => r.note },
    ],
  };
  const EMPTY = {
    never: ['Every documented endpoint was called', ''],
    extra: ['Everything that was called is in the document', ''],
    diffs: ['Every answer matches the document', ''],
  };
  const table = new VTable({ columns: COLS.never, storeKey: 'apicmp-never', empty: emptyNote, onSelect: show, onContext: menu, onActivate: (r) => openRepeater(r) });
  function emptyNote() {
    if (!ctx.doc) return { ...es.idle('No API file yet', 'Open the OpenAPI, Swagger or Postman file of the client. Belchy then compares it with what you browsed.', 'file'), actions: h('button', { class: 'btn primary sm', onclick: openFile }, iconEl('folder'), 'Open API file') };
    if (busy) return es.busy('', 'Comparing…');
    if (!res) return es.idle('Not compared yet', 'Press Compare to hold the API file against the traffic.', 'file');
    if (list === 'login') {
      if (run.running()) return es.busy();
      if (logins.length) return es.noMatch();
      if (loginDone) return es.done('Nothing was tested');
      return res.login_tests.length ? es.idle('Not started yet', `${plural(res.login_tests.length, 'endpoint')} should need a login. “Check without login” sends one GET request for each of them again, without the login.`, 'lock')
        : es.done('Nothing to test', 'This needs a GET request that worked, on an endpoint that the document says needs a login.', 'lock');
    }
    if (rowsOf(list).length) return es.noMatch();
    return res.note ? es.done('Nothing to compare', res.note, 'file') : es.done(EMPTY[list][0], '', 'check');
  }
  function rowsOf(l) {
    if (l === 'login') return logins;
    return (res?.[l] || []).map((r, i) => ({ ...r, entry: l === 'diffs' ? r.id : r.ids?.[r.ids.length - 1], id: `${l}${i}` }));
  }
  function refresh() {
    table.setData(rowsOf(list).filter((r) => !query || Object.values(r).join(' ').toLowerCase().includes(query)));
    table.refreshEmpty();
    seg.querySelectorAll('button').forEach((b) => {
      const k = b.dataset.t;
      b.classList.toggle('on', k === list);
      const c = b.lastChild;
      const n = rowsOf(k).filter((r) => k !== 'login' || r.verdict === 'open').length; // there, only the open ones matter
      c.hidden = k === 'login' ? !logins.length : !res;
      c.textContent = n;
      c.classList.toggle('hot', k === 'login' ? n > 0 : k === 'diffs' && rowsOf(k).some((r) => r.level === 'high'));
    });
    loginBtn.hidden = list !== 'login' || !res?.login_tests.length;
    callBtn.hidden = list !== 'never' || !res?.never.length;
  }
  function pick(k) {
    if (list !== k) {
      list = k;
      table.storeKey = `apicmp-${k}`;
      table.selectedId = null;
      table.sort = k === 'diffs' ? { key: 'level', dir: 1 } : k === 'login' ? { key: 'verdict', dir: 1 } : { key: 'path', dir: 1 };
      table.columns = []; // or the widths of the other list would be kept
      table.setColumns(COLS[k]);
      show(null);
    }
    refresh();
  }

  async function compare() {
    if (!ctx.doc) return openFile();
    busy = true;
    cmpBtn.disabled = true;
    res = null;
    refresh();
    status.textContent = '';
    try {
      res = await invoke('apidoc_compare', { options: { ...modelOptions(), include_pages: ctx.include_pages } });
      logins = [];
      loginDone = false;
      stale = false;
      renderStatus();
      if (!rowsOf(list).length || list === 'login') list = '';
      pick(list || (res.diffs.some((d) => d.level === 'high') || !res.never.length && res.diffs.length ? 'diffs' : res.never.length ? 'never' : 'extra'));
    } catch (e) {
      toast(String(e), 'error', 6000);
    } finally {
      busy = false;
      cmpBtn.disabled = false;
      show(null);
      refresh();
    }
  }
  function renderStatus() {
    if (!res) { status.textContent = ''; status.title = ''; return; }
    const at = res.bases.map((b) => b.origin + b.path).join(', ');
    status.textContent = [stale ? 'The choice above changed: compare again' : '', `${res.called} of ${plural(res.documented, 'endpoint')} called`, `${plural(res.answers, 'answer')} checked`, at && `API at ${at}`].filter(Boolean).join(' · ');
    status.title = `${status.textContent}${res.elsewhere ? `\n${plural(res.elsewhere, 'request')} to these hosts are outside this API` : ''}`;
    status.classList.toggle('warn', stale);
  }

  // ---- the chosen row
  const head = h('div', { class: 'apx-what' });
  const reqPane = createMessagePane({ title: 'Request', waiting: 'Nothing chosen yet', empty: 'Select a row', storeKey: 'apicmp-req' });
  const respPane = createMessagePane({ title: 'Response', waiting: 'Nothing chosen yet', empty: 'Select a row', storeKey: 'apicmp-resp' });
  table.link(reqPane, respPane);
  let built = null; // the request made from the document, for an endpoint that was never called

  async function show(r) {
    const me = ++shown;
    built = null;
    head.replaceChildren();
    head.hidden = !r;
    if (!r) { reqPane.setTitle('Request'); reqPane.setEmpty('Select a row'); respPane.setEmpty('Select a row'); return; }
    const line = (k, v, cls = '') => h('div', { class: 'apx-kv' }, h('span', {}, k), h('span', { class: `mono ${cls}` }, v));
    const rows = [];
    if (list === 'diffs') rows.push(h('div', { class: 'apx-why' }, KIND[r.kind]?.[1] || ''), line('Where', r.place), line('Document', r.doc), line('Seen', r.seen, 'apx-seen'));
    if (list === 'extra') rows.push(h('div', { class: 'apx-why' }, r.why));
    if (list === 'never') rows.push(h('div', { class: 'apx-why' }, r.summary || 'This request was built from the document. It was not sent.'));
    if (list === 'login') rows.push(h('div', { class: 'apx-why' }, r.note));
    const acts = h('div', { class: 'row apx-acts' });
    const b = (icon, label, fn, cls = '') => acts.append(h('button', { class: `btn sm ${cls}`, onclick: fn }, iconEl(icon), h('span', {}, label)));
    b('repeater', 'Repeater', () => openRepeater(r));
    if (list === 'never') { b('list', 'Call it with real IDs', () => go.order([r.key])); b('spark', 'Learn what it needs', () => built && go.learn(...built)); }
    if (list === 'extra') { b('crosshair', 'Fuzzer', () => sendToFuzzer(r.entry)); b('spark', 'Learn what it needs', async () => { const e = await getEntry(r.entry); if (e) go.learn(e.target, e.request.raw); }); }
    if (list === 'login') b('history', 'Request with login', () => showEntry(r.original, ++shown));
    if (list !== 'never' && !(list === 'login' && r.verdict === 'closed')) b('plus', 'Add issue', (ev) => addIssue(r, ev.currentTarget));
    head.replaceChildren(h('div', { class: 'apx-title' }, h('span', { html: methodHtml(r.method) }), h('span', { class: 'mono', html: pathHtml(r.path) })), ...rows, acts);
    if (list === 'never') {
      try {
        const x = await invoke('apidoc_request', { key: r.key, options: modelOptions() });
        if (me !== shown) return;
        built = x;
        reqPane.setMessage(asView(x[1]), { title: 'Request · from the document' });
      } catch (e) { if (me === shown) reqPane.setEmpty(String(e), true); }
      respPane.setEmpty('Not sent yet');
      return;
    }
    await showEntry(r.entry, me);
  }
  async function showEntry(id, me) {
    const e = id ? await getEntry(id).catch(() => null) : null;
    if (me !== shown) return;
    if (!e) { reqPane.setEmpty('No longer in History'); respPane.setEmpty('No longer in History'); return; }
    reqPane.setMessage(e.request, { title: `Request · #${id}` });
    if (e.response) respPane.setMessage(e.response, { title: 'Response' });
    else respPane.setEmpty('No response');
  }
  async function openRepeater(r) {
    if (r.entry) return sendToRepeater(r.entry);
    const x = built || await invoke('apidoc_request', { key: r.key, options: modelOptions() }).catch((e) => { toast(String(e), 'error', 6000); return null; });
    if (x) sendRequestToRepeater(x[0], x[1], `${r.method} ${r.path}`);
  }

  function issueOf(r) {
    const at = `${r.method} ${r.path}`;
    if (list === 'extra') return [`Undocumented API endpoint: ${at}`, 'low', `The server answers on an endpoint that is not in the API document.\n\n${at}\n${r.why}`];
    if (list === 'login') return [`API endpoint works without the documented login: ${at}`, 'high', `The API document says this endpoint needs a login. The same request without it was answered with ${r.status}.\n\n${r.note}`];
    const k = KIND[r.kind] || [r.kind, ''];
    const name = r.kind === 'login' && r.level === 'high' ? 'API endpoint works without the documented login' : r.kind === 'extra' || r.kind === 'secret' ? 'API answer has fields that are not documented' : `API differs from its document: ${k[0].toLowerCase()}`;
    return [`${name} (${at})`, r.level === 'low' ? 'info' : r.level === 'medium' ? 'low' : 'medium', `${k[1]}\n\nEndpoint: ${at}\nWhere: ${r.place}\nDocument: ${r.doc}\nSeen: ${r.seen}`];
  }
  async function addIssue(r, btn) {
    const e = await getEntry(r.entry).catch(() => null);
    if (!e) return toast('The request is no longer in History', 'warn');
    const [name, severity, detail] = issueOf(r);
    try {
      await invoke('issue_add', { source: 'API spec', name, severity, detail, target: e.target, request: e.request.raw, response: e.response?.raw || null });
      if (btn) { btn.disabled = true; btn.lastChild.textContent = 'Added'; }
      toast('Added to Checks & Issues', 'ok', 2200);
    } catch (x) { toast(String(x), 'error'); }
  }
  function menu(r, ev) {
    contextMenu(ev.clientX, ev.clientY, [
      { header: `${r.method} ${r.path}` },
      { label: 'Send to Repeater', action: () => openRepeater(r) },
      list === 'never' && { label: 'Call it with real IDs', action: () => go.order([r.key]) },
      list !== 'never' && { label: 'Add issue', action: () => addIssue(r) },
      { label: 'Copy path', action: () => { copyText(r.path); toast('Copied', 'ok', 1000); } },
      { label: 'Copy this list as text', action: () => { copyText(asText([list])); toast('Copied', 'ok', 1000); } },
    ].filter(Boolean));
  }

  const callBtn = h('button', { class: 'btn sm', title: 'Opens Right order with these endpoints chosen', onclick: () => go.order(table.view.map((r) => r.key)) }, iconEl('list'), 'Call them in order');
  function asText(which) {
    const out = [];
    const sec = (k, title, line) => { if (which.includes(k) && rowsOf(k).length) out.push(`## ${title} (${rowsOf(k).length})`, '', ...rowsOf(k).map(line), ''); };
    sec('never', 'Documented, never called', (r) => `- ${r.method} ${r.path}${r.summary ? `: ${r.summary}` : ''}`);
    sec('extra', 'Called, not documented', (r) => `- ${r.method} ${r.path} (${plural(r.samples, 'request')}, ${r.statuses.join(', ')}): ${r.why}`);
    sec('diffs', 'Answers that don’t match the document', (r) => `- [${r.level}] ${r.method} ${r.path}: ${KIND[r.kind]?.[0] || r.kind} at ${r.place}. Document: ${r.doc}. Seen: ${r.seen}`);
    sec('login', 'Sent without the login', (r) => `- [${r.verdict}] ${r.method} ${r.path}: ${r.before} with login, ${r.status} without. ${r.note}`);
    return out.join('\n');
  }
  const exportBtn = h('button', { class: 'btn ghost sm', onclick: () => {
    if (!res) return toast('Compare first', 'warn');
    saveText('api-comparison.md', `# ${ctx.doc?.title || 'API'} compared with the traffic\n\n${status.textContent}\n\n${asText(['never', 'extra', 'diffs', 'login'])}`);
  } }, iconEl('download'), 'Export');

  async function checkLogins() {
    const n = res.login_tests.length;
    if (n > 60 && !(await confirmDialog(`Send ${n} requests?`, 'One GET request for each endpoint, without the login.', { ok: 'Send' }))) return;
    logins = [];
    loginDone = false;
    refresh();
    await run.start('apidoc_check_logins', { ids: res.login_tests, base: ctx.base.trim() });
  }

  onCtx((what) => {
    if (what === 'doc') { if (run.running()) run.stop(); res = null; logins = []; loginDone = false; stale = false; show(null); } else stale = !!res;
    renderStatus();
    refresh();
  });
  const el = h('div', { class: 'apx-page' },
    h('div', { class: 'apx-tools' }, cmpBtn, seg, search, h('div', { class: 'spacer' }), callBtn, loginBtn, exportBtn),
    status,
    split([
      h('div', { class: 'card apx-card' }, table.el),
      h('div', { class: 'card apx-card' }, head, split([reqPane.el, respPane.el], { dir: 'v', key: 'apicmp-m', initial: 0.45 })),
    ], { dir: 'h', key: 'apicmp-h', initial: 0.58, min: 260 }));
  show(null);
  refresh();
  return { el, show: () => table.schedule(), compare };
}
