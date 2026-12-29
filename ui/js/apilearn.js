// API spec ▸ Learn an endpoint: sends an almost empty request, reads the error, adds the field it
// asks for and repeats until the request is accepted (backend: apiteach.rs).
import { h, toast, split, esc, contextMenu, copyText, statusClass, confirmDialog, toggleSwitch, parseUrlTarget, originOf, hostLabel, toEditorText } from './util.js';
import * as es from './emptystate.js';
import { iconEl } from './icons.js';
import { VTable } from './vtable.js';
import { createMessagePane, createEditorPane } from './editor.js';
import { requestEditorMenu } from './menus.js';
import { getEntry, sendRequestToRepeater, sendRequestToFuzzer, sendToRepeater } from './actions.js';
import { badge, plural, isRead, whoSelect, createRun, runButton } from './apictx.js';

const text1 = (v) => (typeof v === 'string' ? v : JSON.stringify(v));

export function createLearnView() {
  let res = null;
  let target = null;
  let who = 'latest';
  let empty = true;
  let shown = 0;
  let follow = true; // show each new step until the user picks one
  let before = new Map(); // what earlier runs learned about the fields, when this one goes on from there
  const given = {}; // values typed for fields the server never accepted

  const status = h('span', { class: 'apx-status' });
  const host = h('input', { class: 'input sm mono apx-host', spellcheck: 'false', placeholder: 'https://api.example.com' });
  const max = h('input', { class: 'input sm', type: 'number', min: '1', max: '200', value: '40', style: { width: '62px' } });
  const whoSel = whoSelect(() => who, (v) => { who = v; }, { asis: true });
  const emptySw = toggleSwitch('Start empty', empty, (v) => { empty = v; });
  emptySw.title = 'On: the body and the parameters are left out at first, so only what the server asks for goes in. Off: start from the request as it is.';
  const ed = createEditorPane({
    title: 'Endpoint', storeKey: 'apilearn', placeholder: 'POST /api/orders HTTP/1.1\nHost: api.example.com\nContent-Type: application/json\n\n{}',
    menu: (ev) => requestEditorMenu(ev, { editor: ed.editor, getTarget: () => parse() || { host: 'example.com', port: 443, tls: true } }),
  });
  const parse = () => { const s = host.value.trim(); return s ? parseUrlTarget(s.includes('://') ? s : `https://${s}`) : null; };

  const run = createRun({
    'apiteach:step': (r) => { res = r; refresh(); say(`Request ${r.steps.length}…`); },
    'apiteach:done': (r) => { res = r; refresh(); say(''); finish(); },
  }, (on) => { runBtn.set(on); again.hidden = true; stepTable.refreshEmpty(); fieldTable.refreshEmpty(); });
  const say = (t) => { status.textContent = t; };
  const runBtn = runButton('Start', 'play', () => start(false), () => run.stop());

  async function start(more) {
    target = parse();
    if (!target) return toast('Enter the address of the server', 'warn');
    let req = (more && res?.request) || ed.editor.value;
    if (!req.trim()) return toast('Type the method and path of the endpoint, or send a request here from History', 'warn');
    if (!/^[A-Z]+ \S+/i.test(req.trim())) return toast('The first line must be a method and a path, such as POST /api/orders', 'warn');
    if (!/^\S+ \S+ HTTP\//i.test(req)) req = req.replace(/^(\S+ \S+)[^\n]*/, '$1 HTTP/1.1');
    if (!/^host:/im.test(req.split('\n\n')[0])) req = req.replace(/\n|$/, `\nHost: ${hostLabel(target)}\n`);
    if (!/\n\n/.test(req)) req = `${req.replace(/\s+$/, '')}\n\n`;
    if (!more && req !== ed.editor.value) ed.editor.setValueUndoable(req);
    const method = req.trim().split(/\s/)[0].toUpperCase();
    if (!more && !isRead(method) && !(await confirmDialog(`Learn ${method} ${req.trim().split(/\s/)[1].split('?')[0]}?`, 'Belchy sends the request again and again until the server accepts it. The accepted request does what the endpoint is made for: it can create, change or delete something, and it can send an email.', { ok: 'Start' }))) return;
    if (!more) for (const k of Object.keys(given)) delete given[k];
    before = new Map(more ? fields().map((f) => [f.id, f]) : []);
    res = null;
    follow = true;
    stepTable.selectedId = null;
    fieldTable.selectedId = null;
    strip.hidden = true;
    showStep(null);
    refresh();
    say('Sending the first request…');
    await run.start('apiteach_run', { spec: { target, request: req, who, max: Math.max(1, Math.min(200, +max.value || 40)), empty: empty && !more, given: { ...given } } });
  }

  // ---- results
  const strip = h('div', { class: 'vr-strip', hidden: true });
  const again = h('button', { class: 'btn primary sm', hidden: true, onclick: () => start(true) }, iconEl('play'), 'Continue with my values');
  function finish() {
    const r = res;
    const stuck = r.fields.filter((f) => f.stuck);
    const b = (icon, label, fn) => h('button', { class: 'btn sm', onclick: fn }, iconEl(icon), h('span', {}, label));
    strip.replaceChildren(h('div', { class: `vr-find ${r.ok ? 'ok' : 'warn'}` }, iconEl(r.ok ? 'shieldcheck' : 'alert'),
      h('div', { class: 'vr-find-t' }, h('b', {}, r.ok ? 'The server accepts this request' : r.stopped ? 'Stopped' : r.error ? 'The run failed' : 'Not accepted yet'), h('span', {}, r.error || r.note),
        r.note.includes('Double-click') || !stuck.length ? null : h('span', {}, ` Double-click the value of ${stuck.map((f) => f.name).join(', ')} to type your own.`)),
      again,
      b('repeater', 'Repeater', () => sendRequestToRepeater(target, r.request, 'learned')),
      b('crosshair', 'Fuzzer', () => sendRequestToFuzzer(target, r.request)),
      b('copy', 'Copy request', () => { copyText(r.request); toast('Copied', 'ok', 1000); })));
    strip.hidden = !r.steps.length && !r.error;
    if (follow && r.steps.length) requestAnimationFrame(() => stepTable.scrollTo(r.steps.length - 1)); // the strip took some of its height
    if (!r.steps.length && !r.error) say(r.note);
  }
  /** The fields, with what an earlier run found out about them. */
  function fields() {
    return (res?.fields || []).map((f) => {
      const id = `${f.place}:${f.name}`;
      const b = before.get(id);
      return { ...f, id, ...(b ? { required: f.required || b.required, rules: [...new Set([...b.rules, ...f.rules])], said: [...new Set([...b.said, ...f.said])] } : {}) };
    });
  }
  function refresh() {
    const steps = (res?.steps || []).map((s) => ({ ...s, id: s.n }));
    stepTable.setData(steps);
    stepTable.refreshEmpty();
    fieldTable.setData(fields());
    fieldTable.refreshEmpty();
    if (follow && steps.length && stepTable.selectedId !== steps.length) { stepTable.select(steps.length); stepTable.scrollTo(steps.length - 1); showStep(steps[steps.length - 1]); }
  }
  const stepTable = new VTable({
    storeKey: 'apilearn-steps',
    sort: { key: 'n', dir: 1 },
    empty: () => (run.running() ? es.busy() : es.idle('Not started yet', 'Send a request here from History, or type a method and path. Each try is listed with what the server said.', 'spark')),
    onSelect: (r) => { follow = false; showStep(r); },
    onActivate: (r) => sendToRepeater(r.entry),
    onContext: (r, ev) => contextMenu(ev.clientX, ev.clientY, [{ header: `Request ${r.n}` }, { label: 'Send to Repeater', action: () => sendToRepeater(r.entry) }, { label: 'Copy the steps as text', action: () => { copyText(res.steps.map((s) => `${s.n}\t${s.status}\t${s.said.join('; ')}\t${s.did.join('; ')}`).join('\n')); toast('Copied', 'ok', 1000); } }]),
    rowClass: (r) => (r.ok ? 'apx-good' : ''),
    columns: [
      { key: 'n', label: '#', width: 42, align: 'right' },
      { key: 'status', label: 'Status', width: 64, html: (r) => `<span class="${statusClass(r.status)}">${r.status}</span>` },
      { key: 'said', label: 'The server said', width: 320, get: (r) => (r.ok ? 'accepted' : r.said.join(' · ')), title: (r) => r.said.join('\n') },
      { key: 'did', label: 'Changed because of it', width: 280, get: (r) => r.did.join(' · '), title: (r) => r.did.join('\n'), cls: 'dim' },
      { key: 'ms', label: 'Time', width: 62, align: 'right', get: (r) => `${r.ms} ms`, sortGet: (r) => r.ms },
    ],
  });
  const fieldTable = new VTable({
    storeKey: 'apilearn-fields',
    empty: () => (run.running() ? es.busy('', 'No field yet…') : res ? es.done('No fields', 'The server didn’t ask for any.') : es.idle('No fields yet', 'What the endpoint needs, with the rules the server gave.', 'list')),
    onActivate: editField,
    onContext: (r, ev) => contextMenu(ev.clientX, ev.clientY, [{ header: r.name }, { label: 'Type a value…', disabled: run.running(), action: () => editField(r) }, { label: 'Copy the fields as text', action: () => { copyText(fields().map((f) => `${f.name}\t${f.place}\t${f.required ? 'required' : ''}\t${f.rules.join(', ')}\t${text1(f.value)}`).join('\n')); toast('Copied', 'ok', 1000); } }]),
    columns: [
      { key: 'name', label: 'Field', width: 160, cls: 'mono', title: (r) => r.said.join('\n') },
      { key: 'place', label: 'In', width: 58, cls: 'dim' },
      { key: 'state', label: 'State', width: 84, html: (r) => (r.unwanted ? badge('dim', 'Not wanted') : r.stuck ? badge('bad', 'Stuck') : r.required ? badge('ok', 'Required') : badge('dim', 'Optional')), sortGet: (r) => (r.stuck ? 0 : r.required ? 1 : r.unwanted ? 3 : 2) },
      { key: 'rules', label: 'Rules', width: 180, get: (r) => r.rules.join(', '), title: (r) => [...r.rules, '', ...r.said].join('\n') },
      { key: 'value', label: 'Value', width: 170, html: (r) => `<span class="${r.stuck ? 'apx-seen' : ''}">${esc(r.unwanted ? '' : text1(given[r.name] ?? r.value))}</span>`, title: (r) => (r.from ? `${text1(r.value)}\nfrom ${r.from}` : text1(r.value)) },
    ],
  });
  /** A value for a field, typed over its cell. */
  function editField(r) {
    if (run.running()) return;
    const i = fieldTable.view.findIndex((x) => x.id === r.id);
    const row = fieldTable.rowsEl.querySelector(`[data-i="${i}"]`);
    const col = fieldTable.visible().findIndex((c) => c.key === 'value');
    const cell = row?.children[col];
    if (!cell) return toast('Show the Value column to type a value', 'info');
    const input = h('input', { class: 'input sm apx-cell mono', spellcheck: 'false' });
    input.value = text1(given[r.name] ?? r.value);
    cell.replaceChildren(input);
    input.focus();
    input.select();
    let done = false;
    const end = (keep) => {
      if (done) return;
      done = true;
      const v = input.value;
      if (keep && v !== text1(given[r.name] ?? r.value)) {
        // numbers, true / false and JSON keep their type, unless the field is a text
        let out = v;
        if (typeof r.value !== 'string' || /^[[{]/.test(v.trim())) { try { out = JSON.parse(v); } catch { /* text */ } }
        given[r.name] = out;
        again.hidden = false;
        if (strip.hidden) finish();
      }
      fieldTable.refresh();
    };
    input.addEventListener('mousedown', (e) => e.stopPropagation());
    input.addEventListener('keydown', (e) => { e.stopPropagation(); if (e.key === 'Enter') end(true); if (e.key === 'Escape') end(false); });
    input.addEventListener('blur', () => end(true));
  }

  const reqPane = createMessagePane({ title: 'Request', waiting: 'Nothing sent yet', empty: 'Select a step', storeKey: 'apilearn-req' });
  const respPane = createMessagePane({ title: 'Response', waiting: 'No response yet', empty: 'Select a step', storeKey: 'apilearn-resp' });
  stepTable.link(reqPane, respPane);
  async function showStep(s) {
    const me = ++shown;
    if (!s) { reqPane.setTitle('Request'); reqPane.setEmpty('Select a step'); respPane.setEmpty('Select a step'); return; }
    const e = await getEntry(s.entry).catch(() => null);
    if (me !== shown) return;
    if (!e) { reqPane.setEmpty('No longer in History'); respPane.setEmpty('No longer in History'); return; }
    reqPane.setMessage(e.request, { title: `Request ${s.n}` });
    if (e.response) respPane.setMessage(e.response, { title: 'Response' });
    else respPane.setEmpty('No response');
  }

  const el = h('div', { class: 'apx-page' },
    h('div', { class: 'apx-tools' }, runBtn, h('label', { class: 'apx-f' }, 'Server', host), h('label', { class: 'apx-f' }, 'Send as', whoSel.el), emptySw,
      h('label', { class: 'apx-f', title: 'Stops after this many requests' }, 'At most', max, 'requests'), h('div', { class: 'spacer' }), status),
    strip,
    split([
      split([h('div', { class: 'card apx-card' }, ed.el), h('div', { class: 'card apx-card' }, fieldTable.el)], { dir: 'v', key: 'apilearn-l', initial: 0.44, min: 110 }),
      split([h('div', { class: 'card apx-card' }, stepTable.el), h('div', { class: 'card apx-card' }, split([reqPane.el, respPane.el], { dir: 'h', key: 'apilearn-m', initial: 0.5 }))], { dir: 'v', key: 'apilearn-r', initial: 0.44, min: 110 }),
    ], { dir: 'h', key: 'apilearn-h', initial: 0.4, min: 280 }));
  showStep(null);
  refresh();
  return {
    el,
    show() { whoSel.refresh(); stepTable.schedule(); fieldTable.schedule(); },
    load(t, text) {
      if (run.running()) return toast('A run is going on: stop it first', 'warn');
      target = t;
      host.value = originOf(t);
      ed.editor.value = toEditorText(text);
      res = null;
      before = new Map();
      strip.hidden = true;
      follow = true;
      say('');
      showStep(null);
      refresh();
    },
  };
}
