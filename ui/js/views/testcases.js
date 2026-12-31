// Test cases: use a feature normally, and the AI lists what to try on it. Each case is one or more of
// the captured requests with small edits, applied by testcases.rs to the real request, so it opens in
// Repeater ready to send. Recording and choosing the requests: casemaker.js.
import { h, toast, store, save, split, debounce, contextMenu, formDialog, copyText, fmtBytes, toEditorText } from '../util.js';
import * as es from '../emptystate.js';
import { iconEl } from '../icons.js';
import { createMessagePane } from '../editor.js';
import { VTable } from '../vtable.js';
import { invoke, listen } from '../api.js';
import { on, emit, rowById } from '../store.js';
import { getEntry, MANY_TABS } from '../actions.js';
import { onProjectFlush } from '../pstore.js';
import { viewerMenu } from '../menus.js';
import { badge, plural, methodHtml } from '../apictx.js';
import { noteView, registerKind, registerSource } from '../recent.js';
import { options } from '../findingsave.js';
import { startRecording, stopRecording, recording, working, stopWork, writeMore, onMaker, reviewCases } from '../casemaker.js';

const KIND = { access: 'Who may do it', object: 'Whose data', flow: 'Order and repeats', value: 'Values and limits', input: 'Injection', session: 'Session', data: 'What is revealed' };
const STATE = { todo: ['', 'To do'], ok: ['ok', 'Safe'], problem: ['bad', 'Problem'], skipped: ['', 'Skipped'] };
const RISK = { read: ['', 'Only reads'], change: ['warn', 'Changes data'], delete: ['bad', 'Deletes data'] };

let sets = [];
let cur = null; // the set on screen
let one = null; // the case on the right
let nth = 0; // its request on screen
let kind = 'all';
let result = 'all';
let query = '';
let account = '';
let accounts = [];
let ready = false;
let wanted = null; // a set to open once it is loaded
let aside = 0; // the AI run whose note was left for a case that was clicked

let table, setSel, setMenuBtn, recBtn, kindSel, resSel, countEl, sumEl, moreBtn, openAllBtn, detail, emptyEl, titleEl, tagsEl, stateSeg, factsEl, noteIn, whoSel, reqSeg, changesEl, reqPane, respPane, openBtn;

const urlPath = (u) => u.replace(/^[a-z]+:\/\/[^/?#]+/i, '') || '/';
const stepOf = (r) => cur.steps[r.step];
const reqLabel = (r) => `${r.ops.find((o) => o.op === 'set_method')?.value || stepOf(r).method} ${urlPath(stepOf(r).url).split('?')[0]}`;
const timesText = (r) => (r.times > 1 ? `${r.times} times${r.together ? ', at the same moment' : ''}` : '');
const passes = (c) => (kind === 'all' || c.group === kind) && (result === 'all' || c.state === result) && (!query || `${c.title} ${c.why} ${c.needs} ${c.note} ${c.requests.map(reqLabel).join(' ')}`.toLowerCase().includes(query));

// ---------------------------------------------------------------- data

let token = 0;
async function load() {
  const my = ++token;
  const l = await invoke('cases_list').catch(() => []);
  if (my !== token) return;
  // a note still being typed is newer than what was read
  if (notes) for (const s of l) if (s.id === notes.set) for (const c of s.cases) if (c.id === notes.id) c.note = notes.note;
  sets = l;
  ready = true;
  const id = wanted ?? cur?.id ?? store('cases.set', null);
  const was = cur?.id;
  wanted = null;
  cur = sets.find((s) => s.id === id) || sets[0] || null;
  if (cur?.id !== was) one = null; // each set counts its cases from 1
  render();
}

const update = (cases, patch) => invoke('cases_update', { set: cur.id, cases, patch }).catch((e) => toast(String(e), 'error', 5000));

let notes = null; // { set, id, note } typed, not saved yet
const flush = () => {
  if (!notes) return Promise.resolve();
  const n = notes;
  notes = null;
  return invoke('cases_update', { set: n.set, cases: [n.id], patch: { note: n.note } }).catch((e) => toast(String(e), 'error', 5000));
};
const saveSoon = debounce(() => flush(), 500);

// ---------------------------------------------------------------- the list

function render() {
  const w = working();
  const r = recording();
  recBtn.replaceChildren(iconEl(r ? 'stop' : 'play'), h('span', {}, r ? `Stop recording (${r.ids.length})` : 'Record a feature'));
  recBtn.classList.toggle('danger', !!r);
  recBtn.classList.toggle('primary', !r);
  setSel.replaceChildren(...(sets.length ? sets.map((s) => h('option', { value: String(s.id) }, `${s.name} (${s.cases.length})`)) : [h('option', { value: '' }, 'No feature yet')]));
  setSel.value = cur ? String(cur.id) : '';
  setSel.disabled = !sets.length;
  setMenuBtn.disabled = !cur;
  sumEl.hidden = !cur;
  sumEl.textContent = cur ? cur.summary : '';
  sumEl.title = sumEl.textContent;
  const rows = cur ? cur.cases.filter(passes) : [];
  table.setData(rows);
  table.refreshEmpty();
  const done = cur ? cur.cases.filter((c) => c.state !== 'todo').length : 0;
  countEl.textContent = !cur?.cases.length ? '' : rows.length === cur.cases.length ? `${done} of ${cur.cases.length} done` : `${rows.length} of ${cur.cases.length}`;
  moreBtn.replaceChildren(...(w ? [iconEl('stop'), h('span', {}, 'Stop the AI')] : [iconEl('spark'), h('span', {}, 'More cases…')]));
  moreBtn.disabled = !w && !cur;
  openAllBtn.disabled = !rows.length;
  if (!one || !rows.some((c) => c.id === one.id)) {
    const next = table.view[0] || null;
    if (next) table.select(next.id, false);
    select(next, true);
  } else {
    one = rows.find((c) => c.id === one.id);
    if (table.selectedId !== one.id) table.select(one.id, false);
    renderDetail();
  }
}

function select(c, quiet = false) {
  if (notes && notes.id !== c?.id) flush();
  if (c?.id !== one?.id) nth = 0;
  one = c || null;
  if (!quiet) aside = working()?.run || 0;
  renderDetail();
  if (one && !quiet) noteView('testcases', recentCase(cur, one));
}

const recentCase = (s, c) => ({ key: `case:${s.id}:${c.id}`, k: 'case', s: { label: c.title, sub: s.name }, x: { set: s.id, id: c.id } });

function useSet(id) {
  flush();
  cur = sets.find((s) => s.id === id) || null;
  save('cases.set', id);
  one = null;
  render();
}

// ---------------------------------------------------------------- one case

const empty = () => {
  const w = working();
  if (w && !w.set) return { ...es.busy(`It reads ${plural(w.n, 'request')} and writes the cases in one go. This usually takes less than a minute; you can go on working.`, `The AI is writing test cases for ${w.name}…`), actions: [h('button', { class: 'btn sm', onclick: stopWork }, iconEl('stop'), 'Stop')] };
  if (recording()) return { ...es.idle('Recording', 'Use the feature in the browser once, the way a normal user would: fill in the form, save, open the result. Then stop, and choose which requests belong to it.', 'play'), actions: [h('button', { class: 'btn danger sm', onclick: stopRecording }, iconEl('stop'), 'Stop recording')] };
  if (cur) return cur.cases.length ? 'Select a test case' : es.idle('No test cases left', 'Ask the AI for more, or record the feature again.', 'checklist');
  return {
    ...es.idle('No test cases yet', 'Press Record, use one feature of the app in the browser as a normal user would, and press Stop. The AI then lists what to try on it, with every request ready for Repeater. You can also select requests in History and right-click › Write test cases…', 'checklist'),
    actions: [h('button', { class: 'btn primary sm', onclick: startRecording }, iconEl('play'), 'Record a feature'), h('button', { class: 'btn sm', onclick: () => emit('navigate', 'history') }, iconEl('history'), 'Open History')],
  };
};

function renderDetail() {
  const w = working();
  const wait = w && !w.set && w.run !== aside;
  detail.hidden = !one || !!wait;
  emptyEl.hidden = !detail.hidden;
  if (detail.hidden) return es.fillNote(emptyEl, empty());
  const c = one;
  nth = Math.min(nth, c.requests.length - 1);
  titleEl.textContent = c.title;
  const who = new Set(c.requests.map((r) => r.who));
  tagsEl.innerHTML = [badge('info', KIND[c.group]), c.risk === 'read' ? '' : badge(...RISK[c.risk], 'Sending it changes something in the app'), who.has('none') ? badge('', 'Without a login') : '', who.has('other') ? badge('', 'As another account') : '', c.opened ? badge('', 'Opened', new Date(c.opened).toLocaleString()) : ''].join('');
  stateSeg.querySelectorAll('button').forEach((b) => b.classList.toggle('on', b.dataset.s === c.state));
  const used = new Set(c.requests.map((r) => r.step));
  const old = [...new Set(cur.links.filter((l) => used.has(l.step)).map((l) => l.name))];
  const fact = (k, v) => (v ? [h('dt', {}, k), h('dd', {}, v)] : []);
  factsEl.replaceChildren(...[...fact('Tests', c.why), ...fact('Safe if', c.safe), ...fact('Problem if', c.problem), ...fact('You need', c.needs),
    ...fact('Check first', old.length ? `${old.slice(0, 4).join(', ')} came from an earlier answer: if it no longer works, do the feature again and put the new value in.` : '')]);
  if (noteIn !== document.activeElement || noteIn.shownFor !== c.id) noteIn.value = c.note;
  noteIn.shownFor = c.id;
  whoSel.parentElement.hidden = !who.has('other');
  reqSeg.hidden = c.requests.length < 2;
  reqSeg.replaceChildren(...c.requests.map((r, i) => h('button', { class: i === nth ? 'on' : '', title: `${reqLabel(r)}${r.times > 1 ? `\n${timesText(r)}` : ''}`, onclick: () => { nth = i; renderDetail(); } }, `${i + 1}. ${reqLabel(r)}`)));
  showRequest();
}

let shownKey = '';
let viewToken = 0;
async function showRequest() {
  const [s, c, i] = [cur, one, nth];
  const key = JSON.stringify([s.id, c.id, i, c.requests[i], account]);
  if (shownKey === key) return;
  shownKey = key;
  const my = ++viewToken;
  const step = stepOf(c.requests[i]);
  const [q, e] = await Promise.all([askReady(s.id, c, i).catch((x) => ({ error: String(x) })), rowById(step.entry) ? getEntry(step.entry).catch(() => null) : null]);
  if (my !== viewToken) return;
  const r = c.requests[i];
  const notes_ = [timesText(r) && `Send it ${timesText(r)}.`, r.who === 'other' && (q.needs_account ? 'Goes out as another account: choose one above, or it carries the login that was captured.' : ''), !r.ops.length && r.who === 'same' && r.times < 2 && 'Goes out exactly as it was captured.'].filter(Boolean);
  changesEl.replaceChildren(...(q.changes || []).map((l) => h('div', { class: 'tcs-chg ' + (l[0] === '+' ? 'add' : 'del') }, l)), ...notes_.map((t) => h('div', { class: 'tcs-chg-n' }, t)));
  if (q.error) reqPane.setEmpty(q.error, true);
  else reqPane.setMessage(q.view, { title: 'Request to send', meta: fmtBytes(q.view.size) });
  const same = e && e.request && e.summary.method === step.method;
  if (same && e.response) respPane.setMessage(e.response, { title: 'Normal answer', meta: `${step.status ?? ''} · ${fmtBytes(e.response.size)}`, url: step.url });
  else respPane.setEmpty(same ? 'This request had no answer' : 'The captured request is no longer in History');
}

const askReady = (set, c, n) => invoke('cases_ready', { set, case: c.id, n, account: c.requests[n].who === 'other' ? account : null });

async function mark(ids, value) {
  await flush();
  for (const c of cur.cases) if (ids.includes(c.id)) c.state = value;
  render();
  update(ids, { state: value });
  if (value === 'problem' && ids.length === 1) toast('Keep the proof: open the answer in its Repeater tab and press Ctrl+Shift+S. The title is filled in.', 'info', 6000);
}

// ---------------------------------------------------------------- to Repeater

/** Every request of these cases as a tab. A case of several requests (or several at once) gets its own group. */
async function openCases(ids) {
  const s = cur;
  const list = s.cases.filter((c) => ids.includes(c.id));
  const n = list.reduce((a, c) => a + c.requests.reduce((b, r) => b + (r.together ? r.times : 1), 0), 0);
  if (n > MANY_TABS) return toast(`That would open ${n} Repeater tabs, at most ${MANY_TABS} go at once. Select fewer cases.`, 'warn', 5000);
  if (list.some((c) => c.requests.some((r) => r.who === 'other')) && !account) toast(accounts.length ? 'Some requests go out as another account, and none is chosen: they carry the login that was captured' : 'Some requests go out as another account, and no test account has a session yet: they carry the login that was captured. Add one on the Accounts page.', 'warn', 7000);
  const groups = [];
  const singles = [];
  try {
    for (const c of list) {
      const tabs = [];
      for (let i = 0; i < c.requests.length; i++) {
        const r = c.requests[i];
        const q = await askReady(s.id, c, i);
        const name = c.requests.length > 1 ? `${i + 1}. ${reqLabel(r)}` : c.title;
        const tab = { target: q.target, text: toEditorText(q.text), about: c.title, name: (r.times > 1 && !r.together ? `${r.times}× ${name}` : name).slice(0, 60) };
        for (let k = 0; k < (r.together ? r.times : 1); k++) tabs.push({ ...tab });
      }
      if (tabs.length > 1) groups.push({ name: c.title.slice(0, 60), tabs });
      else singles.push(...tabs);
    }
  } catch (e) { return toast(String(e), 'error', 7000); }
  if (singles.length === 1 && !groups.length) emit('send:repeater', singles[0]);
  else {
    if (singles.length) emit('send:repeater:group', { name: s.name.slice(0, 60), tabs: singles, join: true });
    for (const g of groups) emit('send:repeater:group', g);
  }
  await flush();
  update(ids, { opened: true });
  emit('navigate', 'repeater');
  if (list.length === 1 && list[0].requests.some((r) => r.together)) toast('Right-click the group › Send group in parallel sends them at the same moment', 'info', 7000);
}

// ---------------------------------------------------------------- menus

const undoable = (msg) => toast(msg, 'info', 8000, { label: 'Undo', onClick: () => invoke('cases_undo').then((ok) => { if (!ok) toast('There is nothing to bring back', 'info'); }).catch((e) => toast(String(e), 'error')) });

async function remove(ids) {
  await flush();
  await invoke('cases_delete', { set: cur.id, cases: ids });
  undoable(ids.length === 1 ? 'Test case deleted' : `${ids.length} test cases deleted`);
}

const asText = (c) => [`${c.title} [${KIND[c.group]}]`, c.why, c.safe && `Safe if: ${c.safe}`, c.problem && `Problem if: ${c.problem}`, c.needs && `You need: ${c.needs}`, `Requests: ${c.requests.map((r) => reqLabel(r) + (r.times > 1 ? ` (${timesText(r)})` : '')).join(', then ')}`, `Result: ${STATE[c.state][1]}${c.note ? `. ${c.note}` : ''}`].filter(Boolean).join('\n');

function caseMenu(row, e) {
  const picks = table.shownPicks();
  const ids = picks.length > 1 ? picks : [row.id];
  const list = cur.cases.filter((c) => ids.includes(c.id));
  const same = new Set(list.map((c) => c.state)).size === 1 ? list[0].state : null;
  contextMenu(e.clientX, e.clientY, [
    { header: ids.length > 1 ? plural(ids.length, 'test case') : row.title },
    { label: 'Open in Repeater', hint: 'Ctrl+R', action: () => openCases(ids) },
    { label: 'Result', submenu: Object.entries(STATE).map(([v, [, l]]) => ({ label: l, checked: same === v, action: () => mark(ids, v) })) },
    ids.length === 1 && { label: 'Show the captured request in History', disabled: !rowById(stepOf(row.requests[0]).entry), action: () => { emit('navigate', 'history'); emit('history:reveal', stepOf(row.requests[0]).entry); } },
    { label: 'Copy as text', action: () => copyText(list.map(asText).join('\n\n')) },
    { sep: true },
    { label: ids.length > 1 ? `Delete ${ids.length} test cases` : 'Delete test case', danger: true, action: () => remove(ids) },
  ]);
}

function setMenu(ev) {
  const r = ev.currentTarget.getBoundingClientRect();
  const kept = cur.steps.filter((s) => rowById(s.entry));
  contextMenu(r.left, r.bottom + 4, [
    { header: `${plural(cur.steps.length, 'request')} · written by ${cur.model}${cur.tokens ? ` · ${cur.tokens.toLocaleString()} tokens` : ''}${cur.cost != null ? ` · $${cur.cost.toFixed(4)}` : ''}` },
    { label: 'Rename…', action: async () => { const f = await formDialog('Rename feature', [{ key: 'name', label: 'Name', value: cur.name }], { ok: 'Rename' }); if (f?.name.trim()) update([], { name: f.name.trim() }); } },
    { label: 'Write them again from the same requests…', disabled: !kept.length || !!working(), action: () => reviewCases(kept.map((s) => s.entry)) },
    { label: 'Copy the list as text', disabled: !cur.cases.length, action: () => copyText(`${cur.name}\n${cur.summary}\n\n${cur.cases.map(asText).join('\n\n')}`) },
    { header: 'Requests' },
    ...cur.steps.slice(0, 25).map((s, i) => ({ label: `${i + 1}. ${s.method} ${urlPath(s.url)}`.slice(0, 90), disabled: !rowById(s.entry), action: () => { emit('navigate', 'history'); emit('history:reveal', s.entry); } })),
    { sep: true },
    { label: 'Delete this feature', danger: true, action: async () => { await flush(); const id = cur.id; cur = null; one = null; await invoke('cases_delete', { set: id, cases: [] }); undoable('Test cases deleted'); } },
  ]);
}

async function askMore() {
  if (working()) return stopWork();
  const s = cur;
  const f = await formDialog(`More test cases for “${s.name}”`, [{ key: 'wish', label: 'What should they be about? Leave it empty for anything not covered yet.', value: '' }], { ok: 'Ask the AI' });
  if (f) writeMore(s, f.wish.trim());
}

// ---------------------------------------------------------------- the page

function buildList() {
  setSel = h('select', { class: 'select sm tcs-set', 'aria-label': 'Feature', onchange: () => useSet(+setSel.value) });
  setMenuBtn = h('button', { class: 'btn ghost sm icon', title: 'Rename, requests, delete', 'aria-label': 'More about this feature', onclick: setMenu }, iconEl('more'));
  recBtn = h('button', { class: 'btn primary sm', title: 'Belchy notes which requests the feature makes while you use it in the browser', onclick: () => (recording() ? stopRecording() : startRecording()) });
  sumEl = h('div', { class: 'tcs-sum' });
  const q = h('input', { class: 'input sm fnd-search', placeholder: 'Search test cases', spellcheck: 'false' });
  q.addEventListener('input', debounce(() => { query = q.value.trim().toLowerCase(); render(); }, 150));
  kindSel = h('select', { class: 'select sm', 'aria-label': 'Kind', onchange: () => { kind = kindSel.value; render(); } }, options({ all: 'Every kind', ...KIND }, kind));
  resSel = h('select', { class: 'select sm', 'aria-label': 'Result', onchange: () => { result = resSel.value; render(); } }, options({ all: 'Every result', ...Object.fromEntries(Object.entries(STATE).map(([k, [, l]]) => [k, l])) }, result));
  countEl = h('span', { class: 'filter-summary' });
  moreBtn = h('button', { class: 'btn ghost sm', onclick: askMore });
  openAllBtn = h('button', { class: 'btn sm', title: 'The selected cases, or all that are listed, as a group of tabs', onclick: () => openCases(table.shownPicks().length > 1 ? table.shownPicks() : table.view.map((c) => c.id)) }, iconEl('repeater'), 'Open all in Repeater');
  table = new VTable({
    multi: true,
    storeKey: 'testcases',
    columns: [
      { key: 'title', label: 'Test case', width: 270, title: (c) => c.title },
      { key: 'group', label: 'Kind', width: 124, get: (c) => KIND[c.group], sortGet: (c) => Object.keys(KIND).indexOf(c.group) },
      { key: 'state', label: 'Result', width: 82, html: (c) => badge(...STATE[c.state]), sortGet: (c) => Object.keys(STATE).indexOf(c.state) },
      { key: 'request', label: 'Request', width: 210, cls: 'mono', get: (c) => c.requests.map(reqLabel).join(' → '), title: (c) => c.requests.map(reqLabel).join('\n'), html: (c) => { const [m, p] = reqLabel(c.requests[0]).split(' '); return `${methodHtml(m)} ${p.replace(/[&<>"]/g, (x) => `&#${x.charCodeAt(0)};`)}${c.requests.length > 1 ? ` +${c.requests.length - 1}` : ''}`; } },
      { key: 'risk', label: 'Effect', width: 108, html: (c) => badge(...RISK[c.risk]), hidden: true },
      { key: 'note', label: 'Note', width: 160, title: (c) => c.note, hidden: true },
    ],
    rowClass: (c) => (c.state === 'ok' || c.state === 'skipped' ? 'tcs-done' : ''),
    empty: () => (cur?.cases.length ? es.noMatch() : ready ? es.idle('No test cases', '', 'checklist') : ''),
    onSelect: (c) => select(c),
    onContext: caseMenu,
    onActivate: (c) => openCases([c.id]),
  });
  table.el.addEventListener('keydown', (e) => {
    if (e.key !== 'Delete' || !table.shownPicks().length) return;
    e.preventDefault();
    remove(table.shownPicks());
  });
  return h('div', { class: 'card fnd-side' },
    h('div', { class: 'fnd-bar' }, setSel, setMenuBtn, h('div', { class: 'spacer' }), recBtn),
    sumEl,
    h('div', { class: 'fnd-bar' }, q, kindSel, resSel, h('div', { class: 'spacer' }), countEl),
    table.el,
    h('div', { class: 'fnd-bar fnd-foot' }, moreBtn, h('div', { class: 'spacer' }), openAllBtn));
}

function buildDetail() {
  titleEl = h('h2', { class: 'tcs-title' });
  tagsEl = h('div', { class: 'tcs-tags' });
  stateSeg = h('div', { class: 'seg', role: 'group', 'aria-label': 'Result' }, Object.entries(STATE).map(([k, [, l]]) => h('button', { 'data-s': k, onclick: () => mark([one.id], k) }, l)));
  openBtn = h('button', { class: 'btn primary sm', title: 'Open it as a Repeater tab, ready to send (Ctrl+R)', onclick: () => openCases([one.id]) }, iconEl('repeater'), 'Open in Repeater');
  whoSel = h('select', { class: 'select sm', 'aria-label': 'Other account', onchange: () => { account = whoSel.value; save('cases.account', account); showRequest(); } });
  factsEl = h('dl', { class: 'tcs-facts' });
  noteIn = h('input', { class: 'input sm', placeholder: 'What happened when you tried it?', 'aria-label': 'Note', spellcheck: 'true', oninput: () => {
    if (notes && notes.id !== one.id) flush();
    notes = { set: cur.id, id: one.id, note: noteIn.value };
    one.note = noteIn.value;
    saveSoon();
  } });
  reqSeg = h('div', { class: 'seg tcs-reqs' });
  changesEl = h('div', { class: 'tcs-changes mono' });
  const target = () => (one ? stepOf(one.requests[nth]).target : null);
  reqPane = createMessagePane({ title: 'Request to send', empty: 'Select a test case', storeKey: 'tcs-req', menu: (e) => viewerMenu(e, { pane: reqPane, kind: 'request', target }) });
  respPane = createMessagePane({ title: 'Normal answer', empty: 'Select a test case', storeKey: 'tcs-resp', renderable: true, menu: (e) => viewerMenu(e, { pane: respPane, kind: 'response', entryId: one ? stepOf(one.requests[nth]).entry : null, target }) });
  detail = h('div', { class: 'card fnd-detail', hidden: true },
    h('div', { class: 'fnd-head' },
      h('div', { class: 'fnd-line tcs-top' }, titleEl, stateSeg),
      h('div', { class: 'fnd-line' }, tagsEl, h('div', { class: 'spacer' }), h('label', { class: 'apx-f' }, 'Other account', whoSel), openBtn),
      factsEl,
      h('div', { class: 'fnd-line' }, h('span', { class: 'label' }, 'Your note'), noteIn),
      reqSeg, changesEl),
    h('div', { class: 'fnd-panes tcs-panes' }, split([reqPane.el, respPane.el], { dir: 'h', key: 'tcs-msg' })));
  emptyEl = h('div', { class: 'es-fill' });
  return h('div', { class: 'fnd-main' }, detail, emptyEl);
}

async function loadAccounts() {
  accounts = (await invoke('vault_list').catch(() => [])).filter((a) => a.session?.length);
  if (!accounts.some((a) => a.id === account)) account = '';
  whoSel.replaceChildren(h('option', { value: '' }, accounts.length ? 'Choose an account' : 'None has a session yet'), ...accounts.map((a) => h('option', { value: a.id }, a.label || a.username || 'Account')));
  whoSel.value = account;
  whoSel.disabled = !accounts.length;
  if (one) showRequest();
}

export function init(root) {
  account = store('cases.account', '');
  root.append(h('div', { class: 'fnd-page tcs-page' }, split([buildList(), buildDetail()], { dir: 'h', key: 'tcs-main', initial: 0.4, min: 280 })));
  render();
  listen('cases:changed', debounce(load, 60));
  listen('project:changed', () => { cur = null; one = null; notes = null; load(); });
  onMaker(render);
  on('cases:open', openSet);
  on('cases:made', openSet);
  onProjectFlush(() => { flush(); });
  registerSource('testcases', () => (one ? recentCase(cur, one) : null));
  registerKind('case', {
    view: 'testcases',
    resolve: (it) => { const c = sets.find((s) => s.id === it.x.set)?.cases.find((x) => x.id === it.x.id); return c ? { label: c.title } : ready ? { gone: 'deleted' } : {}; },
    open: (it) => openSet(it.x.set, it.x.id),
  });
  load();
  loadAccounts();
}

async function openSet(id, caseId = null) {
  wanted = id;
  save('cases.set', id);
  clearFilter();
  await load();
  if (caseId != null) table.select(caseId, true);
}

function clearFilter() {
  query = '';
  document.querySelector('.tcs-page .fnd-search').value = '';
  for (const s of [kindSel, resSel]) { s.value = 'all'; s.dispatchEvent(new Event('change')); }
}

export function show() {
  if (!ready) load();
  shownKey = '';
  loadAccounts();
}

export function hide() { flush(); }

export function onKey(e) {
  if ((e.ctrlKey || e.metaKey) && !e.shiftKey && !e.altKey && e.key.toLowerCase() === 'r' && one) {
    e.preventDefault();
    openCases(table.shownPicks().length > 1 ? table.shownPicks() : [one.id]);
  }
}

export function paletteActions() {
  return [
    ...(cur ? [{ label: `More test cases for “${cur.name}”…`, keywords: 'ai ideas', action: () => setTimeout(askMore, 0) }] : []),
    ...(cur?.cases.some((c) => c.state === 'todo') ? [{ label: 'Open the test cases still to do in Repeater', keywords: 'tabs group', action: () => openCases(cur.cases.filter((c) => c.state === 'todo').map((c) => c.id)) }] : []),
  ];
}
