// Organizer — a shelf for parking interesting requests (with a note) out of the
// history noise. Items live in the per-project store; right-click anything →
// "Send to Organizer" to add it here.
import { h, toast, split, debounce, contextMenu, confirmDialog, statusClass, fmtBytes } from '../util.js';
import * as es from '../emptystate.js';
import { iconEl } from '../icons.js';
import { createMessagePane } from '../editor.js';
import { invoke } from '../api.js';
import { on } from '../store.js';
import { sendRequestToRepeater, sendRequestToIntruder } from '../actions.js';
import { viewerMenu } from '../menus.js';

let listEl, countEl, noteIn, reqPane, respPane, repBtn, intrBtn, delBtn;
let items = [];
let selected = null;
let current = null; // the loaded OrgView { target, request, response, item }

async function reload(keepSel = true) {
  try {
    items = await invoke('organizer_list');
  } catch (e) {
    items = [];
  }
  if (!keepSel || !items.some((i) => i.id === selected)) {
    selected = items.length ? items[0].id : null;
  }
  renderList();
  if (selected != null) select(selected);
  else clearDetail();
}

function renderList() {
  countEl.textContent = items.length ? String(items.length) : '';
  for (const p of [reqPane, respPane]) p?.setWaiting(items.length ? null : 'idle');
  listEl.textContent = '';
  if (!items.length) {
    listEl.append(es.note(es.idle('Nothing parked yet', 'Right-click a request › Send to Organizer.', 'organizer'), 'sm'));
    return;
  }
  for (const it of items) {
    const row = h('div', { class: 'org-row' + (it.id === selected ? ' sel' : '') },
      h('div', { class: 'org-row-top' },
        h('span', { class: 'org-method m-' + it.method.toLowerCase() }, it.method),
        h('span', { class: 'org-url mono' }, it.url),
        it.status ? h('span', { class: 'org-status ' + statusClass(it.status) }, String(it.status)) : null),
      h('div', { class: 'org-note' }, it.note || it.name),
      h('div', { class: 'org-time' }, new Date(it.time).toLocaleString()));
    row.addEventListener('click', () => select(it.id));
    row.addEventListener('contextmenu', (e) => {
      e.preventDefault();
      contextMenu(e.clientX, e.clientY, [
        { label: 'Send to Repeater', action: () => sendItem(it.id, 'repeater') },
        { label: 'Send to Intruder', action: () => sendItem(it.id, 'intruder') },
        { sep: true },
        { label: 'Delete', danger: true, action: () => del([it.id]) },
      ]);
    });
    listEl.append(row);
  }
}

function clearDetail() {
  current = null;
  noteIn.value = '';
  noteIn.disabled = true;
  repBtn.disabled = intrBtn.disabled = delBtn.disabled = true;
  reqPane.setEmpty('Select a parked request');
  respPane.setEmpty('No response');
}

async function select(id) {
  selected = id;
  renderList();
  const v = await invoke('organizer_get', { id });
  if (!v || selected !== id) return;
  current = v;
  noteIn.value = v.item.note || '';
  noteIn.disabled = false;
  repBtn.disabled = intrBtn.disabled = delBtn.disabled = false;
  reqPane.setMessage(v.request, { title: 'Request', meta: fmtBytes(v.request.size) });
  if (v.response) respPane.setMessage(v.response, { title: 'Response', meta: fmtBytes(v.response.size), url: v.item.url });
  else respPane.setEmpty('No response was captured');
}

async function sendItem(id, where) {
  const v = id === selected && current ? current : await invoke('organizer_get', { id });
  if (!v) return;
  if (where === 'intruder') sendRequestToIntruder(v.target, v.request.raw);
  else sendRequestToRepeater(v.target, v.request.raw, v.item.name);
}

async function del(ids) {
  await invoke('organizer_delete', { ids });
  if (ids.includes(selected)) selected = null;
  reload(false);
}

const saveNote = debounce(async () => {
  if (selected == null) return;
  try {
    await invoke('organizer_set_note', { id: selected, note: noteIn.value });
    const it = items.find((i) => i.id === selected);
    if (it) {
      it.note = noteIn.value;
      if (noteIn.value.trim()) it.name = noteIn.value;
      renderList();
    }
  } catch (e) {
    toast(String(e), 'error');
  }
}, 400);

export function init(root) {
  listEl = h('div', { class: 'org-list' });
  countEl = h('span', { class: 'insp-count' });
  const clearBtn = h('button', { class: 'btn ghost sm', onclick: async () => {
    if (!items.length) return;
    if (await confirmDialog('Clear the Organizer?', `All ${items.length} parked request${items.length > 1 ? 's are' : ' is'} removed.`, { ok: 'Clear', danger: true })) {
      await invoke('organizer_clear');
      reload(false);
    }
  } }, 'Clear all');
  const side = h('div', { class: 'card org-side' },
    h('div', { class: 'org-toolbar' }, h('span', { class: 'org-head-title' }, 'Shelf'), countEl, h('div', { class: 'spacer' }), clearBtn),
    listEl);

  noteIn = h('input', { class: 'input', placeholder: 'Note for this request…', spellcheck: 'false', disabled: true });
  noteIn.addEventListener('input', saveNote);
  repBtn = h('button', { class: 'btn sm', disabled: true, onclick: () => selected != null && sendItem(selected, 'repeater') }, iconEl('repeater'), 'Repeater');
  intrBtn = h('button', { class: 'btn ghost sm', disabled: true, onclick: () => selected != null && sendItem(selected, 'intruder') }, iconEl('intruder'), 'Intruder');
  delBtn = h('button', { class: 'btn ghost sm danger', disabled: true, onclick: () => selected != null && del([selected]) }, iconEl('trash'), 'Delete');
  const detailHead = h('div', { class: 'org-detail-head' }, noteIn, h('div', { class: 'spacer' }), repBtn, intrBtn, delBtn);

  reqPane = createMessagePane({ title: 'Request', waiting: 'No request to show yet', empty: 'Select a parked request', storeKey: 'org-req', menu: (e) => viewerMenu(e, { pane: reqPane, kind: 'request', pair: () => respPane, target: () => (current && current.target) || null }) });
  respPane = createMessagePane({ title: 'Response', empty: 'No response', storeKey: 'org-resp', renderable: true, menu: (e) => viewerMenu(e, { pane: respPane, kind: 'response', pair: () => reqPane, request: () => reqPane.text(), target: () => (current && current.target) || null }) });
  const detail = h('div', { class: 'org-detail' }, detailHead, split([reqPane.el, respPane.el], { dir: 'h', key: 'org-msg' }));

  root.append(split([side, detail], { dir: 'h', key: 'org-main', initial: 0.26 }));
  clearDetail();
  on('organizer:changed', () => reload());
}

export function show() {
  reload();
}
