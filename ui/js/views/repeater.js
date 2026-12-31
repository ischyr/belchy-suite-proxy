import { h, toast, fmtBytes, split, store, save, debounce, parseUrlTarget, toggleSwitch, contextMenu, closeMenu, toEditorText, modal, statusClass, formDialog, originOf } from '../util.js';
import * as es from '../emptystate.js';
import { iconEl, icon } from '../icons.js';
import { createEditorPane, createMessagePane, requestUrl } from '../editor.js';
import { invoke } from '../api.js';
import { on, state } from '../store.js';
import { pget, pset, onProjectFlush } from '../pstore.js';
import { sendRequestToIntruder, sendTextToComparer, sendRequestToMacros, saveKey } from '../actions.js';
import { compareItem, openCompare, requestSub, MAX_COMPARE } from '../comparewith.js';
import { saveFinding, exchange } from '../findingsave.js';
import { requestEditorMenu, requestEditorItems, viewerMenu, enableUrlEncodeTyping } from '../menus.js';
import { createInspector, inspectorToggle, sidePanels } from '../inspector.js';
import { createActionsPanel, actionsToggle, applyVars } from '../customactions.js';
import { followRedirect, locationOf } from '../redirect.js';
import { startJob } from '../jobs.js';
import { noteView, registerKind, registerSource, updateRecent, reqBadge } from '../recent.js';
import { createTabPreview, toggleTabList, refreshTabList, closeTabList, tabListOpen, stepTabSwitcher } from '../tabtools.js';
import { openTabChange } from '../tabchangeview.js';
import { changedText } from '../tabchange.js';

const DEFAULT_REQ = 'GET / HTTP/1.1\nHost: example.com\nUser-Agent: Belchy\nAccept: */*\nConnection: close\n\n';

let tabs = [];
let groups = []; // { id, name, color }
let activeId = null;
let seq = 1;
let groupSeq = 1;
let dragId = null;
let updateCl = store('rep.updateCl', true);
// redirects: 'never' (a Follow redirect button appears) | 'same-host' | 'always'
let followMode = store('rep.followRedirects', 'never');
const MAX_HOPS = 10;
// Per-tab send history: every send (and failure) is kept, newest last. In memory the decoded
// views of the latest HIST_VIEWS sends are kept (older ones are rebuilt from their bytes on demand);
// with the project, each tab saves its sends under its own key, responses up to HIST_SAVE chars.
const HIST_MAX = 200;
const HIST_VIEWS = 20;
const HIST_MEM = 20_000_000;
const HIST_SAVE = 3_000_000;
const HIST_TEXT = 512 * 1024;
const histKey = (t) => 'repeater.hist.' + t.uid;
const newUid = () => Math.random().toString(36).slice(2, 10) + Date.now().toString(36);

const GROUP_COLORS = ['#ff6a35', '#f5be55', '#4caf82', '#5b9bd5', '#b084e9', '#e06a8b', '#56c2c2', '#d9884a'];
const groupOf = (t) => (t && t.groupId ? groups.find((g) => g.id === t.groupId) : null);
const tabsInGroup = (gid) => tabs.filter((t) => t.groupId === gid);

let tl, tabbar, strip, listBtn, preview, reqPane, respPane, sendBtn, backBtn, fwdBtn, followBtn, schemeSel, hostIn, portIn, protoSeg, actions;

const cur = () => tabs.find((t) => t.id === activeId);

// Repeater tabs belong to the project (saved in MongoDB for disk projects).
function persistNow() {
  pset('repeater', {
    tabs: tabs.map((t) => ({ uid: t.uid, name: t.name, target: t.target, text: t.text, groupId: t.groupId || null, hidx: t.hidx, used: t.used || 0, ...(t.about ? { about: t.about } : {}) })),
    groups: groups.map((g) => ({ id: g.id, name: g.name, color: g.color, collapsed: !!g.collapsed })),
    active: tabs.findIndex((t) => t.id === activeId),
  });
}
// Saving serialises every tab: with a multi-MB upload open that is a ~100 ms job, so it waits for
// a pause in the work (idle time) instead of landing between two keystrokes.
let persistTimer = null;
function persist() {
  clearTimeout(persistTimer);
  const big = tabs.some((t) => t.text && t.text.length > 1_000_000);
  const run = () => {
    persistTimer = null;
    if (big && window.requestIdleCallback) requestIdleCallback(persistNow, { timeout: 5000 });
    else persistNow();
  };
  persistTimer = setTimeout(run, big ? 2500 : 400);
}
onProjectFlush(() => {
  if (!persistTimer) return;
  clearTimeout(persistTimer);
  persistTimer = null;
  persistNow();
});
/** A save still waiting is pushed back by every keystroke, so it never lands between two of them. */
function deferPersist() {
  if (persistTimer) persist();
}

function newTab({ name, target, text, groupId, uid, hist, hidx, used, about } = {}, activate = true) {
  const id = seq++;
  const t = {
    id,
    uid: uid || newUid(),
    name: name || String(id),
    groupId: groupId || null,
    used: used || 0, // when it was last on screen, for Ctrl+Tab
    about: about || '', // what it tests: the title of a finding saved from it
    target: target ? { ...target } : { host: 'example.com', port: 443, tls: true },
    text: text ?? DEFAULT_REQ,
    response: null,
    meta: '',
    error: null,
    busy: false,
    hist: hist || [],
    fresh: activate, // animate tabs created by the user, not ones restored at startup
    hidx: hist && hist.length ? Math.min(Math.max(0, hidx ?? hist.length - 1), hist.length - 1) : -1,
  };
  // a restored tab shows the send it was on (its response is rebuilt when the tab is shown)
  const e = t.hist[t.hidx];
  if (e) Object.assign(t, { status: e.status, ms: e.ms, meta: e.meta || '', url: e.url, error: e.error || null });
  tabs.push(t);
  if (t.groupId) reorderGroupsAdjacent();
  if (activate) activateTab(id);
  else renderTabs();
  persist();
  return t;
}

// ---- per-tab send history ------------------------------------------------

/** Saves a tab's sends under its own project key: newest first until the response budget is spent. */
function saveHist(t) {
  let budget = HIST_SAVE;
  const out = [];
  for (let i = t.hist.length - 1; i >= 0; i--) {
    const e = t.hist[i];
    const keep = e.b64 && e.b64.length <= budget;
    if (keep) budget -= e.b64.length;
    const textOk = e.text != null && e.text.length <= HIST_TEXT;
    out.push({ text: textOk ? e.text : null, target: e.target, status: e.status ?? null, size: e.size ?? null, ms: e.ms ?? null,
      time: e.time, url: e.url, meta: e.meta || '', error: e.error || null, b64: keep ? e.b64 : null });
  }
  pset(histKey(t), out.reverse());
}

function dropHist(t) {
  if (t.hist.length) pset(histKey(t), []);
}

/** Records one send in the tab's history (always appended: the timeline is every send in order). */
function record(t, e) {
  t.hist.push(e);
  if (t.hist.length > HIST_MAX) t.hist.shift();
  t.hidx = t.hist.length - 1;
  // keep memory bounded: decoded views only for the latest sends, bytes up to HIST_MEM
  let mem = 0;
  for (let i = t.hist.length - 1; i >= 0; i--) {
    const x = t.hist[i];
    if (i < t.hist.length - HIST_VIEWS && x.b64) x.response = null;
    mem += x.b64 ? x.b64.length : 0;
    if (mem > HIST_MEM && x.b64) { x.b64 = null; x.response = null; }
  }
}

/** Rebuilds a saved send's response view from its bytes. */
async function hydrate(t, e) {
  if (e.loading) return;
  e.loading = true;
  try {
    e.response = await invoke('message_view', { b64: e.b64 });
  } catch (err) {
    e.b64 = null;
  } finally {
    e.loading = false;
  }
  if (t.hist[t.hidx] === e) {
    t.response = e.response || null;
    if (t.id === activeId) renderResponse();
  }
}

function clearHist(t) {
  const old = { hist: t.hist, hidx: t.hidx };
  t.hist = [];
  t.hidx = -1;
  pset(histKey(t), []);
  renderResponse();
  renderTabs();
  persist();
  toast(`Cleared ${old.hist.length} send${old.hist.length === 1 ? '' : 's'} from “${t.name}”`, 'info', 7000, {
    label: 'Undo',
    onClick: () => { t.hist = old.hist; t.hidx = old.hidx; saveHist(t); if (t.id === activeId) renderResponse(); renderTabs(); persist(); },
  });
}

/** The mini timeline under the toolbar: one bar per send, coloured by status, height by length. */
function renderTimeline() {
  const t = cur();
  if (!t || !tl) return;
  const bars = tl.querySelector('.rep-tl-bars');
  const info = tl.querySelector('.rep-tl-info');
  const clr = tl.querySelector('.rep-tl-clear');
  bars.textContent = '';
  clr.hidden = !t.hist.length;
  if (!t.hist.length) {
    info.textContent = 'Every send in this tab appears here — click one to go back to it (Alt+← / Alt+→)';
    info.classList.add('faint');
    return;
  }
  info.classList.remove('faint');
  const max = Math.max(1, ...t.hist.map((e) => e.size || 0));
  t.hist.forEach((e, i) => {
    const hgt = e.error ? 18 : 5 + Math.round(13 * Math.log1p(e.size || 0) / Math.log1p(max));
    const line = (e.text || '').split('\n')[0].slice(0, 120);
    const when = e.time ? new Date(e.time).toLocaleTimeString() : '';
    const b = h('button', {
      class: `rep-tl-bar ${e.error ? 'err' : statusClass(e.status) || 'st-0'}${i === t.hidx ? ' cur' : ''}${!e.response && !e.b64 && !e.error ? ' lost' : ''}`,
      title: `#${i + 1} · ${e.error ? 'error: ' + e.error : `${e.status} · ${fmtBytes(e.size || 0)} · ${e.ms} ms`} · ${when}${line ? '\n' + line : ''}${!e.response && !e.b64 && !e.error ? '\n(response not kept)' : ''}`,
      onclick: () => jump(i),
    }, h('span', { style: { height: hgt + 'px' } }));
    bars.append(b);
  });
  const e = t.hist[t.hidx];
  info.textContent = e ? `#${t.hidx + 1} of ${t.hist.length} · ${e.error ? 'error' : `${e.status} · ${fmtBytes(e.size || 0)} · ${e.ms} ms`} · ${e.time ? new Date(e.time).toLocaleTimeString() : ''}` : `${t.hist.length} sends`;
  const curBar = bars.children[t.hidx];
  if (curBar) curBar.scrollIntoView({ block: 'nearest', inline: 'nearest' });
}

// ---- tab groups -----------------------------------------------------------

/** Keeps a group's tabs contiguous in the array (in each group's first-seen position). */
function reorderGroupsAdjacent() {
  const seen = new Set();
  const order = [];
  for (const t of tabs) {
    if (t.groupId) {
      if (seen.has(t.groupId)) continue;
      seen.add(t.groupId);
      for (const m of tabs) if (m.groupId === t.groupId) order.push(m);
    } else order.push(t);
  }
  tabs = order;
}

function newGroup(name) {
  const id = 'g' + groupSeq++;
  const g = { id, name: name || `Group ${groups.length + 1}`, color: GROUP_COLORS[groups.length % GROUP_COLORS.length] };
  groups.push(g);
  return g;
}

function addToGroup(tab, gid) {
  tab.groupId = gid;
  reorderGroupsAdjacent();
  renderTabs();
  persist();
}

function removeFromGroup(tab) {
  tab.groupId = null;
  reorderGroupsAdjacent();
  renderTabs();
  persist();
}

function ungroup(gid) {
  tabs.forEach((t) => { if (t.groupId === gid) t.groupId = null; });
  groups = groups.filter((g) => g.id !== gid);
  renderTabs();
  persist();
}

async function renameGroup(g) {
  const r = await formDialog('Rename group', [{ key: 'name', label: 'Name', value: g.name }], { ok: 'Rename' });
  if (r && r.name && r.name.trim()) {
    g.name = r.name.trim();
    renderTabs();
    persist();
  }
}

function recolorGroup(g) {
  const i = GROUP_COLORS.indexOf(g.color);
  g.color = GROUP_COLORS[(i + 1) % GROUP_COLORS.length];
  renderTabs();
  persist();
}

/** Closes every tab of a group (Undo brings them back, history included). */
function closeGroup(g) {
  const t0 = cur();
  if (t0) t0.text = reqPane.editor.value;
  const members = tabsInGroup(g.id);
  const before = { tabs: tabs.slice(), groups: groups.slice(), activeId };
  tabs = tabs.filter((t) => t.groupId !== g.id);
  groups = groups.filter((x) => x !== g);
  members.forEach(dropHist);
  members.forEach(rememberClosed);
  if (!tabs.length) newTab();
  else if (!tabs.some((t) => t.id === activeId)) activateTab(tabs[Math.min(Math.max(0, before.tabs.indexOf(members[0]) - 1), tabs.length - 1)].id);
  else renderTabs();
  persist();
  toast(`Closed ${members.length} tab${members.length === 1 ? '' : 's'} of “${g.name}”`, 'info', 8000, {
    label: 'Undo',
    onClick: () => {
      tabs = before.tabs;
      groups = before.groups;
      members.forEach((t) => t.hist.length && saveHist(t));
      activateTab(before.activeId);
    },
  });
}

// ---- one change in many tabs ------------------------------------------------

/** Puts a changed request into a tab; in the open one only the part that differs is typed over, so Ctrl+Z works. */
function putRequest(t, text, target) {
  t.target = { ...target };
  if (t.id === activeId) {
    const now = reqPane.editor.value;
    let a = 0;
    while (a < now.length && a < text.length && now[a] === text[a]) a++;
    let z = 0;
    while (z < now.length - a && z < text.length - a && now[now.length - 1 - z] === text[text.length - 1 - z]) z++;
    // the change is in the head: positions are the same as shown unless something before it is folded
    if (now !== text) {
      if (reqPane.editor.displayValue.startsWith(now.slice(0, now.length - z))) reqPane.editor.replaceRange(a, now.length - z, text.slice(a, text.length - z));
      if (reqPane.editor.value !== text) reqPane.editor.value = text;
    }
    renderTarget();
    syncProtocol();
  }
  t.text = text;
}

/** Repeater › Change many tabs: a cookie, header or host in a group, one address or every tab. */
function changeMany({ group = null, only = null } = {}) {
  if (cur()) { cur().text = reqPane.editor.value; readTarget(); }
  closeTabList();
  preview.hide();
  const textOf = (t) => (t.id === activeId ? reqPane.editor.value : t.text || '');
  openTabChange({
    group, only,
    tabs: () => tabs.map((t) => ({ ...tabInfo(t), target: t.target, text: textOf(t) })),
    apply: (plans) => {
      const back = [];
      for (const [id, plan] of plans) {
        const t = tabs.find((x) => x.id === id);
        const before = t && textOf(t);
        const text = t && changedText(before, plan);
        if (text == null) continue;
        back.push({ t, text: before, target: { ...t.target }, after: text });
        putRequest(t, text, plan.target);
      }
      renderTabs();
      persist();
      toast(`Changed ${back.length} tab${back.length === 1 ? '' : 's'}. Nothing was sent.`, 'ok', 12000, {
        label: 'Undo',
        onClick: () => {
          // a tab edited since then keeps its newer text
          const now = back.filter((b) => tabs.includes(b.t) && textOf(b.t) === b.after);
          for (const b of now) putRequest(b.t, b.text, b.target);
          renderTabs();
          persist();
          const left = back.length - now.length;
          toast(left ? `${now.length} changed back. ${left} ${left === 1 ? 'was' : 'were'} edited or closed since then, so ${left === 1 ? 'it stays' : 'they stay'} as ${left === 1 ? 'it is' : 'they are'}.` : `${now.length} tab${now.length === 1 ? '' : 's'} changed back`, 'info', 4000);
        },
      });
    },
  });
}

/** The endpoint of a tab for grouping: host + path with id-like segments generalised. */
function endpointOf(t) {
  const line = ((t.id === activeId ? reqPane.editor.value : t.text) || '').split('\n')[0].trim();
  const [method = '', path = '/'] = line.split(/\s+/);
  const p = path.split('?')[0].split('/').map((seg) => (/^\d+$|^[0-9a-f]{8}-[0-9a-f-]{27,}$|^[0-9a-f]{16,}$/i.test(seg) ? '{id}' : seg)).join('/') || '/';
  return { key: `${t.target.tls ? 's' : ''}${t.target.host}:${t.target.port} ${p}`, path: p, method: method.toUpperCase() };
}

/** Puts ungrouped tabs that hit the same endpoint into one group each (2+ tabs). */
function groupByEndpoint() {
  const t0 = cur();
  if (t0) t0.text = reqPane.editor.value;
  const buckets = new Map();
  for (const t of tabs) {
    if (t.groupId) continue;
    const ep = endpointOf(t);
    if (!buckets.has(ep.key)) buckets.set(ep.key, { ep, tabs: [] });
    buckets.get(ep.key).tabs.push(t);
  }
  let made = 0;
  for (const b of buckets.values()) {
    if (b.tabs.length < 2) continue;
    const methods = new Set(b.tabs.map((t) => endpointOf(t).method));
    const g = newGroup(methods.size === 1 ? `${[...methods][0]} ${b.ep.path}` : b.ep.path);
    b.tabs.forEach((t) => (t.groupId = g.id));
    made++;
  }
  if (!made) return toast('No two ungrouped tabs share an endpoint', 'info');
  reorderGroupsAdjacent();
  renderTabs();
  persist();
  toast(`Grouped by endpoint: ${made} group${made === 1 ? '' : 's'}`, 'ok', 2500);
}

/** Sends a group's tabs one after another; each tab gets its own response and history entry.
 *  Clicking the group's ■ while it runs stops after the current request. */
async function sendInOrder(g) {
  if (g.running) { g.stop = true; renderTabs(); return; }
  const t0 = cur();
  if (t0) { t0.text = reqPane.editor.value; readTarget(); }
  const members = tabsInGroup(g.id);
  if (!members.length) return;
  if (!members.every((x) => x.target && x.target.host)) return toast('Every request in the group needs a target host', 'warn');
  g.running = true;
  g.stop = false;
  g.done = 0;
  g.total = members.length;
  renderTabs();
  const out = [];
  const job = startJob({ kind: 'repeater', title: `Repeater group “${g.name}”`, target: originOf(members[0].target), view: 'repeater', total: members.length, onStop: () => { g.stop = true; renderTabs(); }, stopped: () => g.stop });
  for (const t of members) {
    await job.gate();
    if (g.stop || !tabs.includes(t)) break;
    await sendTab(t);
    out.push(t.error ? 'ERR' : t.status);
    g.done++;
    job.progress(g.done);
    renderTabs();
  }
  job.end();
  const stopped = g.stop;
  g.running = false;
  g.stop = false;
  renderTabs();
  toast(`“${g.name}” ${stopped ? 'stopped after' : 'sent in order:'} ${out.length} of ${members.length} — ${out.join(' → ')}`, out.includes('ERR') ? 'warn' : 'ok', 5000);
}

function closeTab(id) {
  const el = strip.querySelector(`.tab[data-id="${id}"]`);
  if (el && !el.classList.contains('tab-closing')) {
    el.classList.add('tab-closing');
    setTimeout(() => removeTab(id), 160);
  } else if (!el) removeTab(id);
}

/** Ctrl+E recently viewed: a Repeater tab (its name and request line are read live while it is open). */
const RECENT_TEXT = 256 * 1024;
function recentTab(t) {
  const text = (t.id === activeId && reqPane ? reqPane.editor.value : t.text) || '';
  const line = text.split('\n', 1)[0].trim().split(/\s+/).slice(0, 2).join(' ');
  const host = t.target ? `${t.target.host}${(t.target.tls ? t.target.port !== 443 : t.target.port !== 80) ? ':' + t.target.port : ''}` : '';
  return { key: 'rep:' + t.uid, k: 'rep', s: { label: t.name, sub: [line, host].filter(Boolean).join('  ·  '), badge: t.error ? { text: 'ERR', cls: 'rv-badge err' } : reqBadge(t.status) }, x: { uid: t.uid } };
}

/** Keeps a closing tab's last request so Ctrl+E can reopen it. */
function rememberClosed(t) {
  const text = t.id === activeId ? reqPane.editor.value : t.text;
  updateRecent('rep:' + t.uid, { s: recentTab(t).s, x: text && text.length <= RECENT_TEXT ? { name: t.name, target: { ...t.target }, text } : { text: null } });
}

function removeTab(id) {
  const i = tabs.findIndex((t) => t.id === id);
  if (i < 0) return;
  const [gone] = tabs.splice(i, 1);
  rememberClosed(gone);
  dropHist(gone);
  groups = groups.filter((g) => tabs.some((t) => t.groupId === g.id)); // drop groups left empty
  if (!tabs.length) newTab();
  else if (activeId === id) activateTab(tabs[Math.max(0, i - 1)].id);
  else renderTabs();
  persist();
}

/** Where the request and the response of the open tab are scrolled to, and what is selected. */
function keepPlace(t) {
  const a = reqPane.editor.textarea;
  const b = respPane.editor.textarea;
  t.place = { sel: [a.selectionStart, a.selectionEnd], req: [a.scrollTop, a.scrollLeft], resp: [b.scrollTop, b.scrollLeft], text: a.value, of: t.response };
}

/** Going back to a tab shows it as it was left (unless it has other text by now). */
function backToPlace(t) {
  const p = t.place;
  t.place = null;
  if (!p) return;
  const a = reqPane.editor.textarea;
  const b = respPane.editor.textarea;
  if (a.value === p.text) {
    a.setSelectionRange(...p.sel);
    [a.scrollTop, a.scrollLeft] = p.req;
  }
  if (p.of && p.of === t.response) [b.scrollTop, b.scrollLeft] = p.resp;
}

let lastUsed = 0;
function activateTab(id) {
  const prev = cur();
  if (prev) {
    prev.text = reqPane.editor.value;
    if (prev.id !== id) keepPlace(prev);
  }
  activeId = id;
  const t = cur();
  lastUsed = Math.max(Date.now(), lastUsed + 1);
  t.used = lastUsed;
  reqPane.editor.value = t.text;
  renderTarget();
  renderResponse();
  renderTabs();
  backToPlace(t);
  persist();
  noteView('repeater', recentTab(t));
}

function groupMenuItems(t) {
  return [
    { label: 'New group…', action: async () => { const g = newGroup(); addToGroup(t, g.id); await renameGroup(g); } },
    ...(groups.length ? [{ sep: true }] : []),
    ...groups.map((g) => ({ label: g.name, swatch: g.color, checked: t.groupId === g.id, action: () => addToGroup(t, g.id) })),
    ...(t.groupId ? [{ sep: true }, { label: 'Remove from group', action: () => removeFromGroup(t) }] : []),
  ];
}

function tabEl(t) {
  const name = h('span', { class: 'tab-name' }, t.name);
  const el = h(
    'div',
    { class: 'tab' + (t.id === activeId ? ' active' : '') + (t.fresh ? ' tab-new' : '') + (t.groupId ? ' grouped' : ''), 'data-id': t.id, draggable: 'true' },
    t.busy ? h('span', { class: 'busy-dot' }) : null,
    name,
    !t.busy && (t.error || t.status) ? h('span', { class: 'tab-st ' + (t.error ? 'err' : statusClass(t.status)) }, t.error ? 'ERR' : String(t.status)) : null,
    h('span', { class: 'tab-x', html: icon('x'), onclick: (e) => { e.stopPropagation(); closeTab(t.id); } }),
  );
  el.addEventListener('click', () => t.id !== activeId && activateTab(t.id));
  el.addEventListener('auxclick', (e) => e.button === 1 && closeTab(t.id));
  el.addEventListener('dblclick', () => renameTab(t, name));
  el.addEventListener('dragstart', (e) => { dragId = t.id; el.classList.add('dragging'); e.dataTransfer.effectAllowed = 'move'; });
  el.addEventListener('dragend', () => { dragId = null; strip.querySelectorAll('.drop-into').forEach((x) => x.classList.remove('drop-into')); el.classList.remove('dragging'); });
  el.addEventListener('dragover', (e) => { if (dragId != null) e.preventDefault(); });
  el.addEventListener('drop', (e) => { e.preventDefault(); e.stopPropagation(); dropOnTab(t); });
  el.addEventListener('contextmenu', (e) => {
    e.preventDefault();
    contextMenu(e.clientX, e.clientY, [
      { label: 'Rename tab', hint: 'Double-click', action: () => renameTab(t, name) },
      { label: 'Duplicate tab', action: () => newTab({ name: t.name + ' copy', target: t.target, text: t.id === activeId ? reqPane.editor.value : t.text, groupId: t.groupId }) },
      { label: 'Add to group', submenu: groupMenuItems(t) },
      { label: 'Group tabs by endpoint', action: groupByEndpoint },
      { label: 'Change many tabs…', action: () => changeMany({ group: t.groupId }) },
      t.hist.length ? { label: `Clear this tab's history (${t.hist.length} send${t.hist.length === 1 ? '' : 's'})`, action: () => { if (t.id !== activeId) activateTab(t.id); clearHist(t); } } : null,
      { label: 'Send to Macros', action: () => sendRequestToMacros(t.target, t.id === activeId ? reqPane.editor.value : t.text, t.name) },
      { sep: true },
      { label: 'Close other tabs', action: () => { tabs.filter((x) => x.id !== t.id).forEach(dropHist); tabs = tabs.filter((x) => x.id === t.id); groups = groups.filter((g) => g.id === t.groupId); activateTab(t.id); } },
      { label: 'Close tab', danger: true, action: () => closeTab(t.id) },
    ]);
  });
  t.fresh = false;
  return el;
}

/** A tab as a column of the Comparer: the request that was sent and its answer. */
function tabItem(t) {
  if (t.id === activeId) readTarget();
  const s = sentExchange(t);
  const view = { raw: s.text || t.text || '', typed: true };
  return compareItem(t.name, { sub: requestSub(view), status: t.status, ms: t.ms, target: s.target || t.target, request: view, response: t.response });
}
const answered = (list) => list.filter((t) => t.response);
const compareState = (list) => { const n = answered(list).length; return { disabled: n < 2 || list.length > MAX_COMPARE, hint: list.length > MAX_COMPARE ? `up to ${MAX_COMPARE}` : n < 2 ? 'send them first' : '' }; };
export const answeredTabs = () => answered(tabs).map(tabItem);

function toggleCollapse(g) {
  g.collapsed = !g.collapsed;
  renderTabs();
  persist();
}

function groupChip(g, members) {
  const run = h('button', {
    class: 'tg-run' + (g.running ? ' on' : ''),
    title: g.running ? 'Stop after the current request' : `Send the ${members.length} tabs in order — each tab gets its response`,
    html: icon(g.running ? 'stop' : 'play'),
    onclick: (e) => { e.stopPropagation(); sendInOrder(g); },
  });
  const chip = h('div', { class: 'tab-group-chip' + (g.collapsed ? ' collapsed' : ''), title: `Group “${g.name}” · ${members.length} request${members.length === 1 ? '' : 's'} · click to ${g.collapsed ? 'expand' : 'collapse'} · right-click for options` },
    h('span', { class: 'tg-caret', html: icon('chevronDown') }),
    h('span', { class: 'tg-dot' }),
    h('span', { class: 'tg-name' }, g.name),
    h('span', { class: 'tg-count' }, g.running ? `${g.done}/${g.total}` : String(members.length)),
    run);
  chip.addEventListener('click', () => toggleCollapse(g));
  chip.addEventListener('dblclick', (e) => { e.preventDefault(); renameGroup(g); });
  chip.addEventListener('contextmenu', (e) => {
    e.preventDefault();
    contextMenu(e.clientX, e.clientY, [
      { label: g.running ? 'Stop sending' : 'Send in order', hint: '▶', action: () => sendInOrder(g) },
      { label: 'Change cookie, header or host…', action: () => changeMany({ group: g.id }) },
      { label: 'Compare the answers', ...compareState(members), action: () => openCompare(members.map(tabItem)) },
      { label: g.collapsed ? 'Expand' : 'Collapse', action: () => toggleCollapse(g) },
      { sep: true },
      { header: 'Race / timing (results in a window)' },
      { label: 'Send group in sequence (single connection)', action: () => sendGroup('seq-single', `group “${g.name}” · single connection`, g) },
      { label: 'Send group in sequence (separate connections)', action: () => sendGroup('seq-separate', `group “${g.name}” · separate connections`, g) },
      { label: 'Send group in parallel (single-packet attack)', action: () => sendGroup('parallel', `group “${g.name}” · single-packet`, g) },
      { sep: true },
      { label: 'Add a tab to this group', action: () => newTab({ groupId: g.id }) },
      { label: 'Rename group', action: () => renameGroup(g) },
      { label: 'Change colour', action: () => recolorGroup(g) },
      { sep: true },
      { label: 'Ungroup', action: () => ungroup(g.id) },
      { label: `Close all ${members.length} tabs in group`, danger: true, action: () => closeGroup(g) },
    ]);
  });
  return chip;
}

// ---- the tab bar -----------------------------------------------------------

// Tabs run over a second row when one is not enough; with more than that the strip scrolls a row
// at a time. With the second row switched off it is one line that scrolls sideways.
let twoRows = store('rep.tabRows', true);
let hoverPreview = store('rep.tabPreview', true);
let renaming = false; // a name is being typed in the bar: it is drawn again when that is done
let inView = null; // the active tab the strip was last scrolled to

/** One row of tabs, gap included. */
const rowStep = () => {
  const t = strip.querySelector('.tab, .tab-group-chip');
  return t ? t.offsetHeight + 3 : 33;
};

/** Marks the strip when it uses two rows and says on the list button how many tabs are out of view. */
function measureTabs() {
  if (!strip.clientWidth) return; // the page is not on screen
  strip.classList.toggle('two', twoRows && strip.scrollHeight > rowStep() * 1.5);
  const box = strip.getBoundingClientRect();
  let out = 0;
  for (const el of strip.querySelectorAll('.tab')) {
    const r = el.getBoundingClientRect();
    const mid = twoRows ? (r.top + r.bottom) / 2 : (r.left + r.right) / 2;
    if (twoRows ? mid < box.top || mid > box.bottom : mid < box.left || mid > box.right) out++;
  }
  strip.classList.toggle('more-left', !twoRows && strip.scrollLeft > 2);
  strip.classList.toggle('more-right', !twoRows && strip.scrollLeft + strip.clientWidth < strip.scrollWidth - 2);
  listBtn.classList.toggle('more', out > 0);
  listBtn.querySelector('.tab-list-n').textContent = out ? `${out} more` : String(tabs.length);
  listBtn.title = `All tabs (Ctrl+Shift+A): ${tabs.length} open${out ? `, ${out} out of view` : ''}`;
}

function showActiveTab() {
  const el = strip.querySelector('.tab.active');
  if (!el || !strip.clientWidth) return;
  const box = strip.getBoundingClientRect();
  const r = el.getBoundingClientRect();
  if (twoRows) {
    const step = rowStep();
    const row = Math.round((r.top - box.top + strip.scrollTop) / step);
    const first = Math.round(strip.scrollTop / step);
    if (row < first) strip.scrollTop = row * step;
    else if (row > first + 1) strip.scrollTop = (row - 1) * step;
  } else if (r.left < box.left + 24) strip.scrollLeft += r.left - box.left - 24;
  else if (r.right > box.right - 24) strip.scrollLeft += r.right - box.right + 24;
  inView = activeId;
}

function setTwoRows(v) {
  twoRows = v;
  save('rep.tabRows', v);
  strip.classList.toggle('one-line', !v);
  strip.scrollTop = 0;
  strip.scrollLeft = 0;
  showActiveTab();
  measureTabs();
}

/** What the tab list and the hover preview show of a tab. */
function tabInfo(t) {
  const line = (t.id === activeId ? reqPane.editor.displayValue : t.text || '').slice(0, 4096).split('\n', 1)[0].trim();
  const [method = '', target = '/'] = line.split(/\s+/);
  const { host = '', port, tls } = t.target || {};
  const at = host + (+port === (tls ? 443 : 80) ? '' : ':' + port);
  const abs = /^https?:\/\/[^/?#]*/i.exec(target); // a proxy-style request line has the address in it
  const path = abs ? target.slice(abs[0].length) || '/' : target;
  const g = groupOf(t);
  const e = t.hist[t.hidx];
  return { id: t.id, name: t.name, method: method.toUpperCase(), path, host: at, origin: `${tls ? 'https' : 'http'}://${at}`,
    status: t.status, error: t.error, busy: t.busy, size: e ? e.size : null, ms: t.ms, time: e ? e.time : null, sends: t.hist.length,
    active: t.id === activeId, group: g ? { id: g.id, name: g.name, color: g.color } : null };
}

/** The request and response of a tab for its preview; a saved response is rebuilt the first time. */
function tabContent(id) {
  const t = tabs.find((x) => x.id === id);
  if (!t) return {};
  const e = t.hist[t.hidx];
  const view = t.response || (e && e.response);
  const loading = !view && e && !e.error && e.b64 && e.b64.length < 4_000_000;
  if (loading) hydrate(t, e).then(() => preview.refresh());
  return { request: t.id === activeId ? reqPane.editor.displayValue : t.text, response: view ? view.pretty : '', loading: !!loading };
}

function showTabList() {
  preview.hide();
  toggleTabList(listBtn, {
    items: () => tabs.map(tabInfo),
    open: (id) => { if (id !== activeId) activateTab(id); else showActiveTab(); reqPane.editor.focus?.(); },
    close: closeTab,
    groupByEndpoint,
    changeMany: (only) => changeMany({ only }),
    options: [
      { label: 'Second row', title: 'Use a second row when the tabs do not fit on one', get: () => twoRows, set: setTwoRows },
      { label: 'Preview on hover', title: 'Show what a tab holds when the mouse rests on it', get: () => hoverPreview, set: (v) => { hoverPreview = v; save('rep.tabPreview', v); } },
    ],
  });
}

/** Ctrl+Tab: the tab used before this one, and further back while Ctrl is held. */
function switchRecent(dir) {
  if (document.querySelector('.modal-overlay:not(.closing), .pal-overlay:not(.closing)')) return;
  preview.hide();
  closeTabList();
  closeMenu();
  stepTabSwitcher({
    items: () => tabs.slice().sort((a, b) => (b.id === activeId) - (a.id === activeId) || (b.used || 0) - (a.used || 0)).map(tabInfo),
    open: (id) => { if (id !== activeId && tabs.some((t) => t.id === id)) activateTab(id); },
  }, dir);
}

/** While a tab is dragged, holding it at an edge of the strip brings the tabs behind it into view. */
let edgeAt = 0;
function dragEdge(e) {
  if (dragId == null || Date.now() - edgeAt < 260) return;
  const b = strip.getBoundingClientRect();
  const d = twoRows ? (e.clientY < b.top + 8 ? -1 : e.clientY > b.bottom - 8 ? 1 : 0) : e.clientX < b.left + 30 ? -1 : e.clientX > b.right - 30 ? 1 : 0;
  if (!d) return;
  edgeAt = Date.now();
  if (twoRows) strip.scrollTop += d * rowStep();
  else strip.scrollLeft += d * 140;
}

function createTabBar() {
  strip = h('div', { class: 'tab-strip' + (twoRows ? '' : ' one-line') });
  const plus = h('button', { class: 'btn ghost sm icon tab-plus', title: 'New tab (Ctrl+T)', html: icon('plus'), onclick: () => newTab() });
  listBtn = h('button', { class: 'btn ghost sm tab-list-btn', 'aria-haspopup': 'dialog', 'aria-expanded': 'false', onclick: showTabList }, iconEl('list'), h('span', { class: 'tab-list-n' }), iconEl('chevronDown'));
  tabbar = h('div', { class: 'tabbar' }, strip, plus, h('div', { class: 'spacer' }), listBtn);
  // dropping on empty tab-bar space ungroups the dragged tab and moves it to the end
  tabbar.addEventListener('dragover', (e) => { if (dragId != null) { e.preventDefault(); dragEdge(e); } });
  tabbar.addEventListener('drop', (e) => { e.preventDefault(); dropOnBar(); });
  strip.addEventListener('wheel', (e) => {
    if (e.ctrlKey || !(twoRows ? strip.scrollHeight > strip.clientHeight + 2 : strip.scrollWidth > strip.clientWidth + 2)) return;
    e.preventDefault();
    const d = e.deltaY || e.deltaX;
    if (twoRows) strip.scrollTop = (Math.round(strip.scrollTop / rowStep()) + Math.sign(d)) * rowStep();
    else strip.scrollLeft += d;
  }, { passive: false });
  let frame = 0;
  strip.addEventListener('scroll', () => { if (!frame) frame = requestAnimationFrame(() => { frame = 0; measureTabs(); }); });
  let width = 0;
  new ResizeObserver(() => {
    const w = tabbar.clientWidth;
    if (!w || w === width) return;
    width = w;
    showActiveTab();
    measureTabs();
  }).observe(tabbar);
  preview = createTabPreview({ strip, enabled: () => hoverPreview, info: (id) => { const t = tabs.find((x) => x.id === id); return t && tabInfo(t); }, content: tabContent });
  return tabbar;
}

function renderTabs() {
  if (renaming) return;
  const at = { left: strip.scrollLeft, top: strip.scrollTop };
  const bar = document.createDocumentFragment();
  let i = 0;
  while (i < tabs.length) {
    const g = groupOf(tabs[i]);
    if (g) {
      const members = [];
      while (i < tabs.length && tabs[i].groupId === g.id) members.push(tabs[i++]);
      const wrap = h('div', { class: 'tab-group', 'data-gid': g.id });
      wrap.style.setProperty('--group-color', g.color);
      wrap.classList.toggle('collapsed', !!g.collapsed);
      wrap.append(groupChip(g, members));
      // a collapsed group still shows the tab you're on
      for (const m of members) if (!g.collapsed || m.id === activeId) wrap.append(tabEl(m));
      wrap.addEventListener('dragover', (e) => { if (dragId != null) { wrap.classList.add('drop-into'); } });
      wrap.addEventListener('dragleave', () => wrap.classList.remove('drop-into'));
      wrap.addEventListener('drop', (e) => { e.preventDefault(); e.stopPropagation(); wrap.classList.remove('drop-into'); dropOnGroup(g.id); });
      bar.append(wrap);
    } else {
      bar.append(tabEl(tabs[i++]));
    }
  }
  strip.replaceChildren(bar);
  strip.scrollLeft = at.left;
  strip.scrollTop = at.top;
  if (inView !== activeId) showActiveTab();
  measureTabs();
  refreshTabList();
  preview.refresh();
}

function dropOnTab(target) {
  const d = tabs.find((t) => t.id === dragId);
  if (!d || d === target) return;
  d.groupId = target.groupId || null;
  tabs = tabs.filter((t) => t !== d);
  tabs.splice(tabs.indexOf(target), 0, d);
  reorderGroupsAdjacent();
  renderTabs();
  persist();
}

function dropOnGroup(gid) {
  const d = tabs.find((t) => t.id === dragId);
  if (!d) return;
  d.groupId = gid;
  reorderGroupsAdjacent();
  renderTabs();
  persist();
}

function dropOnBar() {
  const d = tabs.find((t) => t.id === dragId);
  if (!d || !d.groupId) return;
  d.groupId = null;
  tabs = tabs.filter((t) => t !== d);
  tabs.push(d);
  reorderGroupsAdjacent();
  renderTabs();
  persist();
}

/** Rewrites the version in the request line (HTTP/1.1 ⇄ HTTP/2); undoable. */
function setProtocol(v) {
  const text = reqPane.editor.value;
  const nl = text.indexOf('\n');
  const first = nl === -1 ? text : text.slice(0, nl);
  const m = /^(\S+[ \t]+\S+)(?:[ \t]+\S+)?/.exec(first);
  if (!m) return toast('The request line is not valid (expected: METHOD /path HTTP/1.1)', 'warn');
  const next = `${m[1]} ${v}`;
  if (next !== first) reqPane.editor.replaceRange(0, first.length, next);
  syncProtocol();
}

function syncProtocol() {
  // only the request line matters: read it from the text as shown (no copy of a big body)
  const shown = reqPane.editor.displayValue;
  const nl = shown.indexOf('\n');
  const first = nl === -1 ? shown : shown.slice(0, nl);
  const v = /\sHTTP\/2(\.0)?\s*$/i.test(first) ? 'HTTP/2' : 'HTTP/1.1';
  protoSeg.querySelectorAll('button').forEach((b) => b.classList.toggle('on', b.dataset.v === v));
}

/** Inline rename of a tab (Enter / click away saves, Escape cancels). */
function renameTab(t, nameEl) {
  const input = h('input', { value: t.name, class: 'tab-rename', spellcheck: 'false', maxlength: '80' });
  preview.hide();
  nameEl.replaceWith(input);
  renaming = true;
  input.focus();
  input.select();
  let cancelled = false;
  const done = () => {
    renaming = false;
    if (!cancelled) t.name = input.value.trim() || t.name;
    persist();
    renderTabs();
  };
  input.addEventListener('blur', done);
  input.addEventListener('keydown', (e) => {
    e.stopPropagation();
    if (e.key === 'Escape') cancelled = true;
    if (e.key === 'Enter' || e.key === 'Escape') input.blur();
  });
  input.addEventListener('click', (e) => e.stopPropagation());
  input.addEventListener('dblclick', (e) => e.stopPropagation());
}

function renderTarget() {
  const t = cur();
  schemeSel.value = t.target.tls ? 'https' : 'http';
  hostIn.value = t.target.host;
  portIn.value = t.target.port;
}

function readTarget() {
  const t = cur();
  let host = hostIn.value.trim();
  const parsed = parseUrlTarget(host);
  if (parsed) {
    t.target = parsed;
    renderTarget();
  } else {
    t.target.host = host;
    t.target.tls = schemeSel.value === 'https';
    t.target.port = parseInt(portIn.value, 10) || (t.target.tls ? 443 : 80);
  }
  persist();
}

const NOT_SENT = es.idle('Not sent yet', 'Press Send to see the response here.', 'send');

function renderResponse() {
  const t = cur();
  sendBtn.classList.toggle('busy', t.busy);
  sendBtn.lastChild.textContent = t.busy ? 'Sending…' : 'Send';
  backBtn.disabled = t.hidx <= 0;
  fwdBtn.disabled = t.hidx < 0 || t.hidx >= t.hist.length - 1;
  renderFollow(t);
  renderTimeline();
  const e = t.hist[t.hidx];
  if (t.error) respPane.setEmpty(t.error, true);
  else if (t.response) respPane.setMessage(t.response, { title: 'Response', meta: t.meta, url: t.url, reflectFrom: t.text });
  else if (t.busy) respPane.setEmpty('Waiting for response…');
  else if (e && e.response) { t.response = e.response; renderResponse(); }
  else if (e && e.b64) { respPane.setEmpty('Loading the saved response…'); hydrate(t, e); }
  else if (e && !e.error) respPane.setEmpty(`The response to send #${t.hidx + 1} (${e.status}, ${fmtBytes(e.size || 0)}) wasn't kept — only the latest responses are saved with the project. Send again to see it.`);
  else respPane.setEmpty(NOT_SENT);
}

// ---- redirects -------------------------------------------------------------

/** The request that produced the response on screen (not later edits in the editor). */
function sentExchange(t) {
  const e = t.hist[t.hidx];
  return e && e.response === t.response ? { target: e.target, text: e.text } : { target: t.target, text: t.text };
}

/** The exchange on screen, for a finding: what was sent, not what was typed since. */
function findingSource(marker = '') {
  readTarget();
  const t = cur();
  const s = sentExchange(t);
  const r = t.response;
  const title = t.about ? { title: t.about } : {};
  if (!r) return { list: [exchange(t.target, reqPane.editor.value)], preset: title };
  const changed = toEditorText(s.text || '').trim() !== toEditorText(reqPane.editor.value).trim();
  return { list: [exchange(s.target, s.text || reqPane.editor.value, r, marker)],
    preset: { ...title, ...(changed && s.text ? { note: 'The request in the tab was changed after this response came. The one that was sent is saved.' } : {}) } };
}
async function saveAsFinding() {
  const s = findingSource(respPane.editor.selection().text.trim());
  await saveFinding(s.list || s, s.preset);
}

function renderFollow(t) {
  const loc = !t.busy && !t.error && t.response ? locationOf(t.response.raw) : null;
  followBtn.hidden = !loc;
  if (!loc) return;
  const s = sentExchange(t);
  const f = followRedirect(s.target, s.text, t.response.raw);
  followBtn.title = f.error ? f.error : `${f.method} ${f.url}${f.crossHost ? '\n(another host: the old Cookie and Authorization headers are not sent)' : ''}\nThe redirect's cookies are added. ‹ returns to this response.`;
}

/** Puts the request a browser would send next into the tab and sends it. */
async function follow(hops = 1) {
  const t = cur();
  if (!t || t.busy || !t.response) return;
  const s = sentExchange(t);
  const f = followRedirect(s.target, s.text, t.response.raw);
  if (f.error) return toast(f.error, 'warn');
  t.target = { ...f.target };
  renderTarget();
  reqPane.editor.value = f.text;
  t.text = f.text;
  return send(hops);
}

/** Sends one tab's request and records it in the tab's history (any tab, not just the one shown). */
async function sendTab(t) {
  if (!t || t.busy) return;
  if (t.id === activeId) {
    readTarget();
    t.text = reqPane.editor.value;
  }
  t.busy = true;
  t.error = null;
  if (t.id === activeId) renderResponse();
  renderTabs();
  const time = Date.now();
  const text = t.text;
  const target = { ...t.target };
  const url = requestUrl(target, text);
  try {
    const r = await invoke('repeater_send', { req: { target, text: applyVars(text), update_cl: updateCl } });
    t.response = r.response;
    t.status = r.status;
    t.ms = r.ms;
    t.meta = `${r.status} · ${fmtBytes(r.size)} · ${r.ms} ms`;
    t.url = url;
    record(t, { text, target, response: r.response, b64: r.response.b64, status: r.status, size: r.size, ms: r.ms, meta: t.meta, url, time });
  } catch (e) {
    t.response = null;
    t.status = null;
    t.error = String(e);
    record(t, { text, target, error: t.error, url, time });
  } finally {
    t.busy = false;
    if (t.id === activeId) renderResponse();
    renderTabs();
    persist();
    saveHist(t);
  }
}

async function send(hops = 0) {
  if (typeof hops !== 'number') hops = 0; // called as an event handler
  const t = cur();
  if (!t || t.busy) return;
  readTarget();
  if (!t.target.host) return toast('Set a target host first', 'warn');
  await sendTab(t);
  // follow redirects automatically when that is switched on (each hop is a step in the tab's history)
  if (followMode !== 'never' && t.response && !t.error && t.id === activeId && locationOf(t.response.raw)) {
    const s = sentExchange(t);
    const f = followRedirect(s.target, s.text, t.response.raw);
    if (!f.error && (followMode === 'always' || !f.crossHost)) {
      if (hops >= MAX_HOPS) toast(`Stopped after ${MAX_HOPS} redirects`, 'warn');
      else return follow(hops + 1);
    }
  }
  // "Run after every send" custom actions (only for the tab still on screen)
  if (t.response && !t.error && t.id === activeId && actions) actions.afterSend(actionCtx());
}

// ---- custom actions ---------------------------------------------------------

/** What a custom action sees for the current tab. */
function actionCtx() {
  readTarget();
  const t = cur();
  const text = reqPane.editor.value;
  return {
    request: text,
    response: t.response ? t.response.pretty : null,
    status: t.response ? t.status ?? null : null,
    ms: t.ms ?? null,
    target: { ...t.target },
    url: requestUrl(t.target, text),
    name: t.name,
  };
}

/** setRequest() from an action: replaces the editor text (undoable). */
function applyActionRequest(text) {
  const cur0 = reqPane.editor.value;
  if (text === cur0) return;
  reqPane.editor.replaceRange(0, cur0.length, text);
  const t = cur();
  if (t) t.text = reqPane.editor.value;
  syncProtocol();
  persist();
}

/** tabs.* for custom actions. `which`: 'next' | 'prev' | 'current' | 1-based number | tab name. */
function actionTabs(op, a) {
  const textOf = (t) => (t.id === activeId ? reqPane.editor.value : t.text);
  const info = (t) => ({ index: tabs.indexOf(t) + 1, name: t.name, target: { ...t.target }, text: textOf(t), active: t.id === activeId, group: groupOf(t) ? groupOf(t).name : null });
  const find = (which) => {
    const i = tabs.findIndex((t) => t.id === activeId);
    let t = null;
    if (which == null || which === 'current' || which === 'this') t = tabs[i];
    else if (which === 'next') t = tabs[i + 1];
    else if (which === 'prev' || which === 'previous') t = tabs[i - 1];
    else if (typeof which === 'number' || /^\d+$/.test(String(which))) t = tabs[+which - 1];
    else t = tabs.find((x) => x.name.toLowerCase() === String(which).toLowerCase());
    if (!t) throw new Error(`There is no ${typeof which === 'string' && /^(next|prev|previous)$/.test(which) ? which + ' tab' : 'tab “' + which + '”'}`);
    return t;
  };
  if (op === 'list') return tabs.map(info);
  if (op === 'get') return info(find(a.which));
  if (op === 'set') {
    const t = find(a.which);
    if (t.id === activeId) applyActionRequest(a.text);
    else t.text = a.text;
    persist();
    return true;
  }
  if (op === 'open') {
    const t = newTab({ name: a.name || undefined, target: a.target || cur().target, text: a.text }, false);
    return tabs.indexOf(t) + 1;
  }
  throw new Error('unknown tabs operation: ' + op);
}

// ---- group send (race-condition testing) ----------------------------------

function openSendMenu(anchor) {
  const r = anchor.getBoundingClientRect();
  const t = cur();
  const g = groupOf(t);
  const n = g ? tabsInGroup(g.id).length : 0;
  const gl = (mode, how) => ({ label: `Send group in ${how}`, disabled: !g, action: () => sendGroup(mode, `group “${g.name}” · ${how}`, g) });
  const fm = (v, label) => ({ label, checked: followMode === v, action: () => { followMode = v; save('rep.followRedirects', v); toast(`Redirects: ${label.toLowerCase()}`, 'ok', 1600); } });
  contextMenu(r.left, r.bottom + 4, [
    { label: 'Send (current tab)', hint: 'Ctrl+Enter', action: () => send() },
    { label: 'Follow redirect', hint: 'Ctrl+Shift+F', disabled: !(t && t.response && locationOf(t.response.raw)), action: () => follow() },
    { sep: true },
    { header: 'Follow redirects' },
    fm('never', 'Don’t follow (use the button)'),
    fm('same-host', 'On the same host'),
    fm('always', 'Always'),
    { sep: true },
    gl('seq-single', 'sequence (single connection)'),
    gl('seq-separate', 'sequence (separate connections)'),
    gl('parallel', 'parallel (single-packet attack)'),
    { sep: true },
    g
      ? { label: `Group “${g.name}” — ${n} request${n === 1 ? '' : 's'}`, disabled: true }
      : { label: 'New group from this tab…', action: async () => { const ng = newGroup(); addToGroup(t, ng.id); await renameGroup(ng); } },
  ]);
}

async function sendGroup(mode, label, group) {
  const t = cur();
  if (t) t.text = reqPane.editor.value;
  readTarget();
  const g = group || groupOf(t);
  if (!g) return toast('Add this tab to a group first (▾ → New group)', 'warn');
  const members = tabsInGroup(g.id);
  const items = members.map((x) => ({ target: x.target, text: applyVars(x.text), name: x.name }));
  if (!items.length) return;
  if (!items.every((i) => i.target && i.target.host)) return toast('Every request in the group needs a target host', 'warn');
  members.forEach((x) => (x.busy = true));
  renderTabs();
  toast(`Sending ${items.length} request${items.length === 1 ? '' : 's'} (${label})…`, 'info', 2500);
  try {
    const results = await invoke('race_send', { items, mode });
    showRaceResults(results, label);
  } catch (e) {
    toast(String(e), 'error');
  } finally {
    members.forEach((x) => (x.busy = false));
    renderTabs();
  }
}

function showRaceResults(results, label) {
  const rp = createMessagePane({ title: 'Request', empty: 'Select a result', storeKey: 'race-req' });
  const sp = createMessagePane({ title: 'Response', empty: 'No response', storeKey: 'race-resp', renderable: true });
  // decoded text of each result, cached for instant client-side search
  const reqText = (r) => toEditorText((r.request && r.request.pretty) || '');
  const respText = (r) => toEditorText((r.response && r.response.pretty) || r.error || '');

  let term = '';
  let scope = 'both'; // response | request | both
  let useRegex = false;
  let selected = null;
  let visible = results.slice();

  const matcher = () => {
    if (!term) return null;
    if (useRegex) { try { return new RegExp(term, 'gi'); } catch { return 'ERR'; } }
    const needle = term.toLowerCase();
    return { test: (s) => s.toLowerCase().includes(needle) };
  };
  const hay = (r) => (scope === 'request' ? reqText(r) : scope === 'response' ? respText(r) : reqText(r) + '\n' + respText(r));
  const countIn = (r, m) => {
    if (!m || m === 'ERR') return 0;
    const text = hay(r);
    if (m instanceof RegExp) { m.lastIndex = 0; return (text.match(m) || []).length; }
    return text.toLowerCase().split(term.toLowerCase()).length - 1;
  };

  const rowsEl = h('div', { class: 'race-rows' });
  const countEl = h('span', { class: 'race-count' });

  const applyHighlight = (pane) => { if (term && !useRegex) pane.setSearch(term, { scroll: false }); else if (term && useRegex) pane.setSearch(term, { regex: true, scroll: false }); else pane.setSearch(''); };
  const select = (r) => {
    selected = r;
    rowsEl.querySelectorAll('.race-row').forEach((x) => x.classList.toggle('sel', +x.dataset.idx === r.idx));
    rp.setMessage(r.request, { title: `Request · ${r.name || '#' + (r.idx + 1)}`, animate: false });
    if (r.response) sp.setMessage(r.response, { title: 'Response', animate: false, reflectFrom: r.request.raw });
    else sp.setEmpty(r.error || 'No response', true);
    // echo the top search into both viewers so the match is highlighted where you're reading
    applyHighlight(rp);
    applyHighlight(sp);
  };

  const render = () => {
    const m = matcher();
    visible = term ? results.filter((r) => m !== 'ERR' && (m instanceof RegExp ? (m.lastIndex = 0, m.test(hay(r))) : m.test(hay(r)))) : results.slice();
    rowsEl.textContent = '';
    for (const r of visible) {
      const n = term ? countIn(r, m) : 0;
      const row = h('div', { class: 'race-row' + (selected && selected.idx === r.idx ? ' sel' : ''), 'data-idx': r.idx },
        h('span', { class: 'race-idx' }, '#' + (r.idx + 1)),
        h('span', { class: 'race-name mono' }, r.name || '#' + (r.idx + 1)),
        r.status ? h('span', { class: 'race-badge ' + statusClass(r.status) }, String(r.status)) : h('span', { class: 'race-badge err' }, 'ERR'),
        h('span', { class: 'race-len' }, r.length != null ? fmtBytes(r.length) : ''),
        h('span', { class: 'race-ms' }, r.ms != null ? r.ms + ' ms' : ''),
        term ? h('span', { class: 'race-hits' + (n ? '' : ' zero') }, n ? `${n}×` : '') : h('span', { class: 'race-err' }, r.error || ''));
      row.addEventListener('click', () => select(r));
      rowsEl.append(row);
    }
    countEl.textContent = term ? `${visible.length} of ${results.length} match` : `${results.length} request${results.length === 1 ? '' : 's'}`;
    // keep a selection in view
    if (!selected || !visible.some((r) => r.idx === selected.idx)) { if (visible.length) select(visible[0]); }
  };

  const searchIn = h('input', { class: 'input sm', placeholder: 'Search every request & response…', spellcheck: 'false', style: { width: '280px' } });
  searchIn.addEventListener('input', debounce(() => { term = searchIn.value; searchIn.classList.toggle('err', matcher() === 'ERR'); render(); if (selected) { applyHighlight(rp); applyHighlight(sp); } }, 120));
  searchIn.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      const i = visible.findIndex((r) => selected && r.idx === selected.idx);
      const ni = Math.min(visible.length - 1, Math.max(0, i + (e.key === 'ArrowDown' ? 1 : -1)));
      if (visible[ni]) { select(visible[ni]); rowsEl.querySelector('.race-row.sel')?.scrollIntoView({ block: 'nearest' }); }
    }
  });
  const scopeSel = h('select', { class: 'select sm', title: 'Where to search' },
    h('option', { value: 'both' }, 'Request + response'), h('option', { value: 'response' }, 'Response'), h('option', { value: 'request' }, 'Request'));
  scopeSel.addEventListener('change', () => { scope = scopeSel.value; render(); });
  const reBtn = h('button', { class: 'chip-toggle sm', title: 'Regular expression' }, '.*');
  reBtn.addEventListener('click', () => { useRegex = !useRegex; reBtn.classList.toggle('on', useRegex); render(); if (selected) { applyHighlight(rp); applyHighlight(sp); } });

  const counts = {};
  results.forEach((r) => { if (r.status) counts[r.status] = (counts[r.status] || 0) + 1; });
  const toolbar = h('div', { class: 'race-toolbar' },
    searchIn, scopeSel, reBtn, countEl,
    h('div', { class: 'spacer' }),
    h('span', { class: 'race-label' }, label),
    ...Object.entries(counts).sort().map(([s, n]) => h('span', { class: 'race-chip ' + statusClass(+s) }, `${n}×${s}`)));

  const head = h('div', { class: 'race-thead' },
    h('span', { class: 'race-idx' }, '#'), h('span', { class: 'race-name' }, 'Request'),
    h('span', { class: 'race-badge' }, 'Status'), h('span', { class: 'race-len' }, 'Length'),
    h('span', { class: 'race-ms' }, 'Time'), h('span', { class: 'race-hits' }, 'Grep/err'));

  const body = h('div', { class: 'race-results' }, toolbar, h('div', { class: 'race-table' }, head, rowsEl), split([rp.el, sp.el], { dir: 'h', key: 'race-msg' }));
  modal({ title: 'Group send results', body, width: 1180, actions: [{ label: 'Close', action: (close) => close() }] });
  render();
  setTimeout(() => searchIn.focus(), 50);
}

function navigate(dir) {
  const t = cur();
  if (t) jump(t.hidx + dir);
}

/** Shows send #i of the active tab: its request in the editor, its response on the right. */
function jump(i) {
  const t = cur();
  if (!t || t.busy || i < 0 || i >= t.hist.length || i === t.hidx) return;
  t.hidx = i;
  const e = t.hist[i];
  if (e.text != null) t.text = e.text;
  else toast(`The request of send #${i + 1} was too large to keep — the editor keeps the current one`, 'info', 3500);
  t.target = { ...e.target };
  t.response = e.response || null;
  t.status = e.status ?? null;
  t.ms = e.ms ?? null;
  t.meta = e.meta || '';
  t.url = e.url;
  t.error = e.error || null;
  reqPane.editor.value = t.text;
  renderTarget();
  renderResponse();
  renderTabs();
  persist();
}

export function init(root) {
  createTabBar();
  sendBtn = h('button', { class: 'btn primary send-main', title: 'Send (Ctrl+Enter)', onclick: () => send() }, iconEl('send'), h('span', {}, 'Send'));
  const sendMenuBtn = h('button', { class: 'btn primary send-caret', title: 'Group send options', onclick: (e) => openSendMenu(e.currentTarget) }, iconEl('chevronDown'));
  const sendSplit = h('div', { class: 'split-btn' }, sendBtn, sendMenuBtn);
  backBtn = h('button', { class: 'btn icon', title: 'Previous send in this tab (Alt+←)', html: icon('left'), onclick: () => navigate(-1) });
  fwdBtn = h('button', { class: 'btn icon', title: 'Next send in this tab (Alt+→)', html: icon('right'), onclick: () => navigate(1) });
  followBtn = h('button', { class: 'btn follow-btn', hidden: true, onclick: () => follow() }, iconEl('forward'), h('span', {}, 'Follow redirect'));
  schemeSel = h('select', { class: 'select' }, h('option', { value: 'https' }, 'https'), h('option', { value: 'http' }, 'http'));
  hostIn = h('input', { class: 'input host', placeholder: 'host or paste a URL', spellcheck: 'false' });
  portIn = h('input', { class: 'input port', type: 'number', min: '1', max: '65535' });
  schemeSel.addEventListener('change', () => {
    const t = cur();
    const wasDefault = +portIn.value === (t.target.tls ? 443 : 80);
    t.target.tls = schemeSel.value === 'https';
    if (wasDefault) portIn.value = t.target.tls ? 443 : 80;
    readTarget();
  });
  hostIn.addEventListener('change', readTarget);
  portIn.addEventListener('change', readTarget);
  const clSwitch = toggleSwitch('Update Content-Length', updateCl, (v) => { updateCl = v; save('rep.updateCl', v); });
  // HTTP/1.1 ⇄ HTTP/2: the version in the request line decides how the request is sent
  protoSeg = h('div', { class: 'seg proto-seg', title: 'Send as HTTP/1.1 or HTTP/2 (changes the version in the request line)' },
    ['HTTP/1.1', 'HTTP/2'].map((v) => h('button', { 'data-v': v, onclick: () => setProtocol(v) }, v)));

  const toolbar = h(
    'div',
    { class: 'toolbar' },
    sendSplit,
    h('div', { class: 'row', style: { gap: '4px' } }, backBtn, fwdBtn, followBtn),
    h('div', { class: 'sep' }),
    h('span', { class: 'label' }, 'Target'),
    h('div', { class: 'target' }, schemeSel, hostIn, portIn),
    protoSeg,
    h('div', { class: 'spacer' }),
    h('button', { class: 'btn ghost sm', title: 'Keep this request and its response as the proof of a finding (Ctrl+Shift+S)', onclick: saveAsFinding }, iconEl('proof'), 'Save as finding'),
    clSwitch,
  );

  reqPane = createEditorPane({
    title: 'Request',
    storeKey: 'rep-req',
    onInput: debounce((v) => { const t = cur(); if (t) { t.text = v; persist(); } }, 300),
    menu: (e) => requestEditorMenu(e, menuOpts()),
  });
  enableUrlEncodeTyping(reqPane.editor);
  respPane = createMessagePane({
    title: 'Response',
    empty: NOT_SENT,
    storeKey: 'rep-resp',
    renderable: true,
    menu: (e) => viewerMenu(e, { pane: respPane, kind: 'response', target: () => cur().target, finding: findingSource }),
  });
  reqPane.footRight.append(
    h('button', { class: 'btn ghost sm', onclick: () => sendRequestToIntruder(cur().target, reqPane.editor.value) }, 'To Intruder'),
    h('button', { class: 'btn ghost sm', onclick: () => sendTextToComparer(reqPane.editor.value, 'repeater request') }, 'To Comparer'),
  );
  respPane.extra.append(h('button', { class: 'btn ghost sm', onclick: () => { const t = cur(); t.response ? sendTextToComparer(t.response.raw, 'repeater response') : toast('No response yet', 'warn'); } }, 'To Comparer'));

  // Inspector: request parts editable in place, response parts read-only
  let inspBtn;
  const insp = createInspector({
    storeKey: 'repeater',
    onToggle: () => inspBtn && inspBtn.sync(),
    parts: [
      { key: 'req', label: 'Request', getText: () => reqPane.editor.value, editor: reqPane.editor, editable: true },
      { key: 'resp', label: 'Response', getText: () => { const c = respPane.current(); return c ? toEditorText(c.pretty) : ''; }, editor: respPane.editor, editable: false },
    ],
  });
  inspBtn = inspectorToggle(insp);
  actions = createActionsPanel({ tool: 'repeater', getCtx: async () => actionCtx(), applyRequest: applyActionRequest, tabs: actionTabs, onToggle: () => actBtn.sync() });
  const actBtn = actionsToggle(actions);
  toolbar.append(actBtn, inspBtn);
  reqPane.editor.textarea.addEventListener('input', debounce(syncProtocol, 150));
  reqPane.editor.textarea.addEventListener('input', deferPersist);
  reqPane.editor.onValueSet(syncProtocol);

  tl = h('div', { class: 'rep-tl' },
    h('span', { class: 'rep-tl-label' }, 'Sends'),
    h('div', { class: 'rep-tl-bars' }),
    h('span', { class: 'rep-tl-info' }),
    h('button', { class: 'btn ghost sm rep-tl-clear', title: "Clear this tab's send history", onclick: () => cur() && clearHist(cur()) }, 'Clear'));
  root.append(tabbar, toolbar, tl, sidePanels(h('div', { class: 'insp-wrap' }, h('div', { class: 'insp-main' }, split([reqPane.el, respPane.el], { dir: 'h', key: 'repeater-h' })), actions.el, insp.el), actions, insp));

  // A temporary project is ephemeral: it never resurrects tabs from a previous run.
  const saved = pget('repeater', { tabs: [], groups: [], active: 0 });
  groups = (saved.groups || []).map((g) => ({ id: g.id, name: g.name, color: g.color, collapsed: !!g.collapsed }));
  groupSeq = groups.reduce((m, g) => Math.max(m, (parseInt(String(g.id).replace(/^g/, ''), 10) || 0) + 1), 1);
  if (saved.tabs && saved.tabs.length) {
    for (const t of saved.tabs) {
      const hist = t.uid ? (pget('repeater.hist.' + t.uid, []) || []).filter((e) => e && e.target) : [];
      newTab({ ...t, hist, groupId: groups.some((g) => g.id === t.groupId) ? t.groupId : null }, false);
    }
    reorderGroupsAdjacent();
    const idx = Math.min(Math.max(0, saved.active || 0), tabs.length - 1);
    activateTab(tabs[idx].id);
  } else newTab();

  registerSource('repeater', () => (cur() ? recentTab(cur()) : null));
  registerKind('rep', {
    view: 'repeater',
    resolve: (it) => {
      const t = tabs.find((x) => x.uid === it.x.uid);
      if (t) return recentTab(t).s;
      return { gone: 'closed', reopen: !!it.x.text };
    },
    open: (it) => {
      const t = tabs.find((x) => x.uid === it.x.uid);
      if (t) return activateTab(t.id);
      // reopened under the same id, so it stays one entry in the list
      newTab({ name: it.x.name || it.s.label, target: it.x.target, text: it.x.text, uid: it.x.uid });
      toast(`Reopened “${it.x.name || it.s.label}” with its last request`, 'ok', 2500);
    },
  });
  // Ask the project links to a tab by its position ([R2] = the second tab)
  on('repeater:select', (index) => {
    const t = tabs[index];
    if (t) activateTab(t.id);
    else toast('That Repeater tab is no longer open', 'info');
  });
  // several tabs as one group; `join` adds them to a group of that name when there is one
  on('send:repeater:group', ({ name, tabs: list, join }) => {
    const g = (join && groups.find((x) => x.name === name)) || newGroup(name);
    g.collapsed = false;
    const first = list.map((t) => newTab({ ...t, groupId: g.id }, false))[0];
    if (first) activateTab(first.id);
  });
  on('send:repeater', ({ target, text, name, about, send: go }) => {
    newTab({ target, text, name, about });
    if (go) send(); // a confirmed Ctrl+K AI plan asked to send it once
  });
}

/** Leaving the page: nothing of the tab bar stays on screen. */
export function hide() {
  closeTabList();
  if (preview) preview.hide();
}

export function onKey(e) {
  if (e.altKey && !e.ctrlKey && !e.metaKey && !e.shiftKey && (e.key === 'ArrowLeft' || e.key === 'ArrowRight')) {
    e.preventDefault();
    navigate(e.key === 'ArrowLeft' ? -1 : 1);
    return;
  }
  const mod = e.ctrlKey || e.metaKey;
  if (!mod) return;
  const k = e.key.toLowerCase();
  if (k === 'tab' && e.ctrlKey) {
    e.preventDefault();
    switchRecent(e.shiftKey ? -1 : 1);
  } else if (k === 'a' && e.shiftKey) {
    e.preventDefault();
    showTabList();
  } else if (saveKey(e)) {
    e.preventDefault();
    saveAsFinding();
  } else if (k === 'f' && e.shiftKey) {
    e.preventDefault();
    follow();
  } else if (e.key === 'Enter' || (k === ' ' && !e.shiftKey)) {
    e.preventDefault();
    send();
  } else if (k === 't') {
    e.preventDefault();
    newTab();
  } else if (k === 'w') {
    e.preventDefault();
    closeTab(activeId);
  } else if (k === 'i' && !e.shiftKey) {
    e.preventDefault();
    sendRequestToIntruder(cur().target, reqPane.editor.value);
  } else if (k === 'r' && !e.shiftKey) {
    e.preventDefault();
    duplicate();
  }
}

function menuOpts() {
  return {
    editor: reqPane.editor,
    getTarget: () => { readTarget(); return cur().target; },
    setTarget: (target) => { cur().target = { ...target }; renderTarget(); persist(); },
    name: () => cur().name,
    response: () => cur().response,
    finding: findingSource,
    history: () => cur().hist,
    duplicate,
  };
}

/** Ctrl+K palette: the request in the active tab, and this page's own commands. */
export function paletteContext() {
  const t = cur();
  if (!t || !reqPane) return null;
  return {
    label: (reqPane.editor.value.split('\n')[0] || '').trim(),
    where: `Repeater · ${t.name}`,
    items: () => requestEditorItems(menuOpts(), { palette: true }),
    request: () => ({ target: menuOpts().getTarget(), text: reqPane.editor.value }),
  };
}

export function paletteActions() {
  if (!reqPane) return [];
  return [
    { label: 'Send request', hint: 'Ctrl+Enter', keywords: 'repeater go run', action: () => send() },
    { label: 'Save as finding…', hint: 'Ctrl+Shift+S', keywords: 'finding proof evidence vulnerability report repeater', action: saveAsFinding },
    { label: 'Follow redirect', hint: 'Ctrl+Shift+F', keywords: 'repeater location 302', action: () => follow() },
    { label: 'New Repeater tab', hint: 'Ctrl+T', action: () => newTab() },
    { label: 'Find a Repeater tab…', hint: 'Ctrl+Shift+A', keywords: 'repeater all tabs list search switch', action: () => tabListOpen() || showTabList() },
    { label: 'Close Repeater tab', hint: 'Ctrl+W', action: () => closeTab(activeId) },
    { label: 'Previous send in this tab', hint: 'Alt+←', keywords: 'repeater back history timeline', action: () => navigate(-1) },
    { label: 'Next send in this tab', hint: 'Alt+→', keywords: 'repeater forward history timeline', action: () => navigate(1) },
    { label: 'Group tabs by endpoint', keywords: 'repeater groups organise', action: groupByEndpoint },
    { label: 'Change many tabs… (cookie, header or host)', keywords: 'repeater bulk replace session expired token login authorization all tabs group', action: () => changeMany() },
    ...(groupOf(cur()) ? [
      ...(compareState(tabs.filter((x) => x.groupId === cur().groupId)).disabled ? [] : [{ label: `Compare the answers of group “${groupOf(cur()).name}”`, keywords: 'repeater comparer diff fields', action: () => openCompare(tabs.filter((x) => x.groupId === cur().groupId).map(tabItem)) }]),
      { label: `Send group “${groupOf(cur()).name}” in order`, keywords: 'repeater group sequence flow run', action: () => sendInOrder(groupOf(cur())) },
      { label: `Close all tabs in group “${groupOf(cur()).name}”`, keywords: 'repeater group close', action: () => closeGroup(groupOf(cur())) },
    ] : []),
  ];
}

/** Ask the project: the open tabs as name + request line + last status (no headers or bodies). */
export function askTabs() {
  if (cur() && reqPane) cur().text = reqPane.editor.value;
  return tabs.map((t) => {
    const [method = '', path = ''] = (t.text || '').split('\n')[0].split(' ');
    const origin = `${t.target.tls ? 'https' : 'http'}://${t.target.host}${t.target.port === (t.target.tls ? 443 : 80) ? '' : ':' + t.target.port}`;
    return { name: t.name, method, url: origin + path, status: t.response ? t.status ?? null : null };
  });
}

/** "Send to Repeater" from inside Repeater = duplicate the tab with the current request.
 *  A tab inside a group duplicates into the same group, so Ctrl+R builds the group up. */
function duplicate() {
  readTarget();
  const t = cur();
  newTab({ name: t.name + ' (copy)', target: t.target, text: reqPane.editor.value, groupId: t.groupId });
}
