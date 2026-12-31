// Floating intercept bar (floatbar.html): a small always-on-top window for testing with the browser
// full screen. Shows the held message (oldest first, like the Intercept page) with Forward / Drop /
// Edit / Forward all, intercept on/off, and how many OOB hits and issues arrived since you last
// looked. Edit grows the bar into an editor; "open" buttons bring the main window forward.
import { invoke, listen } from './api.js';
import { hydrateIcons, icon } from './icons.js';
import { h, save, statusClass, installChromeGuards } from './util.js';
import { initTheme } from './theme.js';
import { hostsInRules } from './privacyrules.js';
import { initPrivacy } from './privacy.js';

const T = window.__TAURI__;
const SEV_RANK = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };

let queue = [];
let on = false;
let rules = { only: false, list: [] };
let responses = false;
let editing = null; // iid being edited
let lastHead = null;
let oob = 0;
let issues = 0;
let worst = null;
let busy = false;

const root = document.getElementById('fb-root');
const btn = (cls, title, ic, label, onclick) => h('button', { class: 'fb-btn ' + cls, title, onclick }, h('span', { html: icon(ic) }), label ? h('span', { class: 'fb-bl' }, label) : null);

const logo = h('div', { class: 'fb-logo', 'data-tauri-drag-region': '', html: icon('logo') });
const toggle = h('button', { class: 'fb-toggle', title: 'Intercept on/off (I)', onclick: () => setIntercept(!on) }, h('span', { class: 'fb-dot' }), h('span', { class: 'fb-tl' }));
const kind = h('span', { class: 'fb-kind' });
const method = h('span', { class: 'fb-method' });
const where = h('span', { class: 'fb-where', 'data-tauri-drag-region': '' });
const status = h('span', { class: 'fb-status' });
const pos = h('span', { class: 'fb-pos', title: 'Held messages' });
const noteEl = h('span', { class: 'fb-note', hidden: true });
const msg = h('div', { class: 'fb-msg', 'data-tauri-drag-region': '' }, kind, method, where, status, noteEl);

/** A toast wouldn't fit a 46px window: messages take over the message area for a moment. */
let noteTimer = 0;
function toast(text, kind = 'info', ms = 2500) {
  noteEl.textContent = text;
  noteEl.className = 'fb-note ' + kind;
  noteEl.hidden = false;
  msg.classList.add('noting');
  clearTimeout(noteTimer);
  noteTimer = setTimeout(() => { noteEl.hidden = true; msg.classList.remove('noting'); }, ms);
}
const fwd = btn('primary', 'Forward (F or Ctrl+Enter)', 'forward', 'Forward', () => decide('forward'));
const drop = btn('', 'Drop (D or Ctrl+D)', 'x', 'Drop', () => decide('drop'));
const edit = btn('', 'Edit before forwarding (E)', 'edit', 'Edit', () => openEditor());
const all = btn('ghost', 'Forward everything held (A)', 'forward', 'All', () => forwardAll());
const oobBtn = h('button', { class: 'fb-count', title: 'New out-of-band hits — click to open them in Belchy', onclick: () => { oob = 0; renderCounts(); goto('settings#oob'); } }, h('span', { html: icon('radar') }), h('span', { class: 'fb-n' }));
const issBtn = h('button', { class: 'fb-count', title: 'New issues — click to open them in Belchy', onclick: () => { issues = 0; worst = null; renderCounts(); goto('checks#issues'); } }, h('span', { html: icon('alert') }), h('span', { class: 'fb-n' }));
const openBtn = h('button', { class: 'fb-icon', title: 'Open the Intercept page in Belchy (O)', html: icon('external'), onclick: () => goto('intercept') });
const closeBtn = h('button', { class: 'fb-icon', title: 'Close the bar', html: icon('x'), onclick: () => invoke('float_bar_set', { open: false }) });
const bar = h('div', { class: 'fb-bar', 'data-tauri-drag-region': '' },
  logo, toggle, h('div', { class: 'fb-sep' }), msg, pos, h('div', { class: 'fb-actions' }, fwd, drop, edit, all),
  h('div', { class: 'fb-sep' }), oobBtn, issBtn, h('div', { class: 'fb-sep' }), openBtn, closeBtn);

const ta = h('textarea', { class: 'fb-ta', spellcheck: 'false', wrap: 'off' });
const edNote = h('span', { class: 'fb-ednote' });
const editor = h('div', { class: 'fb-editor', hidden: true },
  ta,
  h('div', { class: 'fb-edfoot' },
    h('span', { class: 'fb-hint', html: '<kbd>Ctrl</kbd><kbd>Enter</kbd> forward · <kbd>Esc</kbd> back' }), edNote, h('div', { class: 'spacer' }),
    h('button', { class: 'btn ghost sm', onclick: () => closeEditor() }, 'Cancel'),
    h('button', { class: 'btn sm', onclick: () => decide('drop') }, 'Drop'),
    h('button', { class: 'btn primary sm', onclick: () => decide('forward') }, 'Forward edited')));
root.append(bar, editor);

const head = () => queue[0] || null;

function waiting() {
  const l = rules.list.filter((r) => r.enabled && r.action === 'stop');
  return l.length ? `Waiting for ${l.length === 1 ? l[0].filter : `one of ${l.length} rules`}` : 'No rule is on, so nothing stops';
}

function render() {
  const m = head();
  toggle.classList.toggle('on', on);
  toggle.querySelector('.fb-tl').textContent = on ? (rules.only ? 'Intercept · rules' : responses ? 'Intercept · both' : 'Intercept on') : 'Intercept off';
  bar.classList.toggle('held', !!m);
  if (m) {
    kind.textContent = m.kind === 'response' ? 'RESP' : 'REQ';
    kind.className = 'fb-kind ' + (m.kind === 'response' ? 'resp' : 'req');
    method.textContent = m.method;
    // the path matters most: the host (no scheme — it is in the tooltip) gives way first
    const hostPort = `${m.host}${(m.tls ? m.port !== 443 : m.port !== 80) ? ':' + m.port : ''}`;
    where.replaceChildren(h('span', { class: 'fb-host', 'data-tauri-drag-region': '' }, hostPort), h('span', { class: 'fb-path', 'data-tauri-drag-region': '' }, m.path));
    where.title = `${m.tls ? 'https' : 'http'}://${hostPort}${m.path}`;
    status.textContent = m.status ?? '';
    status.className = 'fb-status ' + statusClass(m.status);
    pos.textContent = queue.length > 1 ? `1 / ${queue.length}` : '';
  } else {
    kind.textContent = '';
    kind.className = 'fb-kind';
    method.textContent = '';
    where.replaceChildren(h('span', { class: 'fb-idle', 'data-tauri-drag-region': '' }, on ? (rules.only ? waiting() : 'Nothing held — waiting for the browser') : 'Intercept is off — traffic flows through'));
    where.title = '';
    status.textContent = '';
    pos.textContent = '';
  }
  for (const b of [fwd, drop]) b.disabled = !m || busy;
  edit.disabled = !m || busy || !m.editable;
  edit.title = m && !m.editable ? 'Too large to edit here — open it in Belchy' : 'Edit before forwarding (E)';
  all.hidden = queue.length < 2;
  all.querySelector('.fb-bl').textContent = `All ${queue.length}`;
  // a new message at the head: a short flash so you notice it from the corner of your eye
  const id = m ? m.iid : null;
  if (id !== null && id !== lastHead) {
    bar.classList.remove('fb-flash');
    void bar.offsetWidth;
    bar.classList.add('fb-flash');
  }
  lastHead = id;
  if (editing !== null && !queue.some((q) => q.iid === editing)) {
    closeEditor();
    toast('That message was already decided in Belchy', 'info', 2500);
  }
}

function renderCounts() {
  oobBtn.querySelector('.fb-n').textContent = oob;
  oobBtn.classList.toggle('hot', oob > 0);
  issBtn.querySelector('.fb-n').textContent = issues;
  issBtn.className = 'fb-count' + (issues > 0 ? ' hot sev-' + (worst || 'info') : '');
}

async function setIntercept(v) {
  try {
    await invoke('intercept_set', { enabled: v, responses });
  } catch (e) {
    toast(String(e), 'error');
  }
}

async function decide(action) {
  const m = editing !== null ? queue.find((q) => q.iid === editing) : head();
  if (!m || busy) return;
  let text = null;
  if (action === 'forward' && editing !== null && ta.value !== m.text) text = ta.value;
  busy = true;
  render();
  try {
    const ok = await invoke('intercept_decide', { iid: m.iid, action, text });
    if (!ok) toast('That message was already decided in Belchy', 'info', 2500);
    if (editing !== null) closeEditor();
  } catch (e) {
    toast(String(e), 'error', 5000);
  } finally {
    busy = false;
    render();
  }
}

async function forwardAll() {
  try {
    await invoke('intercept_forward_all');
  } catch (e) {
    toast(String(e), 'error');
  }
}

async function openEditor() {
  const m = head();
  if (!m || !m.editable) return;
  editing = m.iid;
  ta.value = m.text.replace(/\r\n/g, '\n');
  edNote.textContent = `${m.kind === 'response' ? 'Response' : 'Request'} · ${m.method} ${m.path}`;
  editor.hidden = false;
  document.body.classList.add('fb-expanded');
  await invoke('float_bar_expand', { expanded: true }).catch(() => {});
  ta.focus();
  ta.setSelectionRange(0, 0);
  ta.scrollTop = 0;
}

async function closeEditor() {
  if (editing === null) return;
  editing = null;
  editor.hidden = true;
  document.body.classList.remove('fb-expanded');
  await invoke('float_bar_expand', { expanded: false }).catch(() => {});
}

const goto = (page) => invoke('float_bar_goto', { page }).catch((e) => toast(String(e), 'error'));

addEventListener('keydown', (e) => {
  const mod = e.ctrlKey || e.metaKey;
  const k = e.key.toLowerCase();
  if (mod && e.key === 'Enter') { e.preventDefault(); decide('forward'); return; }
  if (mod && k === 'd') { e.preventDefault(); decide('drop'); return; }
  if (e.key === 'Escape' && editing !== null) { e.preventDefault(); closeEditor(); return; }
  if (mod || e.altKey || e.target === ta) return;
  if (k === 'f') decide('forward');
  else if (k === 'd') decide('drop');
  else if (k === 'e') openEditor();
  else if (k === 'a' && queue.length > 1) forwardAll();
  else if (k === 'i') setIntercept(!on);
  else if (k === 'o') goto('intercept');
  else return;
  e.preventDefault();
});

async function main() {
  initPrivacy(() => ({ hosts: [...queue.map((q) => q.host), ...hostsInRules(rules?.list)] }), { quiet: true });
  initTheme();
  installChromeGuards();
  hydrateIcons();
  // subscribe first, then read the current state, so nothing is missed in between
  await listen('intercept:queue', (q) => { queue = q || []; render(); });
  await listen('intercept:state', (s) => { on = s.enabled; responses = s.responses; render(); });
  await listen('intercept:rules', (r) => { rules = r; render(); });
  await listen('oob:hit', () => { oob++; renderCounts(); });
  await listen('issues:new', (list) => {
    for (const i of list || []) {
      issues++;
      if (!worst || (SEV_RANK[i.severity] ?? 0) > (SEV_RANK[worst] ?? 0)) worst = i.severity;
    }
    renderCounts();
  });
  try {
    const st = await invoke('get_state');
    on = st.intercept;
    responses = st.intercept_responses;
    const proj = st.project?.kind === 'temp' ? 'Temporary project' : st.project?.name || st.project?.db || '';
    logo.title = `Belchy${proj ? ' · ' + proj : ''}${st.status?.addr ? ' · ' + st.status.addr : ''}\nDrag here to move the bar`;
    queue = (await invoke('intercept_list')) || [];
    rules = await invoke('intercept_rules');
  } catch (e) {
    toast(String(e), 'error');
  }
  render();
  renderCounts();
  // remember where the bar was dragged (physical pixels, as the backend places it)
  let t = 0;
  T.window.getCurrentWindow().onMoved(({ payload }) => {
    clearTimeout(t);
    t = setTimeout(() => { if (editing === null) save('float.pos', [payload.x, payload.y]); }, 300);
  });
}

main();
