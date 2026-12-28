// The welcome screen: recent projects with their client's colour, last activity, requests and open
// issues; next to them a temporary project, a new one, and what a crash left behind.
// Projects live in MongoDB, one database per project.
import { invoke } from './api.js';
import { state } from './store.js';
import { h, toast, confirmDialog, copyText, modal, contextMenu, fmtBytes, statusClass } from './util.js';
import { icon, iconEl } from './icons.js';
import { describeParts } from './closeguard.js';
import { setPrivacy } from './privacy.js';

const MONGO_HELP = 'docker run -d --name belchy-mongo -p 27017:27017 -v belchy-mongo-data:/data/db mongo:7';
const COLORS = [['#e5533d', 'Red'], ['#e8833a', 'Orange'], ['#d9a514', 'Yellow'], ['#5fa83c', 'Green'], ['#1fa187', 'Teal'], ['#2f9fd0', 'Sky'], ['#4b74e0', 'Blue'], ['#8a63d8', 'Violet'], ['#c9559f', 'Pink'], ['#8a8f98', 'Grey']];
const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];

function ago(ms) {
  if (!ms) return '';
  const s = Math.round((Date.now() - ms) / 1000);
  if (s < 60) return 'just now';
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < 86400) return `${Math.round(s / 3600)} h ago`;
  if (s < 86400 * 7) { const d = Math.round(s / 86400); return `${d} day${d === 1 ? '' : 's'} ago`; }
  return new Date(ms).toLocaleDateString([], { dateStyle: 'medium' });
}

/** The colour that marks a project: its own, or one derived from the client (or name). */
export function colorOf(p) {
  if (p.color) return p.color;
  let n = 0;
  for (const c of (p.client || p.name || '').toLowerCase()) n = (n * 31 + c.charCodeAt(0)) >>> 0;
  return COLORS[n % (COLORS.length - 1)][0];
}

/** Name, client and colour. `known`: projects whose clients (and colours) are offered. */
function labelForm(label, known, onEnter) {
  const name = h('input', { class: 'input', placeholder: 'e.g. ACME web app pentest', spellcheck: 'false', value: label.name || '' });
  const client = h('input', { class: 'input', placeholder: 'Optional', spellcheck: 'false', value: label.client || '', list: 'pc-clients' });
  const clients = h('datalist', { id: 'pc-clients' });
  let color = label.color || '';
  let picked = !!color; // chosen by hand: typing a client name doesn't change it any more
  const swatches = h('div', { class: 'pc-colors', role: 'radiogroup', 'aria-label': 'Colour' }, COLORS.map(([c, n]) => h('button', { class: 'pc-color', type: 'button', role: 'radio', title: n, 'aria-label': n, 'data-c': c, style: { '--c': c }, onclick: () => { color = c; picked = true; mark(); } })));
  const value = () => ({ name: name.value.trim(), client: client.value.trim(), color });
  const mark = () => {
    const c = colorOf(value());
    for (const b of swatches.children) { b.classList.toggle('on', b.dataset.c === c); b.setAttribute('aria-checked', String(b.dataset.c === c)); }
  };
  const same = (a) => a.client && a.client.toLowerCase() === client.value.trim().toLowerCase();
  client.addEventListener('input', () => { if (!picked) color = known().find(same)?.color || ''; mark(); });
  name.addEventListener('input', mark);
  for (const i of [name, client]) i.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); e.stopPropagation(); onEnter(); } });
  mark();
  const row = (l, ...x) => h('div', { class: 'pc-frow' }, h('span', { class: 'label pc-label' }, l), ...x);
  return {
    name,
    value: () => ({ ...value(), color: colorOf(value()) }),
    offer: () => clients.replaceChildren(...[...new Set(known().map((p) => p.client).filter(Boolean))].map((c) => h('option', { value: c }))),
    el: h('div', { class: 'pc-fields' }, row('Name', name), row('Client', client, clients), row('Colour', swatches)),
  };
}

/** Changes the name, client or colour of a saved project; `done` runs once it is stored. */
export function editProject(p, uri, { known = () => [], done = () => {} } = {}) {
  const ok = async () => {
    const v = form.value();
    if (!v.name) return toast('Enter a project name', 'warn');
    try {
      await invoke('project_edit', { uri, db: p.db, label: v });
      close();
      done();
    } catch (e) { toast(String(e), 'error', 8000); }
  };
  const form = labelForm(p, known, ok);
  form.offer();
  const close = modal({ title: 'Name, client and colour', width: 520, body: form.el, actions: [{ label: 'Cancel', action: (c) => c() }, { label: 'Save', cls: 'primary', action: ok }] });
  setTimeout(() => form.name.focus(), 40);
}

/**
 * Shows the welcome screen. Resolves with the activated ProjectInfo ({ guide: true } added when the
 * guided first run was asked for), or null when cancelled.
 * opts.cancellable: false at startup (a project must be chosen). opts.firstRun: offer the guide.
 */
export function chooseProject({ cancellable = false, firstRun = false } = {}) {
  return new Promise((resolve) => {
    const current = state.project || { kind: 'none' };
    let list = { connected: false, projects: [], uri: '' };
    let loading = true;
    let selected = null; // db of the highlighted project
    let busy = false;
    let filter = '';

    const uriIn = h('input', { class: 'input sm mono', spellcheck: 'false', placeholder: 'mongodb://127.0.0.1:27017' });
    const connectBtn = h('button', { class: 'btn sm', onclick: () => refresh(uriIn.value) }, 'Connect');
    const connStatus = h('div', { class: 'conn-status' });
    uriIn.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); refresh(uriIn.value); } });

    const others = () => list.projects.filter((p) => p.db !== current.db);
    const shownProjects = () => others().filter((p) => !filter || [p.name, p.client, p.stats?.host, p.db].some((x) => (x || '').toLowerCase().includes(filter)));

    // ---- what a crash left behind
    const contents = (r) => describeParts(r.kv_keys);
    const recoverBox = h('div', { class: 'pc-recover', hidden: true });
    const fmtTime = (ms) => new Date(ms).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' });
    const reqText = (n) => `${n.toLocaleString()} request${n === 1 ? '' : 's'}`;
    const whatOf = (r) => [r.requests ? reqText(r.requests) : null, ...contents(r)].filter(Boolean);
    let rec = []; // Recoverable[], newest first
    let recLoading = true;
    let mgr = null; // the open "Review all" manager: { render() }
    const recChanged = () => { renderRecoverBox(); if (mgr) mgr.render(); };

    async function loadRecoverable() {
      recLoading = true;
      try { rec = await invoke('journal_recoverable'); } catch { rec = []; /* backend not ready */ }
      recLoading = false;
      recChanged();
    }

    async function recoverOne(r, btn) {
      if (btn) btn.disabled = true;
      try {
        const info = await invoke('project_recover', { file: r.file });
        const what = whatOf(r);
        toast(`Recovered ${what.length ? what.join(', ') : 'the project'}`, 'ok', 5000);
        if (mgr) mgr.close();
        close(info);
      } catch (e) { toast(String(e), 'error', 8000); if (btn) btn.disabled = false; }
    }

    // discards journals; rows disappear at once (no slow re-scan of every journal)
    async function discardFiles(files) {
      if (!files.length) return;
      const set = new Set(files);
      try {
        const res = await invoke('journal_discard_many', { files });
        rec = rec.filter((r) => !set.has(r.file));
        if (res.errors.length) toast(`${res.discarded} discarded; ${res.errors.length} could not be: ${res.errors[0]}`, 'error', 8000);
        else toast(res.discarded === 1 ? 'Discarded' : `Discarded ${res.discarded} unsaved projects`, 'ok', 3000);
      } catch (e) { toast(String(e), 'error'); }
      recChanged();
    }

    async function confirmDiscard(list) {
      if (list.length === 1) {
        const r = list[0];
        const what = whatOf(r).join(', ') || 'project';
        return confirmDialog('Discard this project?', `The ${what} from ${fmtTime(r.started_ms)} will be deleted for good.`, { ok: 'Discard', danger: true });
      }
      const reqs = list.reduce((n, r) => n + r.requests, 0);
      const bytes = list.reduce((n, r) => n + r.bytes, 0);
      return confirmDialog(`Discard ${list.length} unsaved projects?`,
        `${reqText(reqs)} in ${list.length} recovery journals (${fmtBytes(bytes)}) will be deleted for good.`, { ok: `Discard ${list.length}`, danger: true });
    }

    function recoverRow(r) {
      const recoverBtn = h('button', { class: 'btn primary sm' }, 'Recover');
      const discardBtn = h('button', { class: 'btn ghost sm' }, 'Discard');
      recoverBtn.addEventListener('click', () => recoverOne(r, recoverBtn));
      discardBtn.addEventListener('click', async () => {
        if (!(await confirmDiscard([r]))) return;
        discardBtn.disabled = recoverBtn.disabled = true;
        await discardFiles([r.file]);
      });
      return h('div', { class: 'pc-recover-row' },
        h('div', { class: 'pc-recover-main' },
          h('div', {}, h('b', {}, r.requests ? reqText(r.requests) : 'No captured requests'), ` · started ${fmtTime(r.started_ms)} · last change ${ago(r.updated_ms)} · ${fmtBytes(r.bytes)}`),
          h('div', { class: 'faint pc-recover-hosts' },
            r.hosts.length ? h('span', { class: 'mono' }, r.hosts.join(', ')) : null,
            contents(r).length ? h('span', {}, `${r.hosts.length ? ' · ' : ''}${contents(r).join(', ')}`) : null,
            !r.hosts.length && !contents(r).length ? '—' : null,
            r.torn ? h('span', { class: 'pc-recover-torn', title: 'The last fraction of a second before the crash could not be read' }, ' · last moment before the crash not saved') : null)),
        discardBtn, recoverBtn);
    }

    const SHOWN = 2;
    function renderRecoverBox() {
      recoverBox.textContent = '';
      recoverBox.hidden = !rec.length;
      if (!rec.length) return;
      const many = rec.length > 1;
      const bytes = rec.reduce((n, r) => n + r.bytes, 0);
      recoverBox.append(h('div', { class: 'pc-recover-h' }, h('span', { class: 'pc-recover-ic', html: icon('alert') }),
        h('div', { class: 'pc-recover-hd' },
          h('div', { class: 'pc-title' }, many ? `Unsaved temporary projects (${rec.length})` : 'Recover your unsaved temporary project'),
          h('div', { class: 'pc-desc' }, many ? `Belchy closed without saving them. Each is kept in an encrypted recovery journal (${fmtBytes(bytes)} in total).` : 'Belchy closed unexpectedly. Its temporary project was kept in an encrypted recovery journal.')),
        h('div', { class: 'pc-recover-acts' },
          h('button', { class: 'btn sm', onclick: () => openRecoveryManager() }, many ? `Review all ${rec.length}…` : 'Review…'),
          many ? h('button', { class: 'btn ghost sm danger', onclick: async () => { const all = [...rec]; if (await confirmDiscard(all)) await discardFiles(all.map((r) => r.file)); } }, 'Discard all') : null)));
      for (const r of rec.slice(0, SHOWN)) recoverBox.append(recoverRow(r));
      if (rec.length > SHOWN) {
        recoverBox.append(h('button', { class: 'pc-recover-more', onclick: () => openRecoveryManager() }, `${rec.length - SHOWN} older — review, preview and discard them all…`));
      }
    }

    // "Review all": every journal with a preview of its requests, multi-select and bulk discard
    function openRecoveryManager() {
      const sel = new Set();
      let active = rec[0]?.file || null;
      let filter = '';
      let lastClicked = null;
      const previews = new Map(); // file → Preview | Promise | {error}

      const allChk = h('input', { type: 'checkbox', title: 'Select all shown' });
      const selInfo = h('span', { class: 'faint rj-selinfo' });
      const filterIn = h('input', { class: 'input sm', placeholder: 'Filter by host or contents', spellcheck: 'false' });
      const discardSel = h('button', { class: 'btn sm danger' }, 'Discard selected');
      const discardAll = h('button', { class: 'btn sm ghost danger' }, 'Discard all');
      const listEl = h('div', { class: 'rj-list', tabindex: '0' });
      const prevEl = h('div', { class: 'rj-prev' });

      const shown = () => rec.filter((r) => !filter || (r.hosts.join(' ') + ' ' + contents(r).join(' ')).toLowerCase().includes(filter));

      allChk.addEventListener('change', () => {
        for (const r of shown()) allChk.checked ? sel.add(r.file) : sel.delete(r.file);
        render();
      });
      filterIn.addEventListener('input', () => { filter = filterIn.value.trim().toLowerCase(); render(); });
      discardSel.addEventListener('click', async () => {
        const list = rec.filter((r) => sel.has(r.file));
        if (!list.length || !(await confirmDiscard(list))) return;
        discardSel.disabled = true;
        await discardFiles(list.map((r) => r.file));
        for (const f of list) sel.delete(f.file);
        render();
      });
      discardAll.addEventListener('click', async () => {
        const list = shown();
        if (!list.length || !(await confirmDiscard(list))) return;
        await discardFiles(list.map((r) => r.file));
        sel.clear();
        render();
      });
      listEl.addEventListener('keydown', (e) => {
        if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp' && e.key !== ' ' && e.key !== 'Delete') return;
        e.preventDefault();
        const items = shown();
        const i = items.findIndex((r) => r.file === active);
        if (e.key === ' ' && active) { sel.has(active) ? sel.delete(active) : sel.add(active); render(); return; }
        if (e.key === 'Delete') { if (sel.size) discardSel.click(); else if (active) { sel.add(active); discardSel.click(); } return; }
        const n = items[Math.max(0, Math.min(items.length - 1, i + (e.key === 'ArrowDown' ? 1 : -1)))];
        if (n) { active = n.file; render(); listEl.querySelector('.rj-row.on')?.scrollIntoView({ block: 'nearest' }); }
      });

      function render() {
        if (!rec.some((r) => r.file === active)) active = shown()[0]?.file || null;
        for (const f of [...sel]) if (!rec.some((r) => r.file === f)) sel.delete(f);
        const items = shown();
        listEl.textContent = '';
        listEl.append(h('div', { class: 'rj-row rj-th' }, h('span', {}), h('span', {}, 'Started'), h('span', {}, 'Last change'), h('span', { class: 'num' }, 'Requests'), h('span', { class: 'num' }, 'Size'), h('span', {}, 'Hosts · contents')));
        if (!items.length) listEl.append(h('div', { class: 'rj-empty faint' }, recLoading ? 'Loading…' : rec.length ? 'Nothing matches the filter.' : 'No unsaved projects left.'));
        for (const r of items) {
          const chk = h('input', { type: 'checkbox' });
          chk.checked = sel.has(r.file);
          chk.addEventListener('click', (e) => {
            e.stopPropagation();
            if (e.shiftKey && lastClicked) { // range select
              const a = items.findIndex((x) => x.file === lastClicked), b = items.findIndex((x) => x.file === r.file);
              for (const x of items.slice(Math.min(a, b), Math.max(a, b) + 1)) chk.checked ? sel.add(x.file) : sel.delete(x.file);
            } else chk.checked ? sel.add(r.file) : sel.delete(r.file);
            lastClicked = r.file;
            render();
          });
          const parts = contents(r);
          const row = h('div', { class: 'rj-row' + (r.file === active ? ' on' : '') + (sel.has(r.file) ? ' sel' : ''), title: r.file },
            h('span', { class: 'rj-chk' }, chk),
            h('span', {}, fmtTime(r.started_ms)),
            h('span', { class: 'dim' }, ago(r.updated_ms)),
            h('span', { class: 'num' }, r.requests.toLocaleString()),
            h('span', { class: 'num dim' }, fmtBytes(r.bytes)),
            h('span', { class: 'rj-hosts' },
              r.hosts.length ? h('span', { class: 'mono' }, r.hosts.join(', ')) : null,
              parts.length ? h('span', { class: 'faint' }, `${r.hosts.length ? ' · ' : ''}${parts.join(', ')}`) : null,
              !r.hosts.length && !parts.length ? h('span', { class: 'faint' }, '—') : null,
              r.torn ? h('span', { class: 'pc-recover-torn', title: 'The last fraction of a second before the crash could not be read' }, ' · torn') : null));
          row.addEventListener('mousedown', (e) => { if (!e.target.closest('input')) { active = r.file; render(); listEl.focus(); } });
          row.addEventListener('dblclick', () => recoverOne(r));
          listEl.append(row);
        }
        const nShown = items.length;
        const nSel = items.filter((r) => sel.has(r.file)).length;
        allChk.checked = nShown > 0 && nSel === nShown;
        allChk.indeterminate = nSel > 0 && nSel < nShown;
        selInfo.textContent = sel.size ? `${sel.size} of ${rec.length} selected` : `${rec.length} unsaved project${rec.length === 1 ? '' : 's'}`;
        discardSel.disabled = !sel.size;
        discardSel.textContent = sel.size ? `Discard selected (${sel.size})` : 'Discard selected';
        discardAll.disabled = !nShown;
        discardAll.textContent = filter ? `Discard all shown (${nShown})` : 'Discard all';
        renderPreview();
      }

      function renderPreview() {
        const r = rec.find((x) => x.file === active);
        prevEl.textContent = '';
        if (!r) { prevEl.append(h('div', { class: 'rj-empty faint' }, 'Select a project to see what it holds.')); return; }
        let pv = previews.get(r.file);
        if (!pv) {
          pv = invoke('journal_preview', { file: r.file }).then((v) => v, (e) => ({ error: String(e) }));
          previews.set(r.file, pv);
          pv.then((v) => { previews.set(r.file, v); if (active === r.file) renderPreview(); });
        }
        const recoverBtn = h('button', { class: 'btn primary sm', onclick: () => recoverOne(r, recoverBtn) }, 'Recover this project');
        const discardBtn = h('button', { class: 'btn ghost sm danger', onclick: async () => { if (await confirmDiscard([r])) await discardFiles([r.file]); } }, 'Discard');
        const parts = contents(r);
        prevEl.append(h('div', { class: 'rj-ph' },
          h('div', { class: 'rj-ph-main' },
            h('div', {}, h('b', {}, r.requests ? reqText(r.requests) : 'No captured requests'), h('span', { class: 'dim' }, ` · started ${fmtTime(r.started_ms)} · last change ${fmtTime(r.updated_ms)} · ${fmtBytes(r.bytes)}`)),
            h('div', { class: 'rj-parts' }, ...(parts.length ? parts.map((p) => h('span', { class: 'rj-chip' }, p)) : [h('span', { class: 'faint' }, 'History only')]),
              r.torn ? h('span', { class: 'pc-recover-torn' }, 'last moment before the crash not saved') : null)),
          discardBtn, recoverBtn));
        if (pv instanceof Promise) { prevEl.append(h('div', { class: 'rj-empty faint' }, 'Decrypting…')); return; }
        if (pv.error) { prevEl.append(h('div', { class: 'rj-empty faint' }, pv.error)); return; }
        if (!pv.entries.length) { prevEl.append(h('div', { class: 'rj-empty faint' }, 'No captured requests — only project data (' + (parts.join(', ') || 'settings') + ').')); return; }
        const tbl = h('div', { class: 'rj-reqs' },
          h('div', { class: 'rj-req rj-th' }, h('span', {}, 'Time'), h('span', {}, 'Method'), h('span', {}, 'Host'), h('span', {}, 'Path'), h('span', { class: 'num' }, 'Status'), h('span', { class: 'num' }, 'Length')));
        for (const e of pv.entries.slice(0, 500)) {
          const path = e.path + (e.query ? '?' + e.query : '');
          tbl.append(h('div', { class: 'rj-req' },
            h('span', { class: 'dim' }, new Date(e.time_ms).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })),
            h('span', { class: 'mono' }, e.method),
            h('span', { class: 'mono', title: e.host }, `${e.tls ? 'https' : 'http'}://${e.host}${(e.tls && e.port === 443) || (!e.tls && e.port === 80) ? '' : ':' + e.port}`),
            h('span', { class: 'mono rj-path', title: path }, path),
            h('span', { class: 'num ' + statusClass(e.status) }, e.status ?? (e.error ? 'err' : '—')),
            h('span', { class: 'num dim' }, e.length != null ? fmtBytes(e.length) : '')));
        }
        prevEl.append(tbl);
        if (pv.total > 500) prevEl.append(h('div', { class: 'faint rj-more' }, `Showing the newest 500 of ${pv.total.toLocaleString()} requests — recover the project to see them all.`));
      }

      const body = h('div', { class: 'rj' },
        h('div', { class: 'rj-tools' }, allChk, selInfo, filterIn, h('div', { class: 'spacer' }), discardSel, discardAll),
        h('div', { class: 'rj-split' }, listEl, prevEl),
        h('div', { class: 'faint rj-hint' }, '↑↓ move · Space select · Shift+click range · Delete discard · double-click a row to recover it'));
      const closeModal = modal({ title: 'Unsaved temporary projects', body, width: Math.min(1320, innerWidth - 48), onClose: () => { mgr = null; } });
      mgr = { render, close: closeModal };
      render();
      setTimeout(() => listEl.focus(), 50);
    }
    loadRecoverable();

    // ---- a temporary or a new project
    const start = h('button', { class: 'btn pc-primary' + (firstRun ? '' : ' primary'), onclick: () => go(() => invoke('project_temp'), start) }, cancellable ? 'Use a temporary project' : 'Start');
    const secTemp = h('div', { class: 'pc-section', 'data-mode': 'temp' },
      h('div', { class: 'pc-title' }, 'Temporary project'),
      h('div', { class: 'pc-desc' }, 'Kept in memory and discarded when Belchy closes. An encrypted recovery copy protects it from crashes.'),
      start);

    const copyHistory = h('input', { type: 'checkbox' });
    copyHistory.checked = current.kind === 'temp' && state.rows.length > 0;
    const copyRow = current.kind === 'temp' && cancellable
      ? h('label', { class: 'pc-check' }, copyHistory, `Take the current temporary project along (${state.rows.length.toLocaleString()} requests, issues, scope, Repeater tabs)`)
      : null;
    const create = h('button', { class: 'btn', onclick: () => createProject() }, 'Create project');
    const form = labelForm({}, () => list.projects, () => createProject());
    const secNew = h('div', { class: 'pc-section', 'data-mode': 'new' },
      h('div', { class: 'pc-title' }, 'New project'),
      h('div', { class: 'pc-desc' }, 'Saved as you work: history, issues, scope, Repeater tabs and everything else.'),
      form.el, copyRow, create);

    function createProject() {
      const v = form.value();
      if (!list.connected) return toast('Connect to MongoDB first', 'warn');
      if (!v.name) { toast('Enter a project name', 'warn'); form.name.focus(); return; }
      go(() => invoke(copyRow && copyHistory.checked ? 'project_save_as' : 'project_create', { uri: list.uri, ...v }), create);
    }

    // ---- recent projects
    const count = h('span', { class: 'faint pc-count' });
    const search = h('input', { class: 'input sm pc-search', placeholder: 'Find a project or client', spellcheck: 'false', hidden: true });
    search.addEventListener('input', () => { filter = search.value.trim().toLowerCase(); selected = shownProjects()[0]?.db || null; renderList(); });
    const table = h('div', { class: 'pc-list', tabindex: '0', role: 'listbox', 'aria-label': 'Recent projects' });

    const open = (p) => {
      if (p.open_port) return toast(`“${p.name}” is open in another Belchy window (port ${p.open_port})`, 'info', 5000);
      selected = p.db;
      renderList();
      go(() => invoke('project_open', { uri: list.uri, db: p.db }), table);
    };

    async function remove(p) {
      const ok = await confirmDialog('Delete project?', `“${p.name}” (${p.db}) and its ${p.items.toLocaleString()} saved requests will be permanently deleted from MongoDB.`, { ok: 'Delete', danger: true });
      if (!ok) return;
      try {
        await invoke('project_delete', { uri: list.uri, db: p.db });
        toast(`Deleted ${p.name}`, 'ok');
        if (selected === p.db) selected = null;
        refresh(list.uri);
      } catch (err) { toast(String(err), 'error'); }
    }

    const edit = (p) => editProject(p, list.uri, { known: () => list.projects, done: () => refresh(list.uri) });
    const menu = (p, x, y) => contextMenu(x, y, [
      { label: 'Open', action: () => open(p) },
      { label: 'Name, client and colour…', action: () => edit(p) },
      { label: 'Copy the database name', action: () => copyText(p.db) },
      { sep: true },
      { label: 'Delete…', danger: true, disabled: !!p.open_port, action: () => remove(p) },
    ]);

    function issueChips(p) {
      if (!p.stats) return h('span', { class: 'faint pc-noiss', title: 'Known after this project has been opened once with this version' }, 'issues not counted yet');
      const n = p.stats.issues;
      const chips = SEVERITIES.slice(0, 4).map((s, i) => (n[i] ? h('span', { class: `sev sev-${s} pc-sev`, title: `${n[i]} open ${s} issue${n[i] === 1 ? '' : 's'}` }, `${n[i].toLocaleString()} ${s}`) : null)).filter(Boolean);
      if (chips.length) return chips;
      return h('span', { class: 'faint pc-noiss' }, n[4] ? `${n[4].toLocaleString()} informational` : 'no open issues');
    }

    function projectRow(p) {
      const more = h('button', { class: 'btn ghost sm icon pc-more', title: 'More', 'aria-label': 'More', html: icon('more') });
      more.addEventListener('click', (e) => { e.stopPropagation(); const r = more.getBoundingClientRect(); menu(p, r.left, r.bottom + 4); });
      const swatch = h('button', { class: 'pc-swatch', title: 'Change the colour, client or name', 'aria-label': 'Change the colour', onclick: (e) => { e.stopPropagation(); edit(p); } });
      const hosts = p.stats?.host ? [h('span', { class: 'mono' }, p.stats.host), p.stats.hosts > 1 ? ` +${(p.stats.hosts - 1).toLocaleString()}` : ''] : null;
      const el = h('div', { class: 'pc-proj' + (p.db === selected ? ' sel' : ''), role: 'option', 'aria-selected': String(p.db === selected), 'data-db': p.db, style: { '--c': colorOf(p) } },
        swatch,
        h('div', { class: 'pc-main' },
          h('div', { class: 'pc-line' }, h('span', { class: 'pc-name' }, p.name), p.client ? h('span', { class: 'pc-client' }, p.client) : null, p.open_port ? h('span', { class: 'tag accent' }, `open · :${p.open_port}`) : null),
          h('div', { class: 'pc-sub' }, h('span', { title: p.activity_ms ? new Date(p.activity_ms).toLocaleString() : '' }, ago(p.activity_ms) || 'never used'), h('span', {}, `${p.items.toLocaleString()} request${p.items === 1 ? '' : 's'}`), hosts ? h('span', { class: 'pc-host' }, hosts) : null)),
        h('div', { class: 'pc-issues' }, issueChips(p)),
        more);
      el.addEventListener('click', () => open(p));
      el.addEventListener('contextmenu', (e) => { e.preventDefault(); e.stopPropagation(); menu(p, e.clientX, e.clientY); });
      return el;
    }

    function renderList() {
      const all = others();
      const rows = shownProjects();
      search.hidden = all.length < 6;
      count.textContent = all.length ? String(all.length) : '';
      if (rows.length) return table.replaceChildren(...rows.map(projectRow));
      const say = (t, ...x) => table.replaceChildren(h('div', { class: 'pc-empty' }, h('div', { class: 'pc-empty-t' }, t), ...x));
      if (loading) return say('Loading your projects…');
      if (list.connected) return say(filter ? 'No project matches' : 'No saved projects yet', h('div', {}, filter ? 'Search looks at the name, client and main host.' : 'Create one on the right, or start with a temporary project and save it later.'));
      say('Saved projects need MongoDB', h('div', {}, (list.error || '').split(/\n|: Kind: /)[0]),
        h('div', { class: 'pc-help' }, 'Start the MongoDB service, or run it with Docker:'), h('code', { class: 'copyable pc-cmd', title: 'Click to copy', onclick: () => copyText(MONGO_HELP) }, MONGO_HELP),
        h('div', {}, 'A temporary project works without it.'));
    }

    table.addEventListener('keydown', (e) => {
      if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return;
      e.preventDefault();
      const rows = shownProjects();
      const i = rows.findIndex((p) => p.db === selected) + (e.key === 'ArrowDown' ? 1 : -1);
      selected = rows[Math.max(0, Math.min(rows.length - 1, i))]?.db || null;
      renderList();
      table.querySelector('.sel')?.scrollIntoView({ block: 'nearest' });
    });

    // ---- the screen
    const guideBtn = cancellable ? null : h('button', { class: 'btn' + (firstRun ? ' primary' : ''), onclick: () => go(async () => ({ ...(await invoke('project_temp')), guide: true }), guideBtn) }, iconEl('flag'), firstRun ? 'Start the guide' : 'Guided first run');
    const eye = h('button', { class: 'btn ghost icon', title: 'Privacy screen: blur client names and addresses (F8)', 'aria-label': 'Privacy screen', onclick: () => setPrivacy() }, iconEl('eyeoff'));
    const card = h('div', { class: 'pc-card' },
      h('div', { class: 'pc-head' },
        h('span', { class: 'pc-logo', html: icon('logo') }),
        h('div', {}, h('div', { class: 'pc-welcome' }, cancellable ? 'Switch project' : 'Welcome to Belchy'),
          h('div', { class: 'dim' }, cancellable ? ['Open now: ', h('span', { class: current.kind === 'mongo' ? 'pc-client-now' : '' }, current.name)] : firstRun ? 'First time here? The guide takes you to your first changed request in about three minutes.' : 'Continue where you left off, or start something new.')),
        h('div', { class: 'spacer' }), firstRun ? null : guideBtn, eye,
        cancellable ? h('button', { class: 'btn', onclick: () => close(null) }, 'Cancel') : null),
      h('div', { class: 'pc-cols' },
        h('div', { class: 'pc-left' }, recoverBox, h('div', { class: 'pc-lhead' }, h('span', { class: 'pc-title' }, 'Recent projects'), count, h('div', { class: 'spacer' }), search), table),
        h('div', { class: 'pc-right' },
          firstRun ? h('div', { class: 'pc-section pc-guide' }, h('div', { class: 'pc-title' }, 'Guided first run'), h('div', { class: 'pc-desc' }, 'Proxy, certificate, browser, scope, and a request you catch and change yourself. Everything but the next click is blurred.'), guideBtn) : null,
          secTemp, secNew)),
      h('div', { class: 'pc-conn' }, connStatus, h('div', { class: 'spacer' }), uriIn, connectBtn));
    const overlay = h('div', { class: 'pc-overlay' + (cancellable ? ' modal-like' : '') }, card);
    overlay.addEventListener('mousedown', (e) => cancellable && e.target === overlay && close(null));
    const onKey = (e) => {
      if (document.querySelector('#overlay-root .modal-overlay:not(.closing), .ctx:not(.closing)')) return; // what is on top owns the keys
      if (e.key === 'Escape' && cancellable) { e.stopPropagation(); close(null); }
      if (e.key !== 'Enter' || e.target.closest?.('button, .pc-conn, .pc-fields')) return;
      const p = shownProjects().find((x) => x.db === selected);
      e.preventDefault();
      if (p) open(p);
      else if (!loading && !filter) start.click();
    };
    addEventListener('keydown', onKey, true);
    document.getElementById('overlay-root').append(overlay);

    function close(result) {
      removeEventListener('keydown', onKey, true);
      overlay.classList.add('closing');
      setTimeout(() => overlay.remove(), 220);
      resolve(result);
    }

    function renderConn() {
      const n = list.projects.length;
      connStatus.replaceChildren(h('span', { class: 'dot ' + (list.connected ? 'ok' : 'err') }), h('span', {}, list.connected ? `MongoDB connected · ${n} project${n === 1 ? '' : 's'}` : 'MongoDB not connected'));
      secNew.classList.toggle('disabled', !list.connected);
      for (const x of secNew.querySelectorAll('input, button')) x.disabled = !list.connected;
      form.offer();
    }

    async function refresh(uri) {
      connectBtn.disabled = true;
      connStatus.textContent = 'Connecting to MongoDB…';
      try {
        list = await invoke('project_list', { uri: uri || null });
      } catch (e) {
        list = { connected: false, error: String(e), projects: [], uri };
      }
      loading = false;
      connectBtn.disabled = false;
      uriIn.value = list.uri;
      if (!others().some((p) => p.db === selected)) selected = others()[0]?.db || null; // Enter reopens the last one
      renderConn();
      renderList();
    }

    async function go(run, btn) {
      if (busy) return;
      busy = true;
      card.classList.add('busy');
      btn.classList.add('busy');
      try {
        close(await run());
      } catch (e) {
        toast(String(e), 'error', 8000);
      } finally {
        busy = false;
        card.classList.remove('busy');
        btn.classList.remove('busy');
      }
    }

    renderList();
    refresh(null).then(() => { if (!document.activeElement || document.activeElement === document.body) table.focus({ preventScroll: true }); });
  });
}
