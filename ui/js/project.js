// Burp-style project chooser: Temporary project / New project / Open existing project.
// Projects live in MongoDB, one database per project.
import { invoke } from './api.js';
import { state } from './store.js';
import { h, toast, confirmDialog, copyText, modal, fmtBytes, statusClass } from './util.js';
import { icon } from './icons.js';
import { describeParts } from './closeguard.js';

const MONGO_HELP = 'docker run -d --name belchy-mongo -p 27017:27017 -v belchy-mongo-data:/data/db mongo:7';

function ago(ms) {
  if (!ms) return '';
  const s = Math.round((Date.now() - ms) / 1000);
  if (s < 60) return 'just now';
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < 86400) return `${Math.round(s / 3600)} h ago`;
  return new Date(ms).toLocaleDateString();
}

/**
 * Shows the chooser. Resolves with the activated ProjectInfo, or null when cancelled.
 * opts.cancellable: false at startup (a project must be chosen).
 */
export function chooseProject({ cancellable = false } = {}) {
  return new Promise((resolve) => {
    const current = state.project || { kind: 'none' };
    let mode = 'temp';
    let list = { connected: false, projects: [], uri: '' };
    let selectedDb = null;
    let busy = false;

    const uriIn = h('input', { class: 'input mono', spellcheck: 'false', placeholder: 'mongodb://127.0.0.1:27017', style: { flex: '1' } });
    const connectBtn = h('button', { class: 'btn', onclick: () => refresh(uriIn.value) }, 'Connect');
    const connStatus = h('div', { class: 'conn-status' });
    const nameIn = h('input', { class: 'input', placeholder: 'e.g. ACME web app pentest', spellcheck: 'false', style: { flex: '1' } });
    const dbHint = h('div', { class: 'faint pc-hint' });
    const copyHistory = h('input', { type: 'checkbox' });
    copyHistory.checked = current.kind === 'temp' && state.rows.length > 0;
    const copyRow = current.kind === 'temp' && cancellable
      ? h('label', { class: 'pc-check' }, copyHistory, `Copy the current temporary project into it (${state.rows.length} requests, scope, Repeater tabs)`)
      : null;
    const table = h('div', { class: 'pc-table' });
    const primary = h('button', { class: 'btn primary pc-primary', onclick: () => go() });
    const cancel = cancellable ? h('button', { class: 'btn', onclick: () => close(null) }, 'Cancel') : null;

    uriIn.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); refresh(uriIn.value); } });
    nameIn.addEventListener('input', () => {
      const slug = nameIn.value.trim().toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_+|_+$/g, '').slice(0, 40);
      dbHint.textContent = slug ? `Stored in MongoDB database belchy_${slug}` : '';
    });

    const radio = (value, title, desc, body) => {
      const input = h('input', { type: 'radio', name: 'pc-mode', value });
      input.addEventListener('change', () => setMode(value));
      const sec = h('div', { class: 'pc-section', 'data-mode': value },
        h('label', { class: 'pc-radio' }, input, h('div', {}, h('div', { class: 'pc-title' }, title), h('div', { class: 'pc-desc' }, desc))),
        body ? h('div', { class: 'pc-body' }, body) : null);
      sec.addEventListener('mousedown', (e) => { if (!e.target.closest('input, button') && !sec.classList.contains('disabled')) setMode(value); });
      return sec;
    };

    // temporary projects a crashed run left behind (crash-recovery journal)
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

    const SHOWN = 3;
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

    const secTemp = radio('temp', 'Temporary project', 'Kept in memory and discarded when Belchy closes; an encrypted recovery copy protects it from crashes.');
    const secNew = radio('new', 'New project', 'Create a project in MongoDB — history, scope, Repeater tabs and Intruder settings are saved automatically.',
      h('div', { class: 'pc-fields' }, h('div', { class: 'row' }, h('span', { class: 'label pc-label' }, 'Name'), nameIn), dbHint, copyRow));
    const secOpen = radio('open', 'Open existing project', 'Continue a project stored in MongoDB.', table);

    const card = h(
      'div',
      { class: 'pc-card' },
      h('div', { class: 'pc-head' },
        h('span', { class: 'pc-logo', html: icon('logo') }),
        h('div', {}, h('div', { class: 'pc-welcome' }, cancellable ? 'Switch project' : 'Welcome to Belchy'), h('div', { class: 'dim' }, 'Use the options below to create or open a project.'))),
      h('div', { class: 'pc-conn' }, h('span', { class: 'label pc-label' }, 'MongoDB'), uriIn, connectBtn),
      connStatus,
      recoverBox,
      secTemp,
      secNew,
      secOpen,
      h('div', { class: 'pc-foot' }, current.kind !== 'none' ? h('span', { class: 'faint' }, `Current: ${current.name}`) : null, h('div', { class: 'spacer' }), cancel, primary),
    );
    const overlay = h('div', { class: 'pc-overlay' + (cancellable ? ' modal-like' : '') }, card);
    overlay.addEventListener('mousedown', (e) => cancellable && e.target === overlay && close(null));
    const onKey = (e) => {
      if (document.querySelector('#overlay-root .modal-overlay:not(.closing)')) return; // a dialog on top owns the keys
      if (e.key === 'Escape' && cancellable) { e.stopPropagation(); close(null); }
      if (e.key === 'Enter' && !e.target.closest('.pc-conn')) { e.preventDefault(); go(); }
    };
    addEventListener('keydown', onKey, true);
    document.getElementById('overlay-root').append(overlay);

    function close(result) {
      removeEventListener('keydown', onKey, true);
      overlay.classList.add('closing');
      setTimeout(() => overlay.remove(), 220);
      resolve(result);
    }

    function setMode(m) {
      if ((m === 'new' || m === 'open') && !list.connected) return;
      mode = m;
      for (const sec of [secTemp, secNew, secOpen]) {
        const on = sec.dataset.mode === m;
        sec.classList.toggle('on', on);
        sec.querySelector('input[type=radio]').checked = on;
      }
      primary.textContent = m === 'temp' ? (cancellable ? 'Use temporary project' : 'Start Belchy') : m === 'new' ? 'Create project' : 'Open project';
      primary.disabled = m === 'open' && !selectedDb;
      if (m === 'new') setTimeout(() => nameIn.focus(), 30);
    }

    function renderTable() {
      table.textContent = '';
      const rows = list.projects.filter((p) => p.db !== current.db);
      if (!rows.length) {
        table.append(h('div', { class: 'pc-empty faint' }, list.connected ? 'No other projects in this MongoDB yet.' : 'Connect to MongoDB to see your projects.'));
        return;
      }
      table.append(h('div', { class: 'pc-tr pc-th' }, h('span', {}, 'Name'), h('span', {}, 'Database'), h('span', { class: 'num' }, 'Items'), h('span', {}, 'Last opened'), h('span', {})));
      for (const p of rows) {
        const del = h('button', { class: 'btn ghost sm icon', title: 'Delete project', html: icon('trash') });
        del.addEventListener('click', async (e) => {
          e.stopPropagation();
          const ok = await confirmDialog('Delete project?', `“${p.name}” (${p.db}) and its ${p.items} saved requests will be permanently deleted from MongoDB.`, { ok: 'Delete', danger: true });
          if (!ok) return;
          try {
            await invoke('project_delete', { uri: list.uri, db: p.db });
            toast(`Deleted ${p.name}`, 'ok');
            if (selectedDb === p.db) selectedDb = null;
            refresh(list.uri);
          } catch (err) {
            toast(String(err), 'error');
          }
        });
        const tr = h('div', { class: 'pc-tr' + (p.db === selectedDb ? ' sel' : '') },
          h('span', { class: 'pc-name' }, p.name), h('span', { class: 'mono faint' }, p.db), h('span', { class: 'num' }, p.items.toLocaleString()), h('span', { class: 'faint' }, ago(p.opened_ms)), del);
        tr.addEventListener('click', () => { selectedDb = p.db; setMode('open'); renderTable(); });
        tr.addEventListener('dblclick', () => { selectedDb = p.db; setMode('open'); go(); });
        table.append(tr);
      }
    }

    function renderConn() {
      connStatus.textContent = '';
      if (list.connected) {
        connStatus.append(h('span', { class: 'dot ok' }), `Connected · ${list.projects.length} project${list.projects.length === 1 ? '' : 's'}`);
      } else {
        connStatus.append(
          h('span', { class: 'dot err' }),
          h('div', {},
            h('div', {}, 'Not connected — ', h('span', { class: 'faint' }, (list.error || '').split('\n')[0])),
            h('div', { class: 'faint pc-help' }, 'Start the MongoDB service, or run it with Docker: ', h('code', { class: 'copyable', title: 'Click to copy', onclick: () => copyText(MONGO_HELP) }, MONGO_HELP))),
        );
      }
      secNew.classList.toggle('disabled', !list.connected);
      secOpen.classList.toggle('disabled', !list.connected);
    }

    async function refresh(uri) {
      connectBtn.disabled = true;
      connStatus.textContent = 'Connecting…';
      try {
        list = await invoke('project_list', { uri: uri || null });
      } catch (e) {
        list = { connected: false, error: String(e), projects: [], uri };
      }
      connectBtn.disabled = false;
      uriIn.value = list.uri;
      renderConn();
      if (!list.connected && mode !== 'temp') setMode('temp');
      renderTable();
    }

    async function go() {
      if (busy) return;
      busy = true;
      primary.classList.add('busy');
      try {
        let info;
        if (mode === 'temp') info = await invoke('project_temp');
        else if (mode === 'new') {
          if (!nameIn.value.trim()) { toast('Enter a project name', 'warn'); return; }
          info = copyHistory.checked && copyRow
            ? await invoke('project_save_as', { uri: list.uri, name: nameIn.value })
            : await invoke('project_create', { uri: list.uri, name: nameIn.value });
        } else {
          if (!selectedDb) return;
          info = await invoke('project_open', { uri: list.uri, db: selectedDb });
        }
        close(info);
      } catch (e) {
        toast(String(e), 'error', 8000);
      } finally {
        busy = false;
        primary.classList.remove('busy');
      }
    }

    setMode('temp');
    refresh(null).then(() => {
      // reopening the last project is the most common choice
      const recent = list.projects.find((p) => p.db !== current.db);
      if (list.connected && recent && !cancellable) {
        selectedDb = recent.db;
        setMode('open');
        renderTable();
      }
    });
  });
}
