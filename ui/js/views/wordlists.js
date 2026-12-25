// Wordlist library: categorised payload/wordlist files, with a few bundled starters.
// Import your own (e.g. SecLists), preview, and load into the Fuzzer / Intruder.
import { h, toast, fmtBytes, confirmDialog, formDialog, copyText, modal } from '../util.js';
import * as es from '../emptystate.js';
import { iconEl, icon } from '../icons.js';
import { createEditor } from '../editor.js';
import { invoke } from '../api.js';
import { emit, on } from '../store.js';
import { sentTo } from '../actions.js';

let lists = [];
let selected = null; // {category, name}
let listEl, countEl, ed, metaEl, useRow;

function key(w) {
  return `${w.category}/${w.name}`;
}

async function load(keepSel = true) {
  try {
    lists = await invoke('wordlist_list');
  } catch (e) {
    lists = [];
    toast(String(e), 'error');
  }
  if (!keepSel || !lists.some((w) => selected && key(w) === key(selected))) {
    selected = lists[0] || null;
  }
  renderList();
  if (selected) showPreview(selected);
  else clearPreview();
}

function renderList() {
  countEl.textContent = lists.length ? `${lists.length} list${lists.length === 1 ? '' : 's'}` : '';
  listEl.textContent = '';
  if (!lists.length) {
    listEl.append(es.note(es.idle('No wordlists yet', 'Import one, or create a new list.', 'wordlist'), 'sm'));
    return;
  }
  const cats = [...new Set(lists.map((w) => w.category))].sort();
  for (const cat of cats) {
    listEl.append(h('div', { class: 'chk-group' }, cat, h('span', { class: 'insp-count' }, String(lists.filter((w) => w.category === cat).length))));
    for (const w of lists.filter((w) => w.category === cat)) {
      const sel = selected && key(w) === key(selected);
      const row = h('div', { class: 'wl-row' + (sel ? ' sel' : '') },
        h('div', { class: 'wl-text' },
          h('div', { class: 'wl-name' }, w.name),
          h('div', { class: 'wl-sub' }, `${w.lines.toLocaleString()} line${w.lines === 1 ? '' : 's'} · ${fmtBytes(w.bytes)}`)));
      row.addEventListener('click', () => { selected = w; renderList(); showPreview(w); });
      listEl.append(row);
    }
  }
}

function clearPreview() {
  metaEl.textContent = 'No list selected';
  ed.value = '';
  useRow.querySelectorAll('button').forEach((b) => (b.disabled = true));
}

let token = 0;
async function showPreview(w) {
  const my = ++token;
  metaEl.textContent = `${w.category} / ${w.name} — ${w.lines.toLocaleString()} lines · ${fmtBytes(w.bytes)}`;
  useRow.querySelectorAll('button').forEach((b) => (b.disabled = false));
  try {
    const sampleLines = await invoke('wordlist_preview', { category: w.category, name: w.name, limit: 2000 });
    if (my !== token) return;
    ed.value = sampleLines.join('\n') + (w.lines > sampleLines.length ? `\n… (${(w.lines - sampleLines.length).toLocaleString()} more lines)` : '');
  } catch (e) {
    ed.value = String(e);
  }
}

async function importList() {
  const cat = await askCategory('Import wordlist');
  if (cat == null) return;
  try {
    const info = await invoke('wordlist_import', { category: cat });
    if (info) {
      selected = info;
      await load();
      toast(`Imported ${info.name} (${info.lines.toLocaleString()} lines)`, 'ok');
    }
  } catch (e) {
    toast(String(e), 'error', 6000);
  }
}

function newList() {
  const catIn = h('input', { class: 'input', value: 'custom' });
  const nameIn = h('input', { class: 'input', placeholder: 'my-list' });
  const contentTa = h('textarea', { class: 'textarea mono', rows: 12, spellcheck: 'false', placeholder: 'one entry per line…' });
  const body = h('div', { class: 'wl-new' },
    h('div', { class: 'form-grid' },
      h('div', { class: 'field' }, h('label', {}, 'Category'), catIn),
      h('div', { class: 'field' }, h('label', {}, 'Name'), nameIn)),
    h('label', { class: 'wl-new-label' }, 'Entries (one per line)'),
    contentTa);
  const close = modal({
    title: 'New wordlist',
    width: 620,
    body,
    actions: [
      { label: 'Cancel', cls: 'ghost', action: (c) => c() },
      { label: 'Create', cls: 'primary', action: async (c) => {
        if (!nameIn.value.trim()) return toast('Name is required', 'warn');
        try {
          const info = await invoke('wordlist_add', { category: catIn.value.trim() || 'custom', name: nameIn.value.trim(), content: contentTa.value });
          selected = info;
          c();
          await load();
          toast(`Created ${info.name}`, 'ok');
        } catch (e) {
          toast(String(e), 'error', 6000);
        }
      } },
    ],
  });
  setTimeout(() => nameIn.focus(), 30);
  return close;
}

function openGenerate(initialMode = 'mangle', prefill = '') {
  let mode = initialMode;
  const catIn = h('input', { class: 'input', value: 'custom' });
  const nameIn = h('input', { class: 'input', placeholder: initialMode === 'extract' ? 'extracted' : 'mangled' });

  // --- mangle panel
  const baseTa = h('textarea', { class: 'textarea mono', rows: 5, spellcheck: 'false', placeholder: 'base words, one per line' });
  const libSel = h('select', { class: 'select sm' }, h('option', { value: '' }, 'Load from library…'), lists.map((w) => h('option', { value: w.category + '/' + w.name }, `${w.category}/${w.name}`)));
  libSel.addEventListener('change', async () => {
    const i = libSel.value.indexOf('/');
    if (i < 0) return;
    try {
      const ls = await invoke('wordlist_preview', { category: libSel.value.slice(0, i), name: libSel.value.slice(i + 1), limit: 100000 });
      baseTa.value = ls.join('\n');
    } catch { /* ignore */ }
  });
  const optDefs = [['keep_original', 'keep original'], ['lowercase', 'lowercase'], ['uppercase', 'UPPERCASE'], ['capitalize', 'Capitalize'], ['leet', 'leet (a→4, e→3)'], ['numbers', 'append 0-9 / 123'], ['years', 'append 2019–2026'], ['common_suffixes', '.bak / _old / ~ / .txt']];
  const optBoxes = {};
  const optEls = optDefs.map(([k, l]) => { const cb = h('input', { type: 'checkbox' }); if (k === 'keep_original' || k === 'numbers') cb.checked = true; optBoxes[k] = cb; return h('label', { class: 'wl-opt' }, cb, l); });
  const prefIn = h('input', { class: 'input sm', placeholder: 'admin_,dev-' });
  const sufIn = h('input', { class: 'input sm', placeholder: '.php,.bak,-test' });
  const manglePanel = h('div', { class: 'wl-gen-panel' },
    h('div', { class: 'wl-gen-head' }, h('span', { class: 'wl-new-label' }, 'Base words'), h('div', { class: 'spacer' }), libSel),
    baseTa,
    h('div', { class: 'wl-opts' }, ...optEls),
    h('div', { class: 'form-grid' }, h('div', { class: 'field' }, h('label', {}, 'Prefixes'), prefIn), h('div', { class: 'field' }, h('label', {}, 'Suffixes'), sufIn)));

  // --- extract panel
  const extractTa = h('textarea', { class: 'textarea mono', rows: 9, spellcheck: 'false', placeholder: 'paste a response or request here…' });
  extractTa.value = prefill || '';
  const extMode = h('select', { class: 'select sm' }, [['all', 'Words + paths + params'], ['words', 'Words'], ['paths', 'Paths'], ['params', 'Parameter names']].map(([v, l]) => h('option', { value: v }, l)));
  const extractPanel = h('div', { class: 'wl-gen-panel' },
    h('div', { class: 'wl-gen-head' }, h('span', { class: 'wl-new-label' }, 'Captured text'), h('div', { class: 'spacer' }), extMode),
    extractTa);

  const panelWrap = h('div', {}, mode === 'mangle' ? manglePanel : extractPanel);
  const seg = h('div', { class: 'seg wl-gen-seg' }, ['mangle', 'extract'].map((m) => {
    const b = h('button', { 'data-m': m, onclick: () => { mode = m; seg.querySelectorAll('button').forEach((x) => x.classList.toggle('on', x.dataset.m === m)); panelWrap.textContent = ''; panelWrap.append(m === 'mangle' ? manglePanel : extractPanel); } }, m === 'mangle' ? 'Mangle a list' : 'Extract from text');
    if (m === mode) b.classList.add('on');
    return b;
  }));

  const body = h('div', { class: 'wl-gen' }, seg, panelWrap,
    h('div', { class: 'form-grid' }, h('div', { class: 'field' }, h('label', {}, 'Save as — category'), catIn), h('div', { class: 'field' }, h('label', {}, 'Name'), nameIn)));

  modal({
    title: 'Generate wordlist',
    width: 640,
    body,
    actions: [
      { label: 'Cancel', cls: 'ghost', action: (c) => c() },
      { label: 'Generate', cls: 'primary', action: async (c) => {
        if (!nameIn.value.trim()) return toast('Name is required', 'warn');
        try {
          let info;
          if (mode === 'mangle') {
            const opts = { prefixes: prefIn.value.split(',').map((s) => s.trim()).filter(Boolean), suffixes: sufIn.value.split(',').map((s) => s.trim()).filter(Boolean) };
            for (const k in optBoxes) opts[k] = optBoxes[k].checked;
            info = await invoke('wordlist_mangle', { category: catIn.value.trim() || 'custom', name: nameIn.value.trim(), base: baseTa.value, opts });
          } else {
            info = await invoke('wordlist_extract', { category: catIn.value.trim() || 'custom', name: nameIn.value.trim(), text: extractTa.value, mode: extMode.value });
          }
          selected = info;
          c();
          await load();
          toast(`Generated ${info.name} — ${info.lines.toLocaleString()} entries`, 'ok', 3200);
        } catch (e) {
          toast(String(e), 'error', 6000);
        }
      } },
    ],
  });
}

async function askCategory(title) {
  const cats = [...new Set(lists.map((w) => w.category))];
  const vals = await formDialog(title, [{ key: 'category', label: 'Category', value: cats[0] || 'custom' }], { ok: 'Choose file…' });
  return vals ? vals.category.trim() || 'custom' : null;
}

async function del() {
  if (!selected) return;
  if (!(await confirmDialog(`Delete “${selected.name}”?`, `${selected.category}/${selected.name} is removed from the library.`, { ok: 'Delete', danger: true }))) return;
  try {
    await invoke('wordlist_delete', { category: selected.category, name: selected.name });
    selected = null;
    await load(false);
  } catch (e) {
    toast(String(e), 'error');
  }
}

async function useInFuzzer() {
  if (!selected) return;
  try {
    const info = await invoke('wordlist_use', { category: selected.category, name: selected.name });
    emit('fuzzer:addfile', { path: info.path, name: info.name, size: info.bytes, lines: info.lines });
    sentTo('fuzzer', 'wordlist');
  } catch (e) {
    toast(String(e), 'error');
  }
}

async function useInIntruder() {
  if (!selected) return;
  if (selected.lines > 50000 && !(await confirmDialog('Large wordlist', `This list has ${selected.lines.toLocaleString()} lines. Loading it into Intruder keeps it all in memory — the Fuzzer streams files instead. Load anyway?`, { ok: 'Load' }))) return;
  try {
    const lines = await invoke('wordlist_preview', { category: selected.category, name: selected.name, limit: 200000 });
    emit('intruder:payloads', lines);
    sentTo('intruder', 'wordlist');
  } catch (e) {
    toast(String(e), 'error');
  }
}

export function init(root) {
  listEl = h('div', { class: 'wl-list' });
  countEl = h('span', { class: 'filter-summary' });
  const importBtn = h('button', { class: 'btn sm', onclick: importList }, iconEl('upload'), 'Import');
  const newBtn = h('button', { class: 'btn ghost sm', onclick: newList }, iconEl('plus'), 'New');
  const genBtn = h('button', { class: 'btn ghost sm', title: 'Generate a list (mangle / extract)', onclick: () => openGenerate('mangle') }, iconEl('wand'), 'Generate');
  const side = h('div', { class: 'wl-side' },
    h('div', { class: 'wl-toolbar' }, h('span', { class: 'org-head-title' }, 'Library'), countEl, h('div', { class: 'spacer' }), genBtn, newBtn, importBtn),
    listEl);

  metaEl = h('div', { class: 'wl-meta mono' }, 'No list selected');
  ed = createEditor({ readOnly: true, mode: 'plain', placeholder: 'Select a wordlist to preview' });
  useRow = h('div', { class: 'wl-actions' },
    h('button', { class: 'btn sm', disabled: true, onclick: useInFuzzer }, iconEl('crosshair'), 'Use in Fuzzer'),
    h('button', { class: 'btn ghost sm', disabled: true, onclick: useInIntruder }, iconEl('intruder'), 'Load into Intruder'),
    h('button', { class: 'btn ghost sm', disabled: true, onclick: () => { copyText(selected.path); toast('Path copied', 'ok', 1400); } }, iconEl('copy'), 'Copy path'),
    h('div', { class: 'spacer' }),
    h('button', { class: 'btn ghost sm danger', disabled: true, onclick: del }, iconEl('trash'), 'Delete'));
  const detail = h('div', { class: 'wl-detail' },
    h('div', { class: 'wl-detail-head' }, metaEl, h('div', { class: 'spacer' })),
    useRow,
    h('div', { class: 'wl-preview' }, ed.el));

  root.append(h('div', { class: 'wl-page' }, side, detail));
  clearPreview();

  // "Extract to wordlist" from a message viewer opens the generator in extract mode
  on('wordlist:extract', (text) => { load(); openGenerate('extract', text); });
}

export function show() {
  load();
}
