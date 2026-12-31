// Intruder results panel (shared by the Intruder "Results" tab and the separate attack window):
//  • rich columns (status, response received/completed, error, timeout, length, body, words, lines, MIME, title…)
//  • filter bar — searches the full request/response of every result on the backend (decoded bodies),
//    regex / case / negative search, status classes, hide errors, hide the most common "baseline" response
//  • Grep – Match (count column) and Grep – Extract (value column), like Burp
//  • comments and highlights on result rows
// All "send to …" actions go through `send(kind, payload)` so each host window can route them.
import { h, split, throttle, statusClass, esc, fmtBytes, contextMenu, copyText, toEditorText, debounce, modal, formDialog, toast } from './util.js';
import * as es from './emptystate.js';
import { iconEl, icon } from './icons.js';
import { VTable } from './vtable.js';
import { createMessagePane, requestUrl } from './editor.js';
import { invoke } from './api.js';
import { categoryName } from './fuzzpayloads.js';
import { paneBlock } from './explainblock.js';
import { featureOn } from './edition.js';
import { exchange } from './findingsave.js';
import { MAX_COMPARE } from './comparewith.js';

const GREP_KEY = 'belchy.intruder.grep';
const HIGHLIGHTS = [['red', '#ef6461'], ['orange', '#f0963c'], ['yellow', '#e8c46a'], ['green', '#59c47d'], ['cyan', '#5fd1d6'], ['blue', '#6cb6ff'], ['magenta', '#c478f0'], ['gray', '#a0a0aa']];
const SCOPES = [['response', 'Response'], ['body', 'Response body'], ['headers', 'Response headers'], ['request', 'Request'], ['any', 'Request + response']];

function loadGrep() {
  try {
    return JSON.parse(localStorage.getItem(GREP_KEY) || '[]');
  } catch {
    return [];
  }
}
function saveGrep(rules) {
  try {
    localStorage.setItem(GREP_KEY, JSON.stringify(rules));
  } catch {
    /* ignore */
  }
}

const ms = (v) => (v == null ? '' : `${v.toLocaleString()} ms`);

export function createAttackResults({ send, saveText, storePrefix = 'int', headerLeft = null, onOpenWindow = null, fuzz = false }) {
  let attack = null; // { id, name, target, total, done, finished, rows }
  let grepRules = loadGrep(); // [{ pattern, regex, case_sensitive, extract, scope }]
  const filter = { term: '', regex: false, caseSensitive: false, negative: false, scope: 'response', status: new Set(), hideErrors: false, baseline: '', findingsOnly: false };
  let filterHits = new Map(); // idx -> match count for filter.term
  let evaluated = new Set(); // idxs evaluated for the current rule signature
  let lastSig = null;
  let evalRunning = false;
  let evalAgain = false;
  let evalError = null;

  // ---------------------------------------------------------------- header + filter bar
  const progressBar = h('div');
  const progressText = h('span', { class: 'progress-text' });
  const stopBtn = h('button', { class: 'btn sm danger', disabled: true, onclick: () => attack && invoke('intruder_stop', { id: attack.id }) }, iconEl('stop'), 'Stop');
  const openBtn = onOpenWindow ? h('button', { class: 'btn sm', title: 'Open these results in a separate window', onclick: () => attack && onOpenWindow(attack) }, iconEl('external'), 'Open in window') : null;
  const grepBtn = h('button', { class: 'btn sm', title: 'Grep – Match / Extract columns', onclick: () => editGrep() }, iconEl('search'), 'Grep');

  const termIn = h('input', { class: 'input sm', placeholder: 'Search all responses, e.g. Incorrect username', spellcheck: 'false', style: { width: '270px' } });
  const scopeSel = h('select', { class: 'select sm' }, SCOPES.map(([v, l]) => h('option', { value: v }, l)));
  const flag = (label, title, key) => {
    const b = h('button', { class: 'chip-toggle sm', title }, label);
    b.addEventListener('click', () => {
      filter[key] = !filter[key];
      b.classList.toggle('on', filter[key]);
      filterChanged();
    });
    return b;
  };
  const caseBtn = flag('Aa', 'Case sensitive', 'caseSensitive');
  const regexBtn = flag('.*', 'Regular expression', 'regex');
  const negBtn = flag('NOT', 'Negative search — show results whose text does NOT contain the term', 'negative');
  const statusChips = [2, 3, 4, 5].map((c) => {
    const b = h('button', { class: 'chip-toggle sm' }, `${c}xx`);
    b.addEventListener('click', () => {
      filter.status.has(c) ? filter.status.delete(c) : filter.status.add(c);
      b.classList.toggle('on', filter.status.has(c));
      render();
    });
    return b;
  });
  // Fuzzer: show only results where a detection fired
  const findChip = fuzz ? h('button', { class: 'chip-toggle sm', title: 'Only results where the Fuzzer detected something' }, 'Findings only') : null;
  if (findChip) findChip.addEventListener('click', () => { filter.findingsOnly = !filter.findingsOnly; findChip.classList.toggle('on', filter.findingsOnly); render(); });
  const errChip = h('button', { class: 'chip-toggle sm', title: 'Hide requests that failed (network errors, timeouts)' }, 'Hide errors');
  errChip.addEventListener('click', () => {
    filter.hideErrors = !filter.hideErrors;
    errChip.classList.toggle('on', filter.hideErrors);
    render();
  });
  const baselineSel = h('select', { class: 'select sm', title: 'Hide the most common response so the different ones stand out' },
    h('option', { value: '' }, 'Show all'),
    h('option', { value: 'length' }, 'Hide most common length'),
    h('option', { value: 'words' }, 'Hide most common words'),
    h('option', { value: 'lines' }, 'Hide most common lines'),
    h('option', { value: 'status' }, 'Hide most common status'));
  baselineSel.addEventListener('change', () => {
    filter.baseline = baselineSel.value;
    render();
  });
  const promoteBtn = h('button', { class: 'btn ghost sm', title: 'Add the search term as a Grep – Match column', onclick: () => {
    if (!filter.term) return toast('Type a search term first', 'warn');
    grepRules = [...grepRules, { pattern: filter.term, regex: filter.regex, case_sensitive: filter.caseSensitive, extract: false, scope: filter.scope }];
    saveGrep(grepRules);
    applyGrepColumns();
  } }, '+ Column');
  const summary = h('span', { class: 'filter-summary' });
  const errorText = h('span', { class: 'filter-error' });

  termIn.addEventListener('input', debounce(() => {
    filter.term = termIn.value;
    filterChanged();
  }, 300));
  scopeSel.addEventListener('change', () => {
    filter.scope = scopeSel.value;
    filterChanged();
  });

  const head = h('div', { class: 'card-head results-head' },
    headerLeft || h('span', { class: 'card-title' }, 'Results'),
    h('div', { class: 'progress' }, progressBar), progressText, h('div', { class: 'spacer' }), grepBtn, openBtn, stopBtn);
  const filterBar = h('div', { class: 'filter-bar' },
    h('span', { class: 'filter-icon', html: icon('scope') }),
    termIn, scopeSel, caseBtn, regexBtn, negBtn, promoteBtn,
    h('div', { class: 'sep' }), findChip, statusChips, errChip,
    h('div', { class: 'sep' }), baselineSel,
    h('div', { class: 'spacer' }), errorText, summary);

  // ---------------------------------------------------------------- table
  const fuzzColumns = fuzz ? [
    { key: 'tag', label: 'Category', width: 120, html: (r) => (r.tag ? `<span class="fz-cat fz-${esc(r.tag)}">${esc(categoryName(r.tag))}</span>` : '') },
    { key: 'finding', label: 'Detection', width: 260, html: (r) => (r.finding ? `<span class="fz-found">${esc(r.finding)}</span>` : ''), sortGet: (r) => (r.finding ? 1 : 0), title: (r) => r.finding || '' },
  ] : [];
  const baseColumns = [
    { key: 'idx', label: 'Request', width: 76, cls: 'num', get: (r) => r.idx + 1 },
    { key: 'payload', label: 'Payload', width: 220, get: (r) => r.payloads.join('  |  '), sortGet: (r) => r.payloads.join('|'), title: (r) => r.payloads.join('\n') },
    { key: 'position', label: 'Position', width: 70, hidden: true, get: (r) => r.position ?? '' },
    { key: 'status', label: 'Status code', width: 94, html: (r) => (r.error ? '<span class="st-5">—</span>' : `<span class="${statusClass(r.status)}">${r.status ?? ''}</span>`), sortGet: (r) => r.status ?? 0 },
    { key: 'ttfb_ms', label: 'Response received', width: 136, align: 'right', get: (r) => ms(r.ttfb_ms) },
    { key: 'ms', label: 'Response completed', width: 146, align: 'right', get: (r) => ms(r.ms) },
    { key: 'error', label: 'Error', width: 70, html: (r) => (r.error && !r.timeout ? '<span class="st-5">✓</span>' : ''), sortGet: (r) => (r.error && !r.timeout ? 1 : 0), title: (r) => r.error || '' },
    { key: 'timeout', label: 'Timeout', width: 76, html: (r) => (r.timeout ? '<span class="st-5">✓</span>' : ''), sortGet: (r) => (r.timeout ? 1 : 0), title: (r) => (r.timeout ? r.error : '') },
    { key: 'length', label: 'Length', width: 84, align: 'right', get: (r) => r.length ?? '' },
    { key: 'body_len', label: 'Body', width: 76, align: 'right', get: (r) => r.body_len ?? '', title: () => 'Decoded body size (after gzip / chunked decoding)' },
    { key: 'words', label: 'Words', width: 70, align: 'right', get: (r) => r.words ?? '' },
    { key: 'lines', label: 'Lines', width: 64, align: 'right', get: (r) => r.lines ?? '' },
    { key: 'mime', label: 'MIME', width: 70 },
    { key: 'title', label: 'Title', width: 200, get: (r) => r.title ?? '', title: (r) => r.title || '' },
    { key: 'location', label: 'Location', width: 200, get: (r) => r.location ?? '', title: (r) => r.location || '' },
    { key: 'comment', label: 'Comment', width: 180, cls: 'c-comment', get: (r) => r.comment ?? '' },
    // session handling: the macro that ran right before this request (statuses of its requests)
    { key: 'macro_run', label: 'Macro', width: 150, html: (r) => (r.macro_run ? `<span class="${r.macro_run[0] === '✓' ? 'st-2' : 'st-5'}">${esc(r.macro_run)}</span>` : ''), sortGet: (r) => r.macro_run || '', title: (r) => r.macro_run || '' },
  ];
  // Fuzzer columns go right after Request / Payload
  const allBase = () => (fuzz ? [baseColumns[0], baseColumns[1], ...fuzzColumns, ...baseColumns.slice(2)] : baseColumns);
  const grepColumns = () =>
    grepRules.map((g, i) => ({
      key: `grep:${g.extract ? 'x' : 'm'}:${g.scope}:${g.pattern}`,
      label: `${g.extract ? '⇢' : '✓'} ${g.pattern}`,
      width: g.extract ? 200 : 120,
      align: g.extract ? '' : 'right',
      cls: 'grep-cell',
      html: (r) => {
        const v = r.grep ? r.grep[i] : undefined;
        if (v === undefined) return '<span class="faint">…</span>';
        if (v === null) return '';
        if (typeof v === 'number') return v ? `<span class="grep-hit">${v}</span>` : '<span class="faint">0</span>';
        return esc(v);
      },
      sortGet: (r) => (r.grep ? r.grep[i] ?? -1 : -1),
      title: (r) => (r.grep && typeof r.grep[i] === 'string' ? r.grep[i] : ''),
    }));

  const table = new VTable({
    columns: [...allBase(), ...grepColumns()],
    sort: { key: 'idx', dir: 1 },
    storeKey: storePrefix + '-results',
    multi: true,
    empty: () => (!attack ? es.idle('Not started yet', `Fill in Configure, then press ${fuzz ? 'Start fuzzing' : 'Start attack'}. Every request and response is listed here.`, fuzz ? 'crosshair' : 'intruder')
      : attack.rows.length ? es.noMatch()
        : attack.finished ? es.done('No results', 'The run ended before any request was sent.') : es.busy()),
    onSelect: (r) => loadResult(r),
    onContext: (r, e) => rowMenu(r, e),
    rowClass: (r) => (r.highlight ? 'hl-' + r.highlight : '') + (r.error ? ' err' : '') + (r.finding ? ' found' : ''),
  });

  const targetOf = () => (attack ? attack.target : null);
  const reqPane = createMessagePane({ title: 'Request', empty: 'Select a result to see the request', storeKey: storePrefix + '-req', menu: (e) => paneMenu(e, reqPane, 'request') });
  const respPane = createMessagePane({ title: 'Response', empty: 'Select a result to see the response', storeKey: storePrefix + '-resp', renderable: true, menu: (e) => paneMenu(e, respPane, 'response') });

  table.link(reqPane, respPane);

  const tableCard = h('div', { class: 'card' }, head, filterBar, table.el);
  const messages = split([reqPane.el, respPane.el], { dir: 'h', key: storePrefix + '-res-h' });
  const el = split([tableCard, messages], { dir: 'v', key: storePrefix + '-res-v', initial: 0.48 });

  // ---------------------------------------------------------------- filtering
  function filterRule() {
    return filter.term ? { pattern: filter.term, regex: filter.regex, case_sensitive: filter.caseSensitive, extract: false, scope: filter.scope } : null;
  }

  function baselineValue() {
    if (!filter.baseline || !attack) return undefined;
    const counts = new Map();
    for (const r of attack.rows) {
      if (r.error) continue;
      const v = r[filter.baseline];
      counts.set(v, (counts.get(v) || 0) + 1);
    }
    let best;
    let n = 1;
    for (const [v, c] of counts) if (c > n) [best, n] = [v, c];
    return best;
  }

  function passes(r, base) {
    if (filter.hideErrors && r.error) return false;
    if (filter.findingsOnly && !r.finding) return false;
    if (filter.status.size && !filter.status.has(r.status ? Math.floor(r.status / 100) : 0)) return false;
    if (base !== undefined && !r.error && r[filter.baseline] === base) return false;
    if (filter.term) {
      if (r.error) return false; // no response to search in (also for NOT searches)
      const c = filterHits.get(r.idx);
      if (c === undefined) return false; // not evaluated yet
      if (filter.negative ? c > 0 : c === 0) return false;
    }
    return true;
  }

  const render = throttle(() => {
    if (!attack) {
      table.setData([]);
      progressBar.style.width = '0';
      progressText.textContent = '';
      summary.textContent = '';
      stopBtn.disabled = true;
      if (openBtn) openBtn.disabled = true;
      return;
    }
    const base = baselineValue();
    const active = filter.term || filter.hideErrors || filter.status.size || base !== undefined;
    const rows = active ? attack.rows.filter((r) => passes(r, base)) : attack.rows;
    table.setData(rows);
    const pct = attack.total ? (attack.done / attack.total) * 100 : 0;
    progressBar.style.width = pct + '%';
    progressBar.parentElement.classList.toggle('done', attack.finished);
    const errs = attack.rows.reduce((n, r) => n + (r.error ? 1 : 0), 0);
    progressText.textContent = `${attack.done.toLocaleString()} / ${attack.total.toLocaleString()}${attack.finished ? ' · finished' : ''}${errs ? ` · ${errs} error${errs > 1 ? 's' : ''}` : ''}`;
    summary.textContent = active ? `Showing ${rows.length.toLocaleString()} of ${attack.rows.length.toLocaleString()}` : `Showing all ${attack.rows.length.toLocaleString()} items`;
    summary.classList.toggle('active', !!active);
    errorText.textContent = evalError || '';
    stopBtn.disabled = attack.finished;
    if (openBtn) openBtn.disabled = false;
  }, 120);

  /** Runs Grep rules + the filter search on the backend for rows not evaluated yet. */
  async function evaluate() {
    if (!attack) return;
    const fr = filterRule();
    const rules = fr ? [...grepRules, fr] : [...grepRules];
    const sig = JSON.stringify([attack.id, rules]);
    if (sig !== lastSig) {
      lastSig = sig;
      evaluated = new Set();
      filterHits = new Map();
      evalError = null;
      for (const r of attack.rows) r.grep = undefined;
    }
    if (!rules.length) return render();
    const todo = attack.rows.filter((r) => !evaluated.has(r.idx)).map((r) => r.idx);
    if (!todo.length) return render();
    if (evalRunning) {
      evalAgain = true;
      return;
    }
    evalRunning = true;
    try {
      const res = await invoke('intruder_grep', { id: attack.id, rules, idxs: todo });
      if (sig === lastSig) {
        const byIdx = new Map(attack.rows.map((r) => [r.idx, r]));
        const g = grepRules.length;
        for (const row of res) {
          const r = byIdx.get(row.idx);
          if (!r) continue;
          r.grep = row.values.slice(0, g);
          if (fr) filterHits.set(row.idx, row.values[g]);
          evaluated.add(row.idx);
        }
        evalError = null;
      }
    } catch (e) {
      evalError = String(e);
      todo.forEach((i) => evaluated.add(i)); // don't retry a broken regex in a loop
    } finally {
      evalRunning = false;
      render();
      if (evalAgain) {
        evalAgain = false;
        evaluate();
      }
    }
  }

  function filterChanged() {
    // highlight + auto-scroll to the searched text in the request/response viewer (like Burp)
    const pane = filter.scope === 'request' ? reqPane : respPane;
    const other = pane === reqPane ? respPane : reqPane;
    pane.setSearch(filter.negative ? '' : filter.term, { regex: filter.regex, caseSensitive: filter.caseSensitive });
    other.setSearch('', {});
    evaluate();
  }

  function applyGrepColumns() {
    table.setColumns([...allBase(), ...grepColumns()]);
    evaluate();
  }

  // ---------------------------------------------------------------- Grep – Match / Extract editor
  function editGrep() {
    let rules = grepRules.map((r) => ({ ...r }));
    const list = h('div', { class: 'grep-list' });
    const draw = () => {
      list.textContent = '';
      if (!rules.length) list.append(h('div', { class: 'faint', style: { padding: '8px 2px' } }, 'No rules yet. Add a Match (counts occurrences) or Extract (pulls a value out of each response).'));
      rules.forEach((r, i) => {
        const type = h('select', { class: 'select sm' }, h('option', { value: 'm' }, 'Match'), h('option', { value: 'x' }, 'Extract'));
        type.value = r.extract ? 'x' : 'm';
        type.addEventListener('change', () => { r.extract = type.value === 'x'; if (r.extract) r.regex = true; draw(); });
        const pat = h('input', { class: 'input sm mono', value: r.pattern, spellcheck: 'false', placeholder: r.extract ? 'regex with a (capture group)' : 'text or regex' });
        pat.addEventListener('input', () => (r.pattern = pat.value));
        const scope = h('select', { class: 'select sm' }, SCOPES.map(([v, l]) => h('option', { value: v }, l)));
        scope.value = r.scope || 'response';
        scope.addEventListener('change', () => (r.scope = scope.value));
        const chk = (label, key) => {
          const c = h('input', { type: 'checkbox' });
          c.checked = !!r[key];
          c.addEventListener('change', () => (r[key] = c.checked));
          return h('label', { class: 'grep-chk' }, c, label);
        };
        list.append(h('div', { class: 'grep-row' }, type, pat, scope, chk('Regex', 'regex'), chk('Case', 'case_sensitive'),
          h('button', { class: 'btn ghost sm icon', title: 'Remove', html: icon('x'), onclick: () => { rules.splice(i, 1); draw(); } })));
      });
    };
    draw();
    const body = h('div', { class: 'grep-editor' },
      h('p', { class: 'dim', style: { margin: '0 0 10px' } },
        'Match adds a column with the number of occurrences in each result — sort it to spot the odd one out (e.g. a response without "Incorrect username"). ',
        'Extract adds a column with the first regex capture group, e.g. ', h('code', {}, '<p class="is-warning">(.*?)</p>'), '. Responses are decompressed before matching.'),
      list,
      h('div', { class: 'row', style: { marginTop: '10px' } },
        h('button', { class: 'btn sm', onclick: () => { rules.push({ pattern: '', regex: false, case_sensitive: false, extract: false, scope: 'response' }); draw(); } }, iconEl('plus'), 'Add match'),
        h('button', { class: 'btn sm', onclick: () => { rules.push({ pattern: '', regex: true, case_sensitive: false, extract: true, scope: 'body' }); draw(); } }, iconEl('plus'), 'Add extract')));
    modal({
      title: 'Grep – Match / Extract',
      width: 820,
      body,
      actions: [
        { label: 'Cancel', action: (c) => c() },
        { label: 'Apply', cls: 'primary', action: (c) => {
          grepRules = rules.filter((r) => r.pattern.trim());
          saveGrep(grepRules);
          applyGrepColumns();
          c();
        } },
      ],
    });
  }

  // ---------------------------------------------------------------- viewers
  let loadToken = 0;
  async function loadResult(row) {
    const my = ++loadToken;
    const r = await invoke('intruder_get', { id: attack.id, idx: row.idx });
    if (my !== loadToken || !r) return;
    const label = row.payloads.join(' | ');
    reqPane.setMessage(r.request, { title: `Request #${row.idx + 1} · ${label}`, meta: fmtBytes(r.request.size) });
    if (r.response) respPane.setMessage(r.response, { title: 'Response', meta: `${row.status} · ${fmtBytes(row.length)} · ${row.ms} ms`, url: requestUrl(attack.target, r.request.raw), reflectFrom: r.request.raw });
    else respPane.setEmpty(row.error || 'No response', true);
  }

  // ---------------------------------------------------------------- menus
  const get = (row) => invoke('intruder_get', { id: attack.id, idx: row.idx });
  /** Several results are selected: what makes sense for all of them. */
  function rowsMenu(rows, e) {
    const n = rows.length;
    const many = n > MAX_COMPARE ? { disabled: true, hint: `up to ${MAX_COMPARE}` } : {};
    const compare = (part) => send('compare', { attack: attack.id, target: attack.target, part, rows: rows.map((r) => ({ idx: r.idx, label: r.payloads.join(' | '), status: r.status, ms: r.ms })) });
    contextMenu(e.clientX, e.clientY, [
      { header: `${n.toLocaleString()} results selected` },
      { label: `Compare the ${n.toLocaleString()} responses`, disabled: rows.filter((r) => !r.error).length < 2, ...many, action: () => compare('response') },
      { label: `Compare the ${n.toLocaleString()} requests`, ...many, action: () => compare('request') },
      { sep: true },
      { label: 'Highlight', submenu: [
        ...HIGHLIGHTS.map(([name, color]) => ({ label: name[0].toUpperCase() + name.slice(1), swatch: color, action: () => { for (const r of rows) r.highlight = name; table.schedule(); } })),
        { sep: true },
        { label: 'None', action: () => { for (const r of rows) r.highlight = null; table.schedule(); } },
      ] },
      { label: 'Copy the payloads', action: () => copyText(rows.map((r) => r.payloads.join('\t')).join('\n')) },
    ]);
  }

  function rowMenu(row, e) {
    if (!attack) return;
    const picks = new Set(table.shownPicks());
    if (picks.size > 1) return rowsMenu(table.view.filter((r) => picks.has(r.id)), e);
    contextMenu(e.clientX, e.clientY, [
      { header: `#${row.idx + 1}  ${row.payloads.join(' | ')}` },
      { label: 'Send to Repeater', hint: 'Ctrl+R', action: async () => { const r = await get(row); r && send('repeater', { target: attack.target, text: r.request.raw, name: `Intruder #${row.idx + 1}` }); } },
      { label: 'Send to Intruder', action: async () => { const r = await get(row); r && send('intruder', { target: attack.target, text: r.request.raw }); } },
      { label: 'Send to Fuzzer', action: async () => { const r = await get(row); r && send('fuzzer', { target: attack.target, text: r.request.raw }); } },
      { label: 'Send to Macros', action: async () => { const r = await get(row); r && send('macros', { target: attack.target, text: r.request.raw, name: `Intruder #${row.idx + 1}` }); } },
      { label: 'Save as finding…', action: async () => { const r = await get(row); r && send('finding', { sources: [exchange(attack.target, r.request, r.response)] }); } },
      { label: 'Send to Comparer (request)', action: async () => { const r = await get(row); r && send('comparer', { text: r.request.raw, label: `intruder request #${row.idx + 1}` }); } },
      { label: 'Send to Comparer (response)', disabled: !!row.error, action: async () => { const r = await get(row); r && r.response && send('comparer', { text: r.response.raw, label: `intruder response #${row.idx + 1}` }); } },
      { sep: true },
      { label: row.comment ? 'Edit comment' : 'Add comment', action: async () => {
        const v = await formDialog('Comment', [{ key: 'c', label: `Comment for request #${row.idx + 1}`, value: row.comment || '' }], { ok: 'Save' });
        if (v) { row.comment = v.c.trim(); render(); }
      } },
      { label: 'Highlight', submenu: [
        ...HIGHLIGHTS.map(([name, color]) => ({ label: name[0].toUpperCase() + name.slice(1), swatch: color, checked: row.highlight === name, action: () => { row.highlight = name; table.schedule(); } })),
        { sep: true },
        { label: 'None', action: () => { row.highlight = null; table.schedule(); } },
      ] },
      { sep: true },
      { label: 'Copy payload', action: () => copyText(row.payloads.join('\n')) },
      { label: 'Copy request', action: async () => { const r = await get(row); r && copyText(r.request.raw); } },
      { label: 'Copy response', disabled: !!row.error, action: async () => { const r = await get(row); r && r.response && copyText(r.response.raw); } },
      { label: 'Save item', action: async () => {
        const r = await get(row);
        if (r) saveText(`intruder-${row.idx + 1}.txt`, `===== REQUEST =====\n${r.request.raw}\n\n===== RESPONSE =====\n${r.response ? r.response.raw : row.error || ''}\n`);
      } },
    ]);
  }

  function paneMenu(e, pane, kind) {
    const v = pane.current();
    if (!v) return;
    const sel = pane.editor.selection().text;
    const raw = toEditorText(v.raw);
    const explain = (anchor) => send('explain', { block: paneBlock(pane, { kind, target: targetOf() }), anchor: anchor && { left: anchor.left, width: anchor.width } });
    if (e.explain) return explain(e.anchor);
    contextMenu(e.clientX, e.clientY, [
      kind === 'request' && targetOf() && { label: 'Send to Repeater', action: () => send('repeater', { target: targetOf(), text: raw, name: 'Intruder' }) },
      kind === 'request' && targetOf() && { label: 'Send to Intruder', action: () => send('intruder', { target: targetOf(), text: raw }) },
      kind === 'request' && targetOf() && { label: 'Send to Macros', action: () => send('macros', { target: targetOf(), text: raw, name: 'Intruder' }) },
      { label: `Explain ${sel.trim() ? 'the selection' : `this ${kind}`}`, disabled: !featureOn('assistant'), hint: featureOn('assistant') ? 'Alt+E' : 'Pro', action: () => explain(pane.el.getBoundingClientRect()) },
      targetOf() && reqPane.current() && { label: 'Save as finding…', action: () => send('finding', { sources: [exchange(targetOf(), reqPane.current(), respPane.current(), kind === 'response' ? sel.trim() : '')] }) },
      { label: 'Send to Comparer', action: () => send('comparer', { text: raw, label: `intruder ${kind}` }) },
      { label: sel ? 'Send selection to Decoder' : 'Send to Decoder', action: () => send('decoder', { text: sel || toEditorText(v.pretty) }) },
      sel && kind === 'response' && { label: 'Filter results by selection', action: () => { termIn.value = sel; filter.term = sel; filter.regex = false; regexBtn.classList.remove('on'); filterChanged(); } },
      sel && kind === 'response' && { label: 'Add selection as Grep column', action: () => { grepRules = [...grepRules, { pattern: sel, regex: false, case_sensitive: false, extract: false, scope: 'response' }]; saveGrep(grepRules); applyGrepColumns(); } },
      { sep: true },
      { label: 'Copy to file', action: () => saveText(`${kind}.txt`, raw) },
      { label: 'Copy', hint: 'Ctrl+C', disabled: !sel, action: () => copyText(sel) },
      { label: 'Copy all', action: () => copyText(raw) },
    ]);
  }

  table.el.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && !e.shiftKey && e.key.toLowerCase() === 'r') {
      const row = table.selected();
      if (!row || !attack) return;
      e.preventDefault();
      e.stopPropagation();
      get(row).then((r) => r && send('repeater', { target: attack.target, text: r.request.raw, name: `Intruder #${row.idx + 1}` }));
    }
  });

  return {
    el,
    table,
    setAttack(a) {
      if (!attack || !a || a.id !== attack.id) {
        loadToken++;
        table.select(null);
        reqPane.setEmpty('Select a result to see the request');
        respPane.setEmpty('Select a result to see the response');
      }
      attack = a;
      lastSig = null;
      evaluate();
      render();
    },
    /** host calls this after appending new rows */
    refresh() {
      evaluate();
      render();
    },
    current: () => attack,
  };
}
