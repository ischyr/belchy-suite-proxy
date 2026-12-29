// Results of a "which versions does the server accept?" test (backend: authtest.rs): the findings
// strip, the table of versions and the exact request / response of the chosen one.
// Shared by the JWT page and the OAuth page.
import { h, toast, split, statusClass, contextMenu, copyText, esc, fmtBytes, confirmDialog } from './util.js';
import * as es from './emptystate.js';
import { iconEl } from './icons.js';
import { invoke, listen } from './api.js';
import { VTable } from './vtable.js';
import { createMessagePane } from './editor.js';
import { sendRequestToRepeater } from './actions.js';

const LABEL = { baseline: 'Normal', control: 'No token', accepted: 'Accepted', refused: 'Refused', look: 'Look', error: 'Failed', skipped: 'Not tried' };
const CLS = { accepted: 'bad', refused: 'ok', look: 'warn', error: 'warn' };
const RANK = { accepted: 0, look: 1, error: 2, baseline: 3, control: 4, refused: 5, skipped: 6 };
const SEV = { critical: 'bad', high: 'bad', medium: 'warn', low: 'dim', info: 'dim' };

const asView = (text) => ({ raw: text, pretty: text, b64: btoa(unescape(encodeURIComponent(text))), size: text.length, truncated: false, notes: [] });

/**
 * opts.review(row) → { verdict, why, … } replaces the backend's own reading of an answer; opts.unusable(rows) → '' or why the request can't be used.
 * opts: { view, storeKey, source (issue source), title, idle:[title,hint,icon], conclude(rows), labels?, nothing(rows) → text, onState(running), after?(rows, update) }
 * → { el, status, run(plan, skipped), stop(), running(), clear() }
 */
export function createVariantRun(opts) {
  const labels = { ...LABEL, ...(opts.labels || {}) };
  let rows = [];
  let target = null;
  let runId = 0;
  let running = false;
  let early = null; // events that arrive before invoke() has returned the run id
  let report = null;
  let saved = new Set();

  const status = h('span', { class: 'vr-status' });
  const strip = h('div', { class: 'vr-strip', hidden: true });

  const words = { how: 'the same request was sent with changed tokens', control: 'Without the token', ...(opts.words || {}) };

  const table = new VTable({
    storeKey: opts.storeKey,
    sort: { key: 'n', dir: 1 },
    empty: () => (running ? es.busy() : es.idle(...opts.idle)),
    onSelect: show,
    onContext: menu,
    rowClass: (r) => (r.verdict === 'accepted' ? 'vr-hot' : r.verdict === 'skipped' ? 'vr-skip' : ''),
    columns: [
      { key: 'n', label: '#', width: 46, align: 'right' },
      { key: 'verdict', label: 'Result', width: 88, html: (r) => `<span class="vr-badge ${CLS[r.verdict] || 'dim'}">${esc(labels[r.verdict] || r.verdict)}</span>`, sortGet: (r) => RANK[r.verdict] ?? 9 },
      { key: 'group', label: 'Kind', width: 118, cls: 'dim' },
      { key: 'name', label: 'What was sent', width: 250, title: (r) => (r.note ? `${r.name}\n${r.note}` : r.name) },
      { key: 'status', label: 'Status', width: 70, html: (r) => (r.status ? `<span class="${statusClass(r.status)}">${r.status}</span>` : '<span class="faint">—</span>'), sortGet: (r) => r.status || 0 },
      { key: 'size', label: 'Size', width: 66, align: 'right', get: (r) => (r.status ? fmtBytes(r.size) : ''), sortGet: (r) => r.size || 0 },
      { key: 'ms', label: 'Time', width: 62, align: 'right', get: (r) => (r.status ? `${r.ms} ms` : ''), sortGet: (r) => r.ms || 0 },
      { key: 'why', label: 'Why', width: 260, fill: true, cls: 'dim', title: (r) => r.why },
    ],
  });
  const reqPane = createMessagePane({ title: 'Request', waiting: 'Nothing sent yet', empty: 'Select a row', storeKey: `${opts.storeKey}-req` });
  const respPane = createMessagePane({ title: 'Response', waiting: 'No response yet', empty: 'Select a row', storeKey: `${opts.storeKey}-resp` });
  table.link(reqPane, respPane);
  const panes = split([h('div', { class: 'card vr-pane' }, reqPane.el), h('div', { class: 'card vr-pane' }, respPane.el)], { dir: 'h', key: `${opts.storeKey}-p`, initial: 0.5, min: 220 });
  const el = h('div', { class: 'vr' }, strip, split([h('div', { class: 'card vr-table' }, table.el), panes], { dir: 'v', key: `${opts.storeKey}-v`, initial: 0.56, min: 120 }));

  function show(r) {
    if (!r) { reqPane.setEmpty('Select a row'); respPane.setEmpty('Select a row'); return; }
    if (r.request) reqPane.setMessage(asView(r.request), { title: `Request · ${r.name}` });
    else reqPane.setEmpty(r.why || 'Nothing was sent');
    if (r.response) respPane.setMessage(asView(r.response), { title: `Response · ${labels[r.verdict] || r.verdict}` });
    else respPane.setEmpty(r.verdict === 'skipped' ? 'Not sent, so there is no response' : r.why || 'No response', r.verdict === 'error');
  }
  function menu(r, e) {
    contextMenu(e.clientX, e.clientY, [
      { header: r.name },
      { label: 'Send to Repeater', disabled: !r.request, action: () => sendRequestToRepeater(target, r.request, r.name) },
      { label: 'Copy request', disabled: !r.request, action: () => { copyText(r.request); toast('Copied', 'ok', 1000); } },
      r.token && { label: 'Copy token', action: () => { copyText(r.token); toast('Copied', 'ok', 1000); } },
      { label: 'Copy the list as text', action: () => { copyText(rows.map((x) => `${labels[x.verdict] || x.verdict}\t${x.group}\t${x.name}\t${x.status || ''}\t${x.why}`).join('\n')); toast('Copied', 'ok', 1000); } },
    ].filter(Boolean));
  }

  const refresh = () => table.setData(rows);
  function selectId(id) {
    const i = table.view.findIndex((r) => r.key === id);
    if (i >= 0) table.selectIndex(i);
  }

  function renderStrip() {
    strip.textContent = '';
    const list = running || !report ? [] : opts.conclude(rows.map((r) => ({ ...r, id: r.key })));
    const n = (v) => rows.filter((r) => r.verdict === v).length;
    strip.hidden = !report;
    if (!report) return;
    const line = (cls, icon, title, text, ...more) => strip.append(h('div', { class: `vr-find ${cls}` }, iconEl(icon), h('div', { class: 'vr-find-t' }, h('b', {}, title), text ? h('span', {}, text) : null), ...more));
    if (report.error) return void line('warn', 'alert', 'The test could not run', report.error);
    if (!report.usable) return void line('warn', 'alert', 'This request can’t be used for the test', report.note);
    for (const f of list) {
      const btn = h('button', { class: 'btn sm', disabled: saved.has(f.title), onclick: async () => { btn.disabled = true; try { await addIssue(f); saved.add(f.title); btn.lastChild.textContent = 'Added'; } catch (e) { btn.disabled = false; toast(String(e), 'error'); } } }, iconEl('plus'), h('span', {}, saved.has(f.title) ? 'Added' : 'Add issue'));
      line(SEV[f.sev] || 'dim', 'alert', f.title, f.detail, h('span', { class: `vr-badge ${SEV[f.sev] || 'dim'}` }, f.sev), h('button', { class: 'btn ghost sm', onclick: () => selectId(f.rows[0]) }, f.rows.length === 1 ? 'Show it' : `Show (${f.rows.length})`), btn);
    }
    if (!list.length && n('refused')) line('ok', 'shieldcheck', opts.nothing(rows), n('look') ? `${n('look')} answer${n('look') === 1 ? ' is' : 's are'} unusual: look at the orange rows yourself.` : '');
    if (!report.still_valid && !report.stopped && report.note) line('warn', 'alert', 'The login ended during the test', report.note);
    if (report.stopped) line('dim', 'stop', 'Stopped early', 'The list below is not complete.');
  }

  async function addIssue(f) {
    const r = rows.find((x) => x.key === f.rows[0]);
    const base = rows.find((x) => x.verdict === 'baseline');
    const ctl = rows.find((x) => x.verdict === 'control');
    const names = f.rows.map((id) => rows.find((x) => x.key === id)).filter(Boolean).map((x) => `- ${x.name}: ${x.status} (${x.why})`);
    const detail = `${f.detail}\n\nHow it was tested: ${words.how}.\n- Normal request: ${base ? base.status : '?'}\n- ${Array.isArray(words.control) ? words.control[0] : words.control}: ${ctl ? ctl.status : '?'}\n${names.join('\n')}\n\nFix: ${f.fix}`;
    await invoke('issue_add', { source: opts.source, name: f.title, severity: f.sev, detail, target, request: r.request, response: r.response || null });
    toast('Added to Checks & Issues', 'ok', 2200);
  }

  const key = (r) => ({ ...r, key: r.id, id: rows.length + 1, n: rows.length + 1 });
  let tokens = new Map();
  function onRow(p) {
    if (early) return void early.push([onRow, p]);
    const [id, r] = p || [];
    if (id !== runId || !r) return;
    const row = { ...key(r), token: tokens.get(r.id) };
    const own = opts.words && opts.words[r.verdict]; // [name, note] of the normal and the control request
    if (own) [row.name, row.note] = own;
    if (opts.review && !['baseline', 'control', 'error'].includes(r.verdict)) Object.assign(row, opts.review(r));
    rows.push(row);
    refresh();
    setStatus(`${rows.length} sent · ${r.name}`);
  }
  function setStatus(t) { status.textContent = t; }
  function setRunning(on) { running = on; table.refreshEmpty(); opts.onState(on); }
  async function onDone(p) {
    if (early) return void early.push([onDone, p]);
    const [id, r] = p || [];
    if (id !== runId) return;
    report = r;
    const why = opts.unusable && !r.error ? opts.unusable(rows) : '';
    if (why) { report = { ...r, usable: false, note: why }; for (const x of rows) if (x.verdict === 'accepted') x.verdict = 'look'; }
    for (const s of skipped) rows.push(key({ ...s, verdict: 'skipped', why: s.skip, status: 0 }));
    skipped = [];
    setRunning(false);
    refresh();
    const n = (v) => rows.filter((x) => x.verdict === v).length;
    setStatus(r.error ? 'Failed' : `${r.stopped ? 'Stopped' : 'Finished'} · ${r.sent} requests · ${n('accepted')} accepted · ${n('refused')} refused${n('look') ? ` · ${n('look')} to look at` : ''}`);
    renderStrip();
    // show the proof at once, unless a row was already picked
    if (table.selectedId == null) selectId((rows.find((x) => x.verdict === 'accepted') || rows.find((x) => x.verdict === 'look') || {}).key);
    if (opts.after) await opts.after(rows, () => { refresh(); renderStrip(); });
  }
  let skipped = [];
  listen('authtest:row', onRow);
  listen('authtest:done', onDone);

  return {
    el,
    status,
    running: () => running,
    async run(plan, notTried = []) {
      const method = (plan.baseline.trim().split(/\s/)[0] || 'GET').toUpperCase();
      if (!/^(GET|HEAD|OPTIONS)$/.test(method) && !(await confirmDialog(`Send this ${method} request about ${plan.variants.length + 4} times?`, 'It may change something on the server each time it is accepted. A GET request is a safer choice.', { ok: 'Send' }))) return false;
      rows = [];
      report = null;
      saved = new Set();
      skipped = notTried;
      target = plan.target;
      tokens = new Map(plan.variants.map((v) => [v.id, v.token]));
      early = [];
      show(null);
      setRunning(true);
      refresh();
      renderStrip();
      setStatus('Sending the normal request…');
      try {
        runId = await invoke('authtest_run', { plan: { title: opts.title, view: opts.view, ...plan, variants: plan.variants.map(({ token, oob, ...v }) => ({ note: '', ...v })) } }); // eslint-disable-line no-unused-vars
        const held = early;
        early = null;
        for (const [fn, p] of held) fn(p);
      } catch (e) {
        early = null;
        skipped = [];
        setRunning(false);
        setStatus('');
        toast(String(e), 'error', 6000);
      }
      return true;
    },
    stop() { if (runId) invoke('run_cancel', { id: runId }); },
    clear() { if (running) return; rows = []; report = null; refresh(); renderStrip(); setStatus(''); show(null); },
  };
}
