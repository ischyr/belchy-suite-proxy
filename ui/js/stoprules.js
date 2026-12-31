// "Stop only what I'm waiting for": the rules that decide what Intercept holds (backend:
// src-tauri/src/stoprules.rs). A strip on the Intercept page shows them, right-click menus in
// History and Intercept make one from a request. They belong to the project.
import { h, toast, contextMenu, debounce } from './util.js';
import { iconEl } from './icons.js';
import { invoke } from './api.js';
import { state, on, emit } from './store.js';
import { setIntercept } from './actions.js';
import { attachSuggest } from './filterassist.js';

const rules = () => state.stopRules || { only: false, list: [], passed: 0 };
const plain = (r) => ({ enabled: r.enabled, action: r.action, filter: r.filter });
const live = (action) => rules().list.filter((r) => r.enabled && r.action === action);

/** Intercept holds only what a rule matches. */
export const stopsOnlyMatches = () => rules().only;
/** What it waits for, for texts: "method:POST path:/checkout" or "3 rules". */
export function waitingFor() {
  const l = live('stop');
  return l.length === 1 ? l[0].filter : l.length ? `${l.length} rules` : 'nothing: no rule is on';
}

/** Saves the rules; messages already held that no longer match can be let go from the toast. */
async function saveRules(next, { quiet = false } = {}) {
  const cur = rules();
  const r = { only: next.only ?? cur.only, list: (next.list || cur.list).map(plain) };
  let left;
  try {
    left = await invoke('intercept_rules_set', { rules: r });
  } catch (e) {
    toast(String(e), 'error', 6000);
    return false;
  }
  if (left && !quiet) {
    toast(`${left} held message${left === 1 ? " doesn't" : "s don't"} match the rules`, 'info', 9000, {
      label: left === 1 ? 'Forward it' : 'Forward them', onClick: () => invoke('intercept_forward_unmatched').catch((e) => toast(String(e), 'error')),
    });
  }
  return true;
}

/** Sets everything at once (the guided first run borrows Intercept and gives it back). */
export const swapRules = (r) => {
  const before = { only: rules().only, list: rules().list.map(plain) };
  return saveRules(r, { quiet: true }).then(() => before);
};

export const setOnlyMatches = (only) => saveRules({ only });

// ---------------------------------------------------------------- a rule from a request

const ID = /^(\d+|[0-9a-f]{8}-[0-9a-f-]{27}|(?=[^/]*\d)[0-9a-z_-]{16,})$/i;

/** "method:POST host:shop.test path:/orders/*": this request, whatever its ID. */
export function filterFor({ method, host, path }) {
  const p = (path || '/').split('/').map((s) => (ID.test(s) ? '*' : s)).join('/').replace(/,/g, '*').replace(/"/g, '*');
  // a lone "/" or a trailing one would match far more than this page, so those are written as a pattern
  const where = p === '/' ? 'path:/^\\/$/' : p.endsWith('/') ? `path:${p.slice(0, -1)}` : `path:${p}`;
  return [method && `method:${method}`, host && `host:${host}`, where].filter(Boolean).join(' ');
}

async function addRule(action, filter) {
  // the opposite rule for the same requests would cancel this one
  const list = rules().list.map(plain).map((r) => (r.filter === filter && r.action !== action ? { ...r, enabled: false } : r));
  const have = list.find((r) => r.action === action && r.filter === filter);
  if (have) have.enabled = true;
  else list.push({ enabled: true, action, filter });
  return saveRules({ list, only: action === 'stop' ? true : rules().only });
}

/** Switches Intercept on for requests like this one only. */
export async function stopLike(req) {
  const others = rules().only ? live('stop').length : 0;
  if (!await addRule('stop', filterFor(req))) return;
  if (!state.intercept) await setIntercept(true);
  toast(others ? 'Added: Intercept also waits for this request' : 'Intercept is on and waits for this request. Everything else passes.', 'ok', 5000, { label: 'Show rules', onClick: () => emit('navigate', 'intercept') });
}

export async function neverStopLike(req) {
  if (await addRule('skip', filterFor(req))) toast('Intercept lets requests like this pass', 'ok', 4000, { label: 'Show rules', onClick: () => emit('navigate', 'intercept') });
}

/** The same two entries for every menu that has a request. */
export const stopItems = (req) => [
  { label: 'Stop only requests like this', keywords: 'intercept rule wait hold breakpoint', action: () => stopLike(req) },
  { label: 'Never stop requests like this', keywords: 'intercept rule skip ignore pass', action: () => neverStopLike(req) },
];

// ---------------------------------------------------------------- the strip on the Intercept page

const EXAMPLES = [
  ['Requests that change something', 'stop', 'method:POST,PUT,PATCH,DELETE'],
  ['One page or endpoint…', 'stop', 'path:/checkout'],
  ['A word in the body…', 'stop', 'body:price'],
  ['Logins', 'stop', 'path:/login|signin|oauth|token/'],
  ['File uploads', 'stop', 'has:upload'],
  ['Answers with a server error', 'stop', 'status:5xx'],
];
const NEVER = [
  ['Images, styles and fonts', 'skip', 'is:static'],
  ['Scripts', 'skip', 'ext:js'],
  ['CORS preflights (OPTIONS)', 'skip', 'method:OPTIONS'],
];
// known in History only
const NOT_HERE = /^-?(len|time|after|before|id|comment|note|color):$/;
const FLAGS_HERE = new Set(['static', 'inscope', 'https', 'http', 'query', 'body', 'params', 'upload']);
const allow = (s) => !NOT_HERE.test(s.label) && !(/^-?(is|has):/.test(s.insert) && s.label !== 'is:' && s.label !== 'has:' && !FLAGS_HERE.has(s.label)) && !(/^-?status:/.test(s.insert) && s.label === 'err');

/** `held()` gives the selected held request, or null. */
export function stopStrip({ held }) {
  let editing = null; // index in the list, or -1 for a new rule
  let drawn = '';

  const segBtn = (only, label, title) => h('button', { title, onclick: () => pickMode(only) }, label);
  const all = segBtn(false, 'Everything', 'Every request stops here');
  const some = segBtn(true, 'Only what matches', 'Requests pass until one matches a rule');
  const chips = h('div', { class: 'ir-chips' });
  const passed = h('span', { class: 'ir-passed', title: 'Requests the rules let through since Intercept was switched on' });
  const addBtn = h('button', { class: 'btn ghost sm', onclick: () => addMenu() }, iconEl('plus'), 'Rule');

  async function pickMode(only) {
    if (only === rules().only) return;
    if (await saveRules({ only }) && only && !live('stop').length) open(-1);
  }

  function addMenu() {
    const r = addBtn.getBoundingClientRect();
    const p = held();
    const item = ([label, action, filter]) => ({ label, hint: filter.length < 34 ? filter : '', action: () => open(-1, action, filter) });
    contextMenu(r.left, r.bottom + 4, [
      { label: 'New rule…', action: () => open(-1) },
      ...(p ? [{ sep: true }, { header: 'The held request' }, ...stopItems(p)] : []),
      { sep: true }, { header: 'Stop' }, ...EXAMPLES.map(item),
      { sep: true }, { header: 'Never stop' }, ...NEVER.map(item),
    ]);
  }

  // ---- the editor row
  const action = h('div', { class: 'seg ir-act' });
  const acts = [['stop', 'Stop'], ['skip', 'Never stop']].map(([v, l]) => h('button', { 'data-v': v, onclick: () => { setAct(v); input.focus(); } }, l));
  action.append(...acts);
  let act = 'stop';
  const setAct = (v) => { act = v; acts.forEach((b) => b.classList.toggle('on', b.dataset.v === v)); };
  const input = h('input', { class: 'input hf-input', spellcheck: 'false', autocomplete: 'off', placeholder: 'method:POST path:/checkout body:price', 'aria-label': 'What to look for' });
  const say = h('div', { class: 'ir-say' });
  const ac = attachSuggest(input, { onValue: () => tryIt(), allow, onKey: (e) => {
    if (e.key === 'Enter' && !e.ctrlKey && !e.metaKey) { e.preventDefault(); keep(); } else if (e.key === 'Escape') { e.stopPropagation(); closeEditor(); }
  } });
  input.addEventListener('input', () => { tryIt(); ac.show(); });
  const editor = h('div', { class: 'ir-edit', hidden: true },
    action, h('div', { class: 'hf-wrap' }, input, ac.el),
    h('button', { class: 'btn primary sm', onclick: () => keep() }, 'Save rule'),
    h('button', { class: 'btn ghost sm', onclick: () => closeEditor() }, 'Cancel'),
    say);

  let turn = 0;
  const hint = () => { say.className = 'ir-say'; say.replaceChildren('All words must match. ', h('code', {}, 'method:POST,PUT'), ' means either, ', h('code', {}, '-ext:js'), ' means not. The same words as in the History filter.'); };
  const lookUp = debounce(async () => {
    const mine = ++turn;
    const q = input.value.trim();
    if (!q) return hint();
    let r;
    try { r = await invoke('intercept_rule_try', { filter: q }); } catch (e) { r = { error: String(e) }; }
    if (mine !== turn || editing == null) return;
    input.classList.toggle('err', !!r.error);
    say.className = 'ir-say' + (r.error ? ' bad' : '');
    if (r.error) { say.textContent = r.error; return; }
    const last = r.last[0];
    say.replaceChildren(h('b', {}, r.text),
      r.total ? h('span', {}, ` · matches ${r.count} of ${r.total === 2000 ? 'the last 2,000' : r.total} request${r.total === 1 ? '' : 's'} in History`) : '',
      last ? h('span', { class: 'faint ir-last' }, `, last: ${last[1]}`) : '',
      r.response ? h('span', { class: 'faint' }, ' · looks at the answer, so the request itself goes out first') : '');
  }, 220);
  const tryIt = () => { input.classList.remove('err'); lookUp(); };

  function open(i, a = 'stop', filter = '') {
    const r = i >= 0 ? rules().list[i] : null;
    editing = i;
    setAct(r ? r.action : a);
    input.value = r ? r.filter : filter;
    editor.hidden = false;
    draw(true);
    hint();
    tryIt();
    // the part that is meant to be replaced is selected
    setTimeout(() => { input.focus(); const at = input.value.lastIndexOf(':') + 1; if (!r && filter && !filter.includes(',')) input.setSelectionRange(at, input.value.length); }, 0);
  }

  function closeEditor() {
    editing = null;
    turn++;
    editor.hidden = true;
    ac.close();
    draw(true);
  }

  async function keep() {
    const filter = input.value.trim();
    if (!filter) return closeEditor();
    const list = rules().list.map(plain);
    const fresh = editing < 0;
    if (fresh) {
      const have = list.find((r) => r.action === act && r.filter === filter);
      if (have) have.enabled = true; else list.push({ enabled: true, action: act, filter });
    } else list[editing] = { ...list[editing], action: act, filter };
    // the reason a rule is refused is already under the input
    try { await invoke('intercept_rule_try', { filter }); } catch { return void tryIt(); }
    if (await saveRules({ list, only: fresh && act === 'stop' ? true : rules().only })) closeEditor();
  }

  function remove(i) {
    const before = rules().list.map(plain);
    saveRules({ list: before.filter((_, k) => k !== i) }).then((ok) => ok && toast('Rule removed', 'info', 5000, { label: 'Undo', onClick: () => saveRules({ list: before }, { quiet: true }) }));
    if (editing != null) closeEditor();
  }

  function chip(r, i) {
    const cb = h('input', { type: 'checkbox', title: r.enabled ? 'Switch this rule off' : 'Switch this rule on', onchange: () => saveRules({ list: rules().list.map((x, k) => ({ ...plain(x), enabled: k === i ? cb.checked : x.enabled })) }) });
    cb.checked = r.enabled;
    const unused = r.action === 'stop' && !rules().only;
    return h('div', { class: `ir-chip ${r.action}${r.enabled ? '' : ' off'}${unused ? ' unused' : ''}${r.error ? ' bad' : ''}${editing === i ? ' on' : ''}` },
      cb,
      h('button', { class: 'ir-f', title: `${r.error || (r.action === 'skip' ? 'Never stops: ' : 'Stops: ') + r.text}${unused ? '\nNot used while everything stops' : ''}\nClick to change`, onclick: () => (editing === i ? closeEditor() : open(i)) },
        r.action === 'skip' ? h('span', { class: 'ir-never' }, 'never') : null, h('span', { class: 'mono' }, r.filter)),
      h('span', { class: 'ir-n', title: r.action === 'skip' ? 'Let through by this rule' : 'Stopped by this rule' }),
      h('button', { class: 'ir-x', title: 'Remove this rule', 'aria-label': 'Remove this rule', onclick: () => remove(i) }, iconEl('x')));
  }

  function draw(force = false) {
    const v = rules();
    all.classList.toggle('on', !v.only);
    some.classList.toggle('on', v.only);
    const key = JSON.stringify([v.only, v.list.map((r) => [plain(r), r.error])]);
    // counters change all the time: only their text is touched
    if (force || key !== drawn) {
      drawn = key;
      if (editing != null && editing >= v.list.length) closeEditor();
      chips.replaceChildren(...v.list.map(chip));
      if (v.only && !live('stop').length) chips.append(h('span', { class: 'ir-warn' }, 'No rule is on, so nothing stops'));
    }
    chips.querySelectorAll('.ir-n').forEach((el, i) => { const n = v.list[i]?.hits || 0; el.textContent = n > 9999 ? '9999+' : n || ''; });
    passed.textContent = state.intercept && v.passed ? `${v.passed.toLocaleString('en')} let through` : '';
  }

  on('intercept-rules', () => draw());
  on('intercept-state', () => draw());
  draw(true);
  return h('div', { class: 'ir' },
    h('div', { class: 'ir-row' }, h('span', { class: 'hv-label' }, 'Stops'), h('div', { class: 'seg ir-mode' }, all, some), chips, addBtn, h('div', { class: 'spacer' }), passed),
    editor);
}
