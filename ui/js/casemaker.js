// Test cases from what you just did: record a feature while you use it in the browser (or select its
// requests in History), look over which requests belong to it, and let the AI write what to try on it.
// The cases themselves are on the Test cases page (views/testcases.js); the work is in testcases.rs.
import { h, toast, modal, statusClass, throttle, confirmDialog } from './util.js';
import { iconEl } from './icons.js';
import { invoke, listen } from './api.js';
import { on, emit, state } from './store.js';
import { methodHtml, plural } from './apictx.js';
import { featureOn } from './edition.js';

const MAX = 25; // requests of one feature (testcases.rs › MAX_STEPS)
const LOOK = 3000;

const watchers = new Set();
/** Calls `fn` when a recording or the AI's work starts, moves on or ends. */
export const onMaker = (fn) => { watchers.add(fn); };
const changed = () => { chip(); for (const fn of watchers) fn(); };

// ---------------------------------------------------------------- recording

let rec = null; // { after: last id before it began, at }

export const recording = () => (rec ? { ...rec, ids: recorded() } : null);
const recorded = () => { const out = []; for (let i = state.rows.length - 1; i >= 0 && state.rows[i].id > rec.after; i--) out.push(state.rows[i].id); return out.reverse(); };

const usable = () => {
  if (featureOn('assistant')) return true;
  toast('Test cases need the AI features of the Pro edition', 'info', 4000);
  return false;
};

export function startRecording() {
  if (rec || !usable()) return;
  rec = { after: state.rows.at(-1)?.id ?? 0, at: Date.now() };
  changed();
  toast('Recording. Use the feature in the browser once, the way a normal user would. Then press Stop in the bar at the bottom.', 'info', 7000);
}

export async function stopRecording() {
  if (!rec) return;
  const was = rec;
  const ids = recorded();
  if (!ids.length) {
    if (await confirmDialog('Nothing was recorded yet', 'No request came through the proxy since you started. Check that the browser uses Belchy as its proxy.', { ok: 'Stop recording' })) { rec = null; changed(); }
    return;
  }
  rec = null;
  changed();
  reviewCases(ids, { resume: () => { rec = was; changed(); } });
}

const chip = throttle(() => {
  const el = document.getElementById('sb-rec');
  if (!el) return;
  el.hidden = !rec;
  if (!rec) return;
  const n = recorded().length;
  el.replaceChildren(h('span', { class: 'tcs-dot' }), h('span', {}, `Recording a feature · ${plural(n, 'request')}`), h('b', {}, 'Stop'));
}, 250);

export function initCaseMaker() {
  document.getElementById('sb-rec')?.addEventListener('click', stopRecording);
  on('history', () => { if (rec) changed(); });
  on('history-cleared', () => { if (rec) changed(); });
  // another project counts its requests from 1 again
  listen('project:changed', () => { if (rec) { rec = null; changed(); } });
}

// ---------------------------------------------------------------- the AI's work

let busy = null; // { run, set (null = a new one), name, at }
export const working = () => busy;
export const stopWork = () => busy && invoke('cases_stop', { run: busy.run });

/** Runs one of the two AI commands. `then` gets its result. */
async function work(cmd, args, about, then) {
  if (busy) return toast('Test cases are being written already', 'info');
  busy = { run: Date.now(), ...about, at: Date.now() };
  changed();
  try {
    const out = await invoke(cmd, { run: busy.run, ...args });
    busy = null;
    changed();
    then(out);
  } catch (e) {
    busy = null;
    changed();
    if (String(e) !== 'Stopped') toast(String(e), 'error', 9000, about.retry ? { label: 'Try again', onClick: about.retry } : undefined);
  }
}

const open = (id) => { emit('navigate', 'testcases'); emit('cases:open', id); };

function write(ids, name, hint) {
  const again = () => write(ids, name, hint);
  work('cases_make', { name, hint, ids }, { set: null, name: name || 'the feature', n: ids.length, retry: again }, (id) => {
    emit('cases:made', id);
    if (!document.getElementById('view-testcases').classList.contains('active')) toast(`The test cases${name ? ` for “${name}”` : ''} are ready`, 'ok', 9000, { label: 'Open', onClick: () => open(id) });
  });
}

export function writeMore(set, wish) {
  work('cases_more', { set: set.id, wish }, { set: set.id, name: set.name, n: set.steps.length, retry: () => writeMore(set, wish) }, (n) => {
    toast(n ? `${plural(n, 'new test case')} added` : 'No new test case came back', n ? 'ok' : 'info', 3500);
    emit('cases:made', set.id);
  });
}

export async function agentModel() {
  const [provider, model] = (await invoke('assistant_config').catch(() => null))?.resolved?.agent || [];
  return model ? `${provider} · ${model}` : null;
}

// ---------------------------------------------------------------- which requests belong to it

const short = (u) => u.replace(/^[a-z]+:\/\//i, '');

/** Shows the requests, lets the user correct the choice, and starts the AI. */
export async function reviewCases(ids, { resume = null } = {}) {
  if (!usable()) return;
  if (ids.length > LOOK) toast(`Only the last ${LOOK.toLocaleString()} requests are looked at`, 'info', 4000);
  let picks;
  let model;
  try {
    [picks, model] = await Promise.all([invoke('cases_pick', { ids }), agentModel()]);
  } catch (e) { return toast(String(e), 'error', 6000); }
  if (!picks.length) return toast('These requests are no longer in History', 'warn', 4000);

  const name = h('input', { class: 'input', placeholder: 'For example: Invite a colleague. Leave it empty and the AI names it.', spellcheck: 'false', maxlength: '80' });
  const hint = h('textarea', { class: 'textarea tcs-hint', rows: '2', placeholder: 'Anything the requests don’t show. For example: only managers should be able to do this, and each invitation works once.', spellcheck: 'true' });
  const countEl = h('span', { class: 'tcs-count' });
  const listEl = h('div', { class: 'tcs-picks', role: 'group', 'aria-label': 'Requests' });
  const out = picks.filter((p) => !p.on);
  let all = out.length === picks.length || picks.length <= 12;
  const more = h('button', { class: 'btn ghost sm', onclick: () => { all = !all; render(); } });
  const go = h('button', { class: 'btn primary' }, iconEl('spark'), 'Write test cases');
  const hosts = new Set(picks.map((p) => short(p.url).split('/')[0]));
  const unscoped = !(state.settings.scope || []).some((s) => s.trim() && !/^[!-]/.test(s.trim()));

  function count() {
    const n = picks.filter((p) => p.on).length;
    countEl.textContent = `${n} of ${plural(picks.length, 'request')} chosen${n > MAX ? `, at most ${MAX} fit` : ''}`;
    countEl.classList.toggle('bad', n > MAX);
    go.disabled = !n || n > MAX || !model;
  }
  function render() {
    const top = listEl.scrollTop;
    listEl.replaceChildren(...picks.filter((p) => all || p.on || p.touched).map((p) => {
      const box = h('input', { type: 'checkbox', disabled: !p.can, onchange: () => { p.on = box.checked; p.touched = true; el.classList.toggle('off', !p.on); count(); } });
      box.checked = p.on;
      const url = short(p.url);
      const el = h('label', { class: 'tcs-pick' + (p.on ? '' : ' off') + (p.can ? '' : ' no'), title: p.url }, box,
        h('span', { html: methodHtml(p.method) }), h('span', { class: 'tcs-pick-u mono' }, hosts.size > 1 ? url : url.slice(url.indexOf('/')) || '/'),
        p.why ? h('span', { class: 'faint' }, p.why) : null,
        p.status ? h('span', { class: 'mono ' + statusClass(p.status) }, String(p.status)) : h('span', { class: 'faint' }, '–'));
      return el;
    }));
    listEl.scrollTop = top;
    more.hidden = !out.length || out.length === picks.length;
    more.textContent = all ? 'Hide what was left out' : `Show ${out.length} left out`;
    count();
  }
  render();

  const goes = model
    ? h('div', { class: 'tcs-goes' }, iconEl('lock'), h('span', {}, `The chosen requests and the start of their answers go to ${model}. Cookies, tokens and passwords are hidden.`))
    : h('div', { class: 'tcs-goes bad' }, iconEl('alert'), h('span', {}, 'No AI model is set up for agent jobs yet.'), h('button', { class: 'btn sm', onclick: () => { close(); emit('navigate', 'assistant'); } }, 'Set one up'));
  const body = h('div', { class: 'tcs-review' },
    h('div', { class: 'field' }, h('label', {}, 'Feature'), name),
    h('div', { class: 'field' }, h('label', {}, 'Which rules should it keep? (optional)'), hint),
    h('div', { class: 'tcs-picks-h' }, h('label', {}, 'Requests'), countEl, h('div', { class: 'spacer' }), more),
    listEl,
    unscoped && hosts.size > 1 ? h('div', { class: 'tcs-goes' }, iconEl('scope'), h('span', {}, 'No scope is set, so other sites may be among them. Untick what doesn’t belong to the target.')) : null,
    goes);
  let close = () => {};
  const actions = [
    ...(resume ? [{ label: 'Keep recording', cls: 'ghost', action: (c) => { c(); resume(); } }] : []),
    { label: 'Cancel', action: (c) => c() }];
  close = modal({ title: 'Test cases for this feature', width: 760, body, actions });
  const foot = body.closest('.modal').querySelector('.modal-foot');
  foot.append(go);
  const start = () => {
    if (go.disabled) return;
    if (busy) return toast('Test cases are being written already', 'info');
    close();
    emit('navigate', 'testcases');
    write(picks.filter((p) => p.on).map((p) => p.entry), name.value.trim(), hint.value.trim());
  };
  go.addEventListener('click', start);
  name.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); start(); } });
  setTimeout(() => name.focus(), 40);
}

/** The menu item for one request or several selected ones. */
export function casesItem(ids, label = 'Write test cases for this request…') {
  const ai = featureOn('assistant');
  const many = ids.length > LOOK;
  return { label, disabled: !ai || many, hint: !ai ? 'Pro' : many ? `up to ${LOOK.toLocaleString()}` : '', keywords: 'ai test cases feature what to try business logic ideas', action: () => reviewCases(ids) };
}

