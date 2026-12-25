// Payload helper: describe a filter in words ("quotes are escaped, 40 characters maximum") and get
// payloads that fit it, ready for Intruder. The AI reads the description into rules and writes
// payloads; Belchy checks every one against the rules (payloadhelp.rs). The rules can be corrected
// by hand: the check then runs again at once, without the AI, and so it also filters Belchy's own
// Fuzzer payloads. The last answer is kept, so closing the dialog loses nothing.
import { h, modal, toast, copyText, debounce, formDialog } from './util.js';
import * as es from './emptystate.js';
import { iconEl, icon } from './icons.js';
import { invoke } from './api.js';
import { emit } from './store.js';
import { featureOn } from './edition.js';
import { category } from './fuzzpayloads.js';

const GOALS = [
  ['xss', 'Cross-site scripting (XSS)'],
  ['sqli', 'SQL injection'],
  ['nosqli', 'NoSQL injection'],
  ['cmdi', 'Command injection'],
  ['lfi', 'Path traversal / file read'],
  ['ssti', 'Template injection'],
  ['redirect', 'Open redirect / SSRF'],
  ['crlf', 'Header injection (CRLF)'],
  ['other', 'Something else (say it below)'],
];
const STYLES = [['backslash', 'with \\'], ['double', 'doubled'], ['html', 'as HTML'], ['url', 'as %XX']];
const NO_RULES = { max_len: 0, blocked: [], escaped: [], escape_style: 'backslash', removed: [], removed_repeat: false, only: '', starts_with: '', ends_with: '', case_sensitive: false, notes: [] };

// what the dialog shows; outlives it
const st = {
  goal: 'xss', filter: '', lands: '', withRequest: true,
  rules: { ...NO_RULES }, locked: new Set(),
  ai: [], own: [], off: new Set(), // checked items of the AI and of Belchy's list; payloads the user unticked
  status: 'idle', error: '', ruleError: '', model: '', cached: false, seq: 0,
};
let ui = null; // { render(), rules() } while the dialog is open

const tokens = (t) => t.split(/\s+/).filter(Boolean).map((w) => (/^space$/i.test(w) ? ' ' : /^tab$/i.test(w) ? '\t' : w));
const untokens = (l) => l.map((w) => (w === ' ' ? 'space' : w === '\t' ? 'tab' : w)).join('  ');
const hasRules = () => ['max_len', 'only', 'starts_with', 'ends_with'].some((k) => st.rules[k]) || ['blocked', 'escaped', 'removed'].some((k) => st.rules[k].length);
const picked = () => [...st.ai.filter((i) => i.status === 'fits'), ...st.ai.filter((i) => i.status === 'changed'), ...st.own].filter((i) => !st.off.has(i.payload)).map((i) => i.payload);

/** Runs the check again for everything known: after a rule was edited, or for Belchy's own list. */
async function recheck() {
  const own = (category(st.goal)?.payloads || []).map((p) => [p, '']);
  const ai = st.ai.map((i) => [i.payload, i.note]);
  const my = (st.checkSeq = (st.checkSeq || 0) + 1);
  try {
    const all = await invoke('payload_check', { rules: st.rules, payloads: [...ai, ...own] });
    if (my !== st.checkSeq) return;
    const seen = new Set(ai.map((x) => x[0]));
    st.ai = all.slice(0, ai.length);
    // an escaped or shortened standard payload is rarely worth sending: only the ones that pass as they are
    st.own = hasRules() || ai.length ? all.slice(ai.length).filter((i) => i.status === 'fits' && !seen.has(i.payload)) : [];
    st.ruleError = '';
  } catch (e) {
    if (my !== st.checkSeq) return;
    st.ruleError = String(e);
  }
  ui?.render();
}

async function generate(ctx, fresh) {
  if (st.status === 'loading') return;
  if (st.filter.trim().length < 3 && !st.locked.size) return toast('Describe the filter first, for example: quotes are escaped, 40 characters maximum', 'info', 3500);
  const seq = ++st.seq;
  Object.assign(st, { status: 'loading', error: '' });
  ui?.render();
  try {
    const r = await invoke('payload_generate', {
      ask: { goal: st.goal, filter: st.filter, lands: st.lands, request: st.withRequest ? ctx.request || null : null, target: st.withRequest ? ctx.target || null : null, rules: st.rules, locked: [...st.locked] },
      fresh,
    });
    if (seq !== st.seq) return;
    // a rule edited while the model was working still counts
    const mine = Object.fromEntries([...st.locked].map((k) => [k, st.rules[k]]));
    Object.assign(st, { status: 'ok', rules: { ...r.rules, ...mine }, ai: r.items, model: r.model, cached: r.cached, off: new Set() });
  } catch (e) {
    if (seq !== st.seq) return;
    Object.assign(st, { status: 'error', error: String(e?.message || e) });
  }
  ui?.rules();
  await recheck();
}

/**
 * ctx: { request: text with the insertion point between § marks (or without), target,
 *        insert(payload): puts one payload at that place (optional),
 *        intruder: true when opened from Intruder's payload list }
 */
export function openPayloadHelp(ctx = {}) {
  if (!featureOn('assistant')) return toast('The payload helper is part of the AI assistant (Pro edition)', 'info', 4000);
  const marked = /§[^§]*§/.test(ctx.request || '');

  // ---- left: what is asked
  const goal = h('select', { class: 'select' }, GOALS.map(([v, l]) => h('option', { value: v }, l)));
  goal.value = st.goal;
  goal.addEventListener('change', () => { st.goal = goal.value; st.ai = []; if (st.status !== 'loading') st.status = 'idle'; recheck(); });
  const filter = h('textarea', { class: 'input ph-filter', rows: 4, spellcheck: 'false', placeholder: 'quotes are escaped, 40 characters maximum, “script” is removed' }, st.filter);
  filter.addEventListener('input', () => { st.filter = filter.value; });
  const lands = h('input', { class: 'input', spellcheck: 'false', placeholder: 'optional: inside value="…" of an input tag', value: st.lands });
  lands.addEventListener('input', () => { st.lands = lands.value; });
  const go = h('button', { class: 'btn primary', title: 'Ctrl+Enter', onclick: () => generate(ctx, st.status === 'ok') });
  const reqBox = h('input', { type: 'checkbox' });
  reqBox.checked = st.withRequest;
  reqBox.addEventListener('change', () => { st.withRequest = reqBox.checked; });

  // ---- left: the rules
  const err = h('div', { class: 'ph-err', hidden: true });
  const edited = debounce(recheck, 180);
  const fields = {};
  const field = (key, el, read, write) => {
    fields[key] = () => { write(st.rules[key]); el.classList.toggle('ph-mine', st.locked.has(key)); };
    el.addEventListener(el.tagName === 'SELECT' || el.type === 'checkbox' ? 'change' : 'input', () => {
      st.rules = { ...st.rules, [key]: read() };
      st.locked.add(key);
      el.classList.add('ph-mine');
      clearMine.hidden = false;
      edited();
    });
    return el;
  };
  const textIn = (key, ph, title) => { const i = h('input', { class: 'input sm mono', spellcheck: 'false', placeholder: ph, title }); return field(key, i, () => i.value, (v) => { i.value = v; }); };
  const listIn = (key, ph, title) => { const i = h('input', { class: 'input sm mono', spellcheck: 'false', placeholder: ph, title }); return field(key, i, () => tokens(i.value), (v) => { i.value = untokens(v); }); };
  const check = (key, label, title) => { const i = h('input', { type: 'checkbox' }); field(key, i, () => i.checked, (v) => { i.checked = !!v; }); return h('label', { class: 'ph-check', title }, i, label); };
  const len = h('input', { class: 'input sm mono', type: 'number', min: '0', placeholder: 'no limit' });
  field('max_len', len, () => Math.max(0, Math.floor(+len.value || 0)), (v) => { len.value = v || ''; });
  const style = h('select', { class: 'select sm' }, STYLES.map(([v, l]) => h('option', { value: v }, l)));
  field('escape_style', style, () => style.value, (v) => { style.value = v; });
  const row = (label, ...els) => h('div', { class: 'ph-rule' }, h('span', { class: 'ph-rl' }, label), h('div', { class: 'ph-rv' }, els));
  const clearMine = h('button', { class: 'btn ghost sm', hidden: true, title: 'Forget the rules you typed; the next answer sets them again', onclick: () => { st.locked.clear(); st.rules = { ...NO_RULES }; fillRules(); recheck(); } }, 'Clear');
  const notes = h('div', { class: 'ph-notes faint', hidden: true });
  const fillRules = () => {
    for (const f of Object.values(fields)) f();
    clearMine.hidden = !st.locked.size && !hasRules();
    notes.hidden = !st.rules.notes.length;
    notes.textContent = `Not checked by Belchy: ${st.rules.notes.join('; ')}`;
  };

  const left = h('div', { class: 'ph-left' },
    h('div', { class: 'field' }, h('label', {}, 'Goal'), goal),
    h('div', { class: 'field' }, h('label', {}, 'Describe the filter'), filter),
    h('div', { class: 'field' }, h('label', {}, 'Where your input ends up'), lands),
    ctx.request ? h('label', { class: 'ph-check', title: 'Helps the AI fit the payloads to this place. Cookies and tokens are hidden first.' }, reqBox, marked ? 'Send the request along, with the marked place' : 'Send the request along') : null,
    h('div', { class: 'row' }, go),
    h('div', { class: 'ph-rules' },
      h('div', { class: 'ph-rh' }, h('b', {}, 'Rules every payload is checked against'), h('div', { class: 'spacer' }), clearMine),
      row('Longest', len, check('case_sensitive', 'Exact upper/lower case', 'Off: a blocked or removed word counts in any mix of upper and lower case')),
      row('Blocked', listIn('blocked', '<  script  space', 'Characters or words that get the input refused, separated by spaces. Write “space” for a space.')),
      row('Escaped', listIn('escaped', '\'  "', 'Characters the filter escapes, separated by spaces'), style),
      row('Removed', listIn('removed', 'script', 'Words taken out while the rest passes, separated by spaces'), check('removed_repeat', 'Repeatedly', 'Taken out again until none is left')),
      row('Allowed', textIn('only', 'any character', 'When only some characters are allowed, like a-z0-9 _-')),
      row('Starts / ends', textIn('starts_with', 'starts with', 'The input must begin with this'), textIn('ends_with', 'ends with', 'The input must end with this')),
      err, notes));
  left.addEventListener('keydown', (e) => { if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') { e.preventDefault(); generate(ctx, st.status === 'ok'); } });

  // ---- right: the payloads
  const list = h('div', { class: 'ph-list' });
  const count = h('span', { class: 'dim ph-count' });
  const meta = h('span', { class: 'faint ph-meta' });
  const use = (append) => {
    const lines = picked();
    if (ctx.intruder || !ctx.request) {
      emit('navigate', 'intruder');
      emit(append ? 'intruder:payloads-add' : 'intruder:payloads', lines);
    } else {
      emit('navigate', 'intruder');
      emit('intruder:plan', { target: ctx.target, text: ctx.request, attack: 'sniper', sets: [lines.join('\n')], start: false });
    }
    toast(`${lines.length} payload${lines.length === 1 ? '' : 's'} in Intruder${!ctx.intruder && ctx.request && !marked ? '. Mark the place with § before you start' : ''}`, 'ok', 3200);
    close();
  };
  const saveList = async () => {
    const lines = picked();
    const r = await formDialog('Save as wordlist', [{ key: 'name', label: 'Name', value: `${st.goal}-filter-${lines.length}` }], { ok: 'Save' });
    if (!r?.name.trim()) return;
    try {
      const w = await invoke('wordlist_add', { category: 'payloads', name: r.name.trim(), content: lines.join('\n') + '\n' });
      toast(`Saved wordlist “${w.name}” (${lines.length} lines)`, 'ok', 2600);
    } catch (e) { toast(String(e), 'error', 5000); }
  };
  const addBtn = ctx.intruder ? h('button', { class: 'btn', title: 'Keeps the payloads already in the set', onclick: () => use(true) }, 'Add to the set') : null;
  const useBtn = h('button', { class: 'btn primary', onclick: () => use(false) }, iconEl('crosshair'), ctx.intruder ? 'Replace the set' : ctx.request ? 'Open in Intruder' : 'Use in Intruder');
  const saveBtn = h('button', { class: 'btn', onclick: saveList }, 'Save as wordlist…');
  const copyBtn = h('button', { class: 'btn', onclick: () => copyText(picked().join('\n')) }, iconEl('copy'), 'Copy');
  const foot = h('div', { class: 'ph-foot' }, count, meta, h('div', { class: 'spacer' }), copyBtn, saveBtn, addBtn, useBtn);

  function counts() {
    const n = picked().length;
    count.textContent = `${n} selected`;
    for (const b of [addBtn, useBtn, saveBtn, copyBtn]) if (b) b.disabled = !n;
  }
  function item(i) {
    const cb = h('input', { type: 'checkbox', 'aria-label': 'Use this payload' });
    cb.checked = !st.off.has(i.payload);
    cb.addEventListener('change', () => { if (cb.checked) st.off.delete(i.payload); else st.off.add(i.payload); counts(); });
    return h('label', { class: 'ph-item' }, cb,
      h('div', { class: 'ph-text' }, h('code', {}, i.payload), i.note ? h('div', { class: 'ph-note' }, i.note) : null,
        i.arrives ? h('div', { class: 'ph-arr' }, 'arrives as ', h('code', {}, i.arrives)) : null),
      h('span', { class: 'ph-len', title: 'Length in characters' }, String([...i.payload].length)),
      h('button', { class: 'btn ghost sm icon', title: 'Copy', html: icon('copy'), onclick: (e) => { e.preventDefault(); copyText(i.payload); } }),
      ctx.insert ? h('button', { class: 'btn ghost sm', title: 'Put this payload in the request, encoded for the place it goes', onclick: (e) => { e.preventDefault(); ctx.insert(i.payload); close(); } }, 'Insert') : null);
  }
  const group = (title, hint, items) => (items.length ? [h('div', { class: 'ph-gh' }, h('b', {}, title), ` ${items.length}`, hint ? h('span', { class: 'faint' }, ` · ${hint}`) : null), ...items.map(item)] : []);

  let openDropped = false;
  function render() {
    const loading = st.status === 'loading';
    go.disabled = loading;
    go.replaceChildren(iconEl('spark'), loading ? 'Writing payloads…' : st.status === 'ok' ? 'New payloads' : 'Get payloads');
    err.hidden = !st.ruleError;
    err.textContent = st.ruleError;
    const by = (s) => st.ai.filter((i) => i.status === s);
    const no = by('no');
    const y = list.scrollTop;
    const parts = [];
    if (st.status === 'error') {
      parts.push(h('div', { class: 'cop-msg' }, h('div', { class: 'cop-err' }, st.error),
        /no ai model|assistant page/i.test(st.error) ? h('button', { class: 'btn ghost sm', onclick: () => { close(); emit('navigate', 'assistant'); } }, 'Open Assistant') : null));
    }
    if (loading) parts.push(h('div', { class: 'ph-wait' }, h('div', { class: 'cop-loading' }, h('span', { class: 'cop-dot' }), h('span', { class: 'cop-dot' }), h('span', { class: 'cop-dot' })), h('span', { class: 'faint' }, 'Reading the filter and writing payloads. Each one is checked before you see it.')));
    parts.push(...group('Fit the filter', '', by('fits')),
      ...group('Accepted, but the filter changes them', 'see what arrives', by('changed')),
      ...group('From Belchy’s Fuzzer list', 'fit too', st.own));
    if (no.length) {
      const d = h('details', { class: 'ph-dropped' }, h('summary', {}, `${no.length} dropped because they break a rule`), no.map((i) => h('div', { class: 'ph-no' }, h('code', {}, i.payload), h('span', { class: 'faint' }, i.why))));
      d.open = openDropped;
      d.addEventListener('toggle', () => { openDropped = d.open; });
      parts.push(d);
    }
    if (!parts.length) {
      parts.push(es.note(st.status === 'ok' ? es.done('Nothing fits these rules', 'Loosen a rule on the left, or describe the filter differently.', 'sliders')
        : es.idle('No payloads yet', 'Describe the filter in your own words, then press Get payloads.', 'spark')));
    }
    list.replaceChildren(...parts);
    list.scrollTop = y;
    meta.textContent = st.status === 'ok' && st.model ? `${st.model}${st.cached ? ' · cached' : ''}` : '';
    counts();
  }

  const close = modal({ title: 'Payload helper', width: 1060, body: h('div', { class: 'ph' }, h('div', { class: 'ph-cols' }, left, list), foot), onClose: () => { ui = null; } });
  ui = { render, rules: fillRules };
  fillRules();
  render();
  recheck();
  setTimeout(() => { filter.focus(); filter.select(); }, 40);
}
