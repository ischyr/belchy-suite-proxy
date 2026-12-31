// Autocomplete for the filter language (hfilter.js): the History search box and the Intercept rules
// share it. `attachSuggest` adds the list and its keys to an input; `historyFacts` gives it the
// hosts, methods and parameters seen in this project.
import { h } from './util.js';
import { state } from './store.js';
import { suggest } from './hfilter.js';

let facts = null;
let factsAt = -1;

/** Values seen in History, most frequent first (recounted when rows were added or removed). */
export function historyFacts() {
  if (facts && factsAt === state.rows.length) return facts;
  const tally = (fn) => { const m = new Map(); for (const r of state.rows) for (const v of [].concat(fn(r) || [])) if (v) m.set(v, (m.get(v) || 0) + 1); return [...m.entries()].sort((a, b) => b[1] - a[1]).map(([v]) => v); };
  facts = {
    hosts: tally((r) => r.host).slice(0, 40),
    methods: tally((r) => r.method),
    statuses: tally((r) => (r.status ? String(r.status) : null)).slice(0, 12),
    params: tally((r) => [...(r.query ? r.query.split('&').map((p) => p.split('=')[0]) : []), ...(r.body_params || [])]).slice(0, 80),
    mimes: tally((r) => r.mime).slice(0, 20),
    exts: tally((r) => r.ext).slice(0, 20),
    colors: tally((r) => r.highlight),
  };
  factsAt = state.rows.length;
  return facts;
}

/**
 * Adds suggestions to `input`. `onValue(text)` runs when one is taken, `allow(suggestion)` can leave
 * some out, `onKey(e)` gets the keys while the list is closed. Returns { el, show, close }: put `el`
 * next to the input inside a .hf-wrap and call `show` on input.
 */
export function attachSuggest(input, { onValue, allow = null, onKey = null }) {
  const el = h('div', { class: 'hf-ac', hidden: true });
  let list = [];
  let sel = -1;
  const close = () => { el.hidden = true; list = []; sel = -1; };
  const accept = (sg) => {
    const q = input.value;
    const after = q.slice(sg.end);
    let ins = sg.insert;
    if (ins.endsWith(' ') && /^\s/.test(after)) ins = ins.slice(0, -1);
    const v = q.slice(0, sg.start) + ins + after;
    input.value = v;
    const caret = sg.start + ins.length;
    input.setSelectionRange(caret, caret);
    onValue(v);
    if (sg.keepOpen) show(); else close();
  };
  function show() {
    list = suggest(input.value, input.selectionStart ?? input.value.length, historyFacts());
    if (allow) list = list.filter(allow);
    sel = -1;
    if (!list.length || document.activeElement !== input) return close();
    el.replaceChildren(...list.map((sg, i) => {
      const it = h('div', { class: 'hf-ac-item', 'data-i': i }, h('span', { class: 'hf-ac-l mono' }, sg.label), sg.hint ? h('span', { class: 'hf-ac-h' }, sg.hint) : null);
      it.addEventListener('mousedown', (e) => { e.preventDefault(); accept(sg); });
      return it;
    }));
    el.hidden = false;
  }
  const mark = () => el.querySelectorAll('.hf-ac-item').forEach((x, i) => x.classList.toggle('on', i === sel));
  input.addEventListener('keydown', (e) => {
    if (el.hidden) { onKey?.(e); return; }
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      sel = (sel + (e.key === 'ArrowDown' ? 1 : -1) + list.length) % list.length;
      mark();
    } else if (e.key === 'Tab' || (e.key === 'Enter' && sel >= 0)) {
      e.preventDefault();
      accept(list[Math.max(0, sel)]);
    } else if (e.key === 'Escape') {
      e.stopPropagation();
      close();
    } else onKey?.(e);
  });
  input.addEventListener('click', show);
  input.addEventListener('blur', () => setTimeout(close, 120));
  return { el, show, close };
}
