// Find and replace inside a request editor: Ctrl+H (and Ctrl+F where a pane has no search field).
// The bar sits above the text, so it never hides a line.
import { h, debounce } from './util.js';
import { icon } from './icons.js';

const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const barOf = new WeakMap(); // editor element → its bar

/** Opens the bar on an editor. `replace`: with the replace row (editable editors only). */
export function openFindBar(ed, { replace = false } = {}) {
  let bar = barOf.get(ed.el);
  if (!bar) barOf.set(ed.el, (bar = createBar(ed)));
  bar.open(replace && !ed.textarea.readOnly);
}

function createBar(ed) {
  const ta = ed.textarea;
  const find = h('input', { placeholder: 'Find', spellcheck: 'false', 'aria-label': 'Find' });
  const repl = h('input', { placeholder: 'Replace with', spellcheck: 'false', 'aria-label': 'Replace with' });
  const count = h('span', { class: 'fb-count' });
  const flag = (label, key, title) => {
    const b = h('button', { class: 'fb-flag', title, 'aria-pressed': 'false', onclick: () => { opts[key] = !opts[key]; search(); find.focus(); } }, label);
    b._key = key;
    return b;
  };
  const opts = { caseSensitive: false, regex: false };
  const flags = [flag('Aa', 'caseSensitive', 'Match upper and lower case'), flag('.*', 'regex', 'Regular expression — $1, $2… in the replacement insert groups')];
  const btn = (ic, title, onclick) => h('button', { class: 'search-btn', title, html: icon(ic), onclick });
  const one = h('button', { class: 'btn sm', title: 'Replace this match and go to the next (Enter)', onclick: () => replaceOne() }, 'Replace');
  const all = h('button', { class: 'btn sm', title: 'Replace every match — Ctrl+Z undoes all of them at once (Alt+Enter)', onclick: () => replaceAll() }, 'Replace all');
  const row2 = h('div', { class: 'fb-row' }, h('div', { class: 'search fb-field' }, repl), one, all);
  const el = h('div', { class: 'fb' },
    h('div', { class: 'fb-row' },
      h('div', { class: 'search fb-field' }, find, ...flags), count,
      btn('left', 'Previous match (Shift+Enter)', () => step(-1)), btn('right', 'Next match (Enter)', () => step(1)), h('span', { class: 'spacer' }), btn('x', 'Close (Esc)', () => close())),
    row2);
  el.hidden = true;
  ed.el.append(el);

  let note = '';
  const show = () => {
    const s = ed.searchState();
    count.classList.toggle('err', !!s.error);
    count.textContent = note || (!find.value ? '' : s.error ? s.error : s.total ? `${s.cur + 1} of ${s.total}` : 'No matches');
    for (const b of flags) { b.classList.toggle('on', opts[b._key]); b.setAttribute('aria-pressed', String(opts[b._key])); }
    one.disabled = all.disabled = !s.total;
  };
  const search = (from = null) => {
    note = '';
    ed.setSearch(find.value, { ...opts, from });
    show();
  };
  const step = (dir) => { note = ''; ed.nextMatch(dir); show(); };
  function replaceOne() {
    note = '';
    const r = ed.replaceMatch(repl.value);
    if (r === 'folded') note = 'Inside a folded part';
    show();
    repl.focus();
  }
  function replaceAll() {
    const { done, folded } = ed.replaceMatches(repl.value);
    note = `${done.toLocaleString()} replaced${folded ? ` · ${folded} in folded parts left` : ''}`;
    show();
    repl.focus();
  }
  function close() {
    el.hidden = true;
    ed.el.classList.remove('has-find', 'has-replace');
    if (!ed.footSearch) ed.setSearch('');
    ta.focus({ preventScroll: true });
  }

  const later = debounce(() => !el.hidden && search(ta.selectionStart), 120);
  find.addEventListener('input', later);
  el.addEventListener('keydown', (e) => {
    const mod = e.ctrlKey || e.metaKey;
    if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); close(); }
    else if (e.key === 'Enter' && !mod && e.target.tagName === 'INPUT') {
      e.preventDefault();
      e.stopPropagation();
      if (e.altKey) { if (!row2.hidden && !all.disabled) replaceAll(); }
      else if (e.target === repl) { if (!one.disabled) replaceOne(); }
      else step(e.shiftKey ? -1 : 1);
    } else if (mod && !e.altKey && !e.shiftKey && /^[fh]$/i.test(e.key)) {
      e.preventDefault();
      e.stopPropagation();
      if (e.key.toLowerCase() === 'h' && !ta.readOnly) { rows(true); repl.focus(); } else { find.focus(); find.select(); }
    }
  });
  // typing in the request, a new request, or the pane's own search field: keep the counter right
  ta.addEventListener('input', () => { if (!el.hidden) { note = ''; show(); } });
  ed.onValueSet(() => { if (!el.hidden) { note = ''; show(); } });
  ed.onSearch((s) => {
    if (el.hidden) return;
    if (document.activeElement !== find) find.value = s.term;
    opts.caseSensitive = s.caseSensitive;
    opts.regex = s.regex;
    show();
  });

  function rows(withReplace) {
    row2.hidden = !withReplace;
    ed.el.classList.add('has-find');
    ed.el.classList.toggle('has-replace', withReplace);
  }
  return {
    open(withReplace) {
      const s = ed.searchState();
      const sel = ta.value.slice(ta.selectionStart, ta.selectionEnd);
      opts.caseSensitive = s.caseSensitive;
      opts.regex = s.regex;
      if (sel && sel.length <= 300 && !sel.includes('\n')) find.value = opts.regex ? escapeRe(sel) : sel;
      else if (s.term) find.value = s.term;
      el.hidden = false;
      rows(withReplace);
      search(ta.selectionStart);
      (withReplace && find.value ? repl : find).focus();
      (withReplace && find.value ? repl : find).select();
    },
  };
}

/** $1…$99, $&, $$, \n, \t and \\ in the replacement of a regular expression. */
export function expandReplacement(repl, m) {
  return repl.replace(/\$(\$|&|\d{1,2})|\\([nt\\])/g, (all, g, esc) => {
    if (esc) return esc === 'n' ? '\n' : esc === 't' ? '\t' : '\\';
    if (g === '$') return '$';
    if (g === '&') return m[0];
    // $12 is group 12 when there is one, otherwise group 1 followed by "2"
    if (+g > 0 && +g < m.length) return m[+g] ?? '';
    if (g.length === 2 && +g[0] > 0 && +g[0] < m.length) return (m[+g[0]] ?? '') + g[1];
    return all;
  });
}
