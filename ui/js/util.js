import { icon, iconEl } from './icons.js';
import { invoke } from './api.js';

export const $ = (sel, root = document) => root.querySelector(sel);

/** Tiny DOM builder. Text children are always inserted as text (never HTML). */
export function h(tag, attrs = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k === 'text') el.textContent = v;
    else if (k === 'html') el.innerHTML = v; // only ever used with trusted/escaped markup
    else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2).toLowerCase(), v);
    else if (k === 'style' && typeof v === 'object') for (const [p, x] of Object.entries(v)) p.startsWith('--') ? el.style.setProperty(p, x) : (el.style[p] = x);
    else if (k === 'value') el.value = v;
    else if (v === true) el.setAttribute(k, '');
    else el.setAttribute(k, v);
  }
  for (const c of children.flat(Infinity)) {
    if (c == null || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

const ESC = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
export const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ESC[c]);

export function fmtBytes(n) {
  if (n == null) return '';
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(2)} MB`;
}

/** Card columns that use the whole width: as many columns of at least `min` px as fit, each item
 *  in the shortest one so far (reading order stays roughly row by row). `el.set(items)` fills it. */
export function masonry({ min = 540, max = 4, gap = 12, cls = '' } = {}) {
  const el = h('div', { class: `masonry ${cls}`.trim() });
  let items = [];
  let width = 0;
  let n = 0;
  const layout = () => {
    const want = Math.max(1, Math.min(max, items.length || 1, Math.floor((width + gap) / (min + gap))));
    if (want === n) return;
    n = want;
    const cols = Array.from({ length: n }, () => h('div', { class: 'masonry-col' }));
    cols[0].append(...items);
    el.replaceChildren(...cols);
    if (n === 1) return;
    // measured in one layout pass, then dealt out
    const hs = items.map((it) => it.offsetHeight);
    const tall = new Array(n).fill(0);
    items.forEach((it, j) => {
      const i = tall.indexOf(Math.min(...tall));
      cols[i].append(it);
      tall[i] += hs[j] + gap;
    });
  };
  new ResizeObserver((entries) => {
    const w = entries[entries.length - 1].contentRect.width;
    if (!w) return;
    width = w;
    layout();
  }).observe(el);
  el.set = (list) => {
    items = list.filter(Boolean);
    n = 0;
    if (width) layout();
    else el.replaceChildren(...items); // laid out by the observer before the first paint
    return el;
  };
  return el;
}

export function debounce(fn, ms) {
  let t;
  return (...a) => {
    clearTimeout(t);
    t = setTimeout(() => fn(...a), ms);
  };
}

/** Runs fn at most once per `ms`, always delivering the trailing call. */
export function throttle(fn, ms) {
  let last = 0;
  let timer = null;
  return (...a) => {
    const now = Date.now();
    const wait = ms - (now - last);
    if (wait <= 0) {
      last = now;
      fn(...a);
    } else if (!timer) {
      timer = setTimeout(() => {
        timer = null;
        last = Date.now();
        fn(...a);
      }, wait);
    }
  };
}

export function store(key, fallback) {
  try {
    const v = localStorage.getItem('belchy.' + key);
    return v == null ? fallback : JSON.parse(v);
  } catch {
    return fallback;
  }
}

export function save(key, value) {
  try {
    localStorage.setItem('belchy.' + key, JSON.stringify(value));
  } catch {
    /* storage unavailable */
  }
}

/** Copies via the native clipboard (works on WebKitGTK/Linux too), falling back to the web API. */
export async function copyText(text) {
  try {
    await invoke('clipboard_write', { text });
    toast('Copied to clipboard', 'ok');
  } catch (e1) {
    try {
      await navigator.clipboard.writeText(text);
      toast('Copied to clipboard', 'ok');
    } catch (e2) {
      toast('Copy failed: ' + (e1 || e2), 'error');
    }
  }
}

const TEXT_INPUTS = new Set(['text', 'search', 'url', 'email', 'number', 'password', 'tel', '']);

/** True for elements that should get the text-editing context menu. */
export function isTextField(el) {
  if (!el) return false;
  if (el.tagName === 'TEXTAREA') return true;
  return el.tagName === 'INPUT' && TEXT_INPUTS.has((el.getAttribute('type') || '').toLowerCase());
}

/**
 * Belchy's own right-click menu for plain text fields (replaces the WebView menu, which
 * exposes "Inspect"/DevTools). Undo/redo/cut go through execCommand so Ctrl+Z history is kept.
 */
export function textFieldMenu(e, el) {
  const ro = el.readOnly || el.disabled;
  let sel = '';
  try {
    sel = el.value.slice(el.selectionStart, el.selectionEnd);
  } catch {
    /* number inputs have no selection API */
  }
  const run = (cmd, arg) => {
    el.focus();
    document.execCommand(cmd, false, arg);
  };
  contextMenu(e.clientX, e.clientY, [
    { label: 'Undo', hint: 'Ctrl+Z', disabled: ro, action: () => run('undo') },
    { label: 'Redo', hint: 'Ctrl+Y', disabled: ro, action: () => run('redo') },
    { sep: true },
    { label: 'Cut', hint: 'Ctrl+X', disabled: ro || !sel, action: async () => { await copyText(sel); run('delete'); } },
    { label: 'Copy', hint: 'Ctrl+C', disabled: !sel, action: () => copyText(sel) },
    { label: 'Paste', hint: 'Ctrl+V', disabled: ro, action: async () => {
      try { run('insertText', await readClipboard()); } catch (err) { toast('Clipboard unavailable: ' + err, 'error'); }
    } },
    { label: 'Delete', disabled: ro || !sel, action: () => run('delete') },
    { sep: true },
    { label: 'Select all', hint: 'Ctrl+A', action: () => { el.focus(); el.select(); } },
  ]);
}

/**
 * Global guard: never show the WebView's own context menu (it contains Inspect / DevTools)
 * and block the DevTools shortcuts. Text fields get Belchy's menu instead.
 */
export function installChromeGuards() {
  addEventListener('contextmenu', (e) => {
    e.preventDefault();
    const field = e.target.closest ? e.target.closest('textarea, input') : null;
    if (isTextField(field)) textFieldMenu(e, field);
  });
  addEventListener('keydown', (e) => {
    const k = e.key.toLowerCase();
    const devtools = e.key === 'F12' || ((e.ctrlKey || e.metaKey) && e.shiftKey && (k === 'j' || k === 'c'));
    if (devtools) {
      e.preventDefault();
      e.stopPropagation();
    }
  }, true);
}

/** Reads text from the native clipboard, falling back to the web API. Throws if unavailable. */
export async function readClipboard() {
  try {
    return await invoke('clipboard_read');
  } catch {
    return await navigator.clipboard.readText();
  }
}

/** `action` = { label, onClick } adds a button to the toast (e.g. "Open"). */
export function toast(msg, kind = 'info', ms = 3800, action = null) {
  const leave = () => {
    if (el.classList.contains('leaving')) return;
    el.classList.add('leaving');
    setTimeout(() => el.remove(), 230);
  };
  const el = h('div', { class: `toast ${kind}${action ? ' has-action' : ''}` }, h('span', { class: 'toast-msg' }, msg),
    action ? h('button', { class: 'toast-action', onclick: () => { action.onClick(); leave(); } }, action.label) : null);
  document.getElementById('toasts').append(el);
  setTimeout(leave, ms);
}

export function btn(label, { icon: ic, cls = '', title, onclick } = {}) {
  return h('button', { class: `btn ${cls}`, title, onclick }, ic ? iconEl(ic) : null, label || null);
}

export function toggleSwitch(label, value, onChange) {
  const input = h('input', { type: 'checkbox' });
  input.checked = !!value;
  input.addEventListener('change', () => onChange(input.checked));
  const el = h('label', { class: 'switch' }, input, h('span', { class: 'track' }), label);
  el.set = (v) => (input.checked = !!v);
  el.get = () => input.checked;
  return el;
}

// ---------------------------------------------------------------- context menu
// items: { label, hint, action, danger, disabled, checked, swatch, submenu: [...] } | { sep: true } | { header }
let openMenus = [];
function dismiss(menu) {
  menu.classList.add('closing');
  setTimeout(() => menu.remove(), 110);
}
export function closeMenu() {
  openMenus.forEach(dismiss);
  openMenus = [];
}
function closeFrom(level) {
  while (openMenus.length > level) dismiss(openMenus.pop());
}
function buildMenu(items, level) {
  const menu = h('div', { class: 'ctx' });
  let lastSep = true;
  for (const it of items) {
    if (!it) continue;
    if (it.sep) {
      if (!lastSep) menu.append(h('div', { class: 'ctx-sep' }));
      lastSep = true;
      continue;
    }
    lastSep = false;
    if (it.header) {
      menu.append(h('div', { class: 'ctx-header', title: it.header }, it.header));
      continue;
    }
    const el = h(
      'div',
      { class: 'ctx-item' + (it.danger ? ' danger' : '') + (it.disabled ? ' disabled' : '') },
      it.checked !== undefined ? h('span', { class: 'ctx-check' }, it.checked ? '✓' : '') : null,
      it.swatch ? h('span', { class: 'ctx-swatch', style: { background: it.swatch } }) : null,
      h('span', { class: 'ctx-label' }, it.label),
      it.hint ? h('span', { class: 'hint' }, it.hint) : null,
      it.submenu ? h('span', { class: 'ctx-arrow', html: icon('chevron') }) : null,
    );
    el.addEventListener('mouseenter', () => {
      closeFrom(level + 1);
      if (it.submenu && !it.disabled) {
        const r = el.getBoundingClientRect();
        openAt(it.submenu, r.right - 3, r.top - 6, level + 1, r.left);
      }
    });
    if (!it.submenu && !it.disabled) {
      el.addEventListener('click', () => {
        closeMenu();
        it.action();
      });
    }
    menu.append(el);
  }
  if (menu.lastChild && menu.lastChild.classList.contains('ctx-sep')) menu.lastChild.remove();
  return menu;
}
function openAt(items, x, y, level, flipX = null) {
  const menu = buildMenu(items, level);
  document.body.append(menu);
  const margin = 8;
  // measure the natural size: maxHeight:none lifts the CSS cap, and offset* ignore the open
  // animation's transform (unlike getBoundingClientRect), so these are the true dimensions.
  menu.style.maxHeight = 'none';
  const w = menu.offsetWidth;
  const h = menu.offsetHeight;
  let left = x;
  if (left + w > innerWidth - margin) left = flipX != null ? flipX - w + 3 : innerWidth - w - margin;
  menu.style.left = Math.max(margin, left) + 'px';
  // clamp the top on screen; when the menu is taller than that, cap its height so it scrolls
  // inside itself instead of running off the bottom of the window.
  const top = Math.max(margin, Math.min(y, innerHeight - h - margin));
  menu.style.top = top + 'px';
  menu.style.maxHeight = innerHeight - top - margin + 'px';
  // a menu that scrolls is wider by its scrollbar
  const over = Math.max(margin, left) + menu.offsetWidth - (innerWidth - margin);
  if (over > 0) menu.style.left = Math.max(margin, left - over) + 'px';
  openMenus.push(menu);
}
export function contextMenu(x, y, items) {
  closeMenu();
  openAt(items, x, y, 0);
}
addEventListener('mousedown', (e) => {
  if (openMenus.length && !openMenus.some((m) => m.contains(e.target))) closeMenu();
});
addEventListener('blur', closeMenu);
addEventListener('keydown', (e) => e.key === 'Escape' && closeMenu());

// ---------------------------------------------------------------- modal
export function modal({ title, body, actions = [], width = 640, onClose = null }) {
  const overlay = h('div', { class: 'modal-overlay' });
  let closed = false;
  const close = () => {
    if (closed) return;
    closed = true;
    if (onClose) try { onClose(); } catch { /* ignore */ }
    removeEventListener('keydown', onKey, true);
    overlay.classList.add('closing');
    setTimeout(() => overlay.remove(), 190);
  };
  const onKey = (e) => {
    if (e.key === 'Escape') {
      e.stopPropagation();
      close();
    }
  };
  const foot = actions.length
    ? h(
        'div',
        { class: 'modal-foot' },
        actions.map((a) =>
          h('button', { class: `btn ${a.cls || ''}`, onclick: () => a.action(close) }, a.label),
        ),
      )
    : null;
  const box = h(
    'div',
    { class: 'modal', style: { width: width + 'px' } },
    h(
      'div',
      { class: 'modal-head' },
      h('div', { class: 'modal-title' }, title),
      h('div', { class: 'spacer' }),
      h('button', { class: 'btn ghost icon', onclick: close, html: icon('x') }),
    ),
    h('div', { class: 'modal-body' }, body),
    foot,
  );
  overlay.append(box);
  overlay.addEventListener('mousedown', (e) => e.target === overlay && close());
  addEventListener('keydown', onKey, true);
  document.getElementById('overlay-root').append(overlay);
  return close;
}

export function confirmDialog(title, message, { ok = 'Confirm', danger = false } = {}) {
  return new Promise((resolve) => {
    let done = false;
    const finish = (v, close) => {
      if (!done) {
        done = true;
        resolve(v);
      }
      close();
    };
    modal({
      title,
      width: 460,
      onClose: () => { if (!done) { done = true; resolve(false); } },
      body: h('div', { class: 'dim', style: { whiteSpace: 'pre-wrap' } }, message),
      actions: [
        { label: 'Cancel', action: (c) => finish(false, c) },
        { label: ok, cls: danger ? 'danger' : 'primary', action: (c) => finish(true, c) },
      ],
    });
  });
}

/** fields: [{key, label, value, type}] → resolves to object or null */
export function formDialog(title, fields, { ok = 'OK' } = {}) {
  return new Promise((resolve) => {
    const inputs = {};
    const body = h(
      'div',
      { class: 'form-grid' },
      fields.map((f) => {
        const input = f.type === 'textarea'
          ? h('textarea', { class: 'input', rows: 6, spellcheck: 'false' }, f.value ?? '')
          : h('input', { class: 'input', type: f.type || 'text', value: f.value ?? '' });
        inputs[f.key] = input;
        return h('div', { class: 'field' }, h('label', {}, f.label), input);
      }),
    );
    let done = false;
    const submit = (c) => {
      done = true;
      const out = {};
      for (const f of fields) out[f.key] = inputs[f.key].value;
      resolve(out);
      c();
    };
    const close = modal({
      title,
      width: 520,
      body,
      onClose: () => { if (!done) { done = true; resolve(null); } },
      actions: [
        { label: 'Cancel', action: (c) => c() },
        { label: ok, cls: 'primary', action: submit },
      ],
    });
    for (const input of Object.values(inputs)) input.addEventListener('keydown', (e) => { if (e.key === 'Enter' && (input.tagName !== 'TEXTAREA' || e.ctrlKey)) { e.preventDefault(); submit(close); } });
    setTimeout(() => Object.values(inputs)[0]?.focus(), 30);
  });
}

// ---------------------------------------------------------------- split panes
export function split([a, b], { dir = 'h', key = null, initial = 0.5, min = 90 } = {}) {
  const wrapA = h('div', { class: 'split-pane' }, a);
  const wrapB = h('div', { class: 'split-pane' }, b);
  const gutter = h('div', { class: 'split-gutter' });
  const el = h('div', { class: `split split-${dir}` }, wrapA, gutter, wrapB);
  let ratio = key ? store('split.' + key, initial) : initial;
  const apply = () => (wrapA.style.flex = `0 0 calc(${(ratio * 100).toFixed(3)}% - 5px)`);
  apply();
  gutter.addEventListener('mousedown', (e) => {
    e.preventDefault();
    // on a narrow page two columns stand below each other (styles.css)
    const dir = getComputedStyle(el).flexDirection === 'row' ? 'h' : 'v';
    const rect = el.getBoundingClientRect();
    const total = dir === 'h' ? rect.width : rect.height;
    document.body.classList.add(dir === 'h' ? 'resizing-h' : 'resizing-v');
    // coalesce resizing to one layout per frame so dragging the divider stays smooth
    let raf = 0;
    const move = (ev) => {
      const pos = dir === 'h' ? ev.clientX - rect.left : ev.clientY - rect.top;
      ratio = Math.min(1 - min / total, Math.max(min / total, pos / total));
      if (!raf) raf = requestAnimationFrame(() => { raf = 0; apply(); });
    };
    const up = () => {
      if (raf) cancelAnimationFrame(raf);
      apply();
      document.body.classList.remove('resizing-h', 'resizing-v');
      removeEventListener('mousemove', move);
      removeEventListener('mouseup', up);
      if (key) save('split.' + key, ratio);
    };
    addEventListener('mousemove', move);
    addEventListener('mouseup', up);
  });
  return el;
}

/** Normalize raw message text for display/editing (CRLF → LF). */
export const toEditorText = (s) => (s || '').replace(/\r\n/g, '\n');

export function statusClass(s) {
  if (!s) return '';
  return 'st-' + Math.floor(s / 100);
}

export function hostLabel(r) {
  const def = r.tls ? 443 : 80;
  const host = r.host.includes(':') ? `[${r.host}]` : r.host;
  return r.port === def ? host : `${host}:${r.port}`;
}

export function originOf(t) {
  return `${t.tls ? 'https' : 'http'}://${hostLabel(t)}`;
}

/** Parses "https://host:port/..." into a target, or null. */
export function parseUrlTarget(s) {
  const m = /^(https?):\/\/(\[[^\]]+\]|[^/:?#]+)(?::(\d+))?/i.exec(s.trim());
  if (!m) return null;
  const tls = m[1].toLowerCase() === 'https';
  return { tls, host: m[2].replace(/^\[|\]$/g, ''), port: m[3] ? +m[3] : tls ? 443 : 80 };
}

// ---------------------------------------------------------------------------- reflections
//
// Finds where user-controlled request input (query, body and cookie values) is echoed back
// in a response — the first thing you look for when hunting reflected XSS, open redirects,
// header injection, cache poisoning, etc.

const REFL_STOP = new Set(['true', 'false', 'null', 'none', 'off', 'text', 'html', 'json', 'http', 'https', 'application', 'utf-8']);
const tryDecode = (s) => { try { return decodeURIComponent(s.replace(/\+/g, ' ')); } catch { return s; } };

/** Request input worth looking for in the response: [{ name, value }] from the query, body and cookies. */
export function requestInputs(requestText) {
  const text = (requestText || '').replace(/\r\n/g, '\n');
  const sep = text.indexOf('\n\n');
  const head = sep === -1 ? text : text.slice(0, sep);
  const body = sep === -1 ? '' : text.slice(sep + 2);
  const lines = head.split('\n');
  const out = [];
  const addPairs = (blob, decode) => {
    for (const part of blob.split('&')) {
      const eq = part.indexOf('=');
      if (eq === -1) continue;
      const name = part.slice(0, eq);
      const value = decode ? tryDecode(part.slice(eq + 1)) : part.slice(eq + 1);
      if (value) out.push({ name: decode ? tryDecode(name) : name, value });
    }
  };
  // query string from the request line
  const q = (lines[0] || '').split(' ')[1] || '';
  const qi = q.indexOf('?');
  if (qi !== -1) addPairs(q.slice(qi + 1).replace(/#.*$/, ''), true);
  // headers: cookies (and reflected header values are interesting too, but cookies most of all)
  let ctype = '';
  for (let i = 1; i < lines.length; i++) {
    const c = lines[i].indexOf(':');
    if (c === -1) continue;
    const k = lines[i].slice(0, c).trim().toLowerCase();
    const v = lines[i].slice(c + 1).trim();
    if (k === 'content-type') ctype = v.toLowerCase();
    else if (k === 'cookie') for (const ck of v.split(';')) { const e = ck.indexOf('='); if (e !== -1) out.push({ name: ck.slice(0, e).trim(), value: tryDecode(ck.slice(e + 1).trim()) }); }
  }
  // body: form-urlencoded or JSON
  if (body) {
    if (ctype.includes('json') || /^\s*[{[]/.test(body)) {
      try {
        const walk = (node, key) => {
          if (node == null) return;
          if (typeof node === 'string') { if (node) out.push({ name: key || 'body', value: node }); }
          else if (typeof node === 'number' || typeof node === 'boolean') out.push({ name: key || 'body', value: String(node) });
          else if (Array.isArray(node)) node.forEach((v) => walk(v, key));
          else if (typeof node === 'object') for (const k of Object.keys(node)) walk(node[k], k);
        };
        walk(JSON.parse(body), '');
      } catch { /* not valid JSON, ignore */ }
    } else if (/^[^=\n]+=/.test(body)) {
      addPairs(body.trim(), true);
    }
  }
  return out;
}

/**
 * Ranges [pos, len, label] in `responseText` where a request value is echoed back.
 * Looks for the raw value and its URL/HTML-encoded forms. Short and boring values are skipped.
 */
export function findReflections(requestText, responseText) {
  const resp = responseText || '';
  if (!resp) return [];
  const inputs = requestInputs(requestText);
  const spans = []; // [start, end, label]
  const seenNeedle = new Set();
  for (const { name, value } of inputs) {
    const v = (value || '').trim();
    if (v.length < 3 || REFL_STOP.has(v.toLowerCase()) || /^\d+$/.test(v) && v.length < 5) continue;
    // the value as it might appear in the body: literal, URL-encoded, HTML-escaped
    const variants = new Set([v]);
    try { variants.add(encodeURIComponent(v)); } catch { /* ignore */ }
    variants.add(v.replace(/[&<>"']/g, (c) => ESC[c]));
    for (const needle of variants) {
      if (needle.length < 3) continue;
      const tag = name + '\u0000' + needle;
      if (seenNeedle.has(tag)) continue;
      seenNeedle.add(tag);
      let i = resp.indexOf(needle);
      let n = 0;
      while (i !== -1 && spans.length < 4000 && n < 500) {
        spans.push([i, i + needle.length, name]);
        i = resp.indexOf(needle, i + needle.length);
        n++;
      }
    }
  }
  if (!spans.length) return [];
  // merge overlapping / adjacent spans so marks never nest
  spans.sort((a, b) => a[0] - b[0] || b[1] - a[1]);
  const merged = [];
  for (const [s, e, label] of spans) {
    const prev = merged[merged.length - 1];
    if (prev && s <= prev[1]) { if (e > prev[1]) prev[1] = e; }
    else merged.push([s, e, label]);
  }
  return merged.map(([s, e, label]) => [s, e - s, label]);
}
