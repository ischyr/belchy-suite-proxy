// Tiny DOM helpers + icons shared by the popup and the options page.
'use strict';

function h(tag, attrs = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k === 'style' && typeof v === 'object') Object.assign(el.style, v);
    else if (k === 'icon') el.append(icon(v));
    else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
    else if (k === 'value') el.value = v;
    else if (k === 'checked') el.checked = !!v;
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const c of kids.flat()) if (c != null && c !== false) el.append(c.nodeType ? c : document.createTextNode(String(c)));
  return el;
}

const ICONS = {
  logo: null,
  check: '<path d="m5 12.5 4.5 4.5L19 7.5"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  trash: '<path d="M4.5 7h15M9.5 7V4.8h5V7M6.5 7l.9 12.2a1.5 1.5 0 0 0 1.5 1.3h6.2a1.5 1.5 0 0 0 1.5-1.3L17.5 7"/>',
  copy: '<rect x="8" y="8" width="12" height="12" rx="2"/><path d="M16 8V6a2 2 0 0 0-2-2H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h2"/>',
  up: '<path d="m6 15 6-6 6 6"/>',
  down: '<path d="m6 9 6 6 6-6"/>',
  eye: '<path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z"/><circle cx="12" cy="12" r="2.8"/>',
  flask: '<path d="M9.5 3.5h5M10.5 3.5v6L5 19a1.5 1.5 0 0 0 1.3 2.2h11.4A1.5 1.5 0 0 0 19 19l-5.5-9.5v-6"/><path d="M7.5 15h9"/>',
  warn: '<path d="M12 3.5 2.5 20h19z"/><path d="M12 10v4.5M12 17.2v.2"/>',
  info: '<circle cx="12" cy="12" r="9"/><path d="M12 11v5.5M12 7.6v.2"/>',
  shield: '<path d="M12 3 4.5 6v5.5c0 4.6 3.2 8.3 7.5 9.5 4.3-1.2 7.5-4.9 7.5-9.5V6z"/><path d="m9 12 2.2 2.2L15.5 10"/>',
  gear: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z"/>',
  list: '<path d="M8 6h13M8 12h13M8 18h13M3.5 6h.01M3.5 12h.01M3.5 18h.01"/>',
  refresh: '<path d="M20 12a8 8 0 1 1-2.6-5.9"/><path d="M20 4.5V9h-4.5"/>',
  power: '<path d="M12 3v9"/><path d="M6.3 6.8a8 8 0 1 0 11.4 0"/>',
  route: '<circle cx="6" cy="18" r="2.5"/><circle cx="18" cy="6" r="2.5"/><path d="M8.5 18H15a3 3 0 0 0 0-6H9a3 3 0 0 1 0-6h6.5"/>',
  globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.5 2.6 3.8 5.6 3.8 9s-1.3 6.4-3.8 9c-2.5-2.6-3.8-5.6-3.8-9S9.5 5.6 12 3z"/>',
  download: '<path d="M12 4v11M7 10l5 5 5-5M5 20h14"/>',
  upload: '<path d="M12 20V9M7 14l5-5 5 5M5 4h14"/>',
  bolt: '<path d="M13 2.5 5 13.5h6l-1 8 8-11h-6z"/>',
  skip: '<path d="M5 5l14 14M19 5 5 19"/>',
  box: '<path d="M3.5 7.5 12 3l8.5 4.5v9L12 21l-8.5-4.5z"/><path d="m3.5 7.5 8.5 4.5 8.5-4.5M12 12v9"/>',
  pause: '<path d="M8 5v14M16 5v14"/>',
  play: '<path d="M7.5 5.2v13.6L18.5 12z"/>',
};

const NS = 'http://www.w3.org/2000/svg';
function icon(name) {
  const s = document.createElementNS(NS, 'svg');
  s.setAttribute('viewBox', '0 0 24 24');
  s.setAttribute('class', 'ic');
  if (name === 'logo') {
    s.setAttribute('class', 'ic logo-ic');
    const g = document.createElementNS(NS, 'g');
    g.setAttribute('fill', '#f2b648');
    for (const d of ['M12 2.6 15.4 8.4H8.6z', 'M7.7 10h8.6l2.5 4.4H5.2z', 'M4.3 16h15.4l2.3 4.4H2z']) {
      const p = document.createElementNS(NS, 'path');
      p.setAttribute('d', d);
      g.append(p);
    }
    s.append(g);
    return s;
  }
  s.setAttribute('fill', 'none');
  s.setAttribute('stroke', 'currentColor');
  s.setAttribute('stroke-width', '1.8');
  s.setAttribute('stroke-linecap', 'round');
  s.setAttribute('stroke-linejoin', 'round');
  // ICONS hold static path markup written in this file (no user data): parse via DOMParser, not innerHTML
  const doc = new DOMParser().parseFromString(`<svg xmlns="${NS}">${ICONS[name] || ''}</svg>`, 'image/svg+xml');
  for (const n of [...doc.documentElement.childNodes]) s.append(document.importNode(n, true));
  return s;
}

function sw(checked, onchange, title) {
  const input = h('input', { type: 'checkbox', checked, title, onchange: () => onchange(input.checked) });
  return h('span', { class: 'switch' }, input, h('i'));
}

const send = (cmd, extra = {}) => browser.runtime.sendMessage({ cmd, ...extra });

// ---- themed dialogs (instead of Firefox's native confirm / prompt boxes) ----------------------

/**
 * Shows a modal dialog; resolves with the clicked button's value (null on Escape / outside click).
 * buttons: [{ label, value (or () => value), cls, primary }]. Enter presses the primary button.
 */
function openDialog({ title, body = null, buttons, ic = null, tone = '' }) {
  return new Promise((resolve) => {
    const prev = document.activeElement;
    let done = false;
    const btns = buttons.map((b) => h('button', { class: 'btn ' + (b.cls || ''), onclick: () => close(typeof b.value === 'function' ? b.value() : b.value) }, b.label));
    const box = h('div', { class: 'dlg' + (tone ? ' ' + tone : '') + (ic ? '' : ' noic'), role: 'dialog', 'aria-modal': 'true' },
      h('div', { class: 'dlg-head' }, ic ? h('span', { class: 'dlg-ic' }, icon(ic)) : null, h('div', { class: 'dlg-title' }, title)),
      body ? h('div', { class: 'dlg-body' }, body) : null,
      h('div', { class: 'dlg-foot' }, ...btns));
    const overlay = h('div', { class: 'dlg-overlay' }, box);
    const onKey = (e) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        e.stopPropagation();
        close(null);
      } else if (e.key === 'Enter' && e.target.tagName !== 'TEXTAREA' && e.target.tagName !== 'BUTTON') {
        const i = buttons.findIndex((b) => b.primary);
        if (i >= 0) {
          e.preventDefault();
          btns[i].click();
        }
      }
    };
    function close(v) {
      if (done) return;
      done = true;
      removeEventListener('keydown', onKey, true);
      overlay.classList.add('closing');
      setTimeout(() => {
        overlay.remove();
        if (prev && prev.isConnected && prev.focus) prev.focus();
      }, 170);
      resolve(v);
    }
    overlay.addEventListener('mousedown', (e) => { if (e.target === overlay) close(null); });
    addEventListener('keydown', onKey, true);
    document.body.append(overlay);
    const field = box.querySelector('input');
    if (field) { field.focus(); field.select(); } else (btns[buttons.findIndex((b) => b.primary)] || btns[btns.length - 1]).focus();
  });
}

/** Yes / no question. `danger` styles it as a destructive action. */
function confirmBox(title, message, { ok = 'OK', danger = false } = {}) {
  return openDialog({
    title,
    body: message ? h('div', { class: 'dlg-msg' }, message) : null,
    ic: danger ? 'trash' : 'info',
    tone: danger ? 'danger' : '',
    buttons: [{ label: 'Cancel', value: false, cls: 'ghost' }, { label: ok, value: true, cls: danger ? 'danger-solid' : 'primary', primary: true }],
  }).then((v) => v === true);
}

/** Asks for one value; resolves with the text or null. */
function promptBox(title, label, { value = '', placeholder = '', ok = 'OK', mono = true, ic = 'plus' } = {}) {
  const input = h('input', { class: 'input' + (mono ? ' mono' : ''), value, placeholder, spellcheck: 'false', autocomplete: 'off' });
  return openDialog({
    title,
    ic,
    body: h('label', { class: 'dlg-field' }, h('span', {}, label), input),
    buttons: [{ label: 'Cancel', value: null, cls: 'ghost' }, { label: ok, value: () => input.value, cls: 'primary', primary: true }],
  });
}

/** Picks one of several answers; resolves with the choice's value or null. */
function choiceBox(title, message, choices, ic = 'info') {
  return openDialog({ title, body: message ? h('div', { class: 'dlg-msg' }, message) : null, ic, buttons: [{ label: 'Cancel', value: null, cls: 'ghost' }, ...choices] });
}

/** Replays a CSS entrance animation on `el` (class `cls`). */
function replay(el, cls) {
  el.classList.remove(cls);
  void el.offsetWidth;
  el.classList.add(cls);
}

async function loadConfig() {
  const { config } = await browser.storage.local.get('config');
  return BP.normalize(config);
}

async function saveConfig(cfg) {
  await browser.storage.local.set({ config: cfg });
}

function proxyAddr(p) {
  return `${p.host || '?'}:${p.port || '?'}`;
}

const TYPE_LABEL = { http: 'HTTP', https: 'HTTPS', socks5: 'SOCKS5', socks4: 'SOCKS4' };
