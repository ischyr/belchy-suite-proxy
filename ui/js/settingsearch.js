// The search box on the Settings page: type "captcha" or "port" and jump to that switch.
// The index is read from the page itself (card titles, switch / field labels, buttons, table
// columns, explanations), so a new setting is found without registering it anywhere.
import { h, esc } from './util.js';
import { iconEl } from './icons.js';
import { emit } from './store.js';

/** Words people try that the page words differently: [matches "card › label", extra words]. */
const ALSO = [
  [/proxy listener/i, 'listen interface address bind localhost 127.0.0.1 0.0.0.0 phone mobile device'],
  [/› port$/i, 'listener 8080 proxy port'],
  [/appearance/i, 'theme dark light mode colour color night'],
  [/text size/i, 'font zoom bigger smaller larger readable'],
  [/throttle/i, 'rate limit speed slow delay requests per second rps waf'],
  [/ca certificate/i, 'https tls ssl root trust install export mitm'],
  [/client certificates/i, 'mtls mutual tls smartcard smart card usb token yubikey pkcs11 pkcs12 p12 pfx pem pin puk safenet opensc check test expired protected key windows store log out'],
  [/windows authentication/i, 'ntlm kerberos negotiate domain iwa sso'],
  [/upstream prox/i, 'socks socks5 corporate proxy chain tor jump'],
  [/out-of-band/i, 'collaborator interactsh callback dns blind ssrf oob oast'],
  [/impersonation/i, 'fingerprint ja3 ja4 tls bot cloudflare waf user agent chrome firefox captcha'],
  [/notifications/i, 'toast popup sound alert tray icon'],
  [/crash recovery/i, 'journal autosave backup restore temporary'],
  [/listener security/i, 'allowlist whitelist firewall lan access password authentication ip'],
  [/invisible/i, 'transparent thick client non proxy aware hosts file'],
  [/match & replace/i, 'rewrite rules header substitute regex modify'],
  [/profiles/i, 'preset switch client engagement'],
  [/license/i, 'licence activate key edition expiry'],
  [/shortcuts/i, 'hotkey keyboard keys binding'],
  [/network/i, 'dns hosts resolver system proxy adapter ipv6'],
  [/http\/2/i, 'h2 alpn protocol'],
  [/js recon/i, 'javascript endpoints secrets'],
  [/live audit/i, 'automatic active scan passive'],
  [/about/i, 'version data folder'],
];

/** Settings that live on other pages. */
const ELSEWHERE = [
  ['AI provider, model and API key', 'Assistant', 'openai deepseek ollama llm key temperature', () => { emit('navigate', 'assistant'); emit('assistant:panel', 'setup'); }],
  ['AI usage, prices and budget', 'Assistant', 'tokens cost dollars limit spend', () => { emit('navigate', 'assistant'); emit('assistant:panel', 'usage'); }],
  ['AI privacy', 'Assistant', 'preview never send local models only mask', () => emit('ai-privacy:open')],
  ['Scope rules', 'Scope', 'include exclude hosts target', () => emit('navigate', 'scope')],
  ['Passive and active checks', 'Checks', 'scanner rules yaml enable disable', () => emit('navigate', 'checks')],
  ['Test accounts and vault', 'Accounts', 'password totp 2fa secret login', () => emit('navigate', 'accounts')],
  ['Wordlists', 'Wordlists', 'payload dictionary', () => emit('navigate', 'wordlists')],
  ['Extensions', 'Extensions', 'plugin addon script', () => emit('navigate', 'extensions')],
  ['Intruder CAPTCHA pause', 'Intruder', 'captcha challenge ask me', () => emit('navigate', 'intruder')],
  ['Sidebar pages and sets', 'Sidebar', 'menu navigation hide star reorder', () => emit('sidebar:customize')],
];

const clean = (s) => (s || '').replace(/\s+/g, ' ').trim();
const MAX = 14;

/** Every setting on the page: { label, card, words, el, kind }. */
export function indexSettings(root) {
  const out = [];
  const seen = new Set();
  const visible = (el) => !el.closest('[hidden]');
  for (const card of root.querySelectorAll('.card')) {
    if (card.parentElement.closest('.card') || !visible(card)) continue;
    const name = clean(card.querySelector('.card-title')?.textContent);
    if (!name) continue;
    const add = (label, el, kind, extra = '') => {
      label = clean(label);
      if (!label || label.length > 160) return;
      const key = `${name}|${label}`.toLowerCase();
      if (seen.has(key)) return;
      seen.add(key);
      const path = `${name} › ${label}`;
      out.push({ label, card: name, el, kind, words: `${extra} ${ALSO.filter(([re]) => re.test(kind === 'card' ? name : re.source.includes('›') ? path : label)).map(([, w]) => w).join(' ')}`.toLowerCase() });
    };
    add(name, card, 'card');
    for (const el of card.querySelectorAll('label.switch')) if (visible(el)) add(el.textContent, el, 'switch', el.title);
    for (const f of card.querySelectorAll('.field')) {
      const l = f.querySelector('label');
      const input = f.querySelector('input, select, textarea');
      if (l && visible(f)) add(l.textContent, f, 'field', `${input?.placeholder || ''} ${input?.title || ''}`);
    }
    for (const el of card.querySelectorAll('label:not(.switch)')) if (visible(el) && !el.closest('.field') && el.querySelector('input')) add(el.textContent, el, 'option');
    for (const el of card.querySelectorAll('.theme-opt .name')) add(`${el.textContent} theme`, el.parentElement, 'option');
    for (const el of card.querySelectorAll('.nt-row > span')) if (visible(el)) add(el.textContent, el.parentElement, 'field');
    for (const el of card.querySelectorAll('button')) if (visible(el) && !el.closest('.theme-picker, .vt') && /[a-z]{3}/i.test(el.textContent)) add(el.textContent, el, 'button', el.title);
    for (const el of card.querySelectorAll('.shortcut-grid > span')) add(el.textContent, el, 'shortcut', el.nextElementSibling?.textContent);
    // the explanations: found by their words, shown as the card
    const hint = [...card.querySelectorAll('.mr-hint, .faint, th')].map((x) => x.textContent).join(' ');
    out.find((x) => x.el === card).hint = clean(hint).toLowerCase();
  }
  return out;
}

const start = (s, i) => i === 0 || !/[a-z0-9]/.test(s[i - 1]);

/** Best matches for `q` (every word must match somewhere). */
export function searchSettings(items, q) {
  const words = q.toLowerCase().split(/\s+/).filter(Boolean);
  if (!words.length) return [];
  const rank = (x) => {
    const label = x.label.toLowerCase();
    const card = x.card.toLowerCase();
    let own = x.kind === 'card'; // at least one word about the setting itself, not only its card
    let s = x.kind === 'switch' || x.kind === 'field' ? 2 : x.kind === 'button' || x.kind === 'shortcut' ? -2 : 0;
    for (const w of words) {
      const i = label.indexOf(w);
      const k = (x.words || '').indexOf(w);
      if (i >= 0) { own = true; s += label === w ? 30 : start(label, i) ? 18 : 6; }
      else if (k >= 0 && start(x.words, k)) s += 8;
      else if (x.kind !== 'card' && card.includes(w)) s += 4;
      else if ((x.hint || '').includes(w)) s += 3;
      else return -1;
    }
    return own ? s : -1;
  };
  return items.map((x) => [rank(x), x]).filter(([s]) => s >= 0).sort((a, b) => b[0] - a[0]).map(([, x]) => x);
}

/** Scrolls to a setting and makes it blink; a switch or field gets the focus. */
export function goToSetting(x) {
  if (x.run) return x.run();
  const el = x.el;
  const card = el.closest('.card');
  const target = el === card && card.offsetHeight > 400 ? card.querySelector('.card-head') || card : el;
  target.scrollIntoView({ block: 'center', behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' });
  el.classList.remove('set-flash');
  void el.offsetWidth;
  el.classList.add('set-flash');
  setTimeout(() => el.classList.remove('set-flash'), 2200);
  if (x.kind === 'field' || x.kind === 'switch') el.querySelector('input, select, textarea')?.focus({ preventScroll: true });
}

const elsewhere = () => ELSEWHERE.map(([label, card, words, run]) => ({ label, card, words, run, kind: 'elsewhere' }));

/** Entries for the Ctrl+K palette. */
export function settingsPaletteItems(root, open) {
  return indexSettings(root).filter((x) => x.kind !== 'button' && x.kind !== 'shortcut').map((x) => ({
    id: `set:${x.card}:${x.label}`, group: 'Settings', label: x.label, sub: x.kind === 'card' ? 'Settings' : x.card, ic: 'settings', noSub: true,
    keywords: `setting ${x.card} ${x.words}`.toLowerCase(), action: () => { open(); setTimeout(() => goToSetting(x), 60); },
  }));
}

/** The search box; `root` is the page the settings are on. */
export function settingsSearch(root) {
  let items = [];
  let hits = [];
  let at = 0;
  const input = h('input', { class: 'input', type: 'text', placeholder: 'Search settings — port, captcha, theme, certificate…', spellcheck: 'false', 'aria-label': 'Search settings' });
  const clear = h('button', { class: 'btn ghost icon sm', title: 'Clear (Esc)', hidden: true, onclick: () => { input.value = ''; run(); input.focus(); } }, iconEl('x'));
  const list = h('div', { class: 'ss-list', hidden: true, role: 'listbox' });
  const el = h('div', { class: 'ss-bar' }, h('div', { class: 'ss-box' }, iconEl('search'), input, h('kbd', {}, 'Ctrl F'), clear), list);

  const mark = (s, words) => {
    const low = s.toLowerCase();
    const cuts = words.map((w) => [low.indexOf(w), w.length]).filter(([i]) => i >= 0).sort((a, b) => a[0] - b[0]);
    let out = '';
    let p = 0;
    for (const [i, n] of cuts) if (i >= p) { out += esc(s.slice(p, i)) + '<mark>' + esc(s.slice(i, i + n)) + '</mark>'; p = i + n; }
    return out + esc(s.slice(p));
  };
  const draw = () => {
    const words = input.value.toLowerCase().split(/\s+/).filter(Boolean);
    list.hidden = !words.length;
    clear.hidden = !input.value;
    list.replaceChildren(...(hits.length ? hits.map((x, i) => h('div', { class: 'ss-hit' + (i === at ? ' on' : ''), role: 'option', 'aria-selected': String(i === at), onmousedown: (e) => { e.preventDefault(); pick(i); }, onmousemove: () => { if (at !== i) { at = i; hl(); } } },
      h('span', { class: 'ss-l', html: mark(x.label, words) }),
      h('span', { class: 'ss-w' }, x.run ? `on ${x.card === 'Sidebar' ? 'the sidebar' : 'the ' + x.card + ' page'}` : x.kind === 'card' ? 'section' : x.card)))
      : [h('div', { class: 'ss-none' }, `No setting matches “${input.value.trim()}”`)]));
  };
  const hl = () => [...list.children].forEach((c, i) => { c.classList.toggle('on', i === at); if (i === at) c.scrollIntoView({ block: 'nearest' }); });
  const run = () => { hits = searchSettings(items, input.value).slice(0, MAX); at = 0; draw(); };
  const pick = (i) => { const x = hits[i]; if (!x) return; list.hidden = true; input.blur(); goToSetting(x); };
  // cards fill in later (sources, tables): read them again whenever the box is entered
  input.addEventListener('focus', () => { items = [...indexSettings(root), ...elsewhere()]; run(); });
  input.addEventListener('input', run);
  input.addEventListener('blur', () => { list.hidden = true; });
  input.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') { e.preventDefault(); if (hits.length) { at = (at + (e.key === 'ArrowDown' ? 1 : hits.length - 1)) % hits.length; hl(); } }
    else if (e.key === 'Enter') { e.preventDefault(); pick(at); }
    else if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); if (input.value) { input.value = ''; run(); } else input.blur(); }
  });
  return { el, focus: () => { input.focus(); input.select(); } };
}
