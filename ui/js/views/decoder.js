// Burp/CyberChef-style decoder chain: each panel transforms into the next. Panels use the
// syntax-highlighting editor (JSON is coloured), show type + byte/line counts, and can hand
// their value to the Comparer or JWT tools.
import { h, copyText, debounce, toast } from '../util.js';
import { icon } from '../icons.js';
import { createEditor } from '../editor.js';
import { invoke } from '../api.js';
import { on, emit } from '../store.js';
import { isJwt } from '../tokens.js';

const OPS = [
  ['Smart', [['magic', 'Magic (auto-detect)']]],
  ['Decode as…', [['base64-decode', 'Base64'], ['url-decode', 'URL'], ['html-decode', 'HTML'], ['hex-decode', 'Hex'], ['jwt-decode', 'JWT']]],
  ['Encode as…', [['base64-encode', 'Base64'], ['base64url-encode', 'Base64URL'], ['url-encode', 'URL'], ['url-encode-all', 'URL (all chars)'], ['html-encode', 'HTML'], ['hex-encode', 'Hex'], ['unicode-escape', 'Unicode escape']]],
  ['Hash…', [['md5', 'MD5'], ['sha1', 'SHA-1'], ['sha256', 'SHA-256'], ['sha512', 'SHA-512']]],
];
const LABEL = Object.fromEntries(OPS.flatMap(([g, items]) => items.map(([k, l]) => [k, `${g.replace('…', '').replace(' as', '')} ${l}`])));

let container;
let panels = [{ text: '', op: '', error: null }];
let run = 0;

const isJson = (t) => { t = (t || '').trim(); if (!(t.startsWith('{') || t.startsWith('['))) return false; try { JSON.parse(t); return true; } catch { return false; } };
const bytes = (s) => new TextEncoder().encode(s || '').length;
function detectType(t) {
  const s = (t || '').trim();
  if (!s) return '';
  if (isJson(s)) return 'JSON';
  if (isJwt(s)) return 'JWT';
  if (/^[0-9a-fA-F\s]+$/.test(s) && s.replace(/\s/g, '').length % 2 === 0 && s.length > 3) return 'hex';
  if (/^[A-Za-z0-9+/=_-]+$/.test(s) && s.length > 7 && s.length % 4 < 3) return 'base64?';
  if (/^https?:\/\//i.test(s)) return 'URL';
  return 'text';
}

function applyMode(p) {
  if (!p.ed) return;
  p.ed.setMode(isJson(p.text) ? 'code:json' : 'plain');
  if (p.badgeEl) { const t = detectType(p.text); p.badgeEl.textContent = t; p.badgeEl.hidden = !t; }
  if (p.countEl) p.countEl.textContent = `${(p.text || '').length} chars · ${bytes(p.text)} bytes · ${(p.text ? p.text.split('\n').length : 0)} lines`;
  if (p.jwtBtn) p.jwtBtn.hidden = !isJwt(p.text);
}

function opSelect(p, i) {
  const sel = h('select', { class: 'select' }, h('option', { value: '' }, '— transform —'), OPS.map(([g, items]) => h('optgroup', { label: g }, items.map(([k, l]) => h('option', { value: k }, l)))));
  sel.value = p.op;
  sel.addEventListener('change', () => { p.op = sel.value; recompute(i); });
  return sel;
}

function render() {
  container.textContent = '';
  panels.forEach((p, i) => {
    const ed = createEditor({ placeholder: i === 0 ? 'Paste or type data, then pick a transform. Each step feeds the next panel.' : '', onInput: debounce((v) => { p.text = v; applyMode(p); recompute(i); }, 150) });
    p.ed = ed;
    ed.value = p.text;
    const title = i === 0 ? 'Input' : `Step ${i} · ${LABEL[panels[i - 1].op] || ''}`;
    p.badgeEl = h('span', { class: 'dec-type' });
    p.countEl = h('span', { class: 'faint dec-count' });
    p.errorEl = h('span', { class: 'dec-error' }, p.error || '');
    p.jwtBtn = h('button', { class: 'btn ghost sm', hidden: true, title: 'Open in the JWT editor', onclick: () => { emit('navigate', 'jwt'); emit('send:jwt', p.text); } }, 'JWT');
    container.append(
      h('div', { class: 'card dec-panel' },
        h('div', { class: 'card-head' },
          h('span', { class: 'card-title' }, title),
          p.badgeEl,
          p.errorEl,
          h('div', { class: 'spacer' }),
          p.countEl,
          opSelect(p, i),
          p.jwtBtn,
          h('button', { class: 'btn ghost sm icon', title: 'Send to Comparer', html: icon('comparer'), onclick: () => { emit('navigate', 'comparer'); emit('send:comparer', { text: p.text, label: title }); toast('Sent to Comparer', 'ok', 1400); } }),
          h('button', { class: 'btn ghost sm icon', title: 'Copy', html: icon('copy'), onclick: () => { copyText(p.text); toast('Copied', 'ok', 1200); } }),
          i > 0 ? h('button', { class: 'btn ghost sm icon', title: 'Remove this and following steps', html: icon('x'), onclick: () => { panels = panels.slice(0, i); panels[i - 1].op = ''; render(); } }) : null),
        ed.el));
    applyMode(p);
  });
}

async function recompute(from) {
  const my = ++run;
  let structural = false;
  for (let i = from; i < panels.length; i++) {
    const p = panels[i];
    if (!p.op) {
      if (panels.length > i + 1) { panels = panels.slice(0, i + 1); structural = true; }
      break;
    }
    let out = '';
    let error = null;
    try { out = await invoke('transform', { op: p.op, input: p.text }); }
    catch (e) { error = String(e); }
    if (my !== run) return;
    if (!panels[i + 1]) { panels.push({ text: '', op: '', error: null }); structural = true; }
    panels[i + 1].text = out;
    panels[i + 1].error = error;
  }
  if (structural) render();
  else {
    for (let i = from + 1; i < panels.length; i++) {
      const p = panels[i];
      if (p.ed && p.ed.value !== p.text) p.ed.value = p.text;
      if (p.errorEl) p.errorEl.textContent = p.error || '';
      applyMode(p);
    }
  }
}

export function init(root) {
  container = h('div', { class: 'decoder' });
  root.append(container);
  render();
  on('send:decoder', (text) => { run++; panels = [{ text, op: '', error: null }]; render(); });
}
