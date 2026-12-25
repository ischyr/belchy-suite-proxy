// Standalone JWT workbench: paste a token, inspect header/payload, and re-sign it
// (alg:none, key confusion, recovered HMAC secret). Reuses the shared JWT editor
// component that also powers the "JWT" tab in message viewers.
import { h, debounce, toast } from '../util.js';
import * as es from '../emptystate.js';
import { createJwtEditor, findJwt } from '../jwteditor.js';
import { renderDecoded, isJwt } from '../tokens.js';
import { on } from '../store.js';
import { createKeysView } from '../jwtkeys.js';
import { iconEl } from '../icons.js';

let jwtEd = null;
let input = null;
let decoded = null;

/** Feed a token into the editor (from the paste box, clipboard or another view). */
function load(text) {
  const tok = findJwt(text) || (text || '').trim();
  if (input.value !== (text || '')) input.value = text || '';
  jwtEd.setToken(tok);
  if (decoded) {
    if (tok && isJwt(tok)) renderDecoded(decoded, tok, { title: 'Decoded token' });
    else { decoded.textContent = ''; decoded.append(es.note(es.idle('No token yet', 'Paste a JWT to see its claims, algorithm and expiry.', 'jwt'), 'claim-empty')); }
  }
}

export function init(root) {
  input = h('textarea', {
    class: 'textarea mono jwt-token',
    spellcheck: 'false',
    rows: 3,
    placeholder: 'Paste a JWT here (eyJ…)',
  });
  input.addEventListener('input', debounce(() => load(input.value), 150));

  const pasteBtn = h('button', {
    class: 'btn sm',
    onclick: async () => {
      try {
        const t = await navigator.clipboard.readText();
        if (t) load(t);
        else toast('Clipboard is empty', 'warn', 1600);
      } catch {
        toast('Clipboard not available', 'warn', 2000);
      }
    },
  }, 'Paste');
  const clearBtn = h('button', {
    class: 'btn ghost sm',
    onclick: () => load(''),
  }, 'Clear');

  jwtEd = createJwtEditor('');
  decoded = h('div', { class: 'jwt-decoded' });

  const inputCard = h('div', { class: 'card jwt-input-card' },
    h('div', { class: 'card-head' },
      h('span', { class: 'card-title' }, 'Token'),
      h('div', { class: 'spacer' }),
      pasteBtn, clearBtn),
    input);
  const decodedCard = h('div', { class: 'card jwt-decoded-card' },
    h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Decoded')),
    decoded);

  const page = h('div', { class: 'jwt-page subview', 'data-m': 'token' },
    h('div', { class: 'jwt-main' }, inputCard, jwtEd.el),
    decodedCard);
  const keys = createKeysView();
  const keysPage = h('div', { class: 'subview jwt-keys-page', 'data-m': 'keys' }, keys.el);
  const subs = [page, keysPage];
  const seg = h('div', { class: 'seg seg-lg' },
    h('button', { 'data-m': 'token', onclick: () => setMode('token') }, iconEl('jwt'), 'Token'),
    h('button', { 'data-m': 'keys', onclick: () => setMode('keys') }, iconEl('key'), 'Keys'));
  function setMode(m) {
    seg.querySelectorAll('button').forEach((b) => b.classList.toggle('on', b.dataset.m === m));
    subs.forEach((s) => s.classList.toggle('active', s.dataset.m === m));
  }
  root.append(h('div', { class: 'toolbar' }, seg), h('div', { class: 'subviews' }, page, keysPage));
  setMode('token');
  load('');

  // let other views push a token here (e.g. a "Send to JWT editor" action)
  on('send:jwt', (text) => load(text));
}
