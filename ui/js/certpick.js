// "<host> has requested that you identify yourself with a certificate": the always-on-top prompt
// Belchy opens when a site asks for a client certificate (mutual TLS / smartcard / USB token) and
// none is configured. OK logs the token in (its PIN dialog opens in front of this window), then the
// waiting connection continues with the certificate and the page loads in the browser.
import { hydrateIcons } from './icons.js';
import { initThemedSelects } from './select.js';
import { invoke } from './api.js';
import { certList, moduleSource, fileSource, isWindows, errText } from './certsource.js';
import * as es from './emptystate.js';

const win = window.__TAURI__.window.getCurrentWindow();
const host = (window.__CERTPICK__ && window.__CERTPICK__.host) || '';
const $ = (id) => document.getElementById(id);

let cas = [];
let busy = false;
let cur = null; // where the certificate comes from: store, token or file

hydrateIcons();
initThemedSelects();
$('host').textContent = host || 'This site';

function status(text, kind = '') {
  $('status').textContent = text || '';
  $('status').className = 'cp-status' + (kind ? ' ' + kind : '');
}

function details(c) {
  $('details').hidden = !c;
  if (c) {
    const put = (id, v) => { $(id).textContent = v || '—'; };
    put('d-subject', c.subject);
    put('d-serial', c.serial);
    put('d-valid', `${c.not_before || '?'} to ${c.not_after || '?'}`);
    put('d-issuer', c.issuer);
    put('d-algo', c.algo);
    put('d-store', c.store);
  }
  buttons();
}

const opts = { cas: () => cas, onPick: details, onUse: () => ok() };
const list = certList(opts);
const store = { el: list.el, load, ready: () => !!list.picked };
const token = moduleSource(opts);
const file = fileSource({ onPick: buttons });

function buttons() {
  $('ok').disabled = busy || !cur || !cur.ready();
  $('decline').disabled = $('refresh').disabled = busy;
}

function use(src) {
  cur = src;
  $('source').replaceChildren(src.el);
  document.querySelectorAll('#sources button').forEach((b) => b.classList.toggle('on', { store, token, file }[b.dataset.s] === src));
  $('refresh').hidden = src === file;
  $('tls12row').hidden = src === file;
  status('');
  details(src === store ? list.picked : null);
}

async function prompt() {
  const p = await invoke('clientcert_prompt', { host });
  cas = p.cas || [];
  $('cas').hidden = !cas.length;
  $('cas').textContent = cas.length ? `It accepts certificates from: ${cas.join(', ')}` : '';
  if (!p.pending) status('This request is no longer waiting (it took too long). Your choice counts for the next one: reload the page after OK.', 'warn');
  return p;
}

async function load() {
  status('');
  list.note(es.busy('', 'Reading your certificates…'));
  try {
    list.set((await prompt()).certs, es.done('No certificates with a private key', 'Plug the token in, wait until Windows shows it, then refresh. Or use its module, or a file.', 'key'));
  } catch (e) {
    list.note(es.done('The certificates can’t be read', errText(e), 'alert'));
  }
}

async function ok() {
  if (busy || !cur.ready()) return;
  busy = true;
  buttons();
  const tls12Only = cur !== file && $('tls12').checked;
  const picked = cur === store ? list.picked : null;
  status(cur === file ? 'Reading the file…' : cur === token ? 'Logging in to the token…' : /token|smart ?card|safenet|gemalto|thales|etoken|yubi/i.test(picked.store || '')
    ? 'Logging in to the token… enter its PIN in the token window (e.g. SafeNet “Token Logon”).'
    : 'Using the certificate…', 'busy');
  let rule = null;
  try {
    if (!picked) rule = await cur.rule(host, { tls12Only });
    await invoke('clientcert_choose', { host, thumbprint: picked ? picked.id : '', rule, remember: $('remember').value, tls12Only });
    status('Done. The page continues in your browser.', 'ok');
    // the backend closes this window
  } catch (e) {
    if (rule && rule.file) await invoke('client_cert_delete', { file: rule.file }).catch(() => {});
    status(errText(e), 'err');
    busy = false;
    buttons();
  }
}

async function decline() {
  if (busy) return;
  busy = true;
  try { await invoke('clientcert_decline', { host }); } catch { /* window closes anyway */ }
  try { await win.close(); } catch { /* ignore */ }
}

document.querySelectorAll('#sources button').forEach((b) => b.addEventListener('click', () => {
  const src = { store, token, file }[b.dataset.s];
  if (busy || src === cur) return;
  use(src);
  if (src !== store) src.load();
}));
document.querySelector('#sources [data-s="store"]').hidden = !isWindows;
$('ok').addEventListener('click', ok);
$('decline').addEventListener('click', decline);
$('refresh').addEventListener('click', () => cur.load());
$('tb-close').addEventListener('click', decline);
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') decline();
  // Enter on another button presses that button
  else if (e.key === 'Enter' && !(e.target.closest('button') && !e.target.closest('.cp-item')) && !document.querySelector('.modal-overlay')) { e.preventDefault(); ok(); }
});

use(isWindows ? store : token);
if (cur === store) load();
else { prompt().catch(() => {}); token.load(); }
