// "<host> has requested that you identify yourself with a certificate" — the always-on-top prompt
// Belchy opens when a site asks for a client certificate (mutual TLS / smartcard / USB token) and
// none is configured. OK logs the token in (its PIN dialog opens in front of this window), then the
// waiting connection continues with the certificate and the page loads in the browser.
import { hydrateIcons } from './icons.js';
import { initThemedSelects } from './select.js';

const T = window.__TAURI__;
const invoke = (cmd, args) => T.core.invoke(cmd, args);
const win = T.window.getCurrentWindow();
const host = (window.__CERTPICK__ && window.__CERTPICK__.host) || '';
const $ = (id) => document.getElementById(id);

let certs = [];
let cas = [];
let picked = null;
let busy = false;

hydrateIcons();
initThemedSelects();
$('host').textContent = host || 'This site';

function status(text, kind = '') {
  $('status').textContent = text || '';
  $('status').className = 'cp-status' + (kind ? ' ' + kind : '');
}

// a certificate whose issuer is one of the CAs the server accepts is the likely right one
const matches = (c) => cas.length > 0 && cas.some((ca) => ca && c.issuer && ca.toLowerCase() === c.issuer.toLowerCase());

function select(c) {
  picked = c;
  document.querySelectorAll('.cp-item').forEach((el) => el.classList.toggle('on', el.dataset.id === c.id));
  $('details').hidden = false;
  $('d-subject').textContent = c.subject || '—';
  $('d-serial').textContent = c.serial || '—';
  $('d-valid').textContent = `${c.not_before || '?'}  →  ${c.not_after || '?'}`;
  $('d-issuer').textContent = c.issuer || '—';
  $('d-algo').textContent = c.algo || '—';
  $('d-store').textContent = c.store || '—';
  $('ok').disabled = busy;
}

function render() {
  const list = $('list');
  list.textContent = '';
  picked = null;
  $('details').hidden = true;
  $('ok').disabled = true;
  if (!certs.length) {
    const e = document.createElement('div');
    e.className = 'cp-empty';
    e.textContent = 'No certificates with a private key were found. Plug in the token (SafeNet / Thales, smartcard), wait until Windows shows it, then Refresh.';
    list.append(e);
    return;
  }
  // the server's acceptable CAs first, then by expiry (newest first)
  const sorted = [...certs].sort((a, b) => (matches(b) - matches(a)) || String(b.not_after).localeCompare(String(a.not_after)));
  for (const c of sorted) {
    const row = document.createElement('button');
    row.className = 'cp-item';
    row.dataset.id = c.id;
    const name = document.createElement('div');
    name.className = 'cp-name';
    name.textContent = c.subject || '(no subject)';
    if (c.serial) {
      const sn = document.createElement('span');
      sn.className = 'cp-sn mono';
      sn.textContent = `[${c.serial}]`;
      name.append(' ', sn);
    }
    const meta = document.createElement('div');
    meta.className = 'cp-meta';
    meta.textContent = `${c.issuer || '—'} · ${c.algo || ''} · expires ${c.not_after || '—'} · ${c.store || ''}`;
    row.append(name, meta);
    if (matches(c)) {
      const tag = document.createElement('span');
      tag.className = 'cp-tag';
      tag.textContent = 'accepted by the site';
      row.append(tag);
    }
    row.addEventListener('click', () => select(c));
    row.addEventListener('dblclick', () => { select(c); ok(); });
    list.append(row);
  }
  select(sorted[0]);
}

async function load() {
  status('');
  try {
    const p = await invoke('clientcert_prompt', { host });
    cas = p.cas || [];
    certs = p.certs || [];
    if (!p.pending) status('This request is no longer waiting (it timed out). Your choice still applies to the next request — reload the page after OK.', 'warn');
    render();
  } catch (e) {
    status(String(e), 'err');
  }
}

async function ok() {
  if (!picked || busy) return;
  busy = true;
  for (const b of ['ok', 'decline', 'refresh']) $(b).disabled = true;
  status(/token|smart ?card|safenet|gemalto|thales|etoken|yubi/i.test(picked.store || '')
    ? 'Logging in to the token… enter its PIN in the token window (e.g. SafeNet “Token Logon”).'
    : 'Using the certificate…', 'busy');
  try {
    await invoke('clientcert_choose', { host, thumbprint: picked.id, remember: $('remember').value, tls12Only: $('tls12').checked });
    status('Done — the page continues in your browser.', 'ok');
    // the backend closes this window
  } catch (e) {
    status(String(e), 'err');
    busy = false;
    for (const b of ['ok', 'decline', 'refresh']) $(b).disabled = false;
  }
}

async function decline() {
  if (busy) return;
  busy = true;
  try { await invoke('clientcert_decline', { host }); } catch { /* window closes anyway */ }
  try { await win.close(); } catch { /* ignore */ }
}

$('ok').addEventListener('click', ok);
$('decline').addEventListener('click', decline);
$('refresh').addEventListener('click', load);
$('tb-close').addEventListener('click', decline);
document.addEventListener('keydown', (e) => {
  if (e.key === 'Enter') ok();
  else if (e.key === 'Escape') decline();
});

load();
