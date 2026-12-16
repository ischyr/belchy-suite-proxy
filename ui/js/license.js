// Activation window logic. Talks to the Rust license gate: license_status / license_begin /
// license_activate. On success the backend reveals the main window and closes this one.
import { initTitlebar } from './titlebar.js';
import { hydrateIcons } from './icons.js';

const T = window.__TAURI__;
const invoke = (cmd, args) => T.core.invoke(cmd, args);

const $ = (id) => document.getElementById(id);
const setMsg = (el, text, kind) => { el.textContent = text || ''; el.className = 'lic-msg' + (kind ? ' ' + kind : ''); };

hydrateIcons();
initTitlebar();

const STATE_TEXT = {
  expired: 'The previous licence on this machine has expired (and its grace period has ended). Enter a new licence key.',
  machine_mismatch: 'An activation exists, but it was issued for a different machine. Activate this machine with your licence key.',
  invalid: 'The stored activation is not valid. Activate again with your licence key.',
  reactivate: 'This version of Belchy needs a one-time re-activation of your licence. Your key is already filled in: send the activation request below to the Belchy owner and paste the response they send back.',
};

async function init() {
  try {
    const s = await invoke('license_status');
    $('fp').textContent = s.fp_short;
    if (STATE_TEXT[s.state]) {
      $('state').textContent = STATE_TEXT[s.state];
      $('state').hidden = false;
      if (s.state === 'reactivate') await reactivate();
    } else if (s.licensed) {
      // opened from the running app to change the key (upgrade / renewal)
      $('state').textContent = `This machine runs Belchy ${s.edition_label || s.edition}, licensed to ${s.name}. Enter the new licence key to upgrade or renew; the current licence stays active until the new one is activated.`;
      $('state').hidden = false;
    }
  } catch {
    $('fp').textContent = 'unavailable';
  }
  $('key').focus();
}

const EDITIONS = { trial: 'Trial', pro: 'Pro', team: 'Team' };
const editionLabel = (e) => EDITIONS[String(e || '').trim().toLowerCase()] || 'Trial';

function fmtDate(unix) {
  try { return new Date(unix * 1000).toISOString().slice(0, 10); } catch { return '—'; }
}

/** Re-activation: the stored key is valid, only the activation must be signed again. */
async function reactivate() {
  try {
    const r = await invoke('license_reactivate');
    showRequest(r);
    $('key').value = '(your stored licence key)';
    $('key').readOnly = true;
    setMsg($('msg1'), 'Stored key accepted — complete step 2.', 'ok');
  } catch (e) {
    setMsg($('msg1'), String(e), 'err');
  }
}

function showRequest(r) {
  $('request').value = r.request;
  const info = $('keyinfo');
  info.textContent = '';
  const b = document.createElement('b');
  b.textContent = r.name;
  info.append('Licensed to ', b, ` · ${editionLabel(r.edition)} edition · valid ${r.key_days_left} day${r.key_days_left === 1 ? '' : 's'} (until ${fmtDate(r.key_expires)})`);
  info.hidden = false;
  $('step1').classList.add('ok');
  $('step2').classList.remove('off');
  $('response').focus();
}

$('continue').addEventListener('click', async () => {
  const key = $('key').value.trim();
  if (!key) return setMsg($('msg1'), 'Paste a licence key first.', 'err');
  $('continue').disabled = true;
  setMsg($('msg1'), 'Checking…');
  try {
    const r = await invoke('license_begin', { key });
    $('request').value = r.request;
    const info = $('keyinfo');
    info.textContent = '';
    const b = document.createElement('b');
    b.textContent = r.name;
    info.append('Licensed to ', b, ` · ${editionLabel(r.edition)} edition · valid ${r.key_days_left} day${r.key_days_left === 1 ? '' : 's'} (until ${fmtDate(r.key_expires)})`);
    info.hidden = false;
    $('step1').classList.add('ok');
    $('step2').classList.remove('off');
    setMsg($('msg1'), 'Key accepted — now complete step 2.', 'ok');
    $('response').focus();
  } catch (e) {
    setMsg($('msg1'), String(e), 'err');
  } finally {
    $('continue').disabled = false;
  }
});

$('copy').addEventListener('click', async () => {
  const text = $('request').value;
  try {
    await (T.clipboardManager ? T.clipboardManager.writeText(text) : navigator.clipboard.writeText(text));
    $('copy-label').textContent = 'Copied';
    setTimeout(() => ($('copy-label').textContent = 'Copy request'), 1500);
  } catch {
    $('request').select(); // fallback: select it so it can be copied by hand
  }
});

$('activate').addEventListener('click', async () => {
  const response = $('response').value.trim();
  if (!response) return setMsg($('msg2'), 'Paste the activation response from the owner.', 'err');
  $('activate').disabled = true;
  setMsg($('msg2'), 'Verifying…');
  try {
    await invoke('license_activate', { response });
    // the backend opens the main window and closes this one
    $('step2').classList.add('ok');
    setMsg($('msg2'), 'Activated — starting Belchy…', 'ok');
  } catch (e) {
    setMsg($('msg2'), String(e), 'err');
    $('activate').disabled = false;
  }
});

// Ctrl+Enter submits whichever step is active
document.addEventListener('keydown', (e) => {
  if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) {
    if (!$('step2').classList.contains('off')) $('activate').click();
    else $('continue').click();
  }
});

init();
