// Belchy Licensing window: issue licence keys and sign activations by clicking, instead of the CLI.
// All signing happens in Rust (the same code as belchy-licensegen); this page only collects input.
import { hydrateIcons, icon } from './vendor/icons.js';
import { initTitlebar } from './vendor/titlebar.js';

const invoke = (cmd, args) => window.__TAURI__.core.invoke(cmd, args);
const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const setMsg = (el, text, kind) => { el.textContent = text || ''; el.className = 'lic-msg' + (kind ? ' ' + kind : ''); };
const day = (unix) => { try { return new Date(unix * 1000).toISOString().slice(0, 10); } catch { return '—'; } };
const daysLeft = (unix) => Math.floor((unix * 1000 - Date.now()) / 86400000);
const EDITION_LABEL = { trial: 'Trial', pro: 'Pro', team: 'Team' };
const EDITION_HINT = {
  trial: 'Core tools only (proxy, History, Repeater, Intruder, Fuzzer, Access Control …); temporary projects.',
  pro: 'Trial + Nuclei, AI Assistant, Auth matrix and saved MongoDB projects.',
  team: 'Pro + projects on a shared MongoDB server on another machine.',
};
const SPANS = [['5 days', 5], ['1 week', 7], ['2 weeks', 14], ['1 month', 30], ['3 months', 90], ['6 months', 182], ['1 year', 365], ['Until…', 'until']];

let edition = 'pro';
let span = 30;
let lastKey = null;
let lastSigned = null;
let history = [];

initTitlebar();

async function copy(text, btn) {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    const ta = document.createElement('textarea');
    ta.value = text;
    document.body.append(ta);
    ta.select();
    document.execCommand('copy');
    ta.remove();
  }
  if (btn) {
    const label = btn.lastChild;
    const prev = label.textContent;
    label.textContent = 'Copied';
    setTimeout(() => (label.textContent = prev), 1300);
  }
}

// ---------------------------------------------------------------- signing key

let status = null;

async function loadStatus() {
  const s = await invoke('status');
  status = s;
  $('keypub').textContent = s.public_key ? s.public_key.slice(0, 12) + '…' : 'none';
  const tag = $('keytag');
  tag.className = 'tag ' + (s.trusted ? 'green' : 'red');
  tag.textContent = s.trusted ? 'trusted by Belchy' : s.key_exists ? 'not Belchy’s key' : 'missing';
  $('keychip').title = `${s.key_path}\nBelchy trusts ${s.trusted_key}`;
  $('logpath').textContent = s.log_path;
  const err = $('keyerr');
  err.hidden = true;
  $('rebuild').hidden = !s.pending_rebuild;
  if (s.pending_rebuild) {
    tag.className = 'tag yellow own-tag-warn';
    tag.textContent = 'rebuild needed';
    renderRebuild(s);
  } else if (!s.trusted) {
    err.textContent = !s.key_exists
      ? `No signing key at ${s.key_path}. Copy your issuer.key there (or create one with “belchy-licensegen keygen”, which also needs a Belchy rebuild — see license_help.txt).`
      : s.error ? `Can't use ${s.key_path}: ${s.error}` : `${s.key_path} is not the key built into Belchy (its public key is ${s.public_key}, Belchy trusts ${s.trusted_key}). Licences signed with it would be rejected, so signing is disabled.`;
    err.hidden = false;
  }
  document.body.classList.toggle('own-nokey', !s.trusted);
  $('issue').disabled = !s.trusted;
  if (!$('keymodal').hidden) renderKeyModal();
  return s;
}

// ---------------------------------------------------------------- signing key: change / undo / rebuild

let rebuild = null;
async function renderRebuild(s) {
  rebuild = await invoke('rebuild_commands');
  $('rebuildsub').textContent = `The new public key is written into the source${s.repo ? ` (${s.repo})` : ''}. Until you rebuild, the Belchy you ship and this window still trust the old key, so signing is paused. After step 1 send users the new installer (${rebuild.installer.split(/[\\/]/).pop()}) and new licence keys.`;
  $('rebuildcmd').textContent = `${rebuild.windows}\n\n${rebuild.linux}`;
}

$('copycmds').addEventListener('click', (e) => rebuild && copy(rebuild.windows, e.currentTarget));
$('undo').addEventListener('click', async () => {
  const prev = (status?.backups || []).find((b) => b.trusted);
  if (!prev) return setMsg($('msg1'), 'No saved copy of the previous key was found.', 'err');
  try {
    await invoke('restore_key', { path: prev.path });
    await loadStatus();
    loadHistory();
  } catch (e) { setMsg($('msg1'), String(e), 'err'); }
});

function renderKeyModal() {
  const s = status;
  if (!s) return;
  const short = (k) => (k ? esc(k) : '—');
  const nextNote = s.source_key && s.source_key !== s.trusted_key ? ' <span class="tag yellow own-tag-warn">changed — rebuild</span>' : '';
  $('keyfacts').innerHTML = `
    <span class="own-k">Key file</span><span class="mono">${esc(s.key_path)}</span>
    <span class="own-k">Its public key</span><span class="mono">${short(s.public_key)} ${s.trusted ? '<span class="tag green">trusted by this build</span>' : s.pending_rebuild ? '<span class="tag yellow own-tag-warn">new — rebuild needed</span>' : '<span class="tag red">not trusted</span>'}</span>
    <span class="own-k">This build trusts</span><span class="mono">${short(s.trusted_key)}</span>
    <span class="own-k">Next build trusts</span><span class="mono">${s.repo ? short(s.source_key) + nextNote : '<span class="own-bad">Belchy repo not found — set BELCHY_REPO</span>'}</span>
    <span class="own-k">Unlock key</span><span class="mono">${s.unlock_fp ? `${esc(s.unlock_path)} <span class="tag green">${esc(s.unlock_fp)}</span>` : `<span class="faint">created with the first activation (${esc(s.unlock_path)})</span>`}</span>`;
  $('bkdir').textContent = s.key_path.replace(/[\\/][^\\/]+$/, '');
  const list = $('backups');
  list.replaceChildren();
  if (!s.backups.length) {
    list.innerHTML = '<div class="own-hint">None yet — a copy is saved here every time the key changes.</div>';
  } else {
    for (const b of s.backups) {
      const row = document.createElement('div');
      row.className = 'own-bk';
      const current = b.public_key === s.public_key;
      row.innerHTML = `<span class="mono own-bk-name" title="${esc(b.path)}">${esc(b.path.split(/[\\/]/).pop())}</span>
        <span class="faint">${esc(new Date(b.modified * 1000).toLocaleString())}</span>
        <span class="mono faint">${esc(b.public_key.slice(0, 12))}…</span>
        <span>${b.trusted ? '<span class="tag green">trusted by this build</span>' : current ? '<span class="tag">same as current</span>' : ''}</span>`;
      const btn = document.createElement('button');
      btn.className = 'btn ghost sm';
      btn.textContent = 'Use this key';
      btn.disabled = current;
      btn.addEventListener('click', async () => {
        try {
          await invoke('restore_key', { path: b.path });
          setMsg($('msgkey'), `Switched to ${b.path.split(/[\\/]/).pop()} (the previous key was saved too).`, 'ok');
          await loadStatus();
          loadHistory();
        } catch (e) { setMsg($('msgkey'), String(e), 'err'); }
      });
      row.append(btn);
      list.append(row);
    }
  }
}

$('keybtn').addEventListener('click', async () => {
  $('confirmtxt').value = '';
  $('rotate').disabled = true;
  setMsg($('msgkey'), '');
  $('keymodal').hidden = false;
  await loadStatus();
  renderKeyModal();
  $('confirmtxt').focus();
});
$('keyclose').addEventListener('click', () => ($('keymodal').hidden = true));
$('keymodal').addEventListener('mousedown', (e) => { if (e.target === $('keymodal')) $('keymodal').hidden = true; });
document.addEventListener('keydown', (e) => { if (e.key === 'Escape') $('keymodal').hidden = true; });
$('confirmtxt').addEventListener('input', () => { $('rotate').disabled = $('confirmtxt').value.trim().toUpperCase() !== 'NEW KEY'; });
$('rotate').addEventListener('click', async () => {
  $('rotate').disabled = true;
  setMsg($('msgkey'), 'Generating…');
  try {
    const r = await invoke('rotate_key');
    setMsg($('msgkey'), r.source_path ? `New key ${r.public_key.slice(0, 12)}… saved; the previous one is in ${r.backup_path ? r.backup_path.split(/[\\/]/).pop() : '(there was none)'}.` : `New key saved. Paste this into license-core/src/lib.rs by hand: ${r.const_line}`, 'ok');
    $('confirmtxt').value = '';
    await loadStatus();
    loadHistory();
    setTimeout(() => ($('keymodal').hidden = true), 1600);
  } catch (e) {
    setMsg($('msgkey'), String(e), 'err');
    $('rotate').disabled = false;
  }
});

// ---------------------------------------------------------------- 1. issue

function renderEdition() {
  $('edition').querySelectorAll('button').forEach((b) => b.classList.toggle('on', b.dataset.v === edition));
  $('edhint').textContent = EDITION_HINT[edition];
}

function expiryUnix() {
  if (span === 'until') {
    const v = $('until').value;
    if (!v) return null;
    return Date.parse(v + 'T23:59:59Z') / 1000;
  }
  return Math.floor(Date.now() / 1000) + span * 86400;
}

function renderSpans() {
  const box = $('spans');
  box.replaceChildren();
  for (const [label, v] of SPANS) {
    const b = document.createElement('button');
    b.className = 'chip-toggle sm' + (span === v ? ' on' : '');
    b.textContent = label;
    b.addEventListener('click', () => { span = v; renderSpans(); if (v === 'until') $('until').focus(); });
    box.append(b);
  }
  $('untilrow').hidden = span !== 'until';
  const e = expiryUnix();
  $('expiry').textContent = e ? `Expires ${day(e)} · ${daysLeft(e) + 1} day${daysLeft(e) + 1 === 1 ? '' : 's'} from now` : 'Pick the expiry date.';
}

$('edition').addEventListener('click', (e) => { const b = e.target.closest('button'); if (b) { edition = b.dataset.v; renderEdition(); } });
$('until').addEventListener('input', renderSpans);
$('name').addEventListener('keydown', (e) => { if (e.key === 'Enter') $('issue').click(); });

$('issue').addEventListener('click', async () => {
  const name = $('name').value.trim();
  if (!name) { setMsg($('msg1'), 'Enter the licensee’s name.', 'err'); $('name').focus(); return; }
  if (span === 'until' && !$('until').value) { setMsg($('msg1'), 'Pick the expiry date.', 'err'); return; }
  $('issue').disabled = true;
  setMsg($('msg1'), 'Signing…');
  try {
    const r = await invoke('issue', { name, edition, days: span === 'until' ? null : span, until: span === 'until' ? $('until').value : null });
    lastKey = r;
    $('keyout').value = r.key;
    $('copykey').disabled = $('copykeymsg').disabled = false;
    $('issued-tag').hidden = false;
    setMsg($('msg1'), `${r.lid} · ${EDITION_LABEL[r.edition]} · until ${day(r.expires)}`, 'ok');
    loadHistory();
  } catch (e) {
    setMsg($('msg1'), String(e), 'err');
  } finally {
    $('issue').disabled = document.body.classList.contains('own-nokey');
  }
});

const keyMessage = (r) => `Hi ${r.name},

Here is your Belchy licence (${EDITION_LABEL[r.edition] || r.edition} edition, valid until ${day(r.expires)}):

${r.key}

Install Belchy, paste the key into the activation window and click Continue. Then send me the activation request it shows, and I'll send you back the activation response.`;

$('copykey').addEventListener('click', (e) => lastKey && copy(lastKey.key, e.currentTarget));
$('copykeymsg').addEventListener('click', (e) => lastKey && copy(keyMessage(lastKey), e.currentTarget));

// ---------------------------------------------------------------- 2. activate

let peekToken = 0;
async function peek() {
  const my = ++peekToken;
  const text = $('req').value.trim();
  const info = $('reqinfo');
  $('sign').disabled = true;
  if (!text) { info.hidden = true; return; }
  try {
    const r = await invoke('peek', { request: text });
    if (my !== peekToken) return;
    const left = daysLeft(r.license_expires);
    const expired = r.license_expires * 1000 < Date.now();
    info.className = 'own-info' + (expired ? ' bad' : '');
    info.innerHTML = `
      <span class="own-k">Licensee</span><span><b>${esc(r.name)}</b></span>
      <span class="own-k">Edition</span><span><span class="own-ed own-ed-${esc(r.edition)}">${esc(EDITION_LABEL[r.edition] || r.edition)}</span></span>
      <span class="own-k">Licence</span><span class="mono">${esc(r.lid)}</span>
      <span class="own-k">Licence expires</span><span class="${expired ? 'own-bad' : ''}">${day(r.license_expires)} · ${expired ? 'expired' : `${left + 1} day${left === 0 ? '' : 's'} left`}</span>
      <span class="own-k">Machine</span><span class="mono" title="${esc(r.fp)}">${esc(r.fp.slice(0, 12))}</span>
      <span class="own-k">Belchy version</span><span class="mono">${esc(r.app || '—')}</span>`;
    info.hidden = false;
    $('sign').disabled = expired || document.body.classList.contains('own-nokey');
    setMsg($('msg2'), expired ? 'That licence has expired — issue a new key.' : '', expired ? 'err' : '');
  } catch (e) {
    if (my !== peekToken) return;
    info.className = 'own-info bad';
    info.textContent = String(e);
    info.hidden = false;
  }
}
$('req').addEventListener('input', peek);
$('cap').addEventListener('change', () => { $('capuntil').hidden = $('cap').value !== 'until'; });

$('sign').addEventListener('click', async () => {
  const cap = $('cap').value;
  if (cap === 'until' && !$('capuntil').value) { setMsg($('msg2'), 'Pick the date.', 'err'); return; }
  $('sign').disabled = true;
  setMsg($('msg2'), 'Signing…');
  try {
    const r = await invoke('activate', { request: $('req').value, capDays: cap && cap !== 'until' ? +cap : null, capUntil: cap === 'until' ? $('capuntil').value : null });
    lastSigned = r;
    $('respout').value = r.response;
    $('copyresp').disabled = $('copyrespmsg').disabled = false;
    $('signed-tag').hidden = false;
    setMsg($('msg2'), `${r.name} · machine ${r.fp.slice(0, 12)} · until ${day(r.expires)}`, 'ok');
    loadHistory();
  } catch (e) {
    setMsg($('msg2'), String(e), 'err');
  } finally {
    $('sign').disabled = false;
  }
});

const respMessage = (r) => `Here is the activation response for your machine — paste it into Belchy's activation window and click Activate:

${r.response}

It is valid until ${day(r.expires)} and only works on that machine.`;

$('copyresp').addEventListener('click', (e) => lastSigned && copy(lastSigned.response, e.currentTarget));
$('copyrespmsg').addEventListener('click', (e) => lastSigned && copy(respMessage(lastSigned), e.currentTarget));

// ---------------------------------------------------------------- history

function renderHistory() {
  const q = $('histq').value.trim().toLowerCase();
  const rows = history.filter((h) => !q || `${h.name} ${h.edition} ${h.lid} ${h.fp} ${h.kind}`.toLowerCase().includes(q));
  $('histcount').textContent = history.length;
  $('histempty').hidden = history.length > 0;
  const tb = $('hist');
  tb.innerHTML = rows.map((h) => {
    if (h.kind === 'rotation') {
      return `<tr class="own-rot">
        <td class="faint">${esc(new Date(h.at * 1000).toLocaleString())}</td>
        <td><span class="tag yellow own-tag-warn">Key changed</span></td>
        <td colspan="2">Signing key changed</td>
        <td class="mono" title="new public key">${esc(h.lid)}…</td>
        <td class="faint">—</td><td></td><td></td>
      </tr>`;
    }
    const left = daysLeft(h.expires);
    const exp = h.expires * 1000 < Date.now();
    return `<tr>
      <td class="faint">${esc(new Date(h.at * 1000).toLocaleString())}</td>
      <td><span class="tag ${h.kind === 'key' ? 'accent' : ''}">${h.kind === 'key' ? 'Licence key' : 'Activation'}</span></td>
      <td>${esc(h.name)}</td>
      <td><span class="own-ed own-ed-${esc(h.edition)}">${esc(EDITION_LABEL[h.edition] || h.edition)}</span></td>
      <td class="mono">${esc(h.lid)}</td>
      <td class="${exp ? 'own-bad' : ''}">${day(h.expires)} <span class="faint">${exp ? 'expired' : `· ${left + 1} d`}</span></td>
      <td class="mono faint" title="${esc(h.fp)}">${esc(h.fp ? h.fp.slice(0, 12) : '')}</td>
      <td class="own-acts">${h.token ? `<button class="btn ghost sm" data-i="${history.indexOf(h)}">${icon('copy')}<span>Copy ${h.kind === 'key' ? 'key' : 'response'}</span></button>` : ''}</td>
    </tr>`;
  }).join('');
}

async function loadHistory() {
  try { history = await invoke('history'); } catch { history = []; }
  renderHistory();
}

$('hist').addEventListener('click', (e) => {
  const b = e.target.closest('button[data-i]');
  if (b) copy(history[+b.dataset.i].token, b);
});
$('histq').addEventListener('input', renderHistory);

// ---------------------------------------------------------------- start

renderEdition();
renderSpans();
hydrateIcons();
loadStatus().then((s) => { if (!s.trusted) { $('issue').disabled = true; } });
loadHistory();
$('name').focus();
