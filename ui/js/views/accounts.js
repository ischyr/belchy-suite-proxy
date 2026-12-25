// Test accounts: an encrypted vault of test identities with a built-in authenticator.
// Set up 2FA on a site without a phone (paste the QR screenshot / setup key, or let Belchy catch
// the enrolment in proxied traffic), then use {{vault:label:password}} / {{totp:label}} anywhere.
import { h, toast, split, debounce, contextMenu, confirmDialog, formDialog, modal, copyText, esc } from '../util.js';
import * as es from '../emptystate.js';
import { iconEl, icon } from '../icons.js';
import { invoke, listen } from '../api.js';
import { emit, state } from '../store.js';
import { saveSettings } from '../actions.js';
import { placeholders, refreshVault } from '../vault.js';

let root, bodyEl, listEl, formEl, detectedEl, searchIn, statusChip;
let status = null;
let list = [];
let codes = new Map();
let detected = [];
let selId = null;
let cur = null; // the account being edited (full, with secrets)
let dirty = false;
let visible = false;
let showSecret = false;
let showSession = false;
let q = '';
let timer = null;

const blank = () => ({ id: '', label: '', role: '', hosts: '', username: '', email: '', password: '', otp: null, backup_codes: [], fields: [], notes: '' });
const otpUri = (o) => `otpauth://${o.kind || 'totp'}/${encodeURIComponent(o.issuer ? `${o.issuer}:${o.account || ''}` : o.account || 'account')}?secret=${o.secret}${o.issuer ? `&issuer=${encodeURIComponent(o.issuer)}` : ''}&algorithm=${o.algorithm}&digits=${o.digits}&period=${o.period}${o.kind === 'hotp' ? `&counter=${o.counter}` : ''}`;
const fmtCode = (c) => (c && c.length === 6 ? `${c.slice(0, 3)} ${c.slice(3)}` : c && c.length === 8 ? `${c.slice(0, 4)} ${c.slice(4)}` : c || '');

function strongPassword(n = 20) {
  const cs = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_=+?';
  const r = crypto.getRandomValues(new Uint32Array(n));
  let p = [...r].map((x) => cs[x % cs.length]).join('');
  // make sure every class is present
  if (!/[A-Z]/.test(p) || !/[a-z]/.test(p) || !/\d/.test(p) || !/[^A-Za-z0-9]/.test(p)) return strongPassword(n);
  return p;
}

// ---------------------------------------------------------------------------- data

async function load() {
  try {
    status = await invoke('vault_status');
    list = status.locked ? [] : await invoke('vault_list');
    detected = await invoke('vault_detected');
  } catch (e) { toast(String(e), 'error'); }
  render();
  await tick();
}

async function tick() {
  if (!status || status.locked || !list.some((a) => a.otp_kind)) return;
  try {
    const cs = await invoke('vault_codes');
    codes = new Map(cs.map((c) => [c.id, c]));
  } catch { return; }
  for (const el of root.querySelectorAll('[data-code]')) {
    const c = codes.get(el.dataset.code);
    if (!c) continue;
    const big = el.classList.contains('va-bigcode');
    el.querySelector('.va-code-v').textContent = fmtCode(c.code);
    const bar = el.querySelector('.va-code-bar > div');
    if (bar) bar.style.width = c.kind === 'hotp' ? '100%' : `${(c.remaining / c.period) * 100}%`;
    el.classList.toggle('low', c.kind !== 'hotp' && c.remaining <= 5);
    const left = el.querySelector('.va-code-left');
    if (left) left.textContent = c.kind === 'hotp' ? 'counter' : `${c.remaining}s`;
    const nx = el.querySelector('.va-code-next');
    if (nx && big) nx.textContent = c.kind === 'hotp' ? `next ${fmtCode(c.next)}` : `next ${fmtCode(c.next)}`;
  }
}

function codeEl(id, big = false) {
  const el = h('div', { class: 'va-code' + (big ? ' va-bigcode' : ''), 'data-code': id, title: 'Click to copy the code' },
    h('span', { class: 'va-code-v mono' }, fmtCode(codes.get(id)?.code || '······')),
    big ? null : h('span', { class: 'va-code-left mono' }, ''),
    h('div', { class: 'va-code-bar' }, h('div', {})),
    big ? h('span', { class: 'va-code-next mono' }, '') : null);
  el.addEventListener('click', (e) => {
    e.stopPropagation();
    const c = codes.get(id);
    if (c) { copyText(c.code); toast(`Copied ${fmtCode(c.code)} · ${c.kind === 'hotp' ? 'HOTP' : `${c.remaining}s left`}`, 'ok', 1500); }
  });
  return el;
}

// ---------------------------------------------------------------------------- render

function render() {
  if (!bodyEl) return;
  renderStatus();
  if (status?.error && !status.locked && !list.length) {
    bodyEl.replaceChildren(h('div', { class: 'va-lock' }, h('div', { class: 'va-lock-t' }, 'The vault could not be opened'), h('p', {}, status.error)));
    return;
  }
  if (status?.locked) { renderLocked(); return; }
  if (!bodyEl.querySelector('.va-split')) bodyEl.replaceChildren(layout);
  renderList();
  renderDetected();
  renderForm();
}

function renderStatus() {
  if (!status) return;
  statusChip.className = 'va-chip ' + (status.locked ? 'locked' : status.mode === 'password' ? 'pw' : 'os');
  statusChip.replaceChildren(iconEl(status.locked ? 'lock' : 'shieldcheck'),
    status.locked ? 'Locked' : status.mode === 'password' ? 'Master password' : status.mode === 'os' ? 'Protected by your Windows account' : 'Key file');
  statusChip.title = `${status.protection}\n${status.path}`;
}

function renderLocked() {
  const pw = h('input', { class: 'input', type: 'password', placeholder: 'Master password', autocomplete: 'off' });
  const go = async () => {
    try { await invoke('vault_unlock', { password: pw.value }); pw.value = ''; await load(); refreshVault(); toast('Vault unlocked', 'ok', 1200); }
    catch (e) { toast(String(e), 'error'); pw.select(); }
  };
  pw.addEventListener('keydown', (e) => e.key === 'Enter' && go());
  bodyEl.replaceChildren(h('div', { class: 'va-lock' },
    h('span', { class: 'va-lock-i', html: icon('lock') }),
    h('div', { class: 'va-lock-t' }, 'The vault is locked'),
    h('p', {}, 'Test accounts and 2FA secrets are encrypted with your master password. Until you unlock, {{vault:…}} and {{totp:…}} placeholders are left as they are.'),
    h('div', { class: 'va-lock-f' }, pw, h('button', { class: 'btn primary', onclick: go }, 'Unlock'))));
  setTimeout(() => pw.focus(), 50);
}

function matchesQ(a) {
  if (!q) return true;
  const hay = `${a.label} ${a.role} ${a.username} ${a.email} ${a.hosts} ${a.otp_issuer}`.toLowerCase();
  return q.toLowerCase().split(/\s+/).every((w) => hay.includes(w));
}

function renderList() {
  const rows = list.filter(matchesQ).sort((a, b) => a.label.localeCompare(b.label));
  listEl.replaceChildren();
  if (!list.length) {
    listEl.append(h('div', { class: 'va-empty' },
      h('div', { class: 'va-empty-t' }, 'No test accounts yet'),
      h('p', {}, 'Store the identities you test with: role, username, password and their 2FA. Belchy works as the authenticator app, so you never need your phone.'),
      h('div', { class: 'va-empty-a' }, h('button', { class: 'btn primary sm', onclick: newAccount }, iconEl('plus'), 'New account'), h('button', { class: 'btn sm', onclick: () => enrolDialog() }, iconEl('key'), 'Set up 2FA…'))));
    return;
  }
  for (const a of rows) {
    const row = h('div', { class: 'va-row' + (a.id === selId ? ' sel' : ''), onclick: () => select(a.id) },
      h('div', { class: 'va-row-main' },
        h('div', { class: 'va-row-top' }, h('span', { class: 'va-label' }, a.label), a.role ? h('span', { class: 'va-role' }, a.role) : null,
          a.session && a.session.length ? h('span', { class: 'va-sess', title: `Session: ${a.session.join(', ')} · ${a.session_source}` }, 'session') : null),
        h('div', { class: 'va-row-sub mono' }, a.username || a.email || '—', a.hosts ? h('span', { class: 'va-hosts' }, ` · ${a.hosts}`) : null)),
      a.otp_kind ? codeEl(a.id) : h('span', { class: 'va-no2fa' }, 'no 2FA'));
    row.addEventListener('contextmenu', (e) => { e.preventDefault(); rowMenu(a, e); });
    listEl.append(row);
  }
  if (!rows.length) listEl.append(es.note(es.noMatch(''), 'sm'));
}

function rowMenu(a, e) {
  contextMenu(e.clientX, e.clientY, [
    { header: a.label },
    a.otp_kind ? { label: 'Copy 2FA code', action: () => { const c = codes.get(a.id); if (c) copyText(c.code); } } : null,
    { label: 'Copy password', action: async () => { const f = await invoke('vault_get', { id: a.id }); if (f) { copyText(f.password); toast('Password copied', 'ok', 1200); } } },
    { label: 'Copy username', action: () => copyText(a.username) },
    { sep: true },
    ...placeholders(a).map(([l, p]) => ({ label: `Copy ${p}`, action: () => copyText(p) })),
    { sep: true },
    { label: 'Set up 2FA…', action: () => enrolDialog({ accountId: a.id }) },
    { label: 'Delete', danger: true, action: () => del(a) },
  ].filter(Boolean));
}

function renderDetected() {
  detectedEl.hidden = !detected.length;
  detectedEl.replaceChildren(
    h('div', { class: 'va-det-h' }, iconEl('alert'), `2FA set up in the browser (${detected.length})`),
    ...detected.map((d) => h('div', { class: 'va-det' },
      h('div', { class: 'va-det-main' },
        h('div', {}, h('b', {}, d.info.otp.issuer || d.host), d.info.otp.account ? ` · ${d.info.otp.account}` : ''),
        h('div', { class: 'va-row-sub' }, `${d.info.source} · ${d.host}`)),
      h('button', { class: 'btn primary sm', onclick: () => enrolDialog({ detected: d }) }, 'Save…'),
      h('button', { class: 'btn ghost sm icon', title: 'Dismiss', html: icon('x'), onclick: async () => { await invoke('vault_dismiss', { id: d.id }); detected = detected.filter((x) => x.id !== d.id); renderDetected(); } }))));
}

async function select(id) {
  if (id === selId && cur) return;
  if (dirty && !(await confirmDialog('Discard changes?', 'The account you are editing has unsaved changes.', { ok: 'Discard', danger: true }))) return;
  try {
    cur = id ? await invoke('vault_get', { id }) : blank();
    selId = id;
    dirty = false;
    showSecret = false;
    renderList();
    renderForm();
  } catch (e) { toast(String(e), 'error'); }
}

function newAccount() {
  selId = null;
  cur = blank();
  dirty = true;
  renderList();
  renderForm();
  formEl.querySelector('input')?.focus();
}

function field(label, input, extra = null, hint = null) {
  return h('label', { class: 'va-field' }, h('span', { class: 'va-flabel' }, label), h('div', { class: 'va-fin' }, input, extra), hint ? h('span', { class: 'va-fhint' }, hint) : null);
}

function bindInput(key, attrs = {}) {
  const el = h('input', { class: 'input sm', spellcheck: 'false', autocomplete: 'off', ...attrs });
  el.value = cur[key] || '';
  el.addEventListener('input', () => { cur[key] = el.value; dirty = true; if (key === 'label') renderPlaceholders(); });
  return el;
}

let phEl;
function renderPlaceholders() {
  if (!phEl) return;
  const l = (cur.label || 'label').trim() || 'label';
  const fake = { label: l, email: cur.email, otp_kind: cur.otp?.kind, backup_left: (cur.backup_codes || []).filter((b) => !b.used).length, fields: (cur.fields || []).map((f) => f.name).filter(Boolean) };
  phEl.replaceChildren(...placeholders(fake).map(([label, p]) => h('button', { class: 'va-ph', title: `Copy · ${label}`, onclick: () => { copyText(p); toast('Copied', 'ok', 900); } }, h('span', { class: 'mono' }, p))));
}

function renderForm() {
  if (!cur) {
    formEl.replaceChildren(es.note(list.length ? 'Select an account, or create a new one' : es.idle('Nothing to show yet', 'Login details, sessions and 2FA codes of the selected account open here.', 'key')));
    return;
  }
  const pw = bindInput('password', { type: 'password', class: 'input sm mono' });
  const eye = h('button', { class: 'btn ghost sm icon', title: 'Show / hide', html: icon('eye'), onclick: (e) => { e.preventDefault(); pw.type = pw.type === 'password' ? 'text' : 'password'; } });
  const copyPw = h('button', { class: 'btn ghost sm icon', title: 'Copy password', html: icon('copy'), onclick: (e) => { e.preventDefault(); copyText(pw.value); toast('Password copied', 'ok', 1000); } });
  const gen = h('button', { class: 'btn ghost sm', title: 'Generate a strong password (for registering a new account)', onclick: (e) => { e.preventDefault(); pw.value = strongPassword(); pw.type = 'text'; cur.password = pw.value; dirty = true; } }, 'Generate');

  // ---- two-factor
  const o = cur.otp;
  const otpBox = h('div', { class: 'va-otp' });
  if (o) {
    const meta = [o.issuer, o.account, o.algorithm, `${o.digits} digits`, o.kind === 'hotp' ? `HOTP counter ${o.counter}` : `${o.period}s`].filter(Boolean).join(' · ');
    otpBox.append(
      cur.id ? codeEl(cur.id, true) : h('div', { class: 'va-faint' }, 'Save the account to see its codes'),
      h('div', { class: 'va-otp-side' },
        h('div', { class: 'va-otp-meta' }, meta),
        h('div', { class: 'va-otp-actions' },
          cur.id && o.kind === 'hotp' ? h('button', { class: 'btn sm', onclick: async () => { await invoke('vault_hotp_used', { id: cur.id }); cur = await invoke('vault_get', { id: cur.id }); renderForm(); } }, 'Code used → next') : null,
          h('button', { class: 'btn ghost sm', onclick: () => { showSecret = !showSecret; renderForm(); } }, showSecret ? 'Hide setup key' : 'Show setup key'),
          h('button', { class: 'btn ghost sm', onclick: () => enrolDialog({ accountId: cur.id, editing: true }) }, 'Replace…'),
          h('button', { class: 'btn ghost sm danger', onclick: () => { cur.otp = null; dirty = true; renderForm(); } }, 'Remove 2FA')),
        showSecret ? h('div', { class: 'va-secret' },
          h('span', { class: 'mono' }, o.secret.replace(/(.{4})/g, '$1 ').trim()),
          h('button', { class: 'btn ghost sm', onclick: () => { copyText(o.secret); toast('Setup key copied', 'ok', 1000); } }, 'Copy key'),
          h('button', { class: 'btn ghost sm', title: 'otpauth:// link (import into another authenticator)', onclick: () => { copyText(otpUri(o)); toast('otpauth link copied', 'ok', 1000); } }, 'Copy link')) : null));
  } else {
    otpBox.append(h('div', { class: 'va-otp-none' },
      h('button', { class: 'btn sm', onclick: () => enrolDialog({ accountId: cur.id || null, editing: true }) }, iconEl('key'), 'Set up 2FA…'),
      h('span', { class: 'va-faint' }, 'When the site shows its QR code, paste a screenshot of it here (or the setup key). Belchy then gives you the 6-digit codes, no phone needed.')));
  }

  // ---- backup codes
  const bc = h('div', { class: 'va-bc' });
  (cur.backup_codes || []).forEach((b, i) => {
    const cb = h('input', { type: 'checkbox', title: 'Used' });
    cb.checked = !!b.used;
    cb.addEventListener('change', () => { b.used = cb.checked; dirty = true; row.classList.toggle('used', b.used); renderPlaceholders(); });
    const row = h('div', { class: 'va-bc-row' + (b.used ? ' used' : '') }, cb, h('span', { class: 'mono' }, b.code),
      h('button', { class: 'btn ghost sm icon', title: 'Copy', html: icon('copy'), onclick: () => copyText(b.code) }),
      h('button', { class: 'btn ghost sm icon', title: 'Remove', html: icon('x'), onclick: () => { cur.backup_codes.splice(i, 1); dirty = true; renderForm(); } }));
    bc.append(row);
  });
  const addCodes = h('button', { class: 'btn ghost sm', onclick: async () => {
    const r = await formDialog('Add backup / recovery codes', [{ key: 'codes', label: 'Paste the codes (one per line, or separated by spaces)', type: 'textarea', value: '' }], { ok: 'Add' });
    if (!r?.codes) return;
    const add = r.codes.split(/[\s,;]+/).map((x) => x.trim()).filter(Boolean);
    cur.backup_codes = [...(cur.backup_codes || []), ...add.map((code) => ({ code, used: false }))];
    dirty = true;
    renderForm();
  } }, iconEl('plus'), 'Add codes');

  // ---- custom fields
  const fl = h('div', { class: 'va-fields' });
  (cur.fields || []).forEach((f, i) => {
    const n = h('input', { class: 'input sm', placeholder: 'name, e.g. api_key', value: f.name, spellcheck: 'false' });
    const v = h('input', { class: 'input sm mono', placeholder: 'value', value: f.value, type: f.secret ? 'password' : 'text', spellcheck: 'false', autocomplete: 'off' });
    const s = h('input', { type: 'checkbox', title: 'Secret: hidden, and masked from the AI Assistant' });
    s.checked = !!f.secret;
    n.addEventListener('input', () => { f.name = n.value.replace(/[:{}]/g, ''); dirty = true; renderPlaceholders(); });
    v.addEventListener('input', () => { f.value = v.value; dirty = true; });
    s.addEventListener('change', () => { f.secret = s.checked; v.type = s.checked ? 'password' : 'text'; dirty = true; });
    fl.append(h('div', { class: 'va-frow' }, n, v, h('label', { class: 'va-secretcb' }, s, 'secret'),
      h('button', { class: 'btn ghost sm icon', title: 'Remove', html: icon('x'), onclick: () => { cur.fields.splice(i, 1); dirty = true; renderForm(); } })));
  });

  // ---- logged-in session (Auth matrix)
  const sess = h('div', { class: 'va-session' });
  if (!cur.id) {
    sess.append(h('div', { class: 'va-faint' }, 'Save the account first.'));
  } else if (cur.session && cur.session.length) {
    const masked = (l) => {
      const [k, ...rest] = l.split(':');
      const v = rest.join(':').trim();
      return showSession ? l : `${k}: ${v.length > 14 ? v.slice(0, 6) + '…' + v.slice(-4) : '••••'}`;
    };
    sess.append(
      h('div', { class: 'va-sess-lines mono' }, cur.session.map((l) => h('div', { class: 'va-sess-line', title: showSession ? l : '' }, masked(l)))),
      h('div', { class: 'va-sess-meta' }, `${cur.session_source || 'set'} · ${ago(cur.session_at)}`),
      h('div', { class: 'va-otp-actions' },
        h('button', { class: 'btn ghost sm', onclick: () => { showSession = !showSession; renderForm(); } }, showSession ? 'Hide values' : 'Show values'),
        h('button', { class: 'btn ghost sm', onclick: () => editSession(cur) }, 'Edit…'),
        h('button', { class: 'btn ghost sm', onclick: () => { copyText(cur.session.join('\n')); toast('Session headers copied', 'ok', 1000); } }, 'Copy'),
        h('button', { class: 'btn ghost sm danger', onclick: () => setSession(cur.id, []) }, 'Clear')));
  } else {
    sess.append(h('div', { class: 'va-otp-none' },
      h('button', { class: 'btn sm', onclick: () => editSession(cur) }, iconEl('edit'), 'Enter session…'),
      h('span', { class: 'va-faint' }, cur.password
        ? 'Log in as this account through the proxy and Belchy captures its session automatically, or right-click one of its requests in History › Use session for account.'
        : 'Store the password above and log in as this account through the proxy: Belchy then captures its session. Or right-click one of its requests in History › Use session for account.')));
  }

  const notes = h('textarea', { class: 'input va-notes', placeholder: 'Notes: how this account was created, what it can access…' });
  notes.value = cur.notes || '';
  notes.addEventListener('input', () => { cur.notes = notes.value; dirty = true; });
  phEl = h('div', { class: 'va-phs' });

  formEl.replaceChildren(
    h('div', { class: 'va-form-h' },
      h('span', { class: 'va-form-t' }, cur.id ? cur.label : 'New account'),
      h('div', { class: 'spacer' }),
      cur.id ? h('button', { class: 'btn ghost sm danger', onclick: () => del(cur) }, iconEl('trash'), 'Delete') : null,
      h('button', { class: 'btn primary sm', title: 'Save (Ctrl+S)', onclick: saveAccount }, iconEl('check'), 'Save')),
    h('div', { class: 'va-form-b' },
      h('div', { class: 'va-grid' },
        field('Label', bindInput('label', { placeholder: 'alice-admin' }), null, 'Names the account in {{vault:label:…}}'),
        field('Role', bindInput('role', { placeholder: 'admin, user, tenant B…' })),
        field('Username', bindInput('username', { class: 'input sm mono' })),
        field('Email', bindInput('email', { class: 'input sm mono' })),
        field('Password', pw, h('div', { class: 'va-inline' }, eye, copyPw, gen)),
        field('Hosts', bindInput('hosts', { placeholder: 'app.example.com, *.example.com', class: 'input sm mono' }), null, 'Where this account works: these accounts come first in "Insert from vault"')),
      h('div', { class: 'va-sec' }, h('div', { class: 'va-sec-h' }, 'Two-factor authentication'), otpBox),
      h('div', { class: 'va-sec' }, h('div', { class: 'va-sec-h' }, 'Session', h('span', { class: 'va-faint' }, ' · what the Auth matrix sends as this account')), sess),
      h('div', { class: 'va-sec' }, h('div', { class: 'va-sec-h' }, 'Backup codes', h('div', { class: 'spacer' }), addCodes), bc.childNodes.length ? bc : h('div', { class: 'va-faint' }, 'None stored. {{vault:label:backup}} gives the first unused one.')),
      h('div', { class: 'va-sec' }, h('div', { class: 'va-sec-h' }, 'Extra fields', h('div', { class: 'spacer' }),
        h('button', { class: 'btn ghost sm', onclick: () => { cur.fields = [...(cur.fields || []), { name: '', value: '', secret: true }]; dirty = true; renderForm(); } }, iconEl('plus'), 'Field')),
        fl.childNodes.length ? fl : h('div', { class: 'va-faint' }, 'API keys, PINs, security answers, tenant ids…')),
      h('div', { class: 'va-sec' }, h('div', { class: 'va-sec-h' }, 'Notes'), notes),
      h('div', { class: 'va-sec' }, h('div', { class: 'va-sec-h' }, 'Use in requests', h('span', { class: 'va-faint' }, ' · filled in when sent from Repeater, Intruder, Fuzzer, Intercept, Macros, Access Control and the Assistant (which never sees the values)')), phEl)));
  renderPlaceholders();
  tick();
}

function ago(ms) {
  if (!ms) return '';
  const s = Math.max(0, Math.round((Date.now() - ms) / 1000));
  if (s < 60) return 'just now';
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < 86400) return `${Math.round(s / 3600)} h ago`;
  return new Date(ms).toLocaleString();
}

async function setSession(id, lines) {
  try {
    await invoke('vault_set_session', { id, lines });
    if (cur && cur.id === id) cur = await invoke('vault_get', { id });
    list = await invoke('vault_list');
    renderList();
    renderForm();
  } catch (e) { toast(String(e), 'error', 5000); }
}

async function editSession(a) {
  const r = await formDialog(`Session for ${a.label}`, [{ key: 'lines', label: 'Header lines sent as this account, one per line (Cookie: …, Authorization: Bearer …, X-Api-Key: …)', type: 'textarea', value: (a.session || []).join('\n') }], { ok: 'Save' });
  if (r == null) return;
  await setSession(a.id, String(r.lines || '').split('\n').map((l) => l.trim()).filter(Boolean));
}

async function saveAccount() {
  if (!cur) return;
  try {
    const a = await invoke('vault_save', { account: cur });
    cur = a;
    selId = a.id;
    dirty = false;
    list = await invoke('vault_list');
    renderList();
    renderForm();
    toast(`Saved ${a.label}`, 'ok', 1200);
    return a;
  } catch (e) { toast(String(e), 'error', 5000); }
}

async function del(a) {
  if (!(await confirmDialog('Delete account?', `${a.label} and its stored password / 2FA secret will be removed from the vault.`, { ok: 'Delete', danger: true }))) return;
  try {
    await invoke('vault_delete', { id: a.id });
    if (selId === a.id) { selId = null; cur = null; dirty = false; }
    await load();
  } catch (e) { toast(String(e), 'error'); }
}

// ---------------------------------------------------------------------------- 2FA enrolment

/**
 * Set up 2FA: from a QR screenshot (paste / drop / file), a setup key or otpauth link, a Google
 * Authenticator export, or an enrolment detected in traffic. Shows the live code to type into
 * the site, then saves to an existing or new account.
 */
export function enrolDialog({ accountId = null, detected: det = null, editing = false } = {}) {
  let found = det ? [det.info] : [];
  const origin = det ? { host: det.host } : {};
  const results = h('div', { class: 'va-en-results' });
  const err = h('div', { class: 'va-en-err' });
  const keyIn = h('textarea', { class: 'input mono va-en-key', placeholder: 'Setup key (JBSW Y3DP EHPK 3PXP) or otpauth://… link, or a Google Authenticator export link', spellcheck: 'false' });
  const fileIn = h('input', { type: 'file', accept: 'image/*', hidden: true });
  const drop = h('div', { class: 'va-drop', tabindex: '0' },
    h('span', { html: icon('upload') }),
    h('div', {}, h('b', {}, 'Paste a screenshot of the QR code'), ' (Win+Shift+S, then Ctrl+V), drop an image here, or ', h('button', { class: 'db-link', onclick: () => fileIn.click() }, 'choose a file')));
  let refresh = null;

  const setFound = (list, msg = '') => {
    found = list;
    err.textContent = msg;
    renderResults();
  };
  const decodeImage = async (blob) => {
    err.textContent = 'Reading the QR code…';
    const data = await new Promise((r) => { const fr = new FileReader(); fr.onload = () => r(fr.result); fr.readAsDataURL(blob); });
    try {
      const r = await invoke('vault_decode_qr', { data });
      if (r.found.length) setFound(r.found);
      else setFound([], r.texts.length ? `The QR code says “${r.texts[0].slice(0, 80)}”: that's not a 2FA setup code.` : 'No QR code found in that image. Crop closer to the code, or paste the setup key instead.');
    } catch (e) { setFound([], String(e)); }
  };
  const parseKey = debounce(async () => {
    const t = keyIn.value.trim();
    if (!t) return setFound(det ? [det.info] : []);
    try {
      const r = await invoke('vault_parse', { text: t });
      setFound(r, r.length ? '' : 'Not a setup key or otpauth link (setup keys are letters A–Z and digits 2–7).');
    } catch (e) { setFound([], String(e)); }
  }, 250);
  keyIn.addEventListener('input', parseKey);
  fileIn.addEventListener('change', () => fileIn.files[0] && decodeImage(fileIn.files[0]));
  drop.addEventListener('dragover', (e) => { e.preventDefault(); drop.classList.add('over'); });
  drop.addEventListener('dragleave', () => drop.classList.remove('over'));
  drop.addEventListener('drop', (e) => { e.preventDefault(); drop.classList.remove('over'); const f = [...e.dataTransfer.files].find((x) => x.type.startsWith('image/')); if (f) decodeImage(f); });
  const onPaste = (e) => {
    const img = [...(e.clipboardData?.items || [])].find((i) => i.type.startsWith('image/'));
    if (img) { e.preventDefault(); decodeImage(img.getAsFile()); }
  };
  addEventListener('paste', onPaste, true);

  // one target selector per found secret
  const targets = [];
  function renderResults() {
    results.replaceChildren();
    targets.length = 0;
    if (!found.length) return;
    found.forEach((f, i) => {
      const o = f.otp;
      const sel = h('select', { class: 'select sm' },
        h('option', { value: '' }, '+ New account'),
        ...list.map((a) => h('option', { value: a.id }, `${a.label}${a.otp_kind ? ' (replace its 2FA)' : ''}`)));
      if (accountId) sel.value = accountId;
      else if (found.length === 1) {
        // suggest the account whose username / email matches
        const m = list.find((a) => o.account && (a.username === o.account || a.email === o.account));
        if (m) sel.value = m.id;
      }
      const suggested = `${(o.issuer || origin.host || 'account').replace(/[:}{]/g, '').trim()}${o.account ? `-${o.account.split('@')[0]}` : ''}`.replace(/\s+/g, '-').toLowerCase().slice(0, 40);
      const label = h('input', { class: 'input sm', value: suggested, placeholder: 'label' });
      const syncLabel = () => (label.hidden = !!sel.value);
      sel.addEventListener('change', syncLabel);
      syncLabel();
      const use = h('input', { type: 'checkbox', checked: true });
      targets.push({ f, sel, label, use });
      results.append(h('div', { class: 'va-en-card' },
        found.length > 1 ? use : null,
        h('div', { class: 'va-en-info' },
          h('div', { class: 'va-en-name' }, o.issuer || (f.source === 'secret' ? 'Setup key' : 'Unnamed'), o.account ? h('span', { class: 'va-faint' }, ` · ${o.account}`) : null),
          h('div', { class: 'va-faint' }, [o.kind.toUpperCase(), o.algorithm, `${o.digits} digits`, o.kind === 'hotp' ? `counter ${o.counter}` : `${o.period}s`, f.source].join(' · '))),
        h('div', { class: 'va-en-code', 'data-i': i, title: 'Click to copy' }, h('span', { class: 'mono' }, fmtCode(f.code)), h('span', { class: 'va-faint' }, o.kind === 'hotp' ? '' : `${f.remaining}s`)),
        h('div', { class: 'va-en-to' }, h('span', { class: 'va-faint' }, 'Save to'), sel, label)));
    });
    results.querySelectorAll('.va-en-code').forEach((el) => el.addEventListener('click', () => { copyText(found[+el.dataset.i].code); toast('Code copied', 'ok', 900); }));
    results.prepend(h('div', { class: 'va-en-hint' }, iconEl('check'), found.length > 1 ? `${found.length} accounts in this export.` : 'Type this code into the site to finish setting up 2FA, then save.'));
  }
  // keep the preview codes live
  refresh = setInterval(async () => {
    if (!found.length) return;
    try {
      const next = await invoke('vault_parse', { text: found.map((f) => otpUri(f.otp)).join('\n') });
      next.forEach((n, i) => { if (found[i] && n.otp.secret === found[i].otp.secret) { found[i].code = n.code; found[i].remaining = n.remaining; } });
      results.querySelectorAll('.va-en-code').forEach((el) => { const f = found[+el.dataset.i]; if (!f) return; el.children[0].textContent = fmtCode(f.code); el.children[1].textContent = f.otp.kind === 'hotp' ? '' : `${f.remaining}s`; el.classList.toggle('low', f.remaining <= 5); });
    } catch { /* ignore */ }
  }, 1000);

  const save = async (close) => {
    const picks = targets.filter((t) => t.use.checked);
    if (!picks.length) return toast('Nothing to save yet: paste the QR code or the setup key', 'error');
    try {
      let last = null;
      for (const t of picks) {
        const o = t.f.otp;
        let acc;
        if (t.sel.value) acc = await invoke('vault_get', { id: t.sel.value });
        else acc = { ...blank(), label: t.label.value.trim(), username: o.account && !o.account.includes('@') ? o.account : '', email: o.account?.includes('@') ? o.account : '', hosts: origin.host || '' };
        if (editing && cur && t.sel.value === (cur.id || '') && cur.id) acc = { ...cur };
        acc.otp = o;
        last = await invoke('vault_save', { account: acc });
      }
      if (det) { await invoke('vault_dismiss', { id: det.id }); detected = detected.filter((x) => x.id !== det.id); }
      close();
      toast(picks.length > 1 ? `Saved ${picks.length} accounts` : `2FA saved to ${last.label}`, 'ok', 2500);
      list = await invoke('vault_list');
      if (last) { selId = null; dirty = false; await select(last.id); }
      render();
    } catch (e) { toast(String(e), 'error', 6000); }
  };

  const body = h('div', { class: 'va-en' },
    det ? h('div', { class: 'va-en-det' }, iconEl('alert'), `Seen in traffic from ${det.host}: ${det.info.source}`) : null,
    det ? null : drop, fileIn,
    det ? null : keyIn,
    err, results);
  modal({ title: 'Set up two-factor authentication', body, width: 720,
    actions: [{ label: 'Cancel', action: (c) => c() }, { label: 'Save', cls: 'primary', action: save }],
    onClose: () => { removeEventListener('paste', onPaste, true); clearInterval(refresh); } });
  if (det) renderResults();
  else setTimeout(() => drop.focus(), 60);
}

// ---------------------------------------------------------------------------- vault menu

async function securityMenu(e) {
  const r = e.currentTarget.getBoundingClientRect();
  const pwMode = status?.mode === 'password';
  contextMenu(r.left, r.bottom + 4, [
    { header: status?.protection || '' },
    { label: pwMode ? 'Change master password…' : 'Set a master password…', action: () => setPassword(pwMode) },
    pwMode ? { label: 'Remove master password…', action: () => removePassword() } : null,
    pwMode ? { label: 'Lock now', action: async () => { await invoke('vault_lock'); selId = null; cur = null; dirty = false; await load(); refreshVault(); } } : null,
    { sep: true },
    { label: 'Detect 2FA setup in proxied traffic', checked: state.settings?.vault_detect !== false, action: () => saveSettings({ vault_detect: state.settings?.vault_detect === false }) },
    { label: 'Copy vault file path', action: () => copyText(status.path) },
  ].filter(Boolean));
}

async function setPassword(change) {
  const fields = [
    change ? { key: 'current', label: 'Current master password', type: 'password' } : null,
    { key: 'pw', label: 'New master password (8+ characters)', type: 'password' },
    { key: 'pw2', label: 'Repeat it', type: 'password' },
  ].filter(Boolean);
  const r = await formDialog(change ? 'Change master password' : 'Set a master password', fields, { ok: 'Save' });
  if (!r) return;
  if (r.pw !== r.pw2) return toast("The passwords don't match", 'error');
  try {
    await invoke('vault_set_password', { current: r.current || null, new: r.pw });
    toast('Master password set. The vault now starts locked.', 'ok', 4000);
    await load();
  } catch (e) { toast(String(e), 'error', 5000); }
}

async function removePassword() {
  const r = await formDialog('Remove master password', [{ key: 'current', label: 'Current master password', type: 'password' }], { ok: 'Remove' });
  if (!r) return;
  try {
    await invoke('vault_set_password', { current: r.current, new: null });
    toast('Master password removed: the vault is protected by your Windows account again', 'ok', 4000);
    await load();
  } catch (e) { toast(String(e), 'error', 5000); }
}

// ---------------------------------------------------------------------------- page

let layout;

export function init(el) {
  root = el;
  searchIn = h('input', { class: 'input sm', placeholder: 'Search accounts', spellcheck: 'false', style: { width: '220px' } });
  searchIn.addEventListener('input', () => { q = searchIn.value.trim(); renderList(); tick(); });
  statusChip = h('button', { class: 'va-chip', onclick: securityMenu });
  const toolbar = h('div', { class: 'toolbar' },
    searchIn,
    h('button', { class: 'btn sm', onclick: newAccount }, iconEl('plus'), 'New account'),
    h('button', { class: 'btn sm', onclick: () => enrolDialog({ accountId: selId }) }, iconEl('key'), 'Set up 2FA…'),
    h('div', { class: 'spacer' }),
    statusChip);
  listEl = h('div', { class: 'va-list' });
  detectedEl = h('div', { class: 'va-detected', hidden: true });
  formEl = h('div', { class: 'va-form' });
  formEl.addEventListener('keydown', (e) => { if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 's') { e.preventDefault(); saveAccount(); } });
  layout = h('div', { class: 'va-split' }, split([
    h('div', { class: 'card va-left' }, h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Accounts')), listEl, detectedEl),
    h('div', { class: 'card va-right' }, formEl),
  ], { dir: 'h', key: 'va-h', initial: 0.38 }));
  bodyEl = h('div', { class: 'va-body' }, layout);
  root.append(toolbar, bodyEl);

  listen('vault:changed', async (s) => {
    status = s;
    if (!visible) return;
    list = s.locked ? [] : await invoke('vault_list');
    // e.g. a session captured for the open account: show it (unless it's being edited)
    if (!s.locked && cur?.id && !dirty) cur = (await invoke('vault_get', { id: cur.id }).catch(() => null)) || cur;
    render();
  });
  // 2FA enrolled through the proxied browser → offer to save it, wherever the user is
  listen('vault:detected', (d) => {
    detected.push(d);
    if (visible) renderDetected();
    toast(`2FA setup detected on ${d.host}${d.info.otp.account ? ` (${d.info.otp.account})` : ''}`, 'info', 15000, { label: 'Save to vault', onClick: () => { emit('navigate', 'accounts'); setTimeout(() => enrolDialog({ detected: d }), 150); } });
  });
  load();
}

export function show() {
  visible = true;
  load();
  clearInterval(timer);
  timer = setInterval(tick, 1000);
}

export function hide() {
  visible = false;
  clearInterval(timer);
}
