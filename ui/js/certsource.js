// Where a client certificate comes from: the Windows store, a token through its PKCS#11 module, or
// a file. Used by Settings › Client certificates and by the certificate prompt window, so this
// module must not import the store or the pages.
import { h, confirmDialog } from './util.js';
import { iconEl } from './icons.js';
import { invoke } from './api.js';
import * as es from './emptystate.js';

export const isWindows = /win/i.test(navigator.platform || navigator.userAgent);

const GUID = /^\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?$/i;
const SYSTEM_CA = /MS-Organization|Microsoft Intune|Intune MDM|SC_Online_Issuing|Token Signing Public Key/i;

export const daysLeft = (d) => (d ? Math.floor((Date.parse(d + 'T23:59:59Z') - Date.now()) / 864e5) : null);

/** Why a certificate is probably not the one to log in with ('' = it may well be). */
export function unlikely(c) {
  if (daysLeft(c.not_after) < 0) return 'expired';
  if (SYSTEM_CA.test(c.issuer || '') || GUID.test(c.subject || '')) return 'used by Windows itself';
  if (c.client_auth === false) return 'not for logging in';
  return '';
}

/** Runs a call that uses the PIN; when only one try is left, asks before spending it. */
export async function withPin(call) {
  try {
    return await call(false);
  } catch (e) {
    if (!String(e).includes('LAST_TRY:')) throw e;
    if (!(await confirmDialog('Last try for this PIN', 'Only one try is left. If this PIN is wrong, the token blocks itself and can be opened again only with its PUK or by its administrator.', { ok: 'Use this PIN', danger: true }))) throw new Error('Stopped. The PIN was not sent to the token.');
    return call(true);
  }
}

export const errText = (e) => String((e && e.message) || e).replace(/^Error: /, '');

/** A list of certificates to choose one from. `cas`: names of the CAs the server accepts. */
export function certList({ cas = () => [], onPick = () => {}, onUse = null, height = '' } = {}) {
  let certs = [];
  let all = false;
  let picked = null;
  const find = h('input', { class: 'input sm', type: 'text', placeholder: 'Search name, issuer, serial…', spellcheck: 'false' });
  const more = h('button', { class: 'btn ghost sm', onclick: () => { all = !all; draw(); } });
  const bar = h('div', { class: 'cp-bar', hidden: true }, find, more);
  const list = h('div', { class: 'cp-list', role: 'listbox', 'aria-label': 'Certificates', style: height ? { height, flex: 'none' } : {} });
  const accepted = (c) => { const i = (c.issuer || '').toLowerCase(); return !!i && cas().some((x) => (x || '').toLowerCase() === i); };

  const choose = (c, focus) => {
    picked = c;
    list.querySelectorAll('.cp-item').forEach((el) => {
      const on = !!c && el.dataset.id === c.id;
      el.classList.toggle('on', on);
      el.setAttribute('aria-selected', on);
      if (on && focus) el.focus();
    });
    onPick(c);
  };
  const row = (c) => {
    const why = unlikely(c);
    const left = daysLeft(c.not_after);
    return h('button', { class: 'cp-item', type: 'button', role: 'option', 'data-id': c.id, onclick: () => choose(c), ondblclick: () => { choose(c); if (onUse) onUse(); } },
      h('div', { class: 'cp-top' },
        h('span', { class: 'cp-name' }, c.subject || '(no name)'),
        h('span', { class: 'cp-tags' },
          accepted(c) ? h('span', { class: 'tag green', title: 'The server says it accepts certificates of this issuer' }, 'accepted by the site') : null,
          why ? h('span', { class: 'tag' + (why === 'expired' ? ' red' : '') }, why) : left != null && left <= 30 ? h('span', { class: 'tag yellow' }, left <= 0 ? 'expires today' : `${left} day${left === 1 ? '' : 's'} left`) : null)),
      h('div', { class: 'cp-meta' }, [c.issuer && `issued by ${c.issuer}`, c.algo, c.not_after && `until ${c.not_after}`, c.store].filter(Boolean).join(' · ')));
  };
  function draw() {
    const q = find.value.trim().toLowerCase();
    const plain = certs.filter((c) => !unlikely(c) || accepted(c));
    const hidden = certs.length - plain.length;
    // when nothing looks right, show everything rather than an empty list
    const base = all || !plain.length ? certs : plain;
    const rows = base
      .filter((c) => !q || [c.subject, c.issuer, c.serial, c.store].join(' ').toLowerCase().includes(q))
      .sort((a, b) => (accepted(b) - accepted(a)) || (!!unlikely(a) - !!unlikely(b)) || String(b.not_after).localeCompare(String(a.not_after)));
    bar.hidden = certs.length < 6 && !hidden;
    more.hidden = !hidden || !plain.length;
    more.textContent = all ? 'Hide the unlikely ones' : `Show ${hidden} more`;
    more.title = 'Expired certificates, ones Windows uses itself, and ones not meant for logging in';
    list.replaceChildren(...(rows.length ? rows.map(row) : [es.note(certs.length ? es.noMatch('Clear the search to see the rest.') : empty, 'sm')]));
    choose(rows.find((c) => picked && c.id === picked.id) || rows[0] || null);
  }
  let empty = es.idle('No certificates');
  find.addEventListener('input', draw);
  list.addEventListener('keydown', (e) => {
    if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return;
    e.preventDefault();
    const items = [...list.querySelectorAll('.cp-item')];
    const at = items.findIndex((x) => x.classList.contains('on'));
    const next = items[Math.max(0, Math.min(items.length - 1, at + (e.key === 'ArrowDown' ? 1 : -1)))];
    if (next) choose(certs.find((c) => c.id === next.dataset.id), true);
  });
  return {
    el: h('div', { class: 'cp-pick' }, bar, list),
    set(v, note) { certs = v || []; if (note) empty = note; draw(); },
    note(spec) { certs = []; bar.hidden = true; list.replaceChildren(es.note(spec, 'sm')); choose(null); },
    get picked() { return picked; },
  };
}

/** Certificates of the Windows store: software keys, and tokens whose driver puts them there. */
export function windowsSource(opts = {}) {
  const list = certList(opts);
  const load = async () => {
    list.note(es.busy('Certificates with a private key, including the ones on plugged-in tokens.', 'Reading the Windows store…'));
    try {
      list.set(await invoke('token_list_windows'), es.done('No certificates with a private key', 'Plug the token in, wait until Windows shows it, then refresh. If it stays empty, use its PKCS#11 module instead.', 'key'));
    } catch (e) {
      list.note(es.done('The Windows store can’t be read', errText(e), 'alert'));
    }
  };
  return { el: list.el, load, list, ready: () => !!list.picked };
}

const PIN_TEXT = {
  ok: null,
  low: ['yellow', 'a wrong PIN was entered before'],
  final: ['red', 'one PIN try left'],
  locked: ['red', 'PIN blocked'],
  unset: ['yellow', 'no PIN set yet'],
};

/** A token through the PKCS#11 module of its maker: module → token → certificate + PIN. */
export function moduleSource(opts = {}) {
  let slots = [];
  let slot = null;
  let turn = 0;
  const list = certList(opts);
  const mods = h('select', { class: 'select', 'aria-label': 'Token software' });
  const path = h('input', { class: 'input mono', spellcheck: 'false', placeholder: isWindows ? 'C:\\Windows\\System32\\eTPKCS11.dll' : '/usr/lib/opensc-pkcs11.so', 'aria-label': 'Module file' });
  const tokens = h('div', { class: 'ck-slots' });
  const pin = h('input', { class: 'input', type: 'password', autocomplete: 'off', 'aria-label': 'PIN' });
  const login = h('button', { class: 'btn sm', type: 'button', onclick: () => listAll() }, iconEl('key'), 'Log in and list');
  const pinNote = h('span', { class: 'faint ck-pinnote' });
  const pathRow = h('div', { class: 'ck-path', hidden: true }, path,
    h('button', { class: 'btn sm', type: 'button', onclick: async () => { const p = await invoke('token_pick_module').catch(() => null); if (p) { path.value = p; readSlots(); } } }, 'Browse…'));
  const pinRow = h('div', { class: 'ck-pin', hidden: true }, h('span', { class: 'ck-lab' }, 'PIN'), pin, login, pinNote);
  const err = h('div', { class: 'cc-status err', hidden: true });
  const fail = (t) => { err.hidden = !t; err.textContent = t || ''; };

  const drawSlots = () => {
    tokens.replaceChildren(...slots.map((s) => {
      const st = PIN_TEXT[s.pin];
      return h('button', { class: 'ck-slot' + (s === slot ? ' on' : ''), type: 'button', onclick: () => useSlot(s) },
        iconEl('key'), h('b', {}, s.label || 'Token'), h('span', { class: 'faint' }, [s.maker, s.model, s.serial && `no. ${s.serial}`].filter(Boolean).join(' · ')),
        st ? h('span', { class: `tag ${st[0]}` }, st[1]) : null);
    }));
  };
  const useSlot = (s) => {
    slot = s;
    pin.value = '';
    fail('');
    drawSlots();
    pinRow.hidden = !s || s.pin === 'locked';
    if (!s) return;
    pin.placeholder = s.keypad ? 'typed on the reader' : 'of the token';
    pin.disabled = s.keypad;
    login.hidden = s.certs.length > 0;
    pinNote.textContent = s.keypad ? 'This reader has its own keypad: the PIN is typed there.' : 'Kept in memory until you log out or close Belchy.';
    if (s.pin === 'locked') list.note(es.done('The PIN of this token is blocked', 'Unblock it with the software of the token. It needs the PUK or the administrator.', 'lock'));
    else if (s.certs.length) list.set(s.certs);
    else list.note(es.idle('Certificates are shown after the PIN', 'This token keeps them private.', 'lock'));
  };
  async function readSlots() {
    const me = ++turn;
    slots = [];
    useSlot(null);
    const m = path.value.trim();
    if (!m) { tokens.replaceChildren(); list.note(es.idle('Choose the token’s software', 'The PKCS#11 module is installed together with the driver of the token.', 'key')); return; }
    list.note(es.busy('', 'Looking for tokens…'));
    try {
      const got = await invoke('token_slots', { module: m });
      if (me !== turn) return;
      slots = got;
      if (!slots.length) { drawSlots(); list.note(es.idle('No token found', 'Plug it in, wait a moment, then refresh.', 'key')); return; }
      useSlot(slots[0]);
    } catch (e) {
      if (me === turn) list.note(es.done('This module can’t be used', errText(e), 'alert'));
    }
  }
  /** The token counts wrong PINs: shows what is left now, and keeps the list and the choice. */
  async function reread() {
    const typed = slot && slot.serial;
    slots = await invoke('token_slots', { module: path.value.trim() }).catch(() => slots);
    slot = slots.find((s) => s.serial === typed) || slot;
    drawSlots();
  }
  async function listAll() {
    if (!slot) return;
    fail('');
    login.disabled = true;
    try {
      const got = await withPin((lastTry) => invoke('token_list_pkcs11', { module: path.value.trim(), token: slot.serial, pin: pin.value, lastTry }));
      list.set(got, es.done('No certificates with a key on this token', '', 'key'));
    } catch (e) {
      fail(errText(e));
    } finally {
      login.disabled = false;
      reread();
    }
  }
  mods.addEventListener('change', () => {
    pathRow.hidden = mods.value !== '';
    if (mods.value) { path.value = mods.value; readSlots(); } else { path.value = ''; readSlots(); path.focus(); }
  });
  path.addEventListener('change', readSlots);
  pin.addEventListener('keydown', (e) => { if (e.key === 'Enter' && !login.hidden) { e.preventDefault(); e.stopPropagation(); listAll(); } });

  let asked = false;
  return {
    el: h('div', { class: 'ck-mod' }, h('div', { class: 'ck-row' }, h('span', { class: 'ck-lab' }, 'Software'), mods), pathRow, tokens, list.el, pinRow, err),
    list,
    async load() {
      if (!asked) {
        asked = true;
        const found = await invoke('token_modules').catch(() => []);
        mods.replaceChildren(...found.map((m) => h('option', { value: m.path, title: m.path }, m.name)), h('option', { value: '' }, found.length ? 'Another module…' : 'Not found by itself: choose the module'));
        mods.value = found.length ? found[0].path : '';
        path.value = mods.value;
        pathRow.hidden = mods.value !== '';
      }
      await readSlots();
    },
    ready: () => !!(slot && list.picked),
    /** Logs in and builds the rule. */
    async rule(hosts, { tls12Only = false } = {}) {
      if (!slot || !list.picked) throw new Error('Choose a certificate.');
      if (!slot.keypad && !pin.value) { pin.focus(); throw new Error('Enter the PIN of the token.'); }
      fail('');
      try {
        return await withPin((lastTry) => invoke('token_pkcs11_rule', { hosts, label: '', module: path.value.trim(), token: slot.serial, keyId: list.picked.id, pin: pin.value, tls12Only, lastTry }));
      } catch (e) {
        reread();
        throw e;
      }
    },
  };
}

const b64 = (buf) => { let s = ''; const u = new Uint8Array(buf); for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode(...u.subarray(i, i + 0x8000)); return btoa(s); };

/** Certificate files: .p12/.pfx, or PEM / DER, the key in the same file or in its own. */
export function fileSource({ onPick = () => {} } = {}) {
  let files = []; // { name, p12, pem }
  const input = h('input', { type: 'file', class: 'ck-hiddenfile', multiple: true, accept: '.p12,.pfx,.pem,.crt,.cer,.der,.key', 'aria-label': 'Certificate files' });
  const box = h('div', { class: 'ck-files' });
  const pass = h('input', { class: 'input', type: 'password', autocomplete: 'off', placeholder: 'of the file' });
  const passRow = h('div', { class: 'ck-row', hidden: true }, h('span', { class: 'ck-lab' }, 'Password'), pass);
  const text = () => files.map((f) => f.pem || '').join('\n');
  const state = () => {
    const p12 = files.find((f) => f.p12);
    const t = text();
    return { p12, cert: !!p12 || /BEGIN CERTIFICATE/.test(t), key: !!p12 || /BEGIN [A-Z ]*PRIVATE KEY/.test(t), locked: !!p12 || /BEGIN ENCRYPTED PRIVATE KEY/.test(t) };
  };
  const draw = () => {
    const s = state();
    passRow.hidden = !s.locked;
    box.replaceChildren(
      ...files.map((f) => h('div', { class: 'ck-file' }, iconEl('file'), h('span', { class: 'mono' }, f.name), h('span', { class: 'faint' }, f.what),
        h('button', { class: 'btn ghost xs icon', type: 'button', title: 'Take it out', onclick: () => { files = files.filter((x) => x !== f); draw(); } }, iconEl('x')))),
      h('div', { class: 'ck-add' }, h('button', { class: 'btn sm', type: 'button', onclick: () => input.click() }, iconEl('folder'), files.length ? 'Add a file…' : 'Choose files…'),
        h('span', { class: 'faint' }, !files.length ? '.p12 / .pfx, or PEM / CRT with its key (choose both files)' : !s.cert ? 'The certificate is missing: add its file.' : !s.key ? 'The private key is missing: add its file.' : '')));
    onPick(s.cert && s.key);
  };
  const read = async (f) => {
    const buf = await f.arrayBuffer();
    if (/\.(p12|pfx)$/i.test(f.name)) return { name: f.name, what: 'certificate and key', p12: b64(buf) };
    let pem = new TextDecoder().decode(buf);
    // a binary certificate, as Windows exports it
    if (!pem.includes('-----BEGIN')) pem = `-----BEGIN CERTIFICATE-----\n${b64(buf).match(/.{1,64}/g).join('\n')}\n-----END CERTIFICATE-----\n`;
    const n = (pem.match(/BEGIN CERTIFICATE/g) || []).length;
    const key = /BEGIN [A-Z ]*PRIVATE KEY/.test(pem);
    return { name: f.name, pem, what: [n ? (n > 1 ? `${n} certificates` : 'certificate') : '', key ? 'private key' : ''].filter(Boolean).join(' and ') || 'nothing useful in it' };
  };
  input.addEventListener('change', async () => {
    for (const f of [...input.files]) {
      const got = await read(f);
      files = got.p12 ? [got] : [...files.filter((x) => !x.p12 && x.name !== got.name), got];
    }
    input.value = '';
    draw();
    if (!passRow.hidden) pass.focus();
  });
  draw();
  return {
    el: h('div', { class: 'ck-filesrc' }, input, box, passRow),
    load() {},
    ready: () => { const s = state(); return s.cert && s.key; },
    async rule(hosts, { label = '' } = {}) {
      const s = state();
      if (!s.cert) throw new Error('Choose the certificate file.');
      if (!s.key) throw new Error('The private key is missing: add its file.');
      return invoke('client_cert_import', { hosts, label, pem: s.p12 ? null : text(), p12: s.p12 ? s.p12.p12 : null, password: pass.value || null });
    },
  };
}
