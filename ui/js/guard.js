// Settings › Listener security: who may use Belchy's own listeners (main proxy, invisible proxy,
// DNS responder). Allowlist / blocklist, an optional proxy password, the machines seen, and a
// notice whenever another machine connects or is refused.
import { h, toast, toggleSwitch } from './util.js';
import { iconEl } from './icons.js';
import { state, on } from './store.js';
import { saveSettings } from './actions.js';
import { invoke, listen } from './api.js';

const DEFAULTS = { strict: true, allow: [], block: [], auth: false, auth_local: false, username: '', password_hash: '' };
const cfgNow = () => ({ ...DEFAULTS, ...(state.settings.listener_guard || {}) });
const splitList = (v) => v.split(/[\s,;]+/).map((x) => x.trim()).filter(Boolean);
const refreshers = new Set();

async function saveGuard(patch, msg) {
  const next = { ...cfgNow(), ...patch };
  if (!(await saveSettings({ listener_guard: next }))) return false;
  // the backend hashes a typed password: reload its copy so the plain one is gone from the page
  try {
    const st = await invoke('get_state');
    state.settings.listener_guard = st.settings.listener_guard;
  } catch { /* */ }
  if (msg) toast(msg, 'ok', 2000);
  refreshers.forEach((f) => f());
  return true;
}

export async function allowIp(ip) {
  const c = cfgNow();
  await saveGuard({ allow: [...new Set([...c.allow, ip])], block: c.block.filter((x) => x !== ip) }, `${ip} may now use Belchy`);
}

export async function blockIp(ip) {
  const c = cfgNow();
  await saveGuard({ block: [...new Set([...c.block, ip])], allow: c.allow.filter((x) => x !== ip) }, `${ip} is blocked`);
}

/** Notices for connections from other machines. Call once at startup. */
export function initGuard() {
  listen('guard:notice', (n) => {
    if (n.kind === 'refused') {
      toast(`Refused ${n.ip} (${n.listener}) — another machine, not on the allowlist`, 'error', 10000, { label: 'Allow', onClick: () => allowIp(n.ip) });
    } else if (n.kind === 'auth') {
      toast(`${n.ip} tried the proxy without the right password (${n.listener})`, 'error', 10000, { label: 'Block', onClick: () => blockIp(n.ip) });
    } else {
      toast(`${n.ip} is using Belchy from another machine (${n.listener})`, 'info', 10000, { label: 'Block', onClick: () => blockIp(n.ip) });
    }
    refreshers.forEach((f) => f());
  });
}

const ago = (ms) => {
  const s = Math.round((Date.now() - ms) / 1000);
  return s < 60 ? `${s}s ago` : s < 3600 ? `${Math.round(s / 60)} min ago` : new Date(ms).toLocaleTimeString();
};

const STATUS = {
  listed: ['green', 'allowed (list)'],
  allowed: ['', 'allowed'],
  refused: ['red', 'refused'],
  blocked: ['red', 'blocked'],
};

export function guardCard() {
  const banner = h('div', { class: 'gd-banner' });
  const seenEl = h('div', { class: 'gd-seen' });
  const headTag = h('span', {});
  let gs = { exposed: [], seen: [] };

  const strictSw = toggleSwitch('Only this computer and the allowed addresses below', cfgNow().strict, (v) => saveGuard({ strict: v }, v ? 'Other machines need to be on the allowlist' : 'Any machine on the network may connect'));
  const allowIn = h('input', { class: 'input mono', placeholder: '192.168.1.23, 10.0.0.0/24, 192.168.56.*', spellcheck: 'false' });
  const blockIn = h('input', { class: 'input mono', placeholder: 'always refused', spellcheck: 'false' });
  allowIn.addEventListener('change', () => saveGuard({ allow: splitList(allowIn.value) }, 'Allowlist saved'));
  blockIn.addEventListener('change', () => saveGuard({ block: splitList(blockIn.value) }, 'Blocklist saved'));

  const authSw = toggleSwitch('Require a proxy username and password', cfgNow().auth, (v) => saveGuard({ auth: v }, v ? 'Proxy password required' : 'Proxy password off'));
  const localSw = toggleSwitch('from this computer too', cfgNow().auth_local, (v) => saveGuard({ auth_local: v }));
  const userIn = h('input', { class: 'input mono', placeholder: 'username', spellcheck: 'false', autocomplete: 'off' });
  const passIn = h('input', { class: 'input mono', type: 'password', autocomplete: 'new-password' });
  userIn.addEventListener('change', () => saveGuard({ username: userIn.value.trim() }, 'Username saved'));
  passIn.addEventListener('change', async () => { if (passIn.value) { const pw = passIn.value; passIn.value = ''; await saveGuard({ password: pw }, 'Password saved (hashed)'); } });
  const authNote = h('div', { class: 'faint gd-note' });

  function renderFields() {
    const c = cfgNow();
    strictSw.set(c.strict);
    authSw.set(c.auth);
    localSw.set(c.auth_local);
    if (document.activeElement !== allowIn) allowIn.value = c.allow.join(', ');
    if (document.activeElement !== blockIn) blockIn.value = c.block.join(', ');
    if (document.activeElement !== userIn) userIn.value = c.username;
    passIn.placeholder = c.password_hash ? '•••••• saved — type to change' : 'password';
    authNote.className = 'faint gd-note' + (c.auth && (!c.username || !c.password_hash) ? ' err' : '');
    authNote.textContent = c.auth && (!c.username || !c.password_hash)
      ? 'Set a username and password — until then no password is asked for.'
      : 'Configure the same account in the device’s proxy settings. The invisible proxy and DNS can’t ask for a password: they rely on the allowlist.';
  }

  function renderBanner() {
    const c = cfgNow();
    const open = gs.exposed.length && !c.strict && !(c.auth && c.password_hash);
    banner.className = 'gd-banner ' + (open ? 'bad' : gs.exposed.length ? 'ok' : 'off');
    banner.textContent = '';
    if (!gs.exposed.length) {
      banner.append(iconEl('shield'), h('span', {}, 'All listeners accept this computer only (127.0.0.1).'));
    } else if (open) {
      banner.append(iconEl('alert'), h('span', {}, h('b', {}, 'Open proxy: '), `${gs.exposed.join(', ')} ${gs.exposed.length === 1 ? 'is' : 'are'} reachable from other machines with no allowlist and no password — anyone on this network can use Belchy to reach the client’s systems.`));
    } else {
      banner.append(iconEl('shield'), h('span', {}, `Reachable from other machines: ${gs.exposed.join(', ')} — ${c.strict ? 'only allowed addresses get in' : 'a proxy password is required'}.`));
    }
    headTag.className = 'tag ' + (open ? 'red' : 'green');
    headTag.textContent = open ? 'Open' : 'Protected';
  }

  function renderSeen() {
    seenEl.textContent = '';
    if (!gs.seen.length) {
      seenEl.append(h('div', { class: 'mac-empty' }, 'No other machine has connected this session.'));
      return;
    }
    seenEl.append(h('div', { class: 'gd-row up-head' }, h('span', {}, 'Address'), h('span', {}, 'Listener'), h('span', {}, 'First seen'), h('span', {}, 'Last seen'), h('span', {}, 'Let in'), h('span', {}, 'Refused'), h('span', {}, 'Bad password'), h('span', {}, 'Status'), h('span', {})));
    for (const s of gs.seen) {
      const [cls, label] = STATUS[s.status] || ['', s.status];
      const listed = s.status === 'listed';
      const blocked = s.status === 'blocked';
      seenEl.append(h('div', { class: 'gd-row' },
        h('span', { class: 'mono' }, s.ip),
        h('span', { class: 'faint' }, s.listener),
        h('span', { class: 'faint' }, ago(s.first)),
        h('span', { class: 'faint' }, ago(s.last)),
        h('span', { class: 'mono' }, String(s.allowed)),
        h('span', { class: 'mono' + (s.refused ? ' red' : '') }, String(s.refused)),
        h('span', { class: 'mono' + (s.auth_failed ? ' red' : '') }, String(s.auth_failed)),
        h('span', {}, h('span', { class: 'tag ' + cls }, label)),
        h('div', { class: 'up-acts' },
          listed ? null : h('button', { class: 'btn ghost sm', title: 'Add to the allowlist', onclick: () => allowIp(s.ip) }, 'Allow'),
          blocked ? null : h('button', { class: 'btn ghost sm', title: 'Add to the blocklist', onclick: () => blockIp(s.ip) }, 'Block'),
          h('button', { class: 'btn ghost sm icon', title: 'Forget (remove from this list)', onclick: async () => { await invoke('guard_forget', { ip: s.ip }); refresh(); } }, iconEl('x')))));
    }
  }

  async function refresh() {
    try { gs = await invoke('guard_state'); } catch { /* */ }
    renderFields();
    renderBanner();
    renderSeen();
  }
  refreshers.add(refresh);
  on('settings', () => refresh());
  refresh();

  return h('div', { class: 'card gd-card' },
    h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Listener security'), h('div', { class: 'spacer' }), headTag,
      h('button', { class: 'btn ghost sm', onclick: refresh }, iconEl('refresh'), 'Refresh')),
    h('div', { class: 'card-body gd-body' },
      banner,
      h('div', { class: 'gd-grid' },
        h('div', { class: 'iv-sec' },
          h('div', { class: 'iv-sec-h' }, 'Other machines'),
          strictSw,
          h('div', { class: 'field' }, h('label', {}, 'Allowed addresses (IPs, CIDRs, 192.168.1.*)'), allowIn),
          h('div', { class: 'field' }, h('label', {}, 'Blocked addresses'), blockIn)),
        h('div', { class: 'iv-sec' },
          h('div', { class: 'iv-sec-h' }, 'Proxy password'),
          h('div', { class: 'gd-auth' }, authSw, localSw),
          h('div', { class: 'gd-cred' }, userIn, passIn),
          authNote)),
      h('div', { class: 'iv-sec' }, h('div', { class: 'iv-sec-h' }, 'Machines seen this session'), seenEl),
      h('div', { class: 'mr-hint' },
        'Applies to the proxy listener, the invisible proxy and the DNS responder. This computer is always allowed. ',
        'A refused connection is closed without an answer, and a notice offers to allow that address. The password is stored hashed (PBKDF2).')));
}
