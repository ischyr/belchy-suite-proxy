// Proxy profiles: named snapshots of listener / scope / upstream / client certs / match & replace /
// impersonation … settings, switched with one click from the top-bar chip, the tray or Settings.
// Backend: profiles.rs (profiles.json in the data folder).
import { h, toast, contextMenu, modal } from './util.js';
import { iconEl } from './icons.js';
import { invoke, listen } from './api.js';
import { state, on, emit } from './store.js';

export const COLORS = [
  ['', 'None'],
  ['blue', 'Blue'],
  ['green', 'Green'],
  ['amber', 'Amber'],
  ['red', 'Red'],
  ['violet', 'Violet'],
];

let view = { active: null, modified: false, profiles: [], parts: [] };
const subs = new Set();

export async function refreshProfiles() {
  try {
    view = await invoke('profiles_list');
  } catch {
    /* backend not ready */
  }
  for (const f of subs) f(view);
  return view;
}

export function onProfiles(f) {
  subs.add(f);
  return () => subs.delete(f);
}

const activeProfile = () => view.profiles.find((p) => p.id === view.active) || null;

export async function applyProfile(p) {
  try {
    await invoke('profiles_apply', { id: p.id });
    // the backend announces it (profiles:applied → toast), also when applied from the tray
  } catch (e) {
    toast(`Could not apply “${p.name}”: ${e}`, 'error', 7000);
  }
}

/** What each part currently holds — shown next to the checkboxes when saving. */
function partPreview(id, s = state.settings || {}) {
  const n = (a, f = (x) => x.enabled !== false) => (a || []).filter(f).length;
  switch (id) {
    case 'listener': return `${s.listen_host}:${s.listen_port}`;
    case 'scope': return (s.scope || []).length ? (s.scope.length === 1 ? s.scope[0] : `${s.scope.length} hosts`) : 'all hosts';
    case 'upstream': {
      const on = (s.upstream || []).filter((r) => r.enabled);
      return on.length ? (on.length === 1 ? `via ${on[0].proxy_host}:${on[0].proxy_port}` : `${on.length} rules`) : 'direct';
    }
    case 'client_certs': return n(s.client_certs, (c) => c.enabled) ? `${n(s.client_certs, (c) => c.enabled)} enabled` : 'none';
    case 'match_replace': return n(s.match_replace) ? `${n(s.match_replace)} rules` : 'none';
    case 'impersonate': return `${s.impersonate?.enabled ? 'Chrome TLS' : 'off'}${s.http2_upstream ? ' · HTTP/2' : ''}`;
    case 'network': return 'routing + DNS';
    case 'windows_auth': return n(s.windows_auth) ? `${n(s.windows_auth)} rules` : 'none';
    case 'throttle': return s.throttle?.enabled ? `${s.throttle.rps || '∞'} req/s` : 'off';
    case 'timeout': return `${s.timeout_secs} s`;
    default: return '';
  }
}

function colorDot(color) {
  return h('span', { class: `pf-dot ${color ? 'c-' + color : ''}` });
}

/**
 * Save the current settings as a new profile, or (`profile` given) into that profile.
 * `editOnly`: just rename / note / colour.
 */
export function openProfileDialog({ profile = null, editOnly = false } = {}) {
  const nameIn = h('input', { class: 'input', placeholder: 'e.g. Client A – VPN', value: profile?.name || '', spellcheck: 'false' });
  const noteIn = h('input', { class: 'input', placeholder: 'Note (optional) — VPN needed, test window, contact…', value: profile?.note || '' });
  let color = profile?.color || '';
  const swatches = h('div', { class: 'pf-swatches' });
  const renderSw = () => {
    swatches.textContent = '';
    for (const [c, label] of COLORS) {
      swatches.append(h('button', { class: `pf-swatch ${c ? 'c-' + c : 'c-none'} ${c === color ? 'on' : ''}`, title: label, onclick: () => { color = c; renderSw(); } }));
    }
  };
  renderSw();
  const chosen = new Set(profile ? profile.parts : view.parts.filter((p) => p.default).map((p) => p.id));
  const partsBox = h('div', { class: 'pf-parts' });
  for (const p of view.parts) {
    const cb = h('input', { type: 'checkbox', checked: chosen.has(p.id), onchange: (e) => (e.target.checked ? chosen.add(p.id) : chosen.delete(p.id)) });
    partsBox.append(h('label', { class: 'pf-part' }, cb, h('span', { class: 'pf-part-l' }, p.label), h('span', { class: 'pf-part-v mono', title: partPreview(p.id) }, partPreview(p.id))));
  }
  const body = h('div', { class: 'pf-dialog' },
    h('div', { class: 'field' }, h('label', {}, 'Name'), nameIn),
    h('div', { class: 'pf-row2' }, h('div', { class: 'field' }, h('label', {}, 'Colour'), swatches), h('div', { class: 'field grow' }, h('label', {}, 'Note'), noteIn)),
    editOnly ? null : h('div', { class: 'field' },
      h('label', {}, profile ? `Store the current settings for` : 'Keep these parts of the current settings'),
      partsBox,
      h('div', { class: 'mr-hint' }, 'Applying the profile later overwrites only the parts ticked here — everything else (theme, checks, notifications…) stays as it is.')));
  const save = async (close) => {
    const name = nameIn.value.trim();
    if (!name) return toast('Give the profile a name', 'warn');
    try {
      if (editOnly) {
        await invoke('profiles_edit', { id: profile.id, name, note: noteIn.value.trim(), color });
        toast('Profile updated', 'ok', 1500);
      } else {
        await invoke('profiles_save', { id: profile?.id ?? null, name, parts: [...chosen], note: noteIn.value.trim(), color });
        toast(profile ? `“${name}” now holds the current settings` : `Profile “${name}” saved — it is now the active profile`, 'ok', 3000);
      }
      close();
      refreshProfiles();
    } catch (e) {
      toast(String(e), 'error', 6000);
    }
  };
  modal({
    title: editOnly ? 'Edit profile' : profile ? `Update “${profile.name}”` : 'Save current settings as a profile',
    body,
    width: 620,
    actions: [{ label: 'Cancel', cls: 'ghost', action: (c) => c() }, { label: editOnly ? 'Save' : profile ? 'Update profile' : 'Save profile', cls: 'primary', action: save }],
  });
  setTimeout(() => nameIn.focus(), 60);
}

async function deleteProfile(p) {
  const ok = await new Promise((res) => modal({
    title: 'Delete profile',
    body: h('div', {}, `Delete the profile “${p.name}”? The current settings are not changed.`),
    width: 440,
    onClose: () => res(false),
    actions: [{ label: 'Cancel', cls: 'ghost', action: (c) => { res(false); c(); } }, { label: 'Delete', cls: 'danger', action: (c) => { res(true); c(); } }],
  }));
  if (!ok) return;
  try {
    await invoke('profiles_delete', { id: p.id });
    toast(`Deleted “${p.name}”`, 'ok', 1500);
    refreshProfiles();
  } catch (e) {
    toast(String(e), 'error');
  }
}

async function exportProfile(p) {
  try {
    const r = await invoke('profiles_export', { id: p.id, path: null });
    if (r) toast(`Exported to ${r.path}${r.notes.length ? `\nLeft out / check on the other machine: ${r.notes.join('; ')}` : ''}`, 'ok', 7000);
  } catch (e) {
    toast(String(e), 'error');
  }
}

export async function importProfile() {
  try {
    const p = await invoke('profiles_import', { path: null });
    if (p) toast(`Imported “${p.name}” — apply it from the list or the top bar`, 'ok', 4000);
    refreshProfiles();
  } catch (e) {
    toast(String(e), 'error', 6000);
  }
}

async function move(p, d) {
  const ids = view.profiles.map((x) => x.id);
  const i = ids.indexOf(p.id);
  const j = i + d;
  if (i < 0 || j < 0 || j >= ids.length) return;
  [ids[i], ids[j]] = [ids[j], ids[i]];
  await invoke('profiles_reorder', { ids }).catch((e) => toast(String(e), 'error'));
  refreshProfiles();
}

function rowMenu(p, e) {
  const i = view.profiles.findIndex((x) => x.id === p.id);
  contextMenu(e.clientX, e.clientY, [
    { header: p.name },
    { label: 'Apply', action: () => applyProfile(p) },
    { label: 'Store the current settings in it…', action: () => openProfileDialog({ profile: p }) },
    { label: 'Rename / colour / note…', action: () => openProfileDialog({ profile: p, editOnly: true }) },
    { sep: true },
    { label: 'Move up', disabled: i <= 0, action: () => move(p, -1) },
    { label: 'Move down', disabled: i >= view.profiles.length - 1, action: () => move(p, 1) },
    { label: 'Export…', action: () => exportProfile(p) },
    { sep: true },
    { label: 'Delete', danger: true, action: () => deleteProfile(p) },
  ]);
}

/** Settings › Proxy profiles. */
export function profilesCard() {
  const list = h('div', { class: 'pf-list' });
  const render = () => {
    list.textContent = '';
    if (!view.profiles.length) {
      list.append(h('div', { class: 'pf-empty' },
        'No profiles yet. Set up the listener, scope, upstream proxy, client certificate… for one client, then “Save current as profile”. Switch between profiles from the top bar, the tray icon or here.'));
      return;
    }
    for (const p of view.profiles) {
      const active = p.id === view.active;
      const modified = active && !p.matches;
      const row = h('div', { class: `pf-item ${active ? 'active' : ''}`, oncontextmenu: (e) => { e.preventDefault(); rowMenu(p, e); } },
        colorDot(p.color),
        h('div', { class: 'pf-main' },
          h('div', { class: 'pf-name' }, h('span', { class: 'pf-name-t', title: p.name }, p.name),
            active ? h('span', { class: `tag ${modified ? '' : 'green'}` }, modified ? 'Active · modified' : 'Active') : null),
          h('div', { class: 'pf-sum mono', title: p.summary }, p.summary || p.parts.join(', ')),
          p.note ? h('div', { class: 'pf-note', title: p.note }, p.note) : null),
        h('div', { class: 'pf-acts' },
          active && !modified ? null : h('button', { class: 'btn sm primary', title: 'Switch to this profile', onclick: () => applyProfile(p) }, active ? 'Re-apply' : 'Apply'),
          modified ? h('button', { class: 'btn sm', title: 'Store the current settings in this profile', onclick: () => openProfileDialog({ profile: p }) }, 'Update') : null,
          h('button', { class: 'btn ghost sm icon', title: 'More', onclick: (e) => rowMenu(p, e) }, iconEl('more'))));
      list.append(row);
    }
  };
  onProfiles(render);
  render();
  return h('div', { class: 'card pf-card wide', 'data-anchor': 'profiles' },
    h('div', { class: 'card-head' },
      h('span', { class: 'card-title' }, 'Proxy profiles'),
      h('div', { class: 'spacer' }),
      h('button', { class: 'btn ghost sm', onclick: importProfile }, iconEl('upload'), 'Import…'),
      h('button', { class: 'btn primary sm', onclick: () => openProfileDialog() }, iconEl('plus'), 'Save current as profile')),
    h('div', { class: 'card-body' }, list,
      h('div', { class: 'mr-hint' }, 'A profile switches only the parts it was saved with (listener, scope, upstream proxies, client certificates, match & replace, impersonation, network…). Exported profiles leave passwords out.')));
}

// ---- top-bar chip -------------------------------------------------------------------

function renderChip() {
  const chip = document.getElementById('profile-chip');
  if (!chip) return;
  const p = activeProfile();
  const label = chip.querySelector('#profile-chip-value');
  const dot = chip.querySelector('.pf-dot');
  label.textContent = p ? p.name + (view.modified ? ' *' : '') : 'No profile';
  dot.className = `pf-dot ${p?.color ? 'c-' + p.color : ''}`;
  chip.classList.toggle('pf-none', !p);
  chip.title = p
    ? `Proxy profile: ${p.name}${view.modified ? ' (settings changed since it was applied)' : ''}\n${p.summary}\nClick to switch`
    : 'Proxy profiles — save the current setup or switch between clients / environments';
}

function chipMenu(e) {
  const r = e.currentTarget.getBoundingClientRect();
  const cur = activeProfile();
  const items = [{ header: 'Proxy profile' }];
  for (const p of view.profiles) {
    items.push({ label: p.name + (p.id === view.active && view.modified ? ' (modified)' : ''), hint: p.summary, checked: p.id === view.active, swatch: p.color ? `var(--pf-${p.color})` : undefined, action: () => applyProfile(p) });
  }
  if (!view.profiles.length) items.push({ label: 'No profiles yet', disabled: true });
  items.push({ sep: true });
  if (cur && view.modified) items.push({ label: `Update “${cur.name}” with the current settings…`, action: () => openProfileDialog({ profile: cur }) });
  items.push({ label: 'Save current settings as profile…', action: () => openProfileDialog() });
  items.push({ label: 'Manage profiles…', action: () => showSettingsAnchor('profiles') });
  contextMenu(r.left, r.bottom + 4, items);
}

let showView = null;
function showSettingsAnchor(anchor) {
  showView?.('settings');
  setTimeout(() => {
    const el = document.querySelector(`#view-settings [data-anchor="${anchor}"]`);
    if (!el) return;
    el.scrollIntoView({ block: 'start', behavior: 'smooth' });
    el.classList.remove('pf-flash');
    void el.offsetWidth;
    el.classList.add('pf-flash');
  }, 120);
}

/** Wires the chip, backend events and "show this view" requests from the tray. */
export async function initProfiles({ show }) {
  showView = show;
  document.getElementById('profile-chip')?.addEventListener('click', chipMenu);
  onProfiles(renderChip);
  await listen('profiles:changed', () => refreshProfiles());
  await listen('profiles:applied', (r) => toast(`Profile “${r.name}” applied${r.warnings?.length ? '\n' + r.warnings.join('\n') : ''}`, r.warnings?.length ? 'warn' : 'ok', r.warnings?.length ? 7000 : 2500));
  await listen('ui:show', (target) => {
    const [v, anchor] = String(target).split('#');
    if (anchor && v === 'settings') showSettingsAnchor(anchor);
    else if (v === 'checks' && anchor === 'issues') { show('checks'); emit('show-issues'); }
    else show(v);
  });
  // settings changed elsewhere → "(modified)" may have changed
  let t = 0;
  on('settings', () => { clearTimeout(t); t = setTimeout(refreshProfiles, 150); });
  await refreshProfiles();
}

