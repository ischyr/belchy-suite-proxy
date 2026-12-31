import { h, toast, toggleSwitch } from '../util.js';
import { iconEl } from '../icons.js';
import { state, on } from '../store.js';
import { saveSettings } from '../actions.js';
import { caPanel } from '../ca.js';
import { invoke } from '../api.js';
import { textSize, textSizes, setTextSize, onTextSize, NORMAL } from '../textsize.js';
import { getThemePref, setThemePref, onThemeChange } from '../theme.js';
import { matchReplaceCard, http2Card } from '../matchreplace.js';
import { oobCard } from '../oob.js';
import { profilesCard } from '../profiles.js';
import { upstreamCard, winAuthCard, networkCard } from '../netsettings.js';
import { clientCertCard } from '../certs.js';
import { impersonationCard } from '../impersonation.js';
import { licenseCard } from '../edition.js';
import { invisibleCard } from '../invisible.js';
import { guardCard } from '../guard.js';
import { settingsSearch, settingsPaletteItems } from '../settingsearch.js';

let hostIn, portIn, timeoutIn, statusEl, caWrap, search, pageEl;

function renderStatus() {
  const s = state.status;
  statusEl.textContent = '';
  if (!s) return;
  if (s.listening) statusEl.append(h('span', { class: 'tag green' }, 'Listening'), ` on ${s.addr}`);
  else statusEl.append(h('span', { class: 'tag red' }, 'Stopped'), ` ${s.error || ''}`);
}

function renderFields() {
  hostIn.value = state.settings.listen_host;
  portIn.value = state.settings.listen_port;
  timeoutIn.value = state.settings.timeout_secs;
}

const SHORTCUTS = [
  ['Toggle intercept', 'Ctrl+Shift+I'],
  ['Save the request as a finding', 'Ctrl+Shift+S'],
  ['Forward / Drop intercepted message', 'Ctrl+Enter / Ctrl+D'],
  ['Send to Repeater / Intruder (History, Sitemap)', 'Ctrl+R / Ctrl+I'],
  ['Send request (Repeater)', 'Ctrl+Enter'],
  ['New / close Repeater tab', 'Ctrl+T / Ctrl+W'],
  ['Start attack (Intruder)', 'Ctrl+Enter'],
  ['Switch tool (dock order)', 'Alt+1 … Alt+9, Alt+0'],
  ['Running jobs', 'Alt+J'],
  ['Two pages side by side / go to the other one', 'Ctrl+\\ / F6'],
  ['Privacy screen: blur addresses, names, cookies, tokens', 'F8'],
  ['Search the settings (this page)', 'Ctrl+F'],
  ['Next / previous search match', 'Enter / Shift+Enter'],
];

const THEMES = [
  ['dark', 'Charcoal', 'moon', 'Neutral dark grey with an orange accent'],
  ['light', 'Daylight', 'sun', 'Bright and high-contrast, for well-lit rooms'],
  ['system', 'System', 'monitor', 'Follows your operating system setting'],
];

function preview(kind) {
  const half = (k) => h('div', { class: `theme-prev ${k}` },
    h('div', { class: 'p-rail' }),
    h('div', { class: 'p-main' }, h('div', { class: 'p-bar' }), h('div', { class: 'p-card' }, h('div', { class: 'p-line a' }), h('div', { class: 'p-line' }), h('div', { class: 'p-line' }))));
  if (kind !== 'system') return half(kind);
  return h('div', { class: 'theme-prev system' }, half('dark'), half('light'));
}

/** Appearance: Midnight (dark) / Daylight (light) / System. */
function appearanceCard() {
  const picker = h('div', { class: 'theme-picker' });
  const render = () => {
    const cur = getThemePref();
    picker.querySelectorAll('.theme-opt').forEach((b) => b.classList.toggle('on', b.dataset.theme === cur));
  };
  for (const [id, name, ic, desc] of THEMES) {
    picker.append(h('button', { class: 'theme-opt', 'data-theme': id, onclick: (e) => { setThemePref(id, e.currentTarget); render(); } },
      preview(id),
      h('div', { class: 'name' }, iconEl(ic), name),
      h('div', { class: 'desc' }, desc)));
  }
  onThemeChange(render);
  render();
  const sizeSel = h('select', { class: 'select sm', id: 'set-textsize', 'aria-label': 'Text size of requests and responses' }, textSizes().map((v) => h('option', { value: String(v) }, `${v} px${v === NORMAL ? ' (normal)' : ''}`)));
  const syncSize = () => { sizeSel.value = String(textSize()); };
  sizeSel.addEventListener('change', () => setTextSize(+sizeSel.value));
  onTextSize(syncSize);
  syncSize();
  return h('div', { class: 'card' },
    h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Appearance'), h('div', { class: 'spacer' }),
      h('span', { class: 'faint', style: { fontSize: '11.5px' } }, 'Also switchable from the status bar')),
    h('div', { class: 'card-body' }, picker,
      h('div', { class: 'row set-textsize' }, h('label', { for: 'set-textsize' }, 'Text size of requests and responses'), sizeSel,
        h('span', { class: 'faint' }, 'Also Ctrl + mouse wheel over a message'))));
}

function throttleCard() {
  const t = state.settings.throttle || { enabled: false, rps: 5, jitter_ms: 0 };
  const rpsIn = h('input', { class: 'input', type: 'number', min: '0', step: '0.5', style: { width: '96px' } });
  rpsIn.value = t.rps;
  const jitterIn = h('input', { class: 'input', type: 'number', min: '0', step: '50', style: { width: '96px' } });
  jitterIn.value = t.jitter_ms;
  const save = async (enabled) => {
    const rps = Math.max(0, parseFloat(rpsIn.value) || 0);
    const jitter_ms = Math.max(0, parseInt(jitterIn.value, 10) || 0);
    if (await saveSettings({ throttle: { enabled, rps, jitter_ms } })) {
      toast(enabled ? `Throttle on — ${rps || '∞'} req/s per host` : 'Throttle off', 'ok', 1800);
    }
  };
  const sw = toggleSwitch('Throttle automated tools per host (Intruder, Fuzzer, Checks, Macros, Access control)', !!t.enabled, (v) => save(v));
  rpsIn.addEventListener('change', () => save(sw.get()));
  jitterIn.addEventListener('change', () => save(sw.get()));
  // a proxy profile can switch the throttle
  on('settings', (s) => { const n = s.throttle || {}; sw.set(!!n.enabled); if (document.activeElement !== rpsIn) rpsIn.value = n.rps ?? 5; if (document.activeElement !== jitterIn) jitterIn.value = n.jitter_ms ?? 0; });
  return h('div', { class: 'card' },
    h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Per-host throttle')),
    h('div', { class: 'card-body', style: { display: 'flex', flexDirection: 'column', gap: '12px' } },
      sw,
      h('div', { class: 'form-grid' },
        h('div', { class: 'field' }, h('label', {}, 'Max requests / second (per host)'), rpsIn),
        h('div', { class: 'field' }, h('label', {}, 'Random jitter (ms)'), jitterIn)),
      h('div', { class: 'mr-hint' },
        'Caps how fast the automated tools hit each host so scans don’t trip rate limits or WAFs. ',
        'Set 0 req/s for unlimited. The proxy and the manual Repeater Send are never throttled.')));
}

function liveAuditCard() {
  const sw = toggleSwitch('Live audit — auto-scan each new in-scope request as you browse', !!state.settings.live_audit, async (v) => {
    if (await saveSettings({ live_audit: v })) toast(v ? 'Live audit on' : 'Live audit off', 'ok', 1800);
  });
  return h('div', { class: 'card' },
    h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Live audit')),
    h('div', { class: 'card-body', style: { display: 'flex', flexDirection: 'column', gap: '8px' } },
      sw,
      h('div', { class: 'mr-hint' }, 'Every new in-scope endpoint you browse is queued and scanned with the enabled active checks; findings stream into Checks ▸ Issues and the batches show on the Dashboard. This sends a lot of requests — keep the per-host throttle on, and only use it where you are authorised.')));
}

function jsReconCard() {
  const sw = toggleSwitch('Passive JS recon — mine in-scope HTML/JS for endpoints and secrets as you browse', !!state.settings.js_recon, async (v) => {
    if (await saveSettings({ js_recon: v })) toast(v ? 'JS recon on' : 'JS recon off', 'ok', 1800);
  });
  return h('div', { class: 'card' },
    h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'JS recon')),
    h('div', { class: 'card-body', style: { display: 'flex', flexDirection: 'column', gap: '8px' } },
      sw,
      h('div', { class: 'mr-hint' }, 'Scans the JavaScript of pages you browse (inline and linked, since the browser fetches linked scripts through the proxy) for API routes and leaked keys. Findings appear in the Recon page and as Issues; no extra requests are sent. Respects the “in-scope only” checks setting.')));
}

const NOTIFY_DEFAULTS = { enabled: true, background_only: true, min_run_secs: 8, issue_severity: 'high', muted: [], tray: true };
const ncfg = () => ({ ...NOTIFY_DEFAULTS, ...(state.settings?.notifications || {}) });
// applied to the latest settings when the save runs (quick clicks never undo each other)
const saveNotify = (patch) => saveSettings((s) => ({ notifications: { ...NOTIFY_DEFAULTS, ...(s.notifications || {}), ...(typeof patch === 'function' ? patch({ ...NOTIFY_DEFAULTS, ...(s.notifications || {}) }) : patch) } }));

/** Desktop notifications (rules live in notify.rs) + the tray icon. */
function notificationsCard() {
  const main = toggleSwitch('Desktop notifications for long runs and new findings', ncfg().enabled, (v) => saveNotify({ enabled: v }));
  const bg = toggleSwitch('Only while Belchy is in the background', ncfg().background_only, (v) => saveNotify({ background_only: v }));
  const tray = toggleSwitch('Tray icon — shows the proxy state; click pauses / resumes intercept', ncfg().tray, (v) => saveNotify({ tray: v }));
  const minSel = h('select', { class: 'input sm', onchange: (e) => saveNotify({ min_run_secs: +e.target.value }) },
    ...[[0, 'any length'], [5, '5 s'], [8, '8 s'], [15, '15 s'], [30, '30 s'], [60, '1 min'], [300, '5 min']].map(([v, l]) => h('option', { value: v }, l)));
  const sevSel = h('select', { class: 'input sm', onchange: (e) => saveNotify({ issue_severity: e.target.value }) },
    ...[['critical', 'Critical'], ['high', 'High and above'], ['medium', 'Medium and above'], ['low', 'Low and above'], ['info', 'All'], ['off', 'Never']].map(([v, l]) => h('option', { value: v }, l)));
  const grid = h('div', { class: 'nt-sources' });
  let sources = [];
  const renderSources = () => {
    grid.textContent = '';
    const muted = new Set(ncfg().muted);
    for (const s of sources) {
      const cb = h('input', { type: 'checkbox', checked: !muted.has(s.id), onchange: (e) => {
        const on = e.target.checked;
        saveNotify((c) => {
          const m = new Set(c.muted);
          if (on) m.delete(s.id); else m.add(s.id);
          return { muted: [...m] };
        });
      } });
      grid.append(h('label', { class: 'grep-chk' }, cb, s.label));
    }
  };
  invoke('notify_sources').then((s) => { sources = s; renderSources(); }).catch(() => {});
  const testBtn = h('button', { class: 'btn sm', onclick: async () => {
    if (await invoke('notify_test').catch(() => false)) toast('Test notification sent — check the corner of the screen (Windows Focus assist / Do not disturb can hide it)', 'ok', 5000);
    else toast('Desktop notifications are off', 'warn');
  } }, iconEl('bell'), 'Send a test notification');
  const render = () => {
    const c = ncfg();
    main.set(c.enabled); bg.set(c.background_only); tray.set(c.tray);
    minSel.value = String(c.min_run_secs);
    if (minSel.value !== String(c.min_run_secs)) minSel.append(h('option', { value: c.min_run_secs, selected: true }, `${c.min_run_secs} s`));
    sevSel.value = c.issue_severity;
    for (const el of [bg, minSel, sevSel, grid]) el.classList.toggle('nt-off', !c.enabled);
    renderSources();
  };
  on('settings', render);
  render();
  return h('div', { class: 'card', 'data-anchor': 'notifications' },
    h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Notifications & tray'), h('div', { class: 'spacer' }), testBtn),
    h('div', { class: 'card-body nt-body' },
      main, bg,
      h('div', { class: 'nt-row' }, h('span', {}, 'Notify when a run took at least'), minSel, h('span', {}, 'New issues'), sevSel),
      h('div', { class: 'nt-lab' }, 'Sources'),
      grid,
      tray,
      h('div', { class: 'mr-hint' }, 'Finished runs (Intruder, Checks, Nuclei, Scanning, crawls, Minimizer, cache / smuggling tests, Auth matrix) and findings (new issues, out-of-band hits) show as Windows notifications; bursts are merged into one. The tray icon gets an orange dot while intercept is on and a red one when the listener is down; double-click it to open Belchy, right-click for profiles.')));
}

function recoveryCard() {
  const sw = toggleSwitch('Keep a crash-recovery journal for temporary projects', state.settings?.temp_journal !== false, (v) => saveSettings({ temp_journal: v }));
  on('settings', () => sw.set(state.settings?.temp_journal !== false));
  return h('div', { class: 'card' },
    h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Crash recovery')),
    h('div', { class: 'card-body', style: { display: 'flex', flexDirection: 'column', gap: '8px' } },
      sw,
      h('div', { class: 'mr-hint' }, 'Temporary projects are written to an encrypted journal on disk (locked to your Windows account) as you work. If Belchy or the machine crashes, the project chooser offers to recover them. Closing Belchy normally deletes the journal. Applies from the next temporary project.')));
}

export function init(root) {
  hostIn = h('input', { class: 'input', spellcheck: 'false' });
  portIn = h('input', { class: 'input', type: 'number', min: '1', max: '65535' });
  timeoutIn = h('input', { class: 'input', type: 'number', min: '1', max: '3600' });
  statusEl = h('div', { class: 'status-line' });
  caWrap = h('div', { class: 'card-body' });

  const apply = async () => {
    const port = parseInt(portIn.value, 10);
    if (!(port > 0 && port < 65536)) return toast('Invalid port', 'error');
    if (await saveSettings({ listen_host: hostIn.value.trim() || '127.0.0.1', listen_port: port, timeout_secs: Math.max(1, parseInt(timeoutIn.value, 10) || 30) })) toast('Settings saved', 'ok');
  };

  root.append(
    pageEl = h(
      'div',
      { class: 'page set-page' },
      h(
        'div',
        { class: 'page-inner wide' },
        appearanceCard(),
        licenseCard(),
        h(
          'div',
          { class: 'card' },
          h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Proxy listener'), h('div', { class: 'spacer' }), statusEl),
          h(
            'div',
            { class: 'card-body', style: { display: 'flex', flexDirection: 'column', gap: '14px' } },
            h('div', { class: 'form-grid' },
              h('div', { class: 'field' }, h('label', {}, 'Bind address'), hostIn),
              h('div', { class: 'field' }, h('label', {}, 'Port'), portIn),
              h('div', { class: 'field' }, h('label', {}, 'Upstream timeout (seconds)'), timeoutIn),
            ),
            h('div', { class: 'row' },
              h('button', { class: 'btn primary', onclick: apply }, iconEl('check'), 'Apply'),
              h('span', { class: 'faint', style: { fontSize: '12px' } }, 'Use 0.0.0.0 to accept connections from other devices (e.g. a phone). Changing address/port restarts the listener.'),
            ),
          ),
        ),
        notificationsCard(),
        matchReplaceCard(),
        oobCard(),
        http2Card(),
        impersonationCard(),
        liveAuditCard(),
        jsReconCard(),
        throttleCard(),
        recoveryCard(),
        h('div', { class: 'card' }, h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'CA certificate')), caWrap),
        h(
          'div',
          { class: 'card' },
          h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Keyboard shortcuts')),
          h('div', { class: 'card-body' }, h('div', { class: 'shortcut-grid' }, SHORTCUTS.flatMap(([a, k]) => [h('span', {}, a), h('kbd', {}, k)]))),
        ),
        h(
          'div',
          { class: 'card' },
          h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'About')),
          h('div', { class: 'card-body dim' },
            `Belchy ${state.version} — a fast intercepting proxy written in Rust. Data folder: `,
            h('a', { href: '#', style: { color: 'var(--accent)' }, onclick: (e) => { e.preventDefault(); invoke('open_data_dir'); } }, state.ca ? state.ca.dir : 'open'),
          ),
        ),
        // wide tables: these span both columns
        profilesCard(),
        networkCard(),
        upstreamCard(),
        winAuthCard(),
        clientCertCard(),
        guardCard(),
        invisibleCard(),
      ),
    ),
  );
  search = settingsSearch(pageEl);
  root.prepend(search.el);
  renderFields();
  renderStatus();
  on('status', renderStatus);
  on('settings', renderFields);
}

export function show() {
  caWrap.textContent = '';
  if (state.ca) caWrap.append(caPanel());
}

export function onKey(e) {
  if ((e.ctrlKey || e.metaKey) && !e.shiftKey && !e.altKey && e.key.toLowerCase() === 'f') { e.preventDefault(); search.focus(); }
}

/** Every setting, for Ctrl+K (`open` shows this page). */
export const paletteSettings = (open) => (pageEl ? settingsPaletteItems(pageEl, open) : []);
