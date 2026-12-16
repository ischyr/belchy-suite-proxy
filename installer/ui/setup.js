// Belchy Setup UI: install wizard and uninstaller in one page.
const T = window.__TAURI__;
const invoke = T.core.invoke;
const win = T.window.getCurrentWindow();

// ---------------------------------------------------------------- tiny DOM helper
function h(tag, attrs = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k === 'html') el.innerHTML = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const c of kids.flat()) if (c != null && c !== false) el.append(c.nodeType ? c : document.createTextNode(String(c)));
  return el;
}
const svg = (inner, vb = '0 0 24 24') => `<svg viewBox="${vb}" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">${inner}</svg>`;
const I = {
  logo: `<svg viewBox="0 0 24 24"><defs><linearGradient id="lg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#f5be55"/><stop offset="1" stop-color="#d6842a"/></linearGradient></defs><g fill="url(#lg)"><path d="M12 2.6 15.4 8.4H8.6z"/><path d="M7.7 10h8.6l2.5 4.4H5.2z"/><path d="M4.3 16h15.4l2.3 4.4H2z"/></g></svg>`,
  check: svg('<path d="m5 12.5 4.5 4.5L19 7.5"/>'),
  user: svg('<circle cx="12" cy="8" r="3.6"/><path d="M4.8 20c.9-3.6 3.7-5.6 7.2-5.6s6.3 2 7.2 5.6"/>'),
  users: svg('<circle cx="9" cy="8.5" r="3.2"/><path d="M2.8 19.5c.8-3.2 3.2-5 6.2-5s5.4 1.8 6.2 5"/><path d="M15.5 5.6a3.2 3.2 0 0 1 0 6.2M17.6 14.7c1.9.6 3.2 2.3 3.7 4.8"/>'),
  shield: svg('<path d="M12 3 4.5 6v5.5c0 4.6 3.2 8.3 7.5 9.5 4.3-1.2 7.5-4.9 7.5-9.5V6z"/>'),
  folder: svg('<path d="M3.5 7.5a2 2 0 0 1 2-2h4l2 2.2h7a2 2 0 0 1 2 2V17a2 2 0 0 1-2 2h-13a2 2 0 0 1-2-2z"/>'),
  menu: svg('<rect x="3.5" y="3.5" width="7" height="7" rx="1.5"/><rect x="13.5" y="3.5" width="7" height="7" rx="1.5"/><rect x="3.5" y="13.5" width="7" height="7" rx="1.5"/><rect x="13.5" y="13.5" width="7" height="7" rx="1.5"/>'),
  desktop: svg('<rect x="3" y="4" width="18" height="12.5" rx="2"/><path d="M9 20h6M12 16.5V20"/>'),
  play: svg('<path d="M7.5 5.2v13.6L18.5 12z"/>'),
  info: svg('<circle cx="12" cy="12" r="9"/><path d="M12 11v5.5M12 7.6v.2"/>'),
  update: svg('<path d="M20 12a8 8 0 1 1-2.6-5.9"/><path d="M20 4.5V9h-4.5"/>'),
  x: svg('<path d="M6 6l12 12M18 6 6 18"/>'),
  warn: svg('<path d="M12 3.5 2.5 20h19z"/><path d="M12 10v4.5M12 17.2v.2"/>'),
  trash: svg('<path d="M4.5 7h15M9.5 7V4.8h5V7M6.5 7l.9 12.2a1.5 1.5 0 0 0 1.5 1.3h6.2a1.5 1.5 0 0 0 1.5-1.3L17.5 7"/>'),
  bolt: svg('<path d="M13 2.5 5 13.5h6l-1 8 8-11h-6z"/>'),
  repeat: svg('<path d="M4 9.5h13l-3.5-3.5M20 14.5H7l3.5 3.5"/>'),
  key: svg('<circle cx="8" cy="15" r="4"/><path d="m11 12 8.5-8.5M16 7l2.5 2.5"/>'),
  radar: svg('<circle cx="12" cy="12" r="8.5"/><circle cx="12" cy="12" r="4.5"/><path d="M12 12 18 6"/>'),
};

// ---------------------------------------------------------------- state
let info = null;
const S = {
  page: 'welcome', scope: 'user', dir: '', startMenu: true, desktop: true, launch: true,
  agreed: false, removeData: true, busy: false, pct: 0, stage: '', log: [], error: null, free: null,
};
const INSTALL_STEPS = [['welcome', 'Welcome'], ['terms', 'Responsible use'], ['location', 'Location'], ['options', 'Options'], ['installing', 'Install'], ['finish', 'Finish']];
const UNINSTALL_STEPS = [['confirm', 'Confirm'], ['removing', 'Remove'], ['done', 'Done']];
const steps = () => (info.mode === 'uninstall' ? UNINSTALL_STEPS : INSTALL_STEPS);
const fmtMB = (n) => (n >= 1073741824 ? `${(n / 1073741824).toFixed(1)} GB` : `${(n / 1048576).toFixed(1)} MB`);
const installedSize = () => (info ? info.payload_size * 2 + 4 * 1048576 : 0); // exe + uninstaller copy (approx.)

// ---------------------------------------------------------------- rendering
const page = document.getElementById('page');
const footBtns = document.getElementById('foot-btns');
const footMeta = document.getElementById('foot-meta');

function renderSteps() {
  const list = steps();
  const cur = list.findIndex(([k]) => k === (S.page === 'error' ? S.errorAt : S.page));
  document.getElementById('steps').replaceChildren(...list.map(([, label], i) =>
    h('li', { class: i < cur ? 'done' : i === cur ? 'on' : '' },
      h('span', { class: 'dot', html: i < cur ? I.check : String(i + 1) }), label)));
}

function btn(label, cls, onclick, { disabled = false, icon = null } = {}) {
  return h('button', { class: `btn ${cls || ''}`, onclick, disabled }, icon ? h('span', { html: icon, style: 'display:flex' }) : null, label);
}

function go(p) {
  S.page = p;
  render(true);
}

function render(animate = false) {
  renderSteps();
  const fn = PAGES[S.page];
  const { body, buttons, meta } = fn();
  page.replaceChildren(...[body].flat().filter(Boolean));
  footBtns.replaceChildren(...buttons.filter(Boolean));
  footMeta.textContent = meta ?? `Belchy ${info.version} · ${fmtMB(installedSize())} on disk`;
  if (animate) {
    page.classList.remove('enter');
    void page.offsetWidth;
    page.classList.add('enter');
  }
}

// ---------------------------------------------------------------- install pages
const PAGES = {
  welcome() {
    const ex = info.existing;
    const same = ex && ex.version === info.version;
    return {
      body: [
        h('h1', {}, ex ? (same ? `Reinstall Belchy ${info.version}` : `Update Belchy to ${info.version}`) : `Install Belchy ${info.version}`),
        h('p', { class: 'sub' }, 'A fast intercepting proxy for web security testing: Proxy, Repeater, Intruder, scanners and an AI assistant in one app written in Rust.'),
        ex ? h('div', { class: 'callout update' }, h('span', { class: 'ic', html: I.update }),
          h('div', {}, h('div', { class: 't' }, `Belchy ${ex.version || ''} is already installed`),
            h('div', { class: 'd' }, `In ${ex.dir}. Setup will ${same ? 'reinstall' : 'update'} it there; your projects, settings, CA certificate and vault are kept.`))) : null,
        h('ul', { class: 'feat' },
          h('li', { html: `${I.radar}<span><b>Proxy &amp; history</b>HTTP/1.1 and HTTP/2, intercept, match &amp; replace</span>` }),
          h('li', { html: `${I.bolt}<span><b>Intruder &amp; Fuzzer</b>Payload attacks with grep, filters and macros</span>` }),
          h('li', { html: `${I.repeat}<span><b>Repeater</b>Edit and resend, compare, decode</span>` }),
          h('li', { html: `${I.key}<span><b>Accounts vault</b>Test identities with built-in 2FA codes</span>` })),
      ],
      buttons: [btn('Cancel', 'ghost', cancel), ex ? btn('Uninstall', 'danger', switchToUninstall) : null, btn('Next', 'primary', () => go('terms'))],
    };
  },

  terms() {
    const box = h('div', { class: 'check' + (S.agreed ? ' on' : ''), onclick: () => { S.agreed = !S.agreed; render(); } },
      h('span', { class: 'box', html: I.check }), 'I will only use Belchy on systems I own or am authorised to test');
    return {
      body: [
        h('h1', {}, 'Responsible use'),
        h('p', { class: 'sub' }, 'Belchy sends real traffic to the targets you point it at. Please read this before you continue.'),
        h('div', { class: 'terms' },
          h('h3', {}, 'Authorised testing only'),
          h('p', {}, 'Intercepting, modifying or attacking traffic of systems without the owner’s permission is illegal in most countries. Use Belchy for penetration tests and bug bounty programmes within their scope, for your own applications, and for training labs.'),
          h('h3', {}, 'Your data stays on this computer'),
          h('p', {}, 'Projects, history, settings, the CA private key and the account vault are stored in your user profile (or in the MongoDB server you configure). Belchy has no telemetry and sends nothing to its authors.'),
          h('h3', {}, 'The CA certificate'),
          h('p', {}, 'Belchy creates its own certificate authority on first start so it can read HTTPS traffic. Trust it only on test machines and browsers, and remove it when you are done (Settings ▸ CA certificate, or tick “delete my data” when uninstalling).'),
          h('h3', {}, 'No warranty'),
          h('p', {}, 'Belchy is provided as is, without warranty of any kind. Active scans and attacks can change data or slow down the systems you test.')),
        box,
      ],
      buttons: [btn('Back', '', () => go('welcome')), btn('Next', 'primary', () => go('location'), { disabled: !S.agreed })],
    };
  },

  location() {
    const card = (scope, icon, title, desc, chip) => h('button', {
      class: 'scope' + (S.scope === scope ? ' on' : ''),
      onclick: () => setScope(scope),
    }, h('div', { class: 'row1' }, h('span', { html: icon, style: 'display:flex' }), title, h('span', { class: 'radio' })), h('div', { class: 'd' }, desc), chip);
    const input = h('input', { class: 'input', value: S.dir, spellcheck: 'false' });
    input.addEventListener('input', () => { S.dir = input.value; refreshSpace(); });
    const need = installedSize();
    const spaceEl = h('div', { class: 'space', id: 'space' });
    fillSpace(spaceEl, need);
    return {
      body: [
        h('h1', {}, 'Where should Belchy go?'),
        h('p', { class: 'sub' }, 'Install it for your account only (no administrator rights needed) or for everyone who uses this PC.'),
        h('div', { class: 'scopes' },
          card('user', I.user, 'Just me', 'Installed in your profile; updates never ask for permission.', h('span', { class: 'chip good' }, 'Recommended')),
          card('machine', I.users, 'Everyone on this PC', 'Installed in Program Files for all accounts.',
            info.is_admin ? h('span', { class: 'chip' }, 'Running as administrator') : h('span', { class: 'chip warn', html: `${I.shield}Needs administrator` }))),
        h('div', { class: 'field' }, h('label', {}, 'Destination folder'),
          h('div', { class: 'pathrow' }, input, btn('Browse…', 'sm', browse, { icon: I.folder }))),
        spaceEl,
      ],
      buttons: [btn('Back', '', () => go('terms')), btn('Next', 'primary', () => {
        if (!S.dir.trim()) return input.focus();
        if (S.free != null && S.free < need) return;
        go('options');
      })],
    };
  },

  options() {
    const opt = (key, icon, title, desc) => h('div', { class: 'opt' + (S[key] ? ' on' : ''), onclick: () => { S[key] = !S[key]; render(); } },
      h('span', { class: 'oi', html: icon }), h('div', { class: 'ot' }, h('div', { class: 't' }, title), h('div', { class: 'd' }, desc)), h('span', { class: 'switch' }));
    return {
      body: [
        h('h1', {}, 'Shortcuts and options'),
        h('p', { class: 'sub' }, 'You can change your mind later: shortcuts are just files, and setup can be run again.'),
        h('div', { class: 'opts' },
          opt('startMenu', I.menu, 'Start menu shortcut', 'Find Belchy by typing its name in Start.'),
          opt('desktop', I.desktop, 'Desktop shortcut', 'An icon on your desktop.'),
          opt('launch', I.play, 'Start Belchy when setup finishes', 'Opens the app straight away.')),
        h('div', { class: 'callout', style: 'margin-top:16px' }, h('span', { class: 'ic', html: I.info }),
          h('div', {}, h('div', { class: 't' }, 'Ready to install'),
            h('div', { class: 'd' }, `${S.scope === 'machine' ? 'For everyone on this PC' : 'For your account'} into `, h('span', { class: 'mono' }, S.dir),
              S.scope === 'machine' && !info.is_admin ? '. Windows will ask for administrator permission.' : '.'))),
      ],
      buttons: [btn('Back', '', () => go('location')), btn(info.existing ? 'Update' : 'Install', 'primary', startInstall, { icon: S.scope === 'machine' && !info.is_admin ? I.shield : null })],
    };
  },

  installing() {
    return {
      body: progressBody(info.existing ? 'Updating Belchy' : 'Installing Belchy', 'This only takes a moment.'),
      buttons: [btn('Cancel', 'ghost', null, { disabled: true }), btn('Next', 'primary', null, { disabled: true })],
      meta: S.stage,
    };
  },

  finish() {
    const launch = h('div', { class: 'check' + (S.launch ? ' on' : ''), onclick: () => { S.launch = !S.launch; render(); } },
      h('span', { class: 'box', html: I.check }), 'Start Belchy now');
    return {
      body: [
        h('div', { class: 'emblem ok', html: I.check }),
        h('h1', {}, info.existing ? `Belchy ${info.version} is ready` : 'Belchy is installed'),
        h('p', { class: 'sub' }, 'On first start, Belchy creates its CA certificate and asks where to keep your project. Use the Browser button in the top bar for a pre-configured Chromium.'),
        h('ul', { class: 'summary' },
          h('li', { html: I.check }, h('span', {}, 'Installed to'), h('span', { class: 'mono' }, S.dir)),
          S.startMenu ? h('li', { html: I.check }, 'Start menu shortcut') : null,
          S.desktop ? h('li', { html: I.check }, 'Desktop shortcut') : null,
          h('li', { html: I.check }, 'Listed in Settings ▸ Apps ▸ Installed apps (uninstall from there)')),
        launch,
      ],
      buttons: [btn('Finish', 'primary', finish)],
    };
  },

  // ---------------------------------------------------------------- uninstall pages
  confirm() {
    const t = info.target;
    if (!t) {
      return {
        body: [h('div', { class: 'emblem bad', html: I.info }), h('h1', {}, 'Belchy isn’t installed'), h('p', { class: 'sub' }, 'There is nothing to remove on this computer.')],
        buttons: [btn('Close', 'primary', () => invoke('quit'))],
      };
    }
    const data = h('div', { class: 'opt danger' + (S.removeData ? ' on' : ''), onclick: () => { S.removeData = !S.removeData; render(); } },
      h('span', { class: 'oi', html: I.trash }),
      h('div', { class: 'ot' }, h('div', { class: 't' }, 'Delete everything Belchy put on this computer'),
        h('div', { class: 'd' }, 'Projects saved on this PC, settings, licence activation, the CA certificate and its Windows trust entry, the account vault, Scanning results, the Nuclei library, caches — and proxy settings in Windows / Firefox that point at Belchy. Turn off to keep your data for a reinstall.')),
      h('span', { class: 'switch' }));
    return {
      body: [
        h('h1', {}, 'Uninstall Belchy'),
        h('p', { class: 'sub' }, S.removeData ? 'Removes the app, its shortcuts, its entry in Installed apps and all of its data.' : 'Removes the app, its shortcuts and its entry in Installed apps. Your data is kept.'),
        h('div', { class: 'callout' }, h('span', { class: 'ic', html: I.info }),
          h('div', {}, h('div', { class: 't' }, `Belchy ${t.version || ''}`), h('div', { class: 'd mono' }, t.dir))),
        h('div', { class: 'opts' }, data),
        S.removeData ? h('div', { class: 'callout danger', style: 'margin-top:12px' }, h('span', { class: 'ic', html: I.warn }),
          h('div', {}, h('div', { class: 't' }, 'This can’t be undone'),
            h('div', { class: 'd' }, (info.data_dirs.length ? info.data_dirs.join(' · ') : 'No data folders found') + '. Projects stored in MongoDB are not touched.'))) : null,
      ],
      buttons: [btn('Cancel', 'ghost', () => invoke('quit')), btn('Uninstall', 'danger', startUninstall, { icon: t.scope === 'machine' && !info.is_admin ? I.shield : null })],
      meta: `Belchy ${t.version || ''}`,
    };
  },

  removing() {
    return {
      body: progressBody('Removing Belchy', S.removeData ? 'Removing the app and your data.' : 'Your projects and settings are kept.'),
      buttons: [btn('Close', 'primary', null, { disabled: true })],
      meta: S.stage,
    };
  },

  done() {
    return {
      body: [
        h('div', { class: 'emblem ok', html: I.check }),
        h('h1', {}, 'Belchy was removed'),
        h('p', { class: 'sub' }, S.removeData ? 'Everything Belchy put on this computer is gone. Thanks for using Belchy.' : 'Your projects, settings and CA certificate are still in your profile, so a reinstall picks up where you left off.'),
        h('ul', { class: 'summary' }, ...S.log.slice(-8).map((l) => h('li', { html: I.check }, l))),
        S.removeData ? h('div', { class: 'callout', style: 'margin-top:10px' }, h('span', { class: 'ic', html: I.info }),
          h('div', {}, h('div', { class: 't' }, 'Imported Belchy’s CA into Firefox yourself?'),
            h('div', { class: 'd' }, 'Firefox keeps its own certificate list: Settings › Privacy & Security › View Certificates › Authorities › “Belchy Proxy CA” › Delete.'))) : null,
      ],
      buttons: [btn('Close', 'primary', () => invoke('quit'))],
      meta: '',
    };
  },

  error() {
    const running = S.error === 'BELCHY_RUNNING';
    return {
      body: [
        h('div', { class: 'emblem bad', html: running ? I.warn : I.x }),
        h('h1', {}, running ? 'Belchy is running' : (info.mode === 'uninstall' ? 'Uninstall didn’t finish' : 'Setup didn’t finish')),
        h('p', { class: 'sub' }, running ? 'Close Belchy so its files can be replaced. Setup can ask it to close for you.' : 'Nothing was left half-done that a retry can’t fix.'),
        running ? null : h('div', { class: 'details' }, S.error),
      ],
      buttons: [
        btn(info.mode === 'uninstall' ? 'Close' : 'Back', 'ghost', () => (info.mode === 'uninstall' ? invoke('quit') : go('options'))),
        running ? btn('Close Belchy and retry', 'primary', closeAndRetry) : btn('Retry', 'primary', retry),
      ],
      meta: '',
    };
  },
};

function progressBody(title, sub) {
  return [
    h('h1', {}, title),
    h('p', { class: 'sub' }, sub),
    h('div', { class: 'prog-top' }, h('span', { class: 'pct', id: 'pct' }, String(Math.floor(S.pct)), h('small', {}, '%')), h('span', { class: 'stage', id: 'stage' }, S.stage)),
    h('div', { class: 'bar' }, h('i', { id: 'bar', style: `width:${S.pct}%` })),
    h('ul', { class: 'log', id: 'log' }, ...S.log.map(logLine)),
  ];
}

function logLine(text) {
  const li = h('li', { html: I.check, title: text });
  li.append(h('span', {}, text));
  return li;
}

// live progress without re-rendering the page
T.event.listen('progress', ({ payload: p }) => {
  S.pct = Math.max(S.pct, p.pct);
  S.stage = p.step;
  const pct = document.getElementById('pct');
  if (pct) pct.firstChild.textContent = String(Math.floor(S.pct));
  const bar = document.getElementById('bar');
  if (bar) bar.style.width = S.pct + '%';
  const st = document.getElementById('stage');
  if (st) st.textContent = p.step;
  footMeta.textContent = p.step;
  if (p.log) {
    S.log.push(p.log);
    const log = document.getElementById('log');
    if (log) {
      log.append(logLine(p.log));
      log.scrollTop = log.scrollHeight;
    }
  }
});

// ---------------------------------------------------------------- actions
function setScope(scope) {
  const wasDefault = !S.dir || S.dir === info.default_user_dir || S.dir === info.default_machine_dir;
  S.scope = scope;
  if (wasDefault) S.dir = scope === 'machine' ? info.default_machine_dir : info.default_user_dir;
  render();
  refreshSpace();
}

async function browse() {
  try {
    const opts = { directory: true, defaultPath: S.dir || undefined, title: 'Choose where to install Belchy' };
    const picked = T.dialog ? await T.dialog.open(opts) : await invoke('plugin:dialog|open', { options: opts });
    if (!picked) return;
    S.dir = /[\\/]belchy[\\/]?$/i.test(picked) ? picked : picked.replace(/[\\/]+$/, '') + '\\Belchy';
    render();
    refreshSpace();
  } catch {
    /* dialog closed */
  }
}

let spaceTimer = null;
function refreshSpace() {
  clearTimeout(spaceTimer);
  spaceTimer = setTimeout(async () => {
    try { S.free = await invoke('free_space', { dir: S.dir }); } catch { S.free = null; }
    const el = document.getElementById('space');
    if (el) fillSpace(el, installedSize());
  }, 150);
}

function fillSpace(el, need) {
  const drive = (S.dir.match(/^[a-z]:/i) || [''])[0].toUpperCase();
  el.replaceChildren(...[
    h('span', {}, 'Required ', h('b', {}, fmtMB(need))),
    S.free != null ? h('span', { class: S.free < need ? 'bad' : '' }, 'Available ', h('b', {}, fmtMB(S.free)), drive ? ` on ${drive}` : '') : null,
    S.free != null && S.free < need ? h('span', { class: 'bad' }, 'Not enough space') : null,
  ].filter(Boolean));
}

async function startInstall() {
  S.pct = 0; S.log = []; S.stage = 'Preparing'; S.error = null;
  go('installing');
  try {
    await invoke('install', { plan: { dir: S.dir.trim(), scope: S.scope, start_menu: S.startMenu, desktop: S.desktop } });
    S.pct = 100;
    setTimeout(() => go('finish'), 450);
  } catch (e) {
    fail(String(e), 'installing');
  }
}

/** Setup started on a machine with Belchy installed: remove it instead of reinstalling. */
function switchToUninstall() {
  info.mode = 'uninstall';
  info.target = info.target || info.existing;
  document.getElementById('tb-title').textContent = 'Uninstall Belchy';
  document.title = 'Uninstall Belchy';
  document.getElementById('hero-foot').textContent = 'Thanks for testing with Belchy.';
  go('confirm');
}

async function startUninstall() {
  S.pct = 0; S.log = []; S.stage = 'Preparing'; S.error = null;
  go('removing');
  try {
    await invoke('uninstall', { removeData: S.removeData });
    setTimeout(() => go('done'), 450);
  } catch (e) {
    fail(String(e), 'removing');
  }
}

function fail(msg, at) {
  S.error = msg;
  S.errorAt = at;
  go('error');
}

function retry() {
  if (info.mode === 'uninstall') startUninstall();
  else startInstall();
}

async function closeAndRetry() {
  const dir = info.mode === 'uninstall' ? info.target.dir : S.dir;
  footMeta.textContent = 'Asking Belchy to close…';
  const ok = await invoke('close_belchy', { dir });
  if (ok) retry();
  else footMeta.textContent = 'Belchy is still running: close it (save your project first), then retry.';
}

async function finish() {
  if (S.launch) {
    try { await invoke('launch', { dir: S.dir.trim() }); } catch (e) { footMeta.textContent = String(e); return; }
  }
  invoke('quit');
}

function cancel() {
  if (S.busy || S.page === 'installing' || S.page === 'removing') return;
  if (['finish', 'done', 'error', 'confirm'].includes(S.page)) return invoke('quit');
  const ov = document.getElementById('overlay');
  const close = () => ov.replaceChildren();
  ov.replaceChildren(h('div', { class: 'dialog' },
    h('div', { class: 'db' }, h('div', { class: 't' }, 'Exit Belchy Setup?'), h('div', { class: 'd' }, info.existing ? 'Your current Belchy stays as it is.' : 'Belchy hasn’t been installed yet. You can run setup again any time.')),
    h('div', { class: 'df' }, btn('Continue setup', '', close), btn('Exit', 'primary', () => invoke('quit')))));
}

// ---------------------------------------------------------------- boot
document.querySelector('.tb-logo').innerHTML = I.logo;
document.querySelector('.hero-logo').innerHTML = I.logo;
document.getElementById('tb-min').onclick = () => win.minimize();
document.getElementById('tb-close').onclick = () => (S.page === 'installing' || S.page === 'removing' ? null : cancel());
document.addEventListener('contextmenu', (e) => { if (!e.target.closest('input, .terms, .log, .details')) e.preventDefault(); });
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') {
    const ov = document.getElementById('overlay');
    if (ov.firstChild) ov.replaceChildren();
    else cancel();
  } else if (e.key === 'Enter' && !e.target.closest('button')) {
    const primary = footBtns.querySelector('.btn.primary:not(:disabled), .btn.danger:not(:disabled)');
    if (primary && !document.getElementById('overlay').firstChild) primary.click();
  }
});

info = await invoke('info');
document.getElementById('hero-ver').textContent = `v${info.version}`;
if (info.mode === 'uninstall') {
  document.getElementById('tb-title').textContent = 'Uninstall Belchy';
  document.title = 'Uninstall Belchy';
  document.getElementById('hero-foot').textContent = 'Thanks for testing with Belchy.';
  S.page = 'confirm';
} else {
  const ex = info.existing;
  S.scope = ex ? ex.scope : 'user';
  S.dir = ex ? ex.dir : info.default_user_dir;
  S.agreed = !!ex; // already accepted when it was first installed
  document.getElementById('hero-foot').textContent = 'Use Belchy only against systems you are authorised to test.';
  refreshSpace();
}
render(true);
await invoke('ready');
