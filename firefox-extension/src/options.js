// Options page: proxies + patterns, settings, pattern tester, live request log, backup.
'use strict';

let cfg = BP.defaults();
let lastSaved = '';
let state = { status: {}, scopes: {} };
let containers = [];
let tabName = 'proxies';
let filter = '';
const collapsed = new Set();
const appearIds = new Set(); // proxy cards / pattern rows just added (animated in)
let ink = { left: 0, width: 0 }; // tab underline position (slides between tabs)
const view = document.getElementById('view');
const TABS = [['proxies', 'Proxies', 'globe'], ['settings', 'Settings', 'gear'], ['tester', 'Pattern tester', 'flask'], ['log', 'Log', 'list'], ['backup', 'Import / Export', 'download']];

// ---------------------------------------------------------------- persistence
let saveTimer = null;
function saveSoon(delay = 350) {
  clearTimeout(saveTimer);
  saveTimer = setTimeout(async () => {
    lastSaved = JSON.stringify(cfg);
    await saveConfig(cfg);
    const s = document.getElementById('saved');
    s.textContent = 'Saved';
    s.classList.add('show');
    setTimeout(() => s.classList.remove('show'), 1200);
    renderTop();
  }, delay);
}

browser.storage.onChanged.addListener((ch, area) => {
  if (area !== 'local' || !ch.config) return;
  const v = JSON.stringify(ch.config.newValue);
  if (v === lastSaved) return;
  cfg = BP.normalize(ch.config.newValue); // changed in the popup (mode, quick rules)
  lastSaved = v;
  renderTop();
  const typing = document.activeElement && view.contains(document.activeElement) && /INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName);
  if (!typing && tabName !== 'log') render();
});

async function refreshState(full) {
  state = await send('state', { tabId: -1, refresh: full });
  renderTop();
}

// ---------------------------------------------------------------- top bar
function renderTop() {
  document.querySelector('.brand').replaceChildren(icon('logo'), 'Belchy Proxy');
  const tabsEl = document.getElementById('tabs');
  // the underline starts where it was and slides to the active tab (no slide on the first paint)
  const bar = h('span', { class: 'ink' + (ink.width ? ' ready' : ''), style: { transform: `translateX(${ink.left}px)`, width: ink.width + 'px' } });
  tabsEl.replaceChildren(...TABS.map(([k, label, ic]) => h('button', { class: tabName === k ? 'on' : '', 'data-tab': k, onclick: () => go(k) }, icon(ic), label,
    k === 'proxies' ? h('span', { class: 'count' }, String(cfg.proxies.length)) : null)), bar);
  const on = tabsEl.querySelector('button.on');
  if (on) {
    void bar.offsetWidth; // commit the old position so the change transitions
    ink = { left: on.offsetLeft + 10, width: Math.max(0, on.offsetWidth - 20) };
    bar.style.transform = `translateX(${ink.left}px)`;
    bar.style.width = ink.width + 'px';
  }
  const sel = h('select', { class: 'select', title: 'Mode (same as the toolbar menu)', onchange: async () => { cfg.mode = sel.value; saveSoon(0); } },
    h('option', { value: 'patterns' }, 'Mode: by patterns'),
    ...cfg.proxies.filter((p) => p.enabled).map((p) => h('option', { value: 'proxy:' + p.id }, `Mode: everything → ${p.title}`)),
    h('option', { value: 'direct' }, 'Mode: off (direct)'));
  sel.value = cfg.mode;
  document.getElementById('mode-pick').replaceChildren(sel);
  const b = cfg.proxies.find((p) => p.belchy && p.enabled);
  const s = b && state.status[b.id];
  document.getElementById('belchy-pill').replaceChildren(...(b ? [h('span', { class: 'pill', title: 'Check again', onclick: () => refreshState(true).then(render) },
    h('span', { class: 'dot ' + (!s ? 'wait' : s.online ? 'on' : 'off') }),
    !s ? 'Checking…' : s.online ? `Belchy ${s.version || ''} · ${proxyAddr(b)}` : `Belchy offline · ${proxyAddr(b)}`)] : []));
}

function go(k) {
  const same = k === tabName;
  tabName = k;
  history.replaceState(null, '', '#' + k);
  disconnectLog();
  renderTop();
  render();
  if (!same) replay(view, 'enter');
  window.scrollTo({ top: 0 });
}

function render() {
  ({ proxies: renderProxies, settings: renderSettings, tester: renderTester, log: renderLog, backup: renderBackup })[tabName]();
}

// ---------------------------------------------------------------- proxies
function field(label, el) {
  return [h('label', {}, label), el];
}

function input(obj, key, opts = {}) {
  const el = h('input', { class: 'input' + (opts.mono ? ' mono' : ''), type: opts.type || 'text', value: obj[key] ?? '', placeholder: opts.placeholder || '', spellcheck: 'false', autocomplete: 'off' });
  el.addEventListener('input', () => {
    obj[key] = opts.type === 'number' ? Number(el.value) || 0 : el.value;
    if (opts.onInput) opts.onInput(el);
    saveSoon();
  });
  return el;
}

function select(obj, key, options, onChange) {
  const el = h('select', { class: 'select' }, ...options.map(([v, l]) => h('option', { value: v }, l)));
  el.value = obj[key];
  el.addEventListener('change', () => { obj[key] = el.value; saveSoon(); if (onChange) onChange(el.value); });
  return el;
}

function move(i, d) {
  const j = i + d;
  if (j < 0 || j >= cfg.proxies.length) return;
  [cfg.proxies[i], cfg.proxies[j]] = [cfg.proxies[j], cfg.proxies[i]];
  saveSoon(0);
  render();
}

function addProxy(preset) {
  const p = (BP.PRESETS[preset] || BP.PRESETS.http)();
  if (preset === 'belchy' && cfg.proxies.some((x) => x.id === 'belchy')) p.id = BP.uid();
  cfg.proxies.push(p);
  appearIds.add(p.id);
  saveSoon(0);
  render();
  appearIds.clear();
  setTimeout(() => document.querySelector(`[data-pid="${p.id}"]`)?.scrollIntoView({ behavior: 'smooth', block: 'center' }), 50);
}

function renderProxies() {
  const f = filter.toLowerCase();
  const filterIn = h('input', { class: 'input filter', placeholder: 'Filter proxies and patterns', value: filter, spellcheck: 'false' });
  filterIn.addEventListener('input', () => { filter = filterIn.value; const pos = filterIn.selectionStart; renderProxies(); const n = view.querySelector('.filter'); n.focus(); n.setSelectionRange(pos, pos); });
  const shown = cfg.proxies.map((p, i) => [p, i]).filter(([p]) => !f || [p.title, p.host, String(p.port), ...p.patterns.map((x) => x.title + ' ' + x.pattern)].join(' ').toLowerCase().includes(f));
  view.replaceChildren(
    h('div', { class: 'bar' },
      h('button', { class: 'btn primary', onclick: () => addProxy('http') }, icon('plus'), 'Add proxy'),
      h('button', { class: 'btn', onclick: () => addProxy('belchy') }, icon('bolt'), 'Belchy'),
      h('button', { class: 'btn', onclick: () => addProxy('tor') }, icon('globe'), 'Tor'),
      h('button', { class: 'btn', onclick: () => addProxy('ssh') }, icon('route'), 'SSH tunnel'),
      h('span', { class: 'spacer' }),
      filterIn),
    h('div', { class: 'note' }, 'In ', h('b', {}, 'By patterns'), ' mode each request goes to the first enabled proxy (top to bottom) with an include rule that matches and no exclude rule that matches; everything else connects directly. A pattern with a scheme (', h('code', {}, '*://*.example.com/*'), ') matches the whole URL, one without (', h('code', {}, '*.example.com'), ') matches the host, like Belchy’s scope.'),
    ...(shown.length ? shown.map(([p, i]) => proxyCard(p, i)) : [h('div', { class: 'empty-big' }, cfg.proxies.length ? 'Nothing matches the filter.' : 'No proxies yet: add Belchy to start.')]),
  );
}

function proxyCard(p, i) {
  const st = p.belchy ? state.status[p.id] : null;
  const card = h('div', { class: 'pcard' + (p.enabled ? '' : ' off') + (collapsed.has(p.id) ? ' collapsed' : '') + (appearIds.has(p.id) ? ' appear' : ''), 'data-pid': p.id, style: { '--c': p.color } });
  const stop = (fn) => (e) => { e.stopPropagation(); fn(); };
  const head = h('div', { class: 'phead', onclick: () => { collapsed.has(p.id) ? collapsed.delete(p.id) : collapsed.add(p.id); card.classList.toggle('collapsed'); } },
    h('span', { class: 'chev' }, icon('down')),
    h('span', { class: 'ptitle' }, p.title || 'Untitled'),
    h('span', { class: 'chip' }, TYPE_LABEL[p.type] || p.type),
    h('span', { class: 'addr' }, proxyAddr(p)),
    p.belchy ? h('span', { class: 'chip ' + (!st ? '' : st.online ? 'green' : 'red') }, !st ? 'Belchy' : st.online ? `Belchy ${st.version || ''} online` : 'Belchy offline') : null,
    p.container ? h('span', { class: 'chip accent' }, containerName(p.container)) : null,
    h('span', { class: 'spacer' }),
    h('span', { class: 'chip' }, `${p.patterns.length} pattern${p.patterns.length === 1 ? '' : 's'}`),
    h('span', { onclick: (e) => e.stopPropagation() }, sw(p.enabled, (v) => { p.enabled = v; card.classList.toggle('off', !v); saveSoon(); renderTop(); }, 'Enabled')),
    h('span', { class: 'acts' },
      h('button', { class: 'btn ghost icon', title: 'Move up', onclick: stop(() => move(i, -1)), disabled: i === 0 }, icon('up')),
      h('button', { class: 'btn ghost icon', title: 'Move down', onclick: stop(() => move(i, 1)), disabled: i === cfg.proxies.length - 1 }, icon('down')),
      h('button', { class: 'btn ghost icon', title: 'Duplicate', onclick: stop(() => { const c = JSON.parse(JSON.stringify(p)); c.id = BP.uid(); c.title += ' (copy)'; c.patterns.forEach((x) => (x.id = BP.uid())); cfg.proxies.splice(i + 1, 0, c); appearIds.add(c.id); saveSoon(0); render(); appearIds.clear(); }) }, icon('copy')),
      h('button', { class: 'btn ghost icon danger', title: 'Delete', onclick: stop(() => deleteProxy(p, card)) }, icon('trash'))));

  const pw = input(p, 'password', { type: 'password', placeholder: 'optional' });
  const eye = h('button', { class: 'btn icon', title: 'Show / hide', onclick: () => (pw.type = pw.type === 'password' ? 'text' : 'password') }, icon('eye'));
  const titleIn = input(p, 'title', { onInput: () => { head.querySelector('.ptitle').textContent = p.title || 'Untitled'; } });
  const addrUpd = () => { head.querySelector('.addr').textContent = proxyAddr(p); };
  const swatches = h('div', { class: 'swatches' }, ...BP.COLORS.map((c) => h('button', { class: p.color === c ? 'on' : '', style: { background: c }, title: c, onclick: () => { p.color = c; card.style.setProperty('--c', c); swatches.querySelectorAll('button').forEach((b) => b.classList.toggle('on', b.title === c)); saveSoon(); } })));
  const custom = h('input', { type: 'color', value: p.color, title: 'Custom colour' });
  custom.addEventListener('input', () => { p.color = custom.value; card.style.setProperty('--c', custom.value); saveSoon(); });
  swatches.append(custom);
  const cont = h('select', { class: 'select' }, h('option', { value: '' }, 'Every container'), ...containers.map((c) => h('option', { value: c.cookieStoreId }, c.name)));
  cont.value = p.container || '';
  cont.addEventListener('change', () => { p.container = cont.value; saveSoon(); render(); });

  const grid = h('div', { class: 'fgrid' },
    ...field('Title', titleIn),
    ...field('Hostname', input(p, 'host', { mono: true, placeholder: '127.0.0.1', onInput: addrUpd })),
    ...field('Type', select(p, 'type', [['http', 'HTTP'], ['https', 'HTTPS (TLS to the proxy)'], ['socks5', 'SOCKS5'], ['socks4', 'SOCKS4']], () => render())),
    ...field('Port', input(p, 'port', { type: 'number', mono: true, onInput: addrUpd })),
    ...field('Username', input(p, 'username', { placeholder: 'optional' })),
    ...field('Password', h('div', { class: 'pw' }, pw, eye)),
    ...field('Colour', swatches),
    ...field('Container', containers.length ? cont : h('span', { class: 'faint', style: { fontSize: '12px' } }, 'No containers (enable Firefox Multi-Account Containers to use one per proxy)')),
  );
  const extra = [];
  if (p.type === 'socks5' || p.type === 'socks4') {
    extra.push(h('label', { class: 'sw' }, sw(p.proxyDNS, (v) => { p.proxyDNS = v; saveSoon(); }), 'Resolve DNS through the SOCKS proxy (hides lookups, needed for .onion)'));
  }
  const bbox = h('div', { class: 'belchybox' },
    h('label', { class: 'sw' }, sw(p.belchy, (v) => { p.belchy = v; saveSoon(0); refreshState(true).then(render); }), 'This is Belchy (status, scope sync, CA check)'));
  if (p.belchy) {
    const scope = (state.scopes[p.id] || []).filter((s) => s.trim());
    bbox.append(h('label', { class: 'sw' }, sw(p.useScope, (v) => { p.useScope = v; saveSoon(); }), 'In patterns mode, also send Belchy’s in-scope hosts here'));
    bbox.append(h('div', { class: 'scopechips' }, h('span', { class: 'faint', style: { fontSize: '12px' } }, 'Scope:'),
      ...(st && st.online ? (scope.length ? scope.map((s) => h('span', { class: 'chip ' + (/^[!-]/.test(s) ? 'red' : 'green') }, s)) : [h('span', { class: 'chip' }, 'All hosts (no scope set in Belchy)')]) : [h('span', { class: 'chip' }, 'unknown while Belchy is offline')])));
  }
  card.append(head, h('div', { class: 'pwrap' }, h('div', { class: 'pclip' }, h('div', { class: 'pbody' }, grid, ...extra, bbox, patternsTable(p)))));
  return card;
}

async function deleteProxy(p, card) {
  const n = p.patterns.length;
  const active = cfg.mode === 'proxy:' + p.id;
  const ok = await confirmBox(`Delete “${p.title || 'Untitled'}”?`,
    `${proxyAddr(p)}${n ? ` and its ${n} pattern${n === 1 ? '' : 's'}` : ''} will be removed.${active ? ' The mode switches to Off because everything goes through this proxy now.' : ''}`,
    { ok: 'Delete', danger: true });
  if (!ok) return;
  await collapseAway(card);
  const i = cfg.proxies.indexOf(p);
  if (i >= 0) cfg.proxies.splice(i, 1);
  if (active) cfg.mode = 'direct';
  saveSoon(0);
  render();
  renderTop();
}

/** Fades an element out while its height closes, so the content below slides up. */
function collapseAway(el) {
  return new Promise((res) => {
    if (!el || !el.isConnected || matchMedia('(prefers-reduced-motion: reduce)').matches) return res();
    el.style.height = el.offsetHeight + 'px';
    el.style.overflow = 'hidden';
    void el.offsetHeight;
    el.classList.add('leaving');
    el.style.height = '0px';
    setTimeout(res, 230);
  });
}

function containerName(id) {
  const c = containers.find((x) => x.cookieStoreId === id);
  return c ? c.name : 'container';
}

const QUICK = [
  ['', 'Quick add…'],
  ['all', 'Everything (*)'],
  ['host', 'A host and its subdomains…'],
  ['local', 'Localhost / 127.0.0.1'],
  ['private', 'Private networks (10.*, 192.168.*, 172.16-31.*)'],
  ['skip-static', 'Exclude images, fonts, CSS'],
  ['skip-telemetry', 'Exclude browser telemetry (mozilla.*, firefox.*)'],
];

async function quickPatterns(kind) {
  switch (kind) {
    case 'all': return [BP.newPattern({ title: 'everything', pattern: '*' })];
    case 'host': {
      const host = ((await promptBox('Add a host and its subdomains', 'Host', { placeholder: 'example.com', ok: 'Add' })) || '').trim().replace(/^\*\./, '').replace(/^[a-z]+:\/\//i, '').replace(/\/.*$/, '');
      return host ? [BP.newPattern({ title: host, pattern: host }), BP.newPattern({ title: `${host} subdomains`, pattern: `*.${host}` })] : [];
    }
    case 'local': return [BP.newPattern({ title: 'localhost', pattern: 'localhost' }), BP.newPattern({ title: '127.0.0.1', pattern: '127.0.0.1' })];
    case 'private': return [BP.newPattern({ title: 'private networks', type: 'regex', pattern: '^https?://(10\\.|192\\.168\\.|172\\.(1[6-9]|2\\d|3[01])\\.)' })];
    case 'skip-static': return [BP.newPattern({ include: false, title: 'static files', type: 'regex', pattern: '\\.(png|jpe?g|gif|webp|svg|ico|woff2?|ttf|css)(\\?|$)' })];
    case 'skip-telemetry': return [BP.newPattern({ include: false, title: 'Mozilla services', pattern: '*.mozilla.com' }), BP.newPattern({ include: false, title: 'Mozilla services', pattern: '*.mozilla.net' }), BP.newPattern({ include: false, title: 'Firefox services', pattern: '*.firefox.com' })];
    default: return [];
  }
}

function patternsTable(p) {
  const quick = h('select', { class: 'select', style: { width: '220px' } }, ...QUICK.map(([v, l]) => h('option', { value: v }, l)));
  quick.addEventListener('change', async () => {
    const kind = quick.value;
    quick.value = '';
    const add = await quickPatterns(kind);
    if (!add.length) return;
    p.patterns.push(...add);
    add.forEach((x) => appearIds.add(x.id));
    saveSoon(0);
    render();
    appearIds.clear();
  });
  const rows = p.patterns.map((x, i) => {
    const pat = input(x, 'pattern', { mono: true, placeholder: x.type === 'regex' ? '^https://.*\\.example\\.com/' : '*.example.com  or  *://example.com/api/*', onInput: (el) => mark(el, x) });
    mark(pat, x);
    const action = select(x, 'include', [['true', 'Include'], ['false', 'Exclude']]);
    action.value = String(x.include);
    action.onchange = () => { x.include = action.value === 'true'; action.className = 'select ' + (x.include ? 'inc' : 'exc'); saveSoon(); };
    action.className = 'select ' + (x.include ? 'inc' : 'exc');
    const tr = h('tr', { class: appearIds.has(x.id) ? 'appear' : '' },
      h('td', { style: { width: '46px' } }, sw(x.enabled, (v) => { x.enabled = v; saveSoon(); })),
      h('td', { style: { width: '112px' } }, action),
      h('td', { style: { width: '120px' } }, select(x, 'type', [['wildcard', 'Wildcard'], ['regex', 'Regex']], () => mark(pat, x))),
      h('td', { style: { width: '22%' } }, input(x, 'title', { placeholder: 'title' })),
      h('td', {}, pat),
      h('td', { style: { width: '74px', whiteSpace: 'nowrap' } },
        h('button', { class: 'btn ghost icon', title: 'Try it in the pattern tester', onclick: () => { testerUrl = suggestUrl(x); go('tester'); } }, icon('flask')),
        h('button', { class: 'btn ghost icon danger', title: 'Delete pattern', onclick: () => { tr.classList.add('leaving'); setTimeout(() => { p.patterns.splice(p.patterns.indexOf(x), 1); saveSoon(0); render(); }, 170); } }, icon('trash'))));
    return tr;
  });
  return h('div', { class: 'pats' },
    h('div', { class: 'pats-head' }, h('span', { class: 't' }, 'Patterns'), h('span', { class: 'faint', style: { fontSize: '12px' } }, 'used in “By patterns” mode'), h('span', { class: 'spacer' }), quick,
      h('button', { class: 'btn primary sm', onclick: () => { const np = BP.newPattern(); p.patterns.push(np); appearIds.add(np.id); saveSoon(0); render(); appearIds.clear(); setTimeout(() => { const ins = view.querySelectorAll(`[data-pid="${p.id}"] .pats tbody tr:last-child input.mono`); ins[ins.length - 1]?.focus(); }, 30); } }, icon('plus'), 'Add pattern')),
    p.patterns.length
      ? h('table', {}, h('thead', {}, h('tr', {}, h('th', {}, 'On'), h('th', {}, 'Action'), h('th', {}, 'Type'), h('th', {}, 'Title'), h('th', {}, 'Pattern'), h('th', {}))), h('tbody', {}, ...rows))
      : h('div', { class: 'empty' }, p.belchy && p.useScope ? 'No patterns: in patterns mode only Belchy’s in-scope hosts come here.' : 'No patterns yet.'));
}

function mark(el, x) {
  const err = x.pattern.trim() ? BP.validate(x) : null;
  el.classList.toggle('bad', !!err);
  el.title = err ? 'Invalid: ' + err : '';
}

function suggestUrl(x) {
  if (x.type === 'wildcard' && x.pattern) {
    const s = x.pattern.replace(/\*\./g, 'www.').replace(/\*/g, 'x');
    return s.includes('://') ? s.replace(/^x:/, 'https:') : `https://${s}/`;
  }
  return 'https://example.com/';
}

// ---------------------------------------------------------------- settings
/** Cards in columns: each card goes under the shortest column, so there are no row gaps. */
function masonry(cards, min = 400, gap = 14) {
  const root = h('div', { class: 'masonry' });
  let cols = 0;
  const layout = () => {
    if (!root.isConnected) return ro.disconnect();
    const n = Math.max(1, Math.min(cards.length, Math.floor((root.clientWidth + gap) / (min + gap))));
    if (n === cols) return;
    cols = n;
    const colEls = Array.from({ length: n }, () => h('div', { class: 'mcol' }));
    root.replaceChildren(...colEls);
    for (const c of cards) colEls.reduce((a, b) => (b.offsetHeight < a.offsetHeight ? b : a)).append(c);
  };
  const ro = new ResizeObserver(layout);
  ro.observe(root);
  return root;
}

function card(title, ...body) {
  return h('div', { class: 'cardx' }, h('div', { class: 'ch' }, title), h('div', { class: 'cb' }, ...body));
}

function renderSettings() {
  const bypass = h('textarea', { class: 'input', rows: '7', spellcheck: 'false', placeholder: 'one host per line, e.g.\n*.internal.corp\nupdate.example.com' });
  bypass.value = cfg.bypass.join('\n');
  bypass.addEventListener('input', () => { cfg.bypass = bypass.value.split('\n').map((s) => s.trim()).filter(Boolean); saveSoon(); });
  const logSize = h('select', { class: 'select', style: { width: '160px' } }, ...[500, 1000, 5000, 20000].map((n) => h('option', { value: String(n) }, `${n.toLocaleString()} requests`)));
  logSize.value = String(cfg.settings.logSize);
  logSize.addEventListener('change', () => { cfg.settings.logSize = Number(logSize.value); saveSoon(); });
  view.replaceChildren(masonry([
    caCard(),
    card('Always direct (bypass list)', h('div', { class: 'note' }, 'Hosts that never use a proxy, in any mode. Globs like Belchy’s scope: ', h('code', {}, '*.corp.local'), ', ', h('code', {}, 'intranet'), '.'), bypass),
    card('Privacy',
      h('label', { class: 'sw' }, sw(cfg.settings.webrtc, (v) => { cfg.settings.webrtc = v; saveSoon(); }), 'Stop WebRTC from leaking your real IP around the proxy while a proxy is active'),
      h('div', { class: 'note' }, 'Sets Firefox’s WebRTC policy to “proxied UDP only” while the mode isn’t Off, and restores the default when you switch off.')),
    card('Request log', h('div', { class: 'row' }, h('span', { class: 'dim' }, 'Keep the last'), logSize), h('div', { class: 'note' }, 'The log lives in memory only and is cleared when Firefox closes.')),
    card('Keyboard', h('div', { class: 'note' }, h('code', {}, 'Alt+Shift+B'), ' opens the Belchy Proxy menu. Change it in Firefox: Add-ons ▸ ⚙ ▸ Manage Extension Shortcuts.')),
  ]));
}

function caCard() {
  const b = cfg.proxies.find((p) => p.belchy && p.enabled);
  if (!b) return card('Belchy CA in Firefox', h('div', { class: 'note' }, 'Add a Belchy proxy (Proxies ▸ Belchy) to check and install its CA certificate.'));
  const s = state.status[b.id];
  let big;
  let title;
  let desc;
  if (!s || !s.online) {
    big = h('span', { class: 'big off' }, icon('warn'));
    title = 'Belchy isn’t running';
    desc = `Start Belchy (listening on ${proxyAddr(b)}) to check the certificate.`;
  } else if (s.caTrusted) {
    big = h('span', { class: 'big ok' }, icon('check'));
    title = 'Firefox trusts Belchy’s CA';
    desc = 'HTTPS sites through Belchy load without warnings.';
  } else {
    big = h('span', { class: 'big no' }, icon('shield'));
    title = 'Firefox doesn’t trust Belchy’s CA yet';
    desc = 'Firefox keeps its own certificate store, separate from Windows.';
  }
  return card('Belchy CA in Firefox',
    h('div', { class: 'ca-state' }, big, h('div', {}, h('div', { style: { fontWeight: '650' } }, title), h('div', { class: 'note' }, desc)), h('span', { class: 'spacer' }),
      h('button', { class: 'btn', onclick: () => refreshState(true).then(render) }, icon('refresh'), 'Check')),
    s && s.online && !s.caTrusted ? h('div', {},
      h('ol', { class: 'steps' },
        h('li', {}, 'Click ', h('b', {}, 'Trust Belchy’s CA'), ': Firefox opens its “Downloading Certificate” dialog.'),
        h('li', {}, 'Tick ', h('b', {}, '“Trust this CA to identify websites”'), ' and press OK.'),
        h('li', {}, 'Come back and press ', h('b', {}, 'Check'), '.')),
      h('div', { class: 'row', style: { marginTop: '10px' } },
        h('button', { class: 'btn primary', onclick: () => browser.tabs.create({ url: `http://${b.host}:${b.port}/firefox-ca` }) }, icon('shield'), 'Trust Belchy’s CA'),
        h('button', { class: 'btn ghost', onclick: () => browser.tabs.create({ url: `http://${b.host}:${b.port}/` }) }, 'Open Belchy’s CA page'))) : null,
    s && s.ca_sha256 ? h('div', { class: 'note' }, h('div', {}, 'SHA-256 fingerprint'), h('code', { class: 'block' }, s.ca_sha256)) : null,
    h('div', { class: 'note' }, 'Trust it only in a browser profile you use for testing, and remove it in Firefox Settings ▸ Privacy & Security ▸ View Certificates ▸ Authorities when you’re done.'));
}

// ---------------------------------------------------------------- tester
let testerUrl = 'https://example.com/';
let testerContainer = 'firefox-default';

function trace(url, cookieStoreId) {
  const host = BP.hostOf(url);
  return cfg.proxies.map((p) => {
    if (!p.enabled) return [p, 'skipped', 'disabled'];
    if (p.container && p.container !== cookieStoreId) return [p, 'skipped', `only for ${containerName(p.container)}`];
    const pats = p.patterns.filter((x) => x.enabled && x.pattern.trim());
    const t = (x) => { const c = BP.compile(x); return c && !c.error && c.re.test(c.on === 'host' ? host : url); };
    const ex = pats.find((x) => !x.include && t(x));
    if (ex) return [p, 'excluded', `exclude “${ex.title || ex.pattern}”`];
    const inc = pats.find((x) => x.include && t(x));
    if (inc) return [p, 'match', `include “${inc.title || inc.pattern}”`];
    const scope = state.scopes[p.id];
    if (p.useScope && scope && scope.length && BP.inScope(scope, host)) return [p, 'match', 'Belchy scope'];
    return [p, 'no', pats.length ? 'no include rule matched' : 'no rules'];
  });
}

function renderTester() {
  const urlIn = h('input', { class: 'input mono', style: { flex: '1' }, value: testerUrl, spellcheck: 'false' });
  const cont = h('select', { class: 'select' }, h('option', { value: 'firefox-default' }, 'No container'), ...containers.map((c) => h('option', { value: c.cookieStoreId }, c.name)));
  cont.value = testerContainer;
  const out = h('div', { style: { display: 'flex', flexDirection: 'column', gap: '12px' } });
  const run = async () => {
    testerUrl = urlIn.value.trim();
    testerContainer = cont.value;
    const r = await send('test', { url: testerUrl, container: testerContainer });
    out.replaceChildren(
      h('div', { class: 'result' },
        h('span', { class: 'big', style: r.proxy ? { background: r.proxy.color + '33', color: r.proxy.color } : {} }, icon(r.proxy ? 'route' : 'globe')),
        h('div', {}, h('div', { class: 'rt' }, r.proxy ? `→ ${r.proxy.title}` : '→ Direct', h('span', { class: 'dim', style: { fontWeight: '400', fontSize: '13px' } }, r.proxy ? `  ${r.proxy.host}:${r.proxy.port}` : '')),
          h('div', { class: 'dim' }, `${r.why} · mode: ${modeLabel()}`))),
      cfg.mode === 'patterns' ? h('div', { class: 'cardx' }, h('div', { class: 'ch' }, 'How each proxy decided (top to bottom, first match wins)'),
        h('table', { class: 'trace' }, h('thead', {}, h('tr', {}, h('th', {}, 'Proxy'), h('th', {}, 'Result'), h('th', {}, 'Because'))),
          h('tbody', {}, ...trace(testerUrl, testerContainer).map(([p, res, why]) => h('tr', {},
            h('td', {}, h('span', { class: 'route-chip' }, h('span', { class: 'dot', style: { background: p.color } }), p.title)),
            h('td', {}, h('span', { class: 'chip ' + (res === 'match' ? 'green' : res === 'excluded' ? 'red' : '') }, res)),
            h('td', { class: 'dim' }, why)))))) : h('div', { class: 'note' }, 'Patterns only apply in “By patterns” mode; switch the mode at the top to compare.'));
  };
  urlIn.addEventListener('keydown', (e) => e.key === 'Enter' && run());
  cont.addEventListener('change', run);
  view.replaceChildren(
    h('div', { class: 'bar' }, urlIn, containers.length ? cont : null, h('button', { class: 'btn primary', onclick: run }, icon('flask'), 'Test')),
    out);
  run();
}

function modeLabel() {
  if (cfg.mode === 'direct') return 'off';
  if (cfg.mode === 'patterns') return 'by patterns';
  const p = cfg.proxies.find((x) => 'proxy:' + x.id === cfg.mode);
  return p ? `everything → ${p.title}` : cfg.mode;
}

// ---------------------------------------------------------------- log
let logPort = null;
let logRows = [];
let logPaused = false;
let logFilter = '';
let logKind = 'all';
let logBackground = false;
let logBody = null;
let logCount = null;

function disconnectLog() {
  if (logPort) { logPort.disconnect(); logPort = null; }
}

function logRow(e) {
  const d = new Date(e.t);
  return h('tr', {},
    h('td', { class: 'faint' }, `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}:${String(d.getSeconds()).padStart(2, '0')}`),
    h('td', {}, e.method || ''),
    h('td', { class: 'faint' }, e.type || ''),
    h('td', { title: e.url }, e.url),
    h('td', {}, h('span', { class: 'route-chip' }, e.proxy ? h('span', { class: 'dot', style: { background: e.color || 'var(--accent)' } }) : h('span', { class: 'dot', style: { background: 'var(--bg-4)' } }), e.title)),
    h('td', { class: 'faint', title: e.why }, e.why));
}

function logMatch(e) {
  if (!logBackground && !(e.tabId >= 0)) return false;
  if (logKind === 'proxied' && !e.proxy) return false;
  if (logKind === 'direct' && e.proxy) return false;
  return !logFilter || (e.url + ' ' + e.title + ' ' + e.why).toLowerCase().includes(logFilter);
}

function paintLog() {
  if (!logBody) return;
  const rows = logRows.filter(logMatch).slice(-800).reverse();
  logBody.replaceChildren(...rows.map(logRow));
  logCount.textContent = `${rows.length.toLocaleString()} shown · ${logRows.length.toLocaleString()} in memory`;
}

function renderLog() {
  const f = h('input', { class: 'input filter', placeholder: 'Filter URL, proxy, reason', value: logFilter, spellcheck: 'false' });
  f.addEventListener('input', () => { logFilter = f.value.toLowerCase(); paintLog(); });
  const kind = h('select', { class: 'select' }, h('option', { value: 'all' }, 'All requests'), h('option', { value: 'proxied' }, 'Proxied'), h('option', { value: 'direct' }, 'Direct'));
  kind.value = logKind;
  kind.addEventListener('change', () => { logKind = kind.value; paintLog(); });
  const bg = h('label', { class: 'sw', title: 'Requests Firefox makes on its own (updates, safe browsing, telemetry): they go through the proxy too' }, sw(logBackground, (v) => { logBackground = v; paintLog(); }), 'Firefox background requests');
  const pause = h('button', { class: 'btn', onclick: () => { logPaused = !logPaused; pause.replaceChildren(icon(logPaused ? 'play' : 'pause'), logPaused ? 'Resume' : 'Pause'); } }, icon(logPaused ? 'play' : 'pause'), logPaused ? 'Resume' : 'Pause');
  logCount = h('span', { class: 'faint', style: { fontSize: '12px' } });
  logBody = h('tbody');
  view.replaceChildren(
    h('div', { class: 'bar' }, f, kind, bg, pause, h('button', { class: 'btn ghost', onclick: async () => { await send('clearLog'); logRows = []; paintLog(); } }, icon('trash'), 'Clear'), h('span', { class: 'spacer' }), logCount),
    h('div', { class: 'logwrap' }, h('table', {},
      h('colgroup', {}, h('col', { style: { width: '84px' } }), h('col', { style: { width: '70px' } }), h('col', { style: { width: '110px' } }), h('col'), h('col', { style: { width: '150px' } }), h('col', { style: { width: '230px' } })),
      h('thead', {}, h('tr', {}, h('th', {}, 'Time'), h('th', {}, 'Method'), h('th', {}, 'Type'), h('th', {}, 'URL'), h('th', {}, 'Route'), h('th', {}, 'Why'))),
      logBody)));
  disconnectLog();
  logPort = browser.runtime.connect({ name: 'log' });
  logPort.onMessage.addListener((m) => {
    if (m.reset) logRows = [];
    if (logPaused && !m.reset) return;
    logRows.push(...m.batch);
    if (logRows.length > 20000) logRows.splice(0, logRows.length - 20000);
    paintLog();
  });
  paintLog();
}

// ---------------------------------------------------------------- import / export
function renderBackup() {
  let withPw = false;
  const file = h('input', { type: 'file', accept: '.json,application/json', style: { display: 'none' } });
  const msg = h('div', { class: 'note' });
  file.addEventListener('change', async () => {
    const f = file.files[0];
    file.value = '';
    if (!f) return;
    try {
      const data = JSON.parse(await f.text());
      const incoming = BP.normalize(data.config || data);
      const n = incoming.proxies.length;
      const how = await choiceBox(`Import ${n} prox${n === 1 ? 'y' : 'ies'}`, `Add them to your ${cfg.proxies.length} current prox${cfg.proxies.length === 1 ? 'y' : 'ies'}, or replace your whole setup (proxies, patterns and settings) with the file?`,
        [{ label: 'Replace everything', value: 'replace', cls: 'danger-ghost' }, { label: 'Add to my proxies', value: 'merge', cls: 'primary', primary: true }], 'upload');
      if (!how) return;
      if (how === 'replace') cfg = incoming;
      else {
        for (const p of incoming.proxies) {
          if (cfg.proxies.some((x) => x.id === p.id)) p.id = BP.uid();
          cfg.proxies.push(p);
        }
      }
      saveSoon(0);
      msg.textContent = `Imported ${incoming.proxies.length} prox${incoming.proxies.length === 1 ? 'y' : 'ies'}.`;
      renderTop();
    } catch (e) {
      msg.textContent = 'That file isn’t a Belchy Proxy export: ' + e.message;
    }
  });
  const exp = () => {
    const c = JSON.parse(JSON.stringify(cfg));
    if (!withPw) c.proxies.forEach((p) => { p.password = ''; });
    const blob = new Blob([JSON.stringify({ app: 'Belchy Proxy', exported: new Date().toISOString(), config: c }, null, 2)], { type: 'application/json' });
    const a = h('a', { href: URL.createObjectURL(blob), download: `belchy-proxy-${new Date().toISOString().slice(0, 10)}.json` });
    document.body.append(a);
    a.click();
    a.remove();
  };
  const b = cfg.proxies.find((p) => p.belchy);
  const scope = b ? (state.scopes[b.id] || []).filter((s) => s.trim()) : [];
  view.replaceChildren(masonry([
    card('Export',
      h('div', { class: 'note' }, 'Saves every proxy, pattern and setting to a JSON file, e.g. to move them to another Firefox profile.'),
      h('label', { class: 'sw' }, sw(false, (v) => (withPw = v)), 'Include proxy passwords'),
      h('div', {}, h('button', { class: 'btn primary', onclick: exp }, icon('download'), 'Export settings'))),
    card('Import',
      h('div', { class: 'note' }, 'Loads a file exported from Belchy Proxy. You can replace your setup or add the proxies to it.'),
      h('div', {}, h('button', { class: 'btn', onclick: () => file.click() }, icon('upload'), 'Import a file…'), file), msg),
    card('Copy Belchy’s scope into patterns',
      h('div', { class: 'note' }, 'The Belchy proxy can follow Belchy’s scope live (Proxies ▸ Belchy ▸ “send Belchy’s in-scope hosts here”). To edit them here instead, copy them once as patterns.'),
      h('div', { class: 'scopechips' }, ...(scope.length ? scope.map((s) => h('span', { class: 'chip' }, s)) : [h('span', { class: 'faint', style: { fontSize: '12px' } }, b ? 'Belchy has no scope set (or is offline).' : 'No Belchy proxy configured.')])),
      h('div', {}, h('button', { class: 'btn', disabled: !scope.length, onclick: () => {
        for (const s of scope) {
          const ex = /^[!-]/.test(s);
          const pat = s.replace(/^[!-]/, '');
          if (!b.patterns.some((x) => x.pattern === pat && x.include === !ex)) b.patterns.push(BP.newPattern({ include: !ex, pattern: pat, title: 'Belchy scope' }));
        }
        saveSoon(0);
        go('proxies');
      } }, icon('copy'), 'Copy as patterns'))),
    card('Reset',
      h('div', { class: 'note' }, 'Back to a single Belchy proxy on 127.0.0.1:8080 with no patterns, mode Off.'),
      h('div', {}, h('button', { class: 'btn danger', onclick: async () => {
        const n = cfg.proxies.length;
        const what = n === 1 ? 'Your proxy and its patterns are' : `Your ${n} proxies and their patterns are`;
        if (!(await confirmBox('Reset all Belchy Proxy settings?', `${what} replaced by a single Belchy proxy on 127.0.0.1:8080, mode Off. Export first if you may need them again.`, { ok: 'Reset everything', danger: true }))) return;
        cfg = BP.defaults();
        saveSoon(0);
        go('proxies');
      } }, icon('refresh'), 'Reset everything'))),
  ]));
}

// ---------------------------------------------------------------- boot
(async () => {
  cfg = await loadConfig();
  lastSaved = JSON.stringify(cfg);
  try {
    containers = (await browser.contextualIdentities.query({})) || [];
  } catch {
    containers = [];
  }
  const want = location.hash.slice(1);
  if (TABS.some(([k]) => k === want)) tabName = want;
  renderTop();
  render();
  replay(view, 'enter');
  await refreshState(false);
  render();
  await refreshState(true);
  if (tabName !== 'log') render();
  setInterval(() => refreshState(true).then(() => {
    const typing = document.activeElement && view.contains(document.activeElement) && /INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName);
    if (tabName === 'settings' && !typing) render();
  }), 15000);
})();
