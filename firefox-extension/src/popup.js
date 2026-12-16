// Toolbar popup: Belchy status, where the current tab goes, mode switch, quick site rules.
'use strict';

let st = null;
let tab = null;
let route = null;
let checking = true;
let modesKey = '';
const shownAlerts = new Set();

const $ = (id) => document.getElementById(id);
const belchy = () => st.cfg.proxies.find((p) => p.belchy && p.enabled);
const webUrl = (u) => /^https?:/i.test(u || '');

async function refresh(full) {
  st = await send('state', { tabId: tab ? tab.id : -1, refresh: full });
  if (tab && webUrl(tab.url)) route = await send('test', { url: tab.url, container: tab.cookieStoreId });
  if (full) checking = false;
  render();
}

function render() {
  head();
  site();
  alerts();
  modes();
  quick();
  foot();
}

function head() {
  const b = belchy();
  const s = b ? st.status[b.id] : null;
  let pill = null;
  if (b) {
    const cls = !s && checking ? 'wait' : s && s.online ? 'on' : 'off';
    const text = !s && checking ? 'Checking Belchy…' : s && s.online ? `Belchy ${s.version || ''}`.trim() : 'Belchy offline';
    pill = h('span', { class: 'status', title: `${proxyAddr(b)} · click to check again`, onclick: () => { checking = true; render(); refresh(true); } }, h('span', { class: `dot ${cls}` }), text);
  }
  $('head').replaceChildren(icon('logo'), h('span', { class: 'name' }, 'Belchy Proxy'), h('span', { class: 'spacer' }), ...(pill ? [pill] : []));
}

function site() {
  if (!tab || !webUrl(tab.url)) {
    $('tab').replaceChildren(h('div', { class: 'site' }, h('div', { class: 'host faint' }, 'No website in this tab'), h('div', { class: 'route' }, 'Pick a mode below; it applies to every tab.')));
    return;
  }
  const host = BP.hostOf(tab.url);
  const r = route || { proxy: null, why: '' };
  const counts = st.tab ? `${st.tab.proxied} request${st.tab.proxied === 1 ? '' : 's'} proxied · ${st.tab.direct} direct on this page` : 'Reload the page to see its requests';
  $('tab').replaceChildren(h('div', { class: 'site' },
    h('div', { class: 'host', title: tab.url }, host),
    h('div', { class: 'route' },
      r.proxy ? h('span', { class: 'dot', style: { background: r.proxy.color || 'var(--accent)' } }) : icon('globe'),
      h('b', {}, r.proxy ? r.proxy.title : 'Direct'),
      h('span', { class: 'why' }, '· ' + r.why)),
    h('div', { class: 'counts' }, counts)));
}

function usesBelchy() {
  const b = belchy();
  if (!b) return false;
  if (st.cfg.mode === 'proxy:' + b.id) return true;
  return st.cfg.mode === 'patterns' && (b.patterns.some((p) => p.enabled && p.include) || (b.useScope && (st.scopes[b.id] || []).length));
}

function alerts() {
  const out = [];
  const keys = [];
  const push = (key, el) => {
    keys.push(key);
    if (!shownAlerts.has(key)) el.classList.add('new');
    out.push(el);
  };
  const b = belchy();
  const s = b ? st.status[b.id] : null;
  if (b && s && !s.online && usesBelchy()) {
    push('down', h('div', { class: 'callout red' }, icon('warn'), h('div', { class: 't' }, h('b', {}, 'Belchy isn’t running'), ` on ${proxyAddr(b)}. Pages sent to it won’t load until you start Belchy or switch the proxy off.`)));
  }
  if (b && s && s.online && s.caTrusted === false) {
    push('ca', h('div', { class: 'callout yellow' }, icon('shield'), h('div', { class: 't' },
      h('b', {}, 'Firefox doesn’t trust Belchy’s CA yet'), ', so HTTPS sites through Belchy show a security error.',
      h('div', {}, h('button', { class: 'btn sm primary', onclick: trustCa }, 'Trust Belchy’s CA')))));
  }
  if (b && s && s.online && s.intercept && usesBelchy()) {
    push('intercept', h('div', { class: 'callout' }, icon('info'), h('div', { class: 't' }, h('b', {}, 'Intercept is on'), ' in Belchy: requests wait there until you forward them.')));
  }
  if (st.lastError && Date.now() - st.lastError.at < 60000) {
    push('err:' + st.lastError.at, h('div', { class: 'callout red' }, icon('warn'), h('div', { class: 't' }, 'Proxy error: ', st.lastError.message)));
  }
  shownAlerts.clear();
  keys.forEach((k) => shownAlerts.add(k));
  $('alerts').replaceChildren(...out);
}

function modeRow(mode, ic, title, desc, color) {
  const on = st.cfg.mode === mode;
  const mi = h('span', { class: 'mi' }, icon(ic), color ? h('span', { class: 'swatch', style: { background: color } }) : null);
  return h('button', { class: 'mode' + (on ? ' on' : ''), 'data-mode': mode, onclick: () => setMode(mode) },
    mi, h('span', { class: 'mt' }, h('div', { class: 't' }, title), h('div', { class: 'd' }, desc)), h('span', { class: 'radio' }));
}

function modes() {
  const ps = st.cfg.proxies.filter((p) => p.enabled);
  const rules = ps.reduce((n, p) => n + p.patterns.filter((x) => x.enabled && x.pattern.trim()).length, 0);
  const b = belchy();
  const scope = b && b.useScope ? st.scopes[b.id] : null;
  const scopeText = scope ? (scope.filter((s) => s.trim()).length ? ` · Belchy scope (${scope.filter((s) => s.trim()).length})` : ' · Belchy scope: all hosts') : '';
  const key = JSON.stringify([rules, scopeText, ps.map((p) => [p.id, p.title, p.type, p.host, p.port, p.color, p.container, p.belchy])]);
  if (key === modesKey) return markMode(st.cfg.mode);
  modesKey = key;
  $('modes').replaceChildren(
    h('div', { class: 'cap' }, 'Mode'),
    modeRow('patterns', 'route', 'By patterns', `${rules} rule${rules === 1 ? '' : 's'}${scopeText}`),
    ...ps.map((p) => modeRow('proxy:' + p.id, p.belchy ? 'bolt' : 'globe', p.belchy ? `${p.title}: everything` : `${p.title}: everything`, `${TYPE_LABEL[p.type] || p.type} · ${proxyAddr(p)}${p.container ? ' · one container' : ''}`, p.color)),
    modeRow('direct', 'power', 'Off', 'Direct connections, no proxy'),
  );
}

function quick() {
  if (!tab || !webUrl(tab.url) || !st.cfg.proxies.length) return $('quick').replaceChildren();
  const host = BP.hostOf(tab.url);
  const b = belchy() || st.cfg.proxies[0];
  $('quick').replaceChildren(
    h('button', { class: 'btn', title: `Adds “${host}” to ${b.title}'s patterns and switches to patterns mode`, onclick: () => quickAdd(host, true, b.id) }, icon('route'), h('span', {}, `Proxy ${host}`)),
    h('button', { class: 'btn', title: `Adds an exclude rule for “${host}”`, onclick: () => quickAdd(host, false, b.id) }, icon('skip'), h('span', {}, 'Bypass')));
}

function foot() {
  const b = belchy();
  $('foot').replaceChildren(...[
    h('button', { class: 'btn ghost sm', onclick: () => { browser.runtime.openOptionsPage(); window.close(); } }, icon('gear'), 'Options'),
    h('button', { class: 'btn ghost sm', onclick: () => openPage('log') }, icon('list'), 'Log'),
    b ? h('button', { class: 'btn ghost sm', onclick: trustCa }, icon('shield'), 'CA') : null,
    h('span', { class: 'spacer' }),
    h('span', { class: 'faint', style: { fontSize: '11px', alignSelf: 'center' } }, 'v' + browser.runtime.getManifest().version)].filter(Boolean));
}

function markMode(mode) {
  document.querySelectorAll('#modes .mode').forEach((b) => b.classList.toggle('on', b.dataset.mode === mode));
}

async function setMode(mode) {
  markMode(mode); // instant feedback; the radio and highlight animate
  st = await send('setMode', { mode, tabId: tab ? tab.id : -1 });
  if (tab && webUrl(tab.url)) route = await send('test', { url: tab.url, container: tab.cookieStoreId });
  render();
}

async function quickAdd(host, include, proxyId) {
  st = await send('quickAdd', { host, include, proxyId, tabId: tab ? tab.id : -1 });
  route = await send('test', { url: tab.url, container: tab.cookieStoreId });
  render();
}

function trustCa() {
  const b = belchy();
  if (!b) return;
  browser.tabs.create({ url: `http://${b.host}:${b.port}/firefox-ca` });
  window.close();
}

function openPage(hash) {
  browser.tabs.create({ url: browser.runtime.getURL('src/options.html#' + hash) });
  window.close();
}

(async () => {
  // `?tab=<id>` shows the popup for another tab (used when the popup is opened as a page)
  const forced = Number(new URLSearchParams(location.search).get('tab'));
  tab = forced ? await browser.tabs.get(forced).catch(() => null) : null;
  if (!tab) [tab] = await browser.tabs.query({ active: true, currentWindow: true });
  document.body.classList.add('intro');
  setTimeout(() => document.body.classList.remove('intro'), 700);
  await refresh(false);
  refresh(true);
})();
