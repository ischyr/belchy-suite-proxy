// Belchy Proxy for Firefox: background. Routes every request (proxy.onRequest), keeps the
// request log, the toolbar badge and Belchy's status (online, scope, CA trusted by Firefox).
'use strict';

let cfg = BP.defaults();
const scopes = {}; // proxy id → Belchy scope (synced from /api/status)
const status = {}; // proxy id → { online, version, listen, scope, intercept, caTrusted, checked, error }
const log = [];
let seq = 0;
let lastError = null;
const tabs = new Map(); // tabId → { proxied, direct, proxy, why }
const logPorts = new Set();
let pending = [];

// ---------------------------------------------------------------- routing
browser.proxy.onRequest.addListener((d) => {
  const r = BP.decide(cfg, d.url, { cookieStoreId: d.cookieStoreId, scopes });
  record(d, r);
  return r.proxy ? BP.proxyInfo(r.proxy) : { type: 'direct' };
}, { urls: ['<all_urls>'] });

browser.proxy.onError.addListener((e) => {
  lastError = { message: e.message, at: Date.now() };
});

const OWN = browser.runtime.getURL('');

function record(d, r) {
  // the extension's own status checks aren't the user's traffic
  if ((d.originUrl || '').startsWith(OWN) || (d.documentUrl || '').startsWith(OWN)) return;
  const e = {
    seq: ++seq, t: Date.now(), url: d.url, method: d.method, type: d.type, tabId: d.tabId,
    container: d.cookieStoreId || '', proxy: r.proxy ? r.proxy.id : null, title: r.proxy ? r.proxy.title : 'Direct',
    color: r.proxy ? r.proxy.color : '', why: r.why,
  };
  log.push(e);
  const max = Math.max(100, Math.min(20000, cfg.settings.logSize || 1000));
  if (log.length > max) log.splice(0, log.length - max);
  if (d.tabId >= 0) {
    let t = tabs.get(d.tabId);
    if (!t || d.type === 'main_frame') t = { proxied: 0, direct: 0 };
    if (r.proxy) t.proxied++;
    else t.direct++;
    if (d.type === 'main_frame') { t.proxy = r.proxy ? r.proxy.id : null; t.why = r.why; t.url = d.url; }
    tabs.set(d.tabId, t);
  }
  if (logPorts.size) pending.push(e);
}

setInterval(() => {
  if (!pending.length) return;
  const batch = pending;
  pending = [];
  for (const p of logPorts) p.postMessage({ batch });
}, 400);

browser.tabs.onRemoved.addListener((id) => tabs.delete(id));

browser.runtime.onConnect.addListener((port) => {
  if (port.name !== 'log') return;
  logPorts.add(port);
  port.postMessage({ batch: log.slice(-500), reset: true });
  port.onDisconnect.addListener(() => logPorts.delete(port));
});

// ---------------------------------------------------------------- config
async function load() {
  const { config } = await browser.storage.local.get('config');
  cfg = BP.normalize(config);
  if (!config) await browser.storage.local.set({ config: cfg });
  apply();
  pollAll();
}

browser.storage.onChanged.addListener((ch, area) => {
  if (area === 'local' && ch.config) {
    cfg = BP.normalize(ch.config.newValue);
    apply();
    pollAll();
  }
});

async function save() {
  await browser.storage.local.set({ config: cfg });
}

function apply() {
  const off = cfg.mode === 'direct';
  let text = '';
  let color = '#ff6a35';
  let title = 'Belchy Proxy: off (direct connections)';
  if (cfg.mode === 'patterns') {
    text = 'PAT';
    title = 'Belchy Proxy: by patterns';
  } else if (!off) {
    const p = cfg.proxies.find((x) => 'proxy:' + x.id === cfg.mode);
    if (p) {
      text = p.belchy ? 'ON' : p.title.replace(/[^a-z0-9]/gi, '').slice(0, 3).toUpperCase() || 'ON';
      color = p.color || color;
      title = `Belchy Proxy: everything through ${p.title} (${p.host}:${p.port})`;
    }
  }
  browser.browserAction.setBadgeText({ text });
  browser.browserAction.setBadgeBackgroundColor({ color });
  if (browser.browserAction.setBadgeTextColor) browser.browserAction.setBadgeTextColor({ color: '#ffffff' });
  browser.browserAction.setTitle({ title });
  browser.browserAction.setIcon({ path: off ? 'icons/belchy-off.svg' : 'icons/belchy.svg' });
  // stop WebRTC from leaking the real IP around the proxy while one is active
  try {
    if (!off && cfg.settings.webrtc) browser.privacy.network.webRTCIPHandlingPolicy.set({ value: 'disable_non_proxied_udp' });
    else browser.privacy.network.webRTCIPHandlingPolicy.clear({});
  } catch {
    /* privacy API unavailable */
  }
}

// ---------------------------------------------------------------- Belchy status
async function fetchTimeout(url, ms) {
  const ac = new AbortController();
  const t = setTimeout(() => ac.abort(), ms);
  try {
    return await fetch(url, { cache: 'no-store', signal: ac.signal, credentials: 'omit' });
  } finally {
    clearTimeout(t);
  }
}

async function poll(p) {
  const base = `http://${p.host.includes(':') ? `[${p.host}]` : p.host}:${p.port}`;
  const st = { checked: Date.now(), online: false };
  try {
    const r = await fetchTimeout(`${base}/api/status`, 2500);
    const text = await r.text();
    try {
      Object.assign(st, JSON.parse(text), { online: true });
      scopes[p.id] = Array.isArray(st.scope) ? st.scope : [];
    } catch {
      // an older Belchy without /api/status still answers with its start page
      st.online = /Belchy/.test(text);
      st.legacy = st.online;
      if (!st.online) st.error = 'Something else is listening on this port';
    }
  } catch (e) {
    st.error = e.name === 'AbortError' ? 'No answer' : 'Not running (connection refused)';
  }
  if (st.online && !st.legacy) {
    // https://belchy/ goes through Belchy (see BP.decide): it only loads if Firefox trusts the CA
    try {
      const r = await fetchTimeout('https://belchy/api/status', 4000);
      st.caTrusted = r.ok;
    } catch {
      st.caTrusted = false;
    }
  }
  status[p.id] = st;
  return st;
}

let polling = null;
function pollAll() {
  if (polling) return polling;
  polling = Promise.all(cfg.proxies.filter((p) => p.belchy && p.enabled).map(poll)).finally(() => { polling = null; });
  return polling;
}
setInterval(pollAll, 15000);

// ---------------------------------------------------------------- messages
function stateFor(tabId) {
  return { cfg, status, scopes, tab: tabs.get(tabId) || null, lastError, logCount: log.length };
}

browser.runtime.onMessage.addListener(async (m) => {
  switch (m.cmd) {
    case 'state':
      if (m.refresh) await pollAll();
      return stateFor(m.tabId);
    case 'setMode':
      cfg.mode = m.mode;
      await save();
      return stateFor(m.tabId);
    case 'quickAdd': {
      // "Proxy / bypass this site": a host pattern on the chosen proxy, then patterns mode
      const p = cfg.proxies.find((x) => x.id === m.proxyId) || cfg.proxies.find((x) => x.belchy) || cfg.proxies[0];
      if (!p || !m.host) return stateFor(m.tabId);
      const exists = p.patterns.find((x) => x.type === 'wildcard' && x.pattern === m.host && x.include === m.include);
      if (!exists) {
        p.patterns = p.patterns.filter((x) => !(x.type === 'wildcard' && x.pattern === m.host));
        p.patterns.push(BP.newPattern({ include: m.include, pattern: m.host, title: m.include ? `${m.host} (added from the toolbar)` : `skip ${m.host}` }));
      }
      if (cfg.mode !== 'patterns') cfg.mode = 'patterns';
      await save();
      return stateFor(m.tabId);
    }
    case 'test': {
      const r = BP.decide(cfg, m.url, { cookieStoreId: m.container || 'firefox-default', scopes });
      return { proxy: r.proxy ? { id: r.proxy.id, title: r.proxy.title, color: r.proxy.color, host: r.proxy.host, port: r.proxy.port } : null, why: r.why, pattern: r.pattern || null };
    }
    case 'clearLog':
      log.length = 0;
      return true;
    case 'status':
      await pollAll();
      return status;
    default:
      return null;
  }
});

// first install: show the options page so the Belchy address / CA can be set up right away
browser.runtime.onInstalled.addListener((d) => {
  if (d.reason === 'install') browser.tabs.create({ url: browser.runtime.getURL('src/options.html#proxies') });
});

load();
