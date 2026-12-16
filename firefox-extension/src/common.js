// Belchy Proxy for Firefox: config model + routing decisions. Shared by the background script,
// the popup and the options page (and unit-tested in node: `module.exports` at the bottom).
'use strict';

const BP = (() => {
  const COLORS = ['#ff6a35', '#f2b648', '#6cc77a', '#5ea9f2', '#c58fe0', '#3cc3cf', '#f26b6b', '#a8abb2'];

  const uid = () => Math.random().toString(36).slice(2, 10) + Date.now().toString(36).slice(-4);

  function newPattern(over = {}) {
    return { id: uid(), include: true, type: 'wildcard', title: '', pattern: '', enabled: true, ...over };
  }

  function newProxy(over = {}) {
    return {
      id: uid(), title: 'New proxy', type: 'http', host: '127.0.0.1', port: 8080, username: '', password: '',
      color: COLORS[3], enabled: true, proxyDNS: true, container: '', belchy: false, useScope: false, patterns: [], ...over,
    };
  }

  const PRESETS = {
    belchy: () => newProxy({ id: 'belchy', title: 'Belchy', host: '127.0.0.1', port: 8080, color: COLORS[0], belchy: true, useScope: true }),
    tor: () => newProxy({ title: 'Tor', type: 'socks5', host: '127.0.0.1', port: 9050, color: '#7d4698', proxyDNS: true }),
    ssh: () => newProxy({ title: 'SSH tunnel (SOCKS5)', type: 'socks5', host: '127.0.0.1', port: 1080, color: COLORS[5] }),
    http: () => newProxy({ title: 'HTTP proxy', type: 'http', host: '', port: 3128, color: COLORS[3] }),
  };

  function defaults() {
    return {
      version: 1,
      // 'direct' | 'patterns' | 'proxy:<id>' (all traffic through one proxy)
      mode: 'direct',
      proxies: [PRESETS.belchy()],
      bypass: [],
      settings: { webrtc: true, logSize: 1000 },
    };
  }

  /** Fills in missing fields of a stored / imported config. */
  function normalize(c) {
    const d = defaults();
    if (!c || typeof c !== 'object') return d;
    const out = { ...d, ...c, settings: { ...d.settings, ...(c.settings || {}) } };
    out.proxies = Array.isArray(c.proxies) ? c.proxies.map((p) => ({ ...newProxy(), ...p, patterns: (p.patterns || []).map((x) => ({ ...newPattern(), ...x })) })) : d.proxies;
    out.bypass = Array.isArray(c.bypass) ? c.bypass.filter((x) => typeof x === 'string') : [];
    if (out.mode.startsWith('proxy:') && !out.proxies.some((p) => 'proxy:' + p.id === out.mode)) out.mode = 'direct';
    return out;
  }

  // ---------------------------------------------------------------- matching
  const reCache = new Map();
  const esc = (s) => s.replace(/[.+^${}()|[\]\\]/g, '\\$&');

  /** Host glob (`*.example.com`, also Belchy scope syntax) → anchored RegExp on the host. */
  function hostGlob(g) {
    let p = g.trim().toLowerCase();
    const i = p.indexOf('://');
    if (i >= 0) p = p.slice(i + 3);
    p = p.split('/')[0];
    if (!p.startsWith('[')) p = p.replace(/:\d+$/, '');
    return new RegExp('^' + esc(p).replace(/\*/g, '.*').replace(/\?/g, '.') + '$', 'i');
  }

  /** Compiles a pattern: wildcard with a scheme matches the whole URL, without one the host. */
  function compile(pat) {
    const key = pat.type + '\u0000' + pat.pattern;
    if (reCache.has(key)) return reCache.get(key);
    let r = null;
    try {
      if (pat.type === 'regex') r = { re: new RegExp(pat.pattern, 'i'), on: 'url' };
      else if (pat.pattern.includes('://')) r = { re: new RegExp('^' + esc(pat.pattern.trim()).replace(/\*/g, '.*').replace(/\?/g, '.') + '$', 'i'), on: 'url' };
      else r = { re: hostGlob(pat.pattern), on: 'host' };
    } catch (e) {
      r = { error: String(e.message || e) };
    }
    if (reCache.size > 2000) reCache.clear();
    reCache.set(key, r);
    return r;
  }

  function validate(pat) {
    if (!pat.pattern.trim()) return 'empty pattern';
    return compile(pat).error || null;
  }

  function hostOf(url) {
    try {
      return new URL(url).hostname.toLowerCase().replace(/^\[|\]$/g, '');
    } catch {
      return '';
    }
  }

  function test(pat, url, host) {
    const c = compile(pat);
    if (!c || c.error) return false;
    return c.re.test(c.on === 'host' ? host : url);
  }

  /** Belchy's scope semantics: `!x` / `-x` exclude, no includes = everything. */
  function inScope(scope, host) {
    let includes = 0;
    let matched = false;
    for (const raw of scope || []) {
      const t = String(raw).trim();
      if (!t) continue;
      if (t.startsWith('!') || t.startsWith('-')) {
        if (hostGlob(t.slice(1)).test(host)) return false;
      } else {
        includes++;
        if (hostGlob(t).test(host)) matched = true;
      }
    }
    return includes === 0 || matched;
  }

  /**
   * Where a request goes. `ctx` = { cookieStoreId, scopes: { [proxyId]: [...] } }.
   * Returns { proxy, why } (proxy null = direct).
   */
  function decide(cfg, url, ctx = {}) {
    const host = hostOf(url);
    if (!/^(https?|wss?|ftp):/i.test(url)) return { proxy: null, why: 'not a web URL' };
    // Belchy's own internal host always goes to Belchy (CA page, status over TLS)
    if (host === 'belchy' || host === 'belchy.local') {
      const b = cfg.proxies.find((p) => p.belchy && p.enabled);
      if (b) return { proxy: b, why: 'Belchy internal page' };
    }
    // never send a proxy its own address (status checks, its web UI)
    for (const p of cfg.proxies) {
      if (p.host && host === String(p.host).toLowerCase() && portOf(url) === Number(p.port)) return { proxy: null, why: `${p.title} itself` };
    }
    for (const b of cfg.bypass || []) {
      if (b.trim() && hostGlob(b).test(host)) return { proxy: null, why: `bypass list (${b.trim()})` };
    }
    const containerOk = (p) => !p.container || p.container === ctx.cookieStoreId;
    if (cfg.mode === 'direct') return { proxy: null, why: 'proxy off' };
    if (cfg.mode.startsWith('proxy:')) {
      const p = cfg.proxies.find((x) => 'proxy:' + x.id === cfg.mode);
      if (!p || !p.enabled) return { proxy: null, why: 'selected proxy disabled' };
      if (!containerOk(p)) return { proxy: null, why: 'other container' };
      return { proxy: p, why: 'all traffic' };
    }
    // patterns: first proxy (in list order) whose rules match, excludes win within a proxy
    for (const p of cfg.proxies) {
      if (!p.enabled || !containerOk(p)) continue;
      const pats = p.patterns.filter((x) => x.enabled && x.pattern.trim());
      const ex = pats.find((x) => !x.include && test(x, url, host));
      if (ex) continue;
      const inc = pats.find((x) => x.include && test(x, url, host));
      if (inc) return { proxy: p, why: `pattern “${inc.title || inc.pattern}”`, pattern: inc.id };
      const scope = ctx.scopes && ctx.scopes[p.id];
      if (p.useScope && scope && scope.length && inScope(scope, host)) return { proxy: p, why: 'Belchy scope' };
    }
    return { proxy: null, why: 'no pattern matched' };
  }

  function portOf(url) {
    try {
      const u = new URL(url);
      return Number(u.port) || (u.protocol === 'https:' || u.protocol === 'wss:' ? 443 : 80);
    } catch {
      return 0;
    }
  }

  /** Firefox proxy.ProxyInfo for a proxy entry. */
  function proxyInfo(p) {
    const port = Number(p.port);
    if (p.type === 'socks5' || p.type === 'socks4') {
      const i = { type: p.type === 'socks5' ? 'socks' : 'socks4', host: p.host, port, proxyDNS: !!p.proxyDNS };
      if (p.username) { i.username = p.username; i.password = p.password || ''; }
      return i;
    }
    const i = { type: p.type === 'https' ? 'https' : 'http', host: p.host, port };
    if (p.username) i.proxyAuthorizationHeader = 'Basic ' + btoa(unescape(encodeURIComponent(`${p.username}:${p.password || ''}`)));
    return i;
  }

  return { COLORS, PRESETS, uid, newProxy, newPattern, defaults, normalize, compile, validate, hostGlob, inScope, decide, proxyInfo, hostOf };
})();

if (typeof module !== 'undefined') module.exports = BP;
