// Settings cards for outbound connections: upstream proxy chaining (per-host HTTP / SOCKS5 /
// Direct rules, first enabled match wins) and Windows sign-in. Client certificates: certs.js.
import { h, toast } from './util.js';
import { iconEl } from './icons.js';
import { state, on } from './store.js';
import { saveSettings } from './actions.js';
import { invoke, listen } from './api.js';

const KINDS = [['http', 'HTTP proxy'], ['socks5', 'SOCKS5'], ['direct', 'Direct']];
const PRESETS = [
  ['Tor', { hosts: '', kind: 'socks5', proxy_host: '127.0.0.1', proxy_port: 9050 }, 'SOCKS5 to a local Tor (9050; Tor Browser uses 9150). DNS is resolved by Tor, so .onion works.'],
  ['Corporate proxy', { hosts: '', kind: 'http', proxy_host: 'proxy.corp.local', proxy_port: 8080 }, 'Every host through an HTTP proxy. Add a username/password if it asks (407), or tick Win for Windows sign-in.'],
  ['Direct exception', { hosts: '*.internal, localhost, 127.0.0.1', kind: 'direct', proxy_host: '', proxy_port: 0 }, 'Put above a catch-all rule to keep these hosts off the proxy.'],
];

const blankRule = () => ({ enabled: true, hosts: '', kind: 'http', proxy_host: '', proxy_port: 8080, username: '', password: '', windows_auth: false });

// ---------------------------------------------------------------------------- upstream proxies

export function upstreamCard() {
  const list = h('div', { class: 'up-list' });
  const testHost = h('input', { class: 'input mono', placeholder: 'example.com:443', value: 'example.com:443', spellcheck: 'false' });
  const testOut = h('div', { class: 'up-test-out' });
  let rules = (state.settings.upstream || []).map((r) => ({ ...r }));

  const save = async (msg) => {
    if (await saveSettings({ upstream: rules.map((r) => ({ ...r, proxy_port: parseInt(r.proxy_port, 10) || 0 })) })) {
      if (msg) toast(msg, 'ok', 1600);
    }
  };

  const render = () => {
    list.textContent = '';
    if (!rules.length) {
      list.append(h('div', { class: 'mac-empty' }, 'No rules: Belchy connects to every host directly.'));
      return;
    }
    list.append(h('div', { class: 'up-row up-head' }, h('span', {}), h('span', {}, 'Hosts'), h('span', {}, 'Route'), h('span', {}, 'Proxy host'), h('span', {}, 'Port'), h('span', {}, 'Username'), h('span', {}, 'Password'), h('span', { title: 'Windows sign-in (NTLM / Kerberos) for proxies that answer 407 with Negotiate / NTLM' }, 'Win'), h('span', {})));
    rules.forEach((r, i) => {
      const on_ = h('input', { type: 'checkbox', title: 'Enabled' });
      on_.checked = !!r.enabled;
      on_.addEventListener('change', () => { r.enabled = on_.checked; save(); });
      const inp = (key, attrs = {}) => {
        const el = h('input', { class: 'input mono sm', spellcheck: 'false', autocomplete: 'off', ...attrs });
        el.value = key === 'proxy_port' && !r[key] ? '' : r[key] ?? '';
        el.addEventListener('change', () => { r[key] = attrs.type === 'number' ? parseInt(el.value, 10) || 0 : el.value.trim(); save(); });
        return el;
      };
      const kind = h('select', { class: 'select sm' }, KINDS.map(([v, l]) => h('option', { value: v }, l)));
      kind.value = r.kind;
      kind.addEventListener('change', () => { r.kind = kind.value; save(); render(); });
      const direct = r.kind === 'direct';
      const win = h('input', { type: 'checkbox', title: 'Answer the proxy\'s 407 with Windows sign-in (NTLM / Kerberos): this Windows account, or DOMAIN\\user + password entered here', disabled: r.kind !== 'http' });
      win.checked = !!r.windows_auth;
      win.addEventListener('change', () => { r.windows_auth = win.checked; save(); });
      const move = (d) => { const j = i + d; if (j < 0 || j >= rules.length) return; [rules[i], rules[j]] = [rules[j], rules[i]]; save(); render(); };
      list.append(h('div', { class: 'up-row' + (r.enabled ? '' : ' off') },
        on_,
        inp('hosts', { placeholder: 'all hosts' , title: 'Comma-separated host patterns (scope syntax: *.corp.local, !public.corp.local). Empty = every host.' }),
        kind,
        inp('proxy_host', { placeholder: direct ? '—' : '127.0.0.1', disabled: direct }),
        inp('proxy_port', { type: 'number', min: '1', max: '65535', disabled: direct }),
        inp('username', { placeholder: 'optional', disabled: direct }),
        inp('password', { type: 'password', placeholder: 'optional', disabled: direct }),
        win,
        h('div', { class: 'up-acts' },
          h('button', { class: 'btn ghost sm icon', title: 'Move up (earlier rules win)', disabled: i === 0, onclick: () => move(-1) }, iconEl('up')),
          h('button', { class: 'btn ghost sm icon', title: 'Move down', disabled: i === rules.length - 1, onclick: () => move(1) }, iconEl('down')),
          h('button', { class: 'btn ghost sm', title: 'Open a tunnel through this rule to the test host', onclick: () => test(r) }, 'Test'),
          h('button', { class: 'btn ghost sm icon', title: 'Remove', onclick: () => { rules.splice(i, 1); save('Rule removed'); render(); } }, iconEl('x')))));
    });
  };

  const test = async (r) => {
    testOut.className = 'up-test-out';
    testOut.textContent = `Testing ${r.kind === 'direct' ? 'direct connection' : `${r.kind} ${r.proxy_host}:${r.proxy_port}`} → ${testHost.value.trim()}…`;
    try {
      const res = await invoke('upstream_test', { rule: { ...r, proxy_port: parseInt(r.proxy_port, 10) || 0 }, target: testHost.value });
      testOut.classList.add('ok');
      testOut.textContent = `✓ ${res.message} in ${res.ms} ms`;
    } catch (e) {
      testOut.classList.add('err');
      testOut.textContent = String(e);
    }
  };

  const add = (preset) => { rules.push({ ...blankRule(), ...preset }); save('Rule added'); render(); };
  on('settings', (s) => { if (JSON.stringify(s.upstream || []) !== JSON.stringify(rules)) { rules = (s.upstream || []).map((r) => ({ ...r })); render(); } });
  render();

  return h('div', { class: 'card up-card' },
    h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Upstream proxies'), h('div', { class: 'spacer' }),
      ...PRESETS.map(([label, preset, title]) => h('button', { class: 'btn ghost sm', title, onclick: () => add(preset) }, label)),
      h('button', { class: 'btn sm', onclick: () => add({}) }, iconEl('plus'), 'Add rule')),
    h('div', { class: 'card-body', style: { display: 'flex', flexDirection: 'column', gap: '10px' } },
      list,
      h('div', { class: 'up-test' }, h('span', { class: 'faint' }, 'Test host'), testHost, testOut),
      h('div', { class: 'mr-hint' },
        'Routes Belchy\'s outbound traffic (proxy, Repeater, Intruder, scans, the Assistant\'s AI provider) through another proxy. The first enabled matching rule wins. ',
        'HTTPS is tunnelled (CONNECT, or SOCKS5 with the proxy resolving DNS, so .onion works). Plain HTTP through an HTTP proxy is forwarded in absolute form. ',
        'Win: the proxy\'s Windows sign-in (NTLM / Kerberos) is answered with this Windows account, or DOMAIN\\user + password when filled in.')));
}

// ---------------------------------------------------------------------------- Windows authentication

const blankWin = () => ({ enabled: true, hosts: '', mode: 'current', domain: '', username: '', password: '', password_enc: '', scheme: 'auto' });

/** Kerberos / NTLM sign-in for intranet sites: Belchy answers the 401 itself (per connection),
 *  with this Windows account or the one entered here. */
export function winAuthCard() {
  const list = h('div', { class: 'up-list' });
  const testUrl = h('input', { class: 'input mono', placeholder: 'https://intranet.corp.local/', spellcheck: 'false' });
  const testOut = h('div', { class: 'up-test-out' });
  const notWin = state.platform && state.platform !== 'windows';
  let rules = (state.settings.windows_auth || []).map((r) => ({ ...r }));

  const save = async (msg) => {
    if (!(await saveSettings({ windows_auth: rules }))) return;
    // the backend seals typed passwords: take its copy so no plain password stays in the page
    try {
      const st = await invoke('get_state');
      state.settings.windows_auth = st.settings.windows_auth;
      rules = (st.settings.windows_auth || []).map((r) => ({ ...r }));
      render();
    } catch { /* */ }
    if (msg) toast(msg, 'ok', 1600);
  };

  const render = () => {
    list.textContent = '';
    if (!rules.length) {
      list.append(h('div', { class: 'mac-empty' }, 'No rules: a site asking for Windows sign-in (401 Negotiate / NTLM) is passed to the browser as it is.'));
      return;
    }
    list.append(h('div', { class: 'wa-row up-head' }, h('span', {}), h('span', {}, 'Hosts'), h('span', {}, 'Account'), h('span', {}, 'Domain'), h('span', {}, 'Username'), h('span', {}, 'Password'), h('span', {}, 'Scheme'), h('span', {})));
    rules.forEach((r, i) => {
      const on_ = h('input', { type: 'checkbox', title: 'Enabled' });
      on_.checked = !!r.enabled;
      on_.addEventListener('change', () => { r.enabled = on_.checked; save(); });
      const other = r.mode === 'credentials';
      const inp = (key, attrs = {}) => {
        const el = h('input', { class: 'input mono sm', spellcheck: 'false', autocomplete: 'off', ...attrs });
        el.value = r[key] ?? '';
        el.addEventListener('change', () => { r[key] = el.value.trim(); save(); });
        return el;
      };
      const mode = h('select', { class: 'select sm' }, h('option', { value: 'current' }, 'This Windows sign-in'), h('option', { value: 'credentials' }, 'Other account'));
      mode.value = other ? 'credentials' : 'current';
      mode.addEventListener('change', () => { r.mode = mode.value; save(); render(); });
      const scheme = h('select', { class: 'select sm', title: 'Auto: Kerberos when the site offers Negotiate (falls back to NTLM), else NTLM' },
        h('option', { value: 'auto' }, 'Auto'), h('option', { value: 'negotiate' }, 'Negotiate'), h('option', { value: 'ntlm' }, 'NTLM'));
      scheme.value = r.scheme || 'auto';
      scheme.addEventListener('change', () => { r.scheme = scheme.value; save(); });
      const pw = h('input', { class: 'input mono sm', type: 'password', autocomplete: 'new-password', disabled: !other, placeholder: other ? (r.password_enc ? '•••••• saved' : 'password') : '—', title: 'Stored encrypted with your Windows account (DPAPI)' });
      pw.addEventListener('change', () => { if (pw.value) { r.password = pw.value; save('Password saved (encrypted)'); } });
      const move = (d) => { const j = i + d; if (j < 0 || j >= rules.length) return; [rules[i], rules[j]] = [rules[j], rules[i]]; save(); render(); };
      list.append(h('div', { class: 'wa-row' + (r.enabled ? '' : ' off') },
        on_,
        inp('hosts', { placeholder: '*.corp.local, intranet', title: 'Comma-separated host patterns (scope syntax: *.corp.local, !public.corp.local)' }),
        mode,
        inp('domain', { placeholder: other ? 'CORP' : '—', disabled: !other }),
        inp('username', { placeholder: other ? 'user or CORP\\user' : '—', disabled: !other }),
        pw,
        scheme,
        h('div', { class: 'up-acts' },
          h('button', { class: 'btn ghost sm icon', title: 'Move up (earlier rules win)', disabled: i === 0, onclick: () => move(-1) }, iconEl('up')),
          h('button', { class: 'btn ghost sm icon', title: 'Move down', disabled: i === rules.length - 1, onclick: () => move(1) }, iconEl('down')),
          h('button', { class: 'btn ghost sm', title: 'Request the test URL without, then with Windows sign-in', onclick: () => test(r) }, 'Test'),
          h('button', { class: 'btn ghost sm icon', title: 'Remove', onclick: () => { rules.splice(i, 1); save('Rule removed'); render(); } }, iconEl('x')))));
    });
  };

  const test = async (r) => {
    testOut.className = 'up-test-out';
    const url = testUrl.value.trim();
    if (!url) { testOut.classList.add('err'); testOut.textContent = 'Enter a URL of the site to test with.'; return; }
    testOut.textContent = `Requesting ${url}…`;
    try {
      const x = await invoke('winauth_test', { rule: r, url });
      if (x.before !== 401 || !x.offered.length) {
        testOut.classList.add(x.before === 401 ? 'err' : 'ok');
        testOut.textContent = x.before === 401 ? `401 without Windows sign-in offered (the site wants another scheme)` : `${x.before} — this URL doesn't ask for sign-in`;
      } else if (x.after && x.after !== 401) {
        testOut.classList.add('ok');
        testOut.textContent = `✓ ${x.after} after signing in as ${x.account} (${x.package}; the site offered ${x.offered.join(', ')})`;
      } else {
        testOut.classList.add('err');
        testOut.textContent = `✗ ${x.error || `still 401 — the site refused ${x.account} (${x.package})`}`;
      }
    } catch (e) {
      testOut.classList.add('err');
      testOut.textContent = String(e);
    }
  };

  const add = () => { rules.push(blankWin()); save('Rule added'); render(); };
  on('settings', (s) => { if (JSON.stringify(s.windows_auth || []) !== JSON.stringify(rules)) { rules = (s.windows_auth || []).map((r) => ({ ...r })); render(); } });
  listen('winauth:error', (m) => toast(m, 'error', 6000));
  render();

  return h('div', { class: 'card up-card wa-card' },
    h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Windows authentication (Kerberos / NTLM)'), h('div', { class: 'spacer' }),
      h('button', { class: 'btn sm', onclick: add }, iconEl('plus'), 'Add rule')),
    h('div', { class: 'card-body', style: { display: 'flex', flexDirection: 'column', gap: '10px' } },
      notWin ? h('div', { class: 'mr-hint err' }, 'Windows sign-in needs Belchy running on Windows — on this system the rules are kept but not used.') : null,
      list,
      h('div', { class: 'up-test' }, h('span', { class: 'faint' }, 'Test URL'), testUrl, testOut),
      h('div', { class: 'mr-hint' },
        'For intranet sites (SharePoint, IIS, internal portals) that sign in with Windows. NTLM authenticates a connection, so the browser\'s own handshake breaks behind a proxy — ',
        'for hosts matching a rule, Belchy answers the 401 itself on a dedicated connection, with this Windows account (Kerberos when available) or the account entered here. ',
        'Hosts that asked once are signed in up front. Applies to the proxy, Repeater, Intruder and scans. Passwords are encrypted with your Windows account.')));
}

// ---------------------------------------------------------------------------- network (how hosts are reached)

const NET_DEFAULTS = { system_proxy: true, direct_fallback: true, adapter_dns: true, fallback_dns: '' };

/** System proxy settings (WPAD / PAC / manual / browser policy), DNS fallbacks, and a check that
 *  shows every step Belchy takes to reach a URL. */
export function networkCard() {
  let cfg = { ...NET_DEFAULTS, ...(state.settings.network || {}) };
  const save = async (patch, msg) => {
    cfg = { ...cfg, ...patch };
    if (await saveSettings({ network: cfg }) && msg) toast(msg, 'ok', 1600);
  };
  const check = (key, label, title) => {
    const cb = h('input', { type: 'checkbox' });
    cb.checked = !!cfg[key];
    cb.addEventListener('change', () => save({ [key]: cb.checked }));
    return h('label', { class: 'net-check', title }, cb, h('span', {}, label));
  };
  const extra = h('textarea', { class: 'textarea mono net-dns', spellcheck: 'false', placeholder: '10.10.0.53\nhttps://cloudflare-dns.com/dns-query' });
  extra.value = cfg.fallback_dns || '';
  extra.addEventListener('change', () => save({ fallback_dns: extra.value.trim() }, 'DNS servers saved'));
  const url = h('input', { class: 'input mono', placeholder: 'https://app.corp.local/', spellcheck: 'false' });
  const out = h('div', { class: 'net-out' });
  const run = async () => {
    const u = url.value.trim();
    if (!u) return;
    out.replaceChildren(h('div', { class: 'faint' }, `Checking ${u}… (automatic proxy detection can take a few seconds)`));
    let d;
    try { d = await invoke('net_diagnose', { url: u }); } catch (e) { out.replaceChildren(h('div', { class: 'sc-err' }, String(e))); return; }
    if (d.error) { out.replaceChildren(h('div', { class: 'sc-err' }, d.error)); return; }
    const row = (state, label, ...val) => h('div', { class: `net-row ${state}` }, h('span', { class: 'net-dot' }), h('span', { class: 'net-k' }, label), h('span', { class: 'net-v' }, ...val));
    const c = d.config;
    const cfgText = c.source === 'none' ? 'no proxy configured on this computer'
      : [c.source, c.auto_detect && 'automatic detection (WPAD)', c.pac_url && `PAC ${c.pac_url}`, c.proxy && `proxy ${c.proxy}`, c.bypass && `bypass ${c.bypass}`, c.mode === 'direct' && 'direct'].filter(Boolean).join(' · ');
    const sys = d.dns.system;
    const fb = d.dns.fallbacks || [];
    const anyFb = fb.find((x) => x.ok);
    out.replaceChildren(
      row('', 'Proxy settings', cfgText),
      d.rule ? row('info', 'Upstream rule', `${d.rule} — wins over the system settings`) : '',
      row('info', 'Route', h('b', {}, d.decision.hops.join(' → ')), h('span', { class: 'faint' }, `  ${d.decision.how}`)),
      d.override ? row('ok', 'Host override', d.override.join(', ')) : '',
      row(sys.ok ? 'ok' : 'bad', 'System DNS', sys.ok ? sys.ips.join(', ') : sys.error),
      ...fb.map((x) => row(x.ok ? 'ok' : 'warn', x.method, h('span', { class: 'mono' }, x.server), ' — ', x.ok ? x.ips.join(', ') : x.error)),
      !sys.ok && !fb.length ? row('warn', 'DNS fallbacks', cfg.adapter_dns ? `no adapter DNS servers found${(d.dns.adapter_servers || []).length ? '' : ''}` : 'off — tick “Ask every network adapter’s DNS server”, or add servers below') : '',
      row(d.connect.ok ? 'ok' : 'bad', 'Connection', d.connect.ok ? `${d.host}:${d.port} reached in ${d.connect.ms} ms` : d.connect.error),
      !d.connect.ok && !sys.ok && !anyFb && d.decision.hops.join() === 'DIRECT'
        ? row('warn', 'Next step', 'Neither a proxy nor DNS knows this name. If a browser on this computer opens it: check its proxy (edge://net-internals/#proxy) and DNS (edge://net-internals/#dns), then add an upstream rule, a DNS server above, or a host override (Settings › Invisible proxying › Host overrides: host=IP).')
        : '');
  };
  url.addEventListener('keydown', (e) => { if (e.key === 'Enter') run(); });
  on('settings', (s) => { const n = { ...NET_DEFAULTS, ...(s.network || {}) }; if (JSON.stringify(n) !== JSON.stringify(cfg)) { cfg = n; extra.value = cfg.fallback_dns || ''; } });

  return h('div', { class: 'card net-card' },
    h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Network'), h('div', { class: 'spacer' }),
      h('button', { class: 'btn ghost sm', title: 'Forget cached proxy decisions and DNS answers (after changing network)', onclick: async () => { await invoke('net_refresh'); toast('Network settings re-read', 'ok', 1500); } }, iconEl('refresh'), 'Refresh')),
    h('div', { class: 'card-body net-body' },
      h('div', { class: 'net-col' },
        check('system_proxy', 'Follow this computer’s proxy settings when no upstream rule matches', 'Like the browser: Edge / Chrome proxy policy, then Windows — automatic detection (WPAD), PAC script, or manual proxy with its bypass list (HTTPS_PROXY / NO_PROXY on Linux and macOS). A proxy that asks for Windows sign-in gets this account; a system proxy that is Belchy itself is skipped.'),
        check('direct_fallback', 'Go direct when every system proxy is unreachable', 'PAC scripts often end in “; DIRECT”. A proxy that answers and refuses is never bypassed.'),
        check('adapter_dns', 'When a name doesn’t resolve, ask every network adapter’s DNS server directly', 'Internal names known only to one network’s DNS (a wired corporate LAN while Wi-Fi or a VPN adapter answers first, or a cached failure). Short names get the adapters’ DNS suffixes.'),
        h('label', { class: 'net-field' }, h('span', {}, 'Extra DNS servers (asked last)'), extra),
        h('div', { class: 'mr-hint' }, 'IP addresses (port 53, or ip:port) or DNS-over-HTTPS URLs, one per line. These servers receive the names Belchy looks up.')),
      h('div', { class: 'net-col' },
        h('div', { class: 'net-test' }, h('span', { class: 'faint' }, 'Check a URL'), url, h('button', { class: 'btn sm', onclick: run }, 'Check')),
        out,
        h('div', { class: 'mr-hint' }, 'Shows the proxy settings in force, the route Belchy takes, every DNS server it asks, and a connection attempt — the same path the proxy, Repeater and the scanners use.'))));
}
