// Settings › Invisible proxy: listeners for clients that ignore proxy settings (thick clients,
// IoT, mobile SDKs), redirected to Belchy by a hosts entry, a NAT rule or Belchy's DNS responder.
import { h, toast, toggleSwitch, copyText } from './util.js';
import { iconEl, icon } from './icons.js';
import { state, on } from './store.js';
import { saveSettings } from './actions.js';
import { invoke } from './api.js';

const DEFAULTS = { enabled: false, listeners: [{ bind: '0.0.0.0:443', upstream_port: 443, fallback_host: '' }, { bind: '0.0.0.0:80', upstream_port: 80, fallback_host: '' }], dns_enabled: false, dns_bind: '0.0.0.0:53', dns_answer_ip: '', dns_hosts: '', upstream_dns: '1.1.1.1', overrides: [] };

export function invisibleCard() {
  let cfg = { ...DEFAULTS, ...(state.settings.invisible || {}) };
  let status = null;
  const body = h('div', { class: 'card-body iv-body' });
  const statusEl = h('span', { class: 'iv-head-status' });

  const save = async (patch, msg) => {
    cfg = { ...cfg, ...patch };
    cfg.listeners = cfg.listeners.map((l) => ({ bind: l.bind, upstream_port: parseInt(l.upstream_port, 10) || 0, fallback_host: l.fallback_host || '' }));
    if (await saveSettings({ invisible: cfg })) {
      if (msg) toast(msg, 'ok', 1600);
      setTimeout(refresh, 600);
    }
  };

  async function refresh() {
    try { status = await invoke('invisible_status'); } catch { status = null; }
    renderStatus();
    renderSeen();
  }

  function renderStatus() {
    statusEl.textContent = '';
    if (!cfg.enabled) { statusEl.append(h('span', { class: 'tag' }, 'Off')); return; }
    const ls = status?.listeners || [];
    const bad = ls.filter((l) => l.error);
    statusEl.append(h('span', { class: 'tag ' + (bad.length ? 'red' : 'green') }, bad.length ? `${bad.length} listener${bad.length === 1 ? '' : 's'} failed` : 'Listening'));
    listRows.forEach((row, i) => {
      const st = ls[i];
      const el = row.querySelector('.iv-lstate');
      if (!el) return;
      el.className = 'iv-lstate ' + (!st ? '' : st.error ? 'bad' : st.ok ? 'ok' : '');
      el.textContent = !st ? '' : st.error ? st.error : st.ok ? `listening · ${st.connections} connection${st.connections === 1 ? '' : 's'}` : 'starting…';
    });
    if (dnsState) {
      dnsState.className = 'iv-lstate ' + (!cfg.dns_enabled ? '' : status?.dns_error ? 'bad' : status?.dns_ok ? 'ok' : '');
      dnsState.textContent = !cfg.dns_enabled ? '' : status?.dns_error || (status?.dns_ok ? `answering with ${status.answer_ip}` : 'starting…');
    }
    if (ipHint) ipHint.textContent = status?.lan_ip ? `This machine: ${status.lan_ip}` : '';
  }

  // ---- listeners
  let listRows = [];
  let dnsState = null;
  let ipHint = null;
  const listEl = h('div', { class: 'iv-list' });
  function renderListeners() {
    listEl.textContent = '';
    listEl.append(h('div', { class: 'iv-row iv-rhead' }, h('span', {}, 'Listen on'), h('span', {}, 'Forward to port'), h('span', {}, 'Host when the client sends no SNI'), h('span', {}, 'State'), h('span', {})));
    listRows = cfg.listeners.map((l, i) => {
      const inp = (key, attrs = {}) => {
        const el = h('input', { class: 'input mono sm', spellcheck: 'false', autocomplete: 'off', ...attrs });
        el.value = l[key] ?? '';
        el.addEventListener('change', () => { cfg.listeners[i] = { ...l, [key]: attrs.type === 'number' ? parseInt(el.value, 10) || 0 : el.value.trim() }; save({ listeners: cfg.listeners }); });
        return el;
      };
      const del = h('button', { class: 'btn ghost sm icon', title: 'Remove', html: icon('x'), onclick: () => { cfg.listeners.splice(i, 1); save({ listeners: cfg.listeners }); renderListeners(); } });
      const row = h('div', { class: 'iv-row' }, inp('bind', { placeholder: '0.0.0.0:443' }), inp('upstream_port', { type: 'number', min: '1', max: '65535' }), inp('fallback_host', { placeholder: 'optional, e.g. api.device.vendor' }), h('span', { class: 'iv-lstate' }), del);
      listEl.append(row);
      return row;
    });
    listEl.append(h('div', { class: 'iv-add' }, h('button', { class: 'btn ghost sm', onclick: () => { cfg.listeners.push({ bind: '0.0.0.0:8443', upstream_port: 8443, fallback_host: '' }); save({ listeners: cfg.listeners }); renderListeners(); } }, iconEl('plus'), 'Listener')));
    renderStatus();
  }

  // ---- seen host names (DNS queries + invisible connections)
  const seenEl = h('div', { class: 'iv-seen' });
  function intercepting(name) {
    return (cfg.dns_hosts || '').split(/[\s,]+/).filter(Boolean).map((p) => p.toLowerCase()).includes(name);
  }
  function renderSeen() {
    seenEl.textContent = '';
    const seen = status?.seen || [];
    if (!seen.length) { seenEl.append(h('div', { class: 'faint iv-empty' }, 'Host names the devices look up (with the DNS responder on) and the hosts reached through the listeners appear here.')); return; }
    for (const s of seen.slice(0, 60)) {
      const isOn = intercepting(s.name);
      const b = h('button', { class: 'btn ghost sm', title: isOn ? 'Stop answering this name with Belchy' : 'Answer this name with Belchy (intercept it)' }, isOn ? 'Stop' : 'Intercept');
      b.addEventListener('click', () => {
        const list = (cfg.dns_hosts || '').split(/[\s,]+/).filter(Boolean);
        const next = isOn ? list.filter((x) => x.toLowerCase() !== s.name) : [...list, s.name];
        save({ dns_hosts: next.join(', ') });
        if (hostsTa) hostsTa.value = next.join(', ');
      });
      seenEl.append(h('div', { class: 'iv-seen-row' }, h('span', { class: 'mono iv-seen-name', title: s.name }, s.name), s.intercepted ? h('span', { class: 'tag green' }, 'intercepted') : h('span', { class: 'tag' }, 'passed through'), h('span', { class: 'faint' }, `${s.count}×`), b));
    }
  }

  // ---- DNS responder + resolution (inputs are rebuilt by render())
  const field = (label, el, hint) => h('label', { class: 'iv-field' }, h('span', { class: 'iv-flabel' }, label), el, hint ? h('span', { class: 'iv-hint' }, hint) : null);
  const textIn = (key, ph, cls = 'input mono sm') => {
    const el = h('input', { class: cls, spellcheck: 'false', autocomplete: 'off', placeholder: ph });
    el.value = cfg[key] || '';
    el.addEventListener('change', () => save({ [key]: el.value.trim() }));
    return el;
  };
  let hostsTa = null;

  // ---- how to send traffic here
  const recipe = (title, cmd, note) => h('div', { class: 'iv-recipe' },
    h('div', { class: 'iv-recipe-t' }, title),
    h('div', { class: 'iv-recipe-c' }, h('code', { class: 'mono' }, cmd), h('button', { class: 'btn ghost sm icon', title: 'Copy', html: icon('copy'), onclick: () => { copyText(cmd); toast('Copied', 'ok', 900); } })),
    note ? h('div', { class: 'iv-hint' }, note) : null);
  const recipes = () => {
    const ip = status?.lan_ip || '192.168.1.10';
    return h('div', { class: 'iv-recipes' },
      recipe('A desktop app on this machine — hosts file (as administrator)', 'Add-Content C:\\Windows\\System32\\drivers\\etc\\hosts "127.0.0.1 api.target.com"', 'Linux / macOS: echo "127.0.0.1 api.target.com" | sudo tee -a /etc/hosts. Belchy still reaches the real server: it resolves redirected names through the upstream DNS server below.'),
      recipe('A phone, IoT device or VM — DNS', `DNS server: ${ip}`, 'Turn on the DNS responder, set the device’s DNS (Wi-Fi settings / router DHCP) to this machine, then pick the names to intercept from the list. Install Belchy’s CA on the device for HTTPS.'),
      recipe('Linux machine / gateway — redirect a port with NAT', 'sudo iptables -t nat -A PREROUTING -p tcp --dport 443 -j REDIRECT --to-ports 443', 'Use OUTPUT instead of PREROUTING for apps on the same Linux machine (and exclude Belchy’s own traffic with -m owner ! --uid-owner).'),
      recipe('Another port on Windows — forward it to a listener', 'netsh interface portproxy add v4tov4 listenaddress=0.0.0.0 listenport=8443 connectaddress=127.0.0.1 connectport=443', 'Or simply add a listener on that port above.'));
  };
  const recipesBox = h('div', {});

  function render() {
    hostsTa = h('textarea', { class: 'textarea iv-ta', spellcheck: 'false', placeholder: 'api.device-vendor.com, *.telemetry.example' });
    hostsTa.value = cfg.dns_hosts || '';
    hostsTa.addEventListener('change', () => save({ dns_hosts: hostsTa.value.trim() }));
    const overridesTa = h('textarea', { class: 'textarea iv-ta', spellcheck: 'false', placeholder: 'api.target.com=203.0.113.10' });
    overridesTa.value = (cfg.overrides || []).join('\n');
    overridesTa.addEventListener('change', () => save({ overrides: overridesTa.value.split('\n').map((l) => l.trim()).filter(Boolean) }));
    const dnsSw = toggleSwitch('Answer DNS queries (point a phone / device’s DNS at this machine)', cfg.dns_enabled, (v) => save({ dns_enabled: v }));
    dnsState = h('span', { class: 'iv-lstate' });
    ipHint = h('span', { class: 'iv-hint' });
    body.textContent = '';
    body.append(
      h('div', { class: 'iv-top' },
        toggleSwitch('Enable invisible proxying', cfg.enabled, (v) => save({ enabled: v }, v ? 'Invisible listeners starting' : 'Invisible proxying off')),
        h('span', { class: 'iv-hint' }, 'For clients that ignore proxy settings. TLS traffic is intercepted by its SNI, plain HTTP by its Host header — then it goes through History, Intercept and the checks like any other request. Listeners on 0.0.0.0 accept connections from your network.')),
      h('div', { class: 'iv-sec' }, h('div', { class: 'iv-sec-h' }, 'Listeners'), listEl),
      h('div', { class: 'iv-grid' },
        h('div', { class: 'iv-sec' }, h('div', { class: 'iv-sec-h' }, 'DNS responder'), dnsSw,
          field('Listen on', textIn('dns_bind', '0.0.0.0:53'), null),
          field('Answer intercepted names with', textIn('dns_answer_ip', 'auto (this machine’s LAN address)'), ipHint),
          field('Names to intercept', hostsTa, 'Comma or newline separated, wildcards allowed. Everything else is forwarded to the upstream DNS server.'),
          h('div', {}, dnsState)),
        h('div', { class: 'iv-sec' }, h('div', { class: 'iv-sec-h' }, 'Reaching the real servers'),
          field('Upstream DNS server', textIn('upstream_dns', '1.1.1.1'), 'Used when a redirected name points back at this machine, and for forwarded DNS queries.'),
          field('Host overrides', overridesTa, 'host=ip, one per line: always connect to this address for that host (staging servers, internal IPs).'))),
      h('div', { class: 'iv-sec' }, h('div', { class: 'iv-sec-h' }, 'Host names seen', h('div', { class: 'spacer' }), h('button', { class: 'btn ghost sm', onclick: async () => { await invoke('invisible_clear_seen'); refresh(); } }, 'Clear'), h('button', { class: 'btn ghost sm', onclick: refresh }, iconEl('refresh'))), seenEl),
      h('details', { class: 'iv-sec iv-how' }, h('summary', { class: 'iv-sec-h' }, 'How to send a client’s traffic here'), recipesBox),
    );
    recipesBox.replaceChildren(recipes());
    renderListeners();
    renderSeen();
  }
  render();
  refresh();
  setInterval(() => { if (document.visibilityState === 'visible' && body.isConnected && body.offsetParent) refresh(); }, 5000);
  // fresh status as soon as the card comes into view (opening Settings, scrolling to it)
  new IntersectionObserver((entries) => { if (entries.some((e) => e.isIntersecting)) refresh(); }).observe(body);
  // changed elsewhere (another window, a test, a reset): show what is really configured
  on('settings', () => {
    const next = { ...DEFAULTS, ...(state.settings.invisible || {}) };
    if (JSON.stringify(next) !== JSON.stringify(cfg)) {
      cfg = next;
      render();
      refresh();
    }
  });
  return h('div', { class: 'card iv-card' }, h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Invisible proxy'), h('div', { class: 'spacer' }), statusEl), body);
}

