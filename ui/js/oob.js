// Settings → Out-of-band: configure the self-hosted OOB listener and watch interactions arrive.
// {{oob}} in a Repeater request, a Fuzzer payload or a YAML check becomes a unique callback URL;
// when the target reaches it, the hit shows here and is raised as an issue.
import { h, toast, debounce, toggleSwitch, copyText } from './util.js';
import { iconEl, icon } from './icons.js';
import { invoke, listen } from './api.js';

let cfg = { enabled: false, listen_host: '0.0.0.0', listen_port: 8899, callback_host: '' };
let hostIn, portIn, cbIn, statusEl, listEl, enableWrap, copyBtn;
let interactions = [];

const save = debounce(async () => {
  cfg.listen_host = hostIn.value.trim() || '0.0.0.0';
  cfg.listen_port = Math.max(1, Math.min(65535, parseInt(portIn.value, 10) || 8899));
  cfg.callback_host = cbIn.value.trim();
  try {
    renderStatus(await invoke('oob_set', { config: cfg }));
  } catch (e) {
    toast(String(e), 'error');
  }
}, 400);

function renderStatus(st) {
  if (!st) return;
  statusEl.textContent = '';
  if (!st.enabled) statusEl.append(h('span', { class: 'tag' }, 'Off'));
  else if (st.error) statusEl.append(h('span', { class: 'tag red' }, 'Error'), h('span', { class: 'av-warn', style: { marginLeft: '8px' } }, st.error));
  else if (st.listening) statusEl.append(h('span', { class: 'tag green' }, 'Listening'));
  else statusEl.append(h('span', { class: 'tag' }, 'Starting…'));
  if (st.enabled && st.listening && st.callback_host) {
    const loopback = /^127\.|^localhost$/.test(st.callback_host);
    statusEl.append(h('span', { class: 'oob-cb', title: 'The address targets call back to — put this in {{oob}} URLs' },
      ' · targets reach ', h('b', { class: 'mono' }, st.callback_host),
      st.auto_lan ? h('span', { class: 'faint' }, ' (auto LAN IP)') : null,
      loopback && !cfg.callback_host ? h('span', { class: 'av-warn', title: 'Only this machine can reach 127.0.0.1 — on an engagement set a callback host targets can route to' }, ' ⚠ local only') : null));
  }
  if (cbIn && !cbIn.value && st.lan_ip) cbIn.placeholder = `${st.lan_ip} (detected) — or a domain the target can reach`;
  copyBtn.disabled = !st.enabled || !!st.error || !st.listening;
  copyBtn.title = `Copies ${st.example.replace('<token>', '…')}`;
}

function renderList() {
  listEl.textContent = '';
  if (!interactions.length) {
    listEl.append(h('div', { class: 'oob-empty' }, 'No interactions yet. Put ', h('code', {}, '{{oob}}'), ' in a request (Repeater, Fuzzer or a check); a callback from the target appears here.'));
    return;
  }
  for (const i of [...interactions].reverse().slice(0, 60)) {
    listEl.append(h('div', { class: 'oob-hit' },
      h('span', { class: `oob-proto oob-${i.protocol}` }, i.protocol.toUpperCase()),
      h('div', { class: 'oob-hit-text' },
        h('div', { class: 'oob-hit-top' }, h('b', {}, i.remote), ' → ', h('span', { class: 'mono' }, `${i.method} ${i.path}`)),
        h('div', { class: 'oob-hit-sub' }, i.source_url ? `planted by ${i.tool} · ${i.source_url}` : `unmatched token (${i.token})`)),
      h('span', { class: 'oob-time' }, new Date(i.time).toLocaleTimeString())));
  }
}

export function oobCard() {
  hostIn = h('input', { class: 'input', spellcheck: 'false', placeholder: '0.0.0.0' });
  portIn = h('input', { class: 'input', type: 'number', min: '1', max: '65535' });
  cbIn = h('input', { class: 'input', spellcheck: 'false', placeholder: 'your IP or a domain the target can reach (e.g. 10.0.0.5)' });
  [hostIn, portIn, cbIn].forEach((el) => el.addEventListener('input', save));
  statusEl = h('span', { class: 'oob-status' });
  listEl = h('div', { class: 'oob-list' });
  enableWrap = toggleSwitch('Run the out-of-band listener', cfg.enabled, (v) => { cfg.enabled = v; save(); });
  copyBtn = h('button', { class: 'btn sm', disabled: true, onclick: async () => { try { await copyText(await invoke('oob_payload')); toast('OOB payload copied', 'ok', 1600); } catch (e) { toast(String(e), 'error'); } } }, iconEl('copy'), 'Copy a payload');
  const testBtn = h('button', { class: 'btn ghost sm', title: 'Confirm a target on the network can reach this listener', onclick: async () => {
    testBtn.disabled = true;
    try { const r = await invoke('oob_selftest'); toast(r.detail, r.ok ? 'ok' : 'warn', r.ok ? 5000 : 8000); }
    catch (e) { toast(String(e), 'error'); }
    testBtn.disabled = false;
  } }, iconEl('crosshair'), 'Test reachability');
  const clearBtn = h('button', { class: 'btn ghost sm', onclick: async () => { await invoke('oob_clear'); interactions = []; renderList(); } }, 'Clear');

  invoke('oob_config').then((c) => { cfg = { ...cfg, ...c }; hostIn.value = cfg.listen_host; portIn.value = cfg.listen_port; cbIn.value = cfg.callback_host; enableWrap.set(cfg.enabled); }).catch(() => {});
  invoke('oob_status').then(renderStatus).catch(() => {});
  invoke('oob_interactions').then((l) => { interactions = l; renderList(); }).catch(() => {});
  listen('oob:status', renderStatus);
  listen('oob:hit', (i) => { interactions.push(i); renderList(); });

  return h('div', { class: 'card', id: 'oob', 'data-anchor': 'oob' },
    h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Out-of-band (OOB)'), h('div', { class: 'spacer' }), statusEl),
    h('div', { class: 'card-body oob-body' },
      h('div', { class: 'mr-hint' },
        'Belchy hosts its own listener. ', h('code', {}, '{{oob}}'), ' in a Repeater request, Fuzzer payload or YAML check becomes a unique callback URL; a hit from the target proves a blind bug (SSRF, blind command injection, XXE, log4j). ',
        'Catches HTTP(S) callbacks — set the callback host to an address the target can reach.'),
      enableWrap,
      h('div', { class: 'form-grid' },
        h('div', { class: 'field' }, h('label', {}, 'Bind address'), hostIn),
        h('div', { class: 'field' }, h('label', {}, 'Port'), portIn),
        h('div', { class: 'field' }, h('label', {}, 'Callback host'), cbIn)),
      h('div', { class: 'row' }, copyBtn, testBtn, h('div', { class: 'spacer' }), clearBtn),
      h('div', { class: 'oob-list-head' }, 'Interactions'),
      listEl));
}
