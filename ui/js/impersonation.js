// Settings ▸ Browser impersonation: Chrome TLS (JA3 / JA4) + HTTP/2 fingerprint, and the
// human-in-the-loop CAPTCHA switch for macros.
import { h, toast, toggleSwitch, copyText } from './util.js';
import { invoke } from './api.js';
import { state, on } from './store.js';
import { saveSettings } from './actions.js';

const DEF = { enabled: false, http2: true, user_agent: true };

export function impersonationCard() {
  const cur = () => ({ ...DEF, ...(state.settings.impersonate || {}) });
  const facts = h('div', { class: 'imp-facts' });
  const statusEl = h('span', { class: 'faint', style: { fontSize: '11.5px' } });

  const refresh = async () => {
    let s;
    try {
      s = await invoke('impersonate_status');
    } catch {
      return;
    }
    const row = (k, v, { copy = false, title = '' } = {}) => [
      h('span', { class: 'imp-k' }, k),
      h('span', { class: 'imp-v mono', title: title || v }, v,
        ...(copy ? [h('button', { class: 'btn ghost sm imp-copy', onclick: () => copyText(v).then(() => toast('Copied', 'ok', 1200)) }, 'copy')] : [])),
    ];
    facts.replaceChildren(
      ...row('Profile', s.profile),
      ...row('JA4', s.ja4, { copy: true }),
      ...row('JA3', `${s.ja3} · random per connection, like Chrome`, { title: `${s.ja3_string}\n\nChrome permutes its TLS extensions on every connection, so JA3 differs each time; JA4 sorts them and stays fixed.` }),
      ...row('HTTP/2', s.akamai_h2, { copy: true }),
      ...row('User-Agent', s.user_agent),
    );
    const parts = [];
    if (s.enabled) {
      parts.push(`${s.handshakes} Chrome handshake${s.handshakes === 1 ? '' : 's'}`);
      if (s.negotiated) parts.push(`last: ${s.negotiated}`);
      if (s.fallbacks) parts.push(`${s.fallbacks} via rustls`);
    }
    statusEl.textContent = parts.join(' · ');
    notes.replaceChildren(
      ...(s.tls12_hosts.length ? [h('div', { class: 'mr-hint' }, 'TLS 1.2-only servers (reached without the Chrome hello): ', h('span', { class: 'mono' }, s.tls12_hosts.join(', ')))] : []),
      ...(s.last_error ? [h('div', { class: 'mr-hint' }, 'Last fallback: ', h('span', { class: 'mono' }, s.last_error))] : []),
    );
  };
  const notes = h('div', {});

  const save = async (patch, msg) => {
    if (await saveSettings({ impersonate: { ...cur(), ...patch } })) {
      toast(msg, 'ok', 1800);
      refresh();
    }
  };
  const c = cur();
  const swOn = toggleSwitch('Look like Chrome on the wire: TLS ClientHello (JA3 / JA4) and HTTP/2 fingerprint', c.enabled, (v) => save({ enabled: v }, v ? 'Chrome impersonation on' : 'Chrome impersonation off'));
  const swH2 = toggleSwitch('Offer HTTP/2 like Chrome and reuse connections (off: HTTP/1.1 only, so JA4 reads h1)', c.http2, (v) => save({ http2: v }, v ? 'HTTP/2 on' : 'HTTP/1.1 only'));
  const swUa = toggleSwitch('Replace non-browser User-Agents (missing, curl, python-requests, scanners) with Chrome’s', c.user_agent, (v) => save({ user_agent: v }, v ? 'User-Agent matching on' : 'User-Agent left as written'));
  const swCap = toggleSwitch('Pause macros and session handling when a CAPTCHA or bot challenge appears', state.settings.captcha_pause !== false, async (v) => {
    if (await saveSettings({ captcha_pause: v })) toast(v ? 'Macros pause on CAPTCHAs' : 'Macros ignore CAPTCHAs', 'ok', 1800);
  });

  // probe: one GET the way Intruder sends it
  const urlIn = h('input', { class: 'input mono', spellcheck: 'false', placeholder: 'https://target.example/' });
  const out = h('div', { class: 'imp-probe-out' });
  const probe = async () => {
    const url = urlIn.value.trim();
    if (!url) return urlIn.focus();
    out.replaceChildren(h('span', { class: 'faint' }, 'Sending…'));
    try {
      const r = await invoke('impersonate_probe', { url });
      const verdict = r.challenge
        ? h('span', { class: 'tag red' }, `${r.challenge.provider}: ${r.challenge.marker}`)
        : h('span', { class: 'tag green' }, 'no challenge');
      out.replaceChildren(
        h('div', { class: 'row', style: { gap: '8px' } },
          h('span', { class: 'mono' }, `HTTP ${r.status}`),
          h('span', { class: 'faint' }, `${r.http2 ? 'HTTP/2' : 'HTTP/1.1'} · ${r.ms} ms`),
          verdict),
        h('pre', { class: 'imp-body' }, r.body.slice(0, 6000) || '(empty body)'),
      );
      refresh();
    } catch (e) {
      out.replaceChildren(h('span', { class: 'tag red' }, String(e)));
      refresh();
    }
  };
  urlIn.addEventListener('keydown', (e) => e.key === 'Enter' && probe());

  // settings can change elsewhere (project switch, another window): keep the switches in sync
  on('settings', () => {
    const n = cur();
    swOn.set(n.enabled);
    swH2.set(n.http2);
    swUa.set(n.user_agent);
    swCap.set(state.settings.captcha_pause !== false);
    refresh();
  });
  refresh();
  return h('div', { class: 'card' },
    h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Browser impersonation'), h('div', { class: 'spacer' }), statusEl),
    h('div', { class: 'card-body', style: { display: 'flex', flexDirection: 'column', gap: '10px' } },
      swOn, swH2, swUa,
      facts,
      notes,
      h('div', { class: 'mr-hint' },
        'Applies to every upstream connection: proxy, Repeater, Intruder, scans, macros. Bot defences (Cloudflare, Akamai, DataDome) then see the same TLS and HTTP/2 fingerprint as Chrome, and a clearance cookie you earn in the browser keeps working for Intruder. ',
        'Hosts with a client certificate, and TLS 1.2-only servers, still use the standard stack.'),
      h('div', { class: 'row', style: { gap: '6px' } },
        urlIn,
        h('button', { class: 'btn', onclick: probe }, 'Test'),
        h('button', { class: 'btn ghost sm', title: 'A public service that echoes the fingerprint it sees', onclick: () => { urlIn.value = 'https://tls.peet.ws/api/all'; probe(); } }, 'Echo fingerprint')),
      out,
      h('div', { class: 'card-sep' }),
      swCap,
      h('div', { class: 'mr-hint' },
        'Intruder has its own switch (Intruder ▸ Configure ▸ CAPTCHA). When a run pauses, a prompt shows the CAPTCHA: pass a challenge in the Belchy browser and continue with its cookies, type an image CAPTCHA, or solve a reCAPTCHA / hCaptcha / Turnstile on a page served on the target’s origin. Put ',
        h('code', {}, '{{captcha}}'), ' in a request to ask for a fresh answer before every send.')));
}
