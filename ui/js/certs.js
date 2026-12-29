// Settings › Client certificates (mutual TLS): the list with the state of every certificate, the
// dialogs that add one (file, Windows store, smartcard / USB token), its details, and a test
// against a real address.
import { h, toast, modal, confirmDialog, copyText } from './util.js';
import { iconEl } from './icons.js';
import { state, on } from './store.js';
import { saveSettings } from './actions.js';
import { invoke, listen } from './api.js';
import * as es from './emptystate.js';
import { windowsSource, moduleSource, fileSource, withPin, errText, daysLeft, isWindows } from './certsource.js';

const rules = () => state.settings.client_certs || [];
const patch = (id, change) => saveSettings({ client_certs: rules().map((x) => (x.id === id ? { ...x, ...change } : x)) });
const hostsOf = (r) => (r.hosts || '').split(',').map((x) => x.trim()).filter(Boolean);
const lastAddress = new Map(); // certificate id → address tested last (this session only)

// ---------------------------------------------------------------------------- adding

function addDialog({ title, width, source, extra = [], build, onDone = () => {}, hosts: prefill = '', hint = '' }) {
  const hosts = h('input', { class: 'input mono', placeholder: 'secure.example.com, *.corp.example.com', spellcheck: 'false', value: prefill });
  const status = h('div', { class: 'cc-status err', hidden: true });
  const say = (t, bad = true) => { status.hidden = !t; status.classList.toggle('err', bad); status.textContent = t || ''; };
  let busy = false;
  const go = async (close) => {
    if (busy) return;
    if (!hosts.value.trim()) { say('Enter the hosts that ask for this certificate.'); hosts.focus(); return; }
    busy = true;
    say('Adding…', false);
    try {
      const rule = await build(hosts.value.trim());
      await saveSettings({ client_certs: [...rules(), rule] });
      close();
      onDone();
      toast(`“${rule.label}” added`, 'ok', 7000, { label: 'Test it', onClick: () => testDialog(rule) });
    } catch (e) {
      say(errText(e));
    } finally {
      busy = false;
    }
  };
  modal({
    title,
    width,
    body: h('div', { class: 'cc-dlg' },
      h('div', { class: 'field' }, h('label', {}, 'Hosts that ask for it'), hosts),
      ...source, ...extra, hint ? h('div', { class: 'mr-hint' }, hint) : null, status),
    actions: [{ label: 'Cancel', action: (c) => c() }, { label: 'Add', cls: 'primary', action: go }],
  });
  if (!prefill) setTimeout(() => hosts.focus(), 30);
}

/** The "Add client certificate" dialog (also used by the SOAP workbench). */
export function importClientCert(onDone = () => {}, hosts = '') {
  const src = fileSource();
  const label = h('input', { class: 'input', placeholder: 'the name in the certificate' });
  addDialog({
    title: 'Add a client certificate from a file',
    width: 580,
    hosts,
    onDone,
    source: [h('div', { class: 'field' }, h('label', {}, 'Certificate and private key'), src.el)],
    extra: [h('div', { class: 'field' }, h('label', {}, 'Name in the list (optional)'), label)],
    build: (hs) => src.rule(hs, { label: label.value.trim() }),
    hint: 'The certificate and its key are stored without a password in Belchy’s data folder (client-certs) until you remove them here.',
  });
}

/** A certificate on a smartcard / USB token, or in the Windows store. The key stays where it is;
 *  Belchy asks for a signature in every handshake. */
export function tokenDialog(onDone = () => {}, hosts = '', cas = []) {
  const opts = { cas: () => cas, height: '230px' };
  const win = windowsSource(opts);
  const mod = moduleSource({ ...opts, height: '170px' });
  let cur = isWindows ? win : mod;
  const slot = h('div', {}, cur.el);
  const tls12 = h('input', { type: 'checkbox' });
  const late = h('input', { type: 'checkbox' });
  const lateRow = h('label', { class: 'cc-check', hidden: !isWindows, title: 'IIS “require client certificate” on a folder, or Apache SSLVerifyClient in a <Location>: the server asks when a protected page is requested. Belchy finds this out by itself; tick it to skip that. Only for certificates of the Windows store.' }, late, h('span', {}, 'The site asks only on some pages'), h('span', { class: 'faint' }, '(found out by itself)'));
  const seg = h('div', { class: 'seg' }, [[win, 'Windows store'], [mod, 'Token module (PKCS#11)']].map(([src, name]) => h('button', {
    class: src === cur ? 'on' : '',
    onclick: (e) => {
      if (src === cur) return;
      cur = src;
      seg.querySelectorAll('button').forEach((b) => b.classList.toggle('on', b === e.currentTarget));
      slot.replaceChildren(cur.el);
      lateRow.hidden = cur !== win;
      cur.load();
    },
  }, name)));
  addDialog({
    title: 'Use a smartcard, USB token or Windows certificate',
    width: 640,
    hosts,
    onDone,
    source: [
      h('div', { class: 'cc-srcbar' }, isWindows ? seg : h('span', { class: 'label' }, 'Token'), h('div', { class: 'spacer' }),
        h('button', { class: 'btn ghost sm', title: 'After plugging in the token', onclick: () => cur.load() }, iconEl('refresh'), 'Refresh')),
      slot],
    extra: [
      h('label', { class: 'cc-check', title: 'Older RSA tokens can’t make the RSA-PSS signature TLS 1.3 needs. Belchy also falls back by itself when that happens.' }, tls12, h('span', {}, 'Always use TLS 1.2'), h('span', { class: 'faint' }, '(only for older RSA tokens)')),
      lateRow],
    async build(hs) {
      if (cur === mod) return mod.rule(hs, { tls12Only: tls12.checked });
      if (!win.list.picked) throw new Error('Choose a certificate.');
      return invoke('token_windows_rule', { hosts: hs, label: '', thumbprint: win.list.picked.id, tls12Only: tls12.checked, lateCert: late.checked });
    },
    hint: 'The private key never leaves the token. PINs are never saved: Windows certificates open the PIN window of their driver on first use, PKCS#11 tokens ask here again after a restart.',
  });
  cur.load();
}

// ---------------------------------------------------------------------------- PIN

function unlockDialog(rule, onDone) {
  const pin = h('input', { class: 'input', type: 'password', autocomplete: 'off', placeholder: 'of the token' });
  const note = h('div', { class: 'cc-status faint' }, 'Reading the token…');
  const say = (t, cls = '') => { note.className = `cc-status ${cls}`; note.textContent = t; };
  let slot = null;
  const read = async (keep) => {
    try {
      const slots = await invoke('token_slots', { module: rule.module });
      slot = slots.find((s) => !rule.token || s.serial === rule.token) || null;
      if (!slot) return say('The token isn’t plugged in.', 'err');
      pin.disabled = slot.keypad || slot.pin === 'locked';
      if (slot.keypad) pin.placeholder = 'typed on the reader';
      if (slot.pin === 'locked') say('The PIN is blocked. Unblock it with the software of the token (it needs the PUK).', 'err');
      else if (slot.pin === 'final') say(`${keep ? keep + '\n' : ''}Only one try is left before the token blocks itself.`, 'err');
      else if (!keep) say(slot.pin === 'low' ? 'A wrong PIN was entered before.' : slot.keypad ? 'The PIN is typed on the reader.' : '', slot.pin === 'low' ? 'warn' : 'faint');
    } catch (e) {
      say(errText(e), 'err');
    }
  };
  let busy = false;
  const go = async (close) => {
    if (busy) return;
    if (!pin.value && !(slot && slot.keypad)) { say('Enter the PIN.', 'err'); pin.focus(); return; }
    busy = true;
    say(slot && slot.keypad ? 'Type the PIN on the reader…' : 'Logging in…', 'faint');
    try {
      await withPin((lastTry) => invoke('token_pkcs11_unlock', { id: rule.id, pin: pin.value, lastTry }));
      toast('Token logged in', 'ok');
      close();
      onDone();
    } catch (e) {
      say(errText(e), 'err');
      await read(errText(e));
      pin.select();
    } finally {
      busy = false;
    }
  };
  let shut = () => {};
  pin.addEventListener('keydown', (e) => { if (e.key === 'Enter') go(shut); });
  shut = modal({
    title: 'Log in to the token',
    width: 440,
    body: h('div', { class: 'cc-dlg' },
      h('div', { class: 'cc-who' }, h('b', {}, rule.label), h('span', { class: 'faint mono', title: rule.module }, rule.module.split(/[\\/]/).pop())),
      h('div', { class: 'field' }, h('label', {}, 'PIN'), pin), note),
    actions: [{ label: 'Cancel', action: (c) => c() }, { label: 'Log in', cls: 'primary', action: go }],
  });
  setTimeout(() => pin.focus(), 30);
  read();
}

// ---------------------------------------------------------------------------- details

const left = (n) => (n < 0 ? 'expired' : n === 0 ? 'ends today' : n === 1 ? '1 day left' : n < 800 ? `${n} days left` : `${Math.floor(n / 365)} years left`);

function certFacts(d) {
  const row = (k, v, cls = '', copy = false) => (v && v.length ? [h('dt', {}, k), h('dd', { class: cls }, v, copy ? h('button', { class: 'btn ghost xs icon', title: 'Copy', onclick: () => { copyText(v); toast('Copied', 'ok', 1200); } }, iconEl('copy')) : null)] : []);
  return h('dl', { class: 'cc-dl' },
    row('Issued to', d.subject), row('Issued by', d.self_signed ? 'itself (self-signed)' : d.issuer),
    row('Valid', `${d.not_before} to ${d.not_after} (${left(d.days_left)})`, d.days_left < 0 ? 'cc-bad' : d.days_left <= 30 ? 'cc-warn' : ''),
    row('Names', d.names.join(', ')), row('Meant for', d.usages.join(', ')),
    row('Key', `${d.key}, signed with ${d.signature}`),
    row('Serial', d.serial, 'mono', true), row('SHA-1', d.sha1, 'mono', true), row('SHA-256', d.sha256, 'mono', true));
}

const chainView = (chain) => h('div', { class: 'cc-chain' }, chain.map((d, i) => h('details', { open: i === 0 }, h('summary', {}, h('b', {}, d.name || d.subject), h('span', { class: 'faint' }, i === 0 ? 'the certificate' : d.self_signed ? 'root CA' : 'issuer')), certFacts(d))));
const warnList = (w) => (w.length ? h('ul', { class: 'cc-warns' }, w.map((t) => h('li', {}, t))) : null);

function detailsDialog(r, st) {
  const label = h('input', { class: 'input', value: r.label, spellcheck: 'false' });
  const tls12 = h('input', { type: 'checkbox' });
  tls12.checked = !!r.tls12_only;
  const late = h('input', { type: 'checkbox' });
  late.checked = !!r.late_cert;
  modal({
    title: 'Client certificate',
    width: 700,
    body: h('div', { class: 'cc-dlg' },
      warnList(st ? st.warnings : []),
      st && st.chain.length ? chainView(st.chain) : es.note(es.idle(st ? st.text : 'Not loaded', r.source === 'pkcs11' ? 'Log in to the token to read the certificate.' : r.source === 'windows' ? 'Plug the token in to read the certificate.' : '', 'cert'), 'sm'),
      h('div', { class: 'cc-two' },
        h('div', { class: 'field' }, h('label', {}, 'Name in the list'), label),
        h('div', { class: 'field' }, h('label', {}, 'Where the key is'), h('div', { class: 'cc-where', title: r.module || r.file || r.thumbprint }, r.source === 'windows' ? 'Windows store or token' : r.source === 'pkcs11' ? `Token, through ${r.module.split(/[\\/]/).pop()}` : 'Belchy’s data folder (client-certs)'))),
      h('label', { class: 'cc-check' }, tls12, h('span', {}, 'Always use TLS 1.2'), h('span', { class: 'faint' }, '(only for older RSA tokens)')),
      r.source === 'windows' ? h('label', { class: 'cc-check' }, late, h('span', {}, 'The site asks only on some pages'), h('span', { class: 'faint' }, '(found out by itself)')) : null),
    actions: [{ label: 'Close', action: (c) => c() }, { label: 'Save', cls: 'primary', action: async (c) => {
      if (await patch(r.id, { label: label.value.trim() || r.subject || r.label, tls12_only: tls12.checked, late_cert: late.checked })) c();
    } }],
  });
}

// ---------------------------------------------------------------------------- test

// nothing answered at all: there is nothing to compare
const silent = (p) => !p || (!p.connected && !p.tls && !p.asked && !p.status && !/alert/i.test(p.error || ''));

const VERDICT_ICON = { good: 'check', bad: 'x', neutral: 'help' };

function probeCol(title, p) {
  const answer = p.error ? 'refused' : p.status ? `HTTP ${p.status}` : 'no answer';
  return h('div', { class: 'cc-probe' }, h('div', { class: 'cc-probe-t' }, title),
    h('dl', { class: 'cc-dl' },
      h('dt', {}, 'Answer'), h('dd', { class: p.error ? 'cc-bad' : '' }, answer, p.title ? h('span', { class: 'faint' }, ` ${p.title}`) : null),
      h('dt', {}, 'Asked for one'), h('dd', {}, p.asked ? 'yes' : 'no'),
      h('dt', {}, 'Connection'), h('dd', {}, [p.tls || 'none', p.cipher].filter(Boolean).join(', '), h('span', { class: 'faint' }, ` ${p.ms} ms`)),
      p.error ? [h('dt', {}, 'Message'), h('dd', { class: 'mono cc-msg' }, p.error)] : null));
}

function testResult(t) {
  const cas = t.without.cas.length ? t.without.cas : (t.with && t.with.cas) || [];
  return [
    h('div', { class: `cc-verdict ${t.verdict}` }, iconEl(VERDICT_ICON[t.verdict] || 'help'), h('div', {}, h('b', {}, t.text), warnList(t.hints))),
    silent(t.without) && silent(t.with) ? null : h('div', { class: 'cc-probes' }, probeCol('Without a certificate', t.without), t.with ? probeCol('With the certificate', t.with) : null),
    cas.length ? h('div', { class: 'cc-cas' }, h('span', { class: 'faint' }, 'Accepts certificates from'), cas.map((c) => h('span', { class: 'tag' }, c))) : t.without.asked || (t.with && t.with.asked) ? h('div', { class: 'faint cc-cas' }, 'The server doesn’t say which issuers it accepts.') : null,
    t.server ? h('div', { class: 'faint cc-cas' }, `Its own certificate: ${t.server.name}, issued by ${t.server.issuer_name}, ${left(t.server.days_left)}`) : null,
  ];
}

/** Connects without and with the certificate, and says what the server makes of it. */
export function testDialog(rule) {
  const first = hostsOf(rule).find((x) => !x.includes('*'));
  const addr = h('input', { class: 'input mono', spellcheck: 'false', placeholder: 'https://secure.example.com/login', value: lastAddress.get(rule.id) || first || '' });
  const out = h('div', { class: 'cc-testout' }, es.note(es.idle('Not tested yet', 'Belchy connects without the certificate, then with it, and compares the answers.', 'cert'), 'sm'));
  let turn = 0;
  const run = async () => {
    const address = addr.value.trim();
    if (!address) { addr.focus(); return; }
    lastAddress.set(rule.id, address);
    const me = ++turn;
    out.replaceChildren(es.note(es.busy(rule.source === 'windows' ? 'If the certificate is on a token, its PIN window may open.' : '', 'Connecting…'), 'sm'));
    try {
      const t = await invoke('client_cert_test', { id: rule.id, address });
      if (me === turn) out.replaceChildren(...testResult(t).filter(Boolean));
    } catch (e) {
      if (me === turn) out.replaceChildren(h('div', { class: 'cc-verdict bad' }, iconEl('x'), h('b', {}, errText(e))));
    }
  };
  addr.addEventListener('keydown', (e) => { if (e.key === 'Enter') run(); });
  modal({
    title: `Test “${rule.label}”`,
    width: 720,
    body: h('div', { class: 'cc-dlg' },
      h('div', { class: 'cc-testbar' }, addr, h('button', { class: 'btn sm primary', onclick: run }, 'Test')), out),
    actions: [{ label: 'Close', action: (c) => c() }],
  });
  if (addr.value) run();
  else setTimeout(() => addr.focus(), 30);
}

// ---------------------------------------------------------------------------- the card

const STATE = { ready: ['green', 'Ready'], pin: ['yellow', 'Needs PIN'], missing: ['yellow', 'Not found'], error: ['red', 'Can’t be read'], off: ['', 'Off'] };

export function clientCertCard() {
  const list = h('div', { class: 'cc-list' });
  let stats = new Map();
  let turn = 0;

  const refresh = async () => {
    if (!rules().length) { stats = new Map(); return; }
    const me = ++turn;
    const got = await invoke('client_cert_status').catch(() => null);
    if (!got || me !== turn) return;
    stats = new Map(got.map((s) => [s.id, s]));
    paint();
  };

  // hosts an earlier certificate already takes: the first match is the one that is sent
  const shadowedBy = (r, i) => {
    const mine = hostsOf(r);
    return mine.length ? rules().slice(0, i).find((x) => x.enabled && mine.every((m) => hostsOf(x).includes(m))) : null;
  };

  const logout = async (r) => {
    try { await invoke('token_logout', { id: r.id }); toast('Logged out. The PIN is asked again on the next use.', 'ok'); } catch (e) { toast(errText(e), 'error', 8000); }
    refresh();
  };
  const login = async (r) => {
    if (r.source === 'pkcs11') return unlockDialog(r, refresh);
    try { await invoke('client_cert_unlock', { id: r.id }); toast('Token logged in', 'ok'); } catch (e) { toast(errText(e), 'error', 8000); }
    refresh();
  };
  const remove = async (r) => {
    if (!(await confirmDialog('Remove client certificate?', `“${r.label}”${r.file ? ' and its stored key file are' : ' is'} removed from Belchy.${r.source ? ' The token or the Windows store is not changed.' : ''}`, { ok: 'Remove', danger: true }))) return;
    if (await saveSettings({ client_certs: rules().filter((x) => x.id !== r.id) }) && r.file) await invoke('client_cert_delete', { file: r.file }).catch(() => {});
  };

  const fillRow = (row, r, i) => {
    const s = stats.get(r.id);
    const days = s && s.days_left != null ? s.days_left : daysLeft(r.not_after);
    let [color, text] = s ? STATE[s.state] || ['', s.state] : r.enabled ? ['', '…'] : STATE.off;
    if (s && s.state === 'ready' && s.logged_in) text = 'Logged in';
    if (s && s.state === 'ready' && days < 0) [color, text] = ['red', 'Expired'];
    const by = r.enabled && shadowedBy(r, i);
    const warns = [...(s ? s.warnings : []), ...(by ? [`Not used: “${by.label}” is above it and has the same hosts.`] : [])];
    row.classList.toggle('off', !r.enabled);
    row.querySelector('.cc-state').replaceChildren(h('span', { class: `cc-dot ${color}` }), h('span', {}, text),
      ...(warns.length ? [h('span', { class: 'cc-warnic', title: warns.join('\n') }, iconEl('alert'))] : []));
    row.querySelector('.cc-state').title = s ? s.text : '';
    row.querySelector('.cc-exp').replaceChildren(r.not_after || '—', ...(days != null && days <= 60 ? [h('span', { class: days < 0 ? 'cc-bad' : 'cc-warn' }, ` ${left(days)}`)] : []));
    const key = row.querySelector('.cc-key');
    const logged = s && s.logged_in;
    key.hidden = !r.enabled || !(s && s.token);
    key.replaceChildren(iconEl(logged ? 'lock' : 'key'), logged ? 'Log out' : 'Log in');
    key.title = logged ? 'Forget the PIN: it is asked again on the next use' : r.source === 'pkcs11' ? 'Enter the PIN (needed after every start)' : 'Open the token’s PIN window now. Otherwise this happens on the first request.';
    key.onclick = () => (logged ? logout(r) : login(r));
  };
  const paint = () => rules().forEach((r, i) => { const row = list.querySelector(`[data-id="${CSS.escape(r.id)}"]`); if (row) fillRow(row, r, i); });

  const render = () => {
    const certs = rules();
    if (!certs.length) {
      list.replaceChildren(es.note(es.idle('No client certificates', 'Add one for sites that ask for a certificate or a token. You can also just open the site: Belchy then asks which one to use.', 'cert'), 'sm'));
      return;
    }
    list.replaceChildren(
      h('div', { class: 'cc-row cc-head' }, h('span'), h('span', {}, 'Hosts'), h('span', {}, 'Certificate'), h('span', { class: 'cc-iss' }, 'Issuer'), h('span', {}, 'Expires'), h('span', {}, 'State'), h('span')),
      ...certs.map((c, i) => {
        const box = h('input', { type: 'checkbox', title: 'Use this certificate' });
        box.checked = !!c.enabled;
        box.addEventListener('change', () => patch(c.id, { enabled: box.checked }));
        const hosts = h('input', { class: 'input mono sm', spellcheck: 'false', value: c.hosts, 'aria-label': 'Hosts' });
        hosts.addEventListener('change', () => patch(c.id, { hosts: hosts.value.trim() }));
        const row = h('div', { class: 'cc-row', 'data-id': c.id },
          box, hosts,
          h('span', { class: 'cc-subj', title: [c.label, c.subject !== c.label && c.subject, c.fingerprint && `SHA-256 ${c.fingerprint}`].filter(Boolean).join('\n') },
            h('b', {}, c.label), c.label !== c.subject && c.subject ? h('span', { class: 'faint' }, ` ${c.subject}`) : null,
            c.late_cert ? h('span', { class: 'cc-tag', title: 'The site asks for the certificate on some pages only (served by Windows SChannel)' }, 'per page') : null),
          h('span', { class: 'faint cc-ellip cc-iss', title: c.issuer }, c.issuer || '—'),
          h('span', { class: 'cc-exp' }),
          h('span', { class: 'cc-state' }),
          h('span', { class: 'cc-acts' },
            h('button', { class: 'btn ghost sm cc-key', hidden: true }),
            h('button', { class: 'btn ghost sm', title: 'Connect without and with it, and compare', onclick: () => testDialog(rules().find((x) => x.id === c.id) || c) }, iconEl('play'), 'Test'),
            h('button', { class: 'btn ghost sm', title: 'What is in the certificate, its name and options', onclick: () => detailsDialog(rules().find((x) => x.id === c.id) || c, stats.get(c.id)) }, 'Details'),
            h('button', { class: 'btn ghost sm icon', title: 'Remove', onclick: () => remove(c) }, iconEl('x'))));
        fillRow(row, c, i);
        return row;
      }));
  };

  // certificates chosen in the prompt for this session, and sites that got none
  const session = h('div', { class: 'cc-session' });
  const renderSession = async () => {
    const s = await invoke('client_cert_sessions').catch(() => null);
    if (!s) return;
    session.replaceChildren();
    if (!s.rules.length && !s.declined.length && !s.late.length) return;
    session.append(h('div', { class: 'cc-sess-title' }, 'This session only (chosen in the certificate prompt)'));
    for (const r of s.rules) {
      session.append(h('div', { class: 'cc-sess-row' },
        h('span', { class: 'mono' }, r.hosts), h('b', {}, r.label), h('span', { class: 'faint cc-ellip' }, r.issuer ? `issued by ${r.issuer}` : ''),
        h('div', { class: 'spacer' }),
        h('button', { class: 'btn ghost sm', title: 'Keep using it after a restart', onclick: async () => {
          try {
            const keep = await invoke('client_cert_keep_session', { id: r.id });
            await saveSettings({ client_certs: [...rules().filter((x) => x.hosts.trim() !== r.hosts), keep] });
          } catch (e) { toast(errText(e), 'error', 8000); }
          renderSession();
        } }, 'Save'),
        h('button', { class: 'btn ghost sm', title: 'Stop sending it (the site asks again)', onclick: async () => { await invoke('client_cert_forget_session', { id: r.id }); renderSession(); } }, 'Forget')));
    }
    if (s.late.length) {
      session.append(h('div', { class: 'cc-sess-row', title: 'These sites ask for the certificate on some pages only (TLS renegotiation). Belchy talks to them through Windows SChannel.' },
        h('span', { class: 'faint' }, 'Asks on some pages only:'), h('span', { class: 'mono cc-ellip' }, s.late.join(', '))));
    }
    if (s.declined.length) {
      session.append(h('div', { class: 'cc-sess-row' },
        h('span', { class: 'faint' }, 'No certificate sent to:'), h('span', { class: 'mono cc-ellip' }, s.declined.join(', ')),
        h('div', { class: 'spacer' }),
        h('button', { class: 'btn ghost sm', onclick: async () => { await invoke('clientcert_reset_declined'); renderSession(); } }, 'Ask again')));
    }
  };

  // does a site ask for a certificate, and which one?
  const addr = h('input', { class: 'input mono', spellcheck: 'false', placeholder: 'https://secure.example.com/login', 'aria-label': 'Address to check' });
  const found = h('div', { class: 'cc-found' });
  let asking = 0;
  const check = async () => {
    const address = addr.value.trim();
    if (!address) { addr.focus(); return; }
    const me = ++asking;
    found.replaceChildren(h('span', { class: 'faint' }, 'Connecting…'));
    try {
      const t = await invoke('client_cert_test', { id: null, address });
      if (me !== asking) return;
      const host = t.address.replace(/^https?:\/\//, '').split(/[:/]/)[0];
      const add = !t.without.asked ? null : h('div', { class: 'cc-foundacts' },
        h('button', { class: 'btn sm primary', onclick: () => tokenDialog(refresh, host, t.without.cas) }, iconEl('key'), 'Choose a certificate for it'),
        h('button', { class: 'btn sm', onclick: () => importClientCert(refresh, host) }, 'From a file'));
      found.replaceChildren(...testResult(t).filter(Boolean), ...(add ? [add] : []));
    } catch (e) {
      if (me === asking) found.replaceChildren(h('div', { class: 'cc-verdict bad' }, iconEl('x'), h('b', {}, errText(e))));
    }
  };
  addr.addEventListener('keydown', (e) => { if (e.key === 'Enter') check(); });

  on('settings', () => { render(); refresh(); renderSession(); });
  listen('clientcert:session', renderSession);
  listen('upstream:problems', (p) => { toast(`Client certificate problem:\n${p.join('\n')}`, 'error', 9000); refresh(); });
  const el = h('div', { class: 'card cc-card' },
    h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Client certificates (mutual TLS)'), h('div', { class: 'spacer' }),
      h('button', { class: 'btn ghost sm icon', title: 'Read the state again (after plugging in a token)', onclick: refresh }, iconEl('refresh')),
      h('button', { class: 'btn sm', title: 'SafeNet / Thales, YubiKey, PIV, eID, or any certificate of the Windows store. The key stays on the device.', onclick: () => tokenDialog(refresh) }, iconEl('key'), 'Smartcard / token'),
      h('button', { class: 'btn sm', onclick: () => importClientCert(refresh) }, iconEl('plus'), 'From a file')),
    h('div', { class: 'card-body cc-body' },
      list, session,
      h('div', { class: 'cc-testbar' }, h('span', { class: 'faint' }, 'Does a site ask for one?'), addr, h('button', { class: 'btn sm', onclick: check }, 'Check')),
      found,
      h('div', { class: 'mr-hint' }, 'Sent in the TLS handshake to the hosts of the first matching line, from the proxy, Repeater and every tool. When a site asks and nothing matches, a prompt lets you choose one.')));
  // a token may have been plugged in or pulled out meanwhile
  addEventListener('focus', () => { if (el.offsetParent && rules().some((r) => r.source)) refresh(); });
  render();
  refresh();
  renderSession();
  return el;
}
