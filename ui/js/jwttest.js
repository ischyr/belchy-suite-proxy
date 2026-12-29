// JWT page, Test tab: sends the request that carried a token again with changed tokens and shows
// which ones the server accepts.
import { h, toast, store, save, parseUrlTarget, originOf } from './util.js';
import { iconEl } from './icons.js';
import { invoke } from './api.js';
import { on } from './store.js';
import { createEditor } from './editor.js';
import { analyseJwt, decodeJwt } from './tokens.js';
import { keyFacts, fetchServerKeys, describe } from './jwtkeys.js';
import { GROUPS, buildVariants, conclusions, findJwts, placeToken, withoutToken } from './jwtattack.js';
import { createVariantRun } from './variantrun.js';

const CFG = 'belchy.jwt.test';

/** oldTokens(host, token) → expired JWTs of the same kind seen in the project. */
export function createTestView({ oldTokens }) {
  const cfg = { groups: GROUPS.map(([k]) => k), marker: '', delay: 0, ...store(CFG, {}) };
  const persist = () => save(CFG, cfg);
  let serverKeys = [];
  let signKey = null;
  let secret = null;
  let looked = '';

  const hostIn = h('input', { class: 'input sm jt-host', placeholder: 'https://host', spellcheck: 'false' });
  let timer = 0;
  const ed = createEditor({ mode: 'http', onInput: () => { clearTimeout(timer); timer = setTimeout(() => refreshTokens(), 200); }, placeholder: 'A request that only works when you are logged in, with its token.\n\nPick a token on the Token tab and press “Test on the server”, or right-click a request anywhere › Test its JWT.' });
  const tokSel = h('select', { class: 'select sm jt-token', title: 'The token to test' });
  const runBtn = h('button', { class: 'btn primary sm', onclick: () => (vr.running() ? vr.stop() : run()) });
  const facts = h('div', { class: 'jt-facts' });
  const keysBtn = h('button', { class: 'btn sm', title: 'Asks the token’s issuer and this site for their public keys (a few GET requests)', onclick: getKeys }, iconEl('download'), h('span', {}, 'Get the server’s keys'));
  const countEl = h('span', { class: 'faint' });

  const groupBox = h('div', { class: 'jt-groups' }, GROUPS.map(([k, label, hint]) => {
    const cb = h('input', { type: 'checkbox', checked: cfg.groups.includes(k), onchange: () => { cfg.groups = GROUPS.map(([g]) => g).filter((g) => (g === k ? cb.checked : cfg.groups.includes(g))); persist(); } });
    return h('label', { class: 'jt-group' }, cb, h('span', {}, h('b', {}, label), h('small', {}, hint)));
  }));
  const marker = h('input', { class: 'input sm', value: cfg.marker, spellcheck: 'false', placeholder: 'e.g. Log out', oninput: () => { cfg.marker = marker.value; persist(); } });
  const delay = h('input', { class: 'input sm', type: 'number', min: 0, max: 10000, step: 50, value: cfg.delay, oninput: () => { cfg.delay = Math.max(0, +delay.value || 0); persist(); } });

  const vr = createVariantRun({
    view: 'jwt', storeKey: 'jwt-test', source: 'jwt-test', title: 'JWT test',
    idle: ['Not started yet', 'Load a request with a token above, then press Run the test.', 'jwt'],
    conclude: conclusions,
    nothing: (rows) => `None of the ${rows.filter((r) => ['refused', 'look', 'error'].includes(r.verdict)).length} changed tokens was accepted`,
    onState: setState,
    after: calledBack,
  });
  function setState(running) {
    runBtn.textContent = '';
    runBtn.classList.toggle('primary', !running);
    runBtn.append(iconEl(running ? 'stop' : 'play'), running ? 'Stop' : 'Run the test');
  }
  setState(false);

  // jku / x5u: did the server fetch the address we planted?
  let planted = new Map();
  async function calledBack(rows, update) {
    if (!planted.size) return;
    await new Promise((r) => setTimeout(r, 2500));
    const hits = await invoke('oob_interactions').catch(() => []);
    let any = false;
    for (const r of rows) {
      const url = planted.get(r.key);
      if (url && hits.some((x) => x.token && url.includes(x.token))) { r.called = true; r.verdict = 'accepted'; r.why = 'the server fetched the address in the token'; any = true; }
    }
    if (any) update();
  }

  const text = () => ed.value;
  const token = () => tokSel.value;
  function refreshTokens(prefer) {
    const list = findJwts(text());
    const keep = prefer || token();
    if (list.length === tokSel.options.length && list.every((t, i) => tokSel.options[i].value === t)) { if (prefer) tokSel.value = prefer; return look(); }
    tokSel.textContent = '';
    for (const t of list) {
      const d = decodeJwt(t);
      const line = text().split('\n').find((l) => l.includes(t)) || '';
      const where = /^cookie:/i.test(line) ? `cookie ${(line.slice(7).split(';').find((c) => c.includes(t)) || '').split('=')[0].trim()}` : /^[\w-]+:/.test(line) ? line.split(':')[0] : 'address or body';
      tokSel.append(h('option', { value: t }, `${where} · ${d?.header?.alg || '?'} · ${d?.payload?.sub || d?.payload?.email || d?.payload?.iss || t.slice(0, 16)}`));
    }
    if (list.includes(keep)) tokSel.value = keep;
    look();
  }
  tokSel.addEventListener('change', () => look());
  hostIn.addEventListener('change', () => look(true));

  /** What is known about the token's key, without sending anything. */
  async function look(force = false) {
    const t = token();
    if (!force && looked === t) return;
    looked = t;
    signKey = null;
    secret = null;
    serverKeys = [];
    if (t) {
      const f = await keyFacts(t, [hostIn.value]);
      if (looked !== t) return;
      ({ serverKeys, signKey, secret } = f);
    }
    renderFacts();
  }

  function renderFacts() {
    facts.textContent = '';
    const t = token();
    keysBtn.hidden = !t || /^HS/.test(decodeJwt(t)?.header?.alg || '');
    const fact = (cls, icon, txt) => facts.append(h('div', { class: `jt-fact ${cls}` }, iconEl(icon), h('span', {}, txt)));
    if (!t) { fact('dim', 'jwt', 'No token in the request yet.'); countEl.textContent = ''; return; }
    const a = analyseJwt(t);
    if (a.state.key === 'expired') fact('bad', 'history', `The token has ${a.state.text}. The server will probably refuse it: log in again first.`);
    if (secret) fact('bad', 'key', `Signed with a known secret: ${secret.secret ? `“${secret.secret}”` : 'an empty key'}${secret.encoding === 'base64' ? ' (base64)' : ''}`);
    else if (/^HS/.test(decodeJwt(t).header.alg || '')) fact('dim', 'key', 'The secret is not one Belchy knows. Search a wordlist on the Token tab (Recover secret).');
    if (signKey) fact('ok', 'key', `Your key ${signKey.kid} signs this token.`);
    if (serverKeys.length) fact('ok', 'key', `Public key known: ${serverKeys.map((k) => `${String(k.kid).slice(0, 20)} (${describe(k).label})`).join(', ')}`);
    else if (!/^HS/.test(decodeJwt(t).header.alg || '')) fact('dim', 'key', 'The server’s public key is not known, so “public key as a secret” can’t be tried.');
  }

  async function getKeys() {
    const t = token();
    keysBtn.disabled = true;
    keysBtn.lastChild.textContent = 'Asking…';
    try {
      const r = await fetchServerKeys(t, hostIn.value);
      if (!r.keys.length) toast(`No public keys at the ${r.tried.length} usual addresses`, 'warn', 5000);
      else {
        looked = '';
        await look(true);
        const match = serverKeys.length;
        if (!match) serverKeys = r.keys; // still worth trying: the token may be signed with a retired key
        renderFacts();
        toast(`${r.keys.length} key${r.keys.length === 1 ? '' : 's'} from ${r.url}${match ? '; one of them signed this token' : ', but none of them signed this token'}`, match ? 'ok' : 'warn', 6000);
      }
    } finally {
      keysBtn.disabled = false;
      keysBtn.lastChild.textContent = 'Get the server’s keys';
    }
  }

  async function run() {
    const target = parseUrlTarget(hostIn.value.includes('://') ? hostIn.value : `https://${hostIn.value}`);
    const req = text().replace(/\s+$/, '') + (/\n\n/.test(text()) ? '' : '\n\n');
    refreshTokens();
    const t = token();
    if (!hostIn.value.trim() || !target) return toast('Enter the address of the server', 'warn');
    if (!t) return toast('There is no JWT in this request', 'warn');
    if (!cfg.groups.length) return toast('Choose at least one kind of test', 'warn');
    await look();
    let oobOn = false;
    if (cfg.groups.includes('remote')) { const st = await invoke('oob_status').catch(() => null); oobOn = !!(st && (st.running || st.listening)); }
    let list;
    try {
      list = await buildVariants(t, { groups: new Set(cfg.groups), secret, signKey, serverKeys, oldTokens: oldTokens(target.host, t), oob: async () => (oobOn ? invoke('oob_payload').catch(() => null) : null) });
    } catch (e) {
      return toast(`Could not build the tokens: ${e.message || e}`, 'error', 6000);
    }
    const todo = list.filter((v) => v.token);
    planted = new Map(todo.filter((v) => v.oob).map((v) => [v.id, v.oob]));
    if (!todo.length) return toast('None of the chosen tests is possible with this token', 'warn', 4000);
    await vr.run({
      target, baseline: req, control: withoutToken(req, t), marker: cfg.marker, delay_ms: cfg.delay,
      variants: todo.map((v) => ({ ...v, request: placeToken(req, t, v.token) })),
    }, list.filter((v) => v.skip));
  }

  const setup = h('div', { class: 'card jt-setup' },
    h('div', { class: 'card-head jt-head' }, h('span', { class: 'card-title' }, 'Test on the server'), h('label', { class: 'jt-f' }, 'Server', hostIn), h('label', { class: 'jt-f jt-f-tok' }, 'Token', tokSel), h('div', { class: 'spacer' }), vr.status, runBtn),
    h('div', { class: 'jt-body' },
      h('div', { class: 'jt-req' }, ed.el),
      h('div', { class: 'jt-side' },
        groupBox,
        h('div', { class: 'jt-row' },
          h('label', { class: 'jt-f', title: 'Leave it empty to let Belchy compare the answers. Fill it in when the page changes a lot by itself.' }, 'Text only shown when logged in', marker),
          h('label', { class: 'jt-f jt-f-ms' }, 'Wait between requests (ms)', delay)),
        facts, h('div', { class: 'row' }, keysBtn))));
  const el = h('div', { class: 'jt-page' }, setup, vr.el);
  renderFacts();
  on('jwt-keys-changed', () => { const t = token(); if (t) { looked = ''; look(true); } });

  return {
    el,
    /** Loads a request; `prefer` picks one of its tokens. Returns false when it has none. */
    load(target, request, prefer) {
      if (vr.running()) { toast('A test is running: stop it first', 'warn'); return false; }
      hostIn.value = originOf(target);
      ed.value = request;
      vr.clear();
      looked = '';
      refreshTokens(prefer);
      return !!token();
    },
  };
}
