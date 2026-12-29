// OAuth page, Test tab: sends one authorization request again with changed values and shows which
// ones the login server accepts.
import { h, toast, store, save, parseUrlTarget, originOf } from './util.js';
import { iconEl } from './icons.js';
import { invoke } from './api.js';
import { createEditor } from './editor.js';
import { createVariantRun } from './variantrun.js';
import { GROUPS, readAuth, buildVariants, landing, judge, unusable, conclusions } from './oauthattack.js';

const CFG = 'belchy.oauth.test';

export function createOauthTest() {
  const cfg = { groups: GROUPS.map(([k]) => k), delay: 0, ...store(CFG, {}) };
  const persist = () => save(CFG, cfg);
  let ctx = { variants: new Map(), endpoint: '', redirect: '', base: '' };
  let starting = false;

  const hostIn = h('input', { class: 'input sm jt-host', placeholder: 'https://login.example.com', spellcheck: 'false' });
  let timer = 0;
  const ed = createEditor({ mode: 'http', onInput: () => { clearTimeout(timer); timer = setTimeout(facts, 200); }, placeholder: 'The request that starts a login: GET /authorize?client_id=…&redirect_uri=…\n\nPick a login on the Flow tab and press “Test it”, or right-click a request anywhere › Test this OAuth login.' });
  const runBtn = h('button', { class: 'btn primary sm', onclick: () => (vr.running() ? vr.stop() : run()) });
  const box = h('div', { class: 'jt-facts' });
  const groups = h('div', { class: 'jt-groups' }, GROUPS.map(([k, label, hint]) => {
    const cb = h('input', { type: 'checkbox', checked: cfg.groups.includes(k), onchange: () => { cfg.groups = GROUPS.map(([g]) => g).filter((g) => (g === k ? cb.checked : cfg.groups.includes(g))); persist(); } });
    return h('label', { class: 'jt-group' }, cb, h('span', {}, h('b', {}, label), h('small', {}, hint)));
  }));
  const delay = h('input', { class: 'input sm', type: 'number', min: 0, max: 10000, step: 50, value: cfg.delay, oninput: () => { cfg.delay = Math.max(0, +delay.value || 0); persist(); } });

  const vr = createVariantRun({
    view: 'oauth', storeKey: 'oauth-test', source: 'oauth-test', title: 'OAuth login test',
    idle: ['Not started yet', 'Load the request that starts a login above, then press Run the test.', 'lock'],
    labels: { control: 'Control' },
    words: { how: 'the authorization request was sent again with changed values (no redirect was followed)', control: ['Unknown app', 'The same request with a client_id that doesn’t exist'], baseline: ['Normal login', 'The request as it is'] },
    conclude: conclusions,
    nothing: (rows) => `None of the ${rows.filter((r) => ['refused', 'look', 'error'].includes(r.verdict)).length} changed logins was accepted`,
    review: (row) => judge(row, ctx),
    unusable: (rows) => unusable(rows.find((r) => r.verdict === 'baseline')?.response, rows.find((r) => r.verdict === 'control')?.response, ctx.endpoint),
    onState: setState,
  });
  function setState(running) {
    runBtn.textContent = '';
    runBtn.classList.toggle('primary', !running);
    runBtn.append(iconEl(running ? 'stop' : 'play'), running ? 'Stop' : 'Run the test');
  }
  setState(false);

  function facts() {
    box.textContent = '';
    const fact = (cls, icon, t) => box.append(h('div', { class: `jt-fact ${cls}` }, iconEl(icon), h('span', {}, t)));
    if (!ed.value.trim()) return fact('dim', 'lock', 'No request yet.');
    const a = readAuth(ed.value);
    if (!a) return fact('bad', 'alert', 'This is not the start of an OAuth login: client_id and redirect_uri are missing.');
    const p = a.params;
    fact('dim', 'lock', `App ${p.client_id || '?'}, sent back to ${p.redirect_uri || 'its registered address'}`);
    if (p.request_uri || p.request) fact('warn', 'alert', 'The values are in a signed or stored request, so only a part of the tests is possible.');
    fact(p.code_challenge ? 'ok' : 'bad', 'key', p.code_challenge ? `PKCE is used (${p.code_challenge_method || 'plain'})` : 'No PKCE in this login.');
    if (!p.state && !p.nonce) fact('bad', 'alert', 'No state in this login: check whether the app accepts someone else’s callback (login CSRF).');
    fact(a.cookies ? 'ok' : 'warn', 'cookie', a.cookies ? 'Cookies are included. If you are still logged in, the server answers with a code and the results are certain.' : 'No cookies: the server will show its login page, so it may refuse later. Log in first and use the request with its cookies.');
    return undefined;
  }

  async function run() {
    if (starting) return;
    const target = parseUrlTarget(hostIn.value.includes('://') ? hostIn.value : `https://${hostIn.value}`);
    const auth = readAuth(ed.value);
    if (!hostIn.value.trim() || !target) { toast('Enter the address of the login server', 'warn'); return; }
    if (!auth) { toast('This request doesn’t start an OAuth login', 'warn'); return; }
    if (!cfg.groups.length) { toast('Choose at least one kind of test', 'warn'); return; }
    const list = buildVariants(auth, new Set(cfg.groups));
    const todo = list.filter((v) => !v.skip);
    if (!todo.length) { toast('None of the chosen tests is possible with this login', 'warn', 4000); return; }
    starting = true;
    runBtn.disabled = true;
    try {
      // the normal answer first: a code (logged in) or the login page?
      const baseline = auth.build();
      const endpoint = originOf(target) + auth.path;
      const first = await invoke('repeater_send', { req: { target, text: baseline.replace(/\n/g, '\r\n'), update_cl: true } });
      const base = first.response.pretty;
      const at = landing(base, endpoint);
      ctx = { variants: new Map(todo.map((v) => [v.id, v])), endpoint, redirect: auth.params.redirect_uri || '', base };
      await vr.run({
        target, baseline, control: auth.build({ client_id: 'belchy-unknown-app' }),
        marker: at && at.code ? 'code=' : at && at.token ? 'token=' : '', loose: true, delay_ms: cfg.delay,
        variants: todo.map(({ id, group, name, note, request }) => ({ id, group, name, note, request })),
      }, list.filter((v) => v.skip));
    } catch (e) {
      toast(`The login server gave no answer: ${e}`, 'error', 6000);
    } finally {
      starting = false;
      runBtn.disabled = false;
    }
  }

  const el = h('div', { class: 'jt-page' },
    h('div', { class: 'card jt-setup' },
      h('div', { class: 'card-head jt-head' }, h('span', { class: 'card-title' }, 'Test the login'), h('label', { class: 'jt-f' }, 'Server', hostIn), h('div', { class: 'spacer' }), vr.status, runBtn),
      h('div', { class: 'jt-body' },
        h('div', { class: 'jt-req' }, ed.el),
        h('div', { class: 'jt-side' }, groups, h('div', { class: 'jt-row' }, h('label', { class: 'jt-f jt-f-ms' }, 'Wait between requests (ms)', delay)), box))),
    vr.el);
  facts();
  return {
    el,
    load(target, request) {
      if (vr.running()) { toast('A test is running: stop it first', 'warn'); return false; }
      hostIn.value = originOf(target);
      ed.value = request;
      vr.clear();
      facts();
      return !!readAuth(request);
    },
  };
}
