// The guided first run: proxy → certificate → browser → scope → intercept → change → send.
//
// Everything is blurred except the one thing to click next, and a step is done when it really
// happened (the certificate is trusted, the request is held…), not when "Next" was pressed. The
// site is the practice shop (practice.rs) on this computer, reached through the proxy like any
// other, so the request that is caught and changed is a real one and nothing leaves the machine.
import { invoke } from './api.js';
import { state } from './store.js';
import { h, save, toast } from './util.js';
import { iconEl, icon } from './icons.js';
import { swapRules } from './stoprules.js';
import { saveSettings, setIntercept, sendRequestToRepeater, getEntry } from './actions.js';

const STAGES = [['proxy', 'Proxy'], ['cert', 'Certificate'], ['browser', 'Browser'], ['scope', 'Scope'], ['intercept', 'Intercept'], ['change', 'Change'], ['send', 'Send']];
const PRICE = '49.00';
const PAD = 7; // around the highlighted element

/** What touches the computer outside this window; the tests replace these. */
export const outside = {
  certTrusted: async () => (await invoke('ca_status')).stores.some((s) => s.installed),
  openBrowser: (url) => invoke('launch_browser', { url }),
  bringBack: async () => { const w = await invoke('window_list'); await invoke('window_focus', { pid: w.pid }); },
};

let cfg = null; // { show(view), closePane() }
let run = null; // the guide while it runs
export const tourRunning = () => !!run;

const $ = (s) => document.querySelector(s);
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const visible = (el) => { const r = el?.getBoundingClientRect(); return r && r.width && r.height ? el : null; };
const isPractice = (x) => run && x.host === run.host && x.port === run.port;
const heldBuy = () => state.queue.find((q) => q.kind === 'request' && q.method === 'POST' && isPractice(q));
const bought = () => state.rows.filter((r) => isPractice(r) && r.method === 'POST').pop();
const priceOf = (text) => /(?:^|[&\n])price=([^&\s]*)/.exec(text)?.[1] ?? null;
const editorText = () => $('#view-intercept .ed-ta');
const proxyAddr = () => state.status?.addr || `${state.settings.listen_host}:${state.settings.listen_port}`;

// ---------------------------------------------------------------- the steps
//
// target()  the element to click (null: nothing in Belchy, the card stands in the middle)
// done()    true once it happened; checked several times a second
// click     runs instead of the element's own action
// enter()   when the step begins

const steps = [
  {
    stage: 'proxy',
    title: 'Turn on the proxy',
    text: () => ['The proxy stands between your browser and the site, so every request passes through Belchy. Click its address in the top bar.'],
    target: () => $('#proxy-pill'),
    click: enableProxy,
    done: () => run.proxyOn && state.status?.listening,
    ok: () => `Listening on ${proxyAddr()}`,
  },
  {
    stage: 'cert',
    title: 'Open the certificate',
    text: () => ['HTTPS is encrypted between browser and site. To read it, Belchy signs sites with its own certificate, and your browser has to trust that one. Click ', h('b', {}, 'CA cert'), '.'],
    enter: () => { outside.certTrusted().then((v) => { if (run) run.trusted = v; }).catch(() => {}); },
    target: () => $('#ca-btn'),
    done: () => run.trusted || !!$('.ca-panel'),
    ok: () => (run.trusted ? 'Already trusted on this computer' : ''),
    quiet: () => !run.trusted,
  },
  {
    stage: 'cert',
    title: 'Trust it',
    text: () => ['This adds the certificate to your own trust store. ', state.platform === 'windows' ? 'Windows asks once whether you are sure: answer Yes. ' : '', 'You can remove it from the same place at any time.'],
    skipIf: () => run.trusted,
    enter: () => { run.nextCheck = 0; },
    target: () => visible($('.ca-panel .btn.primary')),
    done: () => {
      if (!run.trusted && Date.now() > run.nextCheck) {
        run.nextCheck = Date.now() + 2500;
        outside.certTrusted().then((v) => { if (run && v) run.trusted = true; }).catch(() => {});
      }
      return run.trusted;
    },
    ok: () => (run.skipped ? '' : 'Certificate trusted'),
    skip: 'Not now (Belchy’s own browser works without it)',
    leave: () => $('.modal-overlay:has(.ca-panel) .modal-head button')?.click(),
  },
  {
    stage: 'browser',
    title: 'Open a browser',
    text: () => (run.opened
      ? ['Waiting for the first request. If no window appeared, open ', h('code', { class: 'copyable' }, run.url), ' in a browser that uses the proxy.']
      : ['This starts your browser with a separate profile that already goes through Belchy. It opens a small practice shop that runs on this computer only. Click ', h('b', {}, 'Browser'), '.']),
    target: () => (run.opened ? null : $('#browser-btn')),
    click: openShop,
    done: () => state.rows.some(isPractice),
    ok: () => 'First request captured',
    again: 'Open it again',
    remote: true,
  },
  {
    stage: 'scope',
    title: 'Open the scope',
    text: () => ['Scope says which sites belong to your test. Checks, filters and intercept then leave everything else alone. Click the scope button.'],
    skipIf: inScope,
    target: () => $('#scope-chip'),
    done: () => $('#view-scope').classList.contains('active'),
    quiet: () => true,
  },
  {
    stage: 'scope',
    title: 'Add the practice shop',
    text: () => ['The shop’s address is filled in. Click ', h('b', {}, 'Include'), ' to put it in scope.'],
    skipIf: inScope,
    enter: () => { const i = scopeRow()?.querySelector('input'); if (i) i.value = run.host; },
    target: () => visible(scopeRow()?.querySelector('.btn.primary')),
    done: inScope,
    ok: () => `${run.host} is in scope`,
    leave: () => { run.addedScope = true; },
  },
  {
    stage: 'intercept',
    title: 'Turn intercept on',
    text: () => ['So far requests only pass by. With intercept on, each one stops in Belchy until you let it go. Flip the switch.'],
    target: () => $('#intercept-toggle'),
    done: () => state.intercept,
    ok: () => 'The next request will stop here',
    // the project may have rules that would let the practice request pass: they are back afterwards
    enter: async () => { if (!run.rules && (state.stopRules.only || state.stopRules.list.length)) run.rules = await swapRules({ only: false, list: [] }); },
    leave: () => cfg.show('intercept'),
  },
  {
    stage: 'intercept',
    title: 'Now buy a ticket',
    text: () => [`Go to the browser and click `, h('b', {}, 'Buy'), `. The ticket costs €${PRICE}. The page will keep loading: its request is stuck here, waiting for you.`],
    target: () => null,
    done: () => !!heldBuy(),
    ok: () => 'Caught it',
    waiting: 'Waiting for the request',
    again: 'Open the shop again',
    remote: true,
  },
  {
    stage: 'change',
    title: 'Change the price',
    text: () => ['This is the request the browser wanted to send. The last line has ', h('code', {}, `price=${PRICE}`), '. Type a lower price, for example ', h('code', {}, '1.00'), '.'],
    enter: selectPrice,
    target: () => visible($('#view-intercept .ed-code')),
    typing: true,
    done: () => {
      const p = priceOf(editorText()?.value || '');
      const ok = p && /^\d+([.,]\d{1,2})?$/.test(p) && Math.abs(parseFloat(p.replace(',', '.')) - +PRICE) > 0.004;
      // let them finish typing
      if (!ok || p !== run.price) { run.price = p; run.priceAt = Date.now(); return false; }
      return Date.now() - run.priceAt > 1100;
    },
    ok: () => `The price is now ${run.price}`,
  },
  {
    stage: 'send',
    title: 'Send it on',
    text: () => ['The shop gets your version of the request, not the browser’s. Click ', h('b', {}, 'Forward'), '.'],
    target: () => visible($('#view-intercept .toolbar .btn.primary[title^="Forward"]')),
    done: () => !heldBuy(),
    ok: () => 'On its way',
  },
  {
    stage: 'send',
    title: 'Let the rest through',
    text: () => ['Turn intercept off again, so the browser works normally. Later you will switch it on only for the request you are after.'],
    skipIf: () => !state.intercept,
    target: () => $('#intercept-toggle'),
    done: () => !state.intercept,
    ok: () => 'Intercept is off',
    leave: () => cfg.show('history'),
  },
  {
    stage: 'send',
    title: 'See what the shop said',
    text: () => ['Everything that passed is in the History. Click your request to see it as it was sent, and the answer.'],
    enter: () => { run.rowSince = Date.now(); },
    // the History may be filtered: then there is nothing to point at
    skipIf: () => !bought(),
    target: buyRow,
    row: true,
    done: () => run.sawRow || (!buyRow() && Date.now() - run.rowSince > 2500),
    ok: () => 'That is a whole test, start to finish',
  },
];

function inScope() {
  return state.settings.scope.some((s) => s.trim() === run.host);
}

const scopeRow = () => $('#view-scope .card-body .row');

function buyRow() {
  const row = [...document.querySelectorAll('#view-history .vt-row')].find((r) => [...r.children].some((c) => /^\/buy\b/.test(c.textContent.trim())));
  return row ? visible(row) : null;
}

/** The listener starts with the project; when its port is taken the next free one is used. */
async function enableProxy() {
  const first = +state.settings.listen_port;
  for (let p = first; p < first + 8 && !state.status?.listening; p++) {
    await saveSettings({ listen_port: p });
    for (let i = 0; i < 10 && !state.status?.listening; i++) await wait(150);
  }
  if (state.status?.listening) run.proxyOn = true;
  else problem(`The proxy could not start: ${state.status?.error || 'unknown reason'}. Settings › Listener has the address and port.`);
}

async function openShop() {
  const r = run;
  try {
    r.url = await invoke('practice_start');
    const u = new URL(r.url);
    [r.host, r.port] = [u.hostname, +u.port];
    await outside.openBrowser(r.url);
    r.opened = true;
  } catch (e) {
    // no browser found: the address can still be opened by hand
    r.opened = !!r.url;
    problem(String(e));
  }
  if (run === r) draw();
}

/** Puts the cursor on the price, so typing replaces it. */
function selectPrice() {
  run.price = null;
  let tries = 0;
  const go = () => {
    const ta = editorText();
    const at = ta && priceOf(ta.value) != null ? ta.value.lastIndexOf('price=') + 6 : -1;
    if (at < 0 || ta.readOnly) { if (run && tries++ < 20) setTimeout(go, 100); return; }
    ta.focus({ preventScroll: true });
    ta.setSelectionRange(at, at + priceOf(ta.value).length);
    ta.scrollTop = ta.scrollHeight;
  };
  go();
}

// ---------------------------------------------------------------- running

function problem(text) {
  if (!run) return;
  run.problem = text;
  draw();
}

/** Other traffic (the browser's own, a second look at the shop) doesn't get in the way. */
function clearQueue() {
  if (!run.port) return;
  for (const q of state.queue) {
    if (run.passed.has(q.iid) || (q.kind === 'request' && q.method === 'POST' && isPractice(q))) continue;
    run.passed.add(q.iid);
    invoke('intercept_decide', { iid: q.iid, action: 'forward', text: null }).catch(() => {});
  }
}

function tick() {
  if (!run) return;
  if (!run.end) {
    clearQueue();
    const s = steps[run.at];
    if (!run.passing) {
      if (s.done()) pass(s);
      // the request went another way (forwarded or dropped from the floating bar): catch a new one
      else if (s.stage === 'change' && !heldBuy()) enterStep(run.at - 1);
    }
  }
  position();
}

async function pass(s) {
  const r = run;
  r.passing = true;
  r.problem = '';
  const note = s.ok?.();
  if (!s.quiet?.() && note) {
    r.note = note;
    draw();
    if (s.remote) outside.bringBack().catch(() => {});
    await wait(s.remote ? 1500 : 1000);
  }
  if (run !== r) return;
  s.leave?.();
  r.note = '';
  r.passing = false;
  let i = r.at + 1;
  while (i < steps.length && steps[i].skipIf?.()) i++;
  if (i < steps.length) enterStep(i);
  else finish();
}

function enterStep(i) {
  run.at = i;
  run.problem = '';
  steps[i].enter?.();
  draw();
}

function finish() {
  run.end = Date.now();
  save('tour', { at: run.end, done: true });
  draw();
  run.card.querySelector('.btn.primary')?.focus();
}

/** Takes the practice shop out of the scope and the history again. */
async function stop({ clean = true } = {}) {
  const r = run;
  if (!r) return;
  run = null;
  r.off();
  removeEventListener('resize', position);
  document.body.classList.remove('touring');
  r.root.classList.add('closing');
  setTimeout(() => r.root.remove(), 200);
  $('.modal-overlay:has(.ca-panel) .modal-head button')?.click();
  if (!r.end) {
    save('tour', { at: Date.now(), done: false });
    if (state.intercept) await setIntercept(false).catch(() => {});
    for (const q of state.queue) if (q.host === r.host && q.port === r.port) invoke('intercept_decide', { iid: q.iid, action: 'forward', text: null }).catch(() => {});
    toast('Guide closed. It starts again from Help or Ctrl+K.', 'info', 3500);
  }
  if (r.rules) await swapRules(r.rules);
  if (r.addedScope) await saveSettings((s) => ({ scope: s.scope.filter((x) => x.trim() !== r.host) }));
  if (clean && r.port) {
    const ids = state.rows.filter((x) => x.host === r.host && x.port === r.port).map((x) => x.id);
    if (ids.length) await invoke('history_delete', { ids }).catch(() => {});
  }
  invoke('practice_stop').catch(() => {});
}

// ---------------------------------------------------------------- drawing

function stagesEl(upTo) {
  return h('ol', { class: 'tour-stages' }, STAGES.map(([id, name], i) => h('li', { class: i < upTo ? 'ok' : i === upTo ? 'now' : '' }, h('span', { class: 'tour-dot', html: i < upTo ? icon('check') : '' }, i < upTo ? null : String(i + 1)), h('span', {}, name))));
}

function draw() {
  const r = run;
  const c = r.card;
  if (r.end) return drawEnd();
  const s = steps[r.at];
  const at = STAGES.findIndex(([id]) => id === s.stage);
  const lastOfStage = r.note && !steps.slice(r.at + 1).some((x) => x.stage === s.stage && !x.skipIf?.());
  c.classList.toggle('passed', !!r.note);
  c.replaceChildren(...[
    stagesEl(at + (lastOfStage ? 1 : 0)),
    h('div', { class: 'tour-t' }, s.title),
    h('div', { class: 'tour-x' }, s.text()),
    r.note ? h('div', { class: 'tour-ok' }, iconEl('check'), r.note) : null,
    !r.note && (s.waiting || (s.stage === 'browser' && r.opened)) ? h('div', { class: 'tour-wait' }, h('span', { class: 'tour-pulse' }), s.waiting || 'Waiting for the browser') : null,
    r.problem ? h('div', { class: 'tour-bad' }, iconEl('alert'), r.problem) : null,
    h('div', { class: 'tour-foot' },
      h('button', { class: 'btn ghost sm', onclick: () => stop() }, 'Leave the guide'),
      h('div', { class: 'spacer' }),
      s.again && r.opened && !r.note ? h('button', { class: 'btn sm', onclick: openShop }, s.again) : null,
      s.skip && !r.note ? h('button', { class: 'btn sm', onclick: () => { r.skipped = true; r.trusted = true; } }, s.skip) : null)].filter(Boolean));
  position();
}

function drawEnd() {
  const r = run;
  const secs = Math.round((r.end - r.start) / 1000);
  const time = secs < 90 ? `${secs} seconds` : `${Math.round(secs / 60)} minutes`;
  const clean = h('input', { type: 'checkbox' });
  clean.checked = true;
  const last = bought();
  const leave = (then) => async () => { const c = clean.checked; await stop({ clean: c }); then?.(); };
  const toRepeater = async () => {
    const e = await getEntry(last.id);
    await stop({ clean: clean.checked });
    sendRequestToRepeater(e.target, e.request.raw, 'Practice: buy a ticket');
    cfg.show('repeater');
  };
  r.card.className = 'tour-card end';
  r.card.replaceChildren(
    stagesEl(STAGES.length),
    h('div', { class: 'tour-t' }, `Done in ${time}`),
    h('div', { class: 'tour-x' }, `You put Belchy between a browser and a site, caught a request, changed it and saw the site believe it${r.price ? `: a €${PRICE} ticket for €${r.price}` : ''}. Testing a real site works the same way: open it in the Belchy browser and add it to the scope.`),
    h('dl', { class: 'tour-keys' }, [['Ctrl+K', 'find any page, request or action'], ['F1', 'help for the page you are on'], ['Ctrl+Shift+I', 'intercept on and off'], ['Ctrl+\\', 'two pages side by side']].flatMap(([k, t]) => [h('dt', {}, h('kbd', {}, k)), h('dd', {}, t)])),
    h('label', { class: 'pc-check tour-clean' }, clean, 'Remove the practice requests from the history'),
    h('div', { class: 'tour-foot' }, h('div', { class: 'spacer' }),
      last ? h('button', { class: 'btn', title: 'Repeater sends a request again and again with your changes', onclick: toRepeater }, 'Try it in Repeater') : null,
      h('button', { class: 'btn primary', onclick: leave() }, 'Start working')));
  position();
}

/** The blur has a hole where the target is; the card stands next to it. */
function position() {
  const r = run;
  if (!r) return;
  const top = document.getElementById('titlebar')?.offsetHeight || 0; // the window buttons stay usable
  const [w, hh] = [innerWidth, innerHeight - top];
  const el = r.end || r.note ? null : steps[r.at].target();
  r.target = el;
  if (el && r.seen !== r.at) { r.seen = r.at; el.scrollIntoView({ block: 'nearest', inline: 'nearest' }); }
  let b = null;
  if (el) {
    const q = el.getBoundingClientRect();
    // only what can be seen of it: a page ends where the status bar begins
    const v = el.closest('#views')?.getBoundingClientRect();
    const x0 = Math.max(4, q.left - PAD), y0 = Math.max(top + 2, v ? v.top : 0, q.top - PAD), x1 = Math.min(w - 4, q.right + PAD), y1 = Math.min(innerHeight - 4, v ? v.bottom - 2 : innerHeight, q.bottom + PAD);
    b = { x: x0, y: y0 - top, w: x1 - x0, h: y1 - y0 };
  }
  const key = JSON.stringify([w, hh, b, r.card.offsetWidth, r.card.offsetHeight]);
  if (key === r.key) return;
  r.key = key;
  r.root.style.top = `${top}px`;
  const R = 8;
  r.shade.style.clipPath = b
    ? `path(evenodd, "M0 0H${w}V${hh}H0ZM${b.x + R} ${b.y}h${b.w - 2 * R}a${R} ${R} 0 0 1 ${R} ${R}v${b.h - 2 * R}a${R} ${R} 0 0 1 ${-R} ${R}h${2 * R - b.w}a${R} ${R} 0 0 1 ${-R} ${-R}v${2 * R - b.h}a${R} ${R} 0 0 1 ${R} ${-R}z")`
    : 'none';
  r.ring.hidden = !b;
  const [cw, ch] = [r.card.offsetWidth, r.card.offsetHeight];
  const gap = 16;
  // a finished step stays where it was, so the green check appears under the eyes
  let [x, y] = r.note && r.pos ? r.pos : [(w - cw) / 2, (hh - ch) / 2.4];
  if (b) {
    Object.assign(r.ring.style, { left: `${b.x}px`, top: `${b.y}px`, width: `${b.w}px`, height: `${b.h}px` });
    const mid = b.x + b.w / 2 - cw / 2;
    if (b.y + b.h + gap + ch < hh - 8) [x, y] = [mid, b.y + b.h + gap];
    else if (b.y - gap - ch > 8) [x, y] = [mid, b.y - gap - ch];
    else if (b.x - gap - cw > 8) [x, y] = [b.x - gap - cw, b.y];
    else if (b.x + b.w + gap + cw < w - 8) [x, y] = [b.x + b.w + gap, b.y];
    else [x, y] = [w - cw - 24, 24]; // inside a big target: its top right corner
  }
  r.pos = [x, y];
  r.card.style.transform = `translate(${Math.round(Math.max(10, Math.min(w - cw - 10, x)))}px, ${Math.round(Math.max(8, Math.min(hh - ch - 8, y)))}px)`;
}

function nudge() {
  if (!run || run.ring.hidden) return;
  run.ring.classList.remove('nudge');
  void run.ring.offsetWidth;
  run.ring.classList.add('nudge');
}

/** Keys reach only the card, the highlighted element and (while typing) the editor. */
function onKey(e) {
  if (!run || e.key === 'F8') return;
  if (run.card.contains(e.target)) return e.stopPropagation();
  const s = run.end ? {} : steps[run.at];
  if (e.key === 'Enter' && !s.typing && run.target) {
    // Enter presses what is highlighted
    e.preventDefault();
    e.stopImmediatePropagation();
    if (!e.repeat) { if (s.row) run.target.dispatchEvent(new MouseEvent('mousedown', { bubbles: true, button: 0 })); else run.target.click(); }
    return;
  }
  if (s.typing && run.target?.contains(e.target) && !/^(Tab|Escape|F\d+)$/.test(e.key) && !(e.ctrlKey && !/^[acvxyz]$|^Arrow|^(Home|End|Backspace|Delete)$/i.test(e.key))) return e.stopPropagation();
  if (e.key === 'Tab') { e.preventDefault(); run.card.querySelector('button')?.focus(); }
  e.preventDefault();
  e.stopImmediatePropagation();
}

// from the start, so it comes before the app's own shortcuts (does nothing while no guide runs)
addEventListener('keydown', onKey, true);

export function startTour() {
  if (run) return;
  cfg.closePane();
  document.getElementById('overlay-root').querySelectorAll('.modal-overlay .modal-head button').forEach((b) => b.click());
  const shade = h('div', { class: 'tour-shade', onpointerdown: nudge, oncontextmenu: (e) => { e.preventDefault(); e.stopPropagation(); } });
  const ring = h('div', { class: 'tour-ring', hidden: true });
  const card = h('div', { class: 'tour-card', role: 'dialog', 'aria-label': 'Guided first run', 'aria-live': 'polite' });
  const root = h('div', { id: 'tour' }, shade, ring, card);
  // a highlighted element may do something else than usual here
  const click = (e) => {
    if (!run || run.end || !run.target?.contains(e.target)) return;
    const s = steps[run.at];
    if (!s.click) return;
    e.preventDefault();
    e.stopImmediatePropagation();
    if (!run.busy) { const r = run; r.busy = true; s.click().finally(() => { r.busy = false; }); }
  };
  document.addEventListener('click', click, true);
  // a table row is selected (and drawn again) when the button goes down: there is no click on it
  const press = (e) => { if (run && !run.end && steps[run.at].row && !run.passing && buyRow()?.contains(e.target)) run.sawRow = true; };
  document.addEventListener('mousedown', press, true);
  document.body.append(root);
  document.body.classList.add('touring');
  run = { root, shade, ring, card, at: 0, start: Date.now(), passed: new Set(), host: null, port: 0, note: '', problem: '' };
  addEventListener('resize', position);
  const timer = setInterval(tick, 90);
  run.off = () => { clearInterval(timer); document.removeEventListener('click', click, true); document.removeEventListener('mousedown', press, true); };
  cfg.show('history');
  enterStep(0);
}

/** `c`: { show(view), closePane() } from app.js. */
export function initTour(c) {
  cfg = c;
}
