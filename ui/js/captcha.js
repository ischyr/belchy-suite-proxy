// Human-in-the-loop CAPTCHA prompts. An Intruder run or a macro that hits a CAPTCHA / bot
// challenge pauses and the backend emits `captcha:prompt`; this shows it (in the main window and
// in attack windows), and the answer resumes the run. Closing the dialog leaves the run paused;
// a pill in the corner reopens it.
import { h, toast, modal } from './util.js';
import { invoke, listen } from './api.js';
import { notifyDone } from './notify.js';

const prompts = new Map(); // id → prompt
const dialogs = new Map(); // id → close()
let pill = null;

async function answer(id, ans) {
  prompts.delete(id);
  try {
    await invoke('captcha_resolve', { id, answer: ans });
  } catch (e) {
    toast('Could not answer the CAPTCHA prompt: ' + e, 'error');
  }
}

function forget(id) {
  prompts.delete(id);
  const close = dialogs.get(id);
  dialogs.delete(id);
  if (close) close();
  renderPill();
}

function renderPill() {
  if (!pill) {
    pill = h('button', { class: 'cap-pill', onclick: () => { const p = [...prompts.values()][0]; if (p) show(p); } });
    document.body.append(pill);
  }
  const n = [...prompts.keys()].filter((id) => !dialogs.has(id)).length;
  pill.hidden = n === 0;
  pill.textContent = n ? `CAPTCHA waiting · ${[...prompts.values()][0].source} is paused` : '';
}

const KIND_TITLE = { challenge: 'Bot challenge', widget: 'CAPTCHA', image: 'Image CAPTCHA' };

function show(p) {
  prompts.set(p.id, p);
  if (dialogs.has(p.id)) return;
  let poll = null;
  const harvestEl = h('div', { class: 'cap-harvest' });
  const refreshHarvest = async () => {
    try {
      const hv = await invoke('captcha_harvest', { host: p.host });
      const names = hv.cookies.map(([n]) => n);
      const clearance = names.filter((n) => /^(cf_clearance|__cf_bm|datadome|_px\w*|_abck|bm_sz|ak_bmsc|aws-waf-token|incap_ses\w*|visid_incap\w*)$/i.test(n));
      harvestEl.replaceChildren(
        h('span', { class: 'cap-k' }, 'Browser'),
        h('span', {}, names.length ? `${names.length} cookie${names.length === 1 ? '' : 's'} for ${p.host}` : `no cookies seen for ${p.host} yet`),
        ...(clearance.length ? [h('span', { class: 'tag green' }, clearance.join(', '))] : []),
        ...(hv.user_agent ? [h('span', { class: 'cap-ua', title: hv.user_agent }, hv.user_agent)] : []),
      );
    } catch {
      /* ignore */
    }
  };

  const valueIn = h('input', { class: 'input mono', spellcheck: 'false', placeholder: p.kind === 'image' ? 'Type the characters in the image' : 'Paste a token / answer' });
  const submitValue = (close) => {
    const v = valueIn.value.trim();
    if (!v) return valueIn.focus();
    answer(p.id, { action: 'value', value: v });
    close();
  };
  valueIn.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      submitValue(closeFn);
    }
  });

  const openUrl = (url) => invoke('launch_browser', { url }).then(() => toast('Opened in the Belchy browser', 'ok', 2000)).catch((e) => toast('Could not open the browser: ' + e, 'error'));
  const body = [];
  body.push(h('div', { class: 'cap-head' },
    h('span', { class: 'tag' + (p.kind === 'challenge' ? ' red' : '') }, p.provider),
    h('span', { class: 'mono cap-url', title: p.url }, p.url),
    p.status ? h('span', { class: 'faint' }, `HTTP ${p.status}`) : null));
  if (p.kind === 'image' && p.image) {
    body.push(h('div', { class: 'cap-img' }, h('img', { src: p.image, alt: 'CAPTCHA' })));
  }
  if (p.wants_value) {
    if (p.kind === 'widget') {
      body.push(h('div', { class: 'mr-hint' },
        p.solver_url
          ? ['Solve the widget on a page Belchy serves on ', h('b', {}, p.host), ' (through the proxy, so the site key accepts the domain). The token comes back here by itself and the run continues.']
          : 'No site key was found on the page. Solve it in the browser and paste the token the page sends.'));
      if (p.solver_url) body.push(h('div', { class: 'row' }, h('button', { class: 'btn primary', onclick: () => openUrl(p.solver_url) }, 'Solve in the browser'), h('span', { class: 'faint' }, 'Waiting for the token…')));
    } else if (p.kind !== 'image') {
      body.push(h('div', { class: 'mr-hint' }, `No CAPTCHA was recognised on ${p.url}. Open it, solve it, and enter the value the request needs.`));
      body.push(h('div', { class: 'row' }, h('button', { class: 'btn', onclick: () => openUrl(p.url) }, 'Open the page in the browser')));
    }
    body.push(h('div', { class: 'field' }, h('label', {}, p.kind === 'image' ? 'Answer → {{captcha}}' : 'Value for {{captcha}}'), valueIn));
  } else {
    body.push(h('div', { class: 'mr-hint' },
      p.kind === 'challenge'
        ? `${p.source} is paused. Pass the challenge in the Belchy browser (it must go through the proxy), then continue: the run resends this request with the browser's cookies and User-Agent.`
        : `${p.source} is paused: a ${p.provider} appeared that wasn't on the first response. Solve it in the browser and continue with its cookies, or put {{captcha}} in the request where the token goes and restart the run.`));
    body.push(h('div', { class: 'row' }, h('button', { class: 'btn', onclick: () => openUrl(p.url) }, 'Open in the browser')));
    body.push(harvestEl);
    refreshHarvest();
    poll = setInterval(refreshHarvest, 1500);
  }

  const actions = [
    { label: 'Stop run', cls: 'danger', action: (close) => { answer(p.id, { action: 'stop' }); close(); } },
  ];
  if (!p.wants_value) actions.push({ label: 'Ignore for this run', cls: 'ghost', action: (close) => { answer(p.id, { action: 'ignore' }); close(); } });
  actions.push({ label: p.wants_value ? 'Skip (send it empty)' : 'Skip', cls: 'ghost', action: (close) => { answer(p.id, { action: 'skip' }); close(); } });
  if (p.wants_value) actions.push({ label: 'Continue', cls: 'primary', action: (close) => submitValue(close) });
  else actions.push({ label: 'Continue with browser cookies', cls: 'primary', action: (close) => { answer(p.id, { action: 'cookies' }); close(); } });

  const closeFn = modal({
    title: `${KIND_TITLE[p.kind] || 'CAPTCHA'} · ${p.source}`,
    body: h('div', { class: 'cap-body' }, ...body.filter(Boolean)),
    actions,
    width: 600,
    onClose: () => {
      if (poll) clearInterval(poll);
      dialogs.delete(p.id);
      setTimeout(renderPill, 0);
    },
  });
  dialogs.set(p.id, closeFn);
  renderPill();
  if (p.wants_value) setTimeout(() => valueIn.focus(), 60);
}

/** `notify`: desktop notification (the main window only, so it doesn't fire twice). */
export async function initCaptcha({ notify = true } = {}) {
  await listen('captcha:prompt', (p) => {
    show(p);
    if (notify) notifyDone(`${p.source} paused`, `${p.provider} on ${p.host}: solve it to continue`, { source: 'captcha' });
  });
  await listen('captcha:closed', (id) => forget(id));
  try {
    for (const p of await invoke('captcha_pending')) show(p);
  } catch {
    /* ignore */
  }
}
