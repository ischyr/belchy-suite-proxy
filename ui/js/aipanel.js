// The Assistant's side panel: Setup (provider, model routing), Agent (limits), Notes (live notes),
// Privacy, and Usage (tokens, cost, prices, budget). One tab at a time, so nothing hides below a
// long scroll. The page asks it for the settings: cfg(), ready(), chatModel(), usageLine().
import { h, toast, contextMenu, confirmDialog, debounce } from './util.js';
import { iconEl } from './icons.js';
import { invoke, listen } from './api.js';
import { on, emit, state } from './store.js';
import { privacyCard } from './aiprivacy.js';

const PROVIDERS = [
  ['openai', 'OpenAI (ChatGPT)', 'Needs an API key from platform.openai.com'],
  ['deepseek', 'DeepSeek', 'Needs an API key from platform.deepseek.com'],
  ['ollama', 'Ollama (local)', 'Runs on your machine with `ollama serve`. No key needed.'],
  ['lmstudio', 'LM Studio (local)', 'Start the local server in LM Studio. No key needed.'],
  ['custom', 'Custom (OpenAI-compatible)', 'OpenRouter, Groq, Together, vLLM, LocalAI: any server with /v1/chat/completions'],
];
const LOCAL = new Set(['ollama', 'lmstudio']);
const provName = (id) => (PROVIDERS.find((x) => x[0] === id) || [id, id])[1].replace(/ \(.*\)/, '');

const JOBS = [
  ['chat', 'Chat', 'Conversations here and “Turn into check”'],
  ['passive', 'Passive', 'Background work on every endpoint: live notes, IDOR watch. A cheap or local model is enough.'],
  ['agent', 'Autopilot', 'The Autopilot. Use your strongest tool-capable model.'],
];

const TABS = [
  ['setup', 'Setup', 'Provider, key and model'],
  ['agent', 'Agent', 'What the agent may do by itself'],
  ['notes', 'Notes', 'Live notes on new endpoints'],
  ['privacy', 'Privacy', 'What may be sent to a model'],
  ['usage', 'Usage', 'Tokens, cost and budget of this project'],
];

export const fmtTok = (n) => (n >= 1e6 ? (n / 1e6).toFixed(2) + 'M' : n >= 1e3 ? (n / 1e3).toFixed(1) + 'k' : String(n || 0));
export const fmtUsd = (n) => (!n ? '$0' : n < 0.0001 ? '<$0.0001' : `$${n.toFixed(n < 0.01 ? 4 : n < 1 ? 3 : 2)}`);
const plural = (n, one, many = one + 's') => `${n.toLocaleString()} ${n === 1 ? one : many}`;
export const scopeHosts = () => (state.settings?.scope || []).filter((s) => s && !s.startsWith('!'));

function toggleSwitchEl(label, onChange) {
  const input = h('input', { type: 'checkbox' });
  input.addEventListener('change', () => onChange(input.checked));
  const el = h('label', { class: 'switch' }, input, h('span', { class: 'track' }), label);
  el.set = (v) => (input.checked = !!v);
  return el;
}

/** `changed(what)`: 'config' | 'usage' | 'live' was loaded or changed. `openEntry(id)`: shows a History item. */
export function createPanel({ changed, openEntry, onClose }) {
  let cfg = null;
  let usage = null;
  let live = null;
  const els = {};
  const field = (label, ...x) => h('div', { class: 'ai-field' }, h('label', {}, label), ...x);
  const card = (icon, title, right, ...body) => h('div', { class: 'card' },
    h('div', { class: 'card-head' }, iconEl(icon), h('span', { class: 'card-title' }, title), h('div', { class: 'spacer' }), right || ''),
    h('div', { class: 'card-body ai-form' }, ...body));

  // -------------------------------------------------------------------------- settings

  /** [provider, model] the conversations use. */
  function chatModel() {
    if (!cfg) return ['', ''];
    const r = (cfg.resolved || {}).chat;
    return r || [cfg.provider, (cfg.profiles[cfg.provider] || {}).model || ''];
  }

  function ready() {
    if (!cfg) return false;
    const [prov, model] = chatModel();
    const p = cfg.profiles[prov];
    return !!(p && p.base_url && model) && !!(p.has_key || LOCAL.has(prov) || prov === 'custom');
  }

  function configInput(keyFor, key) {
    const profiles = {};
    for (const [id, p] of Object.entries(cfg.profiles)) profiles[id] = { base_url: p.base_url, model: p.model, api_key: id === keyFor ? key : null };
    return { provider: cfg.provider, profiles, temperature: cfg.temperature, confirm_requests: cfg.confirm_requests, scope_only: cfg.scope_only, max_steps: cfg.max_steps, max_requests: cfg.max_requests, routes: cfg.routes || {}, prices: cfg.prices || {} };
  }

  async function save(keyFor = null, key = null) {
    try {
      cfg = await invoke('assistant_config_set', { config: configInput(keyFor, key) });
      render();
      els.saved.classList.add('show');
      clearTimeout(els.saved._t);
      els.saved._t = setTimeout(() => els.saved.classList.remove('show'), 1200);
      return true;
    } catch (e) {
      toast('Could not save: ' + e, 'error');
      return false;
    }
  }
  const saveSoon = debounce(() => save(), 400);

  async function loadConfig() {
    cfg = await invoke('assistant_config');
    render();
  }

  function render() {
    if (!cfg) return;
    const p = cfg.profiles[cfg.provider] || { base_url: '', model: '' };
    const meta = PROVIDERS.find((x) => x[0] === cfg.provider);
    const local = LOCAL.has(cfg.provider);
    const keep = (el, v) => { if (document.activeElement !== el) el.value = v; };
    els.provider.value = cfg.provider;
    els.providerHint.textContent = meta ? meta[2] : '';
    keep(els.base, p.base_url);
    keep(els.model, p.model);
    els.key.placeholder = p.has_key ? `Saved (${p.key_hint}), type to replace` : local ? 'Not needed for local models' : 'Paste your API key';
    els.keyState.replaceChildren(p.has_key
      ? h('span', { class: 'ai-key-ok' }, iconEl('check'), 'Key saved', h('button', { class: 'linkish', onclick: () => save(cfg.provider, '') }, 'remove'))
      : h('span', { class: 'ai-dim' }, local ? 'No key needed' : 'No key saved'));
    els.confirm.set(cfg.confirm_requests);
    els.scopeOnly.set(cfg.scope_only);
    keep(els.maxReq, cfg.max_requests);
    keep(els.maxSteps, cfg.max_steps);
    els.temp.value = cfg.temperature;
    els.tempVal.textContent = Number(cfg.temperature).toFixed(1);
    renderScope();
    renderRoutes();
    renderPrices();
    renderUsage();
    changed('config');
  }

  function renderScope() {
    const hosts = scopeHosts();
    els.scopeInfo.replaceChildren(...(hosts.length
      ? [h('span', { class: 'ai-dim' }, 'In scope: '), h('span', { class: 'ai-scope-list' }, hosts.slice(0, 6).join(', ') + (hosts.length > 6 ? ` +${hosts.length - 6}` : ''))]
      : [h('span', { class: 'ai-warn' }, iconEl('alert'), 'Scope is empty: the agent can’t send requests until you add a target.'), h('button', { class: 'btn sm', onclick: () => emit('navigate', 'scope') }, 'Open Scope')]));
  }

  async function pickModel(anchor, models, current, choose, extra = []) {
    const r = anchor.getBoundingClientRect();
    contextMenu(r.left, r.bottom + 4, [{ header: plural(models.length, 'model') }, ...models.slice(0, 80).map((m) => ({ label: m, checked: m === current, action: () => choose(m) })), ...extra]);
  }

  async function fetchModels() {
    els.fetchBtn.disabled = true;
    try {
      const list = await invoke('assistant_models');
      els.models.replaceChildren(...list.map((m) => h('option', { value: m })));
      if (!list.length) return toast('The server returned no models', 'info');
      pickModel(els.fetchBtn, list, els.model.value, (m) => { els.model.value = m; cfg.profiles[cfg.provider].model = m; save(); });
    } catch (e) {
      toast('Could not list models: ' + e, 'error', 7000);
    } finally {
      els.fetchBtn.disabled = false;
    }
  }

  /** The menu of the model button above the conversation. */
  async function modelMenu(anchor) {
    const route = (cfg && cfg.routes && cfg.routes.chat) || {};
    if (!ready() || (route.provider && route.provider !== cfg.provider)) return open('setup', 'model');
    const settings = [{ sep: true }, { label: 'Provider and key…', action: () => open('setup', 'model') }];
    const choose = (m) => {
      if (route.model) cfg.routes = { ...cfg.routes, chat: { ...route, model: m } };
      else cfg.profiles[cfg.provider].model = m;
      save();
    };
    anchor.classList.add('busy');
    try {
      const list = await invoke('assistant_models');
      if (!list.length) return open('setup', 'model');
      pickModel(anchor, list, chatModel()[1], choose, settings);
    } catch (e) {
      toast('Could not list models: ' + e, 'error', 6000);
      open('setup', 'model');
    } finally {
      anchor.classList.remove('busy');
    }
  }

  async function testConnection() {
    const out = els.testOut;
    out.className = 'ai-test-out';
    out.textContent = 'Testing…';
    els.testBtn.disabled = true;
    try {
      const r = await invoke('assistant_test');
      out.classList.add('ok');
      out.textContent = `${r.model} answered “${r.reply || '(empty)'}” in ${r.ms} ms`;
    } catch (e) {
      out.classList.add('err');
      out.textContent = String(e);
    } finally {
      els.testBtn.disabled = false;
    }
  }

  function setupTab() {
    els.provider = h('select', { class: 'select', onchange: () => { cfg.provider = els.provider.value; els.testOut.textContent = ''; save(); } }, PROVIDERS.map(([id, label]) => h('option', { value: id }, label)));
    els.providerHint = h('div', { class: 'ai-hint' });
    els.base = h('input', { class: 'input mono', spellcheck: 'false', placeholder: 'https://api.example.com/v1', onchange: () => { cfg.profiles[cfg.provider].base_url = els.base.value.trim(); save(); } });
    els.key = h('input', { class: 'input mono', type: 'password', autocomplete: 'off', spellcheck: 'false', onchange: async () => { const k = els.key.value.trim(); if (!k) return; if (await save(cfg.provider, k)) { els.key.value = ''; toast('API key saved', 'ok'); } } });
    const eye = h('button', { class: 'btn sm ghost icon', title: 'Show or hide what you type', onclick: () => { const show = els.key.type === 'password'; els.key.type = show ? 'text' : 'password'; eye.replaceChildren(iconEl(show ? 'eyeoff' : 'eye')); } }, iconEl('eye'));
    els.keyState = h('div', { class: 'ai-key-state' });
    els.models = h('datalist', { id: 'ai-models' });
    els.model = h('input', { class: 'input mono', list: 'ai-models', spellcheck: 'false', placeholder: 'model name', onchange: () => { cfg.profiles[cfg.provider].model = els.model.value.trim(); save(); } });
    els.fetchBtn = h('button', { class: 'btn sm', title: 'List the models this server offers', onclick: fetchModels }, iconEl('list'), 'Fetch');
    els.testBtn = h('button', { class: 'btn sm', onclick: testConnection }, iconEl('play'), 'Test connection');
    els.testOut = h('div', { class: 'ai-test-out' });
    els.saved = h('span', { class: 'ai-saved' }, iconEl('check'), 'Saved');
    els.routes = {};
    const rows = JOBS.map(([job, label, tip]) => {
      const prov = h('select', { class: 'select sm', title: 'Provider (its URL and key are set above)' }, h('option', { value: '' }, 'Default'), PROVIDERS.map(([id]) => h('option', { value: id }, provName(id))));
      const model = h('input', { class: 'input sm mono', spellcheck: 'false', list: 'ai-models' });
      const resolved = h('div', { class: 'ai-route-res' });
      const store = () => {
        cfg.routes = { ...(cfg.routes || {}) };
        const r = { provider: prov.value, model: model.value.trim() };
        if (!r.provider && !r.model) delete cfg.routes[job];
        else cfg.routes[job] = r;
        save();
      };
      prov.addEventListener('change', store);
      model.addEventListener('change', store);
      els.routes[job] = { prov, model, resolved };
      return h('div', { class: 'ai-route' }, h('span', { class: 'ai-route-job', title: tip }, label), prov, model, resolved);
    });
    return [
      card('spark', 'AI provider', els.saved,
        field('Provider', els.provider, els.providerHint),
        field('Base URL', els.base),
        field('API key', h('div', { class: 'ai-inline' }, els.key, eye), els.keyState),
        field('Model', h('div', { class: 'ai-inline' }, els.model, els.fetchBtn), els.models),
        h('div', { class: 'ai-inline' }, els.testBtn), els.testOut,
        h('div', { class: 'ai-hint' }, iconEl('lock'), 'Keys are stored on this computer (assistant.json) and never shown again. What you share is sent to the provider: use a local model for sensitive work.')),
      card('sliders', 'Model routing', null,
        h('div', { class: 'ai-hint' }, 'Which model each kind of job uses. Empty = the provider and model above.'), ...rows),
    ];
  }

  function renderRoutes() {
    for (const [job] of JOBS) {
      const r = (cfg.routes || {})[job] || {};
      const x = els.routes[job];
      if (document.activeElement !== x.prov) x.prov.value = r.provider || '';
      if (document.activeElement !== x.model) x.model.value = r.model || '';
      const res = (cfg.resolved || {})[job];
      x.model.placeholder = res ? res[1] || 'model' : 'model';
      x.resolved.textContent = res ? `→ ${provName(res[0])} · ${res[1] || 'no model'}` : '';
    }
  }

  function agentTab() {
    els.confirm = toggleSwitchEl('Ask before each request', (v) => { cfg.confirm_requests = v; save(); });
    els.scopeOnly = toggleSwitchEl('Only in-scope targets', (v) => { cfg.scope_only = v; save(); });
    els.scopeInfo = h('div', { class: 'ai-scope-info' });
    els.maxReq = h('input', { class: 'input', type: 'number', min: '1', max: '2000', onchange: () => { cfg.max_requests = Math.max(1, +els.maxReq.value || 60); save(); } });
    els.maxSteps = h('input', { class: 'input', type: 'number', min: '1', max: '200', onchange: () => { cfg.max_steps = Math.max(1, +els.maxSteps.value || 30); save(); } });
    els.tempVal = h('span', { class: 'ai-dim' });
    els.temp = h('input', { type: 'range', min: '0', max: '1', step: '0.1', class: 'ai-range', oninput: () => { cfg.temperature = +els.temp.value; els.tempVal.textContent = cfg.temperature.toFixed(1); saveSoon(); } });
    return [
      card('crosshair', 'Agent mode', null,
        els.confirm,
        h('div', { class: 'ai-hint' }, 'Every request the agent sends is in History, highlighted magenta.'),
        els.scopeOnly, els.scopeInfo),
      card('gauge', 'Limits', null,
        h('div', { class: 'ai-grid2' }, field('Requests per run', els.maxReq), field('Steps per run', els.maxSteps)),
        h('div', { class: 'ai-hint' }, 'A step is one answer of the model. At the limit the run pauses, and you can let it continue.'),
        field('Creativity (temperature)', h('div', { class: 'ai-inline' }, els.temp, els.tempVal))),
    ];
  }

  // -------------------------------------------------------------------------- usage

  /** Models whose price matters: in use now, used in this project, or priced before. */
  const knownModels = () => [...new Set([...Object.values(cfg?.resolved || {}).map((x) => x[1]), ...Object.keys(usage?.state.by_model || {}), ...Object.keys(cfg?.prices || {})])].filter((m) => m && m !== '(unknown)');
  const isFree = (m) => Object.values(cfg?.resolved || {}).some(([prov, model]) => model === m && (LOCAL.has(prov) || /127\.0\.0\.1|localhost|\[::1\]/.test((cfg.profiles[prov] || {}).base_url || '')));

  function priceInputs(m) {
    const p = (cfg.prices || {})[m];
    const free = !p && isFree(m);
    const mk = (k, label) => h('input', { class: 'input sm mono', type: 'number', min: '0', step: '0.01', placeholder: free ? 'free' : 'USD', 'aria-label': `${label} price of ${m}`, value: p ? String(p[k]) : '' });
    const a = mk('input', 'Input');
    const b = mk('output', 'Output');
    const store = async () => {
      const both = a.value !== '' && b.value !== '';
      if (!both && (a.value !== '' || b.value !== '')) return; // half a price would count wrong
      const next = { ...(cfg.prices || {}) };
      if (both) next[m] = { input: Math.max(0, +a.value || 0), output: Math.max(0, +b.value || 0) };
      else if (!(m in next)) return;
      else delete next[m];
      cfg.prices = next;
      if (await save()) toast(both ? `Price of ${m} saved. Earlier calls are counted with it.` : `Price of ${m} removed`, 'ok', 2500);
    };
    for (const i of [a, b]) i.addEventListener('change', store);
    return [h('span', { class: 'faint' }, 'in'), a, h('span', { class: 'faint' }, 'out'), b];
  }

  /** Models that were used without a price: asked for in the Usage card, not a second time below. */
  const missingPrices = () => Object.entries(usage?.state.by_model || {}).filter(([m, x]) => x.unpriced && m !== '(unknown)' && !(cfg?.prices || {})[m]);

  function renderPrices() {
    if (!els.prices || els.prices.contains(document.activeElement)) return;
    const asked = new Set(missingPrices().slice(0, 4).map(([m]) => m));
    const models = knownModels().filter((m) => !asked.has(m));
    els.prices.replaceChildren(...(asked.size && !models.length ? [h('div', { class: 'ai-dim' }, 'No price set yet: enter it above.')] : models.length ? models.map((m) => h('div', { class: 'ai-price' }, h('span', { class: 'mono ai-price-m', title: m }, m), ...priceInputs(m))) : [h('div', { class: 'ai-dim' }, 'No model set yet.')]));
  }

  let by = 'by_job';
  function usageTab() {
    els.uTop = h('div', { class: 'ai-u-top' });
    els.uBar = h('div', { class: 'ai-usage-bar' }, h('div', { class: 'ai-usage-fill' }));
    els.uBudget = h('div', { class: 'ai-u-budget' }, els.uBar, els.uText = h('span', { class: 'ai-dim' }));
    els.uOver = h('div', { class: 'ai-u-note bad', hidden: true });
    els.uMissing = h('div', { class: 'ai-u-miss' });
    els.uTable = h('div', { class: 'ai-usage-tbl' });
    els.usd = h('input', { class: 'input sm', type: 'number', min: '0', step: '0.5', placeholder: 'no limit' });
    els.tok = h('input', { class: 'input sm', type: 'number', min: '0', step: '100000', placeholder: 'no limit' });
    const setBudget = async () => {
      try { usage = await invoke('ai_budget_set', { usd: Math.max(0, +els.usd.value || 0), tokens: Math.max(0, Math.round(+els.tok.value || 0)) }); renderUsage(); toast('Budget saved', 'ok', 1500); } catch (e) { toast(String(e), 'error'); }
    };
    els.usd.addEventListener('change', setBudget);
    els.tok.addEventListener('change', setBudget);
    els.uReset = h('button', { class: 'btn ghost sm', title: 'Start counting from zero in this project', onclick: async () => {
      if (!(await confirmDialog('Reset the AI usage counters?', 'The calls, tokens and cost counted for this project start from zero. The budget and the saved answers stay.', { ok: 'Reset' }))) return;
      usage = await invoke('ai_usage_reset', { cache: false });
      renderUsage();
    } }, 'Reset counters');
    els.uCache = h('button', { class: 'btn ghost sm', title: 'Answers kept per endpoint, so the same question isn’t paid for twice. Forgetting them doesn’t change the counters.', onclick: async () => { usage = await invoke('ai_usage_reset', { cache: true }); renderUsage(); toast('Saved answers forgotten', 'ok', 1500); } });
    const seg = h('div', { class: 'seg ai-u-seg' }, [['by_job', 'By job'], ['by_model', 'By model']].map(([k, l]) => h('button', { class: k === by ? 'on' : '', onclick: (e) => { by = k; seg.querySelectorAll('button').forEach((b) => b.classList.toggle('on', b === e.currentTarget)); renderUsage(); } }, l)));
    els.prices = h('div', { class: 'ai-prices' });
    els.uSince = h('span', { class: 'ai-dim' });
    return [
      card('gauge', 'Usage', els.uSince, els.uTop, els.uOver, els.uMissing, seg, els.uTable, h('div', { class: 'ai-inline' }, els.uReset, els.uCache)),
      card('flag', 'Budget', h('span', { class: 'ai-dim' }, 'this project'), els.uBudget,
        h('div', { class: 'ai-grid2' }, field('Cost (USD)', els.usd), field('Tokens', els.tok)),
        h('div', { class: 'ai-hint' }, 'You get a warning at 80%. At the limit all AI work of this project stops (chat, live notes, IDOR watch, Autopilot) until you raise it.')),
      card('list', 'Prices', h('span', { class: 'ai-dim' }, 'USD per million tokens'), els.prices,
        h('div', { class: 'ai-hint' }, 'Your provider lists them on its pricing page. A price also counts for calls already made. Local models are free.')),
    ];
  }

  const costText = (t) => (!t.calls ? '$0' : t.unpriced === t.calls ? '?' : t.cost ? fmtUsd(t.cost) + (t.unpriced ? '+' : '') : t.unpriced ? '?' : 'free');
  const costTitle = (t) => (t.unpriced ? `${plural(t.unpriced, 'call')} to a model without a price ${t.unpriced === 1 ? 'is' : 'are'} not in this sum` : '');

  function renderUsage() {
    if (!usage) return;
    const t = usage.total;
    const st = usage.state;
    const tile = (v, label, title = '') => h('div', { class: 'ai-u-n', title }, h('b', {}, v), h('span', {}, label));
    els.uTop.replaceChildren(
      tile(fmtTok(t.input + t.output), 'tokens', `${t.input.toLocaleString()} sent, ${t.output.toLocaleString()} received${t.estimated ? `. ${plural(t.estimated, 'call')} estimated at 4 characters a token, because the provider didn’t report them` : ''}`),
      tile(costText(t), 'cost', costTitle(t)),
      tile(t.calls.toLocaleString(), t.calls === 1 ? 'call' : 'calls'),
      tile(t.cache_hits.toLocaleString(), 'reused', 'Questions answered from the saved answers, without a call'));
    els.uSince.textContent = st.since && t.calls ? `since ${new Date(st.since).toLocaleDateString()}` : 'this project';
    // budget
    const limit = !!(st.budget_usd || st.budget_tokens);
    els.uBudget.hidden = !limit;
    els.uBar.firstChild.style.width = `${Math.min(100, Math.round(usage.used * 100))}%`;
    els.uBar.classList.toggle('warn', usage.used >= 0.8);
    els.uText.textContent = `${usage.used > 1 ? 'Over the limit of' : `${Math.round(usage.used * 100)}% used of`} ${[st.budget_usd ? `$${st.budget_usd}` : '', st.budget_tokens ? `${fmtTok(st.budget_tokens)} tokens` : ''].filter(Boolean).join(' / ')}`;
    els.uOver.hidden = !usage.over;
    els.uOver.replaceChildren(...(usage.over ? [iconEl('alert'), h('span', {}, 'The budget is used up, so AI work in this project is stopped. Raise it below.')] : []));
    // what stops the cost from being right, and the fields that fix it
    if (cfg && !els.uMissing.contains(document.activeElement)) {
      const missing = missingPrices();
      els.uMissing.replaceChildren(...missing.slice(0, 4).map(([m, x]) => h('div', { class: 'ai-u-note' },
        h('div', {}, 'The price of ', h('b', { class: 'mono' }, m), ` isn’t known, so ${plural(x.unpriced, 'call')} ${x.unpriced === 1 ? 'has' : 'have'} no cost. Enter it in USD per million tokens:`),
        h('div', { class: 'ai-price' }, ...priceInputs(m)))));
      if (st.budget_usd && missing.length) els.uMissing.append(h('div', { class: 'ai-hint' }, 'Until then the dollar budget doesn’t see these calls.'));
    }
    // table, with each row's share of the tokens behind it
    const names = by === 'by_job' ? JOBS.map(([k, l, tip]) => [k, l, tip]) : Object.keys(st.by_model).map((m) => [m, m, m]);
    const rows = names.map(([k, l, tip]) => [l, tip, st[by][k]]).filter((r) => r[2] && (r[2].calls || r[2].cache_hits)).sort((a, b) => b[2].input + b[2].output - a[2].input - a[2].output);
    const top = Math.max(1, t.input + t.output);
    els.uTable.replaceChildren(...(rows.length ? [
      h('div', { class: 'ai-urow head' }, ['', 'Calls', 'Tokens', 'Cost'].map((x) => h('span', {}, x))),
      ...rows.map(([l, tip, x]) => h('div', { class: 'ai-urow', title: `${tip}\n${x.input.toLocaleString()} sent, ${x.output.toLocaleString()} received${x.cache_hits ? `, ${plural(x.cache_hits, 'answer')} reused` : ''}`, style: { '--share': `${Math.round((x.input + x.output) / top * 100)}%` } },
        h('span', { class: by === 'by_model' ? 'mono' : '' }, l), h('span', { class: 'mono' }, x.calls.toLocaleString()), h('span', { class: 'mono' }, fmtTok(x.input + x.output)), h('span', { class: 'mono', title: costTitle(x) }, costText(x)))),
    ] : [h('div', { class: 'ai-dim' }, 'No AI calls in this project yet.')]));
    els.uCache.textContent = usage.cache_entries ? `Forget saved answers (${usage.cache_entries.toLocaleString()})` : 'No saved answers';
    els.uCache.disabled = !usage.cache_entries;
    els.uReset.disabled = !t.calls && !t.cache_hits;
    if (document.activeElement !== els.usd) els.usd.value = st.budget_usd ? String(st.budget_usd) : '';
    if (document.activeElement !== els.tok) els.tok.value = st.budget_tokens ? String(st.budget_tokens) : '';
    renderPrices();
    changed('usage');
  }

  /** One line for the foot of the page: { text, title, warn }. */
  function usageLine() {
    if (!usage || !usage.total.calls) return null;
    const t = usage.total;
    const st = usage.state;
    const c = costText(t);
    const limit = st.budget_usd || st.budget_tokens;
    return {
      text: usage.over ? 'AI budget used up' : `${fmtTok(t.input + t.output)} tokens${c === '?' ? '' : ` · ${c}`}${limit ? ` · ${Math.round(usage.used * 100)}% of budget` : ''}`,
      title: 'AI usage of this project. Click for details, prices and the budget.',
      warn: usage.used >= 0.8,
    };
  }

  const loadUsage = () => invoke('ai_usage').then((u) => { usage = u; renderUsage(); }).catch(() => {});

  // -------------------------------------------------------------------------- live notes

  async function toggleLive() {
    const turnOn = !(live && live.enabled);
    if (turnOn && !ready()) {
      try { await loadConfig(); } catch { /* ignore */ }
      if (!ready()) { toast('Set up an AI provider first', 'error'); renderLive(); return open('setup'); }
    }
    try {
      live = await invoke('assistant_live_set', { enabled: turnOn });
      renderLive();
      toast(turnOn ? (live.scope_ok ? 'Live notes on: new in-scope endpoints get an AI note in History' : 'Live notes on, but the scope is empty: add your target to Scope') : 'Live notes off', turnOn && !live.scope_ok ? 'info' : 'ok', 5000);
    } catch (e) {
      toast(String(e), 'error');
    }
  }

  async function backfill() {
    try {
      const n = await invoke('assistant_live_backfill', { limit: 150 });
      toast(n ? `Queued ${n} endpoint${n === 1 ? '' : 's'} from History` : 'Every in-scope endpoint in History already has a note', 'ok');
    } catch (e) {
      toast(String(e), 'error');
    }
  }

  function renderLive() {
    const s = live || { enabled: false, recent: [] };
    const working = s.enabled && (s.busy || s.queued > 0);
    const sw = toggleSwitchEl('Annotate new in-scope endpoints as you browse', () => toggleLive());
    sw.set(!!s.enabled);
    const recent = s.recent || [];
    els.live.replaceChildren(...[
      sw,
      h('div', { class: 'ai-live-stats' }, ...[
        h('span', {}, h('b', {}, String(s.annotated || 0)), ' annotated'),
        h('span', {}, h('b', {}, String(s.queued || 0)), ' queued'),
        s.errors ? h('span', { class: 'err' }, h('b', {}, String(s.errors)), ' errors') : null,
        working ? h('span', { class: 'ai-live-working' }, h('span', { class: 'ai-spin' }), 'annotating') : null].filter(Boolean)),
      ...(s.enabled && !s.scope_ok ? [h('div', { class: 'ai-warn' }, iconEl('alert'), 'Scope is empty: notes only cover in-scope hosts.'), h('button', { class: 'btn sm', onclick: () => emit('navigate', 'scope') }, 'Open Scope')] : []),
      s.enabled && s.paused ? h('div', { class: 'ai-warn' }, iconEl('alert'), 'Paused for a minute after repeated provider errors.') : null,
      s.last_error ? h('div', { class: 'ai-live-err' }, s.last_error) : null,
      h('div', { class: 'ai-inline' }, h('button', { class: 'btn sm', title: 'Queue the in-scope endpoints already in History (up to 150, newest first)', disabled: !s.scope_ok, onclick: backfill }, iconEl('history'), 'Annotate existing history')),
      recent.length ? h('div', { class: 'ai-live-list' }, recent.slice(0, 25).map((n) =>
        h('button', { class: 'ai-live-item', title: `${n.key}\n${n.note}\nClick to open the request`, onclick: () => openEntry(n.entry_id) }, h('div', { class: 'ai-live-note' }, n.note), h('div', { class: 'ai-live-key' }, n.key)))) : null,
      h('div', { class: 'ai-hint' }, iconEl('lock'), 'Sends a short summary of each new endpoint (parameter names, short values, auth type, JSON keys), never raw tokens or cookie values.'),
    ].filter(Boolean));
    changed('live');
  }

  // -------------------------------------------------------------------------- tabs

  const pages = {
    setup: setupTab(), agent: agentTab(), privacy: [privacyCard()], usage: usageTab(),
    notes: [h('div', { class: 'card' }, h('div', { class: 'card-head' }, iconEl('history'), h('span', { class: 'card-title' }, 'Live notes')), els.live = h('div', { class: 'card-body ai-form ai-live' }))],
  };
  const seg = h('div', { class: 'ai-tabs', role: 'tablist' }, TABS.map(([id, label, tip]) => h('button', { 'data-t': id, role: 'tab', title: tip, onclick: () => tab(id) }, label)));
  const bodies = Object.fromEntries(TABS.map(([id]) => [id, h('div', { class: 'ai-side-page', 'data-t': id, hidden: true }, pages[id])]));
  const el = h('aside', { class: 'ai-side' }, h('div', { class: 'ai-side-head' }, seg, h('button', { class: 'btn ghost sm icon', title: 'Hide this panel', onclick: onClose }, iconEl('x'))), ...TABS.map(([id]) => bodies[id]));
  let current = 'setup';
  try { current = localStorage.getItem('belchy.ai.tab') || 'setup'; } catch { /* default */ }

  function tab(id) {
    if (!bodies[id]) id = 'setup';
    current = id;
    try { localStorage.setItem('belchy.ai.tab', id); } catch { /* ignore */ }
    for (const [k, b] of Object.entries(bodies)) b.hidden = k !== id;
    for (const b of seg.children) { b.classList.toggle('on', b.dataset.t === id); b.setAttribute('aria-selected', String(b.dataset.t === id)); }
  }
  /** Shows a tab (the page opens the panel first) and puts the cursor in one of its fields. */
  function open(id, focus) {
    changed('open');
    tab(id);
    if (focus && els[focus]) setTimeout(() => els[focus].focus(), 30);
  }
  tab(current);

  on('settings', () => { if (cfg) renderScope(); if (live) { live.scope_ok = scopeHosts().length > 0; renderLive(); } });
  listen('ai:usage', (u) => { usage = u; renderUsage(); });
  listen('ai:budget', (b) => toast(`AI budget for this project: ${Math.round(b.used * 100)}% used`, 'warn', 8000, { label: 'Open', onClick: () => { emit('navigate', 'assistant'); open('usage'); } }));
  listen('project:changed', loadUsage);
  listen('assistant:live', (ev) => {
    if (ev.kind === 'status') live = ev.status;
    else if (ev.kind === 'note' && live) live = { ...live, recent: [ev.note, ...(live.recent || [])].slice(0, 40) };
    renderLive();
  });
  renderLive();

  return {
    el, open, ready, chatModel, modelMenu, usageLine, toggleLive, loadConfig, provName,
    cfg: () => cfg,
    live: () => live,
    refresh() { loadUsage(); if (cfg) renderScope(); },
    start() {
      invoke('assistant_live_status').then((s) => { live = s; renderLive(); }).catch(() => {});
      loadUsage();
      return loadConfig();
    },
  };
}
