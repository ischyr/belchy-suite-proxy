// Assistant › AI privacy: the rules the AI privacy gate enforces (aigate.rs) — for all projects and
// for this project — where each kind of job goes (local or cloud), and the log of what was sent.
import { h, toast, toggleSwitch, modal } from './util.js';
import { iconEl } from './icons.js';
import { invoke, listen } from './api.js';
import { state } from './store.js';

let els = null;
let view = null;

const PREVIEW = [
  ['off', 'Off'],
  ['cloud', 'Cloud models only'],
  ['always', 'Every call'],
];

const lines = (t) => t.split(/[\n,]+/).map((x) => x.trim()).filter(Boolean);

async function save(patch) {
  try {
    view = await invoke('ai_privacy_set', patch);
    render();
  } catch (e) {
    toast(String(e), 'error', 6000);
  }
}

function hostArea(placeholder, onSave) {
  const ta = h('textarea', { class: 'input mono ap-hosts', rows: 3, spellcheck: 'false', placeholder });
  ta.addEventListener('change', () => onSave(lines(ta.value)));
  return ta;
}

export function privacyCard() {
  const gPreview = h('select', { class: 'select sm' }, PREVIEW.map(([v, l]) => h('option', { value: v }, l)));
  gPreview.addEventListener('change', () => save({ global: { ...view.global, preview: gPreview.value } }));
  const gLocal = toggleSwitch('Local models only', false, (v) => save({ global: { ...view.global, local_only: v } }));
  const gHosts = hostArea('client.com\n*.internal.client.com\n10.20.0.0/16', (l) => save({ global: { ...view.global, never_hosts: l } }));

  const pOff = toggleSwitch('No AI for this project', false, (v) => save({ project: { ...view.project, ai_off: v } }));
  const pLocal = toggleSwitch('Local models only for this project', false, (v) => save({ project: { ...view.project, local_only: v } }));
  const pPreview = h('select', { class: 'select sm' }, h('option', { value: '' }, 'Same as all projects'), PREVIEW.slice(1).map(([v, l]) => h('option', { value: v }, l)));
  pPreview.addEventListener('change', () => save({ project: { ...view.project, preview: pPreview.value } }));
  const pHosts = hostArea('Hosts of this client that must never reach an AI', (l) => save({ project: { ...view.project, never_hosts: l } }));
  const addScope = h('button', { class: 'btn ghost sm', title: 'Add this project’s scope patterns to its never-send list', onclick: () => {
    const sc = (state.settings?.scope || []).filter((p) => !/^[!-]/.test(p));
    if (!sc.length) return toast('No scope set for this project yet', 'info');
    save({ project: { ...view.project, never_hosts: [...new Set([...view.project.never_hosts, ...sc])] } });
  } }, 'Add scope hosts');

  const jobs = h('div', { class: 'ap-jobs' });
  const allowed = h('div', { class: 'ap-allowed' });
  const logBtn = h('button', { class: 'btn ghost sm', onclick: openLog }, iconEl('list'), 'What was sent');
  els = { gPreview, gLocal, gHosts, pOff, pLocal, pPreview, pHosts, jobs, allowed };

  const card = h('div', { class: 'card', id: 'ai-privacy-card' },
    h('div', { class: 'card-head' }, iconEl('lock'), h('span', { class: 'card-title' }, 'AI privacy'), h('div', { class: 'spacer' }), logBtn),
    h('div', { class: 'card-body ai-form' },
      h('div', { class: 'ai-hint' }, 'Checked before every AI call, before anything leaves this machine. The strictest rule wins.'),
      h('div', { class: 'ai-sub' }, 'All projects'),
      h('div', { class: 'ap-row' }, h('span', { class: 'ap-k' }, 'Preview before sending'), gPreview),
      gLocal,
      h('label', { class: 'ap-lbl' }, 'Never send to AI — hosts (one per line; a name covers its subdomains)'), gHosts,
      h('div', { class: 'ai-sub' }, 'This project'),
      pOff,
      pLocal,
      h('div', { class: 'ap-row' }, h('span', { class: 'ap-k' }, 'Preview'), pPreview),
      h('div', { class: 'ap-lbl-row' }, h('label', { class: 'ap-lbl' }, 'Never send to AI — this project’s hosts'), h('span', { class: 'spacer' }), addScope), pHosts,
      h('div', { class: 'ai-sub' }, 'Where calls go'),
      jobs,
      allowed,
      h('div', { class: 'ai-hint' }, 'Local = this machine or the local network (localhost, 10/8, 172.16/12, 192.168/16, *.local, *.lan, *.corp, single-label names). A preview shows the exact text with masked values marked and lets you mask anything else before sending.')));
  load();
  return card;
}

async function load() {
  try {
    view = await invoke('ai_privacy_get');
    render();
  } catch { /* backend not ready */ }
}

function render() {
  if (!els || !view) return;
  const { global: g, project: p, effective: e } = view;
  const keep = (el, v) => { if (document.activeElement !== el) el.value = v; };
  keep(els.gPreview, g.preview);
  els.gLocal.set(g.local_only);
  keep(els.gHosts, g.never_hosts.join('\n'));
  els.pOff.set(p.ai_off);
  els.pLocal.set(p.local_only);
  keep(els.pPreview, p.preview || '');
  keep(els.pHosts, p.never_hosts.join('\n'));
  els.jobs.replaceChildren(...view.jobs.map((j) => {
    const blocked = e.ai_off ? 'AI off for this project' : e.local_only && !j.local ? 'blocked: not local' : '';
    const previewed = !blocked && (e.preview === 'always' || (e.preview === 'cloud' && !j.local)) && !view.allowed.includes(j.job);
    return h('div', { class: 'ap-job' + (blocked ? ' blocked' : '') },
      h('span', { class: 'ap-job-n', title: j.label }, j.label.split(' (')[0]),
      h('span', { class: 'ap-job-t' },
        h('span', { class: 'tag ' + (j.local ? 'green' : 'red') }, j.local ? 'local' : 'cloud'),
        blocked ? h('span', { class: 'tag red' }, blocked) : previewed ? h('span', { class: 'tag accent' }, 'preview') : null),
      h('span', { class: 'mono ap-job-m', title: `${j.provider} · ${j.model} @ ${j.host}` },
        j.model || 'no model', h('span', { class: 'faint' }, ` @ ${j.host || '—'}`)));
  }));
  els.allowed.replaceChildren();
  if (view.allowed.length) {
    els.allowed.append(h('span', { class: 'faint' }, `Preview skipped this session for: ${view.allowed.join(', ')}`),
      h('button', { class: 'btn ghost sm', onclick: async () => { await invoke('ai_gate_forget'); load(); } }, 'Ask again'));
  }
}

async function openLog() {
  let log = [];
  try { log = await invoke('ai_gate_log'); } catch (e) { return toast(String(e), 'error'); }
  const rows = log.map((l) => h('tr', { class: 'ap-log-' + l.outcome },
    h('td', { class: 'mono' }, new Date(l.time).toLocaleTimeString()),
    h('td', {}, l.job),
    h('td', { class: 'mono' }, l.model),
    h('td', { class: 'mono' }, l.host, ' ', h('span', { class: 'tag ' + (l.local ? 'green' : 'red') }, l.local ? 'local' : 'cloud')),
    h('td', { class: 'mono' }, l.chars.toLocaleString()),
    h('td', {}, h('b', {}, l.outcome), l.detail ? ' — ' + l.detail : '')));
  modal({
    title: 'AI privacy log — this session',
    width: 900,
    body: log.length
      ? h('div', { class: 'ap-log' }, h('table', { class: 'ap-log-t' }, h('thead', {}, h('tr', {}, ['Time', 'Job', 'Model', 'Host', 'Chars', 'Outcome'].map((x) => h('th', {}, x)))), h('tbody', {}, rows)))
      : h('div', { class: 'ai-dim' }, 'No AI calls yet this session.'),
  });
}

listen('ai-privacy-changed', () => load());
