// "Save before closing?" — closing Belchy (✕, Alt+F4, the taskbar) with a temporary project that
// holds real work asks first: Save to a project, Close anyway, or Cancel. The backend holds the
// close (main.rs › CloseRequested) and sends `app:close-requested` with what would be lost.
import { invoke, listen } from './api.js';
import { h, toast, modal } from './util.js';
import { flushProjectStore } from './pstore.js';
import { featureOn } from './edition.js';

/** Project data keys (kv) → what a person calls them. */
export const PART_LABEL = {
  repeater: 'Repeater tabs', intruder: 'Intruder', fuzzer: 'Fuzzer', macros: 'Macros', assistant: 'Assistant chats',
  oauth: 'OAuth', organizer: 'Organizer', findings: 'Findings', testcases: 'Test cases', scope: 'scope', match_replace: 'Match & Replace', authz: 'Access control',
  authmatrix: 'Auth matrix', 'authmatrix.allowed': 'Auth matrix', 'coverage.marks': 'coverage', 'coverage.touch': 'coverage',
  jsrecon: 'JS recon', checklist: 'checklist', 'idor.state': 'IDOR watch', 'idor.cfg': 'IDOR watch', 'autopilot.runs': 'Autopilot runs',
  soap: 'SOAP projects', oob: 'OOB settings', 'intercept.rules': 'Intercept rules', ratelimit: 'Rate limit', cors: 'CORS',
};
const HIDDEN = new Set(['ai.usage', 'ai.cache']);

/** Distinct readable names for project data keys. */
export function describeParts(keys) {
  return [...new Set((keys || []).filter((k) => !HIDDEN.has(k)).map((k) => PART_LABEL[k] || k))];
}

let showing = false;

export function initCloseGuard() {
  listen('app:close-requested', (w) => ask(w));
}

function lostText(w) {
  const bits = [];
  if (w.requests) bits.push(`${w.requests.toLocaleString()} request${w.requests === 1 ? '' : 's'}`);
  if (w.issues) bits.push(`${w.issues.toLocaleString()} issue${w.issues === 1 ? '' : 's'}`);
  bits.push(...describeParts(w.parts));
  return bits.length > 1 ? `${bits.slice(0, -1).join(', ')} and ${bits[bits.length - 1]}` : bits[0] || 'unsaved work';
}

function ask(w) {
  invoke('app_close_shown').catch(() => {});
  if (showing) return; // already asking (the user pressed close again)
  showing = true;
  let decided = false;
  const canSave = featureOn('projects');
  const close = modal({
    title: 'Save this temporary project before closing?',
    width: 560,
    body: h('div', { class: 'cg-body' },
      h('p', {}, 'It holds ', h('b', {}, lostText(w)), '. A temporary project is deleted when Belchy closes.'),
      canSave ? null : h('p', { class: 'faint' }, 'Saving projects needs an edition with saved projects (MongoDB).')),
    actions: [
      { label: 'Cancel', action: (c) => c() },
      { label: 'Close anyway', cls: 'danger ghost', action: (c) => { decided = true; c(); invoke('app_close_now').catch(() => {}); } },
      { label: 'Save to a project…', cls: canSave ? 'primary' : 'primary disabled', action: (c) => { if (!canSave) return; decided = true; c(); saveDialog(w); } },
    ],
    onClose: () => {
      showing = false;
      if (!decided) invoke('app_close_cancel').catch(() => {});
    },
  });
  void close;
}

async function saveDialog(w) {
  showing = true;
  let done = false;
  const stamp = new Date().toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' });
  const nameIn = h('input', { class: 'input', spellcheck: 'false', value: `Temporary project ${stamp}` });
  const uriIn = h('input', { class: 'input mono', spellcheck: 'false', placeholder: 'mongodb://127.0.0.1:27017' });
  const status = h('div', { class: 'cg-status faint' }, 'Checking MongoDB…');
  const err = h('div', { class: 'cg-err', hidden: true });
  let saveBtn = null;
  const check = async () => {
    status.textContent = 'Connecting…';
    status.className = 'cg-status faint';
    try {
      const l = await invoke('project_list', { uri: uriIn.value.trim() || null });
      if (!uriIn.value.trim()) uriIn.value = l.uri;
      status.textContent = l.connected ? `Connected · ${l.projects.length} project${l.projects.length === 1 ? '' : 's'}` : (l.error || 'Not connected');
      status.className = 'cg-status ' + (l.connected ? 'ok' : 'bad');
    } catch (e) {
      status.textContent = String(e);
      status.className = 'cg-status bad';
    }
  };
  uriIn.addEventListener('change', check);
  const save = async (c) => {
    const name = nameIn.value.trim();
    if (!name) { nameIn.focus(); return; }
    err.hidden = true;
    saveBtn = saveBtn || document.querySelector('.cg-save-btn');
    saveBtn?.classList.add('busy');
    try {
      await flushProjectStore(); // the tools' last changes go with it
      await invoke('project_save_as', { uri: uriIn.value.trim(), name });
      done = true;
      toast(`Saved as “${name}”`, 'ok', 2500);
      c();
      await invoke('app_close_now');
    } catch (e) {
      err.textContent = String(e);
      err.hidden = false;
    } finally {
      saveBtn?.classList.remove('busy');
    }
  };
  modal({
    title: 'Save to a project',
    width: 560,
    body: h('div', { class: 'cg-body' },
      h('p', { class: 'faint' }, `${lostText(w)} — saved into a new MongoDB project, then Belchy closes. Open it later from the project chooser.`),
      h('label', { class: 'cg-field' }, h('span', {}, 'Project name'), nameIn),
      h('label', { class: 'cg-field' }, h('span', {}, 'MongoDB'), uriIn),
      status, err),
    actions: [
      { label: 'Cancel', action: (c) => c() },
      { label: 'Save and close', cls: 'primary cg-save-btn', action: save },
    ],
    onClose: () => {
      showing = false;
      if (!done) invoke('app_close_cancel').catch(() => {});
    },
  });
  nameIn.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); document.querySelector('.cg-save-btn')?.click(); } });
  setTimeout(() => { nameIn.focus(); nameIn.select(); }, 50);
  check();
}
