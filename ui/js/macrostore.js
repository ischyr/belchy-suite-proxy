// Macros belong to the project (MongoDB for disk projects), like Repeater tabs and Intruder config.
// Shape (sent to the backend as-is, see src-tauri/src/macros.rs):
//   { id, name, requests: [{ id, name, target, text, extract: [{ var, pattern, scope }], before, after }],
//     steps: [{ requests: [requestId…], repeat }], loops, cookie_jar, update_cl, stop_on_error, delay_ms }
import { pget, pset } from './pstore.js';
import { emit } from './store.js';
import { hookFor, sessionVars } from './customactions.js';

let data = null;

export const uid = (p) => p + Math.random().toString(36).slice(2, 9) + Date.now().toString(36).slice(-3);

export function blankMacro(name = 'Macro 1') {
  return { id: uid('m'), name, requests: [], steps: [], loops: 1, cookie_jar: true, update_cl: true, stop_on_error: false, delay_ms: 0 };
}

function load() {
  if (data) return data;
  const saved = pget('macros', null);
  data = saved && Array.isArray(saved.list) ? saved : { list: [], active: null };
  for (const m of data.list) {
    m.requests ||= [];
    m.steps ||= [];
    for (const r of m.requests) r.extract ||= [];
  }
  return data;
}

export function allMacros() {
  return load().list;
}

export function getMacro(id) {
  return load().list.find((m) => m.id === id) || null;
}

export function activeMacroId() {
  return load().active;
}

export function setActiveMacro(id) {
  load().active = id;
  saveMacros(false);
}

/** Persists the macros (debounced by pstore) and tells other tools (Intruder) about the change. */
export function saveMacros(notify = true) {
  pset('macros', load());
  if (notify) emit('macros-changed');
}

/** Requests one run of a macro sends. */
export function macroTotal(m) {
  const per = m.steps.reduce((n, s) => n + (Math.max(0, +s.repeat || 0) * s.requests.length), 0);
  return per * Math.max(1, +m.loops || 1);
}

/** The definition sent to the backend (drops UI-only fields, normalises numbers). */
export function macroDef(m) {
  return {
    name: m.name,
    requests: m.requests.map((r) => ({ id: r.id, name: r.name, target: r.target, text: r.text, extract: (r.extract || []).filter((x) => x.var && x.pattern), before: hookFor(r.before), after: hookFor(r.after) })),
    steps: m.steps.filter((s) => s.requests.length).map((s) => ({ requests: s.requests, repeat: Math.max(0, Math.floor(+s.repeat || 0)) })),
    loops: Math.max(1, Math.floor(+m.loops || 1)),
    cookie_jar: !!m.cookie_jar,
    update_cl: m.update_cl !== false,
    stop_on_error: !!m.stop_on_error,
    delay_ms: Math.max(0, Math.floor(+m.delay_ms || 0)),
    vars: sessionVars(),
  };
}
