// Project-scoped UI state (Repeater tabs, Intruder config…), saved in the project's
// MongoDB database through the backend key/value store. Temporary projects keep it in memory.
import { invoke } from './api.js';

let data = {};
const timers = new Map();
// Pages save their state as they start, even when it is just their defaults (an example Repeater
// tab, empty Intruder settings). Those startup writes stay local: a project — and a temporary
// project's crash journal — only gets a key once its value really changes.
let startup = false;
const baseline = new Map();

/** On while the pages initialise (app start), then off. */
export function pstoreStartup(on) {
  startup = on;
}

export async function loadProjectStore() {
  baseline.clear();
  try {
    data = await invoke('project_kv_all');
  } catch {
    data = {};
  }
}

export function pget(key, fallback) {
  if (key in data) {
    try {
      return JSON.parse(data[key]);
    } catch {
      /* fall through */
    }
  }
  return fallback;
}

function send(key) {
  timers.delete(key);
  return invoke('project_kv_set', { key, value: data[key] }).catch(() => {});
}

export function pset(key, value) {
  const json = JSON.stringify(value);
  if (!(key in data) || baseline.has(key)) {
    if (startup) {
      // a default (or a page settling its defaults, e.g. picking its first macro) while it
      // starts: not project data yet
      baseline.set(key, json);
      data[key] = json;
      return;
    }
    if (baseline.get(key) === json) return; // still the startup default
    baseline.delete(key);
  }
  data[key] = json;
  clearTimeout(timers.get(key));
  timers.set(key, setTimeout(() => send(key), 150));
}

const flushHooks = [];
/** Pages that batch their own saves (Repeater waits for a pause in typing) register a hook that
 *  writes them through, so a project switch, close or reload doesn't lose the last change. */
export function onProjectFlush(fn) {
  flushHooks.push(fn);
}

/** Sends pending writes immediately (before switching project / reloading). */
export async function flushProjectStore() {
  for (const fn of flushHooks) try { fn(); } catch { /* still flush the rest */ }
  const keys = [...timers.keys()];
  keys.forEach((k) => clearTimeout(timers.get(k)));
  await Promise.all(keys.map(send));
}
