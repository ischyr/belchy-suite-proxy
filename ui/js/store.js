// Global client-side state + a tiny event bus between views.
const bus = new EventTarget();

export function on(name, fn) {
  const handler = (e) => fn(e.detail);
  bus.addEventListener(name, handler);
  return () => bus.removeEventListener(name, handler);
}

export function emit(name, detail) {
  bus.dispatchEvent(new CustomEvent(name, { detail }));
}

export const state = {
  rows: [], // history summaries, ascending id
  index: new Map(), // id -> index in rows
  minId: 0, // ignore rows below this id (after clear)
  settings: {
    listen_host: '127.0.0.1',
    listen_port: 8080,
    scope: [],
    intercept_in_scope_only: true,
    timeout_secs: 30,
  },
  status: null,
  intercept: false,
  interceptResponses: false,
  queue: [],
  stopRules: { only: false, list: [], passed: 0 }, // what Intercept stops (stoprules.js)
  ca: null,
  version: '',
  platform: 'windows', // 'windows' | 'linux' | 'macos'
  project: { kind: 'none', name: '' }, // { kind: 'temp' | 'mongo', name, db, uri }
  isRoot: false,
};

/** Upserts summaries; returns the list of ids that changed. */
export function upsertRows(list) {
  const changed = [];
  for (const r of list) {
    if (r.id < state.minId || deleted.has(r.id)) continue;
    const i = state.index.get(r.id);
    if (i === undefined) {
      state.index.set(r.id, state.rows.length);
      state.rows.push(r);
    } else {
      state.rows[i] = r;
    }
    changed.push(r.id);
  }
  return changed;
}

const deleted = new Set();

export function deleteRows(ids) {
  ids.forEach((id) => deleted.add(id));
  state.rows = state.rows.filter((r) => !deleted.has(r.id));
  state.index = new Map(state.rows.map((r, i) => [r.id, i]));
}

/** Rows back from the trash: they were deleted or cleared here, so new-row updates would skip them. */
export function restoreRows(list) {
  for (const r of list) {
    deleted.delete(r.id);
    if (r.id < state.minId) state.minId = r.id;
  }
  const have = new Set(list.map((r) => r.id));
  state.rows = [...state.rows.filter((r) => !have.has(r.id)), ...list].sort((a, b) => a.id - b.id);
  state.index = new Map(state.rows.map((r, i) => [r.id, i]));
}

export function isDeleted(id) {
  return deleted.has(id);
}

export function clearRows(nextId) {
  state.rows = [];
  state.index = new Map();
  state.minId = nextId;
}

export function rowById(id) {
  const i = state.index.get(id);
  return i === undefined ? null : state.rows[i];
}
