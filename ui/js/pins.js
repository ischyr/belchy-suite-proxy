// Pinned requests: History ids starred by the user, kept with the project (they survive reloads
// and reopening the project) and shown in a strip above the History table, whatever the filters.
import { pget, pset } from './pstore.js';
import { emit } from './store.js';
import { toast } from './util.js';

const KEY = 'history.pins';
const MAX = 300;
let pins = null; // [{ id, at }] in pin order

function list() {
  if (!pins) pins = (pget(KEY, []) || []).filter((p) => p && Number.isFinite(p.id));
  return pins;
}

function commit() {
  pset(KEY, pins);
  emit('pins', pinnedIds());
}

/** Pinned history ids, in the order they were pinned. */
export function pinnedIds() {
  return list().map((p) => p.id);
}

export function isPinned(id) {
  return list().some((p) => p.id === id);
}

/** Pins or unpins several requests at once. */
export function setPinned(ids, on) {
  const have = new Set(pinnedIds());
  if (on) {
    const add = ids.filter((id) => !have.has(id));
    if (!add.length) return;
    if (have.size + add.length > MAX) return toast(`At most ${MAX} pinned requests — unpin some first`, 'warn');
    const at = Date.now();
    pins = [...list(), ...add.map((id) => ({ id, at }))];
  } else {
    const drop = new Set(ids);
    if (![...drop].some((id) => have.has(id))) return;
    pins = list().filter((p) => !drop.has(p.id));
  }
  commit();
}

export function togglePin(id) {
  const on = !isPinned(id);
  setPinned([id], on);
  return on;
}

/** Moves a pinned request to just before another (drag to reorder the strip). */
export function movePin(id, beforeId) {
  const l = list();
  const p = l.find((x) => x.id === id);
  if (!p || id === beforeId) return;
  const rest = l.filter((x) => x !== p);
  const i = beforeId == null ? rest.length : rest.findIndex((x) => x.id === beforeId);
  rest.splice(i < 0 ? rest.length : i, 0, p);
  pins = rest;
  commit();
}

/** Unpins everything; returns the old list so the caller can offer Undo. */
export function clearPins() {
  const old = list().slice();
  pins = [];
  commit();
  return old;
}

export function restorePins(old) {
  pins = old.slice();
  commit();
}
