// Opening / closing the floating intercept bar (floatbar.html) from the main window, and knowing
// whether it is open (the backend announces it: the bar has its own ✕, and the tray can toggle it).
import { invoke, listen } from './api.js';
import { store } from './util.js';
import { emit } from './store.js';

let open = false;

export const floatBarOpen = () => open;

export async function initFloatBar() {
  await listen('floatbar:state', (s) => { open = !!s.open; emit('floatbar', open); });
  open = await invoke('float_bar_is_open').catch(() => false);
  emit('floatbar', open);
}

/** Opens it where it was last dragged to (or top centre), or closes it. */
export function setFloatBar(want = !open) {
  const pos = store('float.pos', null);
  const at = Array.isArray(pos) && pos.length === 2 ? { x: Math.round(pos[0]), y: Math.round(pos[1]) } : {};
  return invoke('float_bar_set', { open: want, ...at });
}
