// Desktop notifications. The rules (on/off, per source, background only, minimum run length,
// merging bursts) live in the backend (notify.rs), which also watches the tools' own events —
// this only forwards the few notifications that start in the UI (e.g. a CAPTCHA pause).
import { invoke } from './api.js';

// a run must take at least this long before a "finished" toast is worth a desktop notification
export const NOTIFY_MIN_MS = 8000;

/** `source`: an id from notify.rs SOURCES (switchable in Settings › Notifications). */
export async function notifyDone(title, body, { source = 'captcha' } = {}) {
  try {
    await invoke('notify_send', { source, title, body });
  } catch {
    /* ignore */
  }
}

/** One-time move of the old per-browser on/off switch into the settings. */
export function legacyNotifyOff() {
  try {
    const off = localStorage.getItem('belchy.notify') === '0';
    localStorage.removeItem('belchy.notify');
    return off;
  } catch {
    return false;
  }
}
