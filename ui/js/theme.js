// Appearance: "dark" (Charcoal), "light" (Daylight) or "system" (follow the OS).
// The choice is stored per user and shared by all Belchy windows.
const KEY = 'belchy.theme';
const media = window.matchMedia('(prefers-color-scheme: light)');
const listeners = new Set();

export function getThemePref() {
  try {
    return localStorage.getItem(KEY) || 'dark';
  } catch {
    return 'dark';
  }
}

export function effectiveTheme(pref = getThemePref()) {
  return pref === 'system' ? (media.matches ? 'light' : 'dark') : pref === 'light' ? 'light' : 'dark';
}

let unlockRaf = 0;

export function applyTheme() {
  const t = effectiveTheme();
  const root = document.documentElement;
  // Swap the whole palette in a single frame: suppress every CSS transition while the
  // `data-theme` attribute flips, so the UI repaints at once instead of in a staggered
  // wave of per-element colour animations (which is what reads as "laggy").
  const changing = root.getAttribute('data-theme') !== t;
  if (changing) {
    root.classList.add('theme-switching');
    root.setAttribute('data-theme', t);
    void root.offsetWidth; // commit the new colours with transitions off
    cancelAnimationFrame(unlockRaf);
    unlockRaf = requestAnimationFrame(() => {
      unlockRaf = requestAnimationFrame(() => root.classList.remove('theme-switching'));
    });
  }
  // native title bar / window chrome follows the theme
  try {
    window.__TAURI__.window.getCurrentWindow().setTheme(t).catch(() => {});
  } catch {
    /* not available */
  }
  listeners.forEach((fn) => fn(t));
}

export function setThemePref(pref) {
  try {
    localStorage.setItem(KEY, pref);
  } catch {
    /* ignore */
  }
  applyTheme();
}

/** Quick toggle (status bar): flips the currently visible theme. */
export function toggleTheme() {
  setThemePref(effectiveTheme() === 'dark' ? 'light' : 'dark');
}

export function onThemeChange(fn) {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

export function initTheme() {
  applyTheme();
  media.addEventListener('change', () => getThemePref() === 'system' && applyTheme());
  // another Belchy window (e.g. an Intruder attack window) changed the theme
  addEventListener('storage', (e) => e.key === KEY && applyTheme());
}
