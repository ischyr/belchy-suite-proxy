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

const still = window.matchMedia('(prefers-reduced-motion: reduce)');
let unlockRaf = 0;
let fade = null; // the change on its way; `waiting` until the new colours are in place

/**
 * Shows the chosen theme. A change is animated: the new colours spread from `from` (the element
 * that was clicked), or fade in when there is none (the OS or another window changed it).
 */
export function applyTheme(from = null) {
  const root = document.documentElement;
  if (root.getAttribute('data-theme') === effectiveTheme() || !document.startViewTransition || still.matches || document.hidden) {
    if (!fade?.waiting) flip();
    return;
  }
  if (fade?.waiting) return; // it reads the choice when it starts
  const r = from?.isConnected ? from.getBoundingClientRect() : null;
  const spread = !!(r && r.width);
  if (spread) {
    const x = r.left + r.width / 2;
    const y = r.top + r.height / 2;
    root.style.setProperty('--theme-x', `${x}px`);
    root.style.setProperty('--theme-y', `${y}px`);
    root.style.setProperty('--theme-far', `${Math.ceil(Math.hypot(Math.max(x, innerWidth - x), Math.max(y, innerHeight - y)))}px`);
  }
  root.classList.toggle('theme-spread', spread);
  root.classList.add('theme-anim');
  const mine = { waiting: true };
  fade = mine;
  const done = () => {
    if (fade !== mine) return; // a newer change took over
    fade = null;
    root.classList.remove('theme-anim', 'theme-spread');
    for (const p of ['--theme-x', '--theme-y', '--theme-far']) root.style.removeProperty(p);
  };
  const vt = document.startViewTransition(() => { mine.waiting = false; flip(); });
  vt.ready.catch(() => {}); // skipped (window hidden or resized): the colours changed anyway
  mine.over = vt.finished.then(done, done);
  mine.skip = () => vt.skipTransition();
}

/**
 * While the colours change, the page is a picture and every click lands on <html>. So a press (or
 * the wheel) ends the animation at once, and its click is passed on to what is under the pointer.
 */
function keepUsable() {
  const root = document.documentElement;
  let pressed = null;
  addEventListener('wheel', () => fade?.skip?.(), { capture: true, passive: true });
  addEventListener('pointerdown', (e) => {
    pressed = fade && e.target === root ? fade : null;
    pressed?.skip?.();
  }, true);
  addEventListener('click', async (e) => {
    const was = pressed;
    pressed = null;
    if (!was || e.target !== root) return;
    await was.over;
    const el = document.elementFromPoint(e.clientX, e.clientY);
    if (!el || el === root) return;
    el.closest('input, textarea, select, button, a[href], [tabindex]')?.focus({ preventScroll: true });
    el.dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true, view: window, detail: 1, clientX: e.clientX, clientY: e.clientY, ctrlKey: e.ctrlKey, shiftKey: e.shiftKey }));
  }, true);
}

function flip() {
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

export function setThemePref(pref, from = null) {
  try {
    localStorage.setItem(KEY, pref);
  } catch {
    /* ignore */
  }
  applyTheme(from);
}

/** Quick toggle (status bar): flips the currently visible theme. */
export function toggleTheme() {
  setThemePref(effectiveTheme() === 'dark' ? 'light' : 'dark', document.getElementById('sb-theme'));
}

export function onThemeChange(fn) {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

export function initTheme() {
  flip();
  keepUsable();
  media.addEventListener('change', () => getThemePref() === 'system' && applyTheme());
  // another Belchy window (e.g. an Intruder attack window) changed the theme
  addEventListener('storage', (e) => e.key === KEY && applyTheme());
}
