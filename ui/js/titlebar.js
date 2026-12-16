// Custom window title bar (the window is frameless — see tauri.conf.json "decorations": false).
// Dragging is handled by the data-tauri-drag-region attributes in index.html; here we just
// wire the min / maximize / close buttons to the Tauri window and keep the maximize icon in sync.
const T = window.__TAURI__;
const win = T && T.window ? T.window.getCurrentWindow() : null;

export function initTitlebar() {
  const bar = document.getElementById('titlebar');
  if (!bar) return;
  if (!win) {
    // running outside Tauri (e.g. a plain browser preview) — no native window to control
    bar.classList.add('tb-nonative');
    return;
  }
  document.getElementById('tb-min')?.addEventListener('click', () => win.minimize());
  document.getElementById('tb-max')?.addEventListener('click', () => win.toggleMaximize());
  document.getElementById('tb-close')?.addEventListener('click', async () => {
    // the tools' last changes reach the project first, so "save before closing?" sees them
    try { await (await import('./pstore.js')).flushProjectStore(); } catch { /* still close */ }
    win.close();
  });
  const sync = async () => {
    try {
      bar.classList.toggle('maximized', await win.isMaximized());
    } catch {
      /* ignore */
    }
  };
  sync();
  try {
    win.onResized(() => sync());
  } catch {
    /* ignore */
  }
}

export function setTitlebarTitle(text) {
  const el = document.getElementById('tb-title');
  if (el) el.textContent = text;
}
