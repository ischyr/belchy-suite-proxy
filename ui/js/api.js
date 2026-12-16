// Thin wrapper around the Tauri global API (withGlobalTauri: true).
const T = window.__TAURI__;

export function invoke(cmd, args = {}) {
  return T.core.invoke(cmd, args);
}

/** URL of a document served by one of the app's custom URI schemes (platform-specific form). */
export function schemeUrl(scheme, path) {
  return T.core.convertFileSrc(path, scheme);
}

export function listen(event, cb) {
  return T.event.listen(event, (e) => cb(e.payload));
}
