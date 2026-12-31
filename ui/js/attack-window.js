// Entry point of the separate Intruder attack window (attack.html).
import { invoke, listen } from './api.js';
import { hydrateIcons } from './icons.js';
import { toast, originOf, installChromeGuards } from './util.js';
import { initThemedSelects } from './select.js';
import { createAttackResults } from './attackresults.js';
import { initTheme } from './theme.js';
import { initCaptcha } from './captcha.js';
import { initExplainKey } from './explainblock.js';
import { loadLicense } from './edition.js';
import { initPrivacy } from './privacy.js';

const T = window.__TAURI__;
const id = window.__ATTACK_ID__;

/** Forward "send to …" actions to the main window, which owns Repeater/Comparer/Decoder. */
function send(kind, payload) {
  T.event.emit('ui:send', { kind, ...payload });
  if (kind === 'explain') return toast('The explanation opens in the main window', 'ok', 2600);
  if (kind === 'finding') return toast('Name the finding in the main window', 'ok', 3000);
  if (kind === 'compare') return toast('The comparison opens in the main window', 'ok', 2600);
  toast(`Sent to ${kind[0].toUpperCase() + kind.slice(1)} in the main window`, 'ok', 2200);
}

async function saveText(name, content) {
  try {
    const path = await invoke('save_text', { name, content });
    if (path) toast('Saved ' + path, 'ok', 4500);
  } catch (e) {
    toast('Save failed: ' + e, 'error');
  }
}

let target = null;

async function main() {
  initPrivacy(() => ({ hosts: target ? [target.host] : [] }), { quiet: true });
  initTheme(); // follows the main window's appearance setting (shared storage)
  hydrateIcons();
  initCaptcha({ notify: false });
  await loadLicense();
  initExplainKey(() => toast('Select a result first', 'info', 2200));
  const results = createAttackResults({ send, saveText, storePrefix: 'win' });
  document.getElementById('attack-root').append(results.el);

  // Subscribe before fetching the snapshot so no progress event is missed.
  const early = [];
  let attack = null;
  await listen('intruder:progress', (p) => {
    if (p.id !== id) return;
    if (!attack) {
      early.push(p);
      return;
    }
    apply(p);
  });

  const seen = new Set();
  function apply(p) {
    for (const r of p.rows) {
      if (seen.has(r.idx)) continue;
      seen.add(r.idx);
      attack.rows.push({ ...r, id: r.idx });
    }
    attack.done = Math.max(attack.done, p.done, attack.rows.length);
    if (p.finished && !attack.finished) {
      attack.finished = true;
      // (the desktop notification comes from the backend — notify.rs — for every attack)
    }
    results.refresh();
  }

  const info = await invoke('intruder_info', { id });
  if (!info) {
    document.getElementById('attack-name').textContent = 'Attack not found';
    return;
  }
  target = info.target;
  attack = { ...info, rows: [] };
  for (const r of info.rows) {
    seen.add(r.idx);
    attack.rows.push({ ...r, id: r.idx });
  }
  document.getElementById('attack-name').textContent = info.name;
  document.getElementById('attack-target').textContent = originOf(info.target);
  results.setAttack(attack);
  early.forEach(apply);
}

// keyboard: block webview reload/print/find; no native context menu outside text fields
addEventListener('keydown', (e) => {
  const k = e.key.toLowerCase();
  if (e.key === 'F5' || ((e.ctrlKey || e.metaKey) && ['r', 'p', 'f', 'g', 'u', 'j'].includes(k))) e.preventDefault();
});
installChromeGuards();
initThemedSelects();

main().catch((e) => toast(String(e), 'error', 10000));
