// Evidence snapshots — render a response (as the browser showed it, or as a clean request/response
// evidence card) into a PNG attached to the finding. Used from Checks & Issues, History and the
// message viewers. The PNG lives in <data>/evidence/ (see snapshot.rs).
import { h, toast, modal, copyText } from './util.js';
import { iconEl } from './icons.js';
import { invoke } from './api.js';

const OPT_KEY = 'belchy.snapshot.opts';
const WIDTHS = [[1280, 'Desktop 1280'], [1440, 'Desktop 1440'], [1920, 'Full HD 1920'], [1024, 'Tablet 1024'], [390, 'Phone 390']];

function loadOpts() {
  try {
    const o = JSON.parse(localStorage.getItem(OPT_KEY) || '{}');
    return { mode: o.mode === 'http' ? 'http' : 'page', width: +o.width || 1280, full_page: o.full_page !== false, load_resources: o.load_resources !== false, caption: o.caption !== false };
  } catch {
    return { mode: 'page', width: 1280, full_page: true, load_resources: true, caption: true };
  }
}
function saveOpts(o) {
  try { localStorage.setItem(OPT_KEY, JSON.stringify({ mode: o.mode, width: o.width, full_page: o.full_page, load_resources: o.load_resources, caption: o.caption })); } catch { /* storage disabled */ }
}

async function pngUrl(id) {
  const b64 = await invoke('snapshot_png', { id });
  return 'data:image/png;base64,' + b64;
}

/** Copies the PNG to the clipboard as an image (falls back to the file path). */
export async function copySnapshotImage(snap) {
  try {
    const b64 = await invoke('snapshot_png', { id: snap.id });
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    await navigator.clipboard.write([new ClipboardItem({ 'image/png': new Blob([bytes], { type: 'image/png' }) })]);
    toast('Image copied — paste it into your report', 'ok', 2000);
  } catch {
    copyText(snap.file);
    toast('Could not copy the image itself — copied its file path instead', 'warn', 4000);
  }
}

export async function saveSnapshotAs(snap) {
  try {
    const p = await invoke('snapshot_save_as', { id: snap.id });
    if (p) toast(`Saved ${p}`, 'ok', 3000);
  } catch (e) {
    toast(String(e), 'error', 5000);
  }
}

function snapMeta(s) {
  return `${s.mode === 'page' ? 'Rendered page' : 'HTTP evidence'} · ${s.width}×${s.height} · ${Math.max(1, Math.round(s.bytes / 1024))} KB · ${new Date(s.time).toLocaleTimeString()}`;
}

function actionsRow(snap, { onDelete } = {}) {
  return h('div', { class: 'snap-actions' },
    h('button', { class: 'btn sm', onclick: () => copySnapshotImage(snap) }, iconEl('copy'), 'Copy image'),
    h('button', { class: 'btn sm', onclick: () => saveSnapshotAs(snap) }, iconEl('download'), 'Save as…'),
    h('button', { class: 'btn ghost sm', title: snap.file, onclick: () => { copyText(snap.file); toast('Path copied', 'ok', 1200); } }, 'Copy path'),
    h('button', { class: 'btn ghost sm', onclick: () => invoke('snapshot_open_folder').catch((e) => toast(String(e), 'error')) }, iconEl('folder'), 'Open folder'),
    onDelete ? h('div', { class: 'spacer' }) : null,
    onDelete ? h('button', { class: 'btn ghost sm danger', onclick: onDelete }, iconEl('trash'), 'Delete') : null);
}

/** Full-size preview of an existing snapshot. */
export async function previewSnapshot(snap, { onChange } = {}) {
  const img = h('img', { class: 'snap-img', alt: 'Snapshot' });
  const body = h('div', { class: 'snap-preview' },
    h('div', { class: 'snap-meta' }, h('span', { class: 'mono snap-url', title: snap.url }, snap.url), h('span', { class: 'snap-dim' }, snapMeta(snap))),
    snap.note ? h('div', { class: 'snap-note' }, snap.note) : null,
    h('div', { class: 'snap-frame' }, img));
  let close;
  body.append(actionsRow(snap, {
    onDelete: async () => {
      await invoke('snapshot_delete', { id: snap.id });
      toast('Snapshot deleted', 'ok', 1500);
      close();
      onChange?.();
    },
  }));
  close = modal({ title: snap.title || 'Evidence snapshot', body, width: 980 });
  try { img.src = await pngUrl(snap.id); } catch (e) { img.replaceWith(h('div', { class: 'snap-note' }, String(e))); }
}

/**
 * The capture dialog. `src` = { issueId?, entryId?, target?, request?, response?, title?,
 * highlight? }. Resolves with the new snapshot (or null when closed without capturing).
 */
export function openSnapshotDialog(src = {}) {
  return new Promise((resolve) => {
    const o = loadOpts();
    let result = null;
    let busy = false;
    const seg = h('div', { class: 'seg snap-mode' });
    const renderSeg = () => {
      seg.textContent = '';
      for (const [m, label, tip] of [['page', 'Rendered page', 'The response rendered as a browser shows it'], ['http', 'HTTP evidence', 'A clean card of the exact request and response — for APIs, JSON and header findings']]) {
        seg.append(h('button', { class: o.mode === m ? 'on' : '', title: tip, onclick: () => { o.mode = m; renderSeg(); pageOnly(); } }, label));
      }
    };
    const widthSel = h('select', { class: 'input sm', onchange: (e) => { o.width = +e.target.value; } },
      ...WIDTHS.map(([w, l]) => h('option', { value: w, selected: w === o.width }, l)));
    const chk = (key, label, title) => h('label', { class: 'grep-chk', title }, h('input', { type: 'checkbox', checked: o[key], onchange: (e) => { o[key] = e.target.checked; } }), label);
    const hlIn = h('input', { class: 'input sm mono', placeholder: 'Text to highlight (payload, marker…)', value: src.highlight || '', spellcheck: 'false' });
    const pageOpts = h('div', { class: 'snap-row' },
      chk('load_resources', 'Load page resources', 'Let the page fetch its CSS / images / scripts from the site (off = only what is inline)'),
      chk('caption', 'Caption bar', 'Add a bar with the method, URL, status and capture time above the page'));
    const pageOnly = () => { pageOpts.hidden = o.mode !== 'page'; };
    const status = h('div', { class: 'snap-status' });
    const out = h('div', { class: 'snap-out' });
    const capBtn = h('button', { class: 'btn primary', onclick: () => capture() }, iconEl('camera'), 'Capture');

    async function capture() {
      if (busy) return;
      busy = true;
      capBtn.disabled = true;
      out.textContent = '';
      status.className = 'snap-status';
      status.textContent = o.mode === 'page' ? 'Rendering the page in a headless browser…' : 'Rendering the evidence card…';
      saveOpts(o);
      const source = { issue_id: src.issueId ?? null, entry_id: src.entryId ?? null, target: src.target || null, request: src.request || null, response: src.response || null, title: src.title || null };
      const opts = { mode: o.mode, width: o.width, height: o.width <= 400 ? 844 : 800, full_page: o.full_page, highlight: hlIn.value.trim(), load_resources: o.load_resources, caption: o.caption };
      try {
        const snap = await invoke('snapshot_capture', { source, opts });
        result = snap;
        status.textContent = (src.issueId != null ? 'Attached to the finding · ' : 'Saved · ') + snapMeta(snap);
        status.className = 'snap-status ok';
        const img = h('img', { class: 'snap-img', alt: 'Snapshot' });
        out.append(snap.note ? h('div', { class: 'snap-note' }, snap.note) : '', h('div', { class: 'snap-frame' }, img), actionsRow(snap));
        img.src = await pngUrl(snap.id);
        capBtn.textContent = '';
        capBtn.append(iconEl('refresh'), 'Retake');
      } catch (e) {
        status.textContent = String(e);
        status.className = 'snap-status err';
      } finally {
        busy = false;
        capBtn.disabled = false;
      }
    }

    renderSeg();
    pageOnly();
    const body = h('div', { class: 'snap-dialog' },
      h('div', { class: 'snap-row' }, h('span', { class: 'snap-lab' }, 'Style'), seg, h('span', { class: 'snap-lab' }, 'Width'), widthSel,
        chk('full_page', 'Full page', 'Capture the whole page height (up to 12 000 px), not only the first screen')),
      h('div', { class: 'snap-row' }, h('span', { class: 'snap-lab' }, 'Highlight'), hlIn),
      pageOpts,
      h('div', { class: 'snap-row' }, capBtn, status),
      out);
    modal({ title: src.title ? `Evidence snapshot — ${src.title}` : 'Evidence snapshot', body, width: 980, onClose: () => resolve(result) });
  });
}

/** What to highlight for a finding's payload: a header-style payload ("X-Forwarded-Host: evil")
 * shows up on the page only as its value. */
export function highlightFor(payload) {
  const p = String(payload || '').trim();
  const m = /^[A-Za-z][A-Za-z0-9-]{0,63}:\s*(\S.*)$/.exec(p);
  return (m ? m[1] : p).slice(0, 200);
}

/**
 * The "Evidence" block of an issue: thumbnails of its snapshots + a capture button.
 * `ctx` = { issueId, title, highlight }.
 */
export function evidenceBlock(ctx) {
  const wrap = h('div', { class: 'iss-sec snap-evidence' });
  const grid = h('div', { class: 'snap-grid' });
  const head = h('div', { class: 'snap-ehead' },
    h('div', { class: 'iss-label' }, 'Evidence'),
    h('div', { class: 'spacer' }),
    h('button', { class: 'btn ghost sm', title: 'Render the response to a PNG and attach it to this finding', onclick: async () => { if (await openSnapshotDialog(ctx)) load(); } }, iconEl('camera'), 'Snapshot'));
  wrap.append(head, grid);
  async function load() {
    grid.textContent = '';
    let list = [];
    try { list = await invoke('snapshot_list', { issueId: ctx.issueId }); } catch { /* ignore */ }
    if (!list.length) {
      grid.append(h('div', { class: 'snap-empty' }, 'No snapshots yet — “Snapshot” renders the response into a PNG for the report.'));
      return;
    }
    for (const s of list) {
      const img = h('img', { alt: '' });
      grid.append(h('button', { class: 'snap-thumb', title: `${snapMeta(s)}\n${s.file}`, onclick: () => previewSnapshot(s, { onChange: load }) },
        img, h('span', { class: 'snap-tlabel' }, s.mode === 'page' ? 'page' : 'http')));
      pngUrl(s.id).then((u) => { img.src = u; }).catch(() => {});
    }
  }
  load();
  return wrap;
}
