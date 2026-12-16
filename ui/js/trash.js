// Trash for history deletions: the Undo toast after every delete / clear, Ctrl+Z for the last one,
// and the Trash dialog (restore, delete for good, empty).
import { h, toast, modal, confirmDialog, isTextField } from './util.js';
import { icon } from './icons.js';
import { invoke, listen } from './api.js';

const plural = (n, w) => `${n.toLocaleString()} ${w}${n === 1 ? '' : 's'}`;

function when(ms) {
  const s = Math.round((Date.now() - ms) / 1000);
  if (s < 60) return 'just now';
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < 86400) return `${Math.round(s / 3600)} h ago`;
  return new Date(ms).toLocaleString();
}

export async function restore(id = null) {
  try {
    const n = await invoke('trash_restore', { id });
    toast(`Restored ${plural(n, 'request')} to History`, 'ok', 3000);
    return n;
  } catch (e) {
    toast(String(e), String(e).includes('Nothing to undo') ? 'info' : 'error', 3000);
    return 0;
  }
}

/** Wires the Undo toast (after any deletion) and Ctrl+Z. Call once at startup. */
export function initTrash() {
  listen('trash:added', (b) => {
    const what = b.kind === 'clear' ? `Cleared History — ${plural(b.count, 'request')} moved to the trash` : `${plural(b.count, 'request')} moved to the trash`;
    toast(what, 'ok', 8000, { label: 'Undo', onClick: () => restore(b.id) });
  });
  addEventListener('keydown', (e) => {
    if (!(e.ctrlKey || e.metaKey) || e.shiftKey || e.altKey || e.key.toLowerCase() !== 'z') return;
    const a = document.activeElement;
    // text fields and editors keep their own undo
    if (isTextField(a) || a?.isContentEditable || document.querySelector('.modal-overlay, .pc-overlay')) return;
    e.preventDefault();
    restore(null);
  });
}

/** The Trash dialog for the current project. */
export async function openTrash() {
  const body = h('div', { class: 'tr-body' });
  let close = () => {};
  async function render() {
    let list = [];
    try { list = await invoke('trash_list'); } catch (e) { toast(String(e), 'error'); }
    body.textContent = '';
    if (!list.length) {
      body.append(h('div', { class: 'tr-empty' }, 'The trash is empty. Deleted requests and cleared histories land here, so you can bring them back.'));
      return;
    }
    body.append(h('div', { class: 'tr-hint' }, 'Kept for this project — temporary projects empty their trash when closed; saved projects keep it for 7 days (last 20). Ctrl+Z restores the latest.'));
    for (const b of list) {
      const restoreBtn = h('button', { class: 'btn sm primary' }, 'Restore');
      restoreBtn.addEventListener('click', async () => { restoreBtn.disabled = true; await restore(b.id); render(); });
      const delBtn = h('button', { class: 'btn ghost sm icon', title: 'Delete for good', html: icon('trash') });
      delBtn.addEventListener('click', async () => {
        if (!(await confirmDialog('Delete for good?', `${plural(b.count, 'request')} will be gone permanently.`, { ok: 'Delete', danger: true }))) return;
        await invoke('trash_delete', { id: b.id });
        render();
      });
      body.append(h('div', { class: 'tr-row' },
        h('div', { class: 'tr-main' },
          h('div', {}, h('b', {}, plural(b.count, 'request')), ` · ${b.kind === 'clear' ? 'History cleared' : 'deleted'} · ${when(b.at)}`),
          h('div', { class: 'faint mono tr-hosts' }, b.hosts.join(', '))),
        delBtn, restoreBtn));
    }
  }
  await render();
  modal({
    title: 'Trash',
    body,
    width: 640,
    actions: [
      { label: 'Empty trash', cls: 'ghost danger', action: async () => {
        if (await confirmDialog('Empty the trash?', 'Everything in it is deleted permanently.', { ok: 'Empty', danger: true })) { await invoke('trash_empty'); render(); }
      } },
      { label: 'Close', cls: 'primary', action: (c) => c() },
    ],
  });
}
