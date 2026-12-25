// "Explain this block": what is being explained. Collects the selected text of an editor with its
// surroundings, and finds the editor Alt+E (or the palette) is about. Shared by the main window and
// the Intruder attack window; the panel itself is explain.js.
import { toEditorText } from './util.js';
import { editorMenuOf } from './editor.js';

const AROUND = 12_000; // the backend hides session values first, then keeps the nearest few hundred characters
const MESSAGE = 2_000_000;
const REQUEST = 256 * 1024; // a bigger request (an upload) can't be edited by a next step

/** Cuts at a line / word edge, never inside a value the backend has to recognise to hide it. */
function cutAt(t, max) {
  if (t.length <= max) return t;
  const i = Math.max(t.lastIndexOf('\n', max), t.lastIndexOf(' ', max));
  return t.slice(0, i > max * 0.8 ? i : max);
}

/**
 * The block for the backend. kind: 'request' | 'response'; `message` the whole message as text,
 * `request` the request next steps edit, `whole` ignores the selection (hex view).
 */
export function blockOf(editor, { kind, message, request = null, target = null, whole = false }) {
  const s = whole ? { start: 0, end: 0, text: '' } : editor.selection();
  const has = !!s.text.trim();
  const shown = editor.displayValue;
  const req = request ? toEditorText(request) : null;
  return {
    kind,
    selection: has ? s.text : '',
    before: has ? shown.slice(Math.max(0, s.start - AROUND), s.start) : '',
    after: has ? shown.slice(s.end, s.end + AROUND) : '',
    message: cutAt(toEditorText(message || ''), MESSAGE),
    request: req && req.length <= REQUEST ? req : null,
    target: target || null,
  };
}

/** The block of a read-only message pane (createMessagePane). */
export function paneBlock(pane, { kind, target = null, request = null }) {
  const v = pane.current();
  if (!v) return null;
  return blockOf(pane.editor, {
    kind,
    message: v.pretty || v.raw,
    request: kind === 'request' ? v.raw : request || pane.requestText(),
    target,
    whole: !['pretty', 'raw'].includes(pane.mode()), // hex / render / JWT show something else than the text
  });
}

let last = null; // the message editor that had the focus last

const usable = (ta) => ta && ta.isConnected && !!ta.value.trim() && !!editorMenuOf(ta)
  && ta.checkVisibility({ visibilityProperty: true, opacityProperty: true, contentVisibilityAuto: true }) && ta.offsetWidth > 0;

/** Explains the selection of the message editor in use: the focused one, the last one, or the
 *  last message on the page (the response). False when no message is shown. */
export function explainFocused() {
  const ta = [document.activeElement, last].find((t) => t?.tagName === 'TEXTAREA' && usable(t))
    || [...document.querySelectorAll('textarea')].filter(usable).pop();
  if (!ta) return false;
  const r = ta.getBoundingClientRect();
  editorMenuOf(ta)({ explain: true, clientX: r.left + 20, clientY: r.top + 20, anchor: r });
  return true;
}

/** Alt+E anywhere. `none` runs when there is no message to explain. */
export function initExplainKey(none) {
  addEventListener('focusin', (e) => { if (e.target.tagName === 'TEXTAREA' && editorMenuOf(e.target)) last = e.target; });
  addEventListener('keydown', (e) => {
    if (!e.altKey || e.ctrlKey || e.metaKey || e.shiftKey || e.key.toLowerCase() !== 'e') return;
    if (document.querySelector('.modal-overlay, .gate-overlay, .pal-overlay, .pc-overlay')) return;
    e.preventDefault();
    if (!explainFocused()) none();
  });
}
