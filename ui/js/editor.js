// Code editor = transparent <textarea> over a highlighted <pre>, plus a
// search-marks layer and a line-number gutter. Fast and dependency-free.
import { h, esc, debounce, fmtBytes, toEditorText, contextMenu, findReflections } from './util.js';
import { icon } from './icons.js';
import { fillNote, idle, busy } from './emptystate.js';
import { highlightHttp, highlightMarkers, highlightCode, LANGS, detectLang } from './highlight.js';
import { createJwtEditor, findJwt } from './jwteditor.js';
import { invoke, schemeUrl } from './api.js';
import { featureOn } from './edition.js';
import { openFindBar, expandReplacement } from './findbar.js';
import { trackEditor, textLine, textSizeItems } from './textsize.js';
import { sameTargets, sameChanged, sameOn, setSameOn } from './samevalue.js';
import { findSame } from './samematch.js';

// characters coloured per message; anything after this is shown as plain text
// (kept below the highlighter's body limit so the coloured part includes the body)

// "Show line endings" — a global toggle that reveals CR LF at each line break in the
// highlight layer only (the textarea keeps clean LF text, so copy/edit are unaffected).
// HTTP messages are CRLF on the wire; toEditorText() normalises them to LF for editing.
const EOL_SPAN = '<span class="ed-eol">␍␊</span>';
let eolShown = false;
try {
  eolShown = localStorage.getItem('belchy.eol') === '1';
} catch {
  /* ignore */
}
const eolListeners = new Set();
export function getShowEol() {
  return eolShown;
}
export function setShowEol(on) {
  eolShown = !!on;
  try {
    localStorage.setItem('belchy.eol', eolShown ? '1' : '0');
  } catch {
    /* ignore */
  }
  for (const fn of [...eolListeners]) fn();
}
/** Subscribe `fn` to line-ending-toggle changes; self-removes once `node` leaves the DOM. */
function onEolChange(fn, node) {
  let mounted = false;
  const wrapped = () => {
    if (node.isConnected) mounted = true;
    else if (mounted) {
      eolListeners.delete(wrapped);
      return;
    }
    fn();
  };
  eolListeners.add(wrapped);
  return wrapped;
}

function countLines(s) {
  let n = 1;
  let i = -1;
  while ((i = s.indexOf('\n', i + 1)) !== -1) n++;
  return n;
}

let measureCanvas;
function charWidth(el) {
  measureCanvas ||= document.createElement('canvas');
  const ctx = measureCanvas.getContext('2d');
  // the `font` shorthand is empty in WebKit's computed style, so build it from longhands
  const cs = getComputedStyle(el);
  ctx.font = `${cs.fontWeight} ${cs.fontSize} ${cs.fontFamily}`;
  return ctx.measureText('MMMMMMMMMM').width / 10;
}

// ---- big messages -------------------------------------------------------------------------------
// Texts this long render only the lines around the viewport in the colour / search / reflection
// layers and the gutter: typing and scrolling cost the same for 20 KB or 20 MB.
const VIRT_MIN = 24_000;
// lines drawn above and below the viewport (re-drawn when scrolling gets close to the edge)
const BUF_LINES = 120;
// a single line this long is left uncoloured (laying it out in a layer would cost as much as the text)
const PLAIN_LINE = 50_000;
// Messages this big fold their bulky parts (uploaded files, binary bodies, long base64 runs) into a
// compact {{blob:N · size · name}} marker. The editor keeps the content and hands out the full text
// (value, copy, selection); only the textarea holds the marker, so opening, switching tabs and
// typing stay instant.
const FOLD_MSG_MIN = 64 * 1024;
const FOLD_MIN = 16 * 1024;
const BLOB_RE = /\{\{blob:(\d+) · [^{}\n]*\}\}/g;

// textarea → its message menu, so Alt+E can ask the same menu to explain (explainblock.js)
const menuByTa = new WeakMap();
export const editorMenuOf = (ta) => menuByTa.get(ta) || null;

// Ctrl+H without the cursor in an editor: the page's (first) editable request
const edByEl = new WeakMap();
addEventListener('keydown', (e) => {
  if (e.defaultPrevented || !(e.ctrlKey || e.metaKey) || e.altKey || e.shiftKey || e.key.toLowerCase() !== 'h') return;
  e.preventDefault();
  if (document.querySelector('.modal-overlay')) return;
  const el = [...document.querySelectorAll('.ed')].find((x) => edByEl.has(x) && !edByEl.get(x).textarea.readOnly && x.getClientRects().length && (!x.checkVisibility || x.checkVisibility()));
  if (el) edByEl.get(el).openFind({ replace: true });
});

function looksBinary(s) {
  const n = Math.min(s.length, 8192);
  let bad = 0;
  for (let i = 0; i < n; i++) {
    const c = s.charCodeAt(i);
    if (c === 0xfffd || (c < 32 && c !== 9 && c !== 10 && c !== 13)) bad++;
  }
  return n > 0 && bad / n > 0.02;
}

/** [start, end] of the longest base64 / hex / URL-encoded run inside t[s, e). */
function longestRun(t, s, e) {
  let best = null;
  let rs = -1;
  for (let i = s; i <= e; i++) {
    const c = i < e ? t.charCodeAt(i) : 0;
    const ok = (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 43 || c === 47 || c === 61 || c === 95 || c === 45 || c === 37;
    if (ok) {
      if (rs < 0) rs = i;
    } else if (rs >= 0) {
      if (!best || i - rs > best[1] - best[0]) best = [rs, i];
      rs = -1;
    }
  }
  return best;
}

/**
 * Parts of an HTTP message worth folding, as [start, end, label]: multipart parts and binary bodies
 * of FOLD_MIN or more, and long encoded runs (base64 in JSON / XML). Readable text (a minified JSON
 * body, HTML) is never folded: it may be what you came to edit.
 */
let foldCache = { t: null, r: [] };
export function foldRanges(t) {
  if (t.length < FOLD_MSG_MIN) return [];
  // switching back to a tab folds the very same string again: remember the last answer
  if (t === foldCache.t) return foldCache.r;
  const r = scanFolds(t);
  foldCache = { t, r };
  return r;
}

function scanFolds(t) {
  if (!/^(\S+ \S+ HTTP\/[\d.]+|HTTP\/[\d.]+ \d{3})/.test(t)) return [];
  const cut = t.indexOf('\n\n');
  if (cut === -1) return [];
  const bs = cut + 2;
  const head = t.slice(0, cut);
  const ct = ((/^content-type:[ \t]*([^\n]*)/im.exec(head) || [])[1] || '').trim();
  const out = [];
  const bnd = /boundary=(?:"([^"]+)"|([^\s;]+))/i.exec(ct);
  if (/multipart\//i.test(ct) && bnd) {
    const delim = `--${bnd[1] || bnd[2]}`;
    let pos = t.indexOf(delim, bs);
    while (pos !== -1) {
      const lineEnd = t.indexOf('\n', pos);
      if (lineEnd === -1) break;
      let next = t.indexOf(`\n${delim}`, lineEnd);
      if (next === -1) next = t.length; // a truncated body: the last part runs to the end
      const hdrEnd = t.indexOf('\n\n', lineEnd + 1);
      if (hdrEnd !== -1 && hdrEnd < next && next - (hdrEnd + 2) >= FOLD_MIN) {
        const hdrs = t.slice(lineEnd + 1, hdrEnd);
        const file = (/filename="([^"]*)"/i.exec(hdrs) || [])[1];
        const name = (/\bname="([^"]*)"/i.exec(hdrs) || [])[1];
        const type = ((/^content-type:[ \t]*([^\n;]*)/im.exec(hdrs) || [])[1] || '').trim();
        out.push([hdrEnd + 2, next, file || name || type || 'part']);
      }
      if (next >= t.length) break;
      pos = next + 1;
    }
    return out;
  }
  if (t.length - bs >= FOLD_MIN && looksBinary(t.slice(bs, bs + 8192))) return [[bs, t.length, ct.split(';')[0].trim() || 'binary body']];
  let ls = bs;
  while (ls < t.length) {
    let le = t.indexOf('\n', ls);
    if (le === -1) le = t.length;
    if (le - ls >= FOLD_MIN) {
      const run = longestRun(t, ls, le);
      if (run && run[1] - run[0] >= FOLD_MIN) out.push([run[0], run[1], 'encoded data']);
    }
    ls = le + 1;
  }
  return out;
}

const blobLabel = (s) => String(s).replace(/[{}\n\r]/g, '').slice(0, 60);

/** Splits highlighter HTML into lines, closing and re-opening the tags a line break cuts through. */
function splitHtmlLines(html) {
  const out = [];
  const stack = []; // [openTag, name]
  let line = '';
  const re = /<[^>]*>|\n/g;
  let last = 0;
  let m;
  while ((m = re.exec(html))) {
    line += html.slice(last, m.index);
    last = re.lastIndex;
    const tok = m[0];
    if (tok === '\n') {
      for (let k = stack.length - 1; k >= 0; k--) line += `</${stack[k][1]}>`;
      out.push(line);
      line = stack.map((x) => x[0]).join('');
    } else {
      line += tok;
      if (tok[1] === '/') stack.pop();
      else if (!tok.endsWith('/>')) stack.push([tok, (/^<([a-zA-Z0-9]+)/.exec(tok) || [, 'span'])[1]]);
    }
  }
  line += html.slice(last);
  for (let k = stack.length - 1; k >= 0; k--) line += `</${stack[k][1]}>`;
  out.push(line);
  return out;
}

function countNewlines(s) {
  let n = 0;
  let i = -1;
  while ((i = s.indexOf('\n', i + 1)) !== -1) n++;
  return n;
}

/** Index of the first [pos, len] range that ends after `at` (ranges sorted by pos). */
function firstRangeAfter(ranges, at) {
  let lo = 0;
  let hi = ranges.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (ranges[mid][0] + ranges[mid][1] <= at) lo = mid + 1;
    else hi = mid;
  }
  return lo;
}

export function createEditor({ readOnly = false, mode = 'http', placeholder = '', onInput = null } = {}) {
  const gutter = h('pre', { class: 'ed-gutter' });
  // Each text layer is a content-sized <pre> (width: max-content) inside a pane-sized viewport that
  // does the scrolling. Resizing the pane (split drag, Inspector toggle) then only resizes the
  // viewport; the browser reuses the text's layout instead of re-laying out every line.
  const marks = h('pre', { class: 'ed-text ed-marks', 'aria-hidden': 'true' });
  const refl = h('pre', { class: 'ed-text ed-refl', 'aria-hidden': 'true' });
  const hl = h('pre', { class: 'ed-text ed-hl', 'aria-hidden': 'true' });
  const reflVp = h('div', { class: 'ed-layer' }, refl);
  const marksVp = h('div', { class: 'ed-layer' }, marks);
  const hlVp = h('div', { class: 'ed-layer' }, hl);
  const ta = h('textarea', {
    class: 'ed-ta',
    spellcheck: 'false',
    wrap: 'off',
    autocomplete: 'off',
    autocorrect: 'off',
    autocapitalize: 'off',
    placeholder,
  });
  ta.readOnly = readOnly;
  const code = h('div', { class: 'ed-code' }, reflVp, marksVp, hlVp, ta);
  const gutterWrap = h('div', { class: 'ed-gutter-wrap' }, gutter);
  const el = h('div', { class: 'ed' }, gutterWrap, code);

  let curMode = mode;
  let lang = 'auto'; // body language for colouring (HTML, JS, PHP, …)
  let lastLines = -1;
  let pending = false;
  // hits are [position, length] pairs (regex matches have varying lengths)
  const search = { term: '', regex: false, caseSensitive: false, hits: [], cur: -1, error: null };
  // reflection highlights: [pos, len, label] ranges where a request value is echoed back
  let reflRanges = [];
  // the value selected somewhere else on screen (samevalue.js); its layer is made when first needed
  let sameRanges = [];
  let sameAt = -1;
  let same = null;
  let sameVp = null;
  const sameListeners = [];
  const valueListeners = [];
  const searchListeners = [];
  // big texts: line offsets, the rendered window of lines, measured line height
  let starts = [0];
  let virt = false;
  let longLine = false;
  let win = null;
  let winLine = 0; // line height the window was drawn with
  let topLine = textLine();
  // folded parts: id → content (see FOLD_MSG_MIN)
  const blobs = new Map();
  let blobSeq = 0;

  const token = (id, len, label) => `{{blob:${id} · ${fmtBytes(len)} · ${blobLabel(label)}}}`;
  function fold(text) {
    const ranges = foldRanges(text);
    if (!ranges.length) return text;
    let out = '';
    let last = 0;
    for (const [s, e, label] of ranges) {
      const id = ++blobSeq;
      blobs.set(id, text.slice(s, e));
      out += text.slice(last, s) + token(id, e - s, label);
      last = e;
    }
    return out + text.slice(last);
  }
  function expand(d) {
    if (!blobs.size || d.indexOf('{{blob:') === -1) return d;
    return d.replace(BLOB_RE, (m, id) => (blobs.has(+id) ? blobs.get(+id) : m));
  }
  /** [start, end] of the fold markers in the textarea. */
  function tokenRanges() {
    const v = ta.value;
    const out = [];
    if (!blobs.size || v.indexOf('{{blob:') === -1) return out;
    BLOB_RE.lastIndex = 0;
    let m;
    while ((m = BLOB_RE.exec(v))) if (blobs.has(+m[1])) out.push([m.index, m.index + m[0].length]);
    return out;
  }

  const lineHeight = () => parseFloat(getComputedStyle(hl).lineHeight) || 19;
  const lineEnd = (line, v) => (line + 1 < starts.length ? starts[line + 1] - 1 : v.length);

  function render() {
    pending = false;
    const v = ta.value;
    // line offsets (one pass) — the window, the gutter and the long-line check use them
    const s = [0];
    let i = -1;
    longLine = false;
    let prev = 0;
    while ((i = v.indexOf('\n', i + 1)) !== -1) {
      if (i - prev > PLAIN_LINE) longLine = true;
      s.push(i + 1);
      prev = i + 1;
    }
    if (v.length - prev > PLAIN_LINE) longLine = true;
    starts = s;
    virt = v.length >= VIRT_MIN;
    if (virt) {
      win = null;
      renderWindow(true);
    } else renderFull(v);
    sync();
  }

  /** Small texts: every layer holds the whole text (simple, and cheap at this size). */
  function renderFull(v) {
    const plain = curMode === 'plain';
    el.classList.toggle('plain', plain);
    for (const layer of [hl, marks, refl, gutter, same]) {
      if (!layer) continue;
      layer.style.minWidth = '';
      layer.style.minHeight = '';
    }
    if (plain) hl.textContent = '';
    else {
      const html = curMode === 'markers' ? highlightMarkers(v, lang) : curMode.startsWith('code:') ? highlightCode(v, curMode.slice(5)) : highlightHttp(v, lang);
      // Reveal CR LF at each line break (display-only; the textarea text is untouched).
      hl.innerHTML = (eolShown ? html.replace(/\n/g, EOL_SPAN + '\n') : html) + '\n';
    }
    const lines = starts.length;
    if (lines !== lastLines) {
      lastLines = lines;
      const parts = new Array(lines);
      for (let k = 0; k < lines; k++) parts[k] = k + 1;
      gutter.textContent = parts.join('\n');
    }
    renderMarks();
    renderRefl();
    renderSame();
  }

  function visibleLines() {
    const h = lineHeight();
    const first = Math.max(0, Math.floor((ta.scrollTop - 10) / h));
    const last = Math.min(starts.length - 1, Math.ceil((ta.scrollTop + ta.clientHeight) / h));
    return [first, last];
  }

  /** Big texts: the layers hold only the lines around the viewport, below a spacer. */
  function renderWindow(force) {
    const [vf, vl] = visibleLines();
    if (!force && win && winLine === textLine() && vf >= win[0] + 10 && vl <= win[1] - 10) return; // still well inside
    winLine = textLine();
    const v = ta.value;
    const first = Math.max(0, vf - BUF_LINES);
    const last = Math.min(starts.length - 1, vl + BUF_LINES);
    win = [first, last];
    const spacer = `<div class="ed-vspace" style="height:${first * lineHeight()}px"></div>`;
    const plain = curMode === 'plain' || longLine;
    el.classList.toggle('plain', plain);
    hl.innerHTML = plain ? '' : spacer + windowHtml(v, first, last) + '\n';
    const nums = new Array(last - first + 1);
    for (let k = first; k <= last; k++) nums[k - first] = k + 1;
    gutter.innerHTML = spacer + nums.join('\n');
    lastLines = -1; // the small-text path rebuilds the gutter from scratch
    renderMarks();
    renderRefl();
    renderSame();
    // the layers must scroll exactly as far as the textarea, though they hold a fraction of it
    const w = `${ta.scrollWidth}px`;
    const hgt = `${ta.scrollHeight}px`;
    for (const layer of [hl, marks, refl, same]) {
      if (!layer) continue;
      layer.style.minWidth = w;
      layer.style.minHeight = hgt;
    }
    gutter.style.minHeight = hgt;
  }

  /** Coloured HTML of lines first…last. HTTP messages are coloured with their headers in front, so
   *  the body language (from Content-Type) is right even for a window deep inside the body. */
  function windowHtml(v, first, last) {
    const s = starts[first];
    const e = lineEnd(last, v);
    let lines;
    if (curMode === 'http' || curMode === 'markers') {
      const fn = curMode === 'markers' ? highlightMarkers : highlightHttp;
      const cut = v.indexOf('\n\n');
      if (cut === -1 || s <= cut + 2) lines = splitHtmlLines(fn(v.slice(0, e), lang)).slice(first);
      else {
        const prefix = v.slice(0, cut + 2);
        lines = splitHtmlLines(fn(prefix + v.slice(s, e), lang)).slice(countNewlines(prefix));
      }
    } else if (curMode.startsWith('code:')) lines = splitHtmlLines(highlightCode(v.slice(s, e), curMode.slice(5)));
    else lines = [esc(v.slice(s, e))];
    let html = lines.join(eolShown ? EOL_SPAN + '\n' : '\n');
    if (eolShown && e < v.length) html += EOL_SPAN;
    return html;
  }

  function schedule() {
    if (pending) return;
    pending = true;
    requestAnimationFrame(render);
  }

  // re-render when the global "show line endings" toggle flips
  onEolChange(schedule, el);

  // a new text size: the same line stays at the top; big texts redraw their window of lines
  let wasShown = false;
  trackEditor({
    visible: () => el.getClientRects().length > 0 && (!el.checkVisibility || el.checkVisibility()),
    gone: () => { if (el.isConnected) wasShown = true; return wasShown && !el.isConnected; },
    top: () => ta.scrollTop,
    resized(top) {
      const line = textLine();
      if (line === topLine) return;
      const old = topLine;
      topLine = line;
      if (top === null && !virt) return; // on another page: the style sheet did it all
      const y = top ?? ta.scrollTop;
      if (y > 0) ta.scrollTop = Math.max(0, 10 + ((y - 10) * line) / old);
      if (virt) renderWindow(true);
      sync();
    },
  });

  // The highlight / search-mark layers and the gutter follow the textarea by *scroll position*,
  // not CSS transforms: transformed (GPU-composited) text lands on half pixels at 125%/150%
  // display scaling and looks blurry. Scrolled text is painted normally and stays pixel-sharp.
  function sync() {
    const x = ta.scrollLeft;
    const y = ta.scrollTop;
    if (hlVp.scrollTop !== y) hlVp.scrollTop = y;
    if (hlVp.scrollLeft !== x) hlVp.scrollLeft = x;
    if (marksVp.scrollTop !== y) marksVp.scrollTop = y;
    if (marksVp.scrollLeft !== x) marksVp.scrollLeft = x;
    if (reflVp.scrollTop !== y) reflVp.scrollTop = y;
    if (reflVp.scrollLeft !== x) reflVp.scrollLeft = x;
    if (sameVp && sameRanges.length) {
      if (sameVp.scrollTop !== y) sameVp.scrollTop = y;
      if (sameVp.scrollLeft !== x) sameVp.scrollLeft = x;
    }
    if (gutterWrap.scrollTop !== y) gutterWrap.scrollTop = y;
  }

  /** The text span a layer covers: everything, or the rendered window (with its spacer). */
  function layerSpan(v) {
    if (!virt || !win) return [0, v.length, ''];
    return [starts[win[0]], lineEnd(win[1], v), `<div class="ed-vspace" style="height:${win[0] * lineHeight()}px"></div>`];
  }

  function rangesHtml(ranges, open) {
    const v = ta.value;
    const [s, e, spacer] = layerSpan(v);
    let out = spacer;
    let last = s;
    for (let i = firstRangeAfter(ranges, s); i < ranges.length && ranges[i][0] < e; i++) {
      const [pos, len] = ranges[i];
      const a = Math.max(pos, last);
      const b = Math.min(pos + len, e);
      if (b <= a) continue;
      out += `${esc(v.slice(last, a))}${open(ranges[i], i)}${esc(v.slice(a, b))}</mark>`;
      last = b;
    }
    return `${out}${esc(v.slice(last, e))}\n`;
  }

  function renderRefl() {
    if (!reflRanges.length) {
      refl.textContent = '';
      return;
    }
    const v = ta.value;
    // drop overlaps / stale ranges
    const clean = [];
    let end = 0;
    for (const r of reflRanges) if (r[0] >= end && r[0] <= v.length) { clean.push(r); end = r[0] + r[1]; }
    refl.innerHTML = rangesHtml(clean, (r) => `<mark class="refl" title="${('reflected: ' + (r[2] || '')).replace(/"/g, '&quot;')}">`);
    sync();
  }

  function renderSame() {
    if (!sameRanges.length) {
      if (same) same.textContent = '';
      return;
    }
    if (!same) {
      same = h('pre', { class: 'ed-text ed-same', 'aria-hidden': 'true' });
      sameVp = h('div', { class: 'ed-layer' }, same);
      code.prepend(sameVp);
    }
    if (virt) {
      same.style.minWidth = `${ta.scrollWidth}px`;
      same.style.minHeight = `${ta.scrollHeight}px`;
    }
    same.innerHTML = rangesHtml(sameRanges, (r, i) => `<mark class="${i === sameAt ? 'cur' : ''}">`);
    sync();
  }

  function setSameRanges(r) {
    if (!r.length && !sameRanges.length) return;
    sameRanges = r;
    sameAt = -1;
    renderSame();
    for (const fn of sameListeners) fn(r.length);
  }

  function renderMarks() {
    if (!search.term || !search.hits.length) {
      marks.textContent = '';
      return;
    }
    marks.innerHTML = rangesHtml(search.hits, (r, i) => `<mark class="${i === search.cur ? 'cur' : ''}">`);
    sync(); // the layer only becomes scrollable once it has content
  }

  function computeHits() {
    search.hits = [];
    search.error = null;
    const t = search.term;
    if (!t) return;
    const v = ta.value;
    if (search.regex) {
      let re;
      try {
        re = new RegExp(t, search.caseSensitive ? 'gm' : 'gim');
      } catch {
        search.error = 'Invalid regex';
        return;
      }
      let m;
      while ((m = re.exec(v)) && search.hits.length < 10000) {
        if (!m[0].length) {
          re.lastIndex++;
          continue;
        }
        search.hits.push([m.index, m[0].length]);
      }
    } else {
      const hay = search.caseSensitive ? v : v.toLowerCase();
      const needle = search.caseSensitive ? t : t.toLowerCase();
      let i = hay.indexOf(needle);
      while (i !== -1 && search.hits.length < 10000) {
        search.hits.push([i, needle.length]);
        i = hay.indexOf(needle, i + needle.length);
      }
    }
    if (search.cur >= search.hits.length) search.cur = search.hits.length - 1;
    if (search.cur < 0 && search.hits.length) search.cur = 0;
  }

  function scrollToPos(pos) {
    const v = ta.value;
    const line = countLines(v.slice(0, pos)) - 1;
    const col = pos - (v.lastIndexOf('\n', pos - 1) + 1);
    const lh = parseFloat(getComputedStyle(ta).lineHeight) || 19;
    // only move when the match is off-screen (or hugging an edge): re-centring an already
    // visible match just hides the first lines of short messages
    const top = line * lh;
    if (top < ta.scrollTop + lh * 0.5 || top > ta.scrollTop + ta.clientHeight - lh * 2) ta.scrollTop = Math.max(0, top - ta.clientHeight / 3);
    const x = col * charWidth(ta);
    if (x < ta.scrollLeft || x > ta.scrollLeft + ta.clientWidth - 60) ta.scrollLeft = Math.max(0, x - ta.clientWidth / 2);
    if (virt) renderWindow(false);
    sync();
  }

  ta.addEventListener('scroll', () => {
    if (virt) renderWindow(false);
    sync();
  });
  // a taller pane shows more lines than the rendered window
  new ResizeObserver(() => { if (virt) renderWindow(false); }).observe(ta);
  ta.addEventListener('input', () => {
    if (search.term) computeHits();
    if (sameRanges.length) { sameRanges = []; for (const fn of sameListeners) fn(0); } // places move while typing
    sameChanged();
    schedule();
    onInput && onInput(expand(ta.value));
  });
  ta.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey && /^[fh]$/i.test(e.key)) {
      e.preventDefault();
      api.openFind({ replace: e.key.toLowerCase() === 'h' });
      return;
    }
    if (e.key === 'Tab' && !ta.readOnly && !e.ctrlKey) {
      e.preventDefault();
      document.execCommand('insertText', false, '\t');
    }
  });

  // A fold marker is one unit: Backspace / Delete remove it whole, typing inside it lands after it,
  // and a selection that cuts through it is widened to cover it.
  ta.addEventListener('beforeinput', (e) => {
    if (!blobs.size || ta.readOnly) return;
    const t = e.inputType || '';
    if (t === 'historyUndo' || t === 'historyRedo') return;
    const toks = tokenRanges();
    if (!toks.length) return;
    const s = ta.selectionStart;
    const en = ta.selectionEnd;
    const del = t.startsWith('delete');
    if (s === en) {
      if (del) {
        const back = t.includes('Backward');
        const hit = toks.find(([a, b]) => (back ? s > a && s <= b : s >= a && s < b));
        if (!hit) return;
        e.preventDefault();
        ta.setSelectionRange(hit[0], hit[1]);
        document.execCommand('delete');
        return;
      }
      const inside = toks.find(([a, b]) => s > a && s < b);
      if (!inside) return;
      e.preventDefault();
      ta.setSelectionRange(inside[1], inside[1]);
      document.execCommand('insertText', false, e.data != null ? e.data : '\n');
      return;
    }
    let ns = s;
    let ne = en;
    for (const [a, b] of toks) {
      if (s < b && en > a) {
        ns = Math.min(ns, a);
        ne = Math.max(ne, b);
      }
    }
    if (ns === s && ne === en) return;
    e.preventDefault();
    ta.setSelectionRange(ns, ne);
    if (del) document.execCommand('delete');
    else document.execCommand('insertText', false, e.data != null ? e.data : '');
  });
  // copy / cut hand out the real content of folded parts, not the marker
  const copyFull = (e) => {
    const { selectionStart: s, selectionEnd: en } = ta;
    if (s === en || !blobs.size) return false;
    const seg = ta.value.slice(s, en);
    const full = expand(seg);
    if (full === seg) return false;
    e.clipboardData.setData('text/plain', full);
    e.preventDefault();
    return true;
  };
  ta.addEventListener('copy', copyFull);
  ta.addEventListener('cut', (e) => { if (copyFull(e) && !ta.readOnly) document.execCommand('delete'); });
  // a big paste: a whole message is folded like a loaded one; a big snippet becomes one fold
  ta.addEventListener('paste', (e) => {
    if (ta.readOnly) return;
    const txt = e.clipboardData && e.clipboardData.getData('text/plain');
    if (!txt || txt.length < FOLD_MIN) return;
    e.preventDefault();
    const text = txt.replace(/\r\n/g, '\n');
    const whole = (ta.selectionStart === 0 && ta.selectionEnd === ta.value.length) || !ta.value.trim();
    if (whole) {
      api.value = text;
      ta.dispatchEvent(new Event('input'));
    } else {
      const id = ++blobSeq;
      blobs.set(id, text);
      document.execCommand('insertText', false, token(id, text.length, 'pasted'));
    }
  });

  /** One edit through the browser's editing pipeline, so a single Ctrl+Z takes it back. */
  function put(start, end, text) {
    const want = ta.value.slice(0, start) + text + ta.value.slice(end);
    const { scrollTop, scrollLeft } = ta;
    ta.focus({ preventScroll: true });
    ta.setSelectionRange(start, end);
    api.rawInsert = true; // not typing: "URL-encode as you type" stays out of it
    try {
      if (!(text ? document.execCommand('insertText', false, text) : document.execCommand('delete')) || ta.value !== want) {
        ta.value = want; // the window has no focus
        ta.dispatchEvent(new Event('input'));
      }
    } finally {
      api.rawInsert = false;
    }
    ta.scrollTop = scrollTop;
    ta.scrollLeft = scrollLeft;
  }

  /** Every match as [start, end, replacement], without the 10,000 limit of the highlights. */
  function replacements(repl) {
    const v = ta.value;
    const out = [];
    if (!search.term || search.error) return out;
    if (search.regex) {
      const re = new RegExp(search.term, search.caseSensitive ? 'gm' : 'gim');
      let m;
      while ((m = re.exec(v))) {
        if (!m[0].length) re.lastIndex++;
        else out.push([m.index, m.index + m[0].length, expandReplacement(repl, m)]);
      }
    } else {
      const hay = search.caseSensitive ? v : v.toLowerCase();
      const needle = search.caseSensitive ? search.term : search.term.toLowerCase();
      for (let i = hay.indexOf(needle); i !== -1; i = hay.indexOf(needle, i + needle.length)) out.push([i, i + needle.length, repl]);
    }
    return out;
  }

  const api = {
    el,
    textarea: ta,
    /** set by the pane that has its own search field: { focus(term) → false when it isn't visible } */
    footSearch: null,
    /** Ctrl+F: the pane's search field, or the find bar. Ctrl+H: the bar with the replace row. */
    openFind({ replace = false } = {}) {
      if (!replace || ta.readOnly) {
        const sel = ta.value.slice(ta.selectionStart, ta.selectionEnd);
        if (!el.classList.contains('has-find') && api.footSearch?.focus(sel.length <= 300 && !sel.includes('\n') ? sel : '')) return;
      }
      openFindBar(api, { replace });
    },
    onSearch: (fn) => searchListeners.push(fn),
    /** fn(n): how many other places show the selected value here */
    onSame: (fn) => sameListeners.push(fn),
    /** Goes to the next of them. */
    nextSame() {
      if (!sameRanges.length) return;
      sameAt = (sameAt + 1) % sameRanges.length;
      renderSame();
      scrollToPos(sameRanges[sameAt][0]);
    },
    /** Replaces the current match and moves to the next: 1, 0 (nothing to do) or 'folded'. */
    replaceMatch(repl) {
      const hit = search.hits[search.cur];
      if (ta.readOnly || !hit) return 0;
      if (tokenRanges().some(([a, b]) => hit[0] < b && hit[0] + hit[1] > a)) {
        api.nextMatch(1);
        return 'folded';
      }
      const r = replacements(repl).find((x) => x[0] === hit[0]);
      if (!r) return 0;
      put(r[0], r[1], r[2]);
      const next = search.hits.findIndex((x) => x[0] >= r[0] + r[2].length);
      search.cur = search.hits.length ? Math.max(0, next) : -1;
      renderMarks();
      if (search.cur >= 0) scrollToPos(search.hits[search.cur][0]);
      return 1;
    },
    /** Replaces every match in one step. Folded parts are left alone. */
    replaceMatches(repl) {
      if (ta.readOnly) return { done: 0, folded: 0 };
      const toks = tokenRanges();
      const found = replacements(repl);
      const list = found.filter(([s, e]) => !toks.some(([a, b]) => s < b && e > a));
      if (list.length) {
        const v = ta.value;
        const from = list[0][0];
        const to = list[list.length - 1][1];
        const out = [];
        let last = from;
        for (const [s, e, t] of list) {
          out.push(v.slice(last, s), t);
          last = e;
        }
        put(from, to, out.join(''));
      }
      return { done: list.length, folded: found.length - list.length };
    },
    /** the full text (folded parts expanded) */
    get value() {
      return expand(ta.value);
    },
    set value(v) {
      blobs.clear();
      ta.value = fold(v ?? '');
      ta.scrollTop = 0;
      ta.scrollLeft = 0;
      reflRanges = []; // positions are stale once the text changes; the caller re-sets them
      if (sameRanges.length) { sameRanges = []; for (const fn of sameListeners) fn(0); }
      sameChanged();
      if (search.term) computeHits();
      render();
      valueListeners.forEach((f) => f());
    },
    /** the text as shown, with fold markers: the coordinates of selection() / replaceRange() */
    get displayValue() {
      return ta.value;
    },
    /** whether parts of the text are folded */
    hasFolds: () => tokenRanges().length > 0,
    /** called whenever the whole text is replaced programmatically */
    onValueSet: (fn) => valueListeners.push(fn),
    setReadOnly(ro) {
      ta.readOnly = ro;
    },
    setMode(m) {
      if (m !== curMode) {
        curMode = m;
        schedule();
      }
    },
    /** body language used for colouring: auto | html | xml | json | js | css | php | form | plain */
    setLang(l) {
      if (l !== lang) {
        lang = l || 'auto';
        schedule();
      }
    },
    refresh: schedule,
    focus: () => ta.focus(),
    /** opts: { regex, caseSensitive, scroll (default true) } */
    setSearch(term, { regex, caseSensitive, scroll = true, from = null } = {}) {
      search.term = term || '';
      if (regex !== undefined) search.regex = !!regex;
      if (caseSensitive !== undefined) search.caseSensitive = !!caseSensitive;
      search.cur = 0;
      computeHits();
      if (!search.hits.length) search.cur = -1;
      else if (from) search.cur = Math.max(0, search.hits.findIndex((x) => x[0] >= from)); // the next one from the cursor
      renderMarks();
      if (scroll && search.cur >= 0) scrollToPos(search.hits[search.cur][0]);
      for (const fn of searchListeners) fn(search);
      return search.hits.length;
    },
    nextMatch(dir = 1) {
      const n = search.hits.length;
      if (!n) return;
      search.cur = (search.cur + dir + n) % n;
      renderMarks();
      scrollToPos(search.hits[search.cur][0]);
    },
    searchState: () => ({ term: search.term, regex: search.regex, caseSensitive: search.caseSensitive, total: search.hits.length, cur: search.cur, error: search.error }),
    /** highlight [pos, len, label] ranges (displayValue positions) where request input is echoed */
    setReflections(ranges) {
      reflRanges = (ranges || []).slice().sort((a, b) => a[0] - b[0]);
      renderRefl();
    },
    /** start / end in displayValue coordinates; text with folded parts expanded */
    selection() {
      const { selectionStart: start, selectionEnd: end } = ta;
      return { start, end, text: expand(ta.value.slice(start, end)) };
    },
    /** Replaces a range (displayValue coordinates) through the browser's editing pipeline so
     *  Ctrl+Z works. A big replacement is folded. */
    replaceRange(start, end, text) {
      if (ta.readOnly) return;
      let t = text;
      if (t.length >= FOLD_MIN) {
        const id = ++blobSeq;
        blobs.set(id, t);
        t = token(id, t.length, 'data');
      }
      ta.focus();
      ta.setSelectionRange(start, end);
      api.rawInsert = true;
      document.execCommand('insertText', false, t);
      api.rawInsert = false;
    },
    /** Replaces the whole text but keeps undo history. */
    setValueUndoable(v) {
      if (ta.readOnly) {
        api.value = v;
        return;
      }
      const d = fold(v ?? '');
      const top = ta.scrollTop;
      ta.focus();
      ta.select();
      // insertText keeps Ctrl+Z working, but silently does nothing when the window isn't focused
      // (e.g. an async extension transform finishing in the background): fall back to a plain set.
      const ok = document.execCommand('insertText', false, d);
      if (!ok || ta.value !== d) {
        api.value = v;
        ta.dispatchEvent(new Event('input')); // same notifications as typing (persist, onInput)
      }
      ta.scrollTop = top;
      ta.setSelectionRange(0, 0);
    },
    onContextMenu(fn) {
      menuByTa.set(ta, fn);
      ta.addEventListener('contextmenu', (e) => {
        e.preventDefault();
        e.stopPropagation();
        fn(e);
      });
    },
    /** Wraps the current selection (Intruder "Add §"). Keeps undo history. */
    wrapSelection(open, close) {
      const { selectionStart: s, selectionEnd: e } = ta;
      ta.focus();
      ta.setSelectionRange(s, e);
      document.execCommand('insertText', false, open + ta.value.slice(s, e) + close);
    },
  };
  edByEl.set(el, api);
  sameTargets.set(el, { set: (spec, skip) => setSameRanges(spec ? findSame(ta.value, spec).filter(([p, l]) => !skip || p + l <= skip[0] || p >= skip[1]) : []) });
  return api;
}

/**
 * Burp-style search bar: ⚙ options (case sensitive, regex, auto-scroll), ‹ › navigation,
 * search field and match counter. Options are remembered per pane (`key`).
 */
function searchBox(ed, key) {
  const storeKey = 'belchy.search.' + (key || 'default');
  let opts = { caseSensitive: false, regex: false, autoScroll: true };
  try {
    opts = { ...opts, ...JSON.parse(localStorage.getItem(storeKey) || '{}') };
  } catch {
    /* defaults */
  }
  const saveOpts = () => {
    try {
      localStorage.setItem(storeKey, JSON.stringify(opts));
    } catch {
      /* ignore */
    }
  };

  const input = h('input', { placeholder: 'Search…', spellcheck: 'false' });
  const count = h('span', { class: 'search-count' });
  let same = 0; // other places with the value that is selected on screen
  count.addEventListener('mousedown', (e) => { if (!input.value && same) e.preventDefault(); }); // the selection stays
  count.addEventListener('click', () => { if (!input.value && same) ed.nextSame(); });
  const flags = h('span', { class: 'search-flags' });
  const show = () => {
    const s = ed.searchState();
    count.classList.toggle('err', !!s.error);
    const other = !input.value && same > 0;
    count.classList.toggle('same', other);
    count.title = other ? `The selected value is in ${same} other place${same === 1 ? '' : 's'} here. Click to go to the next one.` : '';
    count.textContent = other ? `${same} same` : !input.value ? '' : s.error ? s.error : s.total ? `${s.cur + 1} of ${s.total}` : '0 matches';
    flags.textContent = (opts.caseSensitive ? 'Aa' : '') + (opts.regex ? ' .*' : '');
  };
  const update = (scroll = true) => {
    ed.setSearch(input.value, { regex: opts.regex, caseSensitive: opts.caseSensitive, scroll });
    show();
  };
  const step = (dir) => {
    ed.nextMatch(dir);
    show();
  };

  const gear = h('button', { class: 'search-btn', title: 'Search settings, text size', html: icon('settings') });
  gear.addEventListener('click', () => {
    const r = gear.getBoundingClientRect();
    const toggle = (k) => () => {
      opts[k] = !opts[k];
      saveOpts();
      update(true);
    };
    contextMenu(r.left, r.top - 4, [
      { header: 'Search settings' },
      { label: 'Case sensitive', checked: opts.caseSensitive, action: toggle('caseSensitive') },
      { label: 'Regex', checked: opts.regex, action: toggle('regex') },
      { label: 'Auto-scroll to match when text changes', checked: opts.autoScroll, action: toggle('autoScroll') },
      { label: 'Light up the selected value everywhere', checked: sameOn(), action: () => setSameOn(!sameOn()) },
      ...(ed.textarea.readOnly ? [] : [{ sep: true }, { label: 'Find and replace…', hint: 'Ctrl+H', action: () => ed.openFind({ replace: true }) }]),
      { sep: true },
      ...textSizeItems(ed.el),
    ]);
  });
  const prev = h('button', { class: 'search-btn', title: 'Previous match (Shift+Enter)', html: icon('left'), onclick: () => step(-1) });
  const next = h('button', { class: 'search-btn', title: 'Next match (Enter)', html: icon('right'), onclick: () => step(1) });

  // "Show line endings" toggle — global; reveals the \r\n at each line break in every viewer/editor.
  const eolBtn = h('button', { class: 'search-btn eol-btn', title: 'Show line endings (\\r\\n)', text: '⏎' });
  const syncEolBtn = () => eolBtn.classList.toggle('on', getShowEol());
  eolBtn.addEventListener('click', () => setShowEol(!getShowEol()));
  onEolChange(syncEolBtn, eolBtn);
  syncEolBtn();

  input.addEventListener('input', debounce(() => update(true), 120));
  input.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      step(e.shiftKey ? -1 : 1);
    } else if (e.key === 'Escape') {
      input.value = '';
      update();
    } else if ((e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey && e.key.toLowerCase() === 'h' && !ed.textarea.readOnly) {
      e.preventDefault();
      ed.openFind({ replace: true });
    }
  });
  const field = h('div', { class: 'search', html: icon('search') });
  field.append(input, flags);
  const el = h('div', { class: 'search-bar' }, gear, prev, next, eolBtn, field, count);
  show();
  ed.onSame((n) => { same = n; show(); });
  // new text (response arrived, other item selected…) → recount, auto-scroll if enabled
  ed.onValueSet(() => {
    if (input.value) update(opts.autoScroll);
  });
  // the find-and-replace bar and this field are one search
  ed.onSearch((s) => {
    if (document.activeElement !== input && input.value !== s.term) input.value = s.term;
    opts.regex = s.regex;
    opts.caseSensitive = s.caseSensitive;
    show();
  });
  ed.footSearch = {
    focus(term) {
      if (!input.offsetWidth || el.classList.contains('search-off')) return false;
      if (term) {
        input.value = opts.regex ? term.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') : term;
        update(false);
      }
      input.focus();
      input.select();
      return true;
    },
  };
  // typing in an editable pane → keep the counter right without jumping around
  ed.textarea.addEventListener('input', () => input.value && show());
  return {
    el,
    /** called after the editor text changed (new response, other item…) */
    refresh: () => {
      if (input.value) update(opts.autoScroll);
    },
    /** sets the term programmatically (e.g. from the Intruder filter) */
    setTerm(term, o = {}) {
      input.value = term || '';
      if (o.regex !== undefined) opts.regex = !!o.regex;
      if (o.caseSensitive !== undefined) opts.caseSensitive = !!o.caseSensitive;
      update(o.scroll !== undefined ? !!o.scroll : opts.autoScroll);
    },
  };
}

function hexDump(b64, size) {
  if (!b64) return '';
  const bin = atob(b64);
  const n = Math.min(bin.length, 256 * 1024);
  const out = [];
  for (let off = 0; off < n; off += 16) {
    let hex = '';
    let asc = '';
    for (let j = 0; j < 16; j++) {
      if (off + j < n) {
        const c = bin.charCodeAt(off + j);
        hex += c.toString(16).padStart(2, '0') + ' ';
        asc += c >= 32 && c < 127 ? String.fromCharCode(c) : '.';
      } else hex += '   ';
      if (j === 7) hex += ' ';
    }
    out.push(off.toString(16).padStart(8, '0') + '  ' + hex + ' ' + asc);
  }
  if (size > n) out.push(`\n… showing first ${fmtBytes(n)} of ${fmtBytes(size)}`);
  return out.join('\n');
}

/**
 * Full URL of a request: the target plus the path from the request line (absolute-form request
 * lines are used as they are). Used as the base for the Render view.
 */
export function requestUrl(target, requestText) {
  const line = String(requestText || '').split(/\r?\n/, 1)[0];
  const path = (/^\S+\s+(\S+)/.exec(line) || [])[1] || '/';
  if (/^https?:\/\//i.test(path)) return path;
  if (!target || !target.host) return null;
  const host = target.host.includes(':') && !target.host.startsWith('[') ? `[${target.host}]` : target.host;
  const def = target.tls ? 443 : 80;
  return `${target.tls ? 'https' : 'http'}://${host}${target.port && target.port !== def ? ':' + target.port : ''}${path.startsWith('/') ? path : '/' + path}`;
}

const RENDER_KINDS = new Set(['html', 'image', 'text']);
/** Raw view asks before showing messages bigger than this. */
const RAW_WARN = 128 * 1024;
/** identifies a message across refreshes (a new view object for the same bytes) */
const msgKey = (v) => `${v.size}:${v.b64.slice(0, 48)}:${v.b64.slice(-48)}`;

/**
 * Burp-style Render view: the response body (decoded) is shown as a page in a sandboxed
 * iframe — no scripts, forms or popups, and no access to the app. Relative resources load
 * from the original site through a <base href> injected by the backend.
 */
function createRenderView() {
  const frameBox = h('div', { class: 'render-frame-box' });
  const urlEl = h('span', { class: 'render-url' });
  const note = h('div', { class: 'render-note', hidden: true });
  // Live render (scripts run) vs sandboxed (no scripts) — toggled by clicking the badge.
  const LIVE_SANDBOX = 'allow-scripts allow-same-origin allow-forms allow-popups allow-popups-to-escape-sandbox allow-modals allow-downloads';
  let live = true;
  try { live = localStorage.getItem('belchy.render.live') !== '0'; } catch { /* ignore */ }
  const badge = h('button', { class: 'render-badge', onclick: () => setLive(!live) });
  const bar = h('div', { class: 'render-bar' }, badge, urlEl);
  const el = h('div', { class: 'render-view' }, bar, frameBox, note);
  let token = 0;
  let shownKey = null;
  let lastFrame = null; // { id, kind } of the doc on screen, so toggling can rebuild the iframe

  function paintBadge() {
    badge.classList.toggle('live', live);
    badge.textContent = live ? 'Live · JS on' : 'Sandboxed · no JS';
    badge.title = live
      ? 'Live render — scripts, styles and forms run, like Burp (click to disable).\nThe page is isolated from Belchy and cannot read its data or navigate this window; sub-resources load directly from the site.'
      : 'Sandboxed — scripts, forms and popups are disabled (click to enable a live render).';
  }
  function buildFrame(id, kind) {
    const frame = h('iframe', {
      class: 'render-frame' + (kind === 'html' ? '' : ' render-' + kind),
      sandbox: live ? LIVE_SANDBOX : '', // '' = no scripts / forms / popups / same-origin
      referrerpolicy: 'no-referrer',
      loading: 'eager',
      title: 'Rendered response',
      src: schemeUrl('belchy-render', String(id)),
    });
    frameBox.textContent = '';
    frameBox.append(frame);
  }
  function setLive(v) {
    live = v;
    try { localStorage.setItem('belchy.render.live', v ? '1' : '0'); } catch { /* ignore */ }
    paintBadge();
    if (lastFrame) buildFrame(lastFrame.id, lastFrame.kind);
  }
  paintBadge();

  const showNote = (text) => {
    frameBox.textContent = '';
    note.textContent = text;
    note.hidden = false;
  };

  return {
    el,
    reset() {
      token++;
      shownKey = null;
      lastFrame = null;
      frameBox.textContent = '';
    },
    async show(view, url) {
      const key = view.b64.length + ':' + view.b64.slice(0, 64) + view.b64.slice(-64) + '|' + (url || '');
      if (key === shownKey) return; // already on screen (e.g. switching modes back and forth)
      const my = ++token;
      urlEl.textContent = url || '';
      urlEl.title = url ? 'Relative links, images and styles load from ' + url : '';
      note.hidden = true;
      let r;
      try {
        r = await invoke('render_prepare', { b64: view.b64, url: url || null });
      } catch (e) {
        if (my === token) showNote('Cannot render this message: ' + e);
        return;
      }
      if (my !== token) return;
      shownKey = key;
      if (!RENDER_KINDS.has(r.kind)) {
        const loc = /^location:[ \t]*(.+)$/im.exec(view.raw || '');
        showNote(r.kind === 'empty'
          ? 'The response has no body to render.' + (loc ? `\nRedirects to ${loc[1].trim()}` : '')
          : `Can't render ${r.content_type || 'this content type'} (${fmtBytes(r.bytes)}). Use Raw or Hex.`);
        return;
      }
      lastFrame = { id: r.id, kind: r.kind };
      buildFrame(r.id, r.kind);
      // the viewer only carries the first 1 MB of a message
      const partial = view.size > Math.floor((view.b64.length * 3) / 4) + 2;
      urlEl.textContent = (url || '') + (partial ? `  ·  first ${fmtBytes(Math.floor((view.b64.length * 3) / 4))} of ${fmtBytes(view.size)}` : '');
    },
  };
}

/** Read-only message viewer with Pretty / Raw / Hex (and, for responses, Render) modes and search. */
export function createMessagePane({ title = '', empty = 'Nothing selected', waiting = null, defaultMode = 'pretty', storeKey = null, menu = null, renderable = false } = {}) {
  const ed = createEditor({ readOnly: true });
  if (menu) ed.onContextMenu((e) => menu(e));
  const titleEl = h('div', { class: 'pane-title' }, title);
  const metaEl = h('div', { class: 'pane-meta' });
  const emptyEl = h('div', { class: 'pane-empty' });
  let emptyText = empty;
  let emptyError = false;
  let waitState = null; // 'idle' / 'busy' while the table this pane follows has no rows
  function showEmpty() {
    // a message set for this very moment (an error, "Loading…") wins over the general state
    const general = !emptyError && (emptyText === empty || emptyText === '');
    const wait = !general || !waitState ? null
      : waitState === 'busy' ? busy('', 'Waiting for the first result…')
        : waitState === 'idle' ? idle(waiting || (/response/i.test(title) ? 'No response yet' : 'Nothing sent yet')) : null;
    fillNote(emptyEl, wait || emptyText || empty);
    emptyEl.classList.toggle('error', emptyError);
  }
  showEmpty();
  const search = searchBox(ed, storeKey);
  const modes = renderable ? ['pretty', 'raw', 'hex', 'render'] : ['pretty', 'raw', 'hex'];
  let mode = (storeKey && localStorage.getItem('belchy.mode.' + storeKey)) || defaultMode;
  if (!modes.includes(mode)) mode = defaultMode;
  let current = null;
  let currentUrl = null;
  const seg = h(
    'div',
    { class: 'seg' },
    modes.map((m) =>
      h('button', { 'data-m': m, onclick: () => setMode(m) }, m[0].toUpperCase() + m.slice(1)),
    ),
  );
  const extra = h('div', { class: 'row' });
  const renderView = renderable ? createRenderView() : null;
  // JWT tab: shown only when the message contains a token; decodes + forges (read-only here)
  const jwtBtn = h('button', { 'data-m': 'jwt', hidden: true, title: 'Decode and forge the JSON Web Token in this message', onclick: () => setMode('jwt') }, 'JWT');
  seg.append(jwtBtn);
  let jwtEditor = null;
  const jwtBox = h('div', { class: 'jwt-box' });
  let jwtToken = null;

  // body language for colouring (responses): Auto shows what it detected, e.g. "Auto · HTML"
  const langKey = storeKey ? 'belchy.lang.' + storeKey : null;
  let lang = (langKey && localStorage.getItem(langKey)) || 'auto';
  const langSel = renderable
    ? h('select', { class: 'select sm lang-select', title: 'Colour the body as…' }, LANGS.map(([v, l]) => h('option', { value: v }, l)))
    : null;
  if (langSel) {
    langSel.value = LANGS.some(([v]) => v === lang) ? lang : 'auto';
    langSel.addEventListener('change', () => {
      lang = langSel.value;
      if (langKey) localStorage.setItem(langKey, lang);
      ed.setLang(lang);
    });
    ed.setLang(langSel.value);
  }
  const showDetected = () => {
    if (!langSel) return;
    const text = current ? toEditorText(current.pretty) : '';
    const sep = text.indexOf('\n\n');
    const d = sep === -1 ? null : detectLang(text.slice(sep + 2, sep + 2 + 300_000), text.slice(0, sep));
    const name = (LANGS.find(([v]) => v === d) || [null, d === 'multipart' ? 'Multipart' : null])[1];
    langSel.options[0].textContent = name ? `Auto · ${name}` : 'Auto';
  };
  const langWrap = langSel ? h('span', { class: 'lang-wrap' }, langSel) : null;

  // Raw view of big messages: warn first (huge single-line / compressed bodies are slow and unreadable)
  let rawAccepted = null;
  const rawWarn = h('div', { class: 'raw-warn', hidden: true });
  // Reflections: highlight where this request's input is echoed back in the response
  let reflectReq = null;
  let answers = null; // the request the shown response answers, when the page said so
  let reflectOn = true;
  const reflBtn = h('button', {
    class: 'refl-toggle on',
    hidden: true,
    title: 'Highlight where request input (query / body / cookie values) is reflected in this response',
    onclick: () => { reflectOn = !reflectOn; reflBtn.classList.toggle('on', reflectOn); applyReflections(); },
  });
  // Explain: offered while text is selected, and on server errors
  const xpBtn = h('button', { class: 'refl-toggle xp-btn', hidden: true, title: 'What it means, the likely technology and three things to try next (Alt+E)' }, h('span', { html: icon('spark') }), 'Explain');
  if (menu) {
    xpBtn.addEventListener('mousedown', (e) => e.preventDefault()); // keeps the selection
    xpBtn.addEventListener('click', () => menu({ explain: true, anchor: el.getBoundingClientRect() }));
    const later = () => setTimeout(syncExplain, 0);
    for (const ev of ['select', 'mouseup', 'keyup']) ed.textarea.addEventListener(ev, later);
  }
  function syncExplain() {
    const selected = ed.textarea.selectionStart !== ed.textarea.selectionEnd && (mode === 'pretty' || mode === 'raw');
    const failed = current && /^HTTP\/[\d.]+ 5\d\d/.test(current.raw.slice(0, 16));
    xpBtn.hidden = !menu || !current || !(selected || failed) || !featureOn('assistant');
  }
  const body = h('div', { class: 'pane-body' }, ed.el, renderView && renderView.el, jwtBox, rawWarn, emptyEl);
  const el = h(
    'div',
    { class: 'pane' },
    h('div', { class: 'pane-head' }, titleEl, h('div', { class: 'spacer' }), metaEl),
    body,
    h('div', { class: 'pane-foot' }, search.el, extra, h('div', { class: 'spacer' }), xpBtn, reflBtn, langWrap, seg),
  );

  function applyReflections() {
    const textMode = (mode === 'pretty' || mode === 'raw') && !!current;
    if (!reflectReq || !textMode) {
      ed.setReflections([]);
      reflBtn.hidden = true;
      return;
    }
    const ranges = findReflections(reflectReq, ed.displayValue);
    reflBtn.hidden = ranges.length === 0;
    reflBtn.textContent = `${ranges.length} reflected`;
    ed.setReflections(reflectOn ? ranges : []);
  }
  const swap = () => {
    body.classList.remove('swap');
    void body.offsetWidth; // restart the CSS animation
    body.classList.add('swap');
  };

  function setMode(m) {
    mode = m;
    if (storeKey) localStorage.setItem('belchy.mode.' + storeKey, m);
    render();
  }

  function render() {
    renderMode();
    syncExplain();
  }

  function renderMode() {
    seg.querySelectorAll('button').forEach((b) => b.classList.toggle('on', b.dataset.m === mode));
    reflBtn.hidden = true;
    const rendering = mode === 'render' && !!renderView;
    const showJwt = mode === 'jwt' && !!jwtToken;
    const warnRaw = mode === 'raw' && !!current && current.size > RAW_WARN && rawAccepted !== msgKey(current);
    // with nothing to show, keep the render view out of the way (the empty note covers the pane)
    body.classList.toggle('rendering', rendering && !!current);
    body.classList.toggle('jwt-mode', showJwt);
    body.classList.toggle('hex-mode', mode === 'hex' && !!current);
    body.classList.toggle('warned', warnRaw);
    search.el.classList.toggle('search-off', rendering || warnRaw || showJwt);
    if (langWrap) langWrap.classList.toggle('lang-off', mode === 'hex' || rendering || showJwt);
    rawWarn.hidden = !warnRaw;
    if (!current) {
      emptyEl.hidden = false;
      ed.value = '';
      if (renderView) renderView.reset();
      return;
    }
    emptyEl.hidden = true;
    if (showJwt) {
      if (!jwtEditor) {
        jwtEditor = createJwtEditor(jwtToken, {});
        jwtBox.append(jwtEditor.el);
      } else {
        jwtEditor.setToken(jwtToken);
      }
      return;
    }
    if (rendering) {
      renderView.show(current, currentUrl);
      return;
    }
    if (warnRaw) {
      const binary = (current.notes || []).some((n) => n !== 'chunked');
      rawWarn.textContent = '';
      rawWarn.append(
        h('div', { class: 'raw-warn-card' },
          h('div', { class: 'raw-warn-icon', html: icon('alert') }),
          h('div', { class: 'raw-warn-title' }, `This message is too big to show raw (${fmtBytes(current.size)})`),
          h('div', { class: 'raw-warn-text' },
            `Raw shows the bytes exactly as sent on the wire. Messages over ${fmtBytes(RAW_WARN)} can make the viewer slow` +
            (binary ? `, and this body is ${current.notes.filter((n) => n !== 'chunked').join(' + ')}-compressed, so it is unreadable binary.` : '.') +
            ' Pretty shows the same message decoded.'),
          h('div', { class: 'raw-warn-actions' },
            h('button', { class: 'btn primary sm', onclick: () => setMode('pretty') }, 'Show Pretty'),
            h('button', { class: 'btn sm', onclick: () => { rawAccepted = msgKey(current); render(); } }, 'Show raw anyway'))));
      ed.value = '';
      return;
    }
    if (mode === 'hex') {
      ed.setMode('plain');
      ed.value = hexDump(current.b64, current.size);
    } else {
      ed.setMode('http');
      ed.value = toEditorText(mode === 'raw' ? current.raw : current.pretty);
    }
    applyReflections();
  }

  render();
  return {
    el,
    editor: ed,
    extra,
    /** sets the search term (and options) of this pane, e.g. from the Intruder filter */
    setSearch: (term, o) => search.setTerm(term, o),
    /** highlight reflections of this request text in the shown response (null clears) */
    setReflectFrom(requestText) {
      reflectReq = requestText || null;
      applyReflections();
    },
    /** `url` = the request's URL, used by Render to resolve relative links / images / styles.
     *  `reflectFrom` = the request whose input to highlight where reflected in this response. */
    setMessage(view, { title: t, meta, animate = true, url = null, reflectFrom = undefined } = {}) {
      if (animate && view) swap();
      current = view || null;
      currentUrl = url;
      if (reflectFrom !== undefined) reflectReq = reflectFrom || null;
      answers = reflectFrom || null;
      if (t !== undefined) titleEl.textContent = t;
      metaEl.textContent = '';
      if (meta) metaEl.append(meta);
      if (view && view.notes && view.notes.length) metaEl.append(h('span', { class: 'tag accent', title: 'Decoded for display' }, view.notes.join(' + ')));
      if (view && view.truncated) metaEl.append(h('span', { class: 'tag red' }, 'truncated'));
      // reveal the JWT tab only when this message carries a token
      jwtToken = view ? findJwt(toEditorText(view.raw)) : null;
      jwtBtn.hidden = !jwtToken;
      if (mode === 'jwt' && !jwtToken) mode = defaultMode;
      showDetected();
      render();
    },
    setEmpty(text, isError = false) {
      current = null;
      emptyText = text;
      emptyError = isError;
      showEmpty();
      metaEl.textContent = '';
      render();
    },
    /** The table this pane follows has no rows: 'idle' (nothing sent), 'busy' (running), or null. */
    setWaiting(state) {
      waitState = state;
      showEmpty();
    },
    setTitle(t) {
      titleEl.textContent = t;
    },
    current: () => current,
    mode: () => mode,
    /** the request the shown response answers (null when the page didn't say) */
    requestText: () => answers,
    text: () => (current ? toEditorText(current.raw) : ''),
  };
}

/** Editable pane (Repeater request, Intercept, Intruder template). */
export function createEditorPane({ title = '', mode = 'http', placeholder = '', onInput = null, menu = null, storeKey = null } = {}) {
  const ed = createEditor({ mode, placeholder, onInput });
  if (menu) ed.onContextMenu((e) => menu(e));
  const titleEl = h('div', { class: 'pane-title' }, title);
  const metaEl = h('div', { class: 'pane-meta' });
  const headRight = h('div', { class: 'row' });
  const footRight = h('div', { class: 'row' });
  const search = searchBox(ed, storeKey);
  const el = h(
    'div',
    { class: 'pane' },
    h('div', { class: 'pane-head' }, titleEl, h('div', { class: 'spacer' }), metaEl, headRight),
    h('div', { class: 'pane-body' }, ed.el),
    h('div', { class: 'pane-foot' }, search.el, h('div', { class: 'spacer' }), footRight),
  );
  return {
    el,
    editor: ed,
    headRight,
    footRight,
    setSearch: (term, o) => search.setTerm(term, o),
    setTitle: (t) => (titleEl.textContent = t),
    setMeta: (m) => {
      metaEl.textContent = '';
      if (m instanceof Node) metaEl.append(m);
      else if (m) metaEl.textContent = m;
    },
  };
}
