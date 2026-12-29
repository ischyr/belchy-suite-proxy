// Finding a selected value again in other texts. Pure functions (no page, no imports).
// The same ID is often written differently: %2F in the address, / in the JSON, \/ in a script.

const MAX = 4096; // longer selections are passages, not values
const HITS = 2000;
const WORD = /[\p{L}\p{N}_]/u;
/** An escape right before the value ends in a letter or digit but is not part of it: %3D1042, \n1042. */
const ESCAPE = /(?:%[0-9a-f]{2}|\\u[0-9a-f]{4}|\\[nrtbf]|&[a-z]{2,6};)$/i;

const attempt = (f) => { try { return f(); } catch { return null; } };

/** The ways one value can be written. */
export function writings(v) {
  const out = new Set([v]);
  const plain = attempt(() => decodeURIComponent(v)) ?? v;
  for (const x of new Set([v, plain, v.replace(/\\\//g, '/')])) {
    out.add(x);
    const enc = attempt(() => encodeURIComponent(x));
    if (enc) { out.add(enc); out.add(enc.replace(/%[0-9A-F]{2}/g, (m) => m.toLowerCase())); out.add(enc.replace(/%20/g, '+')); }
    out.add(x.replace(/\//g, '\\/'));
    out.add(x.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;'));
  }
  return [...out].filter((x) => x.trim().length >= Math.min(3, v.length));
}

/**
 * What to look for after [start, end] was selected in `text`, or null when it isn't a value: one
 * character, several lines, only punctuation. A whole word only matches whole words, so 1042 does
 * not light up inside 210429; part of a word matches anywhere.
 */
export function sameSpec(text, start, end) {
  if (end - start < 2 || end - start > MAX) return null;
  const raw = text.slice(start, end);
  const v = raw.trim();
  if (/[\r\n]/.test(v) || !WORD.test(v) || v.includes('{{blob:')) return null;
  if (v.length < 3 && !/^\d+$/.test(v)) return null;
  const s = start + raw.indexOf(v);
  const whole = !joins(text, s, v[0], -1) && !joins(text, s + v.length, v[v.length - 1], 1);
  return { value: v, needles: writings(v), whole };
}

/** Whether the value runs on into the character next to it (dir -1: before `at`, 1: from `at`). */
function joins(text, at, edge, dir) {
  if (!WORD.test(edge)) return false;
  const next = dir < 0 ? text[at - 1] : text[at];
  if (next === undefined || !WORD.test(next)) return false;
  return dir > 0 || !ESCAPE.test(text.slice(Math.max(0, at - 8), at));
}

/** [position, length] of every place in `text`, in order. */
export function findSame(text, spec, limit = HITS) {
  const hits = [];
  for (const n of spec.needles) {
    let left = limit;
    for (let i = text.indexOf(n); i !== -1 && left; i = text.indexOf(n, i + n.length)) {
      if (spec.whole && (joins(text, i, n[0], -1) || joins(text, i + n.length, n[n.length - 1], 1))) continue;
      hits.push([i, n.length]);
      left--;
    }
  }
  hits.sort((a, b) => a[0] - b[0] || b[1] - a[1]);
  const out = [];
  let end = 0;
  for (const x of hits) if (x[0] >= end && out.length < limit) { out.push(x); end = x[0] + x[1]; }
  return out;
}
