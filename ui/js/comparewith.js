// "Compare the 5 responses": collects the messages from History, Intruder results, Repeater tabs or
// the Auth matrix and hands them to the Comparer page (views/comparer.js, fieldcompare.js).
import { invoke } from './api.js';
import { emit } from './store.js';
import { toast, toEditorText } from './util.js';
import { getEntry } from './actions.js';

export const MAX_COMPARE = 20; // fieldcompare.rs › MAX_COLUMNS

/** One column. `request` / `response`: a message view, or { raw } for text that was never sent. */
export const compareItem = (label, { sub = '', status = null, ms = null, target = null, entry = null, request = null, response = null }) => ({ label, sub, status, ms, target, entry, request, response });

/** The message as text a person can read: compressed bodies are decoded. */
export const readable = (view) => toEditorText((view.notes || []).some((n) => n !== 'chunked') ? view.pretty : view.raw);

const firstLine = (view) => { const [m = '', p = ''] = (view?.raw || '').split('\n', 1)[0].split(' '); return `${m} ${p.replace(/^[a-z]+:\/\/[^/]+/i, '')}`.trim(); };

export function openCompare(items, part = 'response') {
  const list = items.filter(Boolean);
  if (list.length < 2) return toast('Fewer than two of them can be compared', 'warn');
  if (list.length > MAX_COMPARE) return toast(`Up to ${MAX_COMPARE} can be compared at once`, 'warn');
  emit('navigate', 'comparer');
  emit('compare:items', { items: list, part });
}

const fail = (e) => toast(String(e), 'error', 6000);

/** Requests from History, in the order they were captured. */
export async function entryItems(ids) {
  const got = await Promise.all([...ids].sort((a, b) => a - b).map((id) => getEntry(id)));
  return got.filter(Boolean).map((e) => compareItem(`#${e.summary.id}`, {
    sub: `${e.summary.method} ${e.summary.path}${e.summary.query ? `?${e.summary.query}` : ''}`,
    status: e.summary.status, ms: e.summary.duration_ms, target: e.target, entry: e.summary.id, request: e.request, response: e.response,
  }));
}
export const compareEntries = (ids, part) => entryItems(ids).then((l) => openCompare(l, part)).catch(fail);

/** Results of an Intruder or Fuzzer run: { attack, target, part, rows: [{ idx, label, status, ms }] }. */
export async function compareResults({ attack, target, part, rows }) {
  try {
    const got = await Promise.all(rows.map((r) => invoke('intruder_get', { id: attack, idx: r.idx })));
    openCompare(got.map((g, i) => g && compareItem(`#${rows[i].idx + 1}`, { sub: rows[i].label, status: rows[i].status, ms: rows[i].ms, target, request: g.request, response: g.response })), part);
  } catch (e) { fail(e); }
}

/** Menu items for several History rows. */
export function compareMenu(ids, rows) {
  const n = rows.length;
  const what = n === 2 ? 'the two' : `the ${n.toLocaleString()}`;
  const many = n > MAX_COMPARE ? { disabled: true, hint: `up to ${MAX_COMPARE}` } : {};
  const answered = rows.filter((r) => r.length != null).length;
  return [
    { label: `Compare ${what} requests`, keywords: 'comparer diff fields', ...many, action: () => compareEntries(ids, 'request') },
    { label: `Compare ${what} responses`, keywords: 'comparer diff fields answers', disabled: answered < 2, ...many, action: () => compareEntries(ids, 'response') },
  ];
}

export const fromText = (text, label) => {
  const isAnswer = /^HTTP\/\d/.test(text);
  const isRequest = !isAnswer && /^[A-Z]{3,10} \S+/.test(text);
  // something that is no message (a selection, a decoded value) is compared as a body
  const view = { raw: isAnswer || isRequest ? text : `\n\n${text}`, typed: true };
  return compareItem(label, { sub: isRequest ? firstLine(view) : '', status: isAnswer ? +text.split(' ')[1] || null : null, request: isRequest ? view : null, response: isRequest ? null : view });
};

export const requestSub = firstLine;
