// Cross-view actions: send to Repeater/Intruder/Comparer, copy helpers, scope edits.
import { invoke } from './api.js';
import { state, emit } from './store.js';
import { copyText, toEditorText, toast, h, modal, confirmDialog } from './util.js';
import { togglePin, isPinned, setPinned } from './pins.js';
import { saveFinding, inOrder } from './findingsave.js';
import { rowById } from './store.js';

export const getEntry = (id) => invoke('history_get', { id });

export function setIntercept(enabled, responses = state.interceptResponses) {
  return invoke('intercept_set', { enabled, responses });
}

// Saves run one after another, each on top of the previous result: two quick changes (a switch,
// then a select) would otherwise both start from the same old settings and the second would undo
// the first. `patch` may be a function of the latest settings (for nested objects).
let saveChain = Promise.resolve();
export function saveSettings(patch) {
  const run = saveChain.then(async () => {
    const p = typeof patch === 'function' ? patch(state.settings) : patch;
    const s = { ...state.settings, ...p };
    try {
      await invoke('settings_set', { settings: s });
      state.settings = s;
      emit('settings', s);
      return true;
    } catch (e) {
      toast('Could not save settings: ' + e, 'error');
      return false;
    }
  });
  saveChain = run.catch(() => {});
  return run;
}

function shortName(method, path) {
  const p = path.length > 22 ? '…' + path.slice(-21) : path;
  return `${method} ${p}`;
}

// Like Burp: sending to a tool does not switch to it. The tool's dock button flashes and a toast
// offers to open it, so you can keep working (e.g. on the intercepted request).
export function sentTo(view, what = 'request') {
  emit('sent', { view, what });
}

export function sendRequestToRepeater(target, text, name) {
  emit('send:repeater', { target, text: toEditorText(text), name });
  sentTo('repeater');
}

export function sendRequestToIntruder(target, text) {
  emit('send:intruder', { target, text: toEditorText(text) });
  sentTo('intruder');
}

/** Loads a request into the Fuzzer. */
export function sendRequestToFuzzer(target, text) {
  emit('send:fuzzer', { target, text: toEditorText(text) });
  sentTo('fuzzer');
}

/**
 * "Turn into check": the AI drafts a YAML check from an issue ({ issueId }) or a history item
 * ({ historyId, title, detail }); it is validated (and, if passive, tested on the evidence) and opens
 * in the Checks editor for review — nothing is saved until you click Save.
 */
export function draftCheck(src) {
  const hint = h('textarea', { class: 'textarea', rows: '3', spellcheck: 'false', placeholder: 'Optional instructions, e.g. "make it an active check on every parameter" or "only flag 200 responses"' });
  const status = h('div', { class: 'draft-status faint' }, 'The check is generalised from this finding so the next scan catches the same class of issue elsewhere.');
  let busy = false;
  const go = async (close) => {
    if (busy) return;
    busy = true;
    status.className = 'draft-status';
    status.textContent = 'Drafting with the AI provider… (validating and testing against the evidence)';
    try {
      const d = await invoke('assistant_draft_check', { issueId: src.issueId ?? null, historyId: src.historyId ?? null, title: src.title ?? null, detail: src.detail ?? null, hint: hint.value.trim() || null });
      close();
      emit('navigate', 'checks');
      emit('checks:draft', d);
    } catch (e) {
      busy = false;
      status.className = 'draft-status err';
      status.textContent = String(e);
    }
  };
  modal({
    title: `Turn into check${src.title ? ` · ${src.title}` : ''}`,
    width: 560,
    body: h('div', { class: 'draft-body' }, hint, status),
    actions: [
      { label: 'Cancel', action: (c) => c() },
      { label: 'Draft check', cls: 'primary', action: go },
    ],
  });
  setTimeout(() => hint.focus(), 30);
}

/** Attaches a history item (request + response) to the AI assistant's next message. */
export async function sendToAssistant(id) {
  const e = await getEntry(id);
  if (!e) return;
  emit('navigate', 'assistant');
  emit('send:assistant', { id, method: e.summary.method, path: e.summary.path, url: e.url, status: e.summary.status, request: toEditorText(e.request.pretty || e.request.raw), response: e.response ? toEditorText(e.response.pretty || e.response.raw) : null });
}

/** Opens the Autopilot dialog for a request (from History: `entryId`; from an editor: `selection`). */
export async function autopilotEntry(id) {
  const e = await getEntry(id);
  if (!e) return;
  emit('autopilot:new', { target: e.target, text: toEditorText(e.request.raw), entryId: id });
}

export function autopilotRequest(target, text, selection = '') {
  emit('autopilot:new', { target, text: toEditorText(text), selection });
}

function aiscanQueued(id) {
  toast('Queued for the AI scan', 'ok', 4000, { label: 'Open', onClick: () => { emit('navigate', 'aiscan'); setTimeout(() => emit('aiscan:open', id), 80); } });
}

/** Queues a History request (or several: an array of ids) for the AI scan (it plans OWASP-style tests and runs them). */
export async function aiscanEntry(id) {
  try {
    const [n] = await invoke('aiscan_add_entry', { ids: Array.isArray(id) ? id : [id] });
    aiscanQueued(n);
  } catch (e) { toast(String(e), 'error', 8000); }
}

export async function aiscanRequest(target, text) {
  if (!target || !text) return;
  try {
    aiscanQueued(await invoke('aiscan_add', { target, request: toEditorText(text), entry: null }));
  } catch (e) { toast(String(e), 'error', 8000); }
}

/** Attaches an editor request (and its response, if any) to the AI assistant's next message. */
export function sendRequestToAssistant(target, text, response) {
  const req = toEditorText(text);
  const first = (req.split('\n')[0] || '').split(' ');
  const url = target ? `${target.tls ? 'https' : 'http'}://${target.host}${(target.tls ? target.port !== 443 : target.port !== 80) ? ':' + target.port : ''}${first[1] || ''}` : null;
  emit('navigate', 'assistant');
  emit('send:assistant', { method: first[0], path: first[1], url, request: req, response: response ? toEditorText(response) : null });
}

/** Opens the CORS tester with this request. */
export function sendRequestToRateLimit(target, text) {
  emit('navigate', 'ratelimit');
  emit('send:ratelimit', { target, text: toEditorText(text) });
}

/** Opens a captured SOAP request in the SOAP workbench ("Captured requests" project). */
export function sendRequestToSoap(target, text, name) {
  emit('send:soap', { target, text: toEditorText(text), name });
}

export async function sendToSoap(id) {
  const e = await getEntry(id);
  if (e) sendRequestToSoap(e.target, e.request.raw, `#${id}`);
}

/** Opens the Nuclei scan tab with these origins as targets. */
export function sendTargetsToNuclei(targets) {
  emit('navigate', 'nuclei');
  emit('send:nuclei', { targets });
}

export async function sendToRateLimit(id) {
  const e = await getEntry(id);
  if (e) sendRequestToRateLimit(e.target, e.request.raw);
}

export function sendRequestToCors(target, text) {
  emit('navigate', 'cors');
  emit('send:cors', { target, text: toEditorText(text) });
}

export async function sendToFuzzer(id) {
  const e = await getEntry(id);
  if (e) sendRequestToFuzzer(e.target, e.request.raw);
}

/** Runs the enabled active YAML checks against requests: [{ target, request }]. */
export async function runActiveChecks(items, only = null) {
  try {
    const r = await invoke('checks_scan', { items: items.map((i) => ({ target: i.target, request: toEditorText(i.request) })), only });
    // open Checks on the Scan log: every request the checks send streams in live, hits in red
    emit('navigate', 'checks');
    emit('show-scanlog');
    toast(`Active scan running: ${r.checks} check${r.checks === 1 ? '' : 's'} · ${r.total.toLocaleString()} requests`, 'ok', 3000);
  } catch (e) {
    toast(String(e), 'error', 6000);
  }
}

export async function runActiveChecksOnEntry(id) {
  const e = await getEntry(id);
  if (e) runActiveChecks([{ target: e.target, request: e.request.raw }]);
}

/** Adds a request to the selected macro (Macros tool). */
export function sendRequestToMacros(target, text, name) {
  emit('send:macros', { target, text: toEditorText(text), name });
  sentTo('macros');
}

export async function sendToMacros(id) {
  const e = await getEntry(id);
  if (e) sendRequestToMacros(e.target, e.request.raw, shortName(e.summary.method, e.summary.path));
}

export function sendTextToComparer(text, label) {
  emit('send:comparer', { text: toEditorText(text), label });
  sentTo('comparer', label);
}

/** Parks a request (and its response, if any) on the Organizer shelf. */
export async function sendRequestToOrganizer(target, text, name, response = null) {
  try {
    await invoke('organizer_add', { req: { target, request: toEditorText(text), response: response != null ? toEditorText(response) : null, note: name || '' } });
    emit('organizer:changed');
    sentTo('organizer', 'request');
  } catch (e) {
    toast(String(e), 'error');
  }
}

export async function sendToOrganizer(id) {
  const e = await getEntry(id);
  if (e) sendRequestToOrganizer(e.target, e.request.raw, shortName(e.summary.method, e.summary.path), e.response ? e.response.raw : null);
}

/** Runs one request through the access-control tester (uses the captured response as the baseline,
 *  otherwise Belchy sends the original itself). Needs a low-priv user or the unauth test configured. */
export async function sendRequestToAccessControl(target, text, response = null) {
  try {
    await invoke('authz_test', { target, request: toEditorText(text), response: response != null ? toEditorText(response) : null });
    sentTo('authz', 'request');
  } catch (e) {
    toast(String(e), 'error', 6000);
  }
}

/** Runs the Auth matrix on these history items (or the whole in-scope history) and opens it. */
export async function runAuthMatrix(ids = null) {
  try {
    const n = await invoke('authmatrix_start', { ids });
    emit('navigate', 'authmatrix');
    toast(`Auth matrix: replaying ${n} request${n === 1 ? '' : 's'}`, 'ok', 2500);
  } catch (e) {
    toast(String(e), 'error', 9000);
  }
}

export async function sendToAccessControl(id) {
  const e = await getEntry(id);
  if (e) sendRequestToAccessControl(e.target, e.request.raw, e.response ? e.response.raw : null);
}

/** Loads a request into the Bypasser page and runs the 403/401 bypass. */
export function sendRequestToBypasser(target, text) {
  emit('send:bypasser', { target, text: toEditorText(text) });
}

/** Opens the Wordlists generator in "extract" mode with this text. */
export function extractToWordlist(text) {
  emit('navigate', 'wordlists');
  emit('wordlist:extract', text || '');
}

export async function sendToBypasser(id) {
  const e = await getEntry(id);
  if (e) sendRequestToBypasser(e.target, e.request.raw);
}

/** Loads a request into the Request smuggling page (does not run it — the user starts it). */
export function sendRequestToSmuggle(target, text) {
  emit('send:smuggle', { target, text: toEditorText(text) });
}

export async function sendToSmuggle(id) {
  const e = await getEntry(id);
  if (e) sendRequestToSmuggle(e.target, e.request.raw);
}

/** Loads a request into the Web cache page (does not run it — the user starts it). `m` picks the tab. */
export function sendRequestToCache(target, text, m) {
  emit('send:cache', { target, text: toEditorText(text), mode: m || 'poison' });
}

/** Loads the request that starts a login into OAuth ▸ Test (does not run it). */
export function sendRequestToOauthTest(target, text) {
  emit('send:oauth-test', { target, text: toEditorText(text) });
}
export async function sendToOauthTest(id) {
  const e = await getEntry(id);
  if (e) sendRequestToOauthTest(e.target, e.request.raw);
}

/** Loads a request into JWT ▸ Test (does not run it). */
export function sendRequestToJwtTest(target, text, token) {
  emit('send:jwt-test', { target, text: toEditorText(text), token });
}
export async function sendToJwtTest(id) {
  const e = await getEntry(id);
  if (e) sendRequestToJwtTest(e.target, e.request.raw);
}

/** Loads a request into API ▸ Learn an endpoint (does not run it). */
export function sendRequestToApiLearn(target, text) {
  emit('send:api-learn', { target, text: toEditorText(text) });
}
export async function sendToApiLearn(id) {
  const e = await getEntry(id);
  if (e) sendRequestToApiLearn(e.target, e.request.raw);
}

/** Replaces the IDs in a request by real ones, from objects that exist or are made for it.
 *  Resolves to the new text, or null when nothing was changed. */
export async function fillRealIds(target, text, fresh, who = 'latest') {
  if (fresh && !(await confirmDialog('Create new objects for this request?', 'Belchy looks which endpoint gives each ID this request needs and calls it, so new objects appear on the server.', { ok: 'Create and fill in' }))) return null;
  toast('Looking for real IDs…', 'info', 1800);
  let r;
  try {
    r = await invoke('apichain_fill', { target, request: toEditorText(text), who, fresh });
  } catch (e) {
    toast(String(e), 'error', 7000);
    return null;
  }
  const real = r.used.filter((u) => u.real);
  const lines = real.map((u) => `${u.name} = ${u.value}  (${u.from})`);
  if (r.note) lines.push(r.note);
  toast(lines.join('\n') || 'No real ID was found for this request', real.length ? 'ok' : 'warn', 8000);
  return real.length ? r.request : null;
}
export async function fillEntryIds(id, fresh) {
  const e = await getEntry(id);
  const text = e && await fillRealIds(e.target, e.request.raw, fresh);
  if (text) sendRequestToRepeater(e.target, text, shortName(e.summary.method, e.summary.path));
}

export async function sendToCache(id, m) {
  const e = await getEntry(id);
  if (e) sendRequestToCache(e.target, e.request.raw, m);
}

/** Loads a request into the Request minimizer (does not run it — the user starts it). */
export function sendRequestToMinimizer(target, text) {
  emit('send:minimize', { target, text: toEditorText(text) });
}

export async function sendToMinimizer(id) {
  const e = await getEntry(id);
  if (e) sendRequestToMinimizer(e.target, e.request.raw);
}

export async function sendToRepeater(id) {
  const e = await getEntry(id);
  if (e) sendRequestToRepeater(e.target, e.request.raw, shortName(e.summary.method, e.summary.path));
}

export async function sendToIntruder(id) {
  const e = await getEntry(id);
  if (e) sendRequestToIntruder(e.target, e.request.raw);
}

export async function sendToComparer(id, part) {
  const e = await getEntry(id);
  if (!e) return;
  if (part === 'response') {
    if (!e.response) return toast('This item has no response', 'warn');
    // compressed bodies are decoded, the rest stays as it was sent
    const v = e.response;
    sendTextToComparer((v.notes || []).some((n) => n !== 'chunked') ? v.pretty : v.raw, `response #${id}`);
  } else sendTextToComparer(e.request.raw, `request #${id}`);
}

const shq = (s) => "'" + s.replace(/'/g, "'\\''") + "'";

export function toCurl(url, rawRequest) {
  const text = toEditorText(rawRequest);
  const sep = text.indexOf('\n\n');
  const head = sep < 0 ? text : text.slice(0, sep);
  const body = sep < 0 ? '' : text.slice(sep + 2);
  const lines = head.split('\n');
  const method = lines[0].split(' ')[0] || 'GET';
  let cmd = `curl -i -s -k -X ${shq(method)} ${shq(url)}`;
  for (const l of lines.slice(1)) {
    const c = l.indexOf(':');
    if (c < 1) continue;
    if (/^content-length$/i.test(l.slice(0, c).trim())) continue;
    cmd += ` \\\n  -H ${shq(l)}`;
  }
  if (body) cmd += ` \\\n  --data-binary ${shq(body)}`;
  return cmd;
}

export async function addToScope(host, exclude = false) {
  const pat = (exclude ? '!' : '') + host;
  if (state.settings.scope.includes(pat)) return toast(`${pat} is already in scope rules`, 'info');
  if (await saveSettings({ scope: [...state.settings.scope, pat] })) toast(`${exclude ? 'Excluded' : 'Added'} ${host} ${exclude ? 'from' : 'to'} scope`, 'ok');
}

export function sendToDecoder(text) {
  emit('send:decoder', text);
  sentTo('decoder', 'text');
}

export function sendRequestToXxe(target, text) {
  emit('navigate', 'xxe');
  emit('send:xxe', { target, text: toEditorText(text) });
}

/** Params → Discover: guess hidden parameters and headers on this request. */
export function sendRequestToParamMiner(target, text) {
  emit('navigate', 'params');
  emit('send:paramminer', { target, text: toEditorText(text) });
}

export async function sendToParamMiner(id) {
  const e = await getEntry(id);
  if (e) sendRequestToParamMiner(e.target, e.request.raw);
}

/** Params → Discover on several History entries, look-alikes once. */
export function discoverOnMany(ids) {
  emit('navigate', 'params');
  emit('params:many', ids);
}

/** Upload tester: the request's exact bytes when History has them (the file keeps its binary content). */
export function sendRequestToUpload(target, text, b64 = null) {
  emit('navigate', 'upload');
  emit('send:upload', { target, text: b64 ? null : toEditorText(text), b64 });
}

export async function sendToUpload(id) {
  const e = await getEntry(id);
  if (e) sendRequestToUpload(e.target, e.request.raw, e.request.b64 && e.request.size <= 1024 * 1024 ? e.request.b64 : null);
}

export async function sendToXxe(id) {
  const e = await getEntry(id);
  if (e) sendRequestToXxe(e.target, e.request.raw);
}

/** Save dialog → writes text to a file. */
export async function saveText(name, content) {
  try {
    const path = await invoke('save_text', { name, content });
    if (path) toast('Saved ' + path, 'ok', 4500);
  } catch (e) {
    toast('Save failed: ' + e, 'error');
  }
}

export const HIGHLIGHTS = [
  ['red', '#ef6461'], ['orange', '#f0963c'], ['yellow', '#e8c46a'], ['green', '#59c47d'], ['cyan', '#5fd1d6'],
  ['blue', '#6cb6ff'], ['pink', '#f082be'], ['magenta', '#c478f0'], ['gray', '#a0a0aa'],
];

export const annotate = (id, field, value) => invoke('history_annotate', { id, field, value });
/** Highlights or comments several items at once, with Undo (each gets its own old value back). */
export async function annotateMany(ids, field, value) {
  const before = new Map();
  for (const id of ids) {
    const old = rowById(id)?.[field] || '';
    if (old === value) continue;
    before.set(old, [...(before.get(old) || []), id]);
  }
  const changed = [...before.values()].flat();
  if (!changed.length) return;
  try {
    await invoke('history_annotate_many', { ids: changed, field, value });
  } catch (e) {
    return toast(String(e), 'error');
  }
  const n = `${changed.length.toLocaleString()} request${changed.length === 1 ? '' : 's'}`;
  const what = field === 'highlight' ? (value ? 'Highlighted' : 'Highlight removed from') : value ? 'Commented on' : 'Comment removed from';
  toast(`${what} ${n}`, 'ok', 7000, { label: 'Undo', onClick: async () => {
    for (const [old, list] of before) await invoke('history_annotate_many', { ids: list, field, value: old }).catch((e) => toast(String(e), 'error'));
  } });
}

/** Loads entries one after another (their bodies can be big) and collects what `fn` returns. */
export async function mapEntries(ids, fn) {
  const out = [];
  for (const id of ids) {
    const e = await getEntry(id);
    if (e) out.push(await fn(e, id));
  }
  return out;
}

export const MANY_TABS = 50;
/** One Repeater tab per request. */
export async function sendManyToRepeater(ids) {
  if (ids.length > MANY_TABS) return toast(`That would open ${ids.length.toLocaleString()} Repeater tabs — select at most ${MANY_TABS}`, 'warn', 4000);
  const n = await mapEntries(ids, (e) => emit('send:repeater', { target: e.target, text: toEditorText(e.request.raw), name: shortName(e.summary.method, e.summary.path) }));
  if (n.length) sentTo('repeater', `${n.length} requests`);
}

/** Pins them all; when all of them are pinned already, unpins them. */
export function togglePins(ids) {
  const on = !ids.every(isPinned);
  setPinned(ids, on);
  if (ids.every((id) => isPinned(id) === on)) toast(`${on ? 'Pinned' : 'Unpinned'} ${ids.length.toLocaleString()} requests`, 'ok', 1500);
}

export const deleteEntries = (ids) => invoke('history_delete', { ids });

export function showResponseInBrowser(id) {
  copyText(`http://belchy/show/${id}`);
  toast('URL copied. Paste it into a browser that is using the Belchy proxy.', 'info', 5000);
}

export function itemText(e) {
  return `${e.url}\n\n===== REQUEST =====\n${e.request.raw}\n\n===== RESPONSE =====\n${e.response ? e.response.raw : '(no response)'}\n`;
}

/** Shared keyboard shortcuts for any view showing history entries. `id`: one id or the selected ids. */
export function entryShortcuts(e, id) {
  if (Array.isArray(id)) {
    if (id.length > 1) return manyShortcuts(e, id);
    id = id[0];
  }
  if (id == null) return false;
  if (e.key === 'Delete' && !e.target.closest('textarea, input')) {
    e.preventDefault();
    deleteEntries([id]);
    return true;
  }
  if (saveKey(e)) { e.preventDefault(); saveFinding([{ entry: id }]); return true; }
  const mod = e.ctrlKey || e.metaKey;
  if (!mod || e.shiftKey || e.altKey) return false;
  const k = e.key.toLowerCase();
  if (k === 'r') { e.preventDefault(); sendToRepeater(id); return true; }
  if (k === 'i') { e.preventDefault(); sendToIntruder(id); return true; }
  if (k === 'b') { e.preventDefault(); const on = togglePin(id); toast(on ? `Pinned #${id} to the top of History` : `Unpinned #${id}`, 'ok', 1500); return true; }
  return false;
}

/** Ctrl+Shift+S: save as finding. */
export const saveKey = (e) => (e.ctrlKey || e.metaKey) && e.shiftKey && !e.altKey && e.key.toLowerCase() === 's';

function manyShortcuts(e, ids) {
  if (saveKey(e)) { e.preventDefault(); saveFinding(inOrder(ids)); return true; }
  if (e.key === 'Delete' && !e.target.closest('textarea, input')) {
    e.preventDefault();
    deleteEntries(ids);
    return true;
  }
  if (!(e.ctrlKey || e.metaKey) || e.shiftKey || e.altKey) return false;
  const run = { r: () => sendManyToRepeater(ids), b: () => togglePins(ids), i: () => toast('Intruder takes one request at a time', 'info') }[e.key.toLowerCase()];
  if (!run) return false;
  e.preventDefault();
  run();
  return true;
}
