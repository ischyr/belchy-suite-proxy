// Right-click menus (Burp-style) for history rows, request editors and message viewers.
import { invoke } from './api.js';
import { rowById, state } from './store.js';
import { contextMenu, copyText, readClipboard, toast, store, save, formDialog, confirmDialog, modal, h, toEditorText, originOf } from './util.js';
import { createJwtEditor, findJwt } from './jwteditor.js';
import {
  getEntry, sendToRepeater, sendToIntruder, sendToComparer, sendToDecoder, sendTextToComparer, sendRequestToRepeater,
  sendRequestToIntruder, addToScope, toCurl, saveText, HIGHLIGHTS, annotate, deleteEntries, showResponseInBrowser,
  itemText, sendToMacros, sendRequestToMacros, sendToFuzzer, sendRequestToFuzzer, runActiveChecks, runActiveChecksOnEntry,
  sendToOrganizer, sendRequestToOrganizer, sendToAccessControl, sendRequestToAccessControl,
  sendToBypasser, sendRequestToBypasser, sendToMinimizer, sendRequestToMinimizer, sendToSmuggle, sendRequestToSmuggle, sendToCache, sendRequestToCache, extractToWordlist, sendRequestToCors, sendToJwtTest, sendRequestToJwtTest, sendToOauthTest, sendRequestToOauthTest,
  sendToAssistant, sendRequestToAssistant, sendToRateLimit, sendRequestToRateLimit, sendTargetsToNuclei,
  sendToSoap, sendRequestToSoap, sendToXxe, sendRequestToXxe, sendToParamMiner, sendRequestToParamMiner, discoverOnMany, sendToApiLearn, sendRequestToApiLearn, fillRealIds, fillEntryIds, sendToUpload, sendRequestToUpload, runAuthMatrix, annotateMany, mapEntries, sendManyToRepeater, togglePins, MANY_TABS, saveSettings, autopilotEntry, autopilotRequest, aiscanEntry, aiscanRequest,
} from './actions.js';
import { featureOn } from './edition.js';
import { emit } from './store.js';
import { readAuth } from './oauthattack.js';
import { extensionMenuItems } from './extensions.js';
import { vaultInsertItem, sessionFromHistoryItem } from './vault.js';
import { changeMethod, changeBodyEncoding, requestUrl, requestFromUrl, extractLinks } from './reqtools.js';
import { openCsrfPoc } from './csrfpoc.js';
import { openClickjackPoc } from './clickjack.js';
import { stopItems } from './stoprules.js';
import { openRedirectTester } from './openredirect.js';
import { openSnapshotDialog } from './snapshot.js';
import { findingItem, exchange, inOrder, MAX_AT_ONCE } from './findingsave.js';
import { casesItem } from './casemaker.js';
import { compareMenu } from './comparewith.js';
import { isPinned, togglePin } from './pins.js';
import { blockOf, paneBlock } from './explainblock.js';
import { explainBlock } from './explain.js';
import { openPayloadHelp } from './payloadhelp.js';

/** "Explain …" for a message menu. `run()` opens the panel. */
export function explainItem(what, run) {
  const on = featureOn('assistant');
  return { label: `Explain ${what}`, disabled: !on, hint: on ? 'Alt+E' : 'Pro', keywords: 'ai what does it mean error stack trace technology next steps', action: run };
}

// ---------------------------------------------------------------- history rows
export function entryMenu(id, ev) {
  contextMenu(ev.clientX, ev.clientY, entryItems(id));
}

/** The history-entry actions (right-click menu and the Ctrl+K palette share this list). */
export function entryItems(id) {
  const row = rowById(id);
  const url = row ? `${originOf(row)}${row.path}${row.query ? '?' + row.query : ''}` : '';
  return [
    url && { header: url },
    row && { label: 'Add to scope', action: () => addToScope(row.host) },
    row && { label: 'Exclude from scope', action: () => addToScope(row.host, true) },
    { sep: true },
    { ...explainItem('the response', async () => {
      const e = await getEntry(id);
      if (e?.response) explainBlock({ kind: 'response', selection: '', before: '', after: '', message: toEditorText(e.response.pretty || e.response.raw), request: toEditorText(e.request.raw), target: e.target });
    }), hint: featureOn('assistant') ? '' : 'Pro', ...(row && row.length == null ? { disabled: true } : {}) },
    { label: 'Ask Assistant', action: () => sendToAssistant(id) },
    { label: 'Autopilot a parameter…', disabled: !featureOn('assistant'), hint: featureOn('assistant') ? '' : 'Pro', action: () => autopilotEntry(id) },
    { label: 'AI scan this request', disabled: !featureOn('assistant'), hint: featureOn('assistant') ? '' : 'Pro', action: () => aiscanEntry(id) },
    casesItem([id]),
    { sep: true },
    { label: 'Send to Intruder', hint: 'Ctrl+I', action: () => sendToIntruder(id) },
    { label: 'Send to Repeater', hint: 'Ctrl+R', action: () => sendToRepeater(id) },
    { label: 'Minimize request', action: () => sendToMinimizer(id) },
    { label: 'Evidence snapshot…', action: () => openSnapshotDialog({ entryId: id, title: url }) },
    { label: 'Send to Fuzzer', action: () => sendToFuzzer(id) },
    { label: 'Send to Macros', action: () => sendToMacros(id) },
    { label: 'Send to Organizer', action: () => sendToOrganizer(id) },
    findingItem(() => [{ entry: id }], { hint: 'Ctrl+Shift+S' }),
    { label: 'Send to Access Control', action: () => sendToAccessControl(id) },
    { label: 'Run Auth matrix on this request', disabled: !featureOn('auth_matrix'), hint: featureOn('auth_matrix') ? '' : 'Pro', action: () => runAuthMatrix([id]) },
    sessionFromHistoryItem(id),
    row && { label: 'Intercept', submenu: stopItems(row) },
    { label: 'Run active checks', action: () => runActiveChecksOnEntry(id) },
    { label: '403 / 401 bypass', action: () => sendToBypasser(id) },
    { label: 'Test for request smuggling', action: () => sendToSmuggle(id) },
    { label: 'Test its JWT', action: () => sendToJwtTest(id) },
    /(^|&)client_id=/.test(row?.query || '') && { label: 'Test this OAuth login', action: () => sendToOauthTest(id) },
    { label: 'Web cache tester', submenu: [
      { label: 'Cache poisoning (unkeyed inputs)', action: () => sendToCache(id, 'poison') },
      { label: 'Cache deception (path confusion)', action: () => sendToCache(id, 'decept') },
    ] },
    { label: 'Test rate limiting', action: () => sendToRateLimit(id) },
    { label: 'Generate CSRF PoC…', action: async () => { const e = await getEntry(id); if (e) openCsrfPoc(e.target, toEditorText(e.request.raw)); } },
    { label: 'Clickjacking PoC…', action: async () => { const e = await getEntry(id); if (e) openClickjackPoc(e.target, toEditorText(e.request.raw), e.response ? toEditorText(e.response.raw) : null); } },
    { label: 'Open redirect tester…', action: async () => { const e = await getEntry(id); if (e) openRedirectTester(e.target, toEditorText(e.request.raw)); } },
    { label: 'Discover hidden parameters…', action: () => sendToParamMiner(id) },
    { label: 'API', submenu: [
      { label: 'Learn what this endpoint needs', action: () => sendToApiLearn(id) },
      { label: 'Repeater, with IDs that exist now', action: () => fillEntryIds(id, false) },
      { label: 'Repeater, with IDs of new objects…', action: () => fillEntryIds(id, true) },
      { label: 'Import as API file', disabled: !(row && row.status === 200 && !/^(js|css|html|png|svg|ico|map)$/.test(row.ext || '')), action: () => emit('api:import', { id }) },
    ] },
    { label: 'Send to Upload tester', action: () => sendToUpload(id) },
    { label: 'Run Nuclei templates on this host', action: async () => { const e = await getEntry(id); if (e) sendTargetsToNuclei([originOf(e.target)]); } },
    { label: 'Send to SOAP workbench', action: () => sendToSoap(id) },
    row && /xml|soap|\.svg|wsdl/i.test(`${row.mime||''} ${row.path}`) && { label: 'Send to XXE workbench', action: () => sendToXxe(id) },
    row && /wsdl/i.test(`${row.path}?${row.query}`) && { label: 'Import WSDL into the SOAP workbench', action: () => { emit('navigate', 'soap'); emit('soap:import-history', { id }); } },
    ...extensionMenuItems(async () => { const e = await getEntry(id); return e && { target: e.target, request: toEditorText(e.request.raw), response: e.response ? toEditorText(e.response.raw) : null, url: e.url }; }),
    { label: 'Send to Comparer (request)', action: () => sendToComparer(id, 'request') },
    { label: 'Send to Comparer (response)', disabled: row && row.length == null, action: () => sendToComparer(id, 'response') },
    { label: 'Send to Decoder', submenu: [
      { label: 'Request', action: async () => sendToDecoder(toEditorText((await getEntry(id)).request.raw)) },
      { label: 'Response', disabled: row && row.length == null, action: async () => { const e = await getEntry(id); e.response && sendToDecoder(toEditorText(e.response.pretty)); } },
    ] },
    { label: 'Show response in browser', disabled: row && row.length == null, action: () => showResponseInBrowser(id) },
    { sep: true },
    { label: row && row.comment ? 'Edit comment' : 'Add comment', action: () => editComment(id) },
    {
      label: 'Highlight',
      submenu: highlightItems(row && row.highlight, (name) => annotate(id, 'highlight', name)),
    },
    { label: isPinned(id) ? 'Unpin from History' : 'Pin to the top of History', hint: 'Ctrl+B', keywords: 'pin star bookmark favourite', action: () => togglePin(id) },
    { label: 'Delete item', hint: 'Del', action: () => deleteEntries([id]) },
    { label: 'Clear history', danger: true, action: clearHistory },
    { sep: true },
    { label: 'Copy URL', action: () => copyText(url) },
    { label: 'Copy as curl command', action: async () => { const e = await getEntry(id); copyText(toCurl(e.url, e.request.raw)); } },
    { label: 'Copy links', disabled: row && row.length == null, action: () => copyLinks(id) },
    { label: 'Copy request', action: async () => copyText((await getEntry(id)).request.raw) },
    { label: 'Copy response', disabled: row && row.length == null, action: async () => { const e = await getEntry(id); e.response && copyText(e.response.raw); } },
    { label: 'Save item', action: async () => { const e = await getEntry(id); saveText(`belchy-item-${id}.txt`, itemText(e)); } },
  ];
}

/** Highlight colours as menu rows; `set(name)` gets '' for "None". */
export function highlightItems(current, set) {
  return [
    ...HIGHLIGHTS.map(([name, color]) => ({ label: name[0].toUpperCase() + name.slice(1), swatch: color, checked: current === name, action: () => set(name) })),
    { sep: true },
    { label: 'None', action: () => set('') },
  ];
}

const SAVE_MAX = 500;
/** What can be done with several History rows at once (right-click menu, selection bar, Ctrl+K). */
export function entriesItems(ids) {
  const rows = ids.map(rowById).filter(Boolean);
  const n = rows.length;
  const hosts = [...new Set(rows.map((r) => r.host))];
  const ai = featureOn('assistant');
  const tooMany = (max) => (n > max ? { disabled: true, hint: `up to ${max}` } : {});
  const entries = (fn) => mapEntries(ids, fn);
  const allOf = (get) => (rows.every((r) => get(r) === get(rows[0])) ? get(rows[0]) : null);
  const scope = async (exclude) => {
    const pats = hosts.map((x) => (exclude ? '!' : '') + x).filter((p) => !state.settings.scope.includes(p));
    if (!pats.length) return toast('Already in the scope rules', 'info');
    if (await saveSettings((s) => ({ scope: [...s.scope, ...pats] }))) toast(`${exclude ? 'Excluded' : 'Added'} ${pats.length} host${pats.length === 1 ? '' : 's'} ${exclude ? 'from' : 'to'} scope`, 'ok');
  };
  return [
    { header: `${n.toLocaleString()} requests selected` },
    { label: 'Send to Repeater', hint: n > MANY_TABS ? `up to ${MANY_TABS}` : 'Ctrl+R', disabled: n > MANY_TABS, action: () => sendManyToRepeater(ids) },
    { label: 'Send to Macros', ...tooMany(MANY_TABS), action: async () => { for (const id of ids) await sendToMacros(id); } },
    { label: 'Send to Organizer', ...tooMany(SAVE_MAX), action: async () => { for (const id of ids) await sendToOrganizer(id); } },
    findingItem(() => inOrder(ids), { label: 'Save as one finding…', hint: 'Ctrl+Shift+S', ...tooMany(MAX_AT_ONCE) }),
    ...compareMenu(ids, rows),
    { sep: true },
    { label: 'Run active checks', ...tooMany(SAVE_MAX), action: async () => runActiveChecks(await entries((e) => ({ target: e.target, request: e.request.raw }))) },
    { label: 'Run Auth matrix on these requests', disabled: !featureOn('auth_matrix'), hint: featureOn('auth_matrix') ? '' : 'Pro', action: () => runAuthMatrix(ids) },
    { label: 'Discover hidden parameters on these requests', action: () => discoverOnMany(ids) },
    { label: 'AI scan these requests', disabled: !ai || n > MANY_TABS, hint: !ai ? 'Pro' : n > MANY_TABS ? `up to ${MANY_TABS}` : '', action: () => aiscanEntry(ids) },
    casesItem(ids, 'Write test cases for these requests…'),
    { sep: true },
    { label: 'Highlight', submenu: highlightItems(allOf((r) => r.highlight), (name) => annotateMany(ids, 'highlight', name)) },
    { label: 'Comment…', action: () => editComments(ids) },
    { label: ids.every(isPinned) ? 'Unpin from History' : 'Pin to the top of History', hint: 'Ctrl+B', action: () => togglePins(ids) },
    { label: `Add ${hosts.length === 1 ? hosts[0] : `${hosts.length} hosts`} to scope`, action: () => scope(false) },
    { label: `Exclude ${hosts.length === 1 ? hosts[0] : `${hosts.length} hosts`} from scope`, action: () => scope(true) },
    { label: `Delete ${n.toLocaleString()} items`, hint: 'Del', danger: true, action: () => deleteEntries(ids) },
    { sep: true },
    { label: 'Copy URLs', action: () => copyText([...new Set(rows.map((r) => `${originOf(r)}${r.path}${r.query ? '?' + r.query : ''}`))].join('\n')) },
    { label: 'Copy as curl commands', ...tooMany(SAVE_MAX), action: async () => copyText((await entries((e) => toCurl(e.url, e.request.raw))).join('\n\n')) },
    { label: 'Save items', ...tooMany(SAVE_MAX), action: async () => saveText(`belchy-${n}-items.txt`, (await entries((e, id) => `######## #${id} ########\n${itemText(e)}`)).join('\n')) },
  ];
}

/** Right-click on the table: the menu of one row, or of everything that is selected. */
export function rowsMenu(ids, ev) {
  if (ids.length > 1) contextMenu(ev.clientX, ev.clientY, entriesItems(ids));
  else entryMenu(ids[0], ev);
}

export async function editComments(ids) {
  const have = new Set(ids.map((id) => rowById(id)?.comment || ''));
  const mixed = have.size > 1;
  const r = await formDialog('Comment', [{ key: 'c', label: `Comment for ${ids.length.toLocaleString()} requests${mixed ? ' — replaces the comments some of them have' : ''}`, value: mixed ? '' : [...have][0] }], { ok: 'Save' });
  if (r) annotateMany(ids, 'comment', r.c.trim());
}

async function editComment(id) {
  const row = rowById(id);
  const r = await formDialog('Comment', [{ key: 'c', label: 'Comment for this item', value: row ? row.comment : '' }], { ok: 'Save' });
  if (r) annotate(id, 'comment', r.c);
}

async function clearHistory() {
  if (await confirmDialog('Clear HTTP history?', 'All captured requests and responses move to the trash — restore them with Ctrl+Z or from Trash.', { ok: 'Clear', danger: true })) invoke('history_clear');
}

async function copyLinks(id) {
  const e = await getEntry(id);
  if (!e.response) return;
  const links = extractLinks(originOf(e.target), e.response.pretty);
  if (!links.length) return toast('No links found in the response', 'info');
  copyText(links.join('\n'));
}

// ---------------------------------------------------------------- editor helpers
function convert(editor, op) {
  const sel = editor.selection();
  if (!sel.text) return;
  invoke('transform', { op, input: sel.text })
    .then((out) => editor.replaceRange(sel.start, sel.end, out))
    .catch((e) => toast(String(e), 'error'));
}

export function convertSelectionItem(editor) {
  const ro = editor.textarea.readOnly;
  const has = !!editor.selection().text;
  const c = (label, op) => ({ label, action: () => convert(editor, op) });
  return {
    label: 'Convert selection',
    disabled: ro || !has,
    submenu: [
      { label: 'URL', submenu: [c('URL-encode key characters', 'url-encode'), c('URL-encode all characters', 'url-encode-all'), c('URL-decode', 'url-decode')] },
      { label: 'HTML', submenu: [c('HTML-encode key characters', 'html-encode'), c('HTML-decode', 'html-decode')] },
      { label: 'Base64', submenu: [c('Base64-encode', 'base64-encode'), c('Base64URL-encode', 'base64url-encode'), c('Base64-decode', 'base64-decode')] },
      { label: 'Hex', submenu: [c('Hex-encode', 'hex-encode'), c('Hex-decode', 'hex-decode')] },
      { label: 'Unicode-escape', action: () => convert(editor, 'unicode-escape') },
    ],
  };
}

export function clipboardItems(editor) {
  const ro = editor.textarea.readOnly;
  const has = !!editor.selection().text;
  return [
    { label: 'Cut', hint: 'Ctrl+X', disabled: ro || !has, action: () => { editor.focus(); document.execCommand('cut'); } },
    { label: 'Copy', hint: 'Ctrl+C', disabled: !has, action: () => copyText(editor.selection().text) },
    { label: 'Paste', hint: 'Ctrl+V', disabled: ro, action: async () => {
      try { const t = await readClipboard(); const s = editor.selection(); editor.replaceRange(s.start, s.end, t); }
      catch (e) { toast('Clipboard unavailable: ' + e, 'error'); }
    } },
    { label: 'Select all', hint: 'Ctrl+A', action: () => { editor.focus(); editor.textarea.select(); } },
  ];
}

function pickFile() {
  return new Promise((resolve) => {
    const input = h('input', { type: 'file' });
    input.addEventListener('change', async () => resolve(input.files[0] ? await input.files[0].text() : null));
    input.click();
  });
}

// URL-encode as you type -------------------------------------------------------
const TYPE_ENCODE = new Set([' ', '&', '+', ';', '=', '?', '#', '"', "'", '<', '>']);
export const urlEncodeTyping = { get: () => store('urlEncodeTyping', false), set: (v) => save('urlEncodeTyping', v) };

export function enableUrlEncodeTyping(editor) {
  let busy = false;
  editor.textarea.addEventListener('beforeinput', (e) => {
    if (busy || editor.rawInsert || e.inputType !== 'insertText' || !e.data || e.data.length !== 1 || !urlEncodeTyping.get()) return;
    if (!TYPE_ENCODE.has(e.data)) return;
    e.preventDefault();
    busy = true;
    document.execCommand('insertText', false, '%' + e.data.charCodeAt(0).toString(16).toUpperCase().padStart(2, '0'));
    busy = false;
  });
}

// ---------------------------------------------------------------- request editor menu
/**
 * opts: editor, getTarget(), setTarget(t), name(), response() → view|null,
 *       history() → [{text,response}] (optional), duplicate (Send to Repeater action)
 */
export function requestEditorMenu(ev, opts) {
  if (ev.explain) return explainRequest(opts, ev.anchor);
  contextMenu(ev.clientX, ev.clientY, requestEditorItems(opts));
}

/** A payload as it has to be written at this place of a request: URL-encoded in the request line and
 *  in form bodies, escaped inside JSON, as it is elsewhere. {{oob}} stays: it is filled in on sending. */
async function encodeFor(text, at, payload) {
  const sep = text.indexOf('\n\n');
  const type = (/^content-type:\s*([^;\r\n]+)/im.exec(sep < 0 ? text : text.slice(0, sep)) || [])[1] || '';
  const inBody = sep >= 0 && at > sep;
  if (at <= text.indexOf('\n') || (inBody && /x-www-form-urlencoded/i.test(type))) {
    const parts = await Promise.all(payload.split('{{oob}}').map((p) => (p ? invoke('transform', { op: 'url-encode', input: p }) : '')));
    return parts.join('{{oob}}');
  }
  if (inBody && /json/i.test(type)) return JSON.stringify(payload).slice(1, -1);
  return payload;
}

/** Payload helper for a request editor: the selection (or the cursor) is where the payload goes. */
function payloadHelpFor(opts, sel) {
  const ed = opts.editor;
  const text = ed.value;
  const { start, end } = ed.selection();
  // folded uploads shift positions: then the request goes along without a marked place
  const at = sel && !ed.hasFolds();
  openPayloadHelp({
    target: opts.getTarget(),
    request: at ? `${text.slice(0, start)}§${text.slice(start, end)}§${text.slice(end)}` : text,
    insert: at && !ed.textarea.readOnly ? async (p) => ed.replaceRange(start, end, await encodeFor(text, start, p)) : null,
  });
}

function explainRequest(opts, anchor, whole = false) {
  const text = opts.editor.value;
  explainBlock(blockOf(opts.editor, { kind: 'request', message: text, request: text, target: opts.getTarget(), whole }), anchor);
}

/** The request-editor actions. `palette`: leave out the cursor / selection / clipboard items,
 *  which only make sense with the editor focused (the Ctrl+K palette lists the rest). */
export function requestEditorItems(opts, { palette = false } = {}) {
  const { editor } = opts;
  const ro = editor.textarea.readOnly;
  const text = () => editor.value;
  const target = opts.getTarget();
  const sel = palette ? '' : editor.selection().text;
  const replaceAll = (v) => editor.setValueUndoable(v);
  const editing = !palette && !ro;
  const fill = async (fresh) => {
    const before = text();
    const out = await fillRealIds(opts.getTarget(), before, fresh);
    if (!out) return;
    if (text() === before) replaceAll(out);
    else sendRequestToRepeater(opts.getTarget(), out, 'with real IDs'); // edited meanwhile: keep that
  };

  return [
    { label: 'Send to Intruder', hint: 'Ctrl+I', action: () => sendRequestToIntruder(opts.getTarget(), text()) },
    { label: 'Send to Repeater', hint: 'Ctrl+R', action: () => (opts.duplicate ? opts.duplicate() : sendRequestToRepeater(opts.getTarget(), text(), opts.name ? opts.name() : undefined)) },
    { label: 'Send to Fuzzer', action: () => sendRequestToFuzzer(opts.getTarget(), text()) },
    { label: 'Send to Macros', action: () => sendRequestToMacros(opts.getTarget(), text(), opts.name ? opts.name() : undefined) },
    { label: 'Send to Organizer', action: () => sendRequestToOrganizer(opts.getTarget(), text(), opts.name ? opts.name() : undefined, opts.response && opts.response() ? opts.response().raw : null) },
    findingItem(() => (opts.finding ? opts.finding() : [exchange(opts.getTarget(), text(), opts.response?.())]), opts.finding ? { hint: 'Ctrl+Shift+S' } : {}),
    { label: 'Send to Access Control', action: () => sendRequestToAccessControl(opts.getTarget(), text(), opts.response && opts.response() ? opts.response().raw : null) },
    { label: '403 / 401 bypass', action: () => sendRequestToBypasser(opts.getTarget(), text()) },
    { label: 'Minimize request', action: () => sendRequestToMinimizer(opts.getTarget(), text()) },
    { label: 'Test for request smuggling', action: () => sendRequestToSmuggle(opts.getTarget(), text()) },
    { label: 'Web cache tester', submenu: [
      { label: 'Cache poisoning (unkeyed inputs)', action: () => sendRequestToCache(opts.getTarget(), text(), 'poison') },
      { label: 'Cache deception (path confusion)', action: () => sendRequestToCache(opts.getTarget(), text(), 'decept') },
    ] },
    { label: 'Test CORS', action: () => sendRequestToCors(opts.getTarget(), text()) },
    { label: 'Send to XXE workbench', action: () => sendRequestToXxe(opts.getTarget(), text()) },
    { label: 'Generate CSRF PoC…', action: () => openCsrfPoc(opts.getTarget(), text()) },
    { label: 'Clickjacking PoC…', action: () => openClickjackPoc(opts.getTarget(), text(), opts.response && opts.response() ? toEditorText(opts.response().raw) : null) },
    { label: 'Open redirect tester…', action: () => openRedirectTester(opts.getTarget(), text()) },
    { label: 'Discover hidden parameters…', action: () => sendRequestToParamMiner(opts.getTarget(), text()) },
    { label: 'API', submenu: [
      { label: 'Learn what this endpoint needs', action: () => sendRequestToApiLearn(opts.getTarget(), text()) },
      { label: 'Fill in IDs that exist now', disabled: ro, action: () => fill(false) },
      { label: 'Fill in IDs of new objects…', disabled: ro, action: () => fill(true) },
    ] },
    { label: 'Send to Upload tester', action: () => sendRequestToUpload(opts.getTarget(), text()) },
    { label: 'Test rate limiting', action: () => sendRequestToRateLimit(opts.getTarget(), text()) },
    { label: 'Run Nuclei templates on this host', action: () => sendTargetsToNuclei([originOf(opts.getTarget())]) },
    explainItem(sel.trim() ? 'the selection' : 'this request', () => explainRequest(opts, editor.textarea.getBoundingClientRect(), palette)),
    { label: 'Ask Assistant', action: () => sendRequestToAssistant(opts.getTarget(), text(), opts.response && opts.response() ? opts.response().pretty || opts.response().raw : null) },
    { label: sel ? 'Payload helper for the selection…' : 'Payload helper…', disabled: !featureOn('assistant') || !opts.getTarget(), hint: featureOn('assistant') ? '' : 'Pro', keywords: 'ai filter waf bypass', action: () => payloadHelpFor(opts, sel) },
    { label: 'Autopilot a parameter…', disabled: !featureOn('assistant') || !opts.getTarget(), hint: featureOn('assistant') ? '' : 'Pro', action: () => autopilotRequest(opts.getTarget(), text(), sel) },
    { label: 'AI scan this request', disabled: !featureOn('assistant') || !opts.getTarget(), hint: featureOn('assistant') ? '' : 'Pro', action: () => aiscanRequest(opts.getTarget(), text()) },
    { label: 'Run active checks', action: () => runActiveChecks([{ target: opts.getTarget(), request: text() }]) },
    ...extensionMenuItems(() => ({ target: opts.getTarget(), request: text(), response: opts.response && opts.response() ? toEditorText(opts.response().raw) : null }), ro ? null : (t) => replaceAll(t)),
    { label: 'Send to Comparer', action: () => sendTextToComparer(text(), 'request') },
    { label: sel ? 'Send selection to Decoder' : 'Send to Decoder', action: () => sendToDecoder(sel || text()) },
    { sep: true },
    { label: 'Find and replace…', hint: 'Ctrl+H', disabled: ro, action: () => editor.openFind({ replace: true }) },
    { label: 'Change request method', disabled: ro, action: () => replaceAll(changeMethod(text())) },
    { label: 'Change body encoding', disabled: ro, action: () => replaceAll(changeBodyEncoding(text())) },
    { sep: true },
    { label: 'Copy URL', action: () => copyText(requestUrl(opts.getTarget(), text())) },
    { label: 'Copy as curl command', action: () => copyText(toCurl(requestUrl(opts.getTarget(), text()), text())) },
    { label: 'Copy to file', action: () => saveText('request.txt', text()) },
    { label: 'Paste from file', disabled: ro, action: async () => { const t = await pickFile(); if (t != null) replaceAll(toEditorText(t)); } },
    opts.response && { label: 'Save item', action: () => {
      const r = opts.response();
      saveText('belchy-item.txt', `${requestUrl(opts.getTarget(), text())}\n\n===== REQUEST =====\n${text()}\n\n===== RESPONSE =====\n${r ? toEditorText(r.raw) : '(no response)'}\n`);
    } },
    opts.history && { label: 'Save entire history', disabled: !opts.history().length, action: () => {
      const all = opts.history().map((x, i) => `######## ${i + 1} ########\n===== REQUEST =====\n${x.text}\n\n===== RESPONSE =====\n${x.response ? toEditorText(x.response.raw) : '(no response)'}\n`).join('\n');
      saveText('belchy-repeater-history.txt', all);
    } },
    opts.setTarget && { label: 'Paste URL as request', disabled: ro, action: async () => {
      let url = '';
      try { url = (await readClipboard()).trim(); } catch { /* ignore */ }
      if (!/^https?:\/\//i.test(url)) {
        const r = await formDialog('Paste URL as request', [{ key: 'u', label: 'URL', value: url }], { ok: 'Create request' });
        if (!r) return;
        url = r.u.trim();
      }
      const built = requestFromUrl(url);
      if (!built) return toast('Not a valid http(s) URL', 'error');
      opts.setTarget(built.target);
      replaceAll(built.text);
    } },
    target && target.host && { label: 'Add to scope', action: () => addToScope(target.host) },
    editing && { label: 'Insert OOB payload ({{oob}})', action: () => { const s = editor.selection(); editor.replaceRange(s.start, s.end, '{{oob}}'); } },
    editing && hackvertorItem(editor),
    editing && vaultInsertItem(editor, target?.host),
    !ro && findJwt(text()) && { label: 'Edit JWT…', action: () => editJwt(editor) },
    findJwt(text()) && { label: 'Test its JWT', action: () => sendRequestToJwtTest(opts.getTarget(), text()) },
    readAuth(text()) && { label: 'Test this OAuth login', action: () => sendRequestToOauthTest(opts.getTarget(), text()) },
    { sep: true },
    !palette && convertSelectionItem(editor),
    { label: 'URL-encode as you type', checked: urlEncodeTyping.get(), action: () => { urlEncodeTyping.set(!urlEncodeTyping.get()); toast(`URL-encode as you type: ${urlEncodeTyping.get() ? 'on' : 'off'}`, 'info', 1800); } },
    { sep: true },
    ...(palette ? [] : clipboardItems(editor)),
  ];
}

/** Hackvertor-style convert tags: wrap the selection (or insert a generator). They are expanded
 *  to the encoded value when the request is sent (Repeater, Intruder/Fuzzer and group send). */
function hackvertorItem(editor) {
  const wrap = (tag) => { const s = editor.selection(); editor.replaceRange(s.start, s.end, `<@${tag}>${s.text}<@/${tag}>`); };
  const insert = (tag) => { const s = editor.selection(); editor.replaceRange(s.start, s.end, `<@${tag}/>`); };
  const enc = ['base64', 'base64url', 'url', 'urlencodeall', 'hex', 'html', 'md5', 'sha1', 'sha256', 'sha512', 'uppercase', 'lowercase', 'reverse'];
  const dec = ['d_base64', 'd_url', 'd_hex', 'd_html'];
  return {
    label: 'Hackvertor (convert on send)',
    submenu: [
      { header: 'Encode / hash — wraps the selection' },
      ...enc.map((t) => ({ label: t, action: () => wrap(t) })),
      { sep: true },
      { header: 'Decode' },
      ...dec.map((t) => ({ label: t, action: () => wrap(t) })),
      { sep: true },
      { header: 'Generate — inserts at the cursor' },
      { label: 'random (16)', action: () => insert('random(16)') },
      { label: 'random hex (16)', action: () => insert('random_hex(16)') },
      { label: 'timestamp', action: () => insert('timestamp') },
      { label: 'uuid', action: () => insert('uuid') },
    ],
  };
}

/** Opens the JWT editor on the token in an editable request; Apply writes the forged token back. */
function editJwt(editor) {
  const shown = editor.displayValue != null ? editor.displayValue : editor.value;
  const tok = findJwt(shown);
  if (!tok) return toast('No JWT found in this request', 'info');
  let close;
  const jwt = createJwtEditor(tok, {
    onApply: (newTok) => {
      const i = (editor.displayValue != null ? editor.displayValue : editor.value).indexOf(tok);
      if (i >= 0) {
        editor.replaceRange(i, i + tok.length, newTok);
        toast('Token replaced in the request', 'ok', 1800);
      }
      close();
    },
  });
  close = modal({ title: 'Edit JWT', width: 900, body: jwt.el, actions: [{ label: 'Close', action: (c) => c() }] });
}

// ---------------------------------------------------------------- read-only message viewers
/**
 * opts: pane (createMessagePane), kind: 'request'|'response', target() (optional),
 *       entryId() (optional, enables Show response in browser), label,
 *       request() (optional: the request a response answers, when the pane doesn't know it)
 */
/** What a message viewer shows, as the proof of a finding. Text selected in the response is what proves it. */
function viewerSource(opts, target, id, sel) {
  const marker = opts.kind === 'response' ? sel.trim() : '';
  if (opts.finding) return opts.finding(marker);
  if (id != null) return [{ entry: id, marker }];
  const v = opts.pane.current();
  const other = opts.pair?.().current(); // the pane beside it
  return [opts.kind === 'response' ? exchange(target, other || opts.request(), v, marker) : exchange(target, v, other || opts.response?.())];
}

export function viewerMenu(ev, opts) {
  const { pane } = opts;
  const v = pane.current();
  if (!v) return;
  const ed = pane.editor;
  const sel = ed.selection().text;
  const raw = toEditorText(v.raw);
  const target = opts.target ? opts.target() : null;
  const id = opts.entryId ? opts.entryId() : null;
  const isReq = opts.kind === 'request';
  const explain = (anchor) => explainBlock(paneBlock(pane, { kind: isReq ? 'request' : 'response', target, request: opts.request ? opts.request() : null }), anchor);
  if (ev.explain) return explain(ev.anchor);
  contextMenu(ev.clientX, ev.clientY, [
    isReq && target && { label: 'Send to Intruder', hint: 'Ctrl+I', action: () => sendRequestToIntruder(target, raw) },
    isReq && target && { label: 'Send to Repeater', hint: 'Ctrl+R', action: () => sendRequestToRepeater(target, raw) },
    isReq && target && { label: 'Send to Fuzzer', action: () => sendRequestToFuzzer(target, raw) },
    isReq && target && { label: 'Send to Macros', action: () => sendRequestToMacros(target, raw) },
    isReq && target && { label: 'Send to Organizer', action: () => sendRequestToOrganizer(target, raw) },
    (opts.finding || id != null || (target && (isReq || opts.request || opts.pair?.().current()))) && findingItem(() => viewerSource(opts, target, id, sel)),
    isReq && target && { label: 'Send to Access Control', action: () => sendRequestToAccessControl(target, raw, opts.response && opts.response() ? opts.response().raw : null) },
    isReq && target && { label: '403 / 401 bypass', action: () => sendRequestToBypasser(target, raw) },
    isReq && target && { label: 'Minimize request', action: () => sendRequestToMinimizer(target, raw) },
    id != null && { label: 'Evidence snapshot…', action: () => openSnapshotDialog({ entryId: id }) },
    isReq && target && { label: 'Test for request smuggling', action: () => sendRequestToSmuggle(target, raw) },
    isReq && target && { label: 'Web cache tester', submenu: [
      { label: 'Cache poisoning (unkeyed inputs)', action: () => sendRequestToCache(target, raw, 'poison') },
      { label: 'Cache deception (path confusion)', action: () => sendRequestToCache(target, raw, 'decept') },
    ] },
    isReq && target && { label: 'Test CORS', action: () => sendRequestToCors(target, raw) },
    isReq && target && findJwt(raw) && { label: 'Test its JWT', action: () => sendRequestToJwtTest(target, raw) },
    isReq && target && readAuth(raw) && { label: 'Test this OAuth login', action: () => sendRequestToOauthTest(target, raw) },
    isReq && target && { label: 'Clickjacking PoC…', action: () => openClickjackPoc(target, raw, opts.response && opts.response() ? toEditorText(opts.response().raw) : null) },
    isReq && target && { label: 'Open redirect tester…', action: () => openRedirectTester(target, raw) },
    isReq && target && { label: 'Discover hidden parameters…', action: () => sendRequestToParamMiner(target, raw) },
    isReq && target && { label: 'Send to Upload tester', action: () => sendRequestToUpload(target, raw) },
    isReq && target && { label: 'Send to SOAP workbench', action: () => sendRequestToSoap(target, raw) },
    isReq && target && { label: 'Send to XXE workbench', action: () => sendRequestToXxe(target, raw) },
    isReq && target && { label: 'Test rate limiting', action: () => sendRequestToRateLimit(target, raw) },
    isReq && target && { label: 'Run Nuclei templates on this host', action: () => sendTargetsToNuclei([originOf(target)]) },
    explainItem(sel.trim() ? 'the selection' : `this ${isReq ? 'request' : 'response'}`, () => explain(pane.el.getBoundingClientRect())),
    id != null ? { label: 'Ask Assistant', action: () => sendToAssistant(id) } : isReq && target && { label: 'Ask Assistant', action: () => sendRequestToAssistant(target, raw, opts.response && opts.response() ? opts.response().pretty || opts.response().raw : null) },
    isReq && target && { label: 'Run active checks', action: () => runActiveChecks([{ target, request: raw }]) },
    { label: 'Send to Comparer', action: () => sendTextToComparer(raw, opts.kind) },
    { label: 'Extract to wordlist', action: () => extractToWordlist(raw) },
    { label: sel ? 'Send selection to Decoder' : 'Send to Decoder', action: () => sendToDecoder(sel || toEditorText(v.pretty)) },
    !isReq && id != null && { label: 'Show response in browser', action: () => showResponseInBrowser(id) },
    { sep: true },
    isReq && target && { label: 'Copy URL', action: () => copyText(requestUrl(target, raw)) },
    isReq && target && { label: 'Copy as curl command', action: () => copyText(toCurl(requestUrl(target, raw), raw)) },
    !isReq && target && { label: 'Copy links', action: () => { const l = extractLinks(originOf(target), toEditorText(v.pretty)); l.length ? copyText(l.join('\n')) : toast('No links found', 'info'); } },
    { label: 'Copy to file', action: () => saveText(isReq ? 'request.txt' : 'response.txt', raw) },
    { sep: true },
    { label: 'Copy', hint: 'Ctrl+C', disabled: !sel, action: () => copyText(sel) },
    { label: 'Copy all', action: () => copyText(raw) },
    { label: 'Select all', hint: 'Ctrl+A', action: () => { ed.focus(); ed.textarea.select(); } },
  ]);
}
