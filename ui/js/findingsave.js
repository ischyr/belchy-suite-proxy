// "Save as finding…": keeps requests, with their responses, as the proof of something the user has
// confirmed. Used by the menus of every page, the Repeater button and Checks & Issues; the page that
// shows them is views/findings.js, the storage is proofs.rs.
//
// A source is one request to keep:
//   { entry } | { issue } | { target, request, request_b64?, response?, response_b64? }  (+ marker, caption)
import { h, toast, modal, statusClass, toEditorText } from './util.js';
import { iconEl } from './icons.js';
import { invoke } from './api.js';
import { emit } from './store.js';
import { VULNS } from './guide-data.js';

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
export const SEV_LABEL = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Info' };
export const STATUS_LABEL = { to_check: 'To check', confirmed: 'Confirmed', reported: 'Reported', fixed: 'Fixed', accepted: 'Risk accepted', not_a_bug: 'Not a bug' };
export const MAX_AT_ONCE = 100;
const ROWS = 8; // requests listed one by one in the dialog

let last = null; // the finding saved to last, offered first in "Add to a finding"

export const sevHtml = (s) => `<span class="sev sev-${s}">${SEV_LABEL[s]}</span>`;
export const options = (map, value) => Object.entries(map).map(([v, l]) => h('option', { value: v, selected: v === value }, l));

/** Where `marker` is in `text`, whatever the line breaks and spaces (a selection may come from the
 *  Pretty view, the answer is compact): the text as it stands there, or ''. */
export function locate(text, marker) {
  const m = marker.trim();
  if (!m || !text) return '';
  if (text.includes(m)) return m;
  const want = m.replace(/\s+/g, '').toLowerCase();
  const flat = text.replace(/\s+/g, '').toLowerCase();
  let i = flat.indexOf(want);
  if (i < 0) return '';
  // back to the position in the text with its spaces
  let from = -1;
  for (let at = 0, n = 0; at < text.length; at++) {
    if (/\s/.test(text[at])) continue;
    if (n === i) from = from < 0 ? at : from;
    if (n === i + want.length - 1) return text.slice(from, at + 1);
    n++;
  }
  return '';
}
export const holds = (text, marker) => !!locate(text, marker);

// what people write in a title, and the Guide entry it means
const ALSO = { idor: 'IDOR / BOLA', bola: 'IDOR / BOLA', xss: 'Reflected XSS', 'cross site scripting': 'Reflected XSS', 'dom xss': 'DOM-based XSS', ssrf: 'Server-side request forgery (SSRF)', ssti: 'Server-side template injection (SSTI)', csti: 'Client-side template injection (CSTI)',
  xxe: 'XML external entity (XXE)', lfi: 'Local file inclusion / path traversal', 'path traversal': 'Local file inclusion / path traversal', 'local file inclusion': 'Local file inclusion / path traversal', rfi: 'Remote file inclusion', cors: 'CORS misconfiguration',
  'rate limit': 'Missing rate limiting', 'rate limiting': 'Missing rate limiting', 'user enumeration': 'User / account enumeration', 'account enumeration': 'User / account enumeration', 'file upload': 'Unrestricted file upload', 'request smuggling': 'HTTP request smuggling / desync',
  'csp': 'Weak Content-Security-Policy', 'security headers': 'Missing security headers', 'crlf injection': 'CRLF / HTTP response splitting', 'response splitting': 'CRLF / HTTP response splitting', 'broken access control': 'Missing / broken authorization', 'session fixation': 'Session fixation' };

/** The kind of vulnerability a title names, from the Guide ("SQL injection in id" → SQL injection). */
export function vulnOf(title) {
  const t = ` ${title.toLowerCase().replace(/[^a-z0-9]+/g, ' ')} `;
  const has = (name) => t.includes(` ${name.toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim()} `);
  let best = null;
  for (const v of VULNS) {
    for (const n of [v.name, ...(v.aka || []), ...Object.keys(ALSO).filter((k) => ALSO[k] === v.name)]) if (has(n) && n.length > (best?.n.length || 0)) best = { v, n };
  }
  return best?.v || null;
}

const B64_MAX = 1024 * 1024; // a message view holds the exact bytes up to here (http.rs)

/** A source from what a page shows: the request (text, or a view) and the view of its response. */
export function exchange(target, request, response = null, marker = '') {
  const exact = (v) => (v && typeof v !== 'string' && v.size <= B64_MAX ? v.b64 : null);
  const text = typeof request === 'string' ? request : request.raw;
  return { target, request: toEditorText(text), request_b64: exact(request), response: response ? (exact(response) ? response.raw : response.pretty) : null, response_b64: exact(response), answer: response?.pretty || '', marker };
}

/** Fills in what a source is about: { method, url, status, answer, title }. */
async function describe(s) {
  const url = (t, line) => {
    const p = line.split(' ')[1] || '/';
    const port = t.port === (t.tls ? 443 : 80) ? '' : `:${t.port}`;
    return /^https?:\/\//.test(p) ? p : `${t.tls ? 'https' : 'http'}://${t.host}${port}${p}`;
  };
  if (s.entry != null && !s.request) {
    const e = await invoke('history_get', { id: s.entry });
    if (!e) return null;
    return { method: e.summary.method, url: e.url, status: e.summary.status, answer: e.response ? e.response.pretty || e.response.raw : '', where: `#${s.entry}` };
  }
  if (s.issue != null) {
    const v = await invoke('issue_get', { id: s.issue });
    if (!v || !v.request.size) return null;
    return { method: v.request.raw.split(' ')[0], url: v.issue.url, status: +(/^HTTP\/[\d.]+ (\d+)/.exec(v.response?.raw || '')?.[1] || 0), answer: v.response?.raw || '' };
  }
  const line = toEditorText(s.request || '').split('\n')[0];
  return { method: line.split(' ')[0], url: url(s.target, line), status: +(/^HTTP\/[\d.]+ (\d+)/.exec(s.response || '')?.[1] || 0), answer: s.answer || s.response || '' };
}

const base = (u) => u.split(/[?#]/)[0];

/**
 * Asks what the requests prove and saves them. `preset` = { title, severity, what, impact, fix, note }.
 * Resolves with the finding's id, or null.
 */
export async function saveFinding(sources, preset = {}) {
  if (sources.length > MAX_AT_ONCE) return toast(`Select at most ${MAX_AT_ONCE} requests`, 'warn', 4000), null;
  let info;
  let list = [];
  try {
    [info, list] = await Promise.all([Promise.all(sources.map(describe)), invoke('finding_list').catch(() => [])]);
  } catch (e) {
    toast(String(e), 'error', 5000);
    return null;
  }
  const items = sources.map((s, i) => ({ s, i: info[i] })).filter((x) => x.i);
  if (sources.length && !items.length) return toast('The request is no longer in History', 'warn', 4000), null;

  return new Promise((resolve) => {
    let mode = 'new';
    let result = null;
    let saving = false;
    const here = items.length ? list.find((f) => f.proofs.some((p) => p.url && base(p.url) === base(items[0].i.url))) : null;
    let into = here?.id ?? (list.some((f) => f.id === last) ? last : list.at(-1)?.id) ?? null;

    // ---- a new finding
    const names = h('datalist', { id: 'fnd-names' }, VULNS.map((v) => h('option', { value: v.name })));
    const title = h('input', { class: 'input', list: 'fnd-names', placeholder: 'What did you find? For example: SQL injection in id', value: preset.title || '', spellcheck: 'false' });
    const sev = h('select', { class: 'select', 'aria-label': 'Severity' }, options(SEV_LABEL, preset.severity || 'medium'));
    const status = h('select', { class: 'select', 'aria-label': 'Status' }, options(STATUS_LABEL, 'confirmed'));
    const guide = h('div', { class: 'fnd-hint' });
    let sevTouched = !!preset.severity;
    sev.addEventListener('change', () => { sevTouched = true; });
    const known = () => (preset.what || preset.fix ? null : vulnOf(title.value));
    const fromGuide = () => {
      const v = known();
      guide.textContent = v ? `“${v.name}” is in the Guide: its description and fix are filled into the write-up.` : '';
      if (v && !sevTouched) { sev.value = v.sev; sev.dispatchEvent(new Event('change')); sevTouched = false; }
    };
    title.addEventListener('input', fromGuide);
    const newBox = h('div', { class: 'fnd-form' },
      h('div', { class: 'field' }, h('label', {}, 'Title'), title, names),
      h('div', { class: 'fnd-two' }, h('div', { class: 'field' }, h('label', {}, 'Severity'), sev), h('div', { class: 'field' }, h('label', {}, 'Status'), status)),
      guide);

    // ---- one that exists
    const filter = h('input', { class: 'input sm', placeholder: 'Find a finding', spellcheck: 'false' });
    const box = h('div', { class: 'fnd-pick', role: 'listbox', 'aria-label': 'Findings' });
    const renderPick = () => {
      const q = filter.value.trim().toLowerCase();
      const rows = [...list].reverse().filter((f) => !q || `${f.title} ${f.url}`.toLowerCase().includes(q));
      if (rows.length && !rows.some((f) => f.id === into)) into = rows[0].id;
      box.replaceChildren(...rows.map((f) => h('div', { class: 'fnd-pick-row' + (f.id === into ? ' sel' : ''), role: 'option', 'aria-selected': String(f.id === into), onclick: () => { into = f.id; renderPick(); }, ondblclick: () => save() },
        h('span', { html: sevHtml(f.severity) }), h('span', { class: 'fnd-pick-t' }, f.title), h('span', { class: 'fnd-pick-u mono' }, f.url), h('span', { class: 'faint' }, `${f.proofs.length} proof${f.proofs.length === 1 ? '' : 's'}`))));
      if (!rows.length) box.append(h('div', { class: 'fnd-hint' }, 'No finding matches'));
    };
    filter.addEventListener('input', renderPick);
    filter.hidden = list.length < 7;
    const oldBox = h('div', { class: 'fnd-form' }, filter, box);

    // ---- what proves it
    const captions = items.map(({ s }) => h('input', { class: 'input sm', placeholder: 'What does it show? (optional)', value: s.caption || '', spellcheck: 'false' }));
    const reqs = h('div', { class: 'fnd-reqs' }, items.slice(0, ROWS).map(({ i }, n) => h('div', { class: 'fnd-req' },
      h('span', { class: 'fnd-m mono' }, i.method), h('span', { class: 'fnd-u mono', title: i.url }, i.url),
      i.status ? h('span', { class: 'fnd-s mono ' + statusClass(i.status) }, String(i.status)) : h('span', { class: 'fnd-s faint' }, 'no answer'),
      captions[n])),
      items.length > ROWS ? h('div', { class: 'fnd-hint' }, `and ${items.length - ROWS} more requests`) : null);
    const one = items.length === 1 && items[0].i.answer;
    const marker = h('input', { class: 'input mono', placeholder: 'For example: uid=0(root)', value: (one && items[0].s.marker) || '', spellcheck: 'false' });
    const found = h('div', { class: 'fnd-hint' });
    const check = () => {
      const m = marker.value;
      const ok = one && holds(items[0].i.answer, m);
      found.className = 'fnd-hint' + (!m.trim() ? '' : ok ? ' ok' : ' bad');
      found.textContent = !m.trim() ? 'Text from the response. “Send again” looks for it, so you see at once whether the problem is still there.' : ok ? 'Found in the response' : 'Not in the saved response';
    };
    marker.addEventListener('input', check);
    check();

    const pages = h('div', {}, newBox, oldBox);
    const seg = h('div', { class: 'seg' }, [['new', 'New finding'], ['old', 'Add to a finding']].map(([m, l]) => h('button', { 'data-m': m, disabled: m === 'old' && !list.length, onclick: () => setMode(m) }, l)));
    const near = h('button', { class: 'btn ghost sm fnd-near', onclick: () => { into = here.id; setMode('old'); } });
    if (here) near.append(iconEl('plus'), h('span', {}, `Add to “${here.title}”, saved for this address`));
    function setMode(m) {
      mode = m;
      seg.querySelectorAll('button').forEach((b) => b.classList.toggle('on', b.dataset.m === m));
      newBox.hidden = m !== 'new';
      oldBox.hidden = m !== 'old';
      near.hidden = !here || m !== 'new';
      if (m === 'old') renderPick();
      if (go) go.textContent = m === 'new' ? 'Save finding' : 'Add to this finding';
    }

    async function save() {
      if (saving) return;
      if (mode === 'new' && !title.value.trim() && !items.length) return title.focus();
      saving = true;
      const v = known();
      const req = {
        finding: mode === 'old' ? into : null,
        title: title.value, severity: sev.value, status: status.value,
        what: preset.what || v?.summary || '', impact: preset.impact || '', fix: preset.fix || v?.fix || '',
        proofs: items.map(({ s }, n) => ({ entry: s.entry ?? null, issue: s.issue ?? null, target: s.target || null, request: s.request || null, request_b64: s.request_b64 || null,
          response: s.response || null, response_b64: s.response_b64 || null, caption: captions[n].value, marker: one ? marker.value : s.marker || '' })),
      };
      try {
        result = last = await invoke('finding_save', { req });
        close();
        const name = mode === 'old' ? list.find((f) => f.id === into)?.title : title.value.trim() || 'the finding';
        toast(mode === 'old' ? `Added to “${name}”` : `Saved “${name}”`, 'ok', 4500, { label: 'Open', onClick: () => openFinding(result) });
      } catch (e) {
        toast(String(e), 'error', 6000);
      }
      saving = false;
    }

    const body = h('div', { class: 'fnd-save' },
      h('div', { class: 'fnd-top' }, seg, near),
      pages,
      items.length ? h('div', { class: 'field' }, h('label', {}, items.length === 1 ? 'Request and response' : `${items.length} requests with their responses, in this order`), reqs) : null,
      one ? h('div', { class: 'field' }, h('label', {}, 'What in the response proves it (optional)'), marker, found) : null,
      preset.note ? h('div', { class: 'fnd-hint' }, preset.note) : null);
    const close = modal({
      title: items.length ? 'Save as finding' : 'New finding', body, width: 680,
      onClose: () => resolve(result),
      actions: [{ label: 'Cancel', action: (c) => c() }, { label: 'Save finding', cls: 'primary', action: save }],
    });
    const go = body.closest('.modal').querySelector('.modal-foot .primary');
    body.addEventListener('keydown', (e) => { if (e.key === 'Enter' && e.target.tagName === 'INPUT') { e.preventDefault(); save(); } });
    setMode('new');
    fromGuide();
    setTimeout(() => title.focus(), 30);
  });
}

/** History rows as sources, in the order they were sent. */
export const inOrder = (ids) => [...ids].sort((a, b) => a - b).map((id) => ({ entry: id }));

export function openFinding(id) {
  emit('navigate', 'findings');
  emit('finding:open', id);
}

/** Right-click › Save as finding… (`sources`: a function, asked when the item is clicked). */
export const findingItem = (sources, more = {}) => ({ label: 'Save as finding…', keywords: 'finding proof evidence vulnerability report poc validated confirmed save', action: async () => { const s = await sources(); if (s) saveFinding(s.list || s, s.preset); }, ...more });

/** An issue the tools reported, with everything it says already filled in. */
export async function saveIssue(id) {
  const v = await invoke('issue_get', { id }).catch(() => null);
  if (!v) return toast('This issue was deleted', 'warn');
  const i = v.issue;
  const at = [i.param && `Parameter: ${i.param}`, i.payload && `Payload: ${i.payload}`].filter(Boolean).join('\n');
  const marker = i.payload && v.response && holds(v.response.raw, i.payload) ? i.payload : '';
  return saveFinding(v.request.size ? [{ issue: id, marker, caption: i.param ? `${i.param}${i.payload ? ` = ${i.payload}` : ''}`.slice(0, 120) : '' }] : [], {
    title: i.name, severity: i.severity, what: [i.description, i.detail, at].filter(Boolean).join('\n\n'), fix: i.remediation || '',
    note: v.request.size ? '' : 'The request of this issue is no longer in History, so only the text is saved.',
  });
}

