// Result window for extensions: `belchy.report({...})` from a worker opens this modal. The report
// is plain data (no HTML from the extension is ever injected) rendered with h():
//   { title, subtitle, severity, sections: [ {heading, text | list | kv | table | code + lang} ],
//     actions: [ {label, kind: 'repeater'|'intruder'|'copy'|'jwt'|'decoder', target, request, text, token} ] }
import { h, modal, toast } from './util.js';
import { iconEl } from './icons.js';
import { invoke } from './api.js';
import { emit } from './store.js';
import { sendRequestToRepeater, sendRequestToIntruder } from './actions.js';
import { highlightHttp, highlightCode } from './highlight.js';

const SEVS = ['critical', 'high', 'medium', 'low', 'info'];
const MAX_CODE = 200000;

const copy = (text) => invoke('clipboard_write', { text: String(text) }).then(() => toast('Copied', 'ok', 1200)).catch(() => toast('Copy failed', 'error'));

/** A code block with a language label and a Copy button (also used by the API reference). */
export function codeBlock(code, lang) {
  const text = String(code ?? '').slice(0, MAX_CODE);
  const pre = h('pre', { class: 'xr-pre' });
  try {
    if (lang === 'http') pre.innerHTML = highlightHttp(text);
    else if (lang) pre.innerHTML = highlightCode(text, lang);
    else pre.textContent = text;
  } catch { pre.textContent = text; }
  return h('div', { class: 'xr-code' },
    h('div', { class: 'xr-code-head' }, h('span', {}, lang || 'text'), h('div', { class: 'spacer' }),
      h('button', { class: 'btn sm ghost', onclick: () => copy(text) }, iconEl('copy'), 'Copy')),
    pre);
}

function section(s) {
  if (!s || typeof s !== 'object') return null;
  const el = h('section', { class: 'xr-sec' });
  if (s.heading) el.append(h('div', { class: 'xr-heading' }, String(s.heading)));
  if (s.text != null && String(s.text) !== '') el.append(h('div', { class: 'xr-text' }, String(s.text)));
  if (Array.isArray(s.list)) el.append(h('ul', { class: 'xr-list' }, s.list.slice(0, 500).map((x) => h('li', {}, String(x)))));
  if (s.kv && typeof s.kv === 'object') {
    const rows = Object.entries(s.kv).filter(([, v]) => v !== undefined && v !== null && v !== '');
    el.append(h('div', { class: 'xr-kv' }, rows.flatMap(([k, v]) => [h('span', { class: 'xr-k' }, k), h('span', { class: 'xr-v' }, typeof v === 'object' ? JSON.stringify(v) : String(v))])));
  }
  if (s.table && Array.isArray(s.table.rows)) {
    const cols = Array.isArray(s.table.columns) ? s.table.columns : [];
    el.append(h('div', { class: 'xr-table-wrap' }, h('table', { class: 'xr-table' },
      cols.length ? h('thead', {}, h('tr', {}, cols.map((c) => h('th', {}, String(c))))) : null,
      h('tbody', {}, s.table.rows.slice(0, 2000).map((r) => h('tr', {}, (Array.isArray(r) ? r : [r]).map((c) => h('td', {}, c == null ? '' : String(c)))))))));
  }
  if (s.code != null) el.append(codeBlock(s.code, s.lang));
  return el.childElementCount ? el : null; // conditional placeholders like { text: '' } render nothing
}

function actionButton(a, close) {
  const label = String(a.label || a.kind || 'Action');
  const run = () => {
    switch (a.kind) {
      case 'repeater': if (a.target && a.request) { sendRequestToRepeater(a.target, a.request, a.name); close(); } break;
      case 'intruder': if (a.target && a.request) { sendRequestToIntruder(a.target, a.request); close(); } break;
      case 'copy': copy(a.text ?? ''); break;
      case 'jwt': emit('navigate', 'jwt'); emit('send:jwt', String(a.token || '')); close(); break;
      case 'decoder': emit('navigate', 'decoder'); emit('send:decoder', String(a.text || '')); close(); break;
      default: toast(`Unknown action “${a.kind}”`, 'error');
    }
  };
  const ic = { repeater: 'repeater', intruder: 'intruder', copy: 'copy', jwt: 'jwt', decoder: 'decoder' }[a.kind];
  return h('button', { class: 'btn sm' + (a.primary ? ' primary' : ''), onclick: run }, ic ? iconEl(ic) : null, label);
}

/** Opens an extension's result window. */
export function showExtReport(info, report) {
  const r = report || {};
  const sev = SEVS.includes(r.severity) ? r.severity : null;
  let closeFn = () => {};
  const body = h('div', { class: 'xr' },
    (r.subtitle || sev) ? h('div', { class: 'xr-sub' }, sev ? h('span', { class: `sev sev-${sev}` }, sev) : null, r.subtitle ? h('span', { class: 'mono' }, String(r.subtitle)) : null) : null,
    (Array.isArray(r.sections) ? r.sections : []).slice(0, 100).map(section),
    Array.isArray(r.actions) && r.actions.length ? h('div', { class: 'xr-actions' }, r.actions.slice(0, 8).map((a) => actionButton(a, () => closeFn()))) : null,
    h('div', { class: 'xr-from' }, `From the extension “${info.name}” (v${info.version})`));
  closeFn = modal({ title: String(r.title || info.name), width: 880, body, actions: [{ label: 'Close', action: (c) => c() }] });
}
