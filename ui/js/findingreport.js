// Findings as text for a report: Markdown, or one HTML file with the pictures inside.
import { h, esc, toast, modal, copyText } from './util.js';
import { invoke } from './api.js';
import { SEVERITIES, SEV_LABEL, STATUS_LABEL, locate } from './findingsave.js';

const rank = (f) => SEVERITIES.indexOf(f.severity);
const day = (t) => new Date(t).toLocaleDateString(undefined, { year: 'numeric', month: 'long', day: 'numeric' });
/** What was last sent again, in words. */
const VERDICT = { there: 'still there', gone: 'no longer there', changed: 'the answer changed' };
const PARTS = [['what', 'Description'], ['impact', 'Impact'], ['steps', 'Steps to reproduce'], ['fix', 'How to fix it']];

const lastCheck = (f) => f.items.flatMap((p) => p.checks).filter((c) => VERDICT[c.verdict]).sort((a, b) => b.time - a.time)[0];
const ordered = (list) => [...list].sort((a, b) => rank(a) - rank(b));
const facts = (f) => [['Severity', SEV_LABEL[f.severity]], ['Status', STATUS_LABEL[f.status]], ['Address', f.url], ['Found', day(f.created)],
  ...((c) => (c ? [['Checked again', `${day(c.time)}: ${VERDICT[c.verdict]}`]] : []))(lastCheck(f))].filter(([, v]) => v);

/** A code fence longer than any inside the text. */
function fence(text) {
  const most = Math.max(2, ...(text.match(/`+/g) || []).map((x) => x.length));
  const f = '`'.repeat(most + 1);
  return `${f}http\n${text}\n${f}`;
}
const inline = (s) => { const t = '`'.repeat(Math.max(0, ...(s.match(/`+/g) || []).map((x) => x.length)) + 1); return t.length > 1 ? `${t} ${s} ${t}` : t + s + t; };
const mdText = (s) => s.replace(/([\\*_[\]<>#`|])/g, '\\$1');
const oneLine = (s) => s.replace(/\s+/g, ' ').trim();

/** { text, images: [[file, base64]] }. Pictures are written next to the file, in {files}/. */
export function toMarkdown(list, title = 'Findings') {
  const images = [];
  const out = [`# ${mdText(title)}`, ''];
  const all = ordered(list);
  if (all.length > 1) out.push('| # | Severity | Finding | Status |', '|---|---|---|---|', ...all.map((f, i) => `| ${i + 1} | ${SEV_LABEL[f.severity]} | ${mdText(oneLine(f.title))} | ${STATUS_LABEL[f.status]} |`), '');
  all.forEach((f, i) => {
    out.push(`## ${all.length > 1 ? `${i + 1}. ` : ''}${mdText(oneLine(f.title))}`, '', ...facts(f).map(([k, v]) => `- **${k}:** ${k === 'Address' ? inline(oneLine(v)) : v}`), '');
    for (const [k, label] of PARTS) if (f[k].trim()) out.push(`### ${label}`, '', f[k].trim(), '');
    if (f.items.length) out.push('### Proof', '');
    f.items.forEach((p, n) => {
      const cap = oneLine(p.caption);
      if (p.image) {
        const name = `${i + 1}-${n + 1}.${p.image[0].split('/')[1].replace('jpeg', 'jpg')}`;
        images.push([name, p.image[1]]);
        out.push(`**${n + 1}. ${mdText(cap) || 'Picture'}**`, '', `![${mdText(cap) || 'Picture'}]({files}/${name})`, '');
        return;
      }
      out.push(`**${n + 1}. ${mdText(cap) || inline(`${p.method} ${p.url}`)}**`, '', fence(p.request), '');
      if (p.response) out.push(fence(p.response), '');
      if (p.marker.trim()) out.push(`Proof in the response: ${inline(oneLine(p.marker))}`, '');
    });
  });
  return { text: out.join('\n'), images };
}

const CSS = `:root{color-scheme:light}body{font:15px/1.6 system-ui,-apple-system,"Segoe UI",sans-serif;color:#1d2433;background:#fff;max-width:980px;margin:40px auto;padding:0 24px}
h1{font-size:26px;margin:0 0 20px}h2{font-size:20px;margin:44px 0 10px;padding-top:20px;border-top:2px solid #dfe3ea}h3{font-size:15px;margin:22px 0 6px}
p{margin:0 0 10px;white-space:pre-wrap;overflow-wrap:anywhere}table{border-collapse:collapse;width:100%;margin-bottom:10px}td,th{text-align:left;padding:6px 10px;border-bottom:1px solid #e4e8ef;vertical-align:top;overflow-wrap:anywhere}
th{font-size:13px;color:#5b6474;font-weight:600}.facts th{width:130px}.s{display:inline-block;padding:1px 9px;border-radius:4px;font-size:12px;font-weight:700;color:#fff}
.critical{background:#a4161a}.high{background:#c2410c}.medium{background:#a16207}.low{background:#1d6fb8}.info{background:#5b6474}
figure{margin:0 0 18px}figcaption{font-weight:600;margin:14px 0 6px;overflow-wrap:anywhere}pre{font:12.5px/1.5 ui-monospace,Consolas,monospace;background:#f5f7fa;border:1px solid #dfe3ea;border-radius:6px;padding:10px 12px;margin:0 0 8px;white-space:pre-wrap;overflow-wrap:anywhere}
pre mark{background:#ffe27a;color:inherit;padding:0 1px}img{max-width:100%;border:1px solid #dfe3ea;border-radius:6px}a{color:#1d6fb8}@media print{body{margin:0;max-width:none}h2{break-after:avoid}pre{border-color:#ccc}}`;

/** The text with the proof marked. */
function marked(text, marker) {
  const m = locate(text, marker);
  return m ? text.split(m).map(esc).join(`<mark>${esc(m)}</mark>`) : esc(text);
}

export function toHtml(list, title = 'Findings') {
  const all = ordered(list);
  const sev = (f) => `<span class="s ${f.severity}">${SEV_LABEL[f.severity]}</span>`;
  const one = (f, i) => `<section id="f${i + 1}"><h2>${all.length > 1 ? `${i + 1}. ` : ''}${esc(f.title)}</h2>
<table class="facts">${facts(f).map(([k, v]) => `<tr><th>${k}</th><td>${k === 'Severity' ? sev(f) : esc(v)}</td></tr>`).join('')}</table>
${PARTS.filter(([k]) => f[k].trim()).map(([k, l]) => `<h3>${l}</h3><p>${esc(f[k].trim())}</p>`).join('\n')}
${f.items.length ? '<h3>Proof</h3>' : ''}${f.items.map((p, n) => `<figure><figcaption>${n + 1}. ${esc(p.caption || (p.image ? 'Picture' : `${p.method} ${p.url}`))}</figcaption>${
    p.image ? `<img alt="${esc(p.caption)}" src="data:${p.image[0]};base64,${p.image[1]}">` : `<pre>${esc(p.request)}</pre>${p.response ? `<pre>${marked(p.response, p.marker)}</pre>` : ''}`}</figure>`).join('\n')}</section>`;
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>${esc(title)}</title><style>${CSS}</style></head><body>
<h1>${esc(title)}</h1>
${all.length > 1 ? `<table><tr><th>#</th><th>Severity</th><th>Finding</th><th>Status</th></tr>${all.map((f, i) => `<tr><td>${i + 1}</td><td>${sev(f)}</td><td><a href="#f${i + 1}">${esc(f.title)}</a></td><td>${STATUS_LABEL[f.status]}</td></tr>`).join('')}</table>` : ''}
${all.map(one).join('\n')}
</body></html>
`;
}

/** Asks for the format and saves or copies the report. */
export function openReport(ids) {
  let format = 'html';
  const chk = (label, on, note) => { const i = h('input', { type: 'checkbox', checked: on }); return { i, el: h('label', { class: 'fnd-chk' }, i, h('span', {}, label, h('span', { class: 'fnd-hint' }, note))) }; };
  const hide = chk('Hide cookies, tokens and passwords', true, 'Their names stay. Values in your own text and in pictures are not changed.');
  const full = chk('Whole responses', false, 'Otherwise long ones are cut to the part around the proof.');
  const title = h('input', { class: 'input', value: 'Findings', spellcheck: 'false' });
  const seg = h('div', { class: 'seg' }, [['html', 'HTML'], ['md', 'Markdown']].map(([v, l]) => h('button', { 'data-m': v, class: v === format ? 'on' : '', onclick: () => {
    format = v;
    seg.querySelectorAll('button').forEach((b) => b.classList.toggle('on', b.dataset.m === v));
    about.textContent = ABOUT[v];
  } }, l)));
  const ABOUT = { html: 'One file with the pictures inside. Opens in a browser, and prints well.', md: 'For a report written in Markdown. Pictures go into a folder next to the file.' };
  const about = h('div', { class: 'fnd-hint' }, ABOUT.html);
  const build = async () => {
    const list = await invoke('finding_report', { ids, hide: hide.i.checked, full: full.i.checked });
    const name = title.value.trim() || 'Findings';
    return format === 'md' ? toMarkdown(list, name) : { text: toHtml(list, name), images: [] };
  };
  const fail = (e) => toast(String(e), 'error', 6000);
  const n = ids.length;
  modal({
    title: `Report: ${n} finding${n === 1 ? '' : 's'}`, width: 520,
    body: h('div', { class: 'fnd-save' },
      h('div', { class: 'field' }, h('label', {}, 'Title'), title),
      h('div', { class: 'field' }, h('label', {}, 'Format'), h('div', {}, seg), about),
      hide.el, full.el, h('div', { class: 'fnd-hint' }, 'Your private notes are never part of it.')),
    actions: [
      { label: 'Cancel', action: (c) => c() },
      { label: 'Copy as Markdown', action: async (c) => {
        try {
          const list = await invoke('finding_report', { ids, hide: hide.i.checked, full: full.i.checked });
          const r = toMarkdown(list, title.value.trim() || 'Findings');
          await copyText(r.text.replace(/!\[([^\]]*)\]\(\{files\}\/[^)]*\)/g, '_(picture: $1)_'));
          if (r.images.length) toast('Copied. Pictures are not part of copied text: use Save for them.', 'info', 4500);
          c();
        } catch (e) { fail(e); }
      } },
      { label: 'Save…', cls: 'primary', action: async (c) => {
        try {
          const r = await build();
          const path = await invoke('finding_report_save', { name: format === 'md' ? 'findings.md' : 'findings.html', content: r.text, images: r.images });
          if (path) { toast(`Saved ${path}`, 'ok', 5000); c(); }
        } catch (e) { fail(e); }
      } },
    ],
  });
}
