// Guide: an in-app reference of web vulnerabilities — what each is, how to spot it, how to exploit
// it, how to fix it, and which Belchy tool to use — plus the important HTTP headers, a glossary,
// the issue catalog (CWE), categorised test cases and a pentest methodology. Everything is
// searchable from one box and every entry of a kind has the same structure.
import { h, esc, debounce, copyText, toast, store, save } from '../util.js';
import { iconEl } from '../icons.js';
import { emit, on } from '../store.js';
import { CATS, VULNS, HEADERS } from '../guide-data.js';
import { GLOSSARY, CATALOG, TESTCASES, METHODOLOGY, WSTG, MINDEX } from '../guide-ref.js';

const SEV_LABEL = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Info' };
const TOOL_LABEL = {
  repeater: 'Repeater', intruder: 'Intruder', fuzzer: 'Fuzzer', cors: 'CORS tester', jwt: 'JWT editor',
  oauth: 'OAuth analyzer', xxe: 'XXE tester', upload: 'Upload tester', headers: 'Security headers',
  authmatrix: 'Auth matrix', authz: 'Access control', idor: 'IDOR hunter', ratelimit: 'Rate limit',
  params: 'Param discovery', bypasser: '403 bypass', jsrecon: 'JS analyzer', apispec: 'API spec',
  nuclei: 'Nuclei', soap: 'SOAP/XML', comparer: 'Comparer', decoder: 'Decoder', checks: 'Checks',
  scanning: 'Scanning', macros: 'Macros',
};

let root, main, railEl, searchIn;
let section = store('guide-section', 'cat:injection');
let q = '';

// -------------------------------------------------------------------- entry renderers
const sevChip = (s) => h('span', { class: `sev sev-${s}` }, SEV_LABEL[s] || s);
const akaTags = (aka) => (aka && aka.length ? h('span', { class: 'gv-aka' }, aka.map((a) => h('span', { class: 'gv-tag' }, a))) : null);
const toolLink = (tool) => (tool ? h('a', { class: 'gv-tool', title: `Open ${TOOL_LABEL[tool] || tool}`, onclick: () => emit('navigate', tool) }, iconEl('external'), `In Belchy: ${TOOL_LABEL[tool] || tool}`) : null);
const bulletList = (title, items) => (items && items.length ? h('div', { class: 'gv-block' }, h('div', { class: 'gv-block-h' }, title), h('ul', { class: 'gv-ul' }, items.map((x) => h('li', { html: codeize(x) })))) : null);
const para = (title, text) => (text ? h('div', { class: 'gv-block' }, h('div', { class: 'gv-block-h' }, title), h('p', { class: 'gv-p', html: codeize(text) })) : null);

// `inline code` → <code>, keep the rest escaped
function codeize(s) {
  return esc(String(s)).replace(/`([^`]+)`/g, (_, c) => `<code>${c}</code>`);
}

function vulnCard(v) {
  return h('article', { class: 'gv-card', id: `v-${v.id}` },
    h('div', { class: 'gv-card-head' },
      h('h3', {}, v.name), sevChip(v.sev),
      v.cwe && v.cwe.length ? h('span', { class: 'gv-cwe' }, v.cwe.map((c) => h('a', { class: 'gv-cwe-tag', href: `https://cwe.mitre.org/data/definitions/${c.replace('CWE-', '')}.html`, target: '_blank', rel: 'noopener', title: 'Open CWE (needs internet)' }, c))) : null,
      akaTags(v.aka),
      h('div', { class: 'spacer' }), toolLink(v.tool)),
    para('What it is', v.summary),
    bulletList('How to spot it', v.spot),
    bulletList('How to exploit it', v.exploit),
    para('How to fix it', v.fix));
}

function headerCard(hd) {
  return h('article', { class: 'gv-card', id: `h-${hd.id}` },
    h('div', { class: 'gv-card-head' }, h('h3', {}, hd.name), sevChip(hd.sev), akaTags(hd.aka), h('div', { class: 'spacer' }), toolLink('headers')),
    para('What it does', hd.summary),
    para('Risk if wrong', hd.risk),
    para('How to test', hd.test),
    hd.secure ? h('div', { class: 'gv-block' }, h('div', { class: 'gv-block-h' }, 'Secure value',
      h('button', { class: 'gv-copy', title: 'Copy', onclick: () => { copyText(hd.secure); toast('Copied', 'ok', 1200); } }, iconEl('copy'))),
      h('pre', { class: 'gv-code' }, hd.secure)) : null);
}

function glossaryItem(g) {
  return h('div', { class: 'gv-gloss' }, h('b', {}, g.term), h('span', { class: 'gv-gloss-d' }, g.def));
}
function catalogRow(c) {
  return h('div', { class: 'gv-cat-row' }, sevChip((c.sev || '').toLowerCase().startsWith('info') ? 'info' : c.sev.toLowerCase()), h('span', { class: 'gv-cat-name' }, c.name), h('span', { class: 'gv-cat-cwe' }, (c.cwe || []).join(' ')));
}

// -------------------------------------------------------------------- sections
function renderVulnCat(catId) {
  const [, label] = CATS.find((c) => c[0] === catId) || [null, catId];
  const items = VULNS.filter((v) => v.cat === catId);
  main.append(sectionTitle(label, `${items.length} ${items.length === 1 ? 'entry' : 'entries'}`));
  items.forEach((v) => main.append(vulnCard(v)));
}
function renderHeaders() {
  main.append(sectionTitle('HTTP security headers', `${HEADERS.length} headers`));
  main.append(h('p', { class: 'gv-intro' }, 'The headers that matter for security — what each does, the risk when it is missing or weak, how to test it, and the value to recommend.'));
  HEADERS.forEach((hd) => main.append(headerCard(hd)));
}
function renderTestcases() {
  main.append(sectionTitle('Common test cases', 'what to check, by area'));
  TESTCASES.forEach((g) => {
    main.append(h('div', { class: 'gv-tc-group' }, g.group));
    g.rows.forEach((r) => main.append(h('div', { class: 'gv-tc-row' }, h('b', {}, r.name), h('span', {}, r.issues))));
  });
}
function renderMethodology() {
  main.append(sectionTitle('Methodology', 'blackbox + whitebox checklist'));
  METHODOLOGY.forEach((m) => {
    main.append(h('div', { class: 'gv-m-section' }, m.section));
    main.append(h('ul', { class: 'gv-ul' }, m.items.map((x) => h('li', {}, x))));
  });
  main.append(sectionTitle('Topics covered', `${MINDEX.length} techniques`));
  main.append(h('div', { class: 'gv-chips' }, MINDEX.map((t) => h('span', { class: 'gv-chip' }, t))));
  main.append(sectionTitle('OWASP WSTG outline', `${WSTG.length} items`));
  main.append(h('div', { class: 'gv-wstg' }, WSTG.map((w) => h('div', { class: /^\d+\.\s|^\d+\.\d/.test(w) && !/^\d+\.\d/.test(w) ? 'gv-wstg-h' : 'gv-wstg-i' }, w))));
}
function renderCatalog() {
  main.append(sectionTitle('Issue catalog', `${CATALOG.length} definitions · severity · CWE`));
  main.append(h('div', { class: 'gv-cat-list' }, CATALOG.map(catalogRow)));
}
function renderGlossary() {
  main.append(sectionTitle('Glossary', `${GLOSSARY.length} terms`));
  main.append(h('div', { class: 'gv-gloss-list' }, GLOSSARY.map(glossaryItem)));
}

const sectionTitle = (t, sub) => h('div', { class: 'gv-sec-title' }, h('h2', {}, t), sub ? h('span', { class: 'gv-sec-sub' }, sub) : null);

// -------------------------------------------------------------------- search
function searchAll(term) {
  const t = term.toLowerCase();
  const hit = (...xs) => xs.filter(Boolean).join(' ').toLowerCase().includes(t);
  const out = [];
  for (const v of VULNS) if (hit(v.name, v.summary, (v.aka || []).join(' '), v.spot.join(' '), v.exploit.join(' '), v.fix, (v.cwe || []).join(' '), v.cat)) out.push({ kind: 'Vuln', el: () => vulnCard(v) });
  for (const hd of HEADERS) if (hit(hd.name, hd.summary, hd.risk, hd.test, hd.secure, (hd.aka || []).join(' '))) out.push({ kind: 'Header', el: () => headerCard(hd) });
  for (const g of GLOSSARY) if (hit(g.term, g.def)) out.push({ kind: 'Glossary', el: () => glossaryItem(g) });
  for (const c of CATALOG) if (hit(c.name, (c.cwe || []).join(' '))) out.push({ kind: 'Catalog', el: () => catalogRow(c) });
  for (const g of TESTCASES) for (const r of g.rows) if (hit(r.name, r.issues, g.group)) out.push({ kind: 'Test case', el: () => h('div', { class: 'gv-tc-row' }, h('b', {}, r.name), h('span', {}, r.issues)) });
  for (const m of METHODOLOGY) for (const it of m.items) if (hit(it, m.section)) out.push({ kind: 'Methodology', el: () => h('div', { class: 'gv-m-hit' }, h('b', {}, m.section + ': '), it) });
  return out;
}

function renderSearch() {
  const res = searchAll(q);
  main.append(sectionTitle(`Search: “${q}”`, `${res.length} result${res.length === 1 ? '' : 's'}`));
  if (!res.length) { main.append(h('p', { class: 'gv-intro' }, 'No matches. Try a shorter term (e.g. “jwt”, “cache”, “samesite”).')); return; }
  const cap = res.slice(0, 200);
  for (const r of cap) {
    const wrap = h('div', { class: 'gv-result' }, h('span', { class: 'gv-result-kind' }, r.kind), r.el());
    main.append(wrap);
  }
  if (res.length > cap.length) main.append(h('p', { class: 'gv-intro' }, `Showing ${cap.length} of ${res.length}. Narrow the search.`));
}

// -------------------------------------------------------------------- shell
const SECTIONS = () => [
  { kind: 'group', label: 'Vulnerabilities' },
  ...CATS.map(([id, label]) => ({ id: `cat:${id}`, label, n: VULNS.filter((v) => v.cat === id).length, sub: true })),
  { kind: 'group', label: 'Reference' },
  { id: 'headers', label: 'HTTP headers', n: HEADERS.length },
  { id: 'testcases', label: 'Common test cases', n: TESTCASES.reduce((a, g) => a + g.rows.length, 0) },
  { id: 'methodology', label: 'Methodology', n: METHODOLOGY.length },
  { id: 'catalog', label: 'Issue catalog (CWE)', n: CATALOG.length },
  { id: 'glossary', label: 'Glossary', n: GLOSSARY.length },
];

function renderRail() {
  railEl.textContent = '';
  for (const s of SECTIONS()) {
    if (s.kind === 'group') { railEl.append(h('div', { class: 'gv-rail-group' }, s.label)); continue; }
    const btn = h('button', { class: 'gv-rail-item' + (section === s.id && !q ? ' on' : '') + (s.sub ? ' sub' : ''), onclick: () => { q = ''; searchIn.value = ''; section = s.id; save('guide-section', s.id); renderRail(); renderMain(); } },
      h('span', {}, s.label), h('span', { class: 'gv-rail-n' }, String(s.n)));
    railEl.append(btn);
  }
}

function renderMain() {
  main.textContent = '';
  main.scrollTop = 0;
  if (q) { renderSearch(); return; }
  if (section.startsWith('cat:')) renderVulnCat(section.slice(4));
  else if (section === 'headers') renderHeaders();
  else if (section === 'testcases') renderTestcases();
  else if (section === 'methodology') renderMethodology();
  else if (section === 'catalog') renderCatalog();
  else if (section === 'glossary') renderGlossary();
}

export function init(el) {
  root = el;
  searchIn = h('input', { class: 'input sm gv-search', placeholder: 'Search vulnerabilities, headers, CWE, terms…', spellcheck: 'false' });
  searchIn.addEventListener('input', debounce(() => { q = searchIn.value.trim(); renderRail(); renderMain(); }, 160));
  const intro = h('div', { class: 'gv-top' },
    h('div', { class: 'gv-top-title' }, iconEl('book'), h('div', {}, h('b', {}, 'Guide'), h('span', { class: 'gv-top-sub' }, 'What each web vulnerability is, how to spot it, how to exploit it — and the tool for it'))),
    h('div', { class: 'spacer' }), searchIn);
  railEl = h('div', { class: 'gv-rail' });
  main = h('div', { class: 'gv-main' });
  root.append(h('div', { class: 'gv-page' }, intro, h('div', { class: 'gv-body' }, railEl, main)));
  renderRail();
  renderMain();
  // the Ctrl+K palette opens the guide on one entry
  on('guide:search', (text) => {
    searchIn.value = text;
    q = text;
    renderRail();
    renderMain();
  });
}

export function show() {
  if (searchIn) searchIn.focus();
}
