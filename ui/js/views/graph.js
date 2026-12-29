// Exploration knowledge graph: one navigable map of the engagement, built live from History, the
// JS analyzer, findings and identities. Nodes = assets / facts / hypotheses / proven vulns; edges
// show how one discovery spawned the next and which evidence proves a vuln. Two planners run over
// it: an attack-path planner (chains of intents toward the goal) and an enumeration planner
// (tailored tasks per surface, with progress). Deterministic columnar layout, pan + zoom.
import { h, debounce, store, save, toast, copyText, esc } from '../util.js';
import * as es from '../emptystate.js';
import { iconEl } from '../icons.js';
import { invoke, listen } from '../api.js';
import { emit, state } from '../store.js';

const KINDS = ['identity', 'host', 'secret', 'route', 'endpoint', 'param', 'hypothesis', 'vuln', 'goal'];
const COL = { host: 0, identity: 0, secret: 1, route: 1, endpoint: 1, param: 2, hypothesis: 3, vuln: 4, goal: 5 };
const KIND_LABEL = { host: 'Host', identity: 'Identity', secret: 'Secret', route: 'Route', endpoint: 'Endpoint', param: 'Param', hypothesis: 'Hypothesis', vuln: 'Vulnerability', goal: 'Goal' };
const PLURAL = { host: 'Hosts', identity: 'Identities', secret: 'Secrets', route: 'Routes', endpoint: 'Endpoints', param: 'Params', hypothesis: 'Hypotheses', vuln: 'Vulnerabilities', goal: 'Goals' };
const NW = 168, NH = 34, COLW = 212, ROWH = 44, PADX = 30, PADY = 30;

let root, svg, vp, panel, statsEl, goalIn, allSw, filterChips;
let graph = { nodes: [], edges: [], stats: {}, goal: '' };
let byId = new Map();
let selected = null, planPaths = [], hidden = new Set(store('gx-hidden', []));
let tx = 20, ty = 20, scale = 0.8, loading = false;
let done = store('gx-done', {}); // node.id+task.kind -> true

function shown(n) { return !hidden.has(n.kind); }

let noteEl;
const blank = () => !graph.nodes.some((n) => n.kind !== 'goal'); // the goal node is always there
async function reload() {
  if (loading) return; loading = true;
  try { graph = await invoke('graph_build', { includeAll: allSw.checked, goal: goalIn.value.trim() }); }
  catch (e) { graph = { nodes: [], edges: [], stats: {}, goal: '' }; }
  loading = false;
  byId = new Map(graph.nodes.map((n) => [n.id, n]));
  if (selected && !byId.has(selected)) selected = null;
  noteEl.hidden = !blank();
  es.fillNote(noteEl, es.idle('Nothing on the graph yet', state.rows.length
    ? 'It is built from the app’s JavaScript, findings and test accounts. Open the JS analyzer and press Analyze History to read the traffic you already have.'
    : 'Browse the target through Belchy. The endpoints, parameters and secrets in its JavaScript, your findings and test accounts appear here and connect as you test.', 'graph'));
  layout(); render(); renderStats(); renderPanel();
}

// ---- layout (deterministic columns by kind) --------------------------------------------------
function layout() {
  const cols = {};
  const vis = graph.nodes.filter(shown);
  // order within a column: by score desc, grouped by host
  for (const n of vis) { const c = COL[n.kind] ?? 2; (cols[c] = cols[c] || []).push(n); }
  for (const c of Object.keys(cols)) cols[c].sort((a, b) => (a.host || '').localeCompare(b.host || '') || b.score - a.score);
  const pos = new Map();
  let maxRows = 0;
  for (const c of Object.keys(cols)) {
    cols[c].forEach((n, i) => pos.set(n.id, { x: PADX + c * COLW, y: PADY + i * ROWH }));
    maxRows = Math.max(maxRows, cols[c].length);
  }
  graph._pos = pos;
  graph._w = PADX * 2 + 6 * COLW;
  graph._h = PADY * 2 + maxRows * ROWH;
}

const edgeOnPath = new Set();
function render() {
  vp.setAttribute('transform', `translate(${tx},${ty}) scale(${scale})`);
  vp.textContent = '';
  const pos = graph._pos;
  const onPath = new Set(planPaths.flat());
  // edges first
  const eg = document.createElementNS('http://www.w3.org/2000/svg', 'g');
  for (const e of graph.edges) {
    const a = pos.get(e.from), b = pos.get(e.to);
    if (!a || !b) continue;
    const x1 = a.x + NW, y1 = a.y + NH / 2, x2 = b.x, y2 = b.y + NH / 2;
    const mx = (x1 + x2) / 2;
    const p = document.createElementNS('http://www.w3.org/2000/svg', 'path');
    p.setAttribute('d', `M${x1},${y1} C${mx},${y1} ${mx},${y2} ${x2},${y2}`);
    const hot = onPath.has(e.from) && onPath.has(e.to) && edgeOnPath.has(e.from + '>' + e.to);
    p.setAttribute('class', `gx-edge gx-e-${e.kind}${hot ? ' hot' : ''}`);
    eg.append(p);
  }
  vp.append(eg);
  // nodes
  for (const n of graph.nodes) {
    const pt = pos.get(n.id); if (!pt) continue;
    const g = document.createElementNS('http://www.w3.org/2000/svg', 'g');
    g.setAttribute('transform', `translate(${pt.x},${pt.y})`);
    const sev = n.sev ? ` gx-sev-${n.sev}` : '';
    g.setAttribute('class', `gx-node gx-k-${n.kind}${sev}${selected === n.id ? ' sel' : ''}${onPath.has(n.id) ? ' onpath' : ''}`);
    const r = document.createElementNS('http://www.w3.org/2000/svg', 'rect');
    r.setAttribute('width', NW); r.setAttribute('height', NH); r.setAttribute('rx', 6);
    const bar = document.createElementNS('http://www.w3.org/2000/svg', 'rect');
    bar.setAttribute('width', 4); bar.setAttribute('height', NH); bar.setAttribute('rx', 2); bar.setAttribute('class', 'gx-bar');
    const t1 = document.createElementNS('http://www.w3.org/2000/svg', 'text');
    t1.setAttribute('x', 11); t1.setAttribute('y', 15); t1.setAttribute('class', 'gx-t1');
    t1.textContent = trunc(n.label, 26);
    const t2 = document.createElementNS('http://www.w3.org/2000/svg', 'text');
    t2.setAttribute('x', 11); t2.setAttribute('y', 27); t2.setAttribute('class', 'gx-t2');
    t2.textContent = n.kind === 'endpoint' ? `${KIND_LABEL[n.kind]} · ${n.status || ''}` : (n.host || KIND_LABEL[n.kind]);
    g.append(r, bar, t1, t2);
    g.addEventListener('mousedown', (ev) => { ev.stopPropagation(); });
    g.addEventListener('click', (ev) => { ev.stopPropagation(); selectNode(n.id); });
    vp.append(g);
  }
}
const trunc = (s, n) => (s && s.length > n ? s.slice(0, n - 1) + '…' : s || '');

function renderStats() {
  const s = graph.stats || {};
  statsEl.textContent = '';
  const bits = [['host', s.hosts], ['endpoint', s.endpoints], ['param', s.params], ['identity', s.identities], ['secret', s.secrets], ['hypothesis', s.hypotheses], ['vuln', s.vulns]];
  for (const [k, n] of bits) statsEl.append(h('span', { class: 'gx-stat' }, h('i', { class: `gx-dot gx-k-${k}` }), h('b', {}, String(n || 0)), n === 1 ? KIND_LABEL[k] : PLURAL[k]));
}

// ---- interaction -----------------------------------------------------------------------------
function selectNode(id) { selected = id; render(); renderPanel(); }

function connectedTo(id) {
  const out = [], ins = [];
  for (const e of graph.edges) { if (e.from === id) out.push([e.to, e.kind]); if (e.to === id) ins.push([e.from, e.kind]); }
  return { out, ins };
}

async function renderPanel() {
  panel.textContent = '';
  // attack paths section (if planned)
  if (planPaths.length) {
    const sec = h('div', { class: 'gx-sec' }, h('div', { class: 'gx-sec-h' }, iconEl('crosshair'), `Attack paths (${planPaths.length})`, h('div', { class: 'spacer' }), h('button', { class: 'gx-x', title: 'Clear', onclick: () => { planPaths = []; edgeOnPath.clear(); render(); renderPanel(); } }, '×')));
    planPaths.forEach((p, i) => {
      const steps = p.map((id) => byId.get(id)).filter(Boolean);
      sec.append(h('div', { class: 'gx-path', onclick: () => { selectNode(p[p.length - 2] || p[0]); } },
        h('span', { class: 'gx-path-n' }, `${i + 1}`),
        h('span', { class: 'gx-path-steps' }, steps.map((n, j) => h('span', {},
          h('span', { class: `gx-chip gx-k-${n.kind}` }, trunc(n.label, 22)), j < steps.length - 1 ? h('span', { class: 'gx-arr' }, ' → ') : null)))));
    });
    panel.append(sec);
  }
  if (!selected) {
    panel.append(es.note(!blank() ? es.done('Select a node', 'Inspect it, plan attack paths to the goal, or build an enumeration plan for a surface.') : es.idle('Nothing to inspect yet')));
    return;
  }
  const n = byId.get(selected); if (!n) return;
  const head = h('div', { class: 'gx-nh' },
    h('span', { class: `gx-chip gx-k-${n.kind}` }, KIND_LABEL[n.kind]),
    n.sev ? h('span', { class: `sev sev-${n.sev}` }, n.sev) : null,
    n.status ? h('span', { class: 'gx-status' }, n.status) : null);
  panel.append(head, h('div', { class: 'gx-ntitle' }, n.label));
  if (n.note) panel.append(h('div', { class: 'gx-note' }, n.note));
  if (n.tags && n.tags.length) panel.append(h('div', { class: 'gx-tags' }, n.tags.map((t) => h('span', { class: 'gx-tag' }, t))));

  // actions
  const acts = h('div', { class: 'gx-acts' });
  if (n.url) {
    acts.append(h('button', { class: 'btn sm', onclick: () => { copyText((/^https?:/.test(n.url) ? n.url : n.url)); toast('Copied', 'ok', 1000); } }, iconEl('copy'), 'Copy URL'));
    acts.append(h('button', { class: 'btn sm', title: 'Open in the proxied browser', onclick: () => invoke('launch_browser', { url: n.url.startsWith('http') ? n.url : '' }).catch(() => {}) }, iconEl('external'), 'Open'));
  }
  if (n.kind === 'goal' || n.kind === 'hypothesis' || n.kind === 'vuln') acts.append(h('button', { class: 'btn sm primary', onclick: planAttack }, iconEl('crosshair'), 'Plan paths'));
  panel.append(acts);

  // connections
  const { out, ins } = connectedTo(selected);
  const conns = [...ins.map(([id, k]) => ['←', id, k]), ...out.map(([id, k]) => ['→', id, k])].slice(0, 24);
  if (conns.length) {
    panel.append(h('div', { class: 'gx-sub' }, 'Connections'));
    const list = h('div', { class: 'gx-conns' });
    for (const [dir, id, k] of conns) { const m = byId.get(id); if (!m) continue;
      list.append(h('div', { class: 'gx-conn', onclick: () => selectNode(id) }, h('span', { class: 'gx-conn-k' }, dir + ' ' + k), h('span', { class: `gx-chip gx-k-${m.kind}` }, trunc(m.label, 24)))); }
    panel.append(list);
  }

  // enumeration plan (for a surface)
  if (['host', 'endpoint', 'route', 'param'].includes(n.kind)) {
    const box = h('div', { class: 'gx-enum' }, h('div', { class: 'gx-sub' }, 'Enumeration plan', h('span', { class: 'faint', style: { marginLeft: '6px' } }, 'systematic next steps')));
    panel.append(box);
    try {
      const tasks = await invoke('graph_enum', { kind: n.kind, tags: n.tags || [], class: n.class || '' });
      if (!tasks.length) box.append(h('div', { class: 'faint', style: { fontSize: '12px' } }, 'No tailored tasks.'));
      for (const t of tasks) {
        const key = `${n.id}|${t.kind}`;
        const chk = h('input', { type: 'checkbox', checked: !!done[key] });
        chk.addEventListener('change', () => { done[key] = chk.checked; save('gx-done', done); taskEl.classList.toggle('done', chk.checked); });
        const taskEl = h('div', { class: 'gx-task' + (done[key] ? ' done' : '') },
          h('label', { class: 'gx-task-c' }, chk),
          h('div', { class: 'gx-task-b' },
            h('div', { class: 'gx-task-t' }, t.title, h('span', { class: 'gx-task-wl' }, t.wordlist)),
            h('div', { class: 'gx-task-w' }, t.why)),
          h('button', { class: 'btn ghost sm', title: `Run in ${t.tool}`, onclick: () => { emit('navigate', t.tool); toast(`Opening ${t.tool} — ${t.title}`, 'ok', 2600); } }, 'Run'));
        box.append(taskEl);
      }
    } catch (e) { box.append(h('div', { class: 'faint' }, String(e))); }
  }
}

// ---- attack-path planner (BFS footholds → goal through an intent) -----------------------------
function planAttack() {
  const goalId = 'goal:main';
  if (!byId.has(goalId)) { toast('No goal in the graph yet', 'info'); return; }
  const adj = new Map(graph.nodes.map((n) => [n.id, []]));
  for (const e of graph.edges) { adj.get(e.from)?.push(e.to); adj.get(e.to)?.push(e.from); }
  const bfs = (start) => {
    const prev = new Map([[start, null]]); const q = [start];
    while (q.length) { const c = q.shift(); if (c === goalId) break; for (const nx of adj.get(c) || []) if (!prev.has(nx)) { prev.set(nx, c); q.push(nx); } }
    if (!prev.has(goalId)) return null;
    const path = []; let c = goalId; while (c != null) { path.unshift(c); c = prev.get(c); } return path;
  };
  const footholds = graph.nodes.filter((n) => ['identity', 'secret', 'host'].includes(n.kind) || (n.kind === 'endpoint' && (n.status === 'requested' || n.status === 'other-method')));
  let paths = footholds.map((f) => bfs(f.id)).filter(Boolean)
    .filter((p) => p.some((id) => { const n = byId.get(id); return n && (n.kind === 'hypothesis' || n.kind === 'vuln'); }));
  // rank: paths proving a vuln first, then by the intent's score, shortest wins ties
  const score = (p) => { let s = 0; for (const id of p) { const n = byId.get(id); if (!n) continue; if (n.kind === 'vuln') s += 1000; if (n.kind === 'hypothesis') s += n.score; } return s - p.length; };
  paths.sort((a, b) => score(b) - score(a));
  // dedup by the intent node (second-to-last meaningful node)
  const seen = new Set(); const top = [];
  for (const p of paths) { const intent = [...p].reverse().find((id) => { const n = byId.get(id); return n && (n.kind === 'hypothesis' || n.kind === 'vuln'); }); if (intent && !seen.has(intent)) { seen.add(intent); top.push(p); } if (top.length >= 6) break; }
  planPaths = top;
  edgeOnPath.clear();
  for (const p of top) for (let i = 0; i < p.length - 1; i++) { edgeOnPath.add(p[i] + '>' + p[i + 1]); edgeOnPath.add(p[i + 1] + '>' + p[i]); }
  if (!top.length) toast('No attack path to the goal yet — browse / analyse more, or add findings', 'info', 4000);
  render(); renderPanel();
}

// ---- pan / zoom ------------------------------------------------------------------------------
function wire() {
  let drag = null;
  svg.addEventListener('mousedown', (e) => { drag = { x: e.clientX, y: e.clientY, tx, ty }; svg.classList.add('drag'); });
  addEventListener('mousemove', (e) => { if (!drag) return; tx = drag.tx + (e.clientX - drag.x); ty = drag.ty + (e.clientY - drag.y); vp.setAttribute('transform', `translate(${tx},${ty}) scale(${scale})`); });
  addEventListener('mouseup', () => { drag = null; svg.classList.remove('drag'); });
  svg.addEventListener('wheel', (e) => { e.preventDefault(); const f = e.deltaY < 0 ? 1.12 : 0.89; const ns = Math.min(2.2, Math.max(0.25, scale * f)); const r = svg.getBoundingClientRect(); const mx = e.clientX - r.left, my = e.clientY - r.top; tx = mx - (mx - tx) * (ns / scale); ty = my - (my - ty) * (ns / scale); scale = ns; vp.setAttribute('transform', `translate(${tx},${ty}) scale(${scale})`); }, { passive: false });
}
function fit() {
  const w = svg.clientWidth || 900, hh = svg.clientHeight || 600;
  const sw = w / (graph._w || w), sh = hh / (graph._h || hh);
  // fit the whole graph only while labels stay legible (≥0.78×); a bigger graph opens at that
  // scale from the top-left and the user pans (drag) / zooms (wheel) — a 0.3× fit is unreadable
  scale = Math.min(1, Math.max(0.78, Math.min(sw, sh) * 0.95));
  tx = 16; ty = 16; vp.setAttribute('transform', `translate(${tx},${ty}) scale(${scale})`);
}

export function init(el) {
  root = el;
  goalIn = h('input', { class: 'input sm', placeholder: 'Goal (e.g. gain admin + read other users’ data)', spellcheck: 'false', value: store('gx-goal', ''), style: { width: '320px' } });
  goalIn.addEventListener('input', debounce(() => { save('gx-goal', goalIn.value); reload(); }, 500));
  allSw = h('input', { type: 'checkbox' });
  allSw.addEventListener('change', reload);
  const planBtn = h('button', { class: 'btn sm primary', title: 'Plan attack paths toward the goal', onclick: planAttack }, iconEl('crosshair'), 'Plan paths');
  const fitBtn = h('button', { class: 'btn ghost sm', onclick: fit, title: 'Fit to view' }, 'Fit');
  const refresh = h('button', { class: 'btn ghost sm', onclick: reload }, iconEl('refresh'), 'Refresh');
  filterChips = h('div', { class: 'gx-filters' }, ...KINDS.map((k) => {
    const b = h('button', { class: 'gx-fchip gx-k-' + k + (hidden.has(k) ? ' off' : ''), onclick: () => { hidden.has(k) ? hidden.delete(k) : hidden.add(k); save('gx-hidden', [...hidden]); layout(); render(); } }, h('i', { class: 'gx-dot gx-k-' + k }), PLURAL[k]);
    return b;
  }));
  const toolbar = h('div', { class: 'toolbar gx-toolbar' }, h('span', { class: 'gx-glabel' }, 'Goal'), goalIn, planBtn,
    h('label', { class: 'switch sm', title: 'Include every browsed endpoint (not just the interesting surface)' }, allSw, h('span', { class: 'track' }), 'All endpoints'),
    h('div', { class: 'spacer' }), fitBtn, refresh);

  svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('class', 'gx-svg');
  vp = document.createElementNS('http://www.w3.org/2000/svg', 'g');
  svg.append(vp);
  noteEl = es.note('', 'es-over');
  const canvas = h('div', { class: 'gx-canvas' }, svg, noteEl);
  statsEl = h('div', { class: 'gx-stats' });
  panel = h('div', { class: 'gx-panel' });
  const legend = h('div', { class: 'gx-legend' },
    ['spawns:contains', 'targets', 'advances', 'proves'].map((x) => { const [lab, k] = x.includes(':') ? x.split(':') : [x, x]; return h('span', {}, h('i', { class: 'gx-eline gx-e-' + k }), lab); }));
  root.append(h('div', { class: 'gx-page' }, toolbar, h('div', { class: 'gx-statsrow' }, statsEl, filterChips), h('div', { class: 'gx-body' }, h('div', { class: 'gx-main' }, canvas, legend), panel)));

  wire();
  reload().then(() => setTimeout(fit, 50));
  const relo = debounce(() => { if (root.closest('.view.active')) reload(); }, 1500);
  listen('history:batch', relo); listen('jsrecon:changed', relo); listen('issues:new', relo);
}

export function show() { reload().then(() => setTimeout(fit, 30)); }
