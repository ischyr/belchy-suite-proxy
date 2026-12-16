// Natural-language plans in the Ctrl+K palette — asking the model, resolving its plan against the real
// history, showing it as a card, and running it after one click. Nothing is sent before "Run plan".
import { h, esc, toast, toEditorText, originOf } from './util.js';
import { icon } from './icons.js';
import { state, emit, rowById } from './store.js';
import { invoke } from './api.js';
import { getEntry, runAuthMatrix, runActiveChecks } from './actions.js';
import { vaultAccounts } from './vault.js';
import { inScope } from './scopematch.js';
import { featureOn } from './edition.js';
import {
  endpointIndex, compileFilter, filterChips, emptyFilter, resolveRequest, applySession, markPositions,
  payloadSets, payloadText, attackSize, hostOf,
} from './nlplan.js';

const OPS = {
  history_filter: ['History filter', 'history'],
  intruder: ['Intruder attack', 'intruder'],
  repeater: ['Repeater tab', 'repeater'],
  auth_matrix: ['Auth matrix run', 'matrix'],
  active_checks: ['Active checks', 'shieldcheck'],
  open_page: ['Open page', 'list'],
};
const ATTACK_NAMES = { sniper: 'Sniper', battering: 'Battering ram', pitchfork: 'Pitchfork', cluster: 'Cluster bomb' };

const scopeFn = () => (host) => inScope(state.settings?.scope || [], host);

/** What the model gets: no cookie or token values, no parameter values (see nlplan.rs for masking). */
async function planContext(cfg, current) {
  return {
    page: cfg.active(),
    current: current?.text || null,
    endpoints: endpointIndex(state.rows),
    accounts: vaultAccounts().map((a) => ({ label: a.label, role: a.role || '', session: !!(a.session && a.session.length) })),
    pages: Object.keys(cfg.views).filter((v) => cfg.titles[v]),
  };
}

const reqLabel = (target, text) => {
  const first = (text.split('\n')[0] || '').split(' ');
  return `${first[0] || ''} ${originOf(target)}${first[1] || ''}`;
};

/** Requests a filter step acts on: the matching rows (newest first) or, with no filter, the current request. */
function pickRows(step, env) {
  const f = step.filter || {};
  const cur = env.current?.id != null ? rowById(env.current.id) : null;
  if (emptyFilter(f) && cur) return { rows: [cur], anchors: {}, notes: [], chips: ['the current request'] };
  const c = compileFilter(emptyFilter(f) ? { ...f, in_scope: true } : f, state.rows, scopeFn());
  const rows = [];
  for (let i = state.rows.length - 1; i >= 0 && rows.length < step.limit; i--) if (c.match(state.rows[i])) rows.push(state.rows[i]);
  return { rows, anchors: c.anchors, notes: c.notes, chips: filterChips(emptyFilter(f) ? { in_scope: true } : f, c.anchors) };
}

const rowLine = (r) => `#${r.id} ${r.method} ${hostOf(r)}${r.path}${r.query ? '?' + r.query : ''}  ${r.status ?? '—'}`;

/** The request an Intruder / Repeater step starts from, with the account's session swapped in. */
async function sourceRequest(step, env) {
  const ref = step.request || { current: true };
  let src;
  if (ref.current) {
    if (!env.current) throw new Error('There is no current request — select one in History or open it in Repeater first.');
    src = { ...env.current };
  } else {
    const row = resolveRequest(state.rows, ref);
    if (!row) throw new Error(`No ${ref.method || ''} ${ref.path} in the history yet — browse to it through the proxy first.`.replace(/ {2}/, ' '));
    const e = await getEntry(row.id);
    if (!e) throw new Error(`Request #${row.id} is no longer in the history.`);
    src = { target: e.target, text: toEditorText(e.request.raw), id: row.id };
  }
  const lines = [['Request', `${src.id != null ? '#' + src.id + ' ' : ''}${reqLabel(src.target, src.text)}${ref.current ? '  (current)' : ''}`, true]];
  const warn = [];
  let text = src.text.replace(/§/g, '');
  if (step.as) {
    const a = vaultAccounts().find((x) => x.label === step.as);
    const names = (a?.session || []).map((l) => l.replace(/\s*\(\d+\)\s*$/, ''));
    text = applySession(text, step.as, a?.session || []);
    lines.push(['As', `${step.as} — {{session:${step.as}}} replaces ${[...new Set(['Cookie', 'Authorization', ...names])].join(', ')}`, false]);
    if (!a?.session?.length) warn.push(`${step.as} has no captured session — the request would go out without credentials.`);
  }
  return { target: src.target, text, lines, warn, name: (text.split('\n')[0] || '').split(' ').slice(0, 2).join(' ') };
}

/** Resolves one plan step into what the card shows and what "Run" does. */
async function resolveStep(step, env, cfg) {
  const [title, ic] = OPS[step.op] || [step.op, 'list'];
  const R = { step, title, ic, lines: [], warn: [], error: null, run: null };
  try {
    if (step.op === 'history_filter') {
      const c = compileFilter(step.filter, state.rows, scopeFn());
      const chips = filterChips(step.filter, c.anchors);
      const n = state.rows.filter(c.match);
      R.lines.push(['Filter', chips.join(' · '), false], ['Matches', n.length ? `${n.length} request${n.length === 1 ? '' : 's'} now${n.length ? ' — newest ' + rowLine(n[n.length - 1]) : ''}` : 'none yet (the filter stays on as traffic arrives)', false]);
      R.warn.push(...c.notes);
      R.run = () => { cfg.show('history'); emit('history:filter', { rule: { label: chips.join(' · '), match: c.match } }); };
    } else if (step.op === 'intruder') {
      const src = await sourceRequest(step, env);
      const m = markPositions(src.text, step.positions, step.request?.path || '');
      R.lines.push(...src.lines);
      R.warn.push(...src.warn);
      if (!m.marked.length) throw new Error(`Couldn't find ${step.positions.map((p) => `${p.location} “${p.name}”`).join(', ')} in that request.`);
      if (m.missing.length) R.warn.push(`Not found, so not attacked: ${m.missing.join(', ')}.`);
      const sets = payloadSets(step.attack, step.payloads, m.marked.length);
      const total = attackSize(step.attack, sets, m.marked.length);
      R.lines.push(['Template', m.text.split('\n')[0], true], ['Positions', m.marked.join(', '), false], ['Payloads', step.payloads.map(payloadText).join('  |  '), false],
        ['Attack', `${ATTACK_NAMES[step.attack] || step.attack} · ${total.toLocaleString()} request${total === 1 ? '' : 's'} · ${step.start ? 'starts on Run' : 'set up only, you press Start'}`, false]);
      R.danger = step.start;
      R.run = () => { emit('navigate', 'intruder'); emit('intruder:plan', { target: src.target, text: m.text, attack: step.attack, sets, start: step.start }); };
    } else if (step.op === 'repeater') {
      const src = await sourceRequest(step, env);
      R.lines.push(...src.lines, ['Then', step.start ? 'sends it once' : 'opens it (you press Send)', false]);
      R.warn.push(...src.warn);
      R.danger = step.start;
      R.run = () => { emit('navigate', 'repeater'); emit('send:repeater', { target: src.target, text: src.text, name: src.name, send: step.start }); };
    } else if (step.op === 'auth_matrix' || step.op === 'active_checks') {
      if (step.op === 'auth_matrix' && !featureOn('auth_matrix')) throw new Error('The Auth matrix is not in this edition.');
      const p = pickRows(step, env);
      R.warn.push(...p.notes);
      if (!p.rows.length) throw new Error(`No request matches ${p.chips.join(' · ')}.`);
      R.lines.push(['Requests', `${p.rows.length}${p.rows.length >= step.limit ? ` (limit ${step.limit})` : ''} — ${p.chips.join(' · ')}`, false]);
      for (const r of p.rows.slice(0, 3)) R.lines.push(['', rowLine(r), true]);
      if (p.rows.length > 3) R.lines.push(['', `… and ${p.rows.length - 3} more`, false]);
      if (step.op === 'auth_matrix') {
        const acc = vaultAccounts().filter((a) => a.session && a.session.length);
        R.lines.push(['Accounts', acc.length ? acc.map((a) => a.label).join(', ') + ' + unauthenticated' : 'unauthenticated only', false]);
        if (!acc.length) R.warn.push('No test account has a session yet — only the logged-out replay will run.');
        const ids = p.rows.map((r) => r.id);
        R.run = () => runAuthMatrix(ids);
      } else {
        const ids = p.rows.map((r) => r.id);
        R.run = async () => {
          const items = [];
          for (const id of ids) {
            const e = await getEntry(id).catch(() => null);
            if (e) items.push({ target: e.target, request: e.request.raw });
          }
          await runActiveChecks(items);
        };
      }
      R.danger = true;
    } else if (step.op === 'open_page') {
      R.lines.push(['Page', cfg.titles[step.page]?.[0] || step.page, false]);
      R.run = () => cfg.show(step.page);
    }
  } catch (e) {
    R.error = String(e?.message || e);
  }
  return R;
}

/**
 * The plan view shown inside the palette. Returns { el, run(), refresh() }; `onRan` closes the palette.
 * Asking the model happens here; nothing else is sent until run() is called.
 */
export function planView({ cfg, query, current, onRan, onState }) {
  const el = h('div', { class: 'plan' });
  let resolved = [];
  let busy = true;
  let token = 0;
  const checks = new Map();

  const status = (msg, cls = '') => el.replaceChildren(h('div', { class: 'plan-status ' + cls }, cls === 'loading' ? h('span', { class: 'plan-spin' }) : null, h('span', { html: msg })));

  const ask = async (fresh) => {
    const my = ++token;
    busy = true;
    onState?.({ busy, runnable: false });
    status(`Planning “${esc(query)}”…`, 'loading');
    let env;
    try {
      const cur = current ? await current().catch(() => null) : null;
      env = { current: cur };
      const ctx = await planContext(cfg, cur);
      const res = await invoke('palette_plan', { query, context: ctx, fresh: !!fresh });
      if (my !== token) return;
      resolved = [];
      for (const s of res.plan.steps) resolved.push(await resolveStep(s, env, cfg));
      if (my !== token) return;
      busy = false;
      paint(res, ctx);
    } catch (e) {
      if (my !== token) return;
      busy = false;
      status(esc(String(e?.message || e)), 'error');
      onState?.({ busy, runnable: false });
    }
  };

  const runnable = () => resolved.filter((r) => !r.error && r.run && checks.get(r)?.checked);

  const paint = (res, ctx) => {
    const p = res.plan;
    checks.clear();
    const head = h('div', { class: 'plan-head' },
      h('span', { class: 'plan-ic', html: icon('spark') }),
      h('span', { class: 'plan-summary' }, p.summary || (p.steps.length ? 'Plan' : 'The model has a question')),
      h('span', { class: 'spacer' }),
      h('span', { class: 'plan-model mono', title: 'Model used for chat jobs (Assistant page)' }, res.model + (res.cached ? ' · cached' : '')),
      h('button', { class: 'btn ghost sm', title: 'Ask the model again (Ctrl+Enter)', onclick: () => ask(true) }, 'Re-plan'));
    const steps = h('div', { class: 'plan-steps' });
    resolved.forEach((r, i) => {
      const cb = h('input', { type: 'checkbox', checked: !r.error, disabled: !!r.error, onchange: () => onState?.({ busy, runnable: runnable().length > 0 }) });
      checks.set(r, cb);
      const rows = r.lines.map(([k, v, mono]) => h('div', { class: 'plan-kv' }, h('span', { class: 'plan-k' }, k), h('span', { class: 'plan-v' + (mono ? ' mono' : '') }, v)));
      steps.append(h('label', { class: 'plan-step' + (r.error ? ' bad' : '') },
        h('div', { class: 'plan-step-head' }, cb, h('span', { class: 'plan-n' }, String(i + 1)), h('span', { class: 'plan-op', html: icon(r.ic) }), h('b', {}, r.title),
          r.danger && !r.error ? h('span', { class: 'tag red', title: 'Sends requests to the target when you run the plan' }, 'sends requests') : null,
          r.step.why ? h('span', { class: 'plan-why' }, r.step.why) : null),
        rows,
        r.error ? h('div', { class: 'plan-err' }, r.error) : null,
        ...r.warn.map((w) => h('div', { class: 'plan-warn' }, w))));
    });
    const extra = [];
    if (p.question) extra.push(h('div', { class: 'plan-question' }, h('b', {}, 'Question: '), p.question, h('div', { class: 'plan-hint' }, 'Add the answer to your text above and press Ctrl+Enter.')));
    for (const n of p.notes) extra.push(h('div', { class: 'plan-warn' }, n));
    const seen = h('div', { class: 'plan-seen' }, `The model saw: your text, the page (${ctx.page}), ${ctx.endpoints.length} endpoint templates, ${ctx.accounts.length} account label${ctx.accounts.length === 1 ? '' : 's'}${ctx.current ? ', the current request with cookies and tokens masked' : ''}. No values were sent and nothing has run.`);
    el.replaceChildren(head, steps, ...extra, seen);
    onState?.({ busy, runnable: runnable().length > 0 });
  };

  const run = async () => {
    if (busy) return;
    const todo = runnable();
    if (!todo.length) return toast('Nothing to run — tick a step first', 'info', 2200);
    onRan?.();
    for (const r of todo) {
      try {
        await r.run();
      } catch (e) {
        toast(`${r.title}: ${e?.message || e}`, 'error', 6000);
        return;
      }
    }
    if (todo.length > 1) toast(`Plan ran: ${todo.length} steps`, 'ok', 2500);
  };

  ask(false);
  return { el, run, replan: () => ask(true), cancel: () => { token++; } };
}
