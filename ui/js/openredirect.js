// Open-redirect tester (right-click a request › Open redirect tester…). Puts a matrix of redirect
// payloads into one parameter, sends each, and works out where a browser would land — Location,
// Refresh, meta refresh and script redirects, resolved the way browsers resolve URLs. Redirects
// that stay on the site (login → next=…) are followed, so the final landing place is what counts.
// The attacker host itself is never contacted.
import { h, toast, copyText, modal, parseUrlTarget, statusClass } from './util.js';
import { invoke } from './api.js';
import { parseRequest, openCsrfPoc } from './csrfpoc.js';
import { sendRequestToRepeater } from './actions.js';
import { startJob } from './jobs.js';
import { redirectParams, redirectPayloads, injectParam, redirectTargets, redirectVerdict, nextHop, REDIRECT_RANK } from './pocanalysis.js';

const KIND_CLASS = { redirect: 'bad', crlf: 'bad', scheme: 'bad', external: 'warn', reflected: 'warn', none: '', error: '' };
const MAX_HOPS = 5;

/** A GET for an on-site hop, with the original request's session. */
function hopRequest(url, original) {
  const u = new URL(url);
  const keep = parseRequest(original).headers.filter(([k]) => /^(cookie|authorization|user-agent|accept|accept-language)$/i.test(k));
  return [`GET ${u.pathname}${u.search} HTTP/1.1`, `Host: ${u.host}`, ...keep.map(([k, v]) => `${k}: ${v}`), '', ''].join('\n');
}

export function openRedirectTester(target, requestText) {
  let rows = [];
  let sel = -1;
  let running = false;
  let stop = false;

  const reqEl = h('textarea', { class: 'input mono csrf-req or-req', spellcheck: 'false' });
  reqEl.value = String(requestText || '').replace(/\r\n/g, '\n');
  const paramSel = h('select', { class: 'select sm or-param', title: 'The parameter that takes the redirect URL (★ looks like one)' });
  const attackerEl = h('input', { class: 'input sm mono or-attacker', value: 'evil.example', spellcheck: 'false', title: 'A host you control — the browser should end up there' });
  const followCb = h('input', { type: 'checkbox' });
  followCb.checked = true;
  const runBtn = h('button', { class: 'btn primary sm', onclick: () => (running ? (stop = true) : run()) }, 'Run');
  const statusEl = h('span', { class: 'faint or-status' });
  const listEl = h('div', { class: 'or-list' });
  const detailEl = h('pre', { class: 'or-detail' });

  function fillParams() {
    const cur = paramSel.value;
    const params = redirectParams(reqEl.value);
    paramSel.replaceChildren(...params.map((p, i) => h('option', { value: String(i) }, `${p.likely ? '★ ' : ''}${p.name}  (${p.where})${p.value ? `  = ${p.value.slice(0, 40)}` : ''}`)));
    if (!params.length) paramSel.append(h('option', { value: '-1' }, 'No parameters — add one to the request (e.g. ?next=/)'));
    paramSel._params = params;
    if (cur && params[+cur]) paramSel.value = cur;
  }
  reqEl.addEventListener('change', fillParams);

  function render() {
    listEl.replaceChildren();
    if (!rows.length) {
      listEl.append(h('div', { class: 'or-empty' }, 'Pick the parameter and Run: every payload is sent once, and redirects on the site are followed to where the browser lands.'));
      return;
    }
    rows.forEach((r, i) => {
      const v = r.verdict || { kind: 'none', label: '…', detail: '' };
      listEl.append(h('div', { class: `or-row${i === sel ? ' sel' : ''}`, onclick: () => select(i), title: r.payload },
        h('span', { class: 'or-name' }, r.label),
        h('span', { class: `or-status-code ${r.status ? statusClass(r.status) : ''}` }, r.status ? String(r.status) : r.error ? 'ERR' : '…'),
        h('span', { class: `tag ${KIND_CLASS[v.kind] === 'bad' ? 'red' : KIND_CLASS[v.kind] === 'warn' ? 'orange' : ''}` }, v.label),
        h('span', { class: 'or-where' }, v.detail || '')));
    });
  }

  function select(i) {
    sel = i;
    const r = rows[i];
    if (!r) return;
    const chain = [`${r.reqText.split('\n', 1)[0]}`, `→ HTTP ${r.status || '—'}${r.firstTargets.length ? `  ${r.firstTargets.map((t) => `${t.how}: ${t.raw}`).join(' | ')}` : ''}`,
      ...r.hops.map((hp) => `→ GET ${hp.url}\n  → HTTP ${hp.status}${hp.targets.length ? `  ${hp.targets.map((t) => `${t.how}: ${t.raw}`).join(' | ')}` : ''}`)];
    detailEl.textContent = `${r.verdict ? `${r.verdict.label}: ${r.verdict.detail}\n\n` : ''}Chain\n${chain.join('\n')}\n\nResponse head\n${(r.respText || r.error || '').replace(/\r\n/g, '\n').split('\n\n')[0]}`;
    render();
  }

  async function send(t, text) {
    const r = await invoke('repeater_send', { req: { target: t, text, update_cl: true } });
    return { status: r.status, raw: r.response.raw };
  }

  async function run() {
    const params = paramSel._params || [];
    const param = params[+paramSel.value];
    if (!param) return toast('Pick the parameter that takes the redirect URL', 'warn');
    const A = attackerEl.value.trim().replace(/^https?:\/\//, '').replace(/\/.*$/, '').toLowerCase();
    if (!/^[a-z0-9.-]+\.[a-z]{2,}$/.test(A)) return toast('Set an attacker host like evil.example', 'warn');
    const base = parseRequest(reqEl.value, target);
    let site;
    try { site = new URL(base.url).hostname; } catch { return toast('The request has no usable URL', 'warn'); }
    running = true;
    stop = false;
    runBtn.textContent = 'Stop';
    rows = redirectPayloads(A, site).map(([label, payload]) => ({ label, payload, hops: [], firstTargets: [] }));
    sel = -1;
    render();
    let done = 0;
    // the window can only be closed by stopping, so there is nowhere to jump to: History has the requests
    const job = startJob({ kind: 'redirect', title: 'Open redirect tester', target: site, view: 'history', total: rows.length, unit: 'payloads', onStop: () => { stop = true; }, stopped: () => stop });
    for (const r of rows) {
      await job.gate();
      if (stop) break;
      job.label(r.label);
      statusEl.textContent = `${++done} / ${rows.length}`;
      r.reqText = injectParam(reqEl.value, param, r.payload);
      const url = parseRequest(r.reqText, target).url;
      try {
        const first = await send(target, r.reqText);
        r.status = first.status;
        r.respText = first.raw;
        const tg = redirectTargets(first.raw);
        r.firstTargets = tg.targets;
        // follow redirects that stay on the site, to where the browser finally lands
        let stepUrl = url;
        let targets = tg.targets;
        for (let k = 0; followCb.checked && k < MAX_HOPS && !stop; k++) {
          const next = nextHop(stepUrl, targets, site);
          if (!next || next === stepUrl) break;
          await job.gate();
          if (stop) break;
          const hp = await send(parseUrlTarget(next), hopRequest(next, reqEl.value)).catch((e) => ({ status: 0, raw: String(e) }));
          const ht = redirectTargets(hp.raw);
          r.hops.push({ url: next, status: hp.status, targets: ht.targets });
          stepUrl = next;
          targets = ht.targets;
        }
        r.verdict = redirectVerdict({ requestUrl: url, responseText: first.raw, attacker: A, payload: r.payload, hops: r.hops });
      } catch (e) {
        r.error = String(e);
        r.verdict = { kind: 'error', label: 'Not sent', detail: r.error };
      }
      job.progress(done);
      job.found(rows.filter((x) => x.verdict && (REDIRECT_RANK[x.verdict.kind] || 0) >= 5).length);
      render();
    }
    job.end();
    running = false;
    runBtn.textContent = 'Run';
    const hits = rows.filter((r) => r.verdict && (REDIRECT_RANK[r.verdict.kind] || 0) >= 5).length;
    statusEl.textContent = `${rows.filter((r) => r.status).length} sent${stop ? ' (stopped)' : ''}${hits ? ` · ${hits} open redirect${hits === 1 ? '' : 's'}` : ' · no open redirect'}`;
    const best = rows.reduce((b, r, i) => ((REDIRECT_RANK[r.verdict?.kind] || 0) > (REDIRECT_RANK[rows[b]?.verdict?.kind] || 0) ? i : b), 0);
    if (rows.length) select(best);
  }

  const cur = () => rows[sel];
  const pocUrl = () => {
    const r = cur();
    if (!r) return null;
    const p = parseRequest(r.reqText, target);
    return p.method === 'GET' ? p.url : null;
  };

  async function report() {
    const r = cur();
    if (!r || !r.verdict || (REDIRECT_RANK[r.verdict.kind] || 0) < 5) return toast('Pick a row that redirects to the attacker', 'info');
    const detail = [`${r.verdict.label}: ${r.verdict.detail}`, '', `Payload (${r.label}): ${r.payload}`, pocUrl() ? `PoC URL: ${pocUrl()}` : 'The parameter is in the request body: deliver it with an auto-submitting form (CSRF PoC).'].join('\n');
    try {
      await invoke('issue_add', { source: 'open-redirect', name: r.verdict.kind === 'scheme' && r.verdict.label === 'Script URL executes' ? 'Open redirect to javascript: (XSS)' : r.verdict.kind === 'crlf' ? 'CRLF injection in a redirect' : 'Open redirect', severity: r.verdict.kind === 'redirect' ? 'low' : 'medium', detail, target, request: r.reqText, response: r.respText || null });
      toast('Added to Checks & Issues', 'ok', 2500);
    } catch (e) { toast(String(e), 'error'); }
  }

  const body = h('div', { class: 'csrf or' },
    h('div', { class: 'csrf-opts' },
      h('label', { class: 'csrf-opt' }, h('span', {}, 'Parameter'), paramSel),
      h('label', { class: 'csrf-opt' }, h('span', {}, 'Attacker host'), attackerEl),
      h('label', { class: 'sc-check', title: 'Follow redirects that stay on the site (e.g. through the login page) to the final landing place' }, followCb, 'Follow redirects on the site'),
      runBtn, statusEl),
    h('div', { class: 'csrf-panes or-panes' },
      h('div', { class: 'csrf-pane' }, h('div', { class: 'csrf-cap' }, 'Request ', h('span', { class: 'faint' }, '— edit it, then Run')), reqEl),
      h('div', { class: 'csrf-pane' },
        h('div', { class: 'csrf-cap' }, 'Payloads ', h('span', { class: 'faint' }, '— where the browser lands')), listEl,
        h('div', { class: 'csrf-cap' }, 'Selected'), detailEl)));

  modal({
    title: 'Open redirect tester',
    width: 1220,
    body,
    onClose: () => { stop = true; },
    actions: [
      { label: 'Add as issue', action: () => report() },
      { label: 'Send to Repeater', action: () => { const r = cur(); if (r) sendRequestToRepeater(target, r.reqText, `redirect · ${r.label}`); else toast('Pick a row', 'info'); } },
      { label: 'Form PoC (POST)', action: () => { const r = cur(); if (r) openCsrfPoc(target, r.reqText); else toast('Pick a row', 'info'); } },
      { label: 'Copy PoC URL', action: () => { const u = pocUrl(); if (u) { copyText(u); toast('PoC URL copied', 'ok', 1500); } else toast(cur() ? 'The parameter is in the body: use Form PoC' : 'Pick a row', 'info'); } },
      { label: 'Open PoC in browser', cls: 'primary', action: async () => { const u = pocUrl(); if (!u) return toast(cur() ? 'The parameter is in the body: use Form PoC' : 'Pick a row', 'info'); try { await invoke('launch_browser', { url: u }); } catch (e) { toast(String(e), 'error'); } } },
    ],
  });
  fillParams();
  render();
  invoke('oob_config').then((c) => { if (c && c.callback_host && attackerEl.value === 'evil.example' && /[a-z]/i.test(c.callback_host) && /\./.test(c.callback_host)) attackerEl.value = c.callback_host; }).catch(() => {});
}
