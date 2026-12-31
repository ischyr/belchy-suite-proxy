import { invoke, listen } from './api.js';
import { state, emit, on, upsertRows, clearRows, deleteRows, restoreRows } from './store.js';
import { toast, store, save, throttle, installChromeGuards, contextMenu, confirmDialog } from './util.js';
import { initThemedSelects } from './select.js';
import { hydrateIcons, icon } from './icons.js';
import { initTheme, toggleTheme, onThemeChange, effectiveTheme } from './theme.js';
import { openCaModal } from './ca.js';
import { setIntercept, sendRequestToRepeater, sendRequestToIntruder, sendTextToComparer, sendToDecoder, sendRequestToMacros, sendRequestToFuzzer, saveSettings } from './actions.js';
import { initTour, startTour } from './tour.js';
import { chooseProject, colorOf, editProject } from './project.js';
import { loadProjectStore, flushProjectStore, pstoreStartup } from './pstore.js';
import { initCloseGuard } from './closeguard.js';
import { hostsInRules } from './privacyrules.js';
import { initPrivacy, setPrivacy, privacyOn } from './privacy.js';
import { vaultAccounts } from './vault.js';
import { initTitlebar, setTitlebarTitle } from './titlebar.js';

import * as sitemap from './views/sitemap.js';
import * as files from './views/files.js';
import * as graph from './views/graph.js';
import * as tokenjar from './views/tokenjar.js';
import * as smuggle from './views/smuggle.js';
import * as cache from './views/cache.js';
import * as history from './views/history.js';
import * as intercept from './views/intercept.js';
import { stopsOnlyMatches, setOnlyMatches, waitingFor } from './stoprules.js';
import * as repeater from './views/repeater.js';
import * as minimize from './views/minimize.js';
import * as intruder from './views/intruder.js';
import * as fuzzer from './views/fuzzer.js';
import * as macros from './views/macros.js';
import * as jwt from './views/jwt.js';
import * as organizer from './views/organizer.js';
import * as dashboard from './views/dashboard.js';
import * as wordlists from './views/wordlists.js';
import * as bypasser from './views/bypasser.js';
import * as jsrecon from './views/jsrecon.js';
import * as cves from './views/cves.js';
import * as untouched from './views/untouched.js';
import * as findings from './views/findings.js';
import * as testcases from './views/testcases.js';
import { initCaseMaker, startRecording, stopRecording, recording } from './casemaker.js';
import * as oauth from './views/oauth.js';
import * as cors from './views/cors.js';
import * as assistant from './views/assistant.js';
import * as params from './views/params.js';
import * as ratelimit from './views/ratelimit.js';
import * as nuclei from './views/nuclei.js';
import * as accounts from './views/accounts.js';
import * as soap from './views/soap.js';
import * as xxe from './views/xxe.js';
import * as upload from './views/upload.js';
import * as headers from './views/headers.js';
import * as checklist from './views/checklist.js';
import * as checks from './views/checks.js';
import * as authz from './views/authz.js';
import * as authmatrix from './views/authmatrix.js';
import * as apispec from './views/apispec.js';
import * as coverage from './views/coverage.js';
import * as idor from './views/idor.js';
import * as autopilot from './views/autopilot.js';
import * as aiscan from './views/aiscan.js';
import * as ask from './views/ask.js';
import * as scanning from './views/scanning.js';
import * as help from './views/help.js';
import { setTitles, toggleHelpPane, openHelpPane, helpPaneOpen } from './help.js';
import { initTrash } from './trash.js';
import { initGuard } from './guard.js';
import { loadLicense, featureOn, lockedPage } from './edition.js';
import * as extensions from './views/extensions.js';
import { initExtensionRuntime } from './extensions.js';
import { initCustomActions } from './customactions.js';
import { initCaptcha } from './captcha.js';
import * as decoder from './views/decoder.js';
import * as comparer from './views/comparer.js';
import { compareResults } from './comparewith.js';
import * as scope from './views/scope.js';
import * as guide from './views/guide.js';
import * as settings from './views/settings.js';
import { initProfiles } from './profiles.js';
import { legacyNotifyOff } from './notify.js';
import { initPalette, openPalette } from './palette.js';
import { initRecent, noteView, openRecent } from './recent.js';
import { initFloatBar, setFloatBar, floatBarOpen } from './floatctl.js';
import { initAiGate } from './aigate.js';
import { stepTextSize, setTextSize, NORMAL } from './textsize.js';
import { initExplainKey, explainFocused } from './explainblock.js';
import { saveFinding } from './findingsave.js';
import { explainBlock, reopenExplain, explainCount } from './explain.js';
import { openPayloadHelp } from './payloadhelp.js';
import { initJobs, toggleJobs, stopAll as stopAllJobs, summary as jobSummary } from './jobs.js';
import { initPanes, openPage, openBeside, isOpen, paneActions, closePane } from './panes.js';
import { initSidebar, onPage, flashTarget, sidebarActions, customize as customizeSidebar } from './sidebar.js';

// order = tool dock order (first ten also map to Alt+1 … Alt+9, Alt+0)
// jwt/organizer are appended last so they don't shift the Alt+N shortcuts (keyed on insertion order)
const VIEWS = { history, sitemap, intercept, repeater, intruder, fuzzer, macros, checks, authz, decoder, comparer, extensions, scope, settings, jwt, organizer, dashboard, wordlists, bypasser, jsrecon, oauth, cors, assistant, params, ratelimit, checklist, nuclei, accounts, soap, xxe, upload, headers, authmatrix, apispec, coverage, help, idor, autopilot, aiscan, scanning, guide, files, graph, tokenjar, smuggle, cache, minimize, ask, cves, untouched, findings, testcases };
// tools that only some editions include (license.rs › Feature)
const VIEW_FEATURE = { nuclei: 'nuclei', assistant: 'assistant', authmatrix: 'auth_matrix', idor: 'auth_matrix', autopilot: 'assistant', aiscan: 'assistant', ask: 'assistant', cves: 'assistant', testcases: 'assistant' };
const locked = new Set();
// (the Help page lists pages by these titles; handed over below, before any page is built)
const TITLES = {
  history: ['HTTP History', 'Every request and response that went through the proxy'],
  sitemap: ['Sitemap', 'Hosts and paths discovered so far'],
  intercept: ['Intercept', 'Hold, edit and forward or drop live traffic'],
  repeater: ['Repeater', 'Modify and resend individual requests'],
  minimize: ['Request minimizer', 'Strip headers, cookies and parameters down to what the server needs — clean repro steps, the real session cookie'],
  intruder: ['Intruder', 'Automated payload attacks with grep and filters'],
  fuzzer: ['Fuzzer', 'Fuzz a request with payloads for a chosen vulnerability class'],
  macros: ['Macros', 'Request flows with repeats, cookies and extracted values'],
  checks: ['Checks & Issues', 'Built-in and custom security tests, and what they found'],
  authz: ['Access Control', 'Replay traffic as other users to find broken access control'],
  decoder: ['Decoder', 'Encode, decode and hash data in chained steps'],
  comparer: ['Comparer', 'Two items line by line, or up to 20 field by field'],
  extensions: ['Extensions', 'Install and write sandboxed JavaScript extensions'],
  scope: ['Scope', 'Which hosts belong to this engagement'],
  graph: ['Exploration graph', 'The whole engagement as one live map: assets, facts, hypotheses and proven vulns, with attack-path and enumeration planners'],
  files: ['Files', 'Every file and endpoint seen — with web-root path candidates for LFI'],
  tokenjar: ['Cookie & token jar', 'Every cookie, bearer / API token and JWT seen — decoded, with security flags and request backlinks'],
  smuggle: ['Request smuggling', 'Safe timing-only CL.TE / TE.CL / CL.CL desync probes'],
  cache: ['Web cache', 'Cache poisoning (unkeyed inputs) & cache deception (path confusion) — safe cache-buster per probe'],
  guide: ['Guide', 'Every web vulnerability — what it is, how to spot and exploit it, plus headers, CWE and methodology'],
  settings: ['Settings', 'Listener, certificate, appearance and shortcuts'],
  jwt: ['JWT Editor', 'Every JSON Web Token seen: decode, edit, re-sign, crack, and test which forged ones the server accepts'],
  organizer: ['Organizer', 'Parked requests with notes, kept out of the history noise'],
  dashboard: ['Dashboard', 'Engagement overview: traffic, findings, attack surface, coverage and running tasks'],
  wordlists: ['Wordlists', 'Payload & wordlist library for Intruder, Fuzzer and discovery'],
  bypasser: ['Bypasser', 'Try path & header tricks to bypass a 403/401 restriction'],
  jsrecon: ['JS analyzer', 'API calls, routes, GraphQL, flags and secrets in the JavaScript — and which were never requested'],
  oauth: ['OAuth / OIDC', 'Walk through a login step by step, and test the return address, state and PKCE'],
  cors: ['CORS tester', 'Probe which Origins get reflected into Access-Control-Allow-*'],
  headers: ['Security headers & TLS', 'Per host: grade TLS, CSP, HSTS, cookies, CORS and framing, with the bypasses and how to fix them'],
  checklist: ['Testing checklist', 'OWASP WSTG + Top 10 methodology for this project: tick what you tested'],
  ratelimit: ['Rate-limit tester', 'Does the endpoint limit repeated requests, and can the limit be bypassed?'],
  soap: ['SOAP workbench', 'WSDL projects with generated requests, WS-Security, client certificates, SOAP probes and test cases'],
  upload: ['File upload tester', 'Upload a matrix of extensions × filename tricks × Content-Types × magic bytes, then fetch each file to see whether it is served, renamed or executed'],
  xxe: ['XXE workbench', 'Analyse the XML a request carries and build, send and inspect XXE payloads — including the text of a generated PDF'],
  help: ['Help', 'What every tool does, how to use it, and the keyboard shortcuts — searchable'],
  coverage: ['Coverage map', 'Every endpoint and what was tested on it: status per endpoint, coverage per host, ready for the report'],
  apispec: ['API', 'Import an OpenAPI, Swagger or Postman file, try and test its endpoints, compare it with the traffic, crawl for more'],
  scanning: ['Scanning', 'Discovery: every web service in address ranges, and every URL of a web app (crawler + web archives)'],
  idor: ['IDOR watch', 'Passive IDOR detection: one test account receiving or asking for another account’s data, found in their own traffic'],
  autopilot: ['Autopilot', 'An AI agent works one parameter like you would in Repeater, within a budget and safe mode, and proves what it finds'],
  ask: ['Ask the project', 'Questions about this project’s own data — what was tested, what changed, where things are — answered with links to it'],
  aiscan: ['AI scan', 'The model looks at each in-scope request, picks what to check (OWASP Top 10) and checks it with Autopilot runs'],
  authmatrix: ['Auth matrix', 'Replay the in-scope history as every test account (and anonymously) and see who reaches what'],
  accounts: ['Test accounts', 'Encrypted test identities with a built-in 2FA authenticator: use them in any request as {{vault:…}} / {{totp:…}}'],
  untouched: ['Never touched', 'Links, buttons and forms on the pages you visited that were never opened or sent'],
  findings: ['Findings', 'What you have proven, with the requests that prove it: write it up, send it again, make the report'],
  testcases: ['Test cases', 'Use a feature normally, and the AI lists what to try on it, with every request ready in Repeater'],
  cves: ['Known CVEs', 'Versions seen in traffic, matched against an offline CVE list and reviewed by AI'],
  nuclei: ['Nuclei templates', 'Run community or custom Nuclei HTTP templates natively against your targets'],
  params: ['Parameters', 'Every input seen in your traffic, with types, values, endpoints and what makes it interesting'],
  assistant: ['Assistant', 'AI copilot: ask about your traffic, or let it enumerate a target while you watch'],
};
setTitles(TITLES);
let active = null; // the page with the focus (two can be open, see panes.js)

const show = (name) => openPage(VIEWS[name] ? name : 'history');

/** The page `name` got the focus. */
function onFocus(name) {
  if (active === name) return;
  active = name;
  document.getElementById('view-title').textContent = TITLES[name][0];
  document.getElementById('view-sub').textContent = TITLES[name][1];
  save('view', name);
  onPage(name);
  noteView(name); // Ctrl+E: coming back to a page counts as looking at what it shows
  // the help pane follows you to the new page
  if (helpPaneOpen() && name !== 'help') openHelpPane(name);
}

function renderProxyPill() {
  const pill = document.getElementById('proxy-pill');
  const text = document.getElementById('proxy-pill-text');
  const sb = document.getElementById('sb-proxy');
  const sbText = document.getElementById('sb-proxy-text');
  const s = state.status;
  for (const el of [pill, sb]) el.classList.remove('ok', 'err');
  if (!s || (!s.listening && !s.error)) {
    text.textContent = 'Starting…';
    sbText.textContent = 'Proxy not started';
  } else if (s.listening) {
    pill.classList.add('ok');
    sb.classList.add('ok');
    text.textContent = s.addr;
    sbText.textContent = `Listening on ${s.addr}`;
  } else {
    pill.classList.add('err');
    sb.classList.add('err');
    text.textContent = 'Stopped';
    sbText.textContent = `Proxy stopped: ${s.error}`;
  }
}

function renderIntercept() {
  const t = document.getElementById('intercept-toggle');
  t.classList.toggle('on', state.intercept);
  const rules = state.intercept && stopsOnlyMatches();
  document.getElementById('intercept-state').textContent = state.intercept ? (rules ? 'Rules' : 'On') : 'Off';
  t.title = `Toggle interception (Ctrl+Shift+I)${rules ? `\nStops only: ${waitingFor()}` : ''}`;
  const badge = document.getElementById('intercept-badge');
  badge.hidden = !state.queue.length;
  badge.textContent = state.queue.length;
  const sb = document.getElementById('sb-intercept');
  sb.classList.toggle('on', state.intercept);
  sb.textContent = state.intercept ? `Intercepting${rules ? ' by rules' : ''} · ${state.queue.length} held` : 'Intercept off';
}

const renderRequestCount = throttle(() => {
  const n = state.rows.length;
  document.getElementById('sb-requests').textContent = `${n.toLocaleString()} request${n === 1 ? '' : 's'}`;
  initMemoryTip();
}, 300);

function renderThemeButton() {
  const dark = effectiveTheme() === 'dark';
  const b = document.getElementById('sb-theme');
  b.innerHTML = icon(dark ? 'moon' : 'sun') + `<span>${dark ? 'Dark' : 'Light'}</span>`;
}

function renderScopeChip() {
  const n = state.settings.scope.filter((s) => s.trim()).length;
  const inc = state.settings.scope.filter((s) => s.trim() && !/^[!-]/.test(s.trim()));
  document.getElementById('scope-chip-value').textContent =
    n === 0 ? 'All hosts' : inc.length === 1 && n === 1 ? `Only ${inc[0]}` : `${n} rule${n > 1 ? 's' : ''}`;
}

function renderProjectChip() {
  const p = state.project || {};
  const chip = document.getElementById('project-chip');
  document.getElementById('project-name').textContent = p.name || '—';
  const port = state.settings?.listen_port;
  // the client's colour tells windows and engagements apart
  document.body.classList.toggle('has-client', p.kind === 'mongo');
  document.body.style.setProperty('--client', p.kind === 'mongo' ? colorOf(p) : 'transparent');
  // the port tells several project windows apart
  setTitlebarTitle(p.name ? `Belchy — ${p.name}${port ? ` · :${port}` : ''}` : 'Belchy');
  chip.classList.toggle('temp', p.kind === 'temp');
  chip.title = p.kind === 'mongo' ? `${p.client ? `Client: ${p.client}\n` : ''}MongoDB database ${p.db} on ${p.uri}\nClick: switch project, open another project window` : 'Temporary project (not saved)\nClick: create or open a project, open another project window';
  document.getElementById('sb-project').textContent = p.kind === 'mongo' ? `MongoDB · ${p.db}` : p.kind === 'temp' ? 'Temporary project · not saved' : '';
}

async function loadState() {
  const st = await invoke('get_state');
  state.status = st.status;
  state.settings = st.settings;
  state.intercept = st.intercept;
  state.interceptResponses = st.intercept_responses;
  state.ca = st.ca;
  state.version = st.version;
  state.platform = st.platform;
  state.isRoot = st.is_root;
  state.project = st.project;
  document.body.dataset.platform = st.platform;
}

async function switchProject() {
  const info = await chooseProject({ cancellable: true });
  if (!info) return;
  await flushProjectStore();
  location.reload(); // re-initialise every view from the newly opened project
}

/** Another project window: its own Belchy process with its own listener, scope and history. */
async function newProjectWindow() {
  try {
    await invoke('window_new');
    toast('Opening a new project window — it gets its own listener port', 'ok', 3500);
  } catch (e) { toast(String(e), 'error', 6000); }
}

/** Global commands for the Ctrl+K palette (labels follow the current state). */
function paletteActions() {
  const s = state.settings || {};
  const passiveOn = s.passive_checks !== false;
  const dark = effectiveTheme() === 'dark';
  const go = (view, ev) => { show(view); if (ev) emit(ev); };
  return [
    { id: 'act:intercept', label: state.intercept ? 'Turn intercept off' : 'Turn intercept on', hint: 'Ctrl+Shift+I', ic: 'intercept', keywords: 'toggle intercept hold pause', action: () => setIntercept(!state.intercept) },
    { id: 'act:intercept-resp', label: state.interceptResponses ? 'Stop intercepting responses' : 'Intercept responses too', ic: 'intercept', keywords: 'responses too both directions', action: () => setIntercept(state.intercept, !state.interceptResponses) },
    { id: 'act:intercept-rules', label: stopsOnlyMatches() ? 'Intercept: stop everything' : 'Intercept: stop only what matches the rules', ic: 'intercept', keywords: 'rule breakpoint wait condition filter hold only when', action: () => { setOnlyMatches(!stopsOnlyMatches()); show('intercept'); } },
    { id: 'act:passive', label: passiveOn ? 'Turn passive checks off' : 'Turn passive checks on', ic: 'shieldcheck', keywords: 'toggle passive scanner checks', action: () => saveSettings({ passive_checks: !passiveOn }) },
    { id: 'act:issues', label: 'Show issues', ic: 'alert', keywords: 'findings vulnerabilities checks', action: () => go('checks', 'show-issues') },
    { id: 'act:scanlog', label: 'Show scan log', ic: 'history', keywords: 'active scan requests checks', action: () => go('checks', 'show-scanlog') },
    { id: 'act:browser', label: 'Open a browser through Belchy', ic: 'globe', keywords: 'launch chrome firefox', action: async () => toast(await invoke('launch_browser'), 'ok', 6000) },
    ...(featureOn('assistant') ? [
      { id: 'act:explain', label: 'Explain the selected text', hint: 'Alt+E', ic: 'spark', keywords: 'ai what does this mean error stack trace technology block response next', action: () => setTimeout(() => { if (!explainFocused()) toast('Open a request or response first, then select the text to explain', 'info', 3000); }, 0) },
      { id: 'act:payload-helper', label: 'Payload helper…', ic: 'spark', keywords: 'ai filter waf bypass generate payloads escape blocked length xss sqli', action: () => setTimeout(() => openPayloadHelp(), 0) },
      { id: 'act:record', label: recording() ? 'Stop recording and write test cases' : 'Record a feature for test cases', ic: recording() ? 'stop' : 'play', keywords: 'ai test cases business logic turn my clicks into what to try recording start stop', action: () => setTimeout(() => (recording() ? stopRecording() : startRecording()), 0) },
      ...(explainCount() ? [{ id: 'act:explain-last', label: 'Show the last explanations', ic: 'spark', keywords: 'ai explain reopen panel', action: reopenExplain }] : []),
    ] : []),
    { id: 'act:text-larger', label: 'Larger text in requests and responses', hint: 'Ctrl + wheel', keywords: 'zoom font size bigger increase', action: () => stepTextSize(1, { tip: document.getElementById('views') || document.body }) },
    { id: 'act:text-smaller', label: 'Smaller text in requests and responses', hint: 'Ctrl + wheel', keywords: 'zoom font size decrease', action: () => stepTextSize(-1, { tip: document.getElementById('views') || document.body }) },
    { id: 'act:text-normal', label: 'Normal text size in requests and responses', keywords: 'zoom font size reset default', action: () => setTextSize(NORMAL, { tip: document.getElementById('views') || document.body }) },
    { id: 'act:ai-privacy', label: 'AI privacy settings', ic: 'lock', keywords: 'preview local model never send ai data protection', action: () => emit('ai-privacy:open') },
    { id: 'act:ca', label: 'CA certificate…', ic: 'cert', keywords: 'install trust export certificate', action: openCaModal },
    { id: 'act:theme', label: dark ? 'Switch to light theme' : 'Switch to dark theme', ic: dark ? 'sun' : 'moon', keywords: 'toggle theme dark light mode appearance', action: toggleTheme },
    { id: 'act:privacy', label: privacyOn() ? 'Turn the privacy screen off' : 'Privacy screen: blur cookies, tokens, names and addresses', hint: 'F8', ic: privacyOn() ? 'eye' : 'eyeoff', keywords: 'screen sharing screenshot demo hide redact blur mask client presentation record', action: () => setPrivacy() },
    { id: 'act:floatbar', label: floatBarOpen() ? 'Close the floating intercept bar' : 'Floating intercept bar', ic: 'intercept', keywords: 'float always on top mini bar overlay full screen browser forward drop held', action: () => setFloatBar() },
    { id: 'act:recent', label: 'Recently viewed…', hint: 'Ctrl+E', ic: 'history', keywords: 'recent jump list back last opened requests issues repeater tabs endpoints mru', action: () => setTimeout(openRecent, 0) },
    { id: 'act:discover-all', label: 'Discover hidden parameters on every captured request', ic: 'braces', keywords: 'param miner hidden inputs queue all requests', action: () => go('params', 'params:many') },
    { id: 'act:jobs', label: 'Running jobs', hint: 'Alt+J', ic: 'activity', keywords: 'tasks attacks scans progress pause stop queue running', action: () => setTimeout(toggleJobs, 0) },
    ...(jobSummary().active ? [{ id: 'act:jobs-stop', label: 'Stop all jobs', ic: 'stop', danger: true, keywords: 'cancel abort attacks scans tasks everything', action: stopAllJobs }] : []),
    ...paneActions(),
    ...sidebarActions(),
    { id: 'act:help', label: 'Help for this page', hint: 'F1', ic: 'help', keywords: 'docs manual', action: () => toggleHelpPane(active || 'history') },
    { id: 'act:tour', label: 'Guided first run', ic: 'flag', keywords: 'tour tutorial onboarding start learn intercept certificate introduction beginner', action: () => setTimeout(startTour, 0) },
    { id: 'act:switch-project', label: 'Switch project…', ic: 'database', keywords: 'open project mongo temporary', action: switchProject },
    { id: 'act:new-window', label: 'New project window', hint: 'Ctrl+Shift+N', ic: 'plus', keywords: 'window instance', action: newProjectWindow },
    { id: 'act:clear-history', label: 'Clear history…', ic: 'trash', danger: true, keywords: 'delete wipe requests', action: async () => { if (await confirmDialog('Clear HTTP history?', 'All captured requests and responses move to the trash — restore them with Ctrl+Z or from Trash.', { ok: 'Clear', danger: true })) invoke('history_clear'); } },
  ];
}

/** Project chip: switch project, open another window, or jump to one of the open windows. */
async function projectMenu(ev) {
  const r = ev.currentTarget.getBoundingClientRect(); // before any await: currentTarget is cleared after dispatch
  let w = { others: [], port: state.settings?.listen_port };
  try { w = await invoke('window_list'); } catch { /* older backend */ }
  const p = state.project || {};
  contextMenu(r.left, r.bottom + 4, [
    { header: `${p.name || 'No project'} · listening on :${w.port}` },
    { label: 'Switch project…', action: switchProject },
    ...(p.kind === 'mongo' ? [{ label: 'Name, client and colour…', action: () => editProject(p, p.uri) }] : []),
    { label: 'New project window', hint: 'Ctrl+Shift+N', action: newProjectWindow },
    ...(w.others.length ? [
      { sep: true },
      { header: 'Other project windows' },
      ...w.others.map((o) => ({
        label: `${o.project || 'Choosing a project…'}  ·  :${o.port}`,
        action: async () => { if (!(await invoke('window_focus', { pid: o.pid }).catch(() => false))) toast('Could not bring that window to the front', 'warn'); },
      })),
    ] : []),
  ]);
}

// Which warning "bucket" a license status falls in (null = no banner).
function licenseBucket(s) {
  if (!s) return null;
  if (s.state === 'grace') return 'grace';
  if (s.state === 'active' && s.days_left != null && s.days_left <= 7) {
    return s.days_left <= 1 ? 'd1' : s.days_left <= 3 ? 'd3' : 'd7';
  }
  return null;
}

// Expiry banner: warns at 7 / 3 / 1 days left and during the post-expiry grace window. Dismissible
// per bucket, so a new (more urgent) threshold re-shows it. Re-checked hourly while the app is open.
async function renderLicenseBanner() {
  const el = document.getElementById('license-banner');
  if (!el) return;
  let s;
  try { s = await invoke('license_status'); } catch { el.hidden = true; return; }
  const bucket = licenseBucket(s);
  if (!bucket) { el.hidden = true; return; }
  let dismissed = null;
  try { dismissed = localStorage.getItem('belchy.lic.dismissed'); } catch { /* ignore */ }
  if (dismissed === bucket) { el.hidden = true; return; }
  const urgent = bucket === 'd1' || bucket === 'grace';
  let msg;
  if (s.state === 'grace') {
    const g = s.grace_days_left != null ? s.grace_days_left : 0;
    msg = `Your Belchy license has expired — running in a grace period, ${g} day${g === 1 ? '' : 's'} left. Re-activate to keep access.`;
  } else if (s.days_left <= 0) {
    msg = 'Your Belchy license expires today — re-activate soon.';
  } else {
    msg = `Your Belchy license expires in ${s.days_left} day${s.days_left === 1 ? '' : 's'}.${urgent ? ' Re-activate soon.' : ''}`;
  }
  el.className = 'lic-banner' + (urgent ? ' urgent' : '');
  el.innerHTML = `<span class="lic-ic">${icon('alert')}</span><span class="lic-text"></span><span class="spacer"></span><button class="lic-x" title="Dismiss">${icon('x')}</button>`;
  el.querySelector('.lic-text').textContent = msg;
  el.querySelector('.lic-x').addEventListener('click', () => {
    try { localStorage.setItem('belchy.lic.dismissed', bucket); } catch { /* ignore */ }
    el.hidden = true;
  });
  el.hidden = false;
}

async function init() {
  // a computer Belchy never ran on: offer the guide (read before anything is stored)
  const firstRun = store('view', null) === null && store('tour', null) === null;
  let guide = false;
  // Remove pre-project / temporary-project state so a temp project is always fresh on launch.
  try {
    ['intruder', 'fuzzer', 'rep.tabs', 'rep.active'].forEach((k) => localStorage.removeItem(k));
  } catch {
    /* ignore */
  }
  // first of all: with the privacy screen on, nothing appears unblurred
  initPrivacy(() => {
    const p = state.project || {};
    return {
      rows: state.rows,
      hosts: [...(state.settings?.scope || []), ...state.queue.map((q) => q.host), ...hostsInRules(state.stopRules.list)],
      names: [p.kind === 'mongo' ? p.name : '', p.client, p.db, ...vaultAccounts().flatMap((a) => [a.label, a.username, a.email])],
    };
  });
  initTheme();
  installChromeGuards(); // no WebView context menu / DevTools
  initThemedSelects(); // every <select> gets the themed dropdown, including ones created later
  hydrateIcons();
  initSidebar({ titles: TITLES, show, beside: openBeside });
  initTitlebar();
  renderThemeButton();
  onThemeChange(renderThemeButton);

  // show the expiry banner right away, independent of the (possibly blocking) project chooser
  renderLicenseBanner();
  setInterval(renderLicenseBanner, 60 * 60 * 1000); // re-check hourly (rolls over days, active → grace)
  await loadLicense(); // the edition decides which tools (and project kinds) are available
  listen('proxy:notice', (m) => toast(String(m), 'warn', 9000));
  // anti-tamper (protect.rs): registered before the project chooser, which a failed check blocks
  listen('license:integrity', () => {
    const msg = 'Belchy could not verify its own integrity or licence, so licensed features are disabled. Reinstall Belchy from the official installer and restart it.';
    const el = document.getElementById('license-banner');
    if (el) {
      el.className = 'lic-banner urgent';
      el.innerHTML = `<span class="lic-ic">${icon('alert')}</span><span class="lic-text"></span>`;
      el.querySelector('.lic-text').textContent = msg;
      el.hidden = false;
    }
    toast(msg, 'error', 60000); // also visible above the project chooser
  });

  try {
    await loadState();
    // Like Burp: pick a project before the proxy starts capturing traffic.
    if (state.project.kind === 'none') {
      guide = !!(await chooseProject({ cancellable: false, firstRun }))?.guide;
      await loadState();
    }
  } catch (e) {
    toast('Backend not reachable: ' + e, 'error', 10000);
  }
  // a file dropped where no page takes it would open in place of the app
  for (const t of ['dragover', 'drop']) {
    addEventListener(t, (e) => {
      if (e.defaultPrevented || !e.dataTransfer?.types.includes('Files')) return;
      e.preventDefault();
      e.dataTransfer.dropEffect = 'none';
    });
  }
  await loadProjectStore();
  // the pages' startup defaults are not project data (see pstore.js); their debounced saves land within ~0.5 s
  pstoreStartup(true);
  setTimeout(() => pstoreStartup(false), 2000);
  renderProjectChip();

  for (const [name, mod] of Object.entries(VIEWS)) {
    const root = document.getElementById('view-' + name);
    const feature = VIEW_FEATURE[name];
    if (feature && !featureOn(feature)) {
      // not in this edition: an explanation instead of the tool (the backend refuses it too)
      locked.add(name);
      root.append(lockedPage(feature));
      const nav = document.querySelector(`.nav-item[data-view="${name}"]`);
      if (nav) {
        nav.classList.add('locked');
        nav.insertAdjacentHTML('beforeend', `<span class="nav-lock">${icon('lock')}</span>`);
      }
      continue;
    }
    mod.init(root);
  }

  // backend events
  await listen('vault:session', (p) => toast(`Captured the logged-in session for ${p.label} (${p.host}) — the Auth matrix can use it`, 'ok', 4000));
  await listen('history:batch', (rows) => {
    const changed = upsertRows(rows);
    if (changed.length) emit('history', changed);
    renderRequestCount();
  });
  await listen('history:restored', (rows) => {
    restoreRows(rows);
    emit('history', []);
    renderRequestCount();
  });
  await listen('history:deleted', (ids) => {
    deleteRows(ids);
    emit('history-deleted', ids);
    renderRequestCount();
  });
  await listen('history:cleared', (nextId) => {
    clearRows(nextId);
    emit('history-cleared');
    renderRequestCount();
  });
  await listen('proxy:status', (s) => {
    state.status = s;
    renderProxyPill();
    emit('status', s);
  });
  await listen('intercept:queue', (q) => {
    state.queue = q;
    renderIntercept();
    emit('intercept');
  });
  await listen('intercept:state', (s) => {
    state.intercept = s.enabled;
    state.interceptResponses = s.responses;
    renderIntercept();
    emit('intercept-state');
  });
  await listen('intercept:rules', (r) => {
    state.stopRules = r;
    renderIntercept();
    emit('intercept-rules');
  });
  await listen('intruder:progress', (p) => emit('intruder-progress', p));
  await initCaptcha();
  await listen('project:label', (p) => { state.project = p; renderProjectChip(); });
  await listen('project:error', (msg) => toast(`Could not save to MongoDB:\n${msg}`, 'error', 9000));
  // settings changed by the backend (e.g. "Always" in the client-certificate prompt): adopt them,
  // otherwise the next save from this window would overwrite the change with a stale copy
  await listen('settings:changed', (s) => { state.settings = s; emit('settings', s); });
  await listen('clientcert:requested', (host) => toast(`${host} asked for a client certificate — choose one in the prompt window`, 'info', 6000));
  await listen('clientcert:error', (msg) => toast(msg, 'error', 9000));
  await listen('clientcert:late', (host) => toast(`${host} asks for the client certificate on specific pages — switched it to Windows SChannel (renegotiation)`, 'info', 7000));
  await listen('token:pin', (label) => toast(`Enter the PIN for “${label}” in the token window (e.g. SafeNet “Token Logon”)`, 'info', 9000));
  // "send to …" requests coming from separate attack windows
  await listen('ui:send', (p) => {
    if (p.kind === 'repeater') sendRequestToRepeater(p.target, p.text, p.name);
    else if (p.kind === 'intruder') sendRequestToIntruder(p.target, p.text);
    else if (p.kind === 'comparer') sendTextToComparer(p.text, p.label);
    else if (p.kind === 'compare') compareResults(p);
    else if (p.kind === 'decoder') sendToDecoder(p.text);
    else if (p.kind === 'macros') sendRequestToMacros(p.target, p.text, p.name);
    else if (p.kind === 'fuzzer') sendRequestToFuzzer(p.target, p.text);
    else if (p.kind === 'finding') saveFinding(p.sources);
    else if (p.kind === 'explain') explainBlock(p.block);
    // (the attack window keeps the focus, like Burp)
  });
  let lastTlsToast = 0;
  await listen('proxy:tls-error', (e) => {
    if (Date.now() - lastTlsToast < 15000) return;
    lastTlsToast = Date.now();
    toast(`TLS handshake with the browser failed for ${e.host}.\nIs the Belchy CA certificate trusted? (top bar → CA cert)`, 'warn', 7000);
  });

  try {
    upsertRows(await invoke('history_list'));
    state.queue = await invoke('intercept_list');
    state.stopRules = await invoke('intercept_rules');
    renderIntercept();
    emit('intercept-rules');
    emit('history', []);
    emit('intercept');
  } catch (e) {
    toast(String(e), 'error');
  }

  // chrome
  document.getElementById('intercept-toggle').addEventListener('click', () => setIntercept(!state.intercept));
  document.getElementById('sb-theme').addEventListener('click', toggleTheme);
  document.getElementById('sb-version').textContent = state.version ? `Belchy ${state.version}` : '';
  document.getElementById('ca-btn').addEventListener('click', openCaModal);
  document.getElementById('proxy-pill').addEventListener('click', () => show('settings'));
  document.getElementById('scope-chip').addEventListener('click', () => show('scope'));
  document.getElementById('project-chip').addEventListener('click', projectMenu);
  initProfiles({ show }).catch(() => {});
  // the old per-window "notifications off" switch moved into the settings
  if (legacyNotifyOff() && state.settings?.notifications?.enabled !== false) saveSettings((cur) => ({ notifications: { ...(cur.notifications || {}), enabled: false } }));
  initTrash();
  initCloseGuard();
  initGuard();
  document.getElementById('help-btn').addEventListener('click', () => toggleHelpPane(active || 'history'));
  addEventListener('keydown', (e) => {
    if (e.key !== 'F1') return;
    e.preventDefault();
    if (e.shiftKey) show('help');
    else toggleHelpPane(active || 'history');
  });
  addEventListener('keydown', (e) => {
    if (e.ctrlKey && e.shiftKey && !e.altKey && e.key.toLowerCase() === 'n') { e.preventDefault(); newProjectWindow(); }
  });
  initPalette({ views: VIEWS, titles: TITLES, show, active: () => active || 'history', actions: paletteActions });
  initRecent({ show, active: () => active || 'history' });
  initFloatBar().catch(() => {});
  initAiGate();
  initExplainKey(() => toast('Open a request or response first, then select the text to explain', 'info', 3000));
  initJobs().catch(() => {});
  initCaseMaker();
  on('sidebar:customize', customizeSidebar);
  // "AI privacy…" from the status bar, the palette, the preview or the Ask page: Assistant › AI privacy
  on('ai-privacy:open', () => {
    show('assistant');
    emit('assistant:panel', 'privacy');
    setTimeout(() => {
      const c = document.getElementById('ai-privacy-card');
      if (!c) return toast('AI privacy lives on the Assistant page, which this edition doesn’t include', 'info', 4000);
      c.scrollIntoView({ block: 'start', behavior: 'smooth' });
      c.classList.remove('flash');
      void c.offsetWidth;
      c.classList.add('flash');
    }, 120);
  });
  document.getElementById('palette-btn').addEventListener('click', () => openPalette());
  document.getElementById('browser-btn').addEventListener('click', async () => {
    try {
      toast(await invoke('launch_browser'), 'ok', 6000);
    } catch (e) {
      toast(String(e), 'error', 8000);
    }
  });

  initExtensionRuntime(); // load enabled extensions into their workers
  initCustomActions(); // custom actions library + scripts for macro runs
  on('navigate', show);
  on('settings', () => { renderScopeChip(); renderProjectChip(); }); // the port is in the title
  // "Send to …" never switches tools: flash the destination in the dock + toast with "Open"
  on('sent', ({ view, what }) => {
    const item = flashTarget(view);
    if (item) {
      item.classList.remove('flash');
      void item.offsetWidth;
      item.classList.add('flash');
      setTimeout(() => item.classList.remove('flash'), 1700);
    }
    if (isOpen(view)) return;
    const name = TITLES[view] ? TITLES[view][0] : view;
    toast(`Sent ${what} to ${name}`, 'ok', 2600, { label: 'Open', onClick: () => show(view) });
  });

  // keyboard: block webview reload/print, route the rest to the active view
  addEventListener('keydown', (e) => {
    const mod = e.ctrlKey || e.metaKey;
    const k = e.key.toLowerCase();
    if (e.key === 'F5' || (mod && (k === 'r' || k === 'p' || k === 'f' || k === 'g' || k === 'u' || k === 'j'))) e.preventDefault();
    if (mod && e.shiftKey && k === 'i') {
      e.preventDefault();
      setIntercept(!state.intercept);
      return;
    }
    if (e.altKey && /^[0-9]$/.test(e.key)) {
      const names = Object.keys(VIEWS);
      const n = names[e.key === '0' ? 9 : +e.key - 1];
      if (n) {
        e.preventDefault();
        show(n);
        return;
      }
    }
    VIEWS[active]?.onKey?.(e);
  });

  renderProxyPill();
  renderIntercept();
  renderScopeChip();
  renderRequestCount();
  initPanes({
    titles: TITLES,
    iconOf: (v) => document.querySelector(`.nav-item[data-view="${v}"] [data-icon]`)?.dataset.icon || 'list',
    enter: (v) => { if (!locked.has(v)) VIEWS[v].show?.(); },
    leave: (v) => { if (!locked.has(v)) VIEWS[v].hide?.(); },
    focus: onFocus,
  }, store('view', 'history'));
  initTour({ show, closePane });
  on('tour:start', startTour);
  if (guide) startTour();
}

init();

// Hovering the request count in the status bar shows how much of the history is held in RAM
// and how much sits compressed in the disk cache.
let memTipReady = false;
function initMemoryTip() {
  if (memTipReady) return;
  const el = document.getElementById('sb-requests');
  if (!el) return;
  memTipReady = true;
  const mb = (b) => (b >= 1048576 ? `${(b / 1048576).toFixed(1)} MB` : `${Math.max(0, Math.round(b / 1024))} KB`);
  el.addEventListener('mouseenter', async () => {
    try {
      const m = await invoke('history_memory');
      el.title = `${m.entries.toLocaleString()} history items\nBodies in memory: ${mb(m.ram_bytes)}\nBodies in the disk cache: ${mb(m.disk_bytes)} (compressed to ${mb(m.cache_file_bytes)})`;
    } catch { /* backend busy */ }
  });
}
