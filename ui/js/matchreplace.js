// Settings → Match & Replace: rules that rewrite proxied traffic (backend: src-tauri/src/rewrite.rs)
// and the HTTP/2 upstream switch. Rules are saved with the project, like the scope.
import { h, toast, debounce, contextMenu, toggleSwitch } from './util.js';
import { icon, iconEl } from './icons.js';
import { state, on } from './store.js';
import { saveSettings } from './actions.js';
import { invoke } from './api.js';

const KINDS = [
  ['req_header', 'Request header'],
  ['req_body', 'Request body'],
  ['req_first', 'Request first line'],
  ['resp_header', 'Response header'],
  ['resp_body', 'Response body'],
  ['resp_first', 'Response first line'],
];

const PRESETS = [
  ['Swap the session cookie (test as another user)', { kind: 'req_header', match: '^Cookie:.*$', replace: 'Cookie: session=PASTE_THE_OTHER_USERS_SESSION', regex: true, comment: 'Act as another user' }],
  ['Add X-Forwarded-For: 127.0.0.1', { kind: 'req_header', match: '', replace: 'X-Forwarded-For: 127.0.0.1', regex: false, comment: 'Spoof client IP' }],
  ['Remove Content-Security-Policy', { kind: 'resp_header', match: '(?i)^Content-Security-Policy(-Report-Only)?:.*$', replace: '', regex: true, comment: 'Drop CSP' }],
  ['Remove Strict-Transport-Security', { kind: 'resp_header', match: '(?i)^Strict-Transport-Security:.*$', replace: '', regex: true, comment: 'Drop HSTS' }],
  ['Disable caching (remove If-None-Match / If-Modified-Since)', { kind: 'req_header', match: '(?i)^If-(None-Match|Modified-Since):.*$', replace: '', regex: true, comment: 'Always get a full response' }],
  ['Show hidden form fields', { kind: 'resp_body', match: '(?i)type=["\']?hidden["\']?', replace: 'type="text"', regex: true, comment: 'Unhide inputs' }],
  ['Change User-Agent (iPhone)', { kind: 'req_header', match: '(?i)^User-Agent:.*$', replace: 'User-Agent: Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1', regex: true, comment: 'Mobile site' }],
];

const SAMPLE_REQ = 'GET /account HTTP/1.1\nHost: example.com\nUser-Agent: Mozilla/5.0\nCookie: session=MINE; theme=dark\nIf-None-Match: "abc"\n\n';
const SAMPLE_RESP = 'HTTP/1.1 200 OK\nContent-Type: text/html\nContent-Security-Policy: default-src \'self\'\nStrict-Transport-Security: max-age=31536000\n\n<form><input type="hidden" name="role" value="user"></form>';

const blank = () => ({ enabled: true, kind: 'req_header', match: '', replace: '', regex: false, comment: '' });

export function matchReplaceCard() {
  let rules = (state.settings.match_replace || []).map((r) => ({ ...blank(), ...r }));
  const list = h('div', { class: 'mr-list' });
  const errorEl = h('div', { class: 'mr-error' });
  const countEl = h('span', { class: 'tag' });

  const persist = debounce(async () => {
    errorEl.textContent = '';
    try {
      await invoke('settings_set', { settings: { ...state.settings, match_replace: rules } });
      state.settings = { ...state.settings, match_replace: rules.map((r) => ({ ...r })) };
    } catch (e) {
      errorEl.textContent = String(e);
    }
    updateCount();
    runPreview();
  }, 450);

  const updateCount = () => {
    const n = rules.filter((r) => r.enabled).length;
    countEl.textContent = n ? `${n} active` : 'none active';
    countEl.className = 'tag ' + (n ? 'accent' : '');
  };

  function render() {
    list.textContent = '';
    if (!rules.length) {
      list.append(h('div', { class: 'mr-empty' }, 'No rules. Add one, or pick a preset — e.g. swap the session cookie to test access control as another user.'));
    }
    rules.forEach((r, i) => {
      const on = h('input', { type: 'checkbox', title: 'Enabled' });
      on.checked = r.enabled;
      on.addEventListener('change', () => { r.enabled = on.checked; row.classList.toggle('off', !r.enabled); persist(); });
      const kind = h('select', { class: 'select sm mr-kind' }, KINDS.map(([v, l]) => h('option', { value: v }, l)));
      kind.value = r.kind;
      kind.addEventListener('change', () => { r.kind = kind.value; persist(); });
      const match = h('input', { class: 'input sm mono', value: r.match, placeholder: r.kind.endsWith('header') ? 'empty = add a header' : 'text or regex', spellcheck: 'false' });
      match.addEventListener('input', () => { r.match = match.value; persist(); });
      const replace = h('input', { class: 'input sm mono', value: r.replace, placeholder: r.kind.endsWith('header') ? 'empty = remove the line' : 'replacement', spellcheck: 'false' });
      replace.addEventListener('input', () => { r.replace = replace.value; persist(); });
      const rx = h('button', { class: 'chip-toggle sm' + (r.regex ? ' on' : ''), title: 'Regular expression (Rust syntax; (?i) = case-insensitive, $1 = group)' }, '.*');
      rx.addEventListener('click', () => { r.regex = !r.regex; rx.classList.toggle('on', r.regex); persist(); });
      const comment = h('input', { class: 'input sm', value: r.comment, placeholder: 'comment', spellcheck: 'false' });
      comment.addEventListener('input', () => { r.comment = comment.value; persist(); });
      const row = h('div', { class: 'mr-row' + (r.enabled ? '' : ' off') },
        h('label', { class: 'mr-on' }, on),
        kind, match, h('span', { class: 'mr-arrow', html: icon('right') }), replace, rx, comment,
        h('div', { class: 'mr-tools' },
          h('button', { class: 'btn ghost sm icon', title: 'Move up', html: icon('up'), disabled: i === 0, onclick: () => { [rules[i - 1], rules[i]] = [rules[i], rules[i - 1]]; render(); persist(); } }),
          h('button', { class: 'btn ghost sm icon', title: 'Delete rule', html: icon('trash'), onclick: () => { rules.splice(i, 1); render(); persist(); } })));
      list.append(row);
    });
  }

  const addMenu = (e) => {
    const r = e.currentTarget.getBoundingClientRect();
    contextMenu(r.left, r.bottom + 4, [
      { label: 'Blank rule', action: () => { rules.push(blank()); render(); persist(); setTimeout(() => list.querySelector('.mr-row:last-child input.mono')?.focus(), 0); } },
      { sep: true },
      ...PRESETS.map(([label, p]) => ({ label, action: () => { rules.push({ ...blank(), ...p }); render(); persist(); } })),
    ]);
  };

  // live preview on a sample (or your own) request / response
  const dirSel = h('select', { class: 'select sm' }, h('option', { value: 'req' }, 'Request'), h('option', { value: 'resp' }, 'Response'));
  const input = h('textarea', { class: 'textarea mono mr-sample', spellcheck: 'false' });
  input.value = SAMPLE_REQ;
  const output = h('pre', { class: 'mr-output' });
  const runPreview = debounce(async () => {
    if (!previewWrap.open) return;
    try {
      const r = await invoke('rewrite_preview', { rules, text: input.value, response: dirSel.value === 'resp' });
      output.textContent = r == null ? '(no rule changes this message)' : r;
      output.classList.toggle('unchanged', r == null);
    } catch (e) {
      output.textContent = String(e);
      output.classList.add('unchanged');
    }
  }, 250);
  dirSel.addEventListener('change', () => { input.value = dirSel.value === 'resp' ? SAMPLE_RESP : SAMPLE_REQ; runPreview(); });
  input.addEventListener('input', runPreview);
  const previewWrap = h('details', { class: 'mr-preview' },
    h('summary', {}, 'Preview on a sample message'),
    h('div', { class: 'mr-preview-grid' },
      h('div', {}, h('div', { class: 'mr-preview-head' }, 'Input', dirSel), input),
      h('div', {}, h('div', { class: 'mr-preview-head' }, 'After the rules'), output)));
  previewWrap.addEventListener('toggle', runPreview);

  render();
  updateCount();
  on('settings', () => {
    // another view saved settings (e.g. scope): keep our rules in sync with the server copy
    if (JSON.stringify(state.settings.match_replace || []) !== JSON.stringify(rules)) {
      rules = (state.settings.match_replace || []).map((r) => ({ ...blank(), ...r }));
      render();
      updateCount();
    }
  });

  return h('div', { class: 'card', id: 'match-replace' },
    h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Match & Replace'), countEl, h('div', { class: 'spacer' }),
      h('button', { class: 'btn sm', onclick: addMenu }, iconEl('plus'), 'Add rule', h('span', { html: icon('chevronDown') }))),
    h('div', { class: 'card-body mr-body' },
      h('div', { class: 'mr-hint' },
        'Rewrites traffic going through the proxy. Header rules work line by line: an empty ', h('b', {}, 'Match'), ' adds the replacement as a new header, ',
        'and an empty ', h('b', {}, 'Replace'), ' removes the matched line. Body rules see the decoded body. Saved with the project.'),
      list, errorEl, previewWrap));
}

export function http2Card() {
  return h('div', { class: 'card' },
    h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'HTTP/2')),
    h('div', { class: 'card-body', style: { display: 'flex', flexDirection: 'column', gap: '10px' } },
      toggleSwitch('Let browsers use HTTP/2 with Belchy (HTTPS sites)', state.settings.http2_browser !== false, async (v) => {
        if (await saveSettings({ http2_browser: v })) toast(`HTTP/2 from the browser ${v ? 'on' : 'off'} (new connections)`, 'ok', 2200);
      }),
      toggleSwitch('Use HTTP/2 to servers that support it (proxy traffic)', !!state.settings.http2_upstream, async (v) => {
        if (await saveSettings({ http2_upstream: v })) toast(`HTTP/2 upstream ${v ? 'on' : 'off'}`, 'ok', 1800);
      }),
      h('div', { class: 'mr-hint' },
        'With the first switch, browsers load HTTPS sites over one multiplexed HTTP/2 connection to Belchy, as they do with real servers; each request still shows up in History on its own. ',
        'With the second, Belchy talks HTTP/2 to servers that support it and history shows those requests as HTTP/2. ',
        'In Repeater, Intruder and Macros any request whose first line ends in ', h('code', {}, 'HTTP/2'),
        ' is sent over HTTP/2 — use the HTTP/1.1 ⇄ HTTP/2 switch in Repeater. Header names are lower-cased; ',
        h('code', {}, ':authority:'), ' / ', h('code', {}, ':path:'), ' lines set pseudo-headers, and transfer-encoding / content-length are sent as written (H2.TE, H2.CL).')));
}
