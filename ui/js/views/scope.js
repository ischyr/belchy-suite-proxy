import { h, toggleSwitch } from '../util.js';
import { icon, iconEl } from '../icons.js';
import { state, on } from '../store.js';
import { saveSettings } from '../actions.js';
import { inScope } from '../scopematch.js';

let list, onlySwitch, testResult, testIn, countEl;

function render() {
  list.textContent = '';
  const rules = state.settings.scope;
  const nEx = rules.filter((r) => /^[!-]/.test(r.trim())).length;
  countEl.textContent = rules.length ? `${rules.length - nEx} include · ${nEx} exclude` : '';
  if (!rules.length) list.append(h('div', { class: 'faint' }, 'No rules — every host is in scope.'));
  rules.forEach((p, i) => {
    const ex = /^[!-]/.test(p.trim());
    list.append(
      h(
        'div',
        { class: 'scope-item' },
        h('span', { class: 'tag ' + (ex ? 'red' : 'green') }, ex ? 'Exclude' : 'Include'),
        h('span', {}, ex ? p.trim().slice(1) : p),
        h('div', { class: 'spacer' }),
        h('button', { class: 'btn ghost sm icon', title: 'Remove', html: icon('x'), onclick: () => saveSettings({ scope: rules.filter((_, j) => j !== i) }) }),
      ),
    );
  });
  onlySwitch.set(state.settings.intercept_in_scope_only);
  runTest();
}

function runTest() {
  const host = testIn.value.trim();
  testResult.textContent = '';
  if (!host) return;
  const ok = inScope(state.settings.scope, host.replace(/^[a-z]+:\/\//i, '').split(/[/:]/)[0]);
  testResult.append(h('span', { class: 'tag ' + (ok ? 'green' : 'red') }, ok ? 'In scope' : 'Out of scope'));
}

export function init(root) {
  list = h('div', { class: 'scope-list' });
  countEl = h('span', { class: 'faint', style: { fontSize: '12px' } });
  const input = h('input', { class: 'input', placeholder: 'e.g. example.com, *.example.com, !static.example.com', spellcheck: 'false', style: { flex: '1' } });
  const add = (exclude) => {
    const v = input.value.trim().replace(/^[!-]/, '');
    if (!v) return;
    saveSettings({ scope: [...state.settings.scope, (exclude ? '!' : '') + v] });
    input.value = '';
  };
  input.addEventListener('keydown', (e) => e.key === 'Enter' && add(e.shiftKey));
  onlySwitch = toggleSwitch('Only intercept in-scope requests', state.settings.intercept_in_scope_only, (v) => saveSettings({ intercept_in_scope_only: v }));
  testIn = h('input', { class: 'input', placeholder: 'Test a host…', spellcheck: 'false', style: { width: '260px' } });
  testIn.addEventListener('input', runTest);
  testResult = h('span');

  root.append(
    h(
      'div',
      { class: 'page' },
      h(
        'div',
        { class: 'page-inner scope-grid' },
        h(
          'div',
          { class: 'card' },
          h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Rules'), h('div', { class: 'spacer' }), countEl),
          h('div', { class: 'card-body', style: { display: 'flex', flexDirection: 'column', gap: '12px' } },
            h('div', { class: 'row' }, input,
              h('button', { class: 'btn primary', onclick: () => add(false) }, iconEl('plus'), 'Include'),
              h('button', { class: 'btn', title: 'Shift+Enter', onclick: () => add(true) }, 'Exclude')),
            list,
          ),
        ),
        h('div', { class: 'scope-side' },
          h('div', { class: 'card' },
            h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Test a host')),
            h('div', { class: 'card-body', style: { display: 'flex', flexDirection: 'column', gap: '10px' } }, h('div', { class: 'row' }, testIn, testResult))),
          h('div', { class: 'card' },
            h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'Intercept')),
            h('div', { class: 'card-body' }, onlySwitch)),
          h('div', { class: 'card' },
            h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'How matching works')),
            h('div', { class: 'card-body scope-help' },
              h('div', {}, h('code', {}, 'example.com'), ' matches that host exactly'),
              h('div', {}, h('code', {}, '*.example.com'), ' matches any subdomain'),
              h('div', {}, h('code', {}, '!static.example.com'), ' excludes a host, and exclusions win'),
              h('div', { class: 'faint' }, 'Scope drives the "In scope" filters in History and Sitemap, passive checks, live audit, intercept (optionally) and the Assistant\'s agent mode. With no include rules, everything is in scope, except for the agent, which needs at least one.')))),
      ),
    ),
  );
  render();
  on('settings', render);
}
