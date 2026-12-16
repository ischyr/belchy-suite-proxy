// Editions & feature flags in the UI. The licence's edition (owner-signed) decides which tools are
// unlocked; the backend enforces the same table (license.rs), this only shows it: a lock on the
// nav item, a "not in your edition" page instead of the tool, and the License card in Settings.
import { h } from './util.js';
import { icon, iconEl } from './icons.js';
import { invoke } from './api.js';

let status = null;

/** Loads the licence status (edition + feature list). Call once before the views initialise. */
export async function loadLicense() {
  try {
    status = await invoke('license_status');
  } catch {
    status = null;
  }
  return status;
}

export const licenseStatus = () => status;

/** Is this feature in the running edition? (unknown feature keys are always on) */
export function featureOn(key) {
  const f = status?.features?.find((x) => x.key === key);
  return f ? f.enabled : true;
}

export function featureInfo(key) {
  return status?.features?.find((x) => x.key === key) || null;
}

const PITCH = {
  nuclei: 'Run the community Nuclei library or your own templates natively against your targets.',
  assistant: 'An AI copilot that reads your traffic, explains findings and can enumerate a target while you watch.',
  auth_matrix: 'Replay the whole in-scope history as every test account in one run and see where a low-privilege user gets through.',
  projects: 'Keep projects in MongoDB: history, scope, findings and notes survive restarts.',
  shared_projects: 'Work on the same project with your team on a shared MongoDB server.',
};

/** The page shown in place of a tool the edition doesn't include. */
export function lockedPage(key) {
  const f = featureInfo(key);
  const ed = status?.edition_label || 'Trial';
  const others = (status?.features || []).filter((x) => x.needs === f?.needs);
  return h('div', { class: 'ed-locked' },
    h('div', { class: 'ed-locked-box' },
      h('div', { class: 'ed-locked-head' }, h('span', { class: 'ed-locked-ic', html: icon('lock') }), h('div', {},
        h('div', { class: 'ed-locked-title' }, `${f ? f.label : 'This tool'} is part of Belchy ${f ? f.needs : 'Pro'}`),
        h('div', { class: 'ed-locked-sub' }, `This machine runs the ${ed} edition${status?.name ? `, licensed to ${status.name}` : ''}.`))),
      PITCH[key] ? h('p', { class: 'ed-locked-pitch' }, PITCH[key]) : null,
      others.length ? h('div', { class: 'ed-locked-list' },
        h('div', { class: 'ed-locked-list-h' }, `${f.needs} adds`),
        others.map((x) => h('div', { class: 'ed-feat' + (x.enabled ? ' on' : '') }, h('span', { html: icon(x.enabled ? 'check' : 'lock') }), x.label))) : null,
      h('div', { class: 'ed-locked-acts' },
        h('button', { class: 'btn primary', onclick: () => invoke('license_change_key').catch(() => {}) }, iconEl('key'), 'Enter a new licence key…'),
        h('span', { class: 'faint' }, `Ask the owner for a ${f ? f.needs : 'Pro'} key; activating it unlocks the tool without reinstalling.`))));
}

function fmtDate(unix) {
  try { return new Date(unix * 1000).toISOString().slice(0, 10); } catch { return '—'; }
}

/** Settings › License: edition, licensee, expiry and what the edition includes. */
export function licenseCard() {
  const body = h('div', { class: 'card-body ed-card' });
  const render = () => {
    body.textContent = '';
    const s = status;
    if (!s) { body.append(h('span', { class: 'faint' }, 'Licence status unavailable.')); return; }
    const days = s.days_left;
    const exp = s.expires ? `${fmtDate(s.expires)}${days != null ? ` · ${days >= 0 ? `${days} day${days === 1 ? '' : 's'} left` : 'expired, in grace period'}` : ''}` : '—';
    body.append(
      h('div', { class: 'ed-facts' },
        h('span', { class: 'ed-k' }, 'Edition'), h('span', {}, h('span', { class: `ed-badge ed-${s.edition_key || 'trial'}` }, s.edition_label || '—')),
        h('span', { class: 'ed-k' }, 'Licensed to'), h('span', {}, s.name || '—'),
        h('span', { class: 'ed-k' }, 'Expires'), h('span', { class: s.state === 'grace' ? 'ed-warn' : '' }, exp),
        h('span', { class: 'ed-k' }, 'Machine'), h('span', { class: 'mono faint' }, s.fp_short || '—'),
        h('span', { class: 'ed-k' }, 'Protection'), h('span', { class: 'faint' }, s.protection || '—')),
      h('div', { class: 'ed-feats' },
        (s.features || []).map((f) => h('div', { class: 'ed-feat' + (f.enabled ? ' on' : '') },
          h('span', { html: icon(f.enabled ? 'check' : 'lock') }), h('span', { class: 'ed-feat-l' }, f.label),
          f.enabled ? null : h('span', { class: 'ed-needs' }, f.needs)))),
      h('div', { class: 'row' },
        h('button', { class: 'btn sm', onclick: () => invoke('license_change_key').catch(() => {}) }, iconEl('key'), 'Enter a new licence key…'),
        h('span', { class: 'faint', style: { fontSize: '12px' } }, 'For an upgrade or a renewal: the current licence stays active until the new one is activated.')),
    );
  };
  render();
  return h('div', { class: 'card' }, h('div', { class: 'card-head' }, h('span', { class: 'card-title' }, 'License')), body);
}
