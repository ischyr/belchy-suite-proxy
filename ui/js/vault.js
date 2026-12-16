// Shared test-account vault state for menus and pages: a cached account list (no secrets),
// refreshed on `vault:changed`, plus the "Insert from vault" editor submenu.
import { invoke, listen } from './api.js';
import { toast } from './util.js';
import { emit } from './store.js';
import { inScope } from './scopematch.js';

let accounts = [];
let status = null;

export async function refreshVault() {
  try {
    status = await invoke('vault_status');
    accounts = status.locked ? [] : await invoke('vault_list');
  } catch { /* backend not ready */ }
  return accounts;
}
export const vaultAccounts = () => accounts;
export const vaultStatus = () => status;

listen('vault:changed', () => refreshVault());
refreshVault();

/** History row menu: "Use session for account ▸" — that request's cookies / token become the account's session. */
export function sessionFromHistoryItem(historyId) {
  const open = { label: 'Open Accounts', action: () => emit('navigate', 'accounts') };
  if (status?.locked) return { label: 'Use session for account', submenu: [{ header: 'The vault is locked' }, open] };
  if (!accounts.length) return { label: 'Use session for account', submenu: [{ header: 'No test accounts yet' }, open] };
  return {
    label: 'Use session for account',
    submenu: [
      { header: "This request's Cookie / Authorization become the account's session (Auth matrix)" },
      ...[...accounts].sort((a, b) => a.label.localeCompare(b.label)).map((a) => ({
        label: `${a.label}${a.role ? ` · ${a.role}` : ''}${a.session && a.session.length ? '  (replace)' : ''}`,
        action: async () => {
          try {
            await invoke('vault_session_from_history', { id: a.id, historyId });
            toast(`Session saved for ${a.label}`, 'ok', 2500);
          } catch (e) { toast(String(e), 'error', 6000); }
        },
      })),
    ],
  };
}

/** Placeholders an account supports, as [label, text]. */
export function placeholders(a) {
  const l = a.label;
  const out = [['Username', `{{vault:${l}:username}}`], ['Password', `{{vault:${l}:password}}`]];
  if (a.email) out.push(['Email', `{{vault:${l}:email}}`]);
  if (a.otp_kind) out.push(['2FA code', `{{totp:${l}}}`]);
  if (a.backup_left) out.push(['Next backup code', `{{vault:${l}:backup}}`]);
  for (const f of a.fields || []) out.push([f, `{{vault:${l}:${f}}}`]);
  if (a.session && a.session.length) out.push(['Session headers', `{{session:${l}}}`]);
  return out;
}

/** "Insert from vault" submenu for an editable request editor (accounts for `host` first). */
export function vaultInsertItem(editor, host) {
  const ins = (t) => { const s = editor.selection(); editor.replaceRange(s.start, s.end, t); };
  const open = { label: 'Open Accounts', action: () => emit('navigate', 'accounts') };
  if (status?.locked) return { label: 'Insert from vault', submenu: [{ header: 'The vault is locked' }, open] };
  if (!accounts.length) return { label: 'Insert from vault', submenu: [{ header: 'No test accounts yet' }, open] };
  const matches = (a) => !!host && !!a.hosts && inScope(a.hosts.split(',').map((x) => x.trim()).filter(Boolean), host);
  const list = [...accounts].sort((a, b) => Number(matches(b)) - Number(matches(a)) || a.label.localeCompare(b.label));
  const value = async (a, what) => {
    try {
      if (what === 'code') {
        const c = (await invoke('vault_codes')).find((x) => x.id === a.id);
        if (c) ins(c.code);
        return;
      }
      const full = await invoke('vault_get', { id: a.id });
      if (full) ins(full[what] || '');
    } catch (e) { toast(String(e), 'error'); }
  };
  return {
    label: 'Insert from vault',
    submenu: [
      ...list.map((a) => ({
        label: `${a.label}${a.role ? ` · ${a.role}` : ''}${matches(a) ? '  ●' : ''}`,
        submenu: [
          { header: 'Placeholder: filled in when sent' },
          ...placeholders(a).map(([label, p]) => ({ label: `${label}  ${p}`, action: () => ins(p) })),
          { sep: true },
          { header: 'Value now' },
          a.username ? { label: `Username (${a.username})`, action: () => value(a, 'username') } : null,
          a.has_password ? { label: 'Password', action: () => value(a, 'password') } : null,
          a.otp_kind ? { label: '2FA code', action: () => value(a, 'code') } : null,
        ].filter(Boolean),
      })),
      { sep: true },
      open,
    ],
  };
}
