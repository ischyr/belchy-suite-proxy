// CA certificate panel: generate, export, install into OS / browser trust stores.
// Adapts to the platform: Windows user store, Linux NSS (Chromium + Firefox) + system store, macOS keychain.
import { invoke } from './api.js';
import { state, emit } from './store.js';
import { h, modal, toast, confirmDialog, btn, copyText } from './util.js';
import { icon } from './icons.js';

async function trustAction(cmd, scope, after) {
  try {
    toast(await invoke(cmd, scope ? { scope } : {}), 'ok', 7000);
  } catch (e) {
    toast(String(e), 'error', 9000);
  }
  after();
}

function code(text) {
  return h('code', { class: 'copyable', title: 'Click to copy', onclick: () => copyText(text) }, text);
}

export function caPanel() {
  const root = h('div', { class: 'ca-panel' });
  const statusBox = h('div', { class: 'trust-list' }, h('div', { class: 'dim' }, 'Checking trust stores…'));
  const platform = state.platform || 'windows';

  async function refreshStatus() {
    try {
      const s = await invoke('ca_status');
      statusBox.textContent = '';
      for (const st of s.stores) {
        statusBox.append(
          h('div', { class: 'trust-row' },
            h('span', { class: 'tag ' + (st.installed ? 'green' : 'red') }, st.installed ? '✓ Trusted' : 'Not trusted'),
            h('span', {}, st.label)),
        );
      }
      if (s.missing_tool) {
        const cmd = s.missing_tool.split(': ').pop();
        statusBox.append(h('div', { class: 'trust-warn' }, h('span', { html: icon('alert') }), h('span', {}, s.missing_tool.split(' — ')[0], ' — install it with ', code(cmd))));
      }
    } catch (e) {
      statusBox.textContent = String(e);
    }
  }

  function actions() {
    const after = refreshStatus;
    if (platform === 'linux') {
      return [
        h('div', { class: 'row wrap' },
          btn('Trust in browsers (Chromium + Firefox)', { icon: 'check', cls: 'primary', onclick: () => trustAction('ca_install', 'user', after) }),
          btn('Trust system-wide (sudo)', { icon: 'lock', title: 'Adds the CA to /usr/local/share/ca-certificates (curl, wget, Python…). Asks for your password.', onclick: () => trustAction('ca_install', 'system', after) }),
        ),
        h('div', { class: 'row wrap' },
          btn('Remove from browsers', { icon: 'trash', cls: 'ghost', onclick: () => trustAction('ca_uninstall', 'user', after) }),
          btn('Remove from system', { icon: 'trash', cls: 'ghost', onclick: () => trustAction('ca_uninstall', 'system', after) }),
        ),
      ];
    }
    const label = platform === 'macos' ? 'Install to login keychain' : 'Install to Windows trust store';
    return [
      h('div', { class: 'row wrap' },
        btn(label, { icon: 'check', cls: 'primary', onclick: () => trustAction('ca_install', null, after) }),
        btn('Remove from trust store', { icon: 'trash', cls: 'ghost', onclick: () => trustAction('ca_uninstall', null, after) }),
      ),
    ];
  }

  function steps() {
    const proxy = h('code', {}, `${state.settings.listen_host}:${state.settings.listen_port}`);
    if (platform === 'linux') {
      return h('ol', { class: 'steps' },
        h('li', {}, h('b', {}, 'Easiest: '), 'click ', h('b', {}, 'Open Browser'), ' in the top bar — it starts Chromium (if installed) or Firefox ESR with a dedicated profile that already uses the proxy and trusts the Belchy CA.'),
        h('li', {}, 'For your normal browsers, click ', h('b', {}, 'Trust in browsers'), ' (adds the CA to ', h('code', {}, '~/.pki/nssdb'), ' and every Firefox profile), then restart them and set the proxy to ', proxy, ' (Firefox: Settings → Network Settings → Manual proxy, tick "Also use this proxy for HTTPS").'),
        h('li', {}, h('b', {}, 'Trust system-wide'), ' makes curl, wget, Go tools etc. trust Belchy (Python requests uses its own bundle: ', code(`export REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt`), ').'),
        h('li', {}, 'Manual Firefox import: Settings → Privacy & Security → Certificates → View Certificates → ', h('b', {}, 'Authorities'), ' → Import the exported ', h('code', {}, '.cer'), ' → tick "Trust this CA to identify websites".'),
        h('li', {}, 'Or browse to ', h('code', {}, 'http://belchy/'), ' through the proxy to download the certificate.'),
      );
    }
    return h('ol', { class: 'steps' },
      h('li', {}, 'Point the browser at the proxy ', proxy, ' (system settings, FoxyProxy, or use ', h('b', {}, 'Open Browser'), ' in the top bar).'),
      h('li', {}, h('b', {}, 'Chrome / Edge: '), 'click ', h('b', {}, platform === 'macos' ? 'Install to login keychain' : 'Install to Windows trust store'), ', accept the prompt, restart the browser.'),
      h('li', {}, h('b', {}, 'Firefox: '), 'Settings → Privacy & Security → Certificates → View Certificates → ', h('b', {}, 'Authorities'), ' → Import the exported ', h('code', {}, '.cer'), ' and tick "Trust this CA to identify websites".'),
      h('li', {}, 'Or browse to ', h('code', {}, 'http://belchy/'), ' through the proxy to download the certificate.'),
    );
  }

  function render() {
    const ca = state.ca;
    root.textContent = '';
    root.append(
      h('div', { class: 'ca-head' },
        h('div', { class: 'ca-icon', html: icon('cert') }),
        h('div', {}, h('div', { class: 'ca-name' }, ca.name), h('div', { class: 'dim', style: { fontSize: '12px' } }, 'Root certificate used to intercept HTTPS'))),
      h('div', { class: 'kv' },
        h('div', { class: 'k' }, 'SHA-256'), h('div', { class: 'v' }, ca.fingerprint),
        h('div', { class: 'k' }, 'Certificate file'), h('div', { class: 'v' }, ca.cert_path)),
      h('div', { class: 'label' }, 'Trust stores'),
      statusBox,
      ...actions(),
      h('div', { class: 'row wrap' },
        btn('Export .cer (DER)', { icon: 'download', onclick: () => exportCa('der') }),
        btn('Export .pem', { icon: 'download', onclick: () => exportCa('pem') }),
        btn('Open folder', { icon: 'folder', cls: 'ghost', onclick: () => invoke('open_data_dir').catch((e) => toast(String(e), 'error')) }),
        btn('Generate new CA', {
          icon: 'refresh',
          cls: 'danger',
          onclick: async () => {
            const ok = await confirmDialog(
              'Generate a new CA certificate?',
              'A brand new root CA will be created and used for all new HTTPS connections.\n\nBrowsers that trust the old certificate must trust the new one again.',
              { ok: 'Generate', danger: true },
            );
            if (!ok) return;
            try {
              state.ca = await invoke('ca_regenerate');
              emit('ca', state.ca);
              toast('New CA generated. Trust it again in your browsers.', 'ok');
              render();
            } catch (e) {
              toast('Failed: ' + e, 'error');
            }
          },
        }),
      ),
      h('div', { class: 'label' }, platform === 'linux' ? 'Browser setup (Kali / Linux)' : 'Browser setup'),
      steps(),
    );
    refreshStatus();
  }

  render();
  return root;
}

async function exportCa(format) {
  try {
    const path = await invoke('ca_export', { format });
    if (path) toast('Saved ' + path, 'ok', 5000);
  } catch (e) {
    toast('Export failed: ' + e, 'error');
  }
}

export function openCaModal() {
  modal({ title: 'CA Certificate', body: caPanel(), width: 760 });
}
