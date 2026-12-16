# Belchy Proxy for Firefox

Sends Firefox through Belchy (or any HTTP / HTTPS / SOCKS proxy).

- **Modes:** everything through one proxy, **by patterns**, or off. Switch from the toolbar button or with `Alt+Shift+B`.
- **Patterns:** include / exclude, wildcard or regex, per proxy. A pattern without a scheme (`*.example.com`) matches the host, like Belchy's scope.
- **Belchy integration:**
  - shows whether Belchy is running;
  - can send Belchy's in-scope hosts to Belchy automatically;
  - warns when intercept is on;
  - one-click "Trust Belchy's CA" (Firefox keeps its own certificate store).
- **Firefox containers:** a proxy can apply to just one container.
- **Request log:** shows the route of every request and why it went there, plus a pattern tester and import / export.
- **WebRTC leak protection** while a proxy is active.

## Install

- **Try it:** open `about:debugging` → *This Firefox* → *Load Temporary Add-on…* and pick `manifest.json` (or the `.xpi` from `dist/`). It stays until Firefox restarts.
- **Keep it installed:** regular Firefox only installs add-ons signed by Mozilla. Run `scripts\build-firefox-extension.ps1 -Sign` with your addons.mozilla.org API keys (`AMO_JWT_ISSUER`, `AMO_JWT_SECRET`) to get a signed `.xpi` (unlisted, self-distributed). Firefox Developer Edition and Nightly can install the unsigned build once `xpinstall.signatures.required` is set to `false` in `about:config`.

Build the unsigned `.xpi`: `powershell -ExecutionPolicy Bypass -File scripts\build-firefox-extension.ps1` → `dist\belchy-proxy-firefox-<version>.xpi`.

To proxy `localhost` / `127.0.0.1`, set `network.proxy.allow_hijacking_localhost` to `true` in `about:config` (Firefox never proxies loopback otherwise).

The status check and scope sync read `http://<belchy>/api/status`, which needs a Belchy build that has that endpoint (the version this extension ships with or later).
