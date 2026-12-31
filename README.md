<h1 align="center">
  <img src="src-tauri/icons/128x128.png" width="76" alt="Belchy"><br>
  Belchy
</h1>

<h4 align="center">An intercepting HTTP(S) proxy for web application testing, built for speed.<br>Burp Pro-style tools on a Rust engine, in a desktop app that stays responsive at 100k requests.</h4>

<p align="center">
  <a href="assets/video/belchy-30s.mp4?raw=true"><img src="assets/video/belchy-preview.webp" width="100%" alt="Belchy in 30 seconds: a request is caught, changed in Repeater, tried with every number in Intruder, checked and explained"></a>
  <br><em>Belchy in 30 seconds. This preview is silent: click it to download the full video with sound (30 MB, 1080p at 60 frames per second).</em>
</p>

<div align="center">

![Rust](https://img.shields.io/badge/Rust-stable-DEA584?style=flat-square&logo=rust&logoColor=white) ![Tauri](https://img.shields.io/badge/Tauri-2-24C8D8?style=flat-square&logo=tauri&logoColor=white) ![rustls](https://img.shields.io/badge/TLS-rustls-6E4A7E?style=flat-square) ![MongoDB](https://img.shields.io/badge/MongoDB-projects-47A248?style=flat-square&logo=mongodb&logoColor=white) ![Windows](https://img.shields.io/badge/Windows-10%20%2F%2011-0078D4?style=flat-square&logo=windows&logoColor=white) ![Kali](https://img.shields.io/badge/Kali-Linux-557C94?style=flat-square&logo=kalilinux&logoColor=white) ![Firefox](https://img.shields.io/badge/Firefox-extension-FF7139?style=flat-square&logo=firefoxbrowser&logoColor=white)

</div>

<div align="center">

[Screenshots](#a-look-around) &nbsp;•&nbsp; [Quick start](#quick-start) &nbsp;•&nbsp; [Windows installer](#windows-installer) &nbsp;•&nbsp; [Firefox extension](#firefox-extension) &nbsp;•&nbsp; [Tools](#the-tools) &nbsp;•&nbsp; [Custom actions](#custom-actions) &nbsp;•&nbsp; [Macros](#macros)

</div>

---

⚡ **Fast where it matters.** A tokio + rustls engine with a keep-alive upstream pool, and a virtualised history table that scrolls smoothly at 100k+ rows.<br>
🔐 **HTTPS interception in one click.** Belchy generates its own CA and installs it into the Windows, Chromium and Firefox stores.<br>
🧰 **The whole toolkit.** History, Intercept, Repeater, Intruder, Fuzzer, Macros, scanner checks, native Nuclei templates, access-control testing and around 20 specialised tools, with Burp-style right-click menus everywhere.<br>
🧩 **Custom actions.** Small JavaScript snippets as buttons in Repeater and Macros, for example "take the token from this response and put it in the next tab".<br>
🕵️ **Looks like a real browser.** Optional Chrome TLS (JA3/JA4) and HTTP/2 fingerprints, plus a pause that lets you solve a CAPTCHA or bot challenge and then carries on.<br>
🎛️ **Yours to arrange.** Star, hide and reorder the pages in the sidebar, or switch between sets such as *Web app* and *API test*. Every running attack, scan and probe is in one list, with pause and stop.<br>
🪟 **Two pages at once.** Drag a page to the edge of the window to have History next to Repeater, or any other pair.<br>
🙈 **Safe to share your screen.** F8 blurs client addresses, names, cookies and tokens in every window.<br>
🗂️ **Projects in MongoDB.** History, issues, scope, Repeater tabs, Intruder setup and macros are saved as you work, then reopened from the start screen.<br>
📦 **Easy to hand over.** A themed Windows installer, and a Firefox extension that routes the browser through Belchy.

<br>

## A look around

<p align="center">
  <img src="assets/screenshots/dashboard.png" alt="The Dashboard: traffic, findings, coverage and running jobs">
</p>
<p align="center"><em>The Dashboard: traffic, findings by severity, testing coverage and what is running, for the whole engagement.</em></p>

<br>

<table>
<tr>
<td width="50%"><img src="assets/screenshots/history.png" alt="HTTP history with a request, its response and the Inspector"></td>
<td width="50%"><img src="assets/screenshots/repeater-actions.png" alt="Repeater with the Custom actions panel"></td>
</tr>
<tr>
<td><b>HTTP History.</b> Every proxied request, coloured the way Burp colours them, with the Inspector for parameters, cookies and headers.</td>
<td><b>Repeater with custom actions.</b> "Token → next tab" took the token from the login response, put it in the next tab's <code>Authorization</code> header and saved it as <code>{{token}}</code>.</td>
</tr>
<tr>
<td width="50%"><img src="assets/screenshots/custom-action-editor.png" alt="Editing a custom action"></td>
<td width="50%"><img src="assets/screenshots/macro-results.png" alt="Macro results with the Script column"></td>
</tr>
<tr>
<td><b>Writing an action.</b> JavaScript with request and response helpers, an API reference beside the code, and <i>Test on current request</i>, which changes nothing.</td>
<td><b>Macros with scripts.</b> An after-response script saved the login token as <code>{{tok}}</code>, the next request used it, and a check confirmed the login worked.</td>
</tr>
<tr>
<td width="50%"><img src="assets/screenshots/intruder.png" alt="Intruder results walking user ids"></td>
<td width="50%"><img src="assets/screenshots/checks.png" alt="Issues found by passive checks"></td>
</tr>
<tr>
<td><b>Intruder.</b> Sniper, battering ram, pitchfork and cluster bomb, with timing, length, words, grep columns and filters. Here user ids are walked until an admin account turns up.</td>
<td><b>Checks & Issues.</b> More than 800 passive checks run on proxy traffic as you browse; active checks run from a right-click. Write your own in YAML, or copy a built-in one and change it.</td>
</tr>
<tr>
<td width="50%"><img src="assets/screenshots/nuclei.png" alt="The Nuclei template library"></td>
<td width="50%"><img src="assets/screenshots/macro-build.png" alt="Building a macro with before and after scripts"></td>
</tr>
<tr>
<td><b>Nuclei, built in.</b> Run the community templates, or your own, natively against your targets. Matches become issues.</td>
<td><b>Building a macro.</b> Each request can run a custom action before it is sent and after its response.</td>
</tr>
<tr>
<td width="50%"><img src="assets/screenshots/never-touched.png" alt="Never touched: unused links, buttons and forms, with the element marked in its page"></td>
<td width="50%"><img src="assets/screenshots/side-by-side.png" alt="HTTP History next to Repeater in one window"></td>
</tr>
<tr>
<td><b>Never touched.</b> The links, buttons and forms on the pages you visited that were never opened or sent, with admin areas, hidden elements and uploads first.</td>
<td><b>Two pages at once.</b> Drag a page to the edge of the window: History next to Repeater, or any other pair.</td>
</tr>
<tr>
<td width="50%"><img src="assets/screenshots/guided-first-run.png" alt="The guided first run: everything is blurred except the next step"></td>
<td width="50%"><img src="assets/screenshots/welcome.png" alt="The welcome screen with recent projects, clients and open issues"></td>
</tr>
<tr>
<td><b>Guided first run.</b> Proxy, certificate, browser, scope and a first changed request in a practice shop. Everything but the next step is blurred.</td>
<td><b>Welcome screen.</b> Recent projects with client, colour, last activity, requests and open issues.</td>
</tr>
<tr>
<td colspan="2"><img src="assets/screenshots/privacy-screen.png" alt="The privacy screen: names, cookies and tokens blurred"></td>
</tr>
<tr>
<td colspan="2"><b>Privacy screen.</b> F8 blurs client addresses, names, cookies and tokens before you share your screen.</td>
</tr>
<tr>
<td width="50%"><img src="assets/screenshots/api-crawl.png" alt="The API crawler: known and newly found endpoints, with the calls and answers"></td>
<td width="50%"><img src="assets/screenshots/missing-squares.png" alt="Missing squares: every API resource against GET, POST, PUT, PATCH and DELETE"></td>
</tr>
<tr>
<td><b>API crawler.</b> Follows the IDs and links in the answers to endpoints nobody opened. It only sends GET, and shows how each endpoint was found.</td>
<td><b>Missing squares.</b> Every resource against GET, POST, PUT, PATCH and DELETE. The empty ones are checked without changing any data: here the server turns out to have a DELETE that never showed up in the traffic.</td>
</tr>
<tr>
<td width="50%"><img src="assets/screenshots/repeater-tabs.png" alt="Repeater with two rows of tabs and the searchable list of all tabs"></td>
<td width="50%"><img src="assets/screenshots/change-many-tabs.png" alt="Changing the login in 20 Repeater tabs at once, with a preview"></td>
</tr>
<tr>
<td><b>Many Repeater tabs.</b> Two rows of tabs and a list you can search by name, address, method or status. <code>Ctrl+Tab</code> goes back to the last ones.</td>
<td><b>Change many tabs.</b> A new cookie, token or host in a whole group of tabs at once, with a preview of every change.</td>
</tr>
<tr>
<td colspan="2"><img src="assets/screenshots/known-cves.png" alt="Known CVEs: products and versions seen in traffic with their vulnerabilities"></td>
</tr>
<tr>
<td colspan="2"><b>Known CVEs.</b> Product versions seen in headers, error pages and scripts, matched against a CVE list stored offline. It marks what is exploited in the wild or has a public exploit, and the AI can judge which ones apply here.</td>
</tr>
<tr>
<td width="50%"><img src="assets/screenshots/jobs.png" alt="The Jobs list with running, paused and finished runs"></td>
<td width="50%"><img src="assets/screenshots/sidebar.png" alt="Customizing the sidebar"></td>
</tr>
<tr>
<td><b>One list of running jobs.</b> Every attack, scan and probe, with progress, speed and time left. Pause or stop any of them from any page (<code>Alt+J</code>).</td>
<td><b>Your own sidebar.</b> Choose which pages each set shows, drag them into order and star the ones you use most. Hidden pages stay under <i>More</i>.</td>
</tr>
<tr>
<td width="50%"><img src="assets/screenshots/installer.png" alt="The Belchy setup wizard"></td>
<td width="50%"><img src="assets/screenshots/firefox-options.png" alt="The Belchy Proxy Firefox extension options"></td>
</tr>
<tr>
<td><b>Windows installer.</b> One file to send to a colleague: per-user or machine-wide install, shortcuts, and a clean uninstall.</td>
<td><b>Firefox extension.</b> Proxy profiles and patterns like FoxyProxy, plus Belchy's scope, its status and a CA trust check.</td>
</tr>
</table>

<br>

## Quick start

Needs **Rust** (stable, MSVC toolchain) and **WebView2**, which is built into Windows 10 and 11.

```powershell
cd src-tauri
cargo run              # debug build, the UI is embedded so no Node or Tauri CLI is needed
cargo build --release  # optimised binary: src-tauri/target/release/belchy.exe
```

On start Belchy asks for a project: a **Temporary project**, a **New project** or one of your **saved ones**, which are listed with client, last activity, requests and open issues. The proxy starts listening on **127.0.0.1:8080** once you choose.

New to it? **Guided first run** on the start screen takes you from the certificate to catching and changing your first request, against a small practice shop that runs on your own computer.

Otherwise, click **CA cert** in the top bar → *Install to Windows trust store*, and **Browser** to open Chrome, Edge or Brave already routed through Belchy.

## Windows installer

```powershell
powershell -ExecutionPolicy Bypass -File scripts\build-installer.ps1   # → dist\Belchy-Setup-<version>.exe
```

The script builds release Belchy and packs it into a single setup program in Belchy's theme (add `-SkipApp` to reuse an existing release build). It offers:

- **Just me** (no admin, `%LOCALAPPDATA%\Programs\Belchy`) or **everyone on this PC** (Program Files, asks for admin);
- Start menu and desktop shortcuts, and an entry in *Apps & features*;
- running it again to update, and an uninstaller that can also remove your Belchy data;
- silent mode: `Belchy-Setup.exe --silent` (or `/S`), and `uninstall.exe --uninstall --silent`.

> [!NOTE]
> The installer isn't code-signed, so Windows SmartScreen warns the first time: *More info → Run anyway*.

## Build and run on Kali Linux

On Debian and Ubuntu too. One script installs WebKitGTK, NSS tools, Rust, the build and a menu entry, and optionally MongoDB:

```bash
chmod +x scripts/install-kali.sh
./scripts/install-kali.sh --with-mongo   # or --mongo-only
belchy                                   # ~/.local/bin/belchy, or "Belchy" in the applications menu
```

It works as a normal user or as root. In VirtualBox and VMware, Belchy turns off WebKitGTK's DMA-BUF renderer to avoid a blank window; set `WEBKIT_DISABLE_DMABUF_RENDERER=0` to turn it back on.

<details>
<summary>Building by hand</summary>

```bash
sudo apt install build-essential curl wget file pkg-config libwebkit2gtk-4.1-dev libgtk-3-dev \
                 libxdo-dev libssl-dev librsvg2-dev libnss3-tools
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh     # if Rust is not installed
cd src-tauri && cargo run --release
```

</details>

## Firefox extension

<img src="assets/screenshots/firefox-popup.png" width="300" align="right" alt="The Belchy Proxy toolbar popup">

**Belchy Proxy** (in `firefox-extension/`) sends Firefox through Belchy, or through any HTTP, HTTPS or SOCKS proxy.

- **Modes:** off, everything through one proxy, or by patterns (include / exclude, wildcard or regex). Switch from the toolbar or with `Alt+Shift+B`.
- **Belchy integration:** shows whether Belchy is running, can send Belchy's in-scope hosts to it automatically, warns when intercept is on, and installs Belchy's CA into Firefox with one click.
- **Also:** one proxy per Firefox container, a request log showing why each request went where it did, a pattern tester, WebRTC leak protection, and import / export.

```powershell
powershell -ExecutionPolicy Bypass -File scripts\build-firefox-extension.ps1   # → dist\belchy-proxy-firefox-<version>.xpi
```

- **Try it:** `about:debugging` → *This Firefox* → *Load Temporary Add-on…* and pick the `.xpi` (or `firefox-extension/manifest.json`). It stays until Firefox restarts.
- **Keep it:** regular Firefox only installs add-ons signed by Mozilla. Add `-Sign` to the script with your addons.mozilla.org API keys in `AMO_JWT_ISSUER` / `AMO_JWT_SECRET`, or use Firefox Developer Edition / Nightly with `xpinstall.signatures.required` set to `false`.
- To proxy `localhost` / `127.0.0.1`, set `network.proxy.allow_hijacking_localhost` to `true` in `about:config`.

<br clear="right">

## Using it

1. Belchy listens on `127.0.0.1:8080`; change it in **Settings**.
2. **CA cert** in the top bar:
   - **Windows** → *Install to Windows trust store*, for Chrome and Edge, then restart the browser.
   - **Kali / Linux** → *Trust in browsers* adds the CA to Chromium's `~/.pki/nssdb` and to every Firefox profile. *Trust system-wide* adds it for curl, wget and Go.
   - **Firefox** → the extension's *Trust Belchy's CA* button, or *Export .cer* then Settings → Certificates → Authorities → Import.
3. Point a browser at the proxy, or click **Browser**. It opens Chromium, Chrome, Edge or Brave, or else Firefox ESR, in a dedicated profile that already uses the proxy and trusts the CA.

CA files and settings live in `%APPDATA%\com.belchy.proxy\` (Windows) or `~/.local/share/com.belchy.proxy/` (Linux).

**Send to … keeps you where you are.** As in Burp, sending a request to Repeater or Intruder doesn't switch tools: the tool flashes in the dock and a toast offers **Open**.

## The tools

**Capture**

| Tool | What it does |
| --- | --- |
| **Dashboard** | Traffic, findings by severity, attack surface, testing coverage and running jobs. Live audit queues new in-scope requests for the checks. |
| **HTTP History** | Every request and response, filterable by text, scope, status and static assets. Pretty, Raw, Hex and Render views (live or sandboxed); gzip, deflate, brotli and chunked bodies are decoded. Select several rows with Ctrl or Shift to send, highlight, comment on, pin or delete them together. Import Burp XML and HAR. |
| **Intercept** | Hold requests (and responses), edit them, Forward or Drop. Content-Length is fixed for you. **Only what matches** lets you browse normally until the right one arrives: rules such as `method:POST path:/checkout body:price`, in the words of the History filter and tried on your History as you type, plus “never stop” rules for noise. Match & Replace rewrites traffic on the fly. |
| **Never touched** | Every link, button and form on the pages you visited that was never opened or sent: admin links, commented-out and hidden elements, unused form buttons. Rows leave the list as you use them. |
| **Sitemap / Scope** | Host and path tree, with include/exclude globs such as `*.example.com` and `!cdn.example.com`. |
| **Parameters** | Every input seen in your traffic, with types, values, endpoints and what makes it interesting. **Discover** looks for hidden parameters in one request, or in every request you captured. |
| **Recon** | Endpoints and secrets mined from JavaScript as you browse. |

**Attack**

| Tool | What it does |
| --- | --- |
| **Repeater** | Tabbed editor with one or two rows of tabs, a searchable list of all of them (Ctrl+Shift+A), Ctrl+Tab between recent ones and one change made in many tabs at once. Per-tab history, find and replace (Ctrl+H, with regular expressions), adjustable text size (Ctrl + mouse wheel), HTTP/1.1 and HTTP/2, the Inspector, **custom actions**, and Burp-style tab groups sent in sequence or in parallel (single-packet attack) for race conditions. |
| **Intruder** | Four attack types, concurrency, throttling and retries, grep match / extract, filters with **NOT** search, session-handling macros and a CAPTCHA pause. Attacks can open in their own window. The **Payload helper** turns a filter described in words ("quotes are escaped, 40 characters maximum") into payloads that fit. |
| **Fuzzer** | Fuzz a request with payloads for a chosen vulnerability class, against a baseline. |
| **Macros** | Request flows with repeats, a cookie jar, extracted variables and before/after scripts. They run on their own or between Intruder requests. |
| **Bypasser** | Path and header tricks to get past a 401 / 403. |
| **JWT Editor** | Every token seen in traffic with its weaknesses. Decode, edit and re-sign, guess weak secrets, and send forged copies to see which ones the server accepts. |
| **OAuth / OIDC** | Walk through a login step by step (PKCE, code, tokens), and test how the login server checks the return address, state, scopes and PKCE. |
| **API** | **Endpoints** imports an OpenAPI, Swagger, Postman, Insomnia or HAR file, also from the address of a Swagger page, and lists its endpoints with their fields filled in. Send them one by one or all in the right order, see where the answer differs from the file, and test them without a login, with the active checks or with the Auth matrix. Builds an OpenAPI document from the traffic. Compares the client's OpenAPI, Swagger or Postman file with it: endpoints never called, endpoints not documented, answers that differ, and endpoints that work without the login. Calls endpoints in the right order with fresh IDs, and learns what an undocumented endpoint needs from its error messages. **Crawl** follows IDs and links in the answers to endpoints nobody opened, sending only GET. **Missing squares** sets every resource against GET, POST, PUT, PATCH and DELETE, and checks the empty ones without changing any data. |
| **Client certificates** | Smartcards, USB tokens (Windows store or PKCS#11), `.p12` and PEM files. Checks whether a site asks for a certificate and whether it accepts yours. |
| **SOAP workbench** | WSDL projects with generated requests, WS-Security, client certificates, SOAP probes and test cases. |
| **Test accounts** | Encrypted identities with a built-in 2FA authenticator, usable in any request as `{{vault:…}}` / `{{totp:…}}`. |

**Scan**

| Tool | What it does |
| --- | --- |
| **Checks & Issues** | More than 800 passive checks (keys and passwords, error messages, exposed files and consoles, cookies, CORS, CSP, headers, reflected input, scripts, logins, API answers, personal data) and the active ones (injection, smuggling and more), in groups you can switch on and off, plus your own in YAML. A finding on 80 pages is one issue with 80 addresses, each with its own evidence. |
| **Known CVEs** | Matches product versions seen in traffic against a CVE list stored offline, shows which are exploited in the wild or have a public exploit, and lets the AI judge which ones apply. |
| **Nuclei** | Native runner for community or custom Nuclei HTTP templates; matches become issues. |
| **Access control** | Replays traffic as other users to find broken access control. |
| **CORS / Rate limit** | Origin-reflection matrix with classified results; does an endpoint limit repeated requests, and can the limit be bypassed? |
| **Test cases** | Record a feature while you use it normally: the AI lists what to try on it (access, other users' data, skipped and repeated steps, values, injection), each with its request already edited and ready in Repeater. |
| **Findings** | What you confirmed yourself, with the requests and responses that prove it: right-click › Save as finding on any page, add screenshots, write it up, send the requests again to see whether the problem is still there, and make an HTML or Markdown report with cookies and tokens hidden. |
| **Testing checklist** | OWASP WSTG and Top 10 for the project; tick what you tested. |

**Utilities:** Decoder (chained encodings and hashes), Comparer (two items line by line, or up to 20 answers field by field: one column each, only what differs), Organizer (parked requests with notes), Wordlists, sandboxed JavaScript **Extensions** with a built-in catalogue, Hackvertor-style `<@base64>…<@/base64>` tags, an out-of-band listener for `{{oob}}`, and an AI **Assistant** that can explain traffic or enumerate a target while you watch. Select a strange error in any message and press `Alt+E`: Belchy says what it means, which technology is likely behind it and three things to try next, with session values hidden from the model. The **Payload helper** takes a filter in your own words (“quotes are escaped, 40 characters maximum”) and returns payloads that Belchy has checked against it, ready for Intruder.

## Custom actions

Custom actions are small JavaScript snippets that run on the current request and response, like Burp's Bambda custom actions. Open them with **Actions** in the Repeater or Macros toolbar.

```js
// Token → next tab (one of the 10 built-in examples)
const token = get(json, 'access_token') || find(/"token"\s*:\s*"([^"]+)"/);
if (!token) fail('No token found in the response');
await tabs.setHeader('next', 'Authorization', 'Bearer ' + token);
setVar('token', token);
show('token', token);
```

- **Inputs:** `request`, `response` (decoded), `body`, `json`, `status`, `url`, `target`, and the session `vars`.
- **Outputs:** `show()` and `log()` write to the Output panel (click a value to copy it); `setRequest()` replaces the request; `setVar()` saves a **session variable**; `fail()` stops.
- **Helpers:** `find` / `findAll` (regex), `get(json, 'a.b[0]')`, `header`, `http.*` (parse, setHeader, query, cookies…), `jwt.*`, `encode` / `decode` (base64, url, hex, html), `sha256`, `hmac`, `send()` and `prompt()`.
- **Repeater:** `tabs.get / set / setHeader / open` reach other tabs (`'next'`, `'prev'`, a number or a tab name). An action can also run **after every send**, for example to keep a CSRF token fresh.
- **Session variables:** `{{name}}` in any Repeater request is filled in when it is sent; the editor keeps the placeholder.
- **Macros:** each macro request can run an action **before it is sent** (sign it, add a header) and **after its response** (extract values, or `fail()` to stop the run). The output appears in the results' *Script* column. This works for Intruder's session-handling macros too.
- **Safety:** scripts run in a sandboxed Web Worker with no access to the page or the file system, with a 30-second limit. Errors point to the line in your script.

The library is shared by all projects (`custom-actions.json` in the data folder) and starts with 10 examples: *Token → next tab*, *Show a JSON field*, *Decode base64 body*, *Decode JWTs*, *CSRF token → this request*, *Cookie flags*, *URLs in the response*, *Copy as curl*, *Check: logged in* and *Sign body (HMAC)*.

## Macros

A macro is a list of requests and a **flow** of numbered steps. Each step sends one or more of the requests in order and can repeat; the whole flow can loop too.

```
step 1   [ wrong login ]            × 2
step 2   [ valid login ]            × 1     ← resets the failed-login counter
step 3   [ GET /my-account?id={{uid}} ] × 1
```

- **Requests**: right-click a request in History, Repeater, Intercept or Intruder → **Send to Macros**.
- **Cookie jar**: `Set-Cookie` from each response goes into the `Cookie` header of later requests, so you stay logged in.
- **Variables**: a regex with a capture group pulls a value out of a response, such as a CSRF token or `id=(\w+)` from a `Location` header, or a custom action sets one with `setVar()`. Use it as `{{name}}` in any later request. `{{i}}` is the repeat number within a step, `{{loop}}` the flow repeat and `{{n}}` the request number.
- **Scripts**: *Before sending* and *After the response* custom actions on each request (see [Custom actions](#custom-actions)).
- **Session**: after a run, *Session → Use as session variables* hands the extracted values to Repeater.
- **Intruder → Session handling**: pick a macro and *run it before every N attack requests*. Its cookies and variables flow into the attack requests, and a **Macro** column shows each run.

## Browser impersonation and CAPTCHAs

- **Impersonation** (Settings, off by default): every upstream connection uses Chrome's TLS ClientHello (JA3/JA4) and HTTP/2 fingerprint, so bot defences see a browser rather than a tool.
- **CAPTCHA pause**: when an attack or macro hits a challenge (Cloudflare, DataDome, Akamai, AWS WAF, PerimeterX, Imperva), the run pauses. Pass it in the Belchy browser and the run continues with the browser's cookies. Image CAPTCHAs (`{{captcha}}`) and reCAPTCHA / hCaptcha / Turnstile widgets are solved by you, in a prompt.

## Projects (MongoDB)

One database per project, named `belchy_<name>`, written in the background in small batches. It holds:

- HTTP history, with comments, highlights and edits;
- issues, with their evidence and addresses;
- scope, Repeater tabs, the Intruder configuration, macros and session variables.

Switch, create or delete projects with the project chip in the header. A project can have a client and a colour; the colour marks its window. A temporary project can be copied into a new saved one. MongoDB defaults to `mongodb://127.0.0.1:27017` and can be changed on the start screen.

- **Windows**: MongoDB Community Server, or `docker run -d --name belchy-mongo -p 27017:27017 -v belchy-mongo-data:/data/db mongo:7`
- **Kali**: `./scripts/install-kali.sh --with-mongo` starts a `belchy-mongo` container. On CPUs without AVX it falls back to `mongo:4.4`.

Stored bodies are capped at 12 MB per response and 3 MB per request, because of MongoDB's 16 MB document limit. Intruder and macro results are not saved.

## Keyboard shortcuts

| Action | Keys |
| --- | --- |
| Command palette (pages, requests, actions, settings) | Ctrl+K |
| Recently viewed | Ctrl+E |
| Jobs: everything that is running | Alt+J |
| Two pages side by side / go to the other page | Ctrl+\ / F6 |
| Privacy screen (blur addresses, names, cookies, tokens) | F8 |
| Search the settings (on the Settings page) | Ctrl+F |
| Toggle intercept | Ctrl+Shift+I |
| Forward / Drop | Ctrl+Enter / Ctrl+D |
| Send to Repeater / Intruder | Ctrl+R / Ctrl+I |
| Save the request as a finding (History, Sitemap, Repeater) | Ctrl+Shift+S |
| Send (Repeater), start attack, run macro | Ctrl+Enter |
| New / close Repeater tab | Ctrl+T / Ctrl+W |
| Test a custom action (in its editor) | Ctrl+Enter |
| Delete history item | Del |
| Switch tool | Alt+1 … Alt+9, Alt+0 |

## How it fits together

```
src-tauri/src/
  proxy.rs        listener, CONNECT + TLS MITM, intercept flow, WebSocket tunnel, /api/status for the extension
  stoprules.rs    "stop only what matches": the rules Intercept checks before it holds a message
  client.rs       upstream HTTP/1.1 + HTTP/2 client with a keep-alive pool (shared by every tool)
  http.rs/http2.rs  HTTP/1.x parsing and body decoding; hand-written HTTP/2 client
  impersonate.rs  Chrome TLS ClientHello + HTTP/2 fingerprint
  ca.rs           root CA + per-host leaf certificates (rcgen)
  intruder.rs     attack engine (Intruder + Fuzzer), grep, session handling
  macros.rs       macro flows, cookie jar, variables, before/after scripts
  scripts.rs      custom actions library + the bridge that runs macro scripts in the UI
  checks.rs       YAML checks (passive + active) and issues;  liveaudit.rs feeds them
  passivepack.rs  the built-in passive checks (assets/protected/packs);  facts.rs answers their harder questions
  nuclei.rs       native Nuclei template runner
  authtest.rs     sends changed copies of a login request (JWT and OAuth tests) and compares the answers
  apidoc.rs       reads the client's API file and compares it with the traffic;  apispec.rs builds one from the traffic
  apiimport.rs    Insomnia, HAR, files split in parts and documentation pages;  apitry.rs sends and judges single endpoints
  apichain.rs     which endpoint gives the IDs another one needs, and calling them in that order;  apisend.rs sends
  apiteach.rs     learns what an endpoint needs from its error messages
  apicrawl.rs     follows links and IDs in API answers to new endpoints;  apigrid.rs finds the methods nobody tried on each resource
  paramqueue.rs   hidden parameter discovery over every captured request
  certs.rs, tokenauth.rs  client certificates: files, the Windows store and PKCS#11 tokens; certprompt.rs asks for one
  testcases.rs    test cases: the requests of a feature, the AI's cases and their edits
  proofs.rs       findings page: saved requests as proof, sending them again, report text
  untouched.rs    links, buttons and forms on visited pages that no request in History matches
  cvescan.rs      known vulnerabilities by version: versions.rs reads them, cvedb.rs is the offline CVE list (examples/cvepack.rs builds it)
  captcha.rs      challenge detection and the CAPTCHA pause
  race.rs         group sends: sequence, single connection, single-packet attack
  authz.rs, bypass.rs, ratelimit.rs, soap.rs, vault.rs, params.rs, jsrecon.rs, oob.rs …  the other tools
  jobs.rs         the list of running jobs: progress, pause and stop for every tool
  engine.rs       shared state, history, settings, project switching
  project.rs      MongoDB projects, background batched writer
  trust.rs        CA install into Windows / Linux NSS + system / macOS trust stores
  browser.rs      "Browser" (Chromium family, Firefox ESR fallback)
  commands.rs     Tauri commands for the UI
ui/               HTML, CSS and ES modules, with no build step
installer/        the Windows setup program (Tauri), see scripts/build-installer.ps1
firefox-extension/  the Belchy Proxy add-on (Manifest V2)
```

## Checking it works

```bash
cd src-tauri
cargo test      # unit tests: HTTP parsing, macros, scripts, checks, Nuclei, impersonation, vault and more
```

## Notes and limitations

- Upstream TLS certificates are not verified, which is intended for testing. Servers that only speak TLS 1.0 or 1.1 are not supported (rustls).
- Browser ↔ proxy traffic is HTTP/1.1 (ALPN is pinned); upstream connections and Repeater / Intruder can use HTTP/2.
- Impersonation copies one Chrome version's fingerprint, so it needs updating as Chrome changes. Bot defences also run JavaScript and behaviour checks, so challenges still appear sometimes; that is what the CAPTCHA pause is for.
- Custom actions run in the app window, so a macro with scripts needs Belchy's main window open.
- The installer and the Firefox extension are unsigned unless you sign them.

---

<div align="center">
<sub>Use Belchy only against systems you are authorised to test. Design decisions live in comments beside the code they explain.</sub>
</div>
