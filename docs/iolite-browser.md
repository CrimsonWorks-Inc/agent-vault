# ioLite Browser: design note

Status: ships with agent-vault releases that include ioLite Browser.
- **Phase 1, verified against real Chrome and a real site.**
  - Chromium trusts the vault's certificate by key hash in its own profile, and refuses it without.
  - A form login with a placeholder reaches the site with the real password.
  - A session cookie the site sets never reaches the browser; it goes back to the site on the next request.
- **Phase 2, single-page apps: verified against a real Feathers site.** It adds WebSockets, Feathers socket calls checked as the REST calls they stand for, and login tokens in JSON taken into custody.

Where the code lives:
- **This repo:** the vault side: the proxy, custody, and the pipeline's browser mode (`rust/crates/av-daemon/src/browser.rs`, `browser_ws.rs`).
- **The ioLite Browser repo (`iolite/browser`):** the app: the Chromium build, its rebranding, the launcher, and the new tab page.
- **Where they meet:** the proxy's loopback port and `GET /iolite.json` (item 1 below).

## Installing

Run these commands on an Apple Silicon Mac or a Windows x64 PC with agent-vault installed:

```
agent-vault browser install    # this release's browser, checked, then opened
agent-vault browser upgrade    # after upgrading the CLI; quit the browser first
agent-vault browser open
```

- **Where it is built.** The release workflow's `browser` job (`.github/workflows/browser.yml`) builds it from `iolite_browser` and ioLite Guardian at the commits `packaging/browser/sources.json` pins. The release carries `iolite-browser-<version>.dmg` for macOS and `iolite-browser-<version>-windows-x64.zip` for Windows. Both archives are listed in `SHA256SUMS` and have build provenance.
- **How the CLI checks it.** The CLI checks the archive checksum and verifies build provenance when `gh` is installed. On macOS it also checks the app's bundle ID, signature, and `AgentVaultRelease`. On Windows it checks the archive layout and the release recorded in `release.json`. The Windows binaries are unsigned, so SmartScreen may warn.
- **Why it opens without notarization.** curl puts no quarantine mark on what it downloads, so macOS opens the checked copy without asking.
- **The Homebrew cask** (`crimsonworks-inc/tap/iolite-browser`) installs the same `.dmg`. Homebrew marks it as downloaded, so macOS won't open that copy until the browser is notarized. Its caveats point at `agent-vault browser install`.
- **Upgrades never quit the browser.** It holds your tabs, so an upgrade asks you to quit it first.

## Why

An agent that drives a browser can read everything the browser holds. Over the DevTools protocol it reads the DOM, every form field, local storage and every cookie, HttpOnly ones included (`Network.getAllCookies`). So a password it types is a password it has. The session cookie a site sets after login is worth even more than the password: it skips MFA, and it keeps working after the password changes.

agent-vault already keeps API keys out of an agent's hands. The agent sends a placeholder, and the vault swaps in the real key on the way out, only at the place that key belongs and only for hosts the grant allows. ioLite Browser does the same for a web browser.

## The rule that shapes the design

**The browser never holds a credential.** Not the password it fills in, and not the cookies the site sets afterwards. Both stay in the vault. The browser holds placeholders, and the vault swaps them for the real values on the way to the site they belong to.

Everything else follows from this:
- If an agent reads the browser's memory, it finds placeholders.
- If it opens another browser, or a new context without the proxy, there are no credentials there at all.
- If a prompt injection gets it to post the "token" somewhere, it posts a placeholder that works only through the vault, only for its own host.

## How it works

```
agent ──CDP──▶ ioLite Browser ──CONNECT──▶ agent-vault :7413 ──TLS──▶ github.com
               password field: av1.…         form:password → the real password
               cookie: avc1.…                Set-Cookie: the real value stays in the vault
```

1. **A browser of its own.** ioLite Browser is an app, opened like any browser. On launch it asks the vault's proxy (`GET http://127.0.0.1:7413/iolite.json`) for the key hash of the vault's browser certificate authority. It then starts the engine with its own profile, the vault as its proxy, and that CA trusted for this profile only (`--ignore-certificate-errors-spki-list`). Nothing changes system-wide, and the profile holds none of the user's existing cookies. If the vault is not running, the browser does not start. An agent drives it over the DevTools protocol, as it would any Chromium, when it is opened with agent control (item 6).
2. **No browser session to open.** The daemon runs one proxy on a fixed loopback port (7413; `AV_BROWSER_PORT` sets another, `off` turns it off). Each request names its own session, the way a placeholder does on any local listener:
   - **A placeholder names the session it was issued to.** It must carry this vault's checksum, and placeholders of two sessions in one request are refused.
   - **Otherwise, a custody token names the session holding it.**
   - **A request that names no session goes to the site as it is**, such as the login page before anyone logs in.

   So the agent gets a session the usual way (`vault_request_session`, approved by a human), types the placeholder into the password field, and the browser does the rest.
3. **The proxy.** It decrypts traffic to every host a stored credential may reach. For such a host, the vault terminates TLS with a certificate it mints for that host from its browser CA. A request that names a session runs through the same pipeline as every gateway request, as `/t/https/<host>/<path>`. Every other host is tunneled untouched: the vault never decrypts traffic it has no business with. A tunnel already open to a host that gains a credential is closed, so the browser reconnects through the vault. Plain HTTP is refused.
4. **The CA.** It is made the first time it is needed and kept in the vault; its key hash therefore survives daemon restarts. The certificate is stored in the clear, since it is public. Its private key is sealed under a key derived from the device key, not the vault key, so it opens while the vault is locked. It is not a credential to any site, and whoever can read the device key can already reach the browser on this machine.
5. **A locked vault.** Pages still load: a request that carries nothing of the vault's goes to the site as it is. A request that carries a placeholder or a custody token is refused with `AV_LOCKED`. The jar is kept, so unlocking signs the browser back in.
6. **Agent control is opt-in.** Chromium's `--remote-debugging-port` makes every page report `navigator.webdriver = true`, which sites read as a bot (Google answers with "I'm not a robot"). So the app opens without a DevTools port. An agent gets one when the app is opened with `--agent-control` (or `IOLITE_AGENT_CONTROL=1`), and sites then see, correctly, a browser under automation.
7. **Passwords.** A login password is stored like any credential, with the site where it belongs: `form:password` for a form login, `json:/password` for a JSON one. The agent types the placeholder into the password field. The vault substitutes it in the body, only for that credential's host.
8. **Cookie custody.** When a site sets a cookie in answer to a request that named a session, the vault keeps the real value and gives the browser a custody token (`avc1.…`) in its place. On each request to a host the cookie belongs to, the vault puts the real value back in the `Cookie` header. The real values are added to the scrubber, so a page that echoes one back shows the token instead. When the session ends, its jar goes with it, and the browser is logged out.
   - **What is not held:** a value under 16 characters, and a cookie whose name says it carries a CSRF token (`csrf` or `xsrf` anywhere in it: `csrftoken`, `XSRF-TOKEN`, `_csrf`). A CSRF token is worthless without the session cookie, and pages read it, from the cookie or from their own HTML, to send it back. Held, the page would see a custody token where its token should be; Instagram's app stalls on its splash screen.
9. **Token custody.** A single-page app keeps its login in JavaScript, not in a cookie: the API answers a login with `{"accessToken": "…"}` and the app stores it in local storage.
   - **Which values are held:** `accessToken`, `access_token`, `refreshToken`, `refresh_token`, `idToken` or `id_token` at the top level of a JSON reply. The vault keeps the value, and the app gets a custody token.
   - **On the way back:** the app sends the token as `Authorization: Bearer avc1.…` or inside a message, and the vault puts the real value back, only for that host.
   - **On renewal:** a renewed token keeps the same custody token.
10. **WebSockets.**
   - **Opening.** An upgrade that names a session is checked by the pipeline like any request. A single-page app usually opens its socket before anyone logs in, so the upgrade names none and the socket opens as it is.
   - **Compression.** The vault opens the site's socket itself, with compression taken out of the handshake so it can read every message.
   - **Browser to site.** A message names its own session the same way a request does, and the socket remembers the last one named. Custody tokens are put back. A message carrying a placeholder must be a socket.io event in the shape a Feathers client sends (`["create", "authentication", {…}]`). The vault checks it as the REST call it stands for (`POST /authentication` with that body) and substitutes the placeholder only where the credential's site allows. A placeholder anywhere else is refused: the app gets a `Forbidden` error for that call, and nothing reaches the site.
   - **Site to browser.** Once the socket has named a session, tokens in a reply are taken into custody and known values are scrubbed, as for an HTTP response. Before that, nothing of the vault's has gone over the socket, and replies pass as they are.

## What changes in the gateway

The gateway was built for API calls, and several of its rules would break a browser. These changes apply only to requests that come in through the browser proxy:

| Rule | API gateway | Browser mode |
|---|---|---|
| `Origin` and `Sec-Fetch-*` | Refused: they mean a web page is calling the gateway | Expected: they are the real site's, and sites check them |
| A placeholder on every request | Required | Not required: a custody token names the session for later page loads; nothing is injected into them |
| Where a placeholder names its session | A header | Anywhere in the request (a form field, a JSON body); it is still substituted only at its declared site |
| `Set-Cookie` | Dropped | Held in custody |
| Redirects | Followed by policy | Returned to the browser, which follows them itself |
| A trailing slash | Normalized away | Kept (`/socket.io/`, `/wp-admin/`); the path rules see the normalized path |

## Policy

A browser sends dozens of requests per click, so asking before each write does not work. The session the agent types placeholders from is approved once, for hosts, paths and a time window. Pages it loads afterwards carry its custody tokens and run under its rules. For browsing, an agent asks for `GET` and `POST` on `/**`, with writes approved up front. What bounds it:

- **Hosts.** Only hosts a credential may reach are decrypted, and a credential still goes only to its own host.
- **Deny paths** for the pages that mint or reveal credentials: personal access tokens, password changes, 2FA settings.
- **Time.** The session ends, and its cookie jar is dropped with it.
- **Panic** drops every jar along with every session.

## What it does not defend against

- **The agent using the session while it is open.** It can do on the site whatever the logged-in user can, through the vault. That is the same limit as any grant, bounded by hosts, paths and time.
- **Secrets the site shows on a page**, such as a reveal-your-API-key page. The scrubber catches known key shapes; the deny paths keep the agent off those pages.
- **Anything on this machine that reaches the proxy port** and holds a placeholder or a custody token browses as that session. This is the same rule as the gateway, where a placeholder alone authorizes on loopback. The DevTools port is open the same way, which is the point: the browser behind it holds nothing worth taking.
- **A login the vault did not provide.** A site that logs the browser in without a vault credential (an OAuth callback, a magic link) sets its cookie on a request that named no session, and the browser holds it.
- **MFA and passkeys** stay with the human. That is where they belong.
- **A browser the user drives as well.** The profile is the agent's. A person who logs in there by typing a real password has put that password where the agent can read it.

## Phases

1. **The mechanism (built).** Browser CA and per-host certificates; the proxy (CONNECT, interception for guarded hosts, tunnels for the rest); browser mode in the pipeline; cookie custody held in memory. Tests against a local TLS site.
2. **Single-page apps (built).** Token custody for JSON logins; WebSockets on guarded hosts, with Feathers socket calls that carry a placeholder checked as REST calls. Tests against a local Feathers-style socket.io site.
3. **The app (built).** One proxy in the daemon at a fixed port. Each request names its session. The CA is kept in the vault. ioLite Browser.app launches through the proxy or not at all.
4. **Hardening.**
   - The jar sealed in the vault and audited.
   - Custody tokens a page echoes in a form or JSON body. A token echoed in a header, the usual CSRF double-submit, is already put back.
   - Every socket call checked against path rules, not only those carrying a placeholder.
   - Deny-path presets for common sites.
5. **Everyday Chrome.** An extension that points guarded hosts at the vault and fills placeholders into password fields. It is a convenience, not a boundary: Manifest V3 extensions cannot rewrite request bodies, so the vault proxy stays the place where the swap happens.

## Known gaps

- The jar lives in the daemon's memory: a restart logs the browser out.
- HTTP/1.1 only on guarded hosts (the vault offers no HTTP/2 there; Chromium falls back).
- Request bodies over 16 MiB to a guarded host are refused, as for any gateway request; so are WebSocket messages over 16 MiB.
- Cookies are matched by host and `Domain` attribute; `Path` is honoured on the way back, `SameSite` is left to the browser.
- A socket message with no placeholder in it is relayed without a path check. A deny path does not yet stop a call made over an open socket.
- A placeholder is accepted over a socket only in a Feathers-shaped socket.io event. Other socket protocols carrying one are refused, never passed through. Binary messages pass unchanged unless they carry a placeholder.
- Only top-level token fields are taken into custody (`{"accessToken": …}`, or each object of a top-level array). A token nested deeper reaches the browser as is.
- A session whose writes wait for approval holds the browser's login request until the human answers; a page may time out first. Browsing wants writes approved up front.
