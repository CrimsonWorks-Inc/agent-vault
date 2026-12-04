# Changelog

## Unreleased

- **Fixed: a session cookie could reach ioLite Browser as it was.** The
  upstream client joined a response's `Set-Cookie` lines into one with
  `, `, and cookie custody read that line as a single cookie. When the first
  cookie's value was too short to hold (16 characters), the whole line went
  to the browser unchanged, along with the real session cookie in it, where
  anything on the DevTools port could read it. The browser also dropped that
  cookie, so the login didn't stick. Instagram's login answer does exactly
  this (`ds_user_id`, then `sessionid`). Each line now stays its own, as in
  Node. Custody also splits a value a server folded itself, at a comma
  followed by `name=`, so a date's comma never splits it.
- **A 1Password source.** If you keep your keys in 1Password, the daemon
  can read one vault for you, with a read-only service account, and keep
  credentials in step with it. Set it up once with
  `agent-vault source add 1password --vault <name>` or on the new Sources
  page: the service-account token is read from the terminal or the page,
  sealed under the vault key like a credential, never returned, and
  scrubbed from any output. That one step, confirmed with your passphrase
  or fingerprint, is all: it syncs at once and then every 15 minutes while
  the vault is unlocked, adding new items, applying edited keys, and taking
  over credentials already here under the same name and host that already
  hold the item's key (an item never replaces a key you typed in).
  `source list` and the page say what the last sync did and what needs
  you; `source sync` or **Sync now** doesn't wait.
- **Where a key goes comes from 1Password's own fields, and never changes
  on its own.** An item's hostname field, else its website, decides the
  credential's kind and host; its title only names it, and the name is
  fixed once the credential exists. A change of kind, host or scheme, a
  name two items want, or an item that's gone is left for you. New
  credentials still need a session you grant before any agent can use
  them.
- **How it changes a credential.** An edited item rotates its credential
  in place (grants and expiry kept, the old key retired after 24 hours,
  held approvals denied). A credential holding more than one key is never
  touched. Removing the source keeps its credentials, and `panic` removes
  the source (its token, not its credentials) until you add it again.
- **The daemon runs `op` only if it trusts it.** The 1Password CLI must be
  installed for the whole machine, on a local drive. Before every run the
  daemon checks that an administrator (Windows) or root (macOS, Linux) owns
  it and every folder above it, and that nobody else can write them.
  The daemon looks for it only where 1Password's installers put it, never
  on `PATH`; `source add` and the Sources page use the one it finds, or say
  how to install it on this system when there is none. `op` runs with a
  cleared environment, the token only in `OP_SERVICE_ACCOUNT_TOKEN`, a
  30 s timeout and capped output, and never under the vault's lock. A sync
  runs at most once a minute and reads only the item list plus the items
  that are new or edited.

## 0.9.0

- **Windows x64 support.** The release includes the CLI, the daemon as a
  Windows service and the `install.ps1` installer, plus the Windows tray
  companion and ioLite Browser when the release includes the browser.
  `agent-vault companion install` and `agent-vault browser install` install
  the Windows apps. Both also support `upgrade` and `open`.
- **Windows security hardening.** PRs #46–#48 harden the installer and
  upgrade recovery, protect the service directories and control pipe
  with Windows ACLs and explicit ownership, reject remote pipe clients,
  and verify the installed service owner from protected setup state.
  CI exercises the service under a standard user and checks that it
  refuses remote pipe opens.
- **Updated browser and Guardian pins.** The release builds from
  `iolite_browser` at `4e8906269ffd34ff52ca60aae3d6a891617121bd` and
  `iolite_chrome_extension` at `ddf157308a69da64204073a386929944debdd95f`.
  These include the Windows browser build and Guardian's managed-policy fix.
- **Windows release verification.** The unsigned Windows ZIPs are listed
  in `SHA256SUMS` and have GitHub build provenance. SmartScreen may warn.

## 0.8.0

- **ioLite Browser installs from the CLI.** On an Apple Silicon Mac,
  `agent-vault browser install` installs the ioLite Browser of this release
  and opens it. It's checked the way the companion is: the checksum, the
  build provenance (when `gh` is installed), and the app's id, release and
  code signature. macOS opens the checked copy without asking.
  `browser upgrade` replaces it after the CLI is upgraded. Quit the browser
  first: an upgrade never quits it, since it holds your tabs.
  `browser open` opens it.
- **The release builds the browser.** It's built from `iolite_browser` and
  ioLite Guardian at the commits `packaging/browser/sources.json` pins, and
  published as `iolite-browser-<version>.dmg` with the release's other
  files, listed in `SHA256SUMS` and with build provenance. "Run workflow" on
  the browser workflow dry-builds it on any branch.
- **A Homebrew cask for it.** `crimsonworks-inc/tap/iolite-browser`
  installs the same `.dmg`. Homebrew marks its copy as downloaded, so macOS
  won't open it until the browser is notarized; the cask's caveats point at
  `agent-vault browser install`, as the companion's do.
- **One installer for both apps.** The companion and the browser now share
  the same install code. Nothing changes for the companion.

## 0.7.0

- **A browser proxy for ioLite Browser.** The daemon now runs a second
  loopback listener, on `127.0.0.1:7413`, for ioLite Browser, a Chromium
  build that browses only through the vault. A login works the way an API
  key already does: the agent types a placeholder into the password field,
  and the vault puts the real password in on the way to that one site. The
  cookies and login tokens the site sets stay in the vault too. The browser
  holds `avc1.…` stand-ins, which work only through the proxy and only for
  their own host, and which stop working when the session ends or on
  `panic`. The design, and what it does not defend against, is in
  [`docs/iolite-browser.md`](docs/iolite-browser.md).
- **Only sites you hold credentials for are decrypted.** The proxy
  terminates TLS only for hosts a stored credential may reach. Their
  certificates come from a CA the vault makes on first use and keeps, its
  key sealed under the device key. Every other host is tunneled untouched,
  and plain HTTP is refused. While the vault is locked, pages still load,
  and anything carrying a placeholder or a stand-in is refused with
  `AV_LOCKED`.
- **Single-page apps and WebSockets.** A JSON login's `accessToken`,
  `refreshToken` or `idToken` is held like a cookie. On a guarded host, a
  Feathers socket.io call that carries a placeholder is checked as the REST
  call it stands for. A placeholder anywhere else on a socket is refused.
- **The port.** The proxy is on by default. `AV_BROWSER_PORT` in the
  daemon's environment sets another port, and `AV_BROWSER_PORT=off` turns it
  off. If the port is taken, the daemon starts without the proxy.
- **Limits.** The cookie jar lives in the daemon's memory, so a restart
  logs the browser out. Guarded hosts get HTTP/1.1 only.
- **Companion notifications say what happened.** A notification's title
  names the event, and its body gives what the vault recorded about it:
  - for a session request, the keys, methods, paths and how long;
  - for a proposed key, its name and every host it would be sent to;
  - for a held change, what would be sent.

  Several at once get a line each. A notification never shows the agent's
  stated reason. Settings says when macOS blocks the companion's
  notifications or hides what they say, with a line that opens
  Notification settings.

## 0.6.0

- **Agents propose credentials; you bring the key.** A new MCP tool,
  `vault_propose_credential`, lets an agent describe a credential that does
  not exist yet (its name, its kind, and for a generic `http` credential the
  host and where the key goes), never the key itself. It needs no session.
  The proposal waits under Approvals in the CLI, the web UI and the island,
  and is finished in two steps: check the hosts the key could be sent to,
  then type the key and save it, confirmed with Touch ID or your
  passphrase. The agent polls with the id and secret it was given, then
  asks for a session on the new credential as usual.
- **Where the key can go is never widened.** The hosts shown are the
  credential's host ceiling, exactly as the gateway enforces it. A known
  provider's kind (GitHub, Slack, Anthropic, OpenAI, Gemini) takes no other
  host, and a generic credential must name one plain DNS name (no scheme,
  path, IP address or single label). A proposal only ever adds a new name.
- **A key never rides in a proposal.** One that carries a field named like a
  key, or any text shaped like one, is refused before anything is kept.
  When the human saves the key, the approval must carry exactly the hosts
  shown, and a key whose own shape names a provider (an Anthropic, OpenAI,
  GitHub, Slack or Google key) is refused for a host that is not that
  provider's. The key is bound into the presence proof by its digest
  (`cred_proposal.approve`, `value_sha256`).
- **An agent waits for your answer and carries on by itself.** Asking for a
  session, proposing a credential or having a write held used to end with
  "poll later", so the agent stopped and you had to tell it to continue.
  `vault_request_session`, `vault_propose_credential` and
  `vault_approval_status` now take `wait_seconds` (at most 50): the call is
  held open and returns the moment you approve or deny it, wherever you do,
  and an agent still waiting calls again. The MCP instructions and each
  reply tell the agent to wait rather than end its turn. 50 seconds stays
  under Claude Code's 60-second limit on one HTTP request and its move of a
  long call to the background after two minutes. A poll with the wrong
  secret never waits.
- **A key goes in whatever header the service names.** Some APIs read their
  key from their own header (ElevenLabs: `xi-api-key`), and there was no way
  to say so: the `cred add` wizard offered five fixed places, and the flags,
  the web UI and the companion none. `cred add --site header:xi-api-key`
  (or any site), an "Another header" choice in the wizard, a "Where the key
  goes" field in the web UI and a Header field in the island now do. A site
  that could never be used (a header name with a space, an unknown kind) is
  refused when the credential is stored instead of failing when the key is
  first used, and nobody is offered a header that frames the request
  (`host`, `content-length`, `content-type`, `transfer-encoding`,
  `connection`).
- Proposals are kept across a restart, expire after 30 minutes unanswered,
  are denied by `panic`, and are never part of a bulk decision.
  `agent-vault approve cp_…` asks for the host confirmation and the key at a
  terminal; the island finishes one with Touch ID.

## 0.5.3

- **`companion install`, `companion upgrade`, `companion open`.** The CLI
  installs the macOS companion app of its own version: it downloads the
  release's `.dmg`, checks it against `SHA256SUMS` (and its build
  provenance, when `gh` is installed), checks the app's id, version and
  code signature, then puts it in `/Applications` (or `~/Applications`)
  in one rename and opens it. `upgrade` quits a running companion first and
  reopens it, and never installs an older app over a newer one. A copy
  installed this way opens without macOS's "cannot be checked" dialog; a
  copy macOS marked as downloaded (the cask's) is replaced with one that
  does.

## 0.5.2

- **Unlock in the island.** Unlock opens a screen in the island instead of
  the vault page: Touch ID where Touch ID unlock is on, otherwise the
  passphrase typed in the island (sent to the CLI on stdin, never kept).
  After a passphrase unlock, the island offers to turn on Touch ID unlock.
- **Touch ID unlock in the companion.** A new unlock factor: a key-agreement
  key in the Mac's Secure Enclave derives a secret only after Touch ID, and
  the vault keeps a wrap of its key under that secret (class
  `companion-prf`), beside the passphrase's and the browser's. It is turned
  on with a Touch ID-signed request bound to the secret's digest
  (`companion enable-unlock`), needs the passphrase as its recovery, and
  goes with the companion key when that is replaced or removed.
  `unlock --companion` reads the secret from stdin.
- **Schema version 3.** The vault database's wrap table accepts the new
  class. The migration runs on first start and keeps every existing wrap; a
  vault opened by 0.5.2 cannot be opened by an older release.

## 0.5.1

- **Start a session in the island.** Pick keys, 1, 8 or 24 hours, and read
  only or read and write (each write waits for you), then Touch ID. Before,
  the island could start a session only from a saved template and sent
  everything else to the vault page.
- **Touch ID setup from where you are.** Until Touch ID in the island is set
  up, Start a session, Add a key and Replace open a "Set up Touch ID" step,
  not the vault page; buttons that leave the island offer the same. Setting
  it up on a locked vault unlocks it first, in the same Terminal window.

## 0.5.0

- **The companion, native and on the island.** A macOS app in Swift
  (`desktop/`) that lives around the notch: closed, it is the notch with the
  vault's mark and whatever needs you (requests waiting, a lock, a session
  ending, a warning); open, it shows what is waiting, open sessions and keys,
  with a screen for each. On a screen without a notch it is a menu bar icon.
  It replaces the Tauri prototype (0.3), whose rules and tests carried over.
- **Touch ID in the companion.** A new presence factor: a P-256 key in the
  Mac's Secure Enclave that signs only after Touch ID. Enrol it once with
  your passphrase (`av companion enroll`, which the companion runs for you in
  Terminal); then approving and denying requests, starting a session from a
  template, adding a key, replacing a key's value and allowing a stopped key
  again are confirmed in the island with your fingerprint. Each signature
  answers a single-use challenge the daemon mints for that exact request, as
  a WebAuthn assertion does; it never opens a confirmation window, and it is
  not a way to open the vault. `av companion status | remove`. The audit log
  records it as `presence.factor_added`, `presence.verified` and
  `presence.factor_removed` with class `companion-secure-enclave`.
- The CLI's `--companion-challenge` and `--presence-stdin` are how the
  companion drives a widening command: the first prints a challenge for the
  exact request and sends nothing that changes anything; the second sends it
  with the signed proof on stdin's first line (and a key's value on the next).

## 0.4.0

- **Credential folders.** File credentials under nested folders
  (`clients/acme`, up to four levels): `av cred move <slug> <folder|none>`,
  `av cred rename-folder <from> <to>`, `av cred list --folder F`. Folders
  only organize; no grant, session or placeholder reads them. Moves are not
  gated, and each is in the audit log (`cred.folder_set`,
  `cred.folder_renamed`).
- **A better Credentials page.** A folder tree beside the list (a picker on
  small screens), search across name, kind, host and folder, status filters
  (needs attention, expiring, quarantined, never checked), a kind filter,
  sort by name, folder, newest or last checked, and moving one credential or
  a selection at once. The page remembers your folder and filters.
- **Schema 2.** The vault database gains a `folder` column on first start.
  The migration is forward-only: once this version opens a vault, 0.3.x
  refuses to open it.
- **Faster pages on large vaults.** The UI server compiled the pattern that
  withholds tokens once for every string in an answer; it now compiles it
  once. A page of a ten-thousand-session list is about eight times faster.
- **`url` 2.5.9** (RUSTSEC-2026-0592, a stack overflow in `Url::origin()`
  on nested `blob:` URLs). agent-vault never calls `Url::origin()`.

## 0.3.2

- **`agent-vault upgrade` just works.** At a terminal it runs the root-owned
  installer itself, through `sudo -k` (your password or Touch ID every time,
  never a cached sudo session). Without a terminal, as in an agent's shell,
  it still only prints the command, and a too-old installed installer is
  still printed rather than run.
- **Upgrade installs the release you ran.** A Homebrew or downloaded
  `agent-vault` upgrades from its own release even when the shell is inside a
  checkout; a binary built in a checkout still installs that checkout's
  release build.
- The install script runs `upgrade` for an existing install, and links
  `agent-vault` and `av` to the release it unpacked.
- The installed-app test checks the Linux install root, so the Linux CI
  check passes again.

## 0.3.1

- **`--version`** (also `-V` and `version`) prints the version; with
  `--json`, `{ok:true,data:{version}}`. `agent-vault-setup` and
  `agent-vault-daemon` take `--version` too.
- **`-h` drills down.** `-h`, `--help` and `help` work after any command words
  and print just those commands' usage under their section: `av cred -h`,
  `av session create -h`, `av help mcp install`. Unknown words fall back to
  the closest group, then the whole page. `-h` inside `exec`'s command line
  still belongs to the command (`av exec ls -h`). `agent-vault-daemon -h`
  explains that it takes no arguments.
- `cred release` has its own help line.
- The installer's closing check is `ls` of the vault directory (it named
  `vault.json`, which the Rust vault does not have).

## 0.3.0

agent-vault is now Rust, with its vault in SQLite. `av` felt slow; the measured
causes were a JSON vault rewritten and fsynced on every change, sessions and
grants that were never pruned, and audit reads that parsed the whole log. The
port fixes all three and drops the Node runtime.

- **One binary per role.** `agent-vault` (and `av`), `agent-vault-daemon` and
  `agent-vault-setup`, built from `rust/`. The installed service runs a
  root-owned binary with no interpreter you own; the install copies only the
  release binaries from your checkout.
- **SQLite storage.** One transaction per operation, the audit log in an
  insert-only table written in the same transaction, revoked and expired
  history pruned after `retention_days` (default 30, recorded as
  `history.pruned`).
- **The crypto the spec chose.** XChaCha20-Poly1305 and Argon2id; key material
  zeroized, the master key in `mlock`ed memory.
- **`agent-vault migrate`** moves a JavaScript vault into `vault.db`, keeping the
  master key so existing placeholders and session tokens keep working. It
  verifies the old audit chain first and refuses on any break. A Touch ID unlock
  cannot move (it needs the authenticator) and is dropped with the command to
  re-enroll; the passphrase is kept.
- **Same behavior.** The frozen external contract (CLI output and exit codes,
  the control API, MCP, the gateway, error codes) is unchanged except where
  `rust/PLAN.md` says so. 85 black-box conformance tests run against the
  binaries, and all 1,207 daemon tests from the JavaScript suite are ported or
  explicitly classified (`rust/crates/av-daemon/PORTED.md`).
- **Found by porting the tests, fixed before release:** following redirects
  could overspend a session's budget; a malformed last audit record could lock
  the owner out; raw database errors reached `AV_INTERNAL` responses; a panic
  ended the whole daemon (now one request, audited as `daemon.handler_error`);
  migrate told the owner to delete a device key the new vault still needed.
- **Prebuilt releases.** Tagging a version builds macOS (Apple silicon and
  Intel) and Linux (x86_64 and arm64) archives with checksums and GitHub build
  provenance; `install.sh` verifies both before anything runs, and a Homebrew
  formula is generated for the tap. The installer installs from a release
  directory as well as a checkout, and `agent-vault upgrade` from a new
  release prints the root-owned installer with `--from` that release.
- **The JavaScript implementation is frozen in `legacy/js`** as the reference
  the Rust tests compare against. Nothing installs or runs it, and the npm
  package is now private build tooling for the web UI.

## 0.2.0

Three things users asked for, twenty features, and the security work they
needed. As in 0.1.0, the findings come with what was actually wrong. Each one was
reproduced first and has a test that fails without its fix.

### Asked for

- **Auto-approval, documented and safe to use.** `--approval
  each|on-write|first-use|auto` is in `--help`, the README and the UI. An unknown
  mode used to mean `auto`; it is now the strictest. When you approve an agent's
  request you can set the mode yourself (`approve sr_… --approval auto`). An agent
  cannot ask for it. `auto` with write methods needs your passphrase or
  fingerprint every time, and is refused on a vault with no human factor.
- **Env files with several keys under your names.** A session can hold several
  credentials. `agent-vault env --out .env --map GH_TOKEN=gh --map
  OPENAI_API_KEY=openai` writes placeholders and loopback URLs, never a secret or
  the session token. The file is 0600 and is never replaced without `--force`.
  `exec --map` does the same for one command.
- **Sessions that do not expire.** `session create --infinite` has no idle
  expiry. It lasts until revoked, narrowed to a finite lifetime, or ended by
  panic. It needs a fresh passphrase or fingerprint, cannot be remote, and its
  token is refused on every non-loopback listener.

### The web UI, rebuilt

- **A React page in the ioLite Labs look**, light and dark, with a page each for
  Overview, Credentials, Sessions, Approvals, Audit, Templates, Containment,
  Notifications, Settings and Docs. Everything the old page did is still there,
  signed the same way.
- **Every list pages and searches**: credentials, sessions, approvals,
  templates, tripwire rules, the access review, a session's grants, and the
  whole audit log (the daemon now pages it, filtered by kind before the limit).
  `paged=1` opts a UI route into `{items, next_cursor, prev_cursor, total}`;
  without it every route answers as before. Cursors are sealed, and a search
  runs only over what the page is already shown. What reads a whole list (the
  overview's counts, the pickers, the waiting badge) follows every page to the
  end, with no cap, and says so if a list never ends rather than count part of it.
- **A prebuilt bundle, still zero runtime dependencies.** The page is built from
  `web/` into `src/ui/dist` and shipped prebuilt; React, Vite and Tailwind are
  devDependencies. The UI server serves it from memory under a strict policy
  with no inline script or style, and refuses to start without it.
- **Contributors:** `npm ci`, edit `web/`, then `npm run build:ui` and commit
  `src/ui/dist` with the change. `npm test` fails if the two disagree.

### New

- Per-grant rate, concurrency and rolling quotas (`--rate 60/min`,
  `--concurrency`, `--quota 1000/day`).
- Request payload rules for JSON fields, form and query parameters, and GraphQL
  operations (`--payload-file`, `--graphql`).
- Method-bound routes (`--route POST:/repos/*/issues`).
- Extra scrub patterns per credential, in a grammar that cannot backtrack (`cred
  scrub`).
- Token and spend budgets for model providers (`--spend-tokens`,
  `--spend-usd`), metered from usage and dated prices.
- Redirects followed only where the grant allows the hop (`--redirects N`).
- Credential rotation with a cutover window (`cred rotate --retire-hours`).
- Encrypted backup and controlled restore (`backup export|inspect|restore`).
- Audit export and an external head witness (`audit export`, `audit witness`,
  `audit verify --witness`).
- Expiry dates and observed health for credentials (`cred expiry`, `status`).
- SPKI pins for connector hosts (`cred pin`).
- `cred test`, a read-only probe on the profile's fixed path.
- Scrubbed previews of held requests (`approvals --show`).
- `agent-vault watch` and an optional webhook that says something is waiting.
- Live narrowing of an active session (`session narrow`). It can only tighten.
- Panic, credential quarantine and tripwires (`panic`, `cred quarantine`,
  `tripwire`).
- Session templates (`template save|list|show|rm`, `session create
  --template`).
- A grant lifetime shorter than its session (`--grant-ttl MIN`).
- Session activity and an access review (`session show`, `report`).
- Preflight (`agent-vault preflight`, MCP `vault_preflight`) and MCP
  `vault_describe_access`.

### Security fixes

Waves of independent review, each asked for reproductions, found these:

- An SPKI pin on an intermediate certificate was satisfied by a forged leaf plus
  the public intermediate. TLS proves only the leaf's key. An issuer now counts
  only if it actually signed the certificate below it.
- A redirect hop copied the request's headers, so `X-HTTP-Method-Override:
  DELETE` rode a hop that was checked as a GET. Hops now send only an allowlist.
- The policy checks and the request sent upstream each parsed the request their
  own way. Override and separator spellings got past one reader or the other.
  Now one view of the request is checked and sent, and a request its readers
  disagree on is refused as `request_ambiguous`.
- A stored secret placed by an agent in a proposal path, label, reason, glob,
  payload key, method or upstream header reached the audit log and its export.
  Audit rows now hold codes, indexes and scrubbed paths (see below).
- A refused Touch ID confirmation logged the client's own unsigned text.
- `vault_explain_denial` answered for any request id, from any caller. It now
  answers only for the caller's own session.
- An approval narrowing that could not be parsed was dropped, so the agent's
  request was approved as asked. It is now refused everywhere: CLI, page, UI
  server and daemon.
- Bidi controls in agent-written text (U+202A–202E, U+2066–2069) reordered what
  the terminal and the page showed, so `fix`, U+202E, `evil` read as `fixlive`. They are
  stripped, and so are U+2028/2029 in terminal output.

### Changes you will notice

- **Audit rows carry codes, not text.**
  - A denial has `reason_code`, `rule`, the method (or `OTHER`) and the scrubbed
    path, but no `detail` or `hint`.
  - Path and route rules are recorded by index (`path_rule: 0`,
    `deny_paths:1`, `payload:json:1:absent`), never by their pattern text.
  - Session requests record their shape only: fields and counts, not values.
  - `session.created` records `has_label`, not the label.
  - `presence.denied` records a closed code.
  - `response.streamed` records `text/event-stream` and a known encoding.
  - Faults record an error class.
  - `vault_explain_denial` still returns the full sentence for an hour (for the
    last 1000 denials), and the code and rule after that.
  - If you parse the log, read `reason_code` and `rule`.
- **`first-use` with write methods counts as elevated**, like `auto` with
  writes. It needs a fresh passphrase or fingerprint.
- **CLI flags are strict.** An unknown flag, a value given to a boolean flag
  (`--tls=false`, `--infinite=no`), or a limit that does not apply (`session
  narrow --uses`) exits 2 and sends nothing.
- **Unknown override keys are refused.** An approval or narrowing that names a
  field the daemon would not apply is refused, not silently ignored.
- **The CLI's `preflight` assumes the placeholder.** Without one at the
  credential's site, it judges the request as the agent would send it, as
  `vault_preflight` does. A placeholder you do pass is still checked.
- **`tripwire show` always lists the rules in force.** Before any are saved,
  those are the defaults (`rules_saved: false`). `tripwire set` edits them.
- **`cred test --all` skips a kind with no probe** instead of failing.

### Testing

1836 tests (1634 under `node --test`, 202 page tests under vitest).
`npm run test:mutation` now breaks 623 protections in turn and expects the
suite to fail each time. The new end-to-end tests drive the real
CLI, control API, MCP and gateway against a throwaway daemon and a local
upstream.

## 0.1.0 — first release

The M0/M1 core of the v1 build spec: an
agent sends a placeholder, the daemon substitutes the real secret at the one
declared injection site, for a destination the grant allows, while the
placeholder has uses left. The response comes back scrubbed.

What is not built is listed under [Honest limits](README.md#honest-limits) and is
not repeated here. This file records what changed and, for the security work,
what was actually wrong — a first release of a credential proxy is worth more
with its findings attached than with a feature list.

### The mechanism

- Placeholder grammar with a keyed checksum, and a ledger that is the only thing
  authorising an injection. A use is consumed before the first upstream byte, so
  twenty concurrent uses of a one-time placeholder produce exactly one request.
- Location-bound substitution: `header:authorization:Bearer`, `basic:pass`,
  `json:/ptr`, `query:key`, `form:field`, `url:userinfo`. A placeholder anywhere
  else is refused before an upstream socket exists.
- A detector that is a superset of the substituter by construction, across raw,
  percent, double-percent, JSON-unicode, escaped-slash and base64 at three
  alignments in both alphabets — wrapped or not.
- A response scrubber over every injected secret and every other stored
  credential, in every encoding a response is likely to carry one in, including
  across streaming chunk boundaries.
- Policy as profile ∩ workspace ∩ session ∩ grant, with deny lists that survive
  every path spelling, host confinement to the credential's own hosts, budgets,
  and approvals bound to the request.
- A hash-chained audit log with an authenticated head anchor.
- A privileged installer that puts the vault behind its own uid, a web UI whose
  confirmations are WebAuthn assertions the daemon verifies itself, MCP over
  stdio and Streamable HTTP, and a CLI.

### Security findings fixed before release

Four independent adversarial reviews — the crypto and storage layer, the request
pipeline, the control surface and MCP, and the privileged installer — read this
code without being told what had already been fixed, and were asked for
reproductions rather than opinions. Everything below was reproduced first and
carries a test that fails without its fix.

**Critical**

- A gzipped `text/event-stream` response returned before the decompression step,
  so the scrubber searched DEFLATE bytes for a plaintext needle. The agent
  gunzipped the stream and read the credential in full, counted as zero
  redactions and audited as a clean `response.streamed`.
- The installer spawned every privileged helper by bare name while running as
  root, resolving `chown`, `dscl` and `launchctl` through a PATH inherited from
  the user's shell.
- An agent could enrol its own authenticator on a factor-less vault, becoming
  the only party able to satisfy any presence gate — and leaving the owner
  unable to set a passphrase, because setting the first one is itself gated.

**High**

- Truncating the audit log *and* deleting its anchor reported "chain intact",
  repeatably, erasing the previous round's evidence each time.
- `req.listener` was dropped between the server and the pipeline, so the rule
  refusing a bare placeholder on a network listener, a listener's `advertise`
  list, and the peer recorded in the audit log had never once worked.
- A one-time placeholder's automatic successor was issued with the grant's
  entire budget.
- One `POST /mcp` with a body of `null` ended the daemon process.
- `POST /v1/passphrase` verified the current passphrase with scrypt and had no
  throttle: unlimited guessing, and unlimited event-loop stall.
- The signature counter could be walked up in individually-legal steps until the
  owner's real authenticator read as cloned, permanently.
- Approvals were not bound to their headers, so `X-HTTP-Method-Override: DELETE`
  rode along under a human's approval of a `POST`.
- `locate()` never read header names, query keys, form keys, JSON object keys, or
  the first of two duplicate JSON keys.
- The base64 detector missed any wrapped encoding — which is what `base64`, MIME
  and PEM all produce.
- A budget layer naming a unit but no limit made `used >= NaN` false forever, so
  the grant silently stopped being counted.

**Also fixed**

The scrubber left a secret's last three characters when it appeared inside a
base64 blob, and its shape patterns matched mid-word (`disk-usage_by_repository`
came back redacted). `wirePath` percent-encoded characters that are legal in a
path, breaking `…/gemini-pro:generateContent`, scoped npm packages and OData.
`fingerprint8` shared a key with the placeholder checksum, giving a
chosen-message oracle, and the checksum was never verified anywhere. A torn
final line in the audit log — an ordinary crash mid-append — locked every factor
out permanently. The placeholder ledger grew without bound at 13.5 ms a write.
`isLoopbackHost` treated `127.evil.com` as loopback. A tampered port in the CLI
state file could redirect the exported gateway URL to another host. Plus bounds
on everything a caller can grow or make expensive, and a guard so a rejected
promise costs one request rather than the daemon.

### Testing

421 tests on Node 20, 22 and 24. `npm run test:mutation` removes each of
twenty-nine critical protections in turn and asserts the suite notices; it has
twice caught its own anchors drifting after a refactor. `test/security/invariants.test.js`
drives a real daemon and a hostile upstream through 2400 randomized requests
across four seeds, checking the five claims the README makes.
`test/core/package.test.js` packs the real tarball and uses it, because
`npm publish` ships something different from the checkout.
