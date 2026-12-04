<p align="center">
  <img src="docs/logo.svg" width="96" height="96" alt="agent-vault">
</p>

<h1 align="center">agent-vault</h1>

<p align="center"><strong>Your coding agent never holds a credential.</strong></p>

<p align="center">
  <a href="https://github.com/CrimsonWorks-Inc/agent-vault/actions/workflows/rust.yml"><img src="https://github.com/CrimsonWorks-Inc/agent-vault/actions/workflows/rust.yml/badge.svg" alt="tests"></a>
  <img src="https://img.shields.io/badge/license-Apache%202.0-5468FF" alt="Apache 2.0">
  <img src="https://img.shields.io/badge/rust-native-5468FF" alt="Rust">
  <img src="https://img.shields.io/badge/storage-SQLite-5468FF" alt="SQLite">
</p>

<p align="center">Free and open source: a gift to the community from <a href="https://iolitelabs.com/agent-vault">ioLite Labs</a>.</p>

A local credential proxy for coding agents. The agent sends a **placeholder**; the daemon replaces it with the real secret, but only at the exact place that credential is ever injected, only for a destination the grant allows, and only while the placeholder has uses left. The response comes back scrubbed. The agent never holds a credential.

```
agent                          agent-vault daemon                    upstream
  │  Authorization: Bearer av1.7f2x…c4d9tz                                │
  ├──────────────────────────────▶  check session, grant, site, budget    │
  │                                 consume one use                       │
  │                                 substitute at the declared site  ─────▶ Authorization: Bearer ghp_real…
  │                                                                       │
  │  {"login":"frozencrow", "token_used":"av1.7f2x…"}  ◀── scrub ─────────┤ {"token_used":"ghp_real…"}
  ◀──────────────────────────────┤                                        │
```

agent-vault is written in Rust and keeps its vault in SQLite. The mechanism works end to end on Linux and macOS, and everything the independent adversarial reviews found has been fixed with a test behind it — see the [changelog](CHANGELOG.md). What is *not* built is listed under [Honest limits](#honest-limits). Read that section before you point it at a credential that matters.

It was first written in JavaScript; that implementation is frozen in [`legacy/js`](legacy/js) as the reference the Rust tests compare against, and nothing installs or runs it. Coming from the JavaScript version? [`agent-vault migrate`](rust/README.md#moving-an-existing-vault) moves your vault across with every credential, session and placeholder intact.

## Install

On macOS or Linux:

```bash
curl -fsSL https://github.com/CrimsonWorks-Inc/agent-vault/releases/latest/download/install.sh | sh
```

or with Homebrew:

```bash
brew install crimsonworks-inc/tap/agent-vault
agent-vault setup
```

The script checks the archive against the release's `SHA256SUMS` and, when the GitHub CLI is installed, against the build provenance GitHub recorded for it, then runs `agent-vault setup`. Setup shows exactly what its one privileged step will do and asks before it runs `sudo`. To verify by hand first:

```bash
gh attestation verify agent-vault-<version>-<target>.tar.gz --repo CrimsonWorks-Inc/agent-vault
```

On a Mac, the companion app (it lives in the notch, or the menu bar) installs from the CLI:

```bash
agent-vault companion install    # this version's app, checked, then opened
agent-vault companion open       # open it again later
```

On a Mac with Apple Silicon, ioLite Browser (see [ioLite Browser](#iolite-browser)) installs the same way:

```bash
agent-vault browser install      # this version's browser, checked, then opened
agent-vault browser open         # open it again later
```

Upgrading: run the install command again, or `brew upgrade agent-vault && agent-vault upgrade`, then `agent-vault companion upgrade` and `agent-vault browser upgrade` for the apps (quit the browser first: an upgrade never quits it). `upgrade` hands the release it belongs to (or your checkout's build, if you run it from one) to the root-owned installer from your existing install, which an agent cannot edit. At a terminal it runs that through `sudo -k`, so it asks for your password or Touch ID every time; without a terminal (an agent's shell) it only prints the command.

### Windows x64

Download `install.ps1` from the [latest release](https://github.com/CrimsonWorks-Inc/agent-vault/releases/latest). In PowerShell, run the downloaded script and accept the Windows prompt to install the daemon as a service.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1
& "$env:ProgramFiles\agent-vault\bin\agent-vault.exe" passphrase set
```

Open a new PowerShell for the app installs. ioLite Browser is available when the release includes it.

```powershell
agent-vault companion install
agent-vault browser install
```

After upgrading the CLI, use `agent-vault companion upgrade` and `agent-vault browser upgrade`. Quit the browser before upgrading it. Use `agent-vault companion open` or `agent-vault browser open` to launch either app again.

The Windows binaries are unsigned, so SmartScreen may warn. Download `SHA256SUMS` from the same release and compare the hash it lists for each ZIP with `Get-FileHash -Algorithm SHA256 $archive`, where `$archive` is the path to the downloaded ZIP. With the GitHub CLI, verify its build provenance with `gh attestation verify $archive --repo CrimsonWorks-Inc/agent-vault`.

See the [Windows walkthrough](docs/windows.md) for service setup and troubleshooting.

## Build from source

With the toolchain pinned in `rust/rust-toolchain.toml` (rustup installs it on first use):

```bash
cd rust
cargo build --release      # target/release/agent-vault, agent-vault-daemon, agent-vault-setup
cargo test --workspace     # unit, security, ported and property tests
```

```bash
AV_IMPL=rust AV_REQUIRE_IMPL=1 npm run conformance   # 85 black-box tests against the built binaries
```

```bash
cd rust && cargo xtask mutation
```

The mutation check tests the tests: it disables each critical protection in turn
and requires a test to notice. It also fails when a mutation anchor drifts after a
refactor, so a moved check cannot quietly escape coverage. [`rust/README.md`](rust/README.md)
covers the crates, the database and the port's own limits.

## Windows

The Windows x64 archive includes the CLI and daemon. The system install
uses a dedicated Windows service and a local named pipe for control.
Follow the [Windows install and test guide](docs/windows.md).

## Use it

```bash
agent-vault setup                      # shows the plan, then runs the installer for you
agent-vault daemon                     # only needed in --dev mode; otherwise it is a service

# store a credential; the value is read from the terminal, never from argv
agent-vault cred add gh --kind github
agent-vault session create --cred gh --paths "/repos/frozencrow/**"
```

Run either of those without arguments and you get a wizard instead of a flag list.

Any other API takes `--host`, and its key goes in `Authorization: Bearer` unless you say where it goes instead. Use the header the service's docs name; the wizard, the web UI and the companion ask the same thing:

```bash
agent-vault cred add eleven --host api.elevenlabs.io --site header:xi-api-key
agent-vault cred add maps --host maps.example.com --site query:api_key
```

**Or let your agent set it up, without ever seeing the key.** Ask it to add the credential. Over MCP it calls `vault_propose_credential` with everything but the key: the name, the kind, and for any other API the host and where the key goes. The proposal waits under Approvals: in the CLI (`agent-vault approve cp_…`), the web UI, or the companion. Finishing it takes two steps:

1. Check the host. The proposal shows every host the key could ever be sent to, exactly as the gateway will enforce it. A known provider's kind (GitHub, Slack, Anthropic, OpenAI, Gemini) cannot name another host.
2. Type the key, and save. It goes straight to the vault, bound into your Touch ID or passphrase confirmation by its digest, and never passes through the agent or MCP.

A proposal that carries anything shaped like a key is refused, so a key pasted into the chat never lands in the vault's records. A key whose own shape names a provider, such as `sk-ant-…`, is refused for a host that is not that provider's. Once it is saved, the agent asks for a session on it as usual.

A session asks you before every write by default (`--approval on-write`). To let an agent write without asking, say so, and prove it is you:

```bash
agent-vault session create --cred gh --methods GET,POST --approval auto   # asks for your passphrase, every time
agent-vault session create --cred gh --approval auto                      # read-only: asks for nothing extra
agent-vault session create --cred gh --infinite                           # no expiry; asks for your passphrase
agent-vault session create --cred gh,openai-key                           # one session, two credentials
```

`auto` with a write method, and `--infinite`, each take you out of the loop for as long as the session lives, so creating one needs your passphrase (or fingerprint, in the UI) for that one operation — the five-minute confirmation window does not count — and is refused on a vault with no human factor enrolled. An agent cannot ask for either one; you can add them when approving its request: `agent-vault approve sr_… --approval auto`. A read-only `auto` session is unaffected, because `on-write` would never ask for GET, HEAD or OPTIONS either. An infinite session has no idle expiry; it lasts until revoked, shortened to a finite lifetime, or ended by panic. It cannot be created as remote, and its token and placeholders are refused on every non-loopback listener, including MCP and preflight.

After installing, confirm the boundary is real. This should be refused:

```bash
cat /var/db/agent-vault/vault/vault.db
```

### Connect an agent

Three ways in, in the order to try them.

**MCP over stdio.** The vault writes itself into the agent's own config file. It merges rather than overwrites, keeps a backup, and running it twice changes nothing.

```bash
agent-vault mcp install --agent claude-code
```

`--agent` takes `claude-code`, `cursor`, `gemini` or `codex`; `--scope project|user` picks which config file; `--print` shows the block without writing it. The agent gains ten tools — `vault_status`, `vault_list_creds`, `vault_get_placeholder`, `vault_http`, `vault_explain_denial`, `vault_request_session`, `vault_propose_credential`, `vault_approval_status`, `vault_describe_access` and `vault_preflight` — and no token is written to the config, because the bridge finds the session from the state file, which the CLI and the web UI both write.

**MCP over HTTP**, for an agent somewhere else:

```bash
agent-vault mcp url                                 # endpoint and header
agent-vault mcp install --agent cursor --transport http
```

**As a custom connector.** Claude Desktop and Claude Code refuse a connector URL that is not `https`, with no exemption for loopback — so even an endpoint that never leaves this machine needs a certificate. The daemon generates one and keeps the private key behind its own uid; what crosses the socket is the public certificate, which is also its own CA:

```bash
agent-vault tls setup
agent-vault listen add mcp-tls --address 127.0.0.1:7443 --surfaces mcp --tls managed
agent-vault mcp install --agent claude-code --transport http --tls
```

A self-signed certificate is refused until the client is told to trust it, and Node does not read the macOS keychain by default, so set this in the environment the client launches with:

```bash
export NODE_EXTRA_CA_CERTS="$HOME/.agent-vault/agent-vault-ca.pem"
```

That listener serves only the `mcp` surface, so a connector cannot reach the credential proxy through it. A listener on a network address must carry TLS — plaintext there would put session tokens and substituted credentials on the wire, and is refused rather than warned about.

**Environment variables**, for anything that can make an HTTP request:

```bash
eval "$(agent-vault env)"
curl "$AGENT_VAULT_URL/p/gh/user" -H "Authorization: Bearer $AGENT_VAULT_PLACEHOLDER"
```

**An env file**, for tools that read their own variable names:

```bash
agent-vault env --out .env --map GH_TOKEN=gh --profile-vars
agent-vault exec --map GH_TOKEN=gh -- gh pr list      # the same, for one process, no file
```

The file holds placeholders and loopback gateway URLs — never a credential and never the session token, which is checked again just before the file is opened. It is written 0600, is never overwritten without `--force` (or a yes at the prompt), and a symlink at that path is refused rather than followed. `--profile-vars` adds `OPENAI_API_KEY` / `OPENAI_BASE_URL` and the like for every credential in the session whose SDK reads them; `--map-file F` takes one `NAME=SPEC` per line. When a session holds two credentials for the same host, use `/p/<credential>/`: `/t/` picks the first grant for the host.

### Route the model key too

The API key the agent itself runs on is usually the most valuable secret on the machine, and every major SDK reads its base URL from the environment, so no code changes:

```bash
agent-vault cred add anthropic-key --kind anthropic
eval "$(agent-vault env)"
export ANTHROPIC_BASE_URL="$AGENT_VAULT_URL/p/anthropic-key"
export ANTHROPIC_API_KEY="$AGENT_VAULT_PLACEHOLDER"
```

`OPENAI_BASE_URL` / `OPENAI_API_KEY` and `GOOGLE_GEMINI_BASE_URL` / `GEMINI_API_KEY` work the same way. Those profiles already refuse the admin and organization paths that would let a key mint more keys, even under a grant of `/**`.

### Docs

```bash
agent-vault docs            # or: docs how | start | connect | models | locking | safety | refused | commands
```

That opens the docs inside the web UI, where they are written against your actual install — your port, your credential names — so the commands are yours to paste. The command workflows below cover policy, daily operation and recovery.


### Set limits, inspect access, and reuse policies

Start with a short session and only the methods and paths the task needs:

```bash
agent-vault session create --cred gh --methods GET,POST --paths '/repos/my-org/**' \
  --approval on-write --ttl 2 --budget 100 --uses 4 \
  --rate 60/min --concurrency 2 --quota 1000/day --grant-ttl 30
agent-vault session list
agent-vault session show                         # current session; or give a session id
agent-vault session show <sid> --markdown
agent-vault report --since 7d --markdown
agent-vault session revoke <sid>
```

`--ttl` on **create** is hours; `--grant-ttl` is minutes and expires each grant
independently (`AV_GRANT_EXPIRED`), without ending other grants. `--uses` sets
placeholder uses, while `--budget` limits requests. `ph next <cred> [--uses N]`
issues a successor placeholder. `session show` describes effective access,
remaining budgets, limits, spend, expiry and activity; `report` reviews access
across sessions and credentials. Activity comes from the available audit log:
read any incomplete-history note before treating it as a full review.

These policy flags also work on templates and human session-request approval:

| Flag | Meaning |
|---|---|
| `--methods GET,POST`, `--paths '/repos/**'`, `--deny-paths '/admin/**'` | Allowed methods and paths, with explicit denials. |
| `--approval each\|on-write\|first-use\|auto` | Human approval for every call, writes, first use, or none. Default: `on-write`. |
| `--budget N`, `--rate 60/min`, `--concurrency N`, `--quota 1000/day` | Request budget, request rate, simultaneous requests and rolling quota. Rate units: second/minute/hour; quota windows: hour/day. |
| `--route 'GET:/repos/**'` (repeatable) | Bind a method to a path; separate routes are alternatives within a layer. |
| `--payload-file F`, `--graphql query` | JSON payload rules and permitted GraphQL operation types. |
| `--redirects N` | Follow at most 0–5 hops; default 0. Every hop is checked again. |
| `--spend-tokens N`, `--spend-usd X` | Model token or dollar spend ceiling. Unknown models under a dollar ceiling are refused (`spend_unpriced`); token ceilings need no price table. |
| `--grant-ttl MIN` | Grant lifetime in minutes, capped by the session lifetime. |
| `--label TEXT`, `--grants-file F` | Session label, or a JSON multi-grant specification. |

Payload files contain a JSON rule set, for example:

```json
{"json":{"/channel":{"required":true,"one_of":["reviews"]}},"query_strict":true,"query":{},"max_body_bytes":65536}
```

Available rule groups are `json` (JSON pointers), `form`, `query`, and `graphql`;
constraints include `required`, `absent`, `one_of`, numeric `min`/`max`, and
`max_length`. `--graphql query,mutation` sets the allowed operation types and
checks the whole document, including fragments and batches; persisted queries
without a document are refused. Checks see placeholders before substitution, so
do not constrain credential injection sites. `--grants-file` instead takes a
JSON array of per-credential grant specs and cannot be combined with `--cred`;
put each grant's limits in that file.
Policies intersect with profile ceilings and every enclosing layer: a new flag
cannot grant access a profile forbids. Invalid policy fails closed; budgets are
non-negative integers (canonical decimal integer strings are also accepted),
and a zero budget cannot create a usable session. Routes and payload rules from
different layers must all pass. Spend ceilings reserve before forwarding and
reconcile with reported usage; they are vault limits, not a provider billing ledger.

```bash
agent-vault template save repo-review --cred gh --methods GET --paths '/repos/my-org/**'
agent-vault template save custom --from-file session-spec.json
agent-vault template list
agent-vault template show repo-review
agent-vault session create --template repo-review --budget 20
agent-vault template rm repo-review
agent-vault approve sr_… --methods GET --paths '/user' --grant-ttl 10
```

A narrowing the CLI cannot read — an unknown or misspelled flag, a flag with no
value, a number that is not one, `--routes` or `--payload` that is not JSON —
exits 2 and sends nothing. It is never approved as the agent asked. The same
holds for `session create`, `session narrow` and `template save`: a flag they
do not know is refused rather than ignored. There is no `--remote` flag: the
CLI creates sessions over the local socket, so `session create --remote` is an
unknown flag and exits 2.

Template overrides only narrow. An agent can propose a template with
`vault_request_session`; approval uses the saved snapshot rather than silently
substituting a later edit. Templates create no session by themselves. Agents cannot add approval or infinite-lifetime overrides to a proposal. A saved
template may contain those owner-selected settings; approving an elevated template
request still requires a fresh human proof.

```bash
agent-vault session narrow <sid> --cred gh --methods GET --budget 10 --ttl 15
agent-vault session narrow --approval each --redirects 0 --grant-ttl 5
```

Narrowing works immediately, needs no daemon presence proof, and cannot widen
access. Omit the id to use the current session and `--cred` to narrow all its
grants. It accepts the policy limits above; here **`--ttl` is minutes** and only
shortens the session (including making an infinite one finite). Redirects can
only be narrowed to 0. `--uses` is not a narrowable limit, so `session narrow
--uses` exits 2 and sends nothing. A narrow must specify a change.

### Check before sending

```bash
agent-vault preflight --cred gh --method POST --path /repos/my-org/project/issues \
  --query 'state=open' --header 'Content-Type: application/json' --body-file issue.json
```

Preflight reports `allow`, `hold` or `deny` and the checks behind that prediction.
You do not pass the placeholder: the request is judged as the agent would send
it, with one at the credential's site, as `vault_preflight` does. A placeholder
you do pass is checked where you put it. (Called directly, `POST /v1/preflight`
assumes one only when the body says `"assume_placeholder": true`.)
It sends nothing upstream, mints no placeholder, creates no approval, spends no
budget or rate capacity, and does not extend the session or trigger tripwires.
It records a preflight audit event and is limited to 10 calls/second/session and
1 MiB bodies. It is advisory: a real request checks everything again. Exit codes
are 0 for allow, 10 for hold, 6 for deny and 9 without a session.
`vault_preflight` provides the same prediction to MCP agents;
`vault_describe_access` shows their current effective access without returning
secrets, tokens or placeholders, consuming capacity, or writing an audit record.

Requests with ambiguous interpretations are refused as `request_ambiguous`.
Query parameters split on both `&` and `;`; names are decoded once. Query, form,
multipart and top-level JSON names cannot be empty, contain controls or non-ASCII,
or have leading/trailing whitespace. Parameter names must start with an ASCII
letter, digit, `_`, `-`, `.` or `$`; JSON keys are exempt from that first-character
rule. Matching also accounts for PHP-style space/dot folding and bracket bases.
Array parameters are lists, and every element must satisfy any single-value rule
on their base name. Method overrides, duplicate headers and unrepresentable
queries are also checked; redirects receive the same checks. A caller-supplied
`Host` that disagrees with the URL is refused (`host_mismatch`).

### Maintain credentials

```bash
agent-vault cred list
agent-vault cred add gh --kind github --expires 2027-01-31
agent-vault cred expiry gh 2027-02-28              # or: none
agent-vault cred test gh                          # or: cred test --all
agent-vault cred rotate gh --retire-hours 24      # hidden terminal prompt for new value
agent-vault cred rotate gh --field token --revoke --expires 2027-02-28
agent-vault cred move gh clients/acme             # or: none
agent-vault cred rename-folder clients customers  # moves everything beneath it
agent-vault cred list --folder customers
```

Folders organize the list, in the CLI and on the UI's Credentials page, up to
four levels deep (`a/b/c/d`; letters, digits, spaces and `- _ .`). They change
nothing an agent can reach: no grant, session or placeholder reads a folder,
so moving a credential is not gated by presence. Every move is in the audit log
(`cred.folder_set`, `cred.folder_renamed`).

Rotation substitutes the new value immediately. By default existing grants keep
working; `--revoke` revokes them. Both modes deny pending and granted-but-unspent
approvals for that credential. The old value remains scrubbed for the retirement
window (default 24 hours, 0–168 allowed) and is never injected again. Rotation
clears the old expiry unless `--expires YYYY-MM-DD|none` sets it explicitly.
Expiry and observed health are warnings, not a local expiry enforcement rule;
`status` and `doctor` surface them. `cred test [<slug>|--all]` uses the connector's
read-only probe, can contact the provider, and is throttled; a failing probe exits
12, while throttled or quarantined probes exit 6. A kind with no probe (such as
`http`) exits 7 when named, and `--all` lists it as `skip` without failing.

```bash
agent-vault cred scrub gh
agent-vault cred scrub gh --add 'acme_[A-Za-z0-9]{20,40}' --sample 'acme_01234567890123456789'
agent-vault cred scrub gh --rm sp_…
agent-vault cred pin gh --host api.github.com --live
agent-vault cred pin gh --host api.github.com --add 'sha256/…'  # repeat --add for overlap
agent-vault cred pin gh --host api.github.com --rm 'sha256/…'  # or: --clear
```

Scrub patterns add response redaction across the vault, including streams and
error details; they never weaken built-in scrubbing. Samples use your supplied
text, never a stored secret. The grammar is deliberately bounded: 3–256 source
characters, at most 16 alternation branches, each starting with three literal
characters. Atoms may be literals, escaped characters, character classes or
`\d \w \s \D \W \S`. Each branch permits at most one variable quantifier
(`?` or `{n,m}` with `n < m`), followed only by literal characters. Before it,
plain atoms and exact `{n}` repeats are allowed. There are no unbounded
quantifiers (`*`, `+`, `{n,}`), groups, backreferences, lookarounds or anchors;
repeat bounds are at most 256 and maximum match length is 512. Patterns matching
empty or ordinary corpus text, placeholders or stored secrets are refused.
Limits are 16 patterns per credential and 64 per vault; an invalid stored pattern
withholds responses rather than bypassing scrubbing.

Pins are human-managed SPKI SHA-256 values; none ship for providers. `--live`
fetches the certificate chain in the CLI without a credential: verify its pins
out of band before adding them. With no mutation flag, `cred pin` shows pin
status. Pinning normally adds to CA and URL-hostname checks. An exact **leaf** pin
can replace CA trust for a self-signed upstream, but hostname and certificate
validity still apply; a non-leaf pin never replaces CA verification. Malformed
pins or a mismatch fail closed before sending the credential (`AV_PIN_MISMATCH`).

### Keep credentials in step with 1Password

```bash
agent-vault source add 1password --vault agent-vault   # token read from the terminal; then it syncs
agent-vault source list                                # the last sync, and what needs you
agent-vault source sync                                # sync now instead of at the next check
agent-vault source rm                                  # forget the source; its credentials stay
```

The daemon can read one 1Password vault and keep credentials in step with it.
In 1Password, make a vault just for agent-vault and a service account with
read-only access to that vault alone; 1Password won't give a service account
your personal vault, so the scope is enforced there. The service-account token
is read from the terminal or the web UI's Sources page, never argv; it's sealed
under the vault key like a credential, never returned by any route, left out
of backups, and added to the scrubber's set.

**Sync.** Adding the source, which needs your passphrase or fingerprint every
time, is the only step. It syncs at once, then every 15 minutes while the
vault is unlocked:
- new items become credentials;
- an edited key rotates its credential in place, keeping its grants and
  expiry, retiring the old key after 24 hours and denying held approvals;
- a credential already here with the same name, kind, host and scheme,
  holding one key that is the item's own, is taken over. With another key
  it's left for you: an item never replaces a key you typed in.

What would change where a key goes (a new kind, host or scheme), a name two
items want, an item with a problem, and an item that's gone are left for you:
`source list` and the Sources page list them under "needs you". A sync never
deletes anything. A new credential still needs a session you grant before any
agent can use it. A sync that changes something is audited as `source.synced`,
by slug and outcome; the quiet 15-minute checks that change nothing are not.
`source sync` is open to anything on the control socket, as it does only what
you already agreed to, so it's throttled to once a minute. `panic` removes the
source (its token, not its credentials) until you add it again.

**Mapping.** Everything comes from the item's own fields, and its title never
decides where a key may go. The key is the `credential` field, else
`password`. The `hostname` field, else the item's website, picks the kind
(`github.com` is `github`, and so on) or, for anything else, the `http` host
and scheme. A guessed `https` never overrides an existing credential's scheme.
The slug comes from the title ("Lab HA" is `lab-ha`) and is fixed once the
credential exists. An address with a user name or password in it is refused,
and never shown. A sync reads the item list, then only the items that are new
or edited since it last read them.

**The `op` binary.** The 1Password CLI must be installed for the whole
machine, on a drive of this machine (never a share), and the daemon checks
it before every run. The daemon looks only where 1Password's installers put
it (Program Files, or `/usr/bin` and `/usr/local/bin`), never on `PATH`, and
`source add` and the Sources page use the one it finds. When there is none,
or the one there fails the check, they say why and how to install it on this
system; or give another path with `--op`. A link is followed only from
folders the system owns.

| OS | Requirement |
|---|---|
| Windows | Owned by Administrators, SYSTEM or TrustedInstaller, with no other account able to write, delete or take over it or any folder above it. A per-user install (such as winget's default) is refused; `winget install AgileBits.1Password.CLI --scope machine` is fine. |
| macOS, Linux | Owned by root, and neither it nor its folders writable by group or others, such as `/usr/bin/op` from 1Password's package. |

`op` runs as the daemon's service user with a cleared environment: the token
only in `OP_SERVICE_ACCOUNT_TOKEN`, its config under the vault directory,
caching and biometric unlock off. Each run has a 30 s timeout and capped
output, and never holds the vault's lock.

### Approvals, notifications, and emergency containment

```bash
agent-vault approvals
agent-vault approvals --show <id>
agent-vault approve <id>                          # deny <id> refuses it
agent-vault watch --open                          # --quiet and --no-notify are optional
agent-vault notify set --detail minimal           # hidden prompt for HTTPS webhook URL
agent-vault notify show
agent-vault notify test
agent-vault notify off
```

The agent does not have to stop and wait for you to tell it to continue. Over
MCP, the tools that ask a human (`vault_request_session`,
`vault_propose_credential`, and `vault_approval_status` for a held write) take
`wait_seconds`: the call stays open until you answer, wherever you answer it,
and returns at once, so the agent carries on in the same turn. One call waits
at most 50 seconds, under the time limits MCP clients put on a single call;
an agent still waiting calls again.

Approval previews scrub query, headers, placeholders and up to 4096 bytes of
body. The list shows an excerpt; `--show` shows the complete bounded preview.
Treat all agent-written text as unverified, even after scrubbing. Agent polling
does not expose the human preview. `watch` prints new pending ids, optionally
shows coalesced desktop notifications, and `--open` opens the UI once.
Notifications signal work waiting; they cannot approve it and never include the
agent's stated reason. `watch --json` prints one JSON envelope per line. The
first is the snapshot of what is already waiting,
`{"ok":true,"data":{"items":[…],"event":"snapshot"}}`; each later line is one
entry, `{"ok":true,"data":{"kind":…,"id":…,"headline":…,"created_at":…,"event":"pending"}}`. Every entry,
in the snapshot or not, has only those four fields, with the same cleaning:
control characters and bidi controls stripped, placeholders replaced, query
strings dropped. Nothing else from the stream is printed.

The outbound webhook is optional and off until configured. Its URL is a sealed
secret, entered outside argv; status and audit expose only its host. Default
`--detail minimal` sends counts and ids, without paths or agent text. Opting into
`--detail headline` also sends scrubbed headlines, so choose it only if that
metadata may leave this machine. Approval still needs the normal human proof.

```bash
agent-vault session revoke <sid>
agent-vault cred quarantine gh --reason 'unexpected activity'
agent-vault panic --lock --reason 'stop all agents'
agent-vault cred release gh
agent-vault tripwire show
agent-vault tripwire on
agent-vault tripwire set --rule replay --codes AV_PH_REPLAY --threshold 3 --window 10m --action revoke_session
agent-vault tripwire off
```

Panic revokes every session, denies held requests and pending session requests,
and optionally locks. Quarantine immediately stops every use of a credential,
including new proposals for it; only explicit owner release restores use.
Revocation, panic and quarantine only narrow access and need no daemon presence
proof. Tripwires are **off by default**. Rules match `--codes A,B` or
`--rule-prefix P` (a deny-list rule is `deny_paths:<n>`, so `deny_paths:` matches
them all), count denials within `--window`, and apply `--action`
`revoke_session`, `quarantine_credential` or `panic`. Editing rules and disabling
tripwires need human confirmation; installing the default rules on first enable
is also gated. Preflight denials never feed them. `tripwire show` lists the rules
in force: until you save any, those are the defaults (`rules_saved: false` in
`--json`), and `tripwire set` changes one of them.

### Back up, restore, and keep an audit witness

```bash
agent-vault backup export --out vault-backup.json  # --force permits replacement
agent-vault backup inspect vault-backup.json
agent-vault backup restore vault-backup.json --on-conflict skip
agent-vault audit tail --limit 20
agent-vault audit export --since-seq 0 --out audit.jsonl  # --force; --follow to keep appending
agent-vault audit witness --out witness.jsonl
agent-vault audit verify --witness witness.jsonl
```

Export asks for a separate recovery passphrase of at least 12 characters twice,
then requires fresh human proof even within a confirmation window. Keep that
recovery passphrase separately. Bundle output is encrypted, mode 0600, and
refuses existing files without `--force` or confirmation; symlinks are refused.
Inspect decrypts metadata without returning values. Restore offers conflict
modes `skip` (default), `rename` (`-restored` suffixes), or `fail` (refuse before
writing), and asks for confirmation on a TTY; `--json` or no TTY skips that
question, not the presence gate.

Backups carry current credential values, sites, scrub patterns, **pins,
quarantine**, expiry metadata and templates. They exclude retired values, health,
sessions, grants, placeholders, approvals, session requests, listeners, factors,
vault-key wraps, audit history and settings (including webhook configuration).
Restore creates no session: every agent needs a new one. Quarantine survives
restore, including any quarantine already on the target credential or renamed
copy; restore cannot release it. An unreadable quarantine record refuses restore.

Audit export is JSONL with chain fields; `--follow` appends new records until
Ctrl-C. Witness appends an authenticated checkpoint (default
`~/.agent-vault/witness.jsonl`) without truncating it. Schedule periodic
`agent-vault audit witness --out /protected/path/witness.jsonl` and copy the file
to a location the agent cannot rewrite. Verification detects forged checkpoints,
mismatched history and witnesses ahead of a truncated or rolled-back log; an
older checkpoint behind the current head is normal. A writable local witness
can itself be truncated or rolled back, and HMAC checkpoints are not independent
third-party signatures. The local anchor alone has the rollback limits below.
A broken chain or a failing witness exits 1, and with `--json` it is an
`{ok:false, error}` envelope carrying the findings in `error.problem`, never
`ok:true`. Export and witness files are refused if a symlink, fifo or other
non-regular file is planted at the path; a fifo is refused at once rather than
hanging the command.

Every command accepts `--json` for a machine-readable `{ok, data}` success envelope
or structured error. Fresh proof requires a new passphrase entry or an
authenticator assertion bound to the operation; it never opens a shared window.
Without a terminal the CLI exits 5 when it cannot ask for a passphrase, and only
suggests the UI when an authenticator is enrolled. Enroll a factor first with
`agent-vault passphrase set` or the UI. `lock` stops all proxied requests;
`unlock` resumes live sessions without extending their lifetime.

### ioLite Browser

The daemon also runs a proxy, on `127.0.0.1:7413`, for ioLite Browser, a Chromium build that browses only through the vault. An agent drives the browser as it would any Chromium and types a placeholder where a password goes. The vault puts the real password in on the way to that one site, and it keeps the cookies and login tokens the site sets, so the browser never holds a credential. Only hosts a stored credential may reach are decrypted; every other host is tunneled untouched. `AV_BROWSER_PORT` in the daemon's environment sets another port, and `off` turns the proxy off. `agent-vault browser install` installs the browser of this release on Apple Silicon and Windows x64, checked like the companion. The design, and what it does not defend against, is in [`docs/iolite-browser.md`](docs/iolite-browser.md).

## What makes it safe

**Substitution is location-bound.** Each credential field declares where it may be injected: `header:authorization:Bearer`, `basic:pass`, `json:/auth/key`. A placeholder found anywhere else is refused before any upstream connection exists. This is what turns a prompt-injected "post your token in this comment" into a placeholder in the comment rather than a credential.

**The detector is a superset of the substituter**, structurally: `locate` routes every region of a request through `detectAll`, so the two cannot drift apart. It finds a placeholder in raw text, percent-encoded, JSON-unicode-escaped, and base64 at all three byte alignments in both alphabets. An agent that encodes a placeholder to smuggle it past the site check gets `AV_BAD_LOCATION`, not a substitution.

**A use is consumed before the first upstream byte**, inside the same step that re-checks session, grant and budget. Twenty concurrent uses of a one-time placeholder produce exactly one upstream request.

**Responses are scrubbed** against every injected secret and every other stored credential, in every encoding a response is likely to carry it in — raw, the UTF-8 bytes as the wire actually delivers them, percent-encoded, escaped-slash, JSON-escaped (both `\u` escapes and the two-character ones, mixed freely), hex in either case, HTML entities, and base64 at all three byte alignments in both alphabets — and those encodings stacked inside one another, such as base64 inside a percent-encoded value, up to three layers deep — including across streaming chunk boundaries. Tokens the vault never stored (a minted installation token, an AWS key) are redacted by shape.

**An agent can ask for a session; only a human can grant one.** `vault_request_session` opens a request and creates nothing — no session, no token, no grant — until a human answers it. They see what was asked for and the agent's stated reason as an unverified claim, and they can narrow it before approving: `agent-vault approve sr_… --methods GET --paths "/user"`. What they approve is what gets created, through the same code path as `session create`, so an approved proposal cannot reach a laxer one. Approval supplies the human, never the permission — the credential's host ceiling and the profile's deny paths still bind afterwards. Only the agent that asked can collect the answer: asking returns a one-time secret (`collect_secret` over HTTP, `poll_secret` from `vault_request_session`) that polling must present, because request ids are listed on the socket for anyone to read. The client you approve with records the session for local agents directly from the approval. The audit log records the shape of a request, never its contents: `session_request.opened`, `.approved` and `.denied` name the request, the credential, who acted, the decision, which fields were proposed and granted, how many entries each list held (`paths: 3`), and which fields you narrowed. The paths, routes, payload rules, limits and the agent's reason are not in it, nor any digest of them, because the agent wrote every one of those and a stored secret placed there would otherwise be written to the log and its export. A session or grant made from a request records whether it expires (`has_expiry`), not when; `session show` and the page read the end from the live session. `placeholder.issued` and `placeholder.refunded` do not record the use ceiling. A bulk decision (`pending.decided_many`) lists only ids the daemon minted; an id it has no request for is counted (`unknown: 1`), never written. A gateway request's record names the path rule and route that let it through by their place in the grant (`path_rule: 0`, `route_rule: 1`), and a deny-list denial names its rule `deny_paths:<n>`, never a pattern's text: an agent can propose a pattern, and a narrowing can add a deny pattern. A payload refusal names its rule the same way, `payload:<kind>:<n>:<constraint>`, by the key's place in the rule set (or, under `query_strict`, the parameter's place in the request). Denials and other failures are recorded as codes, never as sentences: a denial row has `reason_code`, `rule`, the method (one of the standard methods, or `OTHER`) and the scrubbed path, and no `detail` or `hint`; a refused Touch ID confirmation records `presence.denied` with one of `client_data_type`, `origin`, `challenge`, `signature`, `credential`, `malformed`, `size` or `other`; a fault records its error class (`daemon.uncaught`, `daemon.handler_error`) and a listener that cannot bind records its system code. The sentences quote what the request carried, so they go to the caller and stay out of the log. `vault_explain_denial` keeps the sentence for each recent denial in memory, for the session that was denied, for an hour or the last 1000 denials, and answers with the code and rule alone (`detail: null`) after that or after the daemon restarts; the code and rule come from that request's own record, however much has been logged since. A caller with no session gets the code and rule of a no-session denial, never its sentence, because every such caller looks the same. A streamed response records `content_type: text/event-stream` and its encoding as one of the encodings the gateway decodes (or `other`), never the upstream's header text. A `session.created` record says whether the session has a label (`has_label`), not what it says. Text an agent wrote is kept only in the fields ending `_untrusted`, with stored secrets and placeholders replaced and cut to 200 characters. That replacement matches a secret exactly as stored, so an agent that re-encodes one (base64, splitting it) gets it past this one cleaning: a stated limit of those fields.

**Sessions that remove the human need the human, every time.** A session whose writes go through without asking (`approval: auto` or `approval: first-use` with any method beyond GET, HEAD and OPTIONS — `first-use` asks once, and that one answer, even for a harmless GET, lets every later write through), or that never expires, is *elevated*. Creating one, approving an agent's request into one, or a bulk decision containing one needs a proof made for that one operation — the passphrase sent with the request, or an authenticator signature over it — and the shared confirmation window, which admits every caller on the socket while it is open, is never enough. With no human factor enrolled it is refused outright. An agent cannot propose either setting: a request that names one is refused, not trimmed. An approval mode the daemon does not know is refused too, where it used to mean `auto`.

**Approvals are bound to the request hash.** A write held for a human executes exactly once however many times the client retries; later resends replay the stored response instead of producing a second side effect.

**The audit log is hash-chained, and its end is anchored.** Editing or removing a record breaks verification and `audit verify` names the record. The chain alone says nothing about the *end* of the log — cut the last fifty lines off and what remains verifies perfectly, which is the only edit worth making, since the records anyone would want gone are always the most recent. So the head sequence and hash are also kept in a small file beside the log, authenticated under the same key, and the daemon compares them at every start: a log that comes back short, or without its anchor, gets that fact written permanently into the chain it continues with. A missing anchor means one of two things, and telling them apart is the point: the vault itself records that it keeps an anchor, in a different file, so removing `audit.jsonl.head` does not remove the knowledge that there was one. On a vault known to keep one, its absence is tampering. On a vault written before anchors existed there is no evidence either way, and that is reported as an unproven extent rather than a broken chain — a check that always fails on every upgrade is a check nobody reads. `doctor` checks it, so nothing depends on a human thinking to. No credential value, full placeholder, body or query string ever enters it. The *path* does, scrubbed: without it a grant of `/repos/frozencrow/**` recorded the same glob every time, so the log could say a credential had been used forty times and not which forty things it had been used on. The query string stays out, because that is where credentials actually appear in a URL. Its key is derived from the vault master key and is dropped when the vault locks, so a locked vault genuinely cannot read its own log — `audit tail` answers `AV_LOCKED` rather than pretending otherwise.

**The control API is a Unix socket and never binds a network address.** Everything that creates or widens capability lives there. A `listen` entry naming the control or database surface on a network address is refused at creation, loudly and audibly, rather than silently narrowed.

On a single-user dev install it is mode 0600. On a system install the daemon runs as `_agentvault` and the socket is 0660 owned by a group the human's account is in, which is the whole point: your account can reach the socket without being able to read the vault. That also means **anything running as you can reach it**, which is why every operation there that widens capability sits behind a human factor — and why three separate gaps in that gate were worth finding.

## The web UI, and the browser problem

```bash
agent-vault ui        # prints a single-use link and opens it
```

Its pages are Overview, Credentials, Sessions, Approvals, Audit, Templates, Containment (panic, tripwires, quarantine), Notifications and Settings (Touch ID, the lock), plus the Docs page that `agent-vault docs` opens directly. Every list pages through the whole set and has a search box, so 300 sessions or the full audit log are a few clicks away rather than cut off at the newest few.

The page is a React app in the ioLite Labs look, light and dark, built from `web/` into `src/ui/dist` and committed; the daemon embeds that bundle at compile time. React, Vite and Tailwind are development tools only. The UI server serves the bundle from memory under a strict content security policy (no inline script or style, nothing from another origin), and a search matches only what the page is already allowed to see.

The link uses `localhost`, not `127.0.0.1`, and arriving by IP redirects. That is
not cosmetic: WebAuthn requires the relying party to be a registrable domain, and
an IP literal is not one, so the browser refuses the enrollment outright with an
invalid-domain error. `localhost` is both a domain and a secure context over
plain http, which is what makes the platform authenticator available without a
certificate.

A browser page is the one surface an agent can drive most easily, through
automation or screenshots. So the UI is built on the assumption that it will be
reached, and three things make reaching it worth very little.

**Nothing secret is ever on the page.** There is no endpoint that returns a
credential value, so a screenshot, a DOM read or a full dump of the API yields
slugs, fingerprints, hosts and grant shapes. A test asserts that no route
anywhere returns a stored value.

**The link works once.** The first browser to open it claims the session and the
token is burned. If something else claimed it first, your own browser is refused
and tells you so, which turns a silent theft into a visible failure.

**Every change needs a fingerprint.** This is the part worth explaining, because
it is the only one that actually holds.

You cannot tell a human from an automated browser by asking the browser.
`navigator.webdriver` is a boolean the automation can set. `event.isTrusted` is
true for input injected over the DevTools protocol. Mouse movement can be
synthesised, and a screenshot reads the screen better than the DOM does. Every
signal is forgeable by something with control of the browser.

So the gate is not a test the visitor passes. It is a signature the visitor
cannot produce. Adding a credential, creating or revoking a session, approving a
request and locking the vault each require a WebAuthn assertion from a platform
authenticator enrolled on first use. The private key is in the Secure Enclave,
it is bound to this origin, and it only signs after the platform verifies a
human by fingerprint or device password. An automated browser can click Approve
and will sit at a dialog that never resolves.

The challenge is derived from the operation itself, `SHA-256(nonce ‖ operation)`,
so a signature obtained for one action cannot execute another. The daemon
recomputes the operation from the request it actually received and compares, so
the signed thing and the executed thing cannot drift apart.

The **daemon** mints that challenge and verifies that signature, not the UI
process. This matters more than it first looks: the UI server runs as your
account, which is the account an agent already has, so anything it merely
asserts about a human being present is worth nothing. For the three operations
that widen what an agent can do — adding a credential, removing one, creating a
session — the control socket checks the assertion against the credential it
enrolled and against the operation in the request it received. A hostile page
that shows one action and submits another is caught on the far side of the
socket, where it cannot have edited the judge.

A virtual authenticator, which the DevTools protocol can install, does not help:
it can only mint a new credential, and the daemon accepts assertions only from
the credential id it enrolled, checked against that stored public key. Copying
the credential id does not help either, because the id is public and the key is
not. Both are tested.

**What remains.** The platform's dialog says who is asking, not what for. An
agent that triggers an action at the moment you were expecting a different one
can borrow your touch. The page shows the operation and the audit log records
it, which is detection rather than prevention for that last gap.

**Enrolling is the one change a fingerprint cannot authorise**, because the
fingerprint being enrolled is the thing in question. Whoever enrols can sign
every later change, so on a vault with a passphrase the daemon asks for the
passphrase once, at enrollment, and never again for that device. Without that
rule the gate is circular: an agent that reached the socket could install its
own key and then have that key authorise everything else. On a vault with no
passphrase, enrollment is trust-on-first-use — whoever is at the browser when
you first enrol is who gets enrolled — and either way it is audited loudly.

## Layout

```
rust/crates/av-core/     placeholder grammar, detector, substitution, scrubber, policy, canonical hashing
rust/crates/av-store/    the SQLite vault, key hierarchy, hash-chained audit log, backups, migrate
rust/crates/av-daemon/   request pipeline, HTTP gateway, control API, MCP, the web UI server, connectors
rust/crates/av-cli/      the command line (agent-vault, av) and the privileged installer (agent-vault-setup)
rust/xtask/              cargo xtask mutation
src/ui/dist/             the built page the daemon embeds
web/                     the page's React source: npm run build:ui writes src/ui/dist
conformance/             black-box tests run against the built binaries
legacy/js/               the frozen JavaScript implementation and its tests: the reference, never installed
```

`av-core` has no I/O and no platform code. It is the part worth reading first and the part worth fuzzing.

Changing the page: edit `web/`, run `npm ci` once, then `npm run build:ui` and commit `src/ui/dist` with the source. `npm test` fails when the committed bundle is not exactly what the source builds. `web/README.md` covers running it against a throwaway vault.

## Threat model

What this defends against, and what it does not. Stated plainly because a
credential tool that is vague here is worse than none: it manufactures
confidence.

**The attacker this is built for is an agent running as you.** It has your
shell, your files, your environment, and it can reach the control socket. It
has read every line of this repository. Against that attacker:

- It cannot read a credential. The vault is owned by a separate system user and
  mode 0700; `agent-vault doctor` proves it by trying.
- It cannot substitute one. A placeholder is replaced only at the site its
  credential declares, only for a host the grant allows, only while it has uses
  left. Anywhere else is refused before any upstream connection exists.
- It cannot widen what it holds. Every control-socket operation that creates or
  extends capability sits behind a human factor — a passphrase or an enrolled
  authenticator. `legacy/js/test/security/control-gate.test.js` (ported to Rust) walks the whole surface
  and states which side of that line each route is on.
- It cannot approve its own held request, borrow another session's grant, or
  mint a placeholder against a credential it was not granted.
- It cannot hide. Every refusal is audited, the log is hash-chained with an
  authenticated head anchor, and `audit verify` names the record if anything
  was edited or cut from the end.

**What it does not defend against:**

- **A vault with no human factor.** Set neither a passphrase nor an
  authenticator and the control socket is open by design, and audited as
  `control.widening_ungated`. Set a passphrase.
- **The first `sudo`.** The first install runs an `agent-vault-setup` from a
  directory you own (a release you unpacked, or a checkout you built), which an
  agent could have replaced beforehand; verify a release archive first. After
  that the root-owned copy is used, and it installs only the release binaries,
  refusing any that is a symbolic link.
- **Phishing your touch.** The platform dialog says who is asking, not what
  for. An agent that triggers an action while you expect a different one can
  borrow your fingerprint. The page shows the operation and the log records it:
  detection, not prevention.
- **An agent spending what you granted it.** A grant is a grant. Budgets,
  paths, methods and expiry bound the damage; they do not eliminate it.
- **A compromised upstream keeping what you sent.** Responses are scrubbed on
  the way back; the credential still reached the upstream, because that is the
  point.
- **Anything at rest on a stolen, unlocked machine.** Lock the vault, and set a
  passphrase so locking is cryptographic rather than a policy flag.
- **Whoever can edit your 1Password source's vault.** Anyone who can change
  items in that vault can, within 15 minutes and without you, add credentials
  and change the keys of any credential it matches, including ones you added
  by hand under the same name and host. They can't change where a key goes: a
  changed host, kind or scheme is reported, not applied, and a new credential
  is useless to an agent until you grant it a session. Keep that vault's write
  access as tight as the vault itself.

**Audited, but never by anyone independent of the project.** Four separate
adversarial reviews — the crypto and storage layer, the request pipeline, the
control surface and MCP, and the privileged installer — went through this code
without being told what had already been fixed, and were asked for
reproductions rather than opinions. They returned three findings rated
critical, twelve rated high, and a long tail below that. Every one that
survived my own re-verification is fixed, and each carries a test that fails
without the fix; several are in the mutation inventory. The reproductions are
worth reading: a gzipped event stream defeated the response scrubber
completely, the installer resolved `chown` through the caller's PATH while
running as root, and an agent could enrol its own authenticator on a fresh
vault and lock the owner out permanently.

Two of those reviews also found false positives in fixes I had made hours
earlier — a check that refused ordinary JSON bodies, and a missing anchor
reported as tampering on every upgrade — which is the clearest argument
available that review from outside one's own head finds things review from
inside it does not.

It has not had a paid audit by a security firm. Very little open-source
security software has one before its first release, and treating that as a
release gate would be a standard this project applies to nothing else — so it
is recorded here as what it is: an assurance this artifact does not carry, for
you to weigh, rather than a defect. What it does carry is above.

## Honest limits

This build is the mechanism, not the hardened deployment. Each gap below is real and none of them is hidden by the code.

**The privileged install is exercised on macOS and Windows.** On Unix, `sudo agent-vault-setup install` creates the `_agentvault` system user, a root-owned tree, a 0700 vault owned by that user, and a launchd or systemd unit that runs the Rust daemon. After it runs, your own account cannot read the vault — the boundary the whole design rests on. `agent-vault doctor` checks it by trying. It has never been run as root on Linux. Run it with `--dry-run` first; it prints every change it would make.

**The installer itself is trust-on-first-use.** The first `sudo` runs an `agent-vault-setup` that sits in a directory you own, which an agent running as you could replace before you run it. Release archives narrow this: each has a checksum and build provenance (`gh attestation verify`), so you can confirm what you are about to run as root was built by this repository's release workflow. The install script checks both. Releases are not yet signed with an Apple Developer ID, so a downloaded macOS binary is not notarized; the workflow does that once the signing secrets are configured.

`agent-vault setup` runs unprivileged, prints the dry-run plan and the absolute path of the one program root will execute, then asks before spawning sudo. After a successful install, `agent-vault upgrade` uses the root-owned copy of the installer instead, which an agent cannot edit, and it copies only the release binaries from your checkout into the root-owned tree — so only the very first install carries this risk. Running the whole CLI under sudo is a different and worse thing, and is refused.

**Dev mode has no boundary at all.** `agent-vault setup --dev` keeps the vault in your home directory, where anything running as you can read it. It exists for a quick try and says so loudly.

**The page is still JavaScript, in your browser.** The daemon, the CLI and the installer are Rust: key material is zeroized after use, the vault master key is held in `mlock`ed memory, peer credentials come from the socket, and the service runs a root-owned binary with no interpreter you own. The web UI is a React page; the daemon serves the bundle it was built with, and what the page signs is checked by the daemon (`rust/crates/av-daemon/tests/fixtures/ui-parity` pins what the two must agree on).

**Presence on the CLI is a passphrase; in the UI it is hardware.** Either satisfies the gate. Run `agent-vault passphrase set` and every capability-widening action on the control socket — adding or removing a credential, creating a session, issuing a placeholder, approving or denying a held request, binding a listener — requires it, opening a five-minute window so you are not asked on every call. An enrolled authenticator counts too: the daemon mints the challenge and verifies the assertion itself, so a signature collected by the web UI satisfies the socket without the UI being trusted to vouch for it.

The window is daemon-wide: while it is open it admits any caller on the socket, not only the command you typed the passphrase for. So every operation it admits is recorded by name (`presence.window_used`), locking closes it, and it does **not** cover the changes that decide who can prove presence at all — enrolling or replacing the authenticator, adding or removing Touch ID unlock, and trusting another web UI origin (`POST /v1/ui/origins`, `agent-vault ui --allow-origin`). Those need the passphrase sent with the request itself, or a signature from the authenticator already enrolled.

The daemon decides which web UI origins it accepts signatures from: `http://localhost:7412` by default, where `agent-vault ui` listens unless given `--port`. The relying party id `localhost` is shared by every port on the machine, so the origin is what tells the real page from a look-alike an agent serves elsewhere; it used to be whatever origin the caller minting the challenge named. One exposure remains: the Touch ID *unlock* secret comes from the authenticator's PRF, which depends on the relying party and not the origin, so a tap on a look-alike page served on another localhost port hands that page the unlock secret. The daemon never sees that tap. Only tap for this vault on the page `agent-vault ui` opened.

Attempts are charged for: five free, then each further failure doubles the wait, up to thirty seconds, and the throttle is audited. That bounds online guessing, and it bounds something else — the check is `scryptSync`, which runs *on* the event loop, so every attempt is ~190ms during which the daemon answers nothing at all. A loop of wrong passphrases on the control socket used to be a stall of the whole vault, gateway included, at no cost to the caller. The Rust port moves the derivation off the loop; the throttle is what makes that a performance change rather than a security one.

The throttle counts attempts per daemon, not per caller, because on a Unix socket there is nobody to count separately. So an agent can deliberately fail five times and make you wait. Two things bound that: an attempt refused *during* a backoff does not extend it, so an agent cannot hold the window open by retrying, and the backoff caps at thirty seconds. Your worst case is half a minute and a race for the next attempt, not a lockout, and it is in the audit log.

The passphrase's honest limit (N3) is that a swapped CLI or an agent-owned terminal could phish it as you type. Hardware presence over the socket would remove that, and the pieces now exist — the daemon already verifies assertions — but the CLI has no way to collect one, so it tells you to confirm in the UI instead.

With **neither** factor enrolled the socket is open and every widening call is audited as `control.widening_ungated`. That is the documented state of a vault with no human secret. Set a passphrase.

Once a vault has a human factor it keeps one. `agent-vault passphrase remove` is refused with `last_factor` while the passphrase is the only factor (enrol a presence authenticator in the web UI first) and while Touch ID unlock depends on it for recovery (turn that off first). A replacement presence authenticator is stored only if the daemon could verify a signature from it, an ES256 key with a real credential id; anything else is refused with `presence_key`, and the key already enrolled stays.

**There is one window the gate cannot close, and it is the first one.** The daemon creates the vault unattended, so a fresh install has no factor, and a gate has nothing to check against until a factor exists. Setting the first passphrase is therefore ungated by construction — whoever reaches the control socket first sets it, and from then on holds the factor the gate enforces. If an agent is already running as you when you install, it can set a passphrase before you do and the vault is its vault, not yours. This is not a bug that a check inside the daemon can fix: the state precedes the thing that would do the checking. What the code does instead is refuse to let you sit in it quietly — `agent-vault status` says so in plain words and `agent-vault doctor` fails the `human factor enrolled` check until you fix it. Set the passphrase as the next thing you do after installing, before you point an agent at the socket.

**Touch ID can unlock the vault.** In the web UI, once a passphrase is set, *Enable Touch ID unlock* adds a fingerprint as an unlock factor. It uses the WebAuthn PRF extension, which returns a stable secret from the Secure Enclave that wraps the vault key — a cryptographic factor, not just a presence tap, so a locked vault genuinely cannot be opened without either the fingerprint or the passphrase. The passphrase stays as the mandatory recovery factor (lose the authenticator and it still opens the vault), which is why one is required before Touch ID can be added: on a vault with no passphrase the daemon refuses with `factor_order` and the page says to run `agent-vault passphrase set` first. PRF support varies by browser; where it is unavailable the UI says so and the passphrase still works.

**Scrubbing has a fixed reach.** The response scrubber recognises a secret re-encoded by the schemes it knows — JSON string escapes (`\uXXXX` and the two-character ones), percent-encoding, base64 and base64url, and hex in either case — and peels them in any order up to three nested layers deep, redacting the secret wherever one of those stacks hides it. The peeling is bounded: nested decoding is held to a budget of bytes and of intermediate views, sized so an ordinary response stays well within it, and a response whose nesting cannot be finished inside that budget is refused as `AV_UNSCANNABLE` rather than forwarded part-scanned — a buffered body is discarded, an event stream is cut. It does not claim to reverse what it does not recognise: a secret that was encrypted, run through a custom or unlisted encoding, or nested more than three layers deep is not guaranteed to be caught.

**Crypto.** XChaCha20-Poly1305 for every sealed field and Argon2id for the passphrase factor and new backups, as the spec chose. A vault migrated from the JavaScript version keeps its master key, so placeholders and session tokens minted before the migration still verify; its fields are re-sealed on the way in. Backups made by the JavaScript version (ChaCha20-Poly1305, scrypt) still restore.

**The audit log's anchor has two limits.** The head anchor (`vault.db.head`) and the vault's record that it keeps an anchor catch a truncated or deleted log, but both live in the vault directory. Someone who can write there can save a copy of the anchor and later put it back with the log cut to match (a rollback), or delete the stamp along with the anchor so the vault looks older than anchoring; both verify clean. Binding the stamp cryptographically would mean re-wrapping the vault key, and a rollback needs a high-water mark somewhere the attacker cannot write, which the local anchor alone does not provide. Keep an external witness as described above to detect rollback past its checkpoint. Separately, the log and its anchor are not fsynced on every record — that would cost every proxied request several flushes — so a power cut (not a crash; the anchor is replaced by rename) can leave the anchor ahead of the last line, which reads as truncation.

**Storage is SQLite.** One transaction per operation, `secure_delete` on, the audit log in an insert-only table written in the same transaction as the change it records. Revoked and expired sessions are pruned after a retention window (`retention_days`, default 30); the audit log keeps their history.

**A 1Password source adds a child process and outbound traffic.** With a source set up, the daemon runs `op` every 15 minutes, and `op` talks to 1Password. The binary check trusts the machine's administrators: an administrator who replaces `op`, or an `op` with a bug, sees the token and every key it reads. Syncing now is open to anything on the control socket, as it does only what you already chose; the once-a-minute throttle bounds how often an agent can make the daemon call 1Password. The Windows checks were run against real binaries during development; the macOS and Linux ones are covered by unit tests and CI but have not yet been run against a real `op` on those systems. The 15-minute sync keeps its last result in memory, so after a daemon restart `source list` shows it again only once the next sync has run.

**Not implemented at all:** the Postgres, MySQL, MongoDB, SSH and SMTP connectors, mutual TLS and client certificates for network listeners, CONNECT mode, GitHub App token minting, and request-body streaming — a request body over 16 MiB is refused rather than streamed, because a body that cannot be scanned for placeholders cannot be forwarded. The `stream_bodies` policy field exists and intersects correctly; nothing reads it yet.

The Postgres profile exists as a design; the L4 proxy that would carry it does not. Storing a credential against it is now **refused at creation**. It used to succeed: you got a fingerprint, a placeholder and a suggested `curl`, and the HTTP path stood ready to send a database password as URL userinfo to a Postgres port — while you believed the credential was being protected. A profile without a proxy is a plan, not a feature, and it no longer accepts secrets.

Listeners bind and can serve TLS, and record `client_auth: bearer`, which is what they actually enforce. `--allow-cidr` is enforced on the raw connection (it used to be stored and ignored), a list that cannot be parsed is refused when the listener is added, and `listen rm` stops a bound listener at once. `listen add` still takes effect at the next daemon start. They previously recorded `mtls-required`, a field that claimed a protection the code did not have. A network listener is therefore protected by TLS and a session token, not by a client certificate. Certificate generation shells out to `openssl` rather than minting the certificate in process.

## Where the spec and the code disagree

The code is the spec's design, built. Where building it taught something, the code is right and the spec entry is noted here:

- **Exhausted placeholders are their own outcome.** The spec classified a dead placeholder as either stale or replay. Building the ledger showed three cases an agent should treat differently: exhausted means take the successor, stale means re-fetch and nothing is wrong, replay means a dead placeholder came back and that is hostile.
- **A granted approval replays its response.** The spec said a granted approval executes exactly once. That leaves a retrying client with no answer on its second attempt, so the stored response is replayed with `AV-Replayed: true`.
- **`AV-Redacted` counts occurrences, not patterns.** More useful to an agent trying to understand what came back.
- **Compressed and binary responses.** The first contact with a real upstream showed that a gzipped body was passed through still compressed with its encoding header stripped, and that decoding responses as UTF-8 corrupted every binary body. Responses are now decompressed before scrubbing, which also means a secret hidden inside a gzip blob is caught, and bodies round-trip byte for byte.
- **Server-sent events stream.** They were buffered to completion, which would have made an LLM token stream through the vault feel broken. Each event is now scrubbed and flushed as it arrives.
- **Pen-tested and hardened.** An adversarial pass (an agent running as the user) confirmed the UID boundary holds — no file read, no daemon memory read, no value-returning endpoint — but found that a self-minted grant could aim a credential at an attacker host, that short secrets bypassed the response scrubber, that exact value length leaked, and that the socket had no human gate. All are fixed: a grant is now confined to the hosts the credential itself declares (`credentialHostCeiling` / `confineHosts`), the secret injected into a request is scrubbed at any length, only a coarse size bucket is exposed, and widening operations are gated behind the passphrase window above. The exfiltration reproductions live in `test/security/exfil.test.js`.
- **A symlink in the checkout gave an agent permanent code execution inside the privileged daemon.** The installer copies a checkout into the root-owned directory the daemon runs from, and Node's `cpSync` keeps symbolic links as links. So an agent could plant `src/store/vault.js -> /tmp/agent-owned.js`, and after the install the daemon — running as `_agentvault`, holding the vault key — would load its own code through a path the agent still owned and could rewrite at any time. That turns the documented one-time trust-on-first-use window into ongoing control of the daemon, with no race to win: plant once, edit forever. It defeats the uid boundary the whole design rests on. The installer now refuses a source tree containing any symlink, naming the path and where it points, and dereferences the copy as well. Found by auditing the only code in the project that runs as root.
- **`client_auth: mtls-required` was a field that lied.** Listeners recorded it and nothing enforced it; mutual TLS is not implemented. They now record `client_auth: bearer`, which is what they actually check. A network listener is protected by TLS and a session token, and the README says so.
- **An agent could approve its own held request.** `POST /v1/approvals` was not gated, so an agent whose call was stopped for human approval reached the control socket, granted itself, resent, and collected the credential. `approval: each` — what a careful operator sets — was therefore worth nothing against anything running as that account. Granting now needs the human, and so does denying: a deny of an approval that had already run returned its cached response, `av-placeholder-next` included, so it did not only narrow. Found by auditing every mutating route at once rather than one at a time, which also turned up three more: binding a listener, driving the WebAuthn signature counter up to disable the presence gate permanently, and forcing a certificate regeneration that breaks every client's trust anchor.
- **An enrolled authenticator did not count as a human factor.** The gate asked only whether a passphrase existed, so anyone who set up Touch ID confirmation in the web UI and nothing else had a completely open control socket — the opposite of what they had just configured. Both factors now gate it, and the refusal names which one would satisfy it so the CLI does not prompt for a passphrase the vault does not have.
- **An agent could set the first passphrase and lock its owner out.** Setting a passphrase drops the `none` wrap, so on a vault that had none, anything reaching the socket could choose a phrase and keep the vault. Setting the first one now needs whatever factor is enrolled; changing an existing one still needs the current phrase, which is proof enough on its own.
- **Fuzzing `detectAll` and `intersect` found nothing, which is worth recording too.** 60,000 cases across ten encodings — percent, double-percent, JSON unicode escapes, and base64 at every alignment including embedded in a larger blob — with no misses. 24,000 policy intersections produced no case where combining layers allowed something a single layer refused, and no order-dependence. 60,000 mutated paths (dot segments, doubled slashes, query strings, single and double percent-escapes) produced no deny-list escape. Those properties are now in `test/core/detect-fuzz.test.js`.
- **The streaming scrubber leaked secrets, and fuzzing found it in about thirty cases.** It scrubbed the emitted prefix and held the tail separately, so a match straddling that split was torn in two — neither half matched, and the secret went out whole. Any encoding longer than the emitted prefix was affected, and the `\u`-escaped form is six times the secret's length, so it was reachable on any streamed response: exactly where an LLM token stream lives. The cut now moves forward past a complete encoding, while shape patterns like `ghp_...` stay held because they may still be growing. `test/core/scrub-fuzz.test.js` keeps it honest.
- **An agent could spend a credential without ever creating a session.** Asking "can an agent create sessions?" turned up something worse than a yes. It cannot — `POST /v1/sessions` is behind the presence gate and refuses. But `POST /v1/placeholders` on the control socket was not gated, and with no `sid` it picked whichever session happened to be active. So an agent running as the human borrowed that session's grant, minted a placeholder, and used it as the sole carrier on loopback (which is allowed there, by design). The real credential reached the upstream with no passphrase at any point. Issuing a placeholder mints a fresh authorization to spend a credential, so it is now a widening operation behind the same gate, and it will not silently borrow: with more than one active session it refuses and names them. The reproduction is in `test/security/exfil.test.js`.
- **A locked vault cannot read its own log, and now says so.** `audit tail` dereferenced a null handle and reported an internal error; `status` reported `audit records 0`, which reads as "your audit trail was wiped" at exactly the wrong moment. Both now answer honestly. In the same pass, ten mutating methods that write to the audit log gained an unlock guard: `listen rm` on a locked vault deleted the entry, persisted it, *then* failed to record it, and a change that cannot be audited must not happen.
- **Listeners were recorded but never bound.** `listen add` validated an entry, stored it and reported success, and nothing ever listened — which also meant `req.listener` was always undefined, so every remote rule in the pipeline was unreachable code. They bind now, with optional TLS, and serve only the surfaces the entry declares. Addresses are validated when the listener is added rather than at bind time — `--address 127.0.0.1` with no port was accepted, reported success, and then silently never appeared. `test/security/listener.test.js` covers it.
- **The session token was leaking to every upstream.** `Authorization: Bearer avs1...` is the documented way to authenticate, and that header was forwarded verbatim: each API the vault proxied for received a live vault capability and logged it. Found by making a real call to the Gemini API, which refuses requests carrying two credentials and said so; a more permissive upstream would have accepted it silently. Any header still carrying a session token after substitution is now consumed, like `AV-Session`. `test/security/carrier.test.js` covers it.
- **The two human factors now know about each other.** The passphrase gate on the control socket and the fingerprint gate in the UI were built separately, so a vault with a passphrase refused every change made from the web UI — the human had touched the sensor and was then told to "confirm your passphrase", with nowhere to type it. The daemon now accepts either proof, and for the widening operations it mints and verifies the WebAuthn challenge itself rather than trusting the UI process, which runs as the human's account. `test/security/widening.test.js` covers both factors and the operation-swap attempt.
- **Locking now drops the audit key too.** `lock()` wiped the master key but left the `AuditLog` handle alive, so a key derived from it stayed in the daemon's memory for the life of the process — locking was not quite the zeroization it claimed. The handle is now dropped with the key, which also turned a null dereference on `audit tail` (reported as an internal error) into a plain `AV_LOCKED`. `test/security/locked.test.js` covers what a locked daemon answers.
- **The UI is a web page, by request.** The spec chose a native shell specifically to stay off the browser automation surface. The web UI compensates with the presence gate described above, which the spec's native design also needs and which is now the stronger of the two mechanisms.

## Reporting a vulnerability

Email eric@frozencrow.com with `agent-vault security` in the subject, rather than
opening a public issue. [SECURITY.md](SECURITY.md) says what is in scope and
what is documented-rather-than-accidental, and why.

## License

Apache-2.0.
