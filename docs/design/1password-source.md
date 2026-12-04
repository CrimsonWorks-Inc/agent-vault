# Design: a 1Password source for agent-vault

Status: **built**: the mapping, the sealed source, the `op` runner and its trust check, the control and UI routes, the `agent-vault source` commands and the web UI's Sources page.

## Summary

Let agent-vault keep its credentials in step with one dedicated 1Password vault. The owner stores a **read-only 1Password service-account token** in agent-vault once, confirmed with fresh presence. The daemon then runs the official 1Password CLI (`op`), as its own service user, to read that vault: at once, then every 15 minutes while the vault is unlocked. A sync adds new items as credentials, rotates the credentials it made when their item's key changes, and takes over a credential already here that matches an item exactly and already holds its key. Anything that would change where a key goes is left for the owner. Nothing a sync adds is usable by an agent until the owner grants a session.

The point is that the owner manages keys in one place (1Password), on every machine, and agents still never hold a key.

## Why in the daemon

A sync script run from the owner's own account works, but:

1. **It runs where agents run.** The script, and the `op` it calls, live in folders the owner's account can write to, and the script handles every key it syncs.
2. **Its 1Password access is too broad.** The 1Password app integration gives the process the owner's whole account, not one vault.
3. **It needs a terminal and a passphrase** for every `cred add`.

Inside the daemon the token sits inside the vault boundary, 1Password itself limits access to one vault, read-only, and it works on a headless server.

## Where the code lives

Everything is Rust inside the existing crates, plus one page in the existing web app. No new crate, language or script.

| Crate | What it gets |
|---|---|
| `av-core` | `sources::onepassword`: pure, I/O-free. Turns `op`'s item JSON into a credential spec, and works out what a sync does (`plan`). |
| `av-store` | The sealed source record in `kv`: set, get, record an item, clear. |
| `av-daemon` | The `op` runner and its trust check (`onepassword/`), the source routes and the sync loop (`server/sources.rs`), and the UI server arms. |
| `av-cli` | `agent-vault source add | list | sync | rm`. |
| `web/` | The Sources page. It holds no logic: every decision is made in Rust. |

## How it maps 1Password items to credentials

Everything comes from 1Password's own fields. The item's title never decides where a key may go.

| agent-vault field | From the 1Password item |
|---|---|
| The key | The `credential` field (API Credential), else `password` (Login, Password). One line only. |
| Kind | The `hostname` field, else the URL, matched against fixed-host kinds (`github.com` → `github`, and so on). Otherwise `http`. |
| Host (`http` only) | The `hostname` field, else the URL's `host[:port]`, read as the gateway reads hosts. |
| Scheme (`http` only) | The URL's scheme. With only a hostname it guesses `https`, and a guess never overrides an existing credential's scheme. |
| Slug | From the title ("Lab HA" → `lab-ha`), pinned once the credential exists, so renaming the item never renames it. |

An address with a user name or password in it is refused with a fixed message, never quoted.

## What a sync does

- **Reads** the item list (`op item list`), then `op item get` only for items that are new, edited, or whose credential is gone. An item that couldn't be mapped is remembered at its version and not read again until it's edited.
- **Adds** a new item as a credential, as `cred add` would with the item's kind, host and scheme.
- **Rotates** a credential the source made when its item's key changed: grants and expiry kept, the old key retired after 24 h, held approvals denied. The same key changes nothing.
- **Takes over** a credential already here with the same slug, kind, host and scheme, holding one key that is the item's own (compared in constant time). An item never replaces a key the owner typed in.
- **Leaves for the owner** ("needs you"): a change of kind, host or scheme, a credential already here under the item's name with another key, a name two items want, an item with a problem, an item that's gone while its credential exists. An item `op` failed to read (a timeout, a rate limit) is read again next time.
- **Never** deletes anything or grants access.

It reads 1Password outside the vault lock and writes under it, checking each credential again as it is then, as `cred test` does. A `syncing` flag (cleared however the sync ends) keeps a second sync, `source add` and `source rm` out while one runs.

## How the daemon runs `op`

- **Which binary.** Before every run the path is canonicalised and checked: on Windows the file and every folder above it must be owned by Administrators, SYSTEM or TrustedInstaller, with no other account able to write, delete or take them over (the same rule as the Windows companion, using the existing `winacl` helpers); on macOS and Linux they must be owned by root and not writable by group or others. The folders of the path as given pass the same rule, so a link the owner's account could re-point is refused, and on Windows a path on a share is refused, since its server reports the owner. A refusal is never downgraded to a warning.
- **Finding it.** The daemon looks only where 1Password's installers put `op` (`%ProgramFiles%\1Password CLI`, winget's machine-wide `%ProgramFiles%\WinGet\Links`; `/usr/bin`, `/usr/local/bin`), never on `PATH`, and `GET /v1/sources` offers the first that passes the check. When none does, it says why, and how to install it on this system: the winget command on Windows, 1Password's package elsewhere. `source add` and the Sources page use the path it offers, or show that guidance with a way to check again. Installing stays the owner's step, since it needs an administrator; the path is still sent explicitly and bound into the signature.
- **Environment.** Cleared, then `OP_SERVICE_ACCOUNT_TOKEN` (the only place the token goes), `OP_CONFIG_DIR` under the vault directory, caching and biometric unlock off, and a minimal `PATH`.
- **Limits.** stdin null, kill on drop, a 30 s timeout, stdout capped, stderr scrubbed of the token and cut short. Never run under the vault lock.
- **Throttle.** A sync starts at most once a minute, whoever asks.

## Threat model changes

- **The daemon contacts a third party on its own,** through `op`, opt-in.
- **A new sealed secret type.** The token is sealed like a credential's value but is never a gateway credential.
- **A new child process,** which sees the token and every key it reads: hence the trust check.

| Risk | Mitigation |
|---|---|
| A compromised 1Password vault feeds agent-vault a hostile key. | It can add credentials and replace the key of ones the source made, but never a key the owner typed in, never change where any key goes, and nothing it adds is usable until a human grants a session. `panic` removes the source (its token, not its credentials). |
| The token leaks from the daemon. | Read-only and scoped to one vault; revoke it in 1Password. |
| A look-alike `op` binary. | The ownership and ACL check before every run. |
| An agent on the control socket asks to sync over and over. | The once-a-minute throttle. A sync only does what the owner agreed to when adding the source. |

## Storage

**No schema change.** The source is JSON in `kv` under `onepassword_source`: id, vault id and name, `op` path, timestamps, `items` (item id → credential id, slug, version) and the sealed token. The token is sealed under its own DEK, unsealed only inside the daemon, never returned by any route, added to the scrubber's set, and left out of backups.

## Control API (daemon)

| Route | Gate | Does |
|---|---|---|
| `GET /v1/sources` | none | The source's metadata (no token), `sync {every_minutes, last}`, and `setup["1password"].op {path, problem, install {how, command, url}}`: the `op` found where 1Password's installers put it that passes the check, else why the one there was refused, and how to install it on this system. |
| `POST /v1/sources` | fresh presence, `source.add {kind, vault, op_path, value_sha256}` | Checks the token's shape and the path, then the binary and the token (`op vault get`), stores the source, audits `source.added`. |
| `POST /v1/sources/remove` | none (narrowing) | Forgets the source and its token; its credentials stay. Audits `source.removed`. |
| `POST /v1/sources/sync` | none, throttled | Syncs now. Audits `source.synced {trigger, results, needs_you}`; a 15-minute check that changes nothing isn't recorded, and a failed one is `source.failed {reason_code}`. |

`source.add` takes fresh presence every time: it decides who can feed keys into the vault, and it is the owner's yes to syncing without them. The UI server adds `POST sources` to `GATED` and `DAEMON_VERIFIED`.

## CLI

```text
agent-vault source add 1password --vault agent-vault [--op <path>]   # token read from the terminal; syncs at once
agent-vault source list
agent-vault source sync
agent-vault source rm
```

`--token` and `--value` on argv are refused.

## Tests and mutation entries

- **av-core:** the mapping (fields, hostname over URL, titles never deciding, refused user info, host shapes, slugs), and `plan` (add, update, adopt, report; where a key goes never changing; a name two items want; gone items; which items are read).
- **av-store:** sealing, the scrubber, backups leaving the token out.
- **av-daemon:** the runner (cleared environment, token never in argv, caps, timeout, ids only) against a Rust stand-in `op` built only for tests; the trust check's rules; finding `op` (a refused one is never offered); the routes (fresh presence for add, the token never shown, sync adds, updates and adopts and never moves a key, only new or edited items read, throttle and lock, busy, remove and `panic` keep credentials).
- **End to end:** the real trust check refuses the stand-in, so in-process tests swap the check on `Core` (no route can), and `integration_every_gated_ui_route_…` drives `POST sources` through the real UI server with a WebAuthn proof.
- **`mutations.toml`:** an entry per protection: the trust check, `env_clear`, the token kept out of argv, the output cap, ids only, fresh presence, the lock, the busy check, refused user info, the claimed name, and one key per credential.

## Fit with the project's rules

- No new crates or languages; `tokio::process` is already enabled.
- No PORTED.md rows: a new feature with no JavaScript source, so its doc comments say "No JS source: new with 1Password sources".
- Docs: README (use, threat model, limits), CHANGELOG, `docs/windows.md` (a machine-wide `op`), the web docs section, and this note.

## Open questions for the maintainer

1. Is daemon-initiated egress to 1Password acceptable as an opt-in feature?
2. Is a child process (`op`) acceptable, given the trust check? 1Password has no Rust SDK, and Connect needs two self-hosted containers.
3. Should syncing on its own exist, or must every change wait for a human?
4. One source, or several?

## Found along the way (not part of this feature)

- `Vault::prune_history` has no caller, so the pruning described in PLAN.md and the README never runs.
- The daemon's existing child processes (`setfacl`, `chmod +a`, `getent`, `dscl` in `listen.rs`) are found on `PATH` and inherit the daemon's environment.
- `watch` drops pending credential proposals, because it keeps only `request` and `session` items.
- The `kv` key table in `schema.rs` doesn't list the newer keys (`cred_proposals`, `browser_ca`, `companion_key`).
