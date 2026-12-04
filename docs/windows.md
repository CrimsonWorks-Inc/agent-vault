# agent-vault on Windows

The x64 Windows release is `agent-vault-<version>-x86_64-pc-windows-msvc.zip`.
It contains the CLI and daemon. The control HTTP API and CLI JSON protocol
are shared with macOS and Linux.

| Boundary | Windows implementation |
| --- | --- |
| Daemon identity | The Service Control Manager runs `agent-vault` as `NT SERVICE\agent-vault`. |
| System vault | `%ProgramData%\agent-vault\vault` has a protected, inheritable DACL for the service SID and SYSTEM. |
| Dev vault | The default is `%LOCALAPPDATA%\agent-vault`. Its DACL limits access to the current user and SYSTEM. |
| Control | The local named pipe `\\.\pipe\agent-vault` carries the same HTTP requests. Set `AV_PIPE` on both sides to use another local pipe name. |
| Client identity | The pipe DACL grants data access to the enrolled user and instance creation to the daemon. The daemon checks the effective client token attached to the first pipe read before parsing HTTP. Clients send an identification-only token. A privileged process already impersonating the enrolled user can still authenticate as that user. |
| Server identity | The CLI reads the owner SID from the connected pipe handle before sending HTTP, including a passphrase. It requires the service SID when a system install exists and its own SID otherwise. The enrolled user gets permission to query that pipe descriptor. The daemon requests the first pipe instance and fails startup if the name is taken. |
| Install tree | Administrators own `%ProgramFiles%\agent-vault`. Users have read and execute access. |
| Memory and crashes | The daemon attempts to lock the master key with `VirtualLock`. It sets process error-mode flags and requests a per-user Windows Error Reporting exclusion. Both measures are best effort. |

The gateway, MCP, web UI and browser proxy use their existing loopback
interfaces. The ioLite Browser proxy responds at
`http://127.0.0.1:7413/iolite.json` unless you change `AV_BROWSER_PORT`.

Administrators and SYSTEM are trusted, as root is on Unix. An administrator
can take ownership, change the vault DACL, and inspect daemon memory. Windows
crash dump policy and administrators with debugging privileges can still
capture memory. Dev mode trusts every process under your account. An
unrelated user that creates the pipe first can prevent startup. In dev mode,
another process already running as your account has the same server SID.
The first passphrase must be set before giving an agent access to the vault.

The daemon requests local-only pipe mode. The Windows test attempts a
loopback SMB open against both a permissive control pipe and the production
configuration. CI requires that the permissive control open successfully
and that the production pipe refuse the same kind of open. On a local
machine without working loopback SMB, the library test can verify only
the production pipe creation setting.

Windows can persist per-user environment variables through `HKCU\Environment`.
Clear unexpected `AGENT_VAULT_DIR` and `AV_PIPE` values before opening a new
shell. These variables can redirect local paths and select another local
pipe. When a system install exists, the CLI still requires the service
owner SID on the connected pipe, even if both variables are set. In dev
mode, an ordinary user process can create a pipe with the expected owner.

The service starts automatically at boot. Windows SCM retries unexpected
process failures with increasing delays. The daemon retries failed pipe
accepts while retaining a handle to the pipe name and exits if recovery
keeps failing. A restart starts the vault in its normal recorded state.
Use an elevated PowerShell to start or restart the service manually.
`Get-Service agent-vault` reports whether it is running. A squatter may
still prevent it from binding after a service stop or process exit.

## Install

Download `install.ps1` from the [release page](https://github.com/CrimsonWorks-Inc/agent-vault/releases),
review it, and run it from a normal PowerShell. It downloads the archive and
checks SHA256SUMS. If GitHub CLI is available, it also verifies build
provenance. It requests UAC for setup and enrols your original Windows
account. The first elevated run depends on the integrity of the downloaded
installer and extracted binaries. Keep them in a directory you control and
verify the release before elevating. A DLL planted next to an elevated
executable can abuse Windows DLL search. The Windows CLI links with
`/DEPENDENTLOADFLAG:0x800` so the loader resolves its static dependencies
from System32. This does not secure the downloaded executables themselves
or every dynamic DLL load. For elevation on a shared account, use the
manual install from a directory writable only by administrators. The
published binaries are unsigned. SmartScreen may prompt, and Authenticode
signing is planned separately. Add `-DryRun` to see the setup plan
without writing the install tree or registering the service.

For a manual install, verify the ZIP with `Get-FileHash -Algorithm SHA256`
against the matching SHA256SUMS entry. Extract it into an administrator-only directory.
Open an elevated PowerShell in that directory and run:

```powershell
& '.\bin\agent-vault.exe' system-setup install --user 'COMPUTER\username' --dry-run
& '.\bin\agent-vault.exe' system-setup install --user 'COMPUTER\username'
```

Replace `COMPUTER\username` with the output of `whoami` in the ordinary
PowerShell where you will use the CLI. Only one Windows SID is enrolled.

## Upgrade or reinstall

Use the newly extracted, verified release outside the installed directory.
Run `& '.\bin\agent-vault.exe' upgrade` in an elevated PowerShell. From a
normal shell it prints the exact elevated setup command. Running
`system-setup install` again from the extracted release is equivalent. Setup
stages both binaries inside the protected install tree, stops the service,
swaps the binary directory, and starts the service. It restores the old
binaries if the new service fails to start. The service port, enrolled SID
and vault are preserved. Sessions may be interrupted while it restarts.

After uninstall, run setup with the intended enrolled account. Setup
reuses a retained vault whose directory security still matches the
installer's protected layout. It refuses an untrusted existing directory.
If Windows holds a binary open, close the installed CLI and retry from the
extracted release. If setup reports rollback failed, keep the recovery
directory named in the error for an administrator to inspect.

## Install the companion and ioLite Browser

`agent-vault companion install` and `agent-vault browser install` install the
apps from this CLI's own release. `upgrade` replaces a copy whose installed
version is older than this CLI. `open`
starts the installed app. The command names and flags are the same as on
macOS, including `--no-open`. These commands are for 64-bit Windows. Linux
still refuses them.

Both apps install for the current user, with no administrator prompt:

| App | Location |
| --- | --- |
| Companion | `%LOCALAPPDATA%\Programs\agent-vault companion\agent-vault-companion.exe` |
| ioLite Browser | `%LOCALAPPDATA%\Programs\ioLite Browser\` |

The CLI resolves LocalAppData through the known-folder API. Setting
`LOCALAPPDATA` in the process environment does not redirect the install.

The download is `agent-vault-companion-<version>-windows-x64.zip` or
`iolite-browser-<version>-windows-x64.zip` from
`https://github.com/CrimsonWorks-Inc/agent-vault/releases/download/v<version>/`,
plus that release's `SHA256SUMS`. `<version>` is this CLI's version. The
install is refused unless `SHA256SUMS` lists that exact file name once, with
a matching digest. When `gh` is on `PATH`, the CLI also runs
`gh attestation verify <file> --repo CrimsonWorks-Inc/agent-vault` and
refuses a failed check.

The ZIP is extracted into a new directory beside the destination, then moved
into place with a rename. If that move fails, the previous copy is put back.
An entry is refused when its name is absolute, contains `..`, is a drive or
UNC path, is a symlink or reparse point, or lands outside the app's layout.
The archive's total size and entry count are capped. The companion ZIP has
`agent-vault-companion.exe` at its root, and that file's version must be this
CLI's version. The browser ZIP has one top-level `ioLite Browser` folder
containing `ioLite Browser.exe` and `release.json`, whose
`agentVaultRelease` must be this CLI's version.

`companion upgrade` closes a running companion and opens it again.
`browser upgrade` does not close ioLite Browser. Quit it first, then run the
command again. `open` starts the app in its own process, without the CLI's
console. `--no-open` installs without starting the app. A companion that was
already running is still opened after an upgrade, so the tray icon comes back.

The companion and browser ZIPs are unsigned. SmartScreen may warn the first
time Windows opens them, because they have no Authenticode signature.
Authenticode signing is planned separately. The SHA256SUMS digest and the
build provenance are the check that the file is the one this release
published.

### Per-user install limits

Any software running as your Windows user, including an agent, can write to
these install folders and replace the apps directly. The checksum and
available build provenance protect against a tampered download. Treat these
apps as user-writable when running agents or other software under the same
account. A possible future system-wide install under Program Files could
require administrator access to replace the apps.

## The 1Password CLI for a source

A 1Password source runs `op.exe` as `NT SERVICE\agent-vault`. Before every
run the daemon checks the file and every folder above it, up to the drive
root: the owner must be Administrators, SYSTEM or TrustedInstaller, and no
other account may write, delete, take ownership of or change the DACL of any
of them. It refuses rather than warns.

winget's default per-user install (under `%LOCALAPPDATA%\Microsoft\WinGet`)
is owned by your account, so it is refused. Install `op` for the machine from
an elevated PowerShell instead:

```powershell
winget install AgileBits.1Password.CLI --scope machine
```

winget puts it under `%ProgramFiles%\WinGet\Packages` with a link in
`%ProgramFiles%\WinGet\Links`; the daemon follows the link to the real file.
The daemon looks there and in `%ProgramFiles%\1Password CLI` (never on
`PATH`). `agent-vault source add 1password --vault <name>` and the Sources
page use the `op` it finds, or, when there is none, show the command above.
You can also give the path with `--op`; a path on a network share is
refused. `op`'s own settings live in
`%ProgramData%\agent-vault\vault\onepassword`, which only the service can
write.

## Windows 11 checklist

1. Install as above and close the elevated shell. `Get-Service agent-vault`
   should report `Running`. In an ordinary PowerShell, set
   `$av = "$env:ProgramFiles\agent-vault\bin\agent-vault.exe"`, then run
   `& $av --json status`. It should return the daemon's JSON status.
2. Run `& $av passphrase set`. Enter and confirm a passphrase at the hidden
   prompts. The CLI should report that the passphrase was set.
3. Run `& $av cred add gh --kind github` and enter a disposable GitHub
   test credential with read access to your profile. The CLI should confirm
   the slug without printing the credential.
4. Run `$session = (& $av --json session create --cred gh --methods GET --paths /user) | ConvertFrom-Json`.
   The result should contain a session ID and a grant under `$session.data`.
   Give the agent only the URL and placeholder from
   `$session.data.grants[0]`.
5. From an agent client or a second shell, request `GET /p/gh/user` at
   `http://127.0.0.1:7411` with `Authorization: Bearer <placeholder>`.
   It should receive the GitHub profile. Request a different path and
   confirm that the gateway denies it.
6. Run `& $av lock`. The same request should be refused. Run
   `& $av unlock`, enter the passphrase, and repeat the request. A live
   session should work again.
7. Run `Invoke-RestMethod http://127.0.0.1:7413/iolite.json`. Expect a
   proxy URL, CA certificate and SPKI hash. Try listing
   `$env:ProgramData\agent-vault\vault` as a standard user and expect
   access to be denied.
8. In an elevated PowerShell, run
   `& '.\bin\agent-vault.exe' system-setup uninstall` from the extracted
   ZIP. The service and installed binaries should be removed. Vault files
   are retained. An administrator who changes ownership and permissions can
   remove them separately.
