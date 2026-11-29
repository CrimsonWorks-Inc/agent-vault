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
| Client identity | The pipe DACL grants data access to the enrolled user and instance creation to the daemon. The daemon checks the client token SID before parsing HTTP. |
| Server identity | The CLI checks the user SID of the connected pipe server process before sending HTTP, including a passphrase. It expects the service SID for a system install and its own SID for dev mode. The daemon requests the first pipe instance and fails startup if the name is taken. |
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

## Install

Download `install.ps1` from the [release page](https://github.com/CrimsonWorks-Inc/agent-vault/releases),
review it, and run it from a normal PowerShell. It downloads the archive and
checks SHA256SUMS. If GitHub CLI is available, it also verifies build
provenance. It requests UAC for setup and enrols your original Windows
account. The first elevated run depends on the integrity of the downloaded
installer and extracted binaries. Keep them in a directory you control and
verify the release before elevating. Add `-DryRun` to see the setup plan
without writing the install tree or registering the service.

For a manual install, verify the ZIP with `Get-FileHash -Algorithm SHA256`
against the matching SHA256SUMS entry. Extract it into a directory you trust.
Open an elevated PowerShell in that directory and run:

```powershell
& '.\bin\agent-vault.exe' system-setup install --user 'COMPUTER\username' --dry-run
& '.\bin\agent-vault.exe' system-setup install --user 'COMPUTER\username'
```

Replace `COMPUTER\username` with the output of `whoami` in the ordinary
PowerShell where you will use the CLI. Only one Windows SID is enrolled.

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
