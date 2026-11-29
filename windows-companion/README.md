# agent-vault companion for Windows

The companion puts agent-vault in the Windows notification area. Its tray mark
shows whether the vault is unlocked, locked, unreachable, or waiting for you.
Click it for pending requests, live sessions, and key health, in the order
used by the macOS companion. The detail rows and notifications use recorded
vault facts and omit the agent's stated reason.

The WPF app uses the CLI's JSON interface. It looks for
`%ProgramFiles%\agent-vault\bin\agent-vault.exe` first, then checks absolute
directories on PATH. It refreshes on watch events and every 15 seconds.
Approving, denying and unlocking open the vault in your browser, where
enrolled Windows Hello can be used via WebAuthn. The companion registers a
per-user Start menu shortcut for Windows notifications under
`com.iolitelabs.agentvault.companion`.

The companion offers session revocation, stopping or checking keys,
connecting supported agents, locking the vault, and a confirmed panic action.
Native Windows Hello signing and unlock, passphrase and credential entry,
vault installation, and backup and restore are outside this app. Use the
vault's existing flows for those tasks.

## Build and package

With the .NET 8 SDK on Windows, run from this directory.

```powershell
dotnet build AgentVault.Companion.sln --configuration Release -warnaserror
dotnet test Tests --configuration Release --no-build
dotnet publish App --configuration Release --runtime win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:DebugType=None -p:DebugSymbols=false --output publish
```

The core tests can also run directly with `dotnet test Tests` on macOS.
GitHub Actions uploads `agent-vault-companion-windows-x64`. The release archive
is named `agent-vault-companion-<version>-windows-x64.zip` and contains
`agent-vault-companion.exe` at its root.

## Windows 11 tester checklist

1. Install and set up the Windows agent-vault CLI and daemon. Store a test key
   and enroll Windows Hello in the vault UI if you plan to test WebAuthn.
2. Download the workflow artifact and run `agent-vault-companion.exe` from a
   stable local folder. Look for the mark under the tray overflow if Windows
   hides it. Click it and check the vault version and unlocked state. Use
   Win+B and the tray context menu to open the flyout by keyboard. Tab through
   the controls and use Escape to close it.
3. Lock the vault with **Lock the vault**. Check the locked tray status and
   notice. Open **Unlock in the vault…** and complete unlock in the browser.
   Stop and restart the daemon in a test setup. Check the unreachable and
   recovered states.
4. Have a connected agent request a session. Check the waiting badge and toast
   for the listed keys, methods, paths, and duration. In the flyout, expand the
   request and choose **Review in the vault…**. Approve or deny in the browser
   with the enrolled factor. An approved live session should appear in the
   flyout.
5. On disposable data, use **Revoke this session…**, **Check this key**,
   **Check that all keys still work**, and **Stop all use of this key…**.
   Verify the stopped key appears in the key list. In Settings, try connecting a
   supported agent with a local config. Check that **Panic: revoke everything…**
   has a confirmation, and exercise confirmation only in a disposable vault.
6. Turn **Show notifications** off and repeat a request. Turn it back on, then
   block notifications for agent-vault in Windows and verify that **Open
   Windows notification settings…** appears in the companion's Settings.
   Check the flyout in light and dark Windows app mode.
7. Enable **Start at login** and sign out and back in. Check the tray mark
   returns. Turn it off and repeat to verify the login entry was removed.

Windows CI renders the flyout from sample data and uploads a WPF preview of the
toast text alongside the actual Windows toast XML. It also attempts to capture
the native banner and records the runner's result. Step 4 verifies the banner
in the Windows 11 shell.
