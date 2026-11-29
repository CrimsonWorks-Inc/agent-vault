# agent-vault companion for Windows

The companion puts agent-vault in the Windows notification area. Its tray badge
shows an access request count, a lock, a warning, or a check mark. Open the
flyout to see what is waiting, which sessions are active, and which keys need
attention. Open a card for details and choose **Back** to return. The flyout
and notifications use recorded vault facts and omit the agent's stated reason.

The app uses the same CLI JSON interface and section order as the macOS
companion. It prefers the administrator-owned install in
`%ProgramFiles%\agent-vault\bin` and accepts PATH copies only if the file
and its folder pass the same Windows ownership and write-permission check.
Settings shows the CLI path. The CLI runs with a fixed environment and its
children close with the companion. A live watch and a 15-second refresh keep
the view current.

Revocation, key checks and quarantine, agent connection, lock, and panic use
the local CLI. Approval, denial, and unlock take you to the vault in the
browser. The browser can use an enrolled Windows Hello authenticator through
WebAuthn. Native Hello signing, credential and passphrase entry, and backup and
restore stay outside the companion.

## Build and package

Run these commands in this directory with the .NET 10 SDK.

```powershell
dotnet build AgentVault.Companion.sln --configuration Release -warnaserror
dotnet test Tests --configuration Release --no-build
dotnet publish App --configuration Release --runtime win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:DebugType=None -p:DebugSymbols=false --output publish
```

Core tests also run with `dotnet test Tests` on macOS. The Windows workflow
uploads the single-file executable and captures the real flyout in light and
dark mode. It checks that the entire footer fits. The release archive uses
`agent-vault-companion-<version>-windows-x64.zip` with the executable at
its root. Pass `-p:Version=<version>` to publish a tagged release.

## Windows 11 tester checklist

Use a fresh Windows 11 test VM or an expendable PC for the full checklist.
The panic test ends all sessions and denies pending requests. Keep your
regular vault and working credentials out of this test.

1. **Install agent-vault.** On the [agent-vault releases page](https://github.com/CrimsonWorks-Inc/agent-vault/releases),
   expand **Assets** and download the Windows `install.ps1`. If the Windows
   assets are still in review, obtain the Windows CLI ZIP from the test
   coordinator and follow the [manual Windows installation instructions](https://github.com/CrimsonWorks-Inc/agent-vault/blob/windows-parity/docs/windows.md#install).
   Open PowerShell from Start and run the downloaded script from the Downloads folder.
   If you used the manual installation, start at `Get-Service`.

   ```powershell
   cd "$env:USERPROFILE\Downloads"
   powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1
   Get-Service agent-vault
   $av = "$env:ProgramFiles\agent-vault\bin\agent-vault.exe"
   & $av passphrase set
   ```

   Windows can block scripts by default. This command allows the official installer
   in that PowerShell process only and leaves your execution policy unchanged.
   Accept the Windows setup prompt for the installer and choose a test
   passphrase at the hidden prompts. **Pass** if the service reports
   `Running` and the passphrase is accepted.

2. **Download the companion.** Sign in to GitHub and open the
   [Windows companion workflow](https://github.com/CrimsonWorks-Inc/agent-vault/actions/workflows/companion-windows.yml).
   Choose the green run for the branch you are testing. At the bottom of the
   run summary, choose **agent-vault-companion-windows-x64** under **Artifacts**.
   In File Explorer, right-click the downloaded ZIP and choose **Extract All**.
   Move the extracted executable to a permanent folder before running it.
   For a trusted build you obtained from that workflow, SmartScreen may require
   **More info**, then **Run anyway** if your organization allows it.

3. **Open the tray and enroll Hello.** Check the hidden icons under the
   notification-area arrow if you do not see the mark. Click it and select
   **Open the vault…**. On the web UI Overview, find the authenticator setup
   and choose the Windows Hello option when the browser asks. Follow Windows'
   prompt for a PIN, fingerprint, or face. In the web UI Settings, enable
   authenticator unlock if your browser supports it. Add a test key called
   `github-test` in the Credentials page using a disposable GitHub credential
   with access to read your profile.
   **Pass** if the companion shows an unlocked vault, the key is listed, and
   the web UI confirms enrollment.

4. **Test keyboard and accessibility.** Press Win+B, use the arrow keys to
   reach the companion, and try Enter. Also try Shift+F10 and choose
   **Open agent-vault companion**. Inside, use Tab and Enter to visit a card
   and use **Back**, Settings, and Refresh. Press Escape or click outside
   to dismiss. Repeat with Narrator (Win+Ctrl+Enter), a contrast theme
   (Settings → Accessibility → Contrast themes), dark app mode
   (Settings → Personalization → Colors), and 150% scale
   (Settings → System → Display). If you have another display, check the
   window stays next to the taskbar's notification area when the pointer is
   on either screen. **Pass** if control names are announced, focus stays
   on its row across a refresh, and the full Panic button remains visible.

5. **Check locking and recovery.** Choose **Lock the vault**. Then select
   **Unlock in the vault…** and complete unlock in the browser. To simulate
   an outage, open **Services** from Start, right-click **agent-vault**, and
   choose **Stop**. Use Refresh in the flyout. In Services, choose **Start**
   and refresh again. **Pass** if the lock and warning badges match the
   displayed state and the connected view returns after restart.

6. **Ask for access and review it.** Open companion Settings (gear icon)
   and use **Connect** for your installed Codex, Claude Code, Cursor, or
   Gemini CLI, then restart that client. Ask the client:
   “Use vault_request_session to request one hour of GET access to /user on
   github-test. Wait for me to review it.” Open **Waiting**, select the
   request, and choose **Review in the vault…**. Approve in the browser
   using your enrolled authenticator. Request again and try denying it.
   **Pass** if the tray shows a waiting count, the toast names the key,
   methods, path and duration, and approval adds a live session. The
   companion request details and toast should omit the agent's reason.

7. **Check the brakes on test data.** Open **Keys**, select the test key,
   and choose **Check this key**. While a slow check is running, try
   **Lock the vault**, or go to **Sessions** and select **Revoke this
   session…**. Confirm from the flyout. Try **Stop all use of this key…**.
   Once stopped, the key should offer **Allow this key again in the vault…**.
   Choose **Panic: revoke everything…**, cancel once, then confirm in the
   disposable vault. **Pass** if the first Panic leaves the vault unchanged,
   the confirmed Panic ends every test session, and the check never blocks
   the brakes.

8. **Check preferences and login.** Turn **Show notifications** off and
   repeat the session request. Turn it on, then block agent-vault notifications
   in Windows Settings → System → Notifications. The companion should show
   **Open Windows notification settings…**. Turn on **Start at login**, sign
   out and in, and look for the tray mark. Move the executable to another
   permanent folder and start it there once. Verify it starts from the new
   location at the next sign-in, then turn the option off.
   **Pass** if Windows and the app each honor their notification setting
   and the login preference follows the moved executable.

9. **Report the result.** Record the Windows version from `winver`, app
   build or artifact link, browser, theme, display scale, and the steps
   that passed or failed. If you attach screenshots, use test data and
   leave browser addresses and credentials out.

## Remove the companion

Choose **Quit companion** from the tray menu, then open PowerShell. These
commands remove its per-user preferences, startup value, and notification
registration. Delete the companion executable afterward.

```powershell
Remove-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'agent-vault-companion' -ErrorAction SilentlyContinue
Remove-Item 'HKCU:\Software\Classes\AppUserModelId\com.iolitelabs.agentvault.companion' -Recurse -ErrorAction SilentlyContinue
Remove-Item 'HKCU:\Software\Classes\CLSID\{E9A9420C-D013-4C43-803D-05D5D99A1B9E}' -Recurse -ErrorAction SilentlyContinue
Remove-Item 'HKCU:\Software\ioLite Labs\agent-vault-companion' -Recurse -ErrorAction SilentlyContinue
Remove-Item (Join-Path ([Environment]::GetFolderPath('Programs')) 'agent-vault companion.lnk') -ErrorAction SilentlyContinue
```

## Windows-specific gaps

The portable build is unsigned. Windows may show SmartScreen on first launch.
The default browser receives the one-time UI link through ShellExecute, and
its invocation may expose the link in its process arguments until the browser
consumes it. The self-contained bundle extracts its native runtime files to
the user's .NET bundle cache. Startup hooks are disabled. CI records whether
the hosted Windows shell exposed a native notification for capture.
