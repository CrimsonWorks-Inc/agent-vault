Install or upgrade:

```sh
curl -fsSL https://github.com/CrimsonWorks-Inc/agent-vault/releases/latest/download/install.sh | sh
```

or with Homebrew: `brew install crimsonworks-inc/tap/agent-vault`, then `agent-vault setup`.

ioLite Browser (Apple Silicon), when this release carries it: `agent-vault browser install`, and `agent-vault browser upgrade` after upgrading the CLI (quit the browser first). It is checked and opens without asking, as the companion does. The cask is `brew install --cask crimsonworks-inc/tap/iolite-browser`.

The companion app (it lives in the notch, or the menu bar): `agent-vault companion install` once the CLI is installed, and `agent-vault companion upgrade` after upgrading it. The CLI fetches this release's `.dmg`, checks it, installs it and opens it, and macOS opens that copy without asking. The cask (`brew install --cask crimsonworks-inc/tap/agent-vault-companion`) and the `.dmg` below work too, but macOS blocks a downloaded copy until the app is notarized.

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

Each archive is listed in `SHA256SUMS` and has build provenance from this repository's release workflow:

```sh
gh attestation verify agent-vault-<version>-<target>.tar.gz --repo CrimsonWorks-Inc/agent-vault
```

What changed: see [CHANGELOG.md](https://github.com/CrimsonWorks-Inc/agent-vault/blob/main/CHANGELOG.md).
