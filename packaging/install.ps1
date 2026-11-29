param(
    [ValidatePattern('^v[0-9]+\.[0-9]+\.[0-9]+(-[a-zA-Z0-9.-]+)?$')]
    [string]$Version,
    [string]$User = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name,
    [switch]$DryRun
)
$ErrorActionPreference = 'Stop'
$repo = 'CrimsonWorks-Inc/agent-vault'
if (!$Version) {
    $Version = (Invoke-RestMethod "https://api.github.com/repos/$repo/releases/latest").tag_name
}
if ($Version -notmatch '^v[0-9]+\.[0-9]+\.[0-9]+(-[a-zA-Z0-9.-]+)?$') {
    throw 'The release tag is invalid'
}
$name = "agent-vault-$($Version.Substring(1))-x86_64-pc-windows-msvc.zip"
$release = "https://github.com/$repo/releases/download/$Version"
$stage = Join-Path ([System.IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())
try {
    New-Item -ItemType Directory $stage | Out-Null
    $archive = Join-Path $stage $name
    $sums = Join-Path $stage 'SHA256SUMS'
    Invoke-WebRequest "$release/$name" -OutFile $archive
    Invoke-WebRequest "$release/SHA256SUMS" -OutFile $sums
    $entry = @(Get-Content $sums | Where-Object { $_ -match "^[0-9a-fA-F]{64} [ *]$([regex]::Escape($name))$" })
    if ($entry.Count -ne 1 -or (Get-FileHash $archive -Algorithm SHA256).Hash -ne $entry[0].Substring(0, 64)) {
        throw "SHA256 verification failed for $name"
    }
    if (Get-Command gh -ErrorAction SilentlyContinue) {
        & gh attestation verify $archive --repo $repo
        if ($LASTEXITCODE -ne 0) { throw "Build provenance verification failed for $name" }
    }
    Expand-Archive $archive (Join-Path $stage 'install')
    $cli = Join-Path $stage 'install/bin/agent-vault.exe'
    if ($DryRun) {
        & $cli system-setup install --user $User --dry-run
        if ($LASTEXITCODE -ne 0) { throw 'Setup dry run failed' }
    } else {
        if ($User -match '["\r\n]') { throw 'The enrolled account name is invalid' }
        $setup = Start-Process $cli -Verb RunAs -Wait -PassThru -ArgumentList ('system-setup install --user "{0}"' -f $User)
        if ($setup.ExitCode -ne 0) { throw "Setup exited with code $($setup.ExitCode)" }
        Write-Host 'From an ordinary PowerShell, run this before connecting an agent:'
        Write-Host '& "$env:ProgramFiles\agent-vault\bin\agent-vault.exe" passphrase set'
    }
} finally {
    if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }
}
