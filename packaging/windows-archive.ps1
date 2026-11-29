param(
    [Parameter(Mandatory)][string]$Version,
    [string]$Profile = 'release',
    [string]$Target = 'x86_64-pc-windows-msvc'
)
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path $PSScriptRoot)
$name = "agent-vault-$Version-$Target"
$stage = "dist/$name"
New-Item -ItemType Directory -Force "$stage/bin" | Out-Null
Copy-Item "rust/target/$Target/$Profile/agent-vault.exe" "$stage/bin/"
Copy-Item "rust/target/$Target/$Profile/agent-vault-daemon.exe" "$stage/bin/"
Copy-Item LICENSE "$stage/"
Copy-Item packaging/INSTALL-windows.txt "$stage/INSTALL.txt"
Compress-Archive -Force -Path "$stage/bin","$stage/LICENSE","$stage/INSTALL.txt" -DestinationPath "dist/$name.zip"
