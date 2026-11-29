param([Parameter(Mandatory)][string]$Archive)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$stage = Join-Path $env:RUNNER_TEMP ('agent-vault-smoke-' + [guid]::NewGuid())
Expand-Archive $Archive $stage
$cli = Join-Path $stage 'bin/agent-vault.exe'
$env:AGENT_VAULT_ALLOW_ROOT = '1'
$env:AGENT_VAULT_DIR = Join-Path $stage 'dev'
$env:AV_VAULT_DIR = $env:AGENT_VAULT_DIR
$env:AV_PIPE = '\\.\pipe\agent-vault-smoke-' + $PID
$env:AV_PORT = '17411'
$passphrase = [guid]::NewGuid().ToString()
$fixtureValue = [guid]::NewGuid().ToString()

function Invoke-Vault {
    param([string[]]$Arguments, [string[]]$Lines)
    $start = [System.Diagnostics.ProcessStartInfo]::new($script:cli)
    $start.UseShellExecute = $false
    $start.RedirectStandardInput = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    foreach ($arg in $Arguments) { $start.ArgumentList.Add($arg) }
    $process = [System.Diagnostics.Process]::Start($start)
    try {
        foreach ($line in $Lines) { $process.StandardInput.WriteLine($line) }
        $process.StandardInput.Close()
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        if (!$process.WaitForExit(30000)) {
            $process.Kill()
            throw "Timed out running agent-vault $($Arguments -join ' ')"
        }
        if ($process.ExitCode -ne 0) {
            # The fixture values and session output stay out of the runner log.
            throw "agent-vault $($Arguments -join ' ') failed ($($process.ExitCode))"
        }
        return $stdout.Result
    } finally { $process.Dispose() }
}

function Wait-Status {
    for ($i = 0; $i -lt 30; ++$i) {
        try { return (Invoke-Vault @('--json','status') | ConvertFrom-Json) }
        catch { Start-Sleep -Milliseconds 300 }
    }
    throw 'The CLI could not authenticate to the control pipe'
}

$upstream = Start-Job -ArgumentList $fixtureValue -ScriptBlock {
    param($fixtureValue)
    $listener = [System.Net.HttpListener]::new()
    $listener.Prefixes.Add('http://127.0.0.1:17414/')
    try {
        $listener.Start()
        $request = $listener.GetContext()
        $ok = $request.Request.Url.AbsolutePath -eq '/probe' -and $request.Request.Headers['x-smoke'] -eq $fixtureValue
        $request.Response.StatusCode = if ($ok) { 200 } else { 403 }
        $bytes = [System.Text.Encoding]::UTF8.GetBytes('vault-smoke')
        $request.Response.OutputStream.Write($bytes)
        $request.Response.Close()
        if (!$ok) { throw 'The test upstream did not receive the expected header' }
    } finally { $listener.Close() }
}
$daemon = Start-Process (Join-Path $stage 'bin/agent-vault-daemon.exe') -PassThru -RedirectStandardError "$stage/daemon.err" -RedirectStandardOutput "$stage/daemon.out"
try {
    $null = Wait-Status
    $null = Invoke-Vault @('passphrase','set') @($passphrase,$passphrase)
    $null = Invoke-Vault @('--json','cred','add','smoke','--host','127.0.0.1:17414','--scheme','http','--site','header:x-smoke') @($fixtureValue,$passphrase)
    $session = Invoke-Vault @('--json','session','create','--cred','smoke','--methods','GET','--paths','/probe') @($passphrase) | ConvertFrom-Json
    $grant = $session.grants[0]
    if (!$grant.placeholder) { throw 'The session did not issue a placeholder' }
    $response = Invoke-WebRequest 'http://127.0.0.1:17411/p/smoke/probe' -Headers @{'x-smoke'=$grant.placeholder}
    if ($response.Content -ne 'vault-smoke') { throw 'The gateway response did not match the fixture' }
    $browser = Invoke-RestMethod 'http://127.0.0.1:7413/iolite.json'
    if (!$browser.ca_der_base64 -or $browser.proxy -ne 'http://127.0.0.1:7413') { throw 'Browser discovery did not return the expected proxy and CA' }
    Write-Host 'Dev control pipe, passphrase, credential, session, gateway and browser discovery passed'
} finally {
    if (!$daemon.HasExited) { Stop-Process -Id $daemon.Id -Force }
    $daemon.WaitForExit()
    Remove-Job $upstream -Force
}

Remove-Item Env:AGENT_VAULT_DIR,Env:AV_VAULT_DIR,Env:AV_PIPE,Env:AV_PORT
$user = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
$program = "$env:ProgramFiles/agent-vault"
$vault = "$env:ProgramData/agent-vault/vault"
try {
    $null = Invoke-Vault @('system-setup','install','--user',$user,'--dry-run')
    & $cli system-setup install --user $user
    if ($LASTEXITCODE -ne 0) { throw 'The privileged setup failed' }
    $service = Get-CimInstance Win32_Service -Filter "Name = 'agent-vault'"
    if ($service.StartName -ne 'NT SERVICE\agent-vault' -or $service.State -ne 'Running') { throw 'The SCM did not start the virtual account service' }
    $script:cli = "$program/bin/agent-vault.exe"
    $null = Wait-Status
    if ((Get-Acl $program).Owner -notmatch 'Administrators$') { throw 'Administrators do not own the installed tree' }

    # SYSTEM reads the vault ACL without taking ownership or modifying it.
    $testUser = 'av-smoke-other'
    $testPassword = [guid]::NewGuid().ToString() + 'aA0!'
    $securePassword = ConvertTo-SecureString $testPassword -AsPlainText -Force
    New-LocalUser -Name $testUser -Password $securePassword | Out-Null
    try {
        $credential = [pscredential]::new("$env:COMPUTERNAME\$testUser", $securePassword)
        $probe = @'
try {
    [void][System.IO.Directory]::GetFileSystemEntries("$env:ProgramData/agent-vault/vault")
    exit 1
} catch [System.UnauthorizedAccessException] {
    exit 0
} catch {
    exit 2
}
'@
        $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($probe))
        $check = Start-Process "$env:SystemRoot/System32/WindowsPowerShell/v1.0/powershell.exe" -Credential $credential -WorkingDirectory $env:SystemRoot -ArgumentList '-NoProfile','-EncodedCommand',$encoded -Wait -PassThru
        if ($check.ExitCode -ne 0) { throw "Standard-user vault denial failed ($($check.ExitCode))" }
    } finally { Remove-LocalUser -Name $testUser }
    Write-Host 'SCM service, installed CLI and standard-user vault denial passed'
} finally {
    & "$stage/bin/agent-vault.exe" system-setup uninstall
    Remove-Item -Recurse -Force $stage
}
