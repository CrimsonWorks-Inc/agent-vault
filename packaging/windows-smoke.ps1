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

# The regular CLI requires a terminal when it needs a new confirmation
# window. Open the existing control API window with this ephemeral fixture
# passphrase so the subsequent credential value can still come from stdin.
function Confirm-SmokePresence {
    $name = $env:AV_PIPE.Substring('\\.\pipe\'.Length)
    $pipe = [System.IO.Pipes.NamedPipeClientStream]::new(
        '.', $name, [System.IO.Pipes.PipeDirection]::InOut,
        [System.IO.Pipes.PipeOptions]::None,
        [System.Security.Principal.TokenImpersonationLevel]::Identification)
    try {
        $pipe.Connect(5000)
        $body = @{passphrase = $script:passphrase} | ConvertTo-Json -Compress
        $length = [System.Text.Encoding]::UTF8.GetByteCount($body)
        $request = [System.Text.Encoding]::UTF8.GetBytes("POST /v1/presence/window HTTP/1.1`r`nHost: localhost`r`nContent-Type: application/json`r`nContent-Length: $length`r`nConnection: close`r`n`r`n$body")
        $pipe.Write($request, 0, $request.Length)
        $reader = [System.IO.StreamReader]::new($pipe)
        try {
            if ($reader.ReadLine() -notmatch '^HTTP/1\.1 200 ') { throw 'The fixture confirmation was refused' }
        } finally { $reader.Dispose() }
    } finally { $pipe.Dispose() }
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
        $request.Response.ContentType = 'text/plain'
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
    Confirm-SmokePresence
    $null = Invoke-Vault @('--json','cred','add','smoke','--host','127.0.0.1:17414','--scheme','http','--site','header:x-smoke') @($fixtureValue)
    $session = Invoke-Vault @('--json','session','create','--cred','smoke','--methods','GET','--paths','/probe') | ConvertFrom-Json
    $grant = $session.data.grants[0]
    if (!$grant.placeholder) { throw 'The session did not issue a placeholder' }
    $response = Invoke-WebRequest 'http://127.0.0.1:17411/p/smoke/probe' -Headers @{'x-smoke'=$grant.placeholder}
    if ($response.Content -ne 'vault-smoke') { throw 'The gateway response did not match the fixture' }
    $browser = Invoke-RestMethod 'http://127.0.0.1:7413/iolite.json'
    if (!$browser.ca_der_base64 -or $browser.proxy -ne 'http://127.0.0.1:7413') { throw 'Browser discovery did not return the expected proxy and CA' }
    Write-Host 'Dev control pipe, passphrase, credential, session, gateway and browser discovery passed'
} catch {
    # Startup diagnostics have no request bodies or credential values.
    if (Test-Path "$stage/daemon.err") { Get-Content "$stage/daemon.err" }
    throw
} finally {
    if (!$daemon.HasExited) { Stop-Process -Id $daemon.Id -Force }
    $daemon.WaitForExit()
    Remove-Job $upstream -Force
}

Remove-Item Env:AGENT_VAULT_DIR,Env:AV_VAULT_DIR,Env:AV_PIPE,Env:AV_PORT
$program = "$env:ProgramFiles/agent-vault"
$testUser = 'av-smoke-enrolled'
$user = "$env:COMPUTERNAME\$testUser"
$testPassword = [guid]::NewGuid().ToString() + 'aA0!'
$securePassword = ConvertTo-SecureString $testPassword -AsPlainText -Force
$account = New-LocalUser -Name $testUser -Password $securePassword
$members = Get-LocalGroupMember -SID 'S-1-5-32-545'
if ($account.SID -notin $members.SID) {
    Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $user
}
$powershell = "$env:SystemRoot/System32/WindowsPowerShell/v1.0/powershell.exe"
function Invoke-ScheduledProbe {
    param([string]$Name, [hashtable]$Identity, [string]$Script)
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($Script))
    $action = New-ScheduledTaskAction -Execute $powershell -Argument "-NoProfile -EncodedCommand $encoded"
    Register-ScheduledTask -TaskName $Name -Action $action @Identity | Out-Null
    try {
        $before = (Get-ScheduledTaskInfo -TaskName $Name).LastRunTime
        Start-ScheduledTask -TaskName $Name
        for ($i = 0; $i -lt 150; $i++) {
            Start-Sleep -Milliseconds 200
            $info = Get-ScheduledTaskInfo -TaskName $Name
            if ($info.LastRunTime -gt $before -and (Get-ScheduledTask -TaskName $Name).State -eq 'Ready') {
                if ($info.LastTaskResult -ne 0) { throw "$Name failed ($($info.LastTaskResult))" }
                return
            }
        }
        throw "$Name did not finish"
    } finally { Unregister-ScheduledTask -TaskName $Name -Confirm:$false }
}

try {
    $null = Invoke-Vault @('system-setup','install','--user',$user,'--dry-run')
    & $cli system-setup install --user $user
    if ($LASTEXITCODE -ne 0) { throw 'The privileged setup failed' }
    (Get-Service agent-vault).WaitForStatus('Running', [TimeSpan]::FromSeconds(20))
    $service = Get-CimInstance Win32_Service -Filter "Name = 'agent-vault'"
    if ($service.StartName -ne 'NT SERVICE\agent-vault' -or $service.State -ne 'Running') { throw 'The SCM did not start the virtual account service' }
    if ((Get-Acl $program).Owner -notmatch 'Administrators$') { throw 'Administrators do not own the installed tree' }

    # Standard enrolled user can authenticate the service while the vault
    # directory remains inaccessible to the same token.
    $probe = @'
$env:AGENT_VAULT_ALLOW_ROOT = $null
$identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [System.Security.Principal.WindowsPrincipal]::new($identity)
if ($principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)) { exit 4 }
$cli = "$env:ProgramFiles/agent-vault/bin/agent-vault.exe"
$result = & $cli --json status
if ($LASTEXITCODE -ne 0) { exit 3 }
try {
    $file = [System.IO.File]::Open($cli, 'Open', 'Write')
    $file.Dispose()
    exit 6
} catch [System.UnauthorizedAccessException] {
    # Expected for a binary in the privileged install tree.
}
try {
    $status = ConvertFrom-Json ($result -join "`n") -ErrorAction Stop
    if (!$status.ok) { exit 5 }
    [void][System.IO.Directory]::GetFileSystemEntries("$env:ProgramData/agent-vault/vault")
    exit 1
} catch [System.UnauthorizedAccessException] {
    exit 0
} catch {
    exit 2
}
'@
    # A full local logon gives the probe an actual standard-user token.
    # Direct process launch can be unavailable in a runner service session.
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($probe))
    $start = [System.Diagnostics.ProcessStartInfo]::new($powershell)
    $start.UseShellExecute = $false
    $start.WorkingDirectory = $env:SystemRoot
    $start.UserName = $testUser
    $start.Domain = $env:COMPUTERNAME
    $start.Password = $securePassword
    $start.ArgumentList.Add('-NoProfile')
    $start.ArgumentList.Add('-EncodedCommand')
    $start.ArgumentList.Add($encoded)
    $check = $null
    try { $check = [System.Diagnostics.Process]::Start($start) }
    catch { Write-Host 'Direct alternate-user launch is unavailable, using Task Scheduler' }
    if ($check) {
        try {
            if (!$check.WaitForExit(30000)) {
                $check.Kill()
                throw 'The standard-user probe timed out'
            }
            if ($check.ExitCode -ne 0) { throw "Standard-user probe failed ($($check.ExitCode))" }
        } finally { $check.Dispose() }
    } else {
        Invoke-ScheduledProbe 'agent-vault-smoke-standard-user' @{
            User = $user
            Password = $testPassword
            RunLevel = 'Limited'
        } $probe
    }

    # Read the vault DACL as SYSTEM without taking ownership or rewriting it.
    $aclProbe = @'
$ErrorActionPreference = 'Stop'
$acl = Get-Acl "$env:ProgramData/agent-vault/vault"
$service = [System.Security.Principal.NTAccount]::new('NT SERVICE\agent-vault')
$sid = $service.Translate([System.Security.Principal.SecurityIdentifier]).Value
$rules = @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))
if (!$acl.AreAccessRulesProtected -or $rules.Count -ne 2) { exit 1 }
if (@($rules | Where-Object { $_.IdentityReference.Value -notin @('S-1-5-18', $sid) -or $_.AccessControlType -ne 'Allow' }).Count) { exit 2 }
exit 0
'@
    $system = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    Invoke-ScheduledProbe 'agent-vault-smoke-acl' @{Principal = $system} $aclProbe
    Write-Host 'SCM service, enrolled standard-user control and vault DACL passed'
} finally {
    & "$stage/bin/agent-vault.exe" system-setup uninstall
    Remove-LocalUser -Name $testUser
    Remove-Item -Recurse -Force $stage
}
