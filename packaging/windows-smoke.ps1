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
try {
    $null = Invoke-Vault @('system-setup','install','--user',$user,'--dry-run')
    & $cli system-setup install --user $user
    if ($LASTEXITCODE -ne 0) { throw 'The privileged setup failed' }
    (Get-Service agent-vault).WaitForStatus('Running', [TimeSpan]::FromSeconds(20))
    $service = Get-CimInstance Win32_Service -Filter "Name = 'agent-vault'"
    if ($service.StartName -ne 'NT SERVICE\agent-vault' -or $service.State -ne 'Running') { throw 'The SCM did not start the virtual account service' }
    if ((Get-Acl $program).Owner -notmatch 'Administrators$') { throw 'Administrators do not own the installed tree' }

    $dataVault = "$env:ProgramData/agent-vault/vault"
    try {
        $owner = (Get-Acl -LiteralPath $dataVault -ErrorAction Stop).Owner
        Write-Host "The protected vault owner is $owner"
    } catch {
        Write-Host 'The elevated shell cannot read the protected vault owner using Get-Acl'
    }
    $initialVault = (Get-Item -LiteralPath $dataVault -Force).CreationTimeUtc
    $badRelease = Join-Path $stage 'invalid-release'
    New-Item -ItemType Directory $badRelease | Out-Null
    Copy-Item $cli (Join-Path $badRelease 'agent-vault.exe')
    Set-Content (Join-Path $badRelease 'agent-vault-daemon.exe') 'invalid executable fixture'
    $beforeUpgrade = (Get-FileHash "$program/bin/agent-vault-daemon.exe").Hash
    & $cli system-setup install --from $badRelease
    if ($LASTEXITCODE -eq 0 -or (Get-Service agent-vault).Status -ne 'Running' -or
        (Get-FileHash "$program/bin/agent-vault-daemon.exe").Hash -ne $beforeUpgrade) {
        throw 'Failed upgrade did not restore the previous service and binaries'
    }
    & $cli upgrade
    if ($LASTEXITCODE -ne 0 -or (Get-Service agent-vault).Status -ne 'Running') { throw 'The elevated upgrade failed' }

    & $cli system-setup uninstall
    if ($LASTEXITCODE -ne 0) { throw 'Uninstall while retaining the vault failed' }
    & $cli system-setup install --user $user
    if ($LASTEXITCODE -ne 0 -or (Get-Service agent-vault).Status -ne 'Running') { throw 'Reinstall with a retained vault failed' }
    if ((Get-Item -LiteralPath $dataVault -Force).CreationTimeUtc -ne $initialVault) { throw 'Reinstall replaced the retained vault directory' }
    Write-Host 'Upgrade, uninstall and reinstall with the retained vault passed'

    # Use a real standard-user token without depending on a second desktop
    # session. The probe authenticates the pipe and asks Windows to open
    # both the vault and a protected binary with that token.
    if (!(Test-Path $env:AV_SMOKE_PROBE -PathType Leaf)) { throw 'The service isolation probe is missing' }
    function Invoke-ServiceProbe([switch]$Offline) {
        $start = [System.Diagnostics.ProcessStartInfo]::new($env:AV_SMOKE_PROBE)
        $start.UseShellExecute = $false
        $start.RedirectStandardInput = $true
        $start.RedirectStandardOutput = $true
        $start.Environment['AV_SMOKE_ACCOUNT'] = $user
        if ($Offline) { $start.Environment['AV_SMOKE_OFFLINE'] = '1' }
        $start.ArgumentList.Add('--ignored')
        $start.ArgumentList.Add('--exact')
        $start.ArgumentList.Add('peercred::windows_tests::the_installed_service_accepts_an_enrolled_user_who_cannot_read_the_vault')
        $probe = [System.Diagnostics.Process]::Start($start)
        try {
            $testOutput = $probe.StandardOutput.ReadToEndAsync()
            $probe.StandardInput.WriteLine($testPassword)
            $probe.StandardInput.Close()
            if (!$probe.WaitForExit(30000)) {
                $probe.Kill()
                throw 'The standard-user probe timed out'
            }
            $output = $testOutput.Result
            if ($probe.ExitCode -ne 0 -or $output -notmatch 'test result: ok\. 1 passed;') {
                Write-Host $output
                throw "The standard-user probe did not pass exactly one test ($($probe.ExitCode))"
            }
            if ($Offline) {
                if ($output -notmatch 'Get-Service agent-vault') {
                    throw 'The enrolled CLI did not print the service hint'
                }
            } elseif ($output -notmatch '"ok"\s*:\s*true') {
                throw 'The enrolled CLI did not return a successful JSON status'
            }
        } finally { $probe.Dispose() }
    }

    Invoke-ServiceProbe
    Stop-Service agent-vault
    Invoke-ServiceProbe -Offline
    Write-Host 'SCM service, enrolled standard-user control and vault DACL passed'
} finally {
    & "$stage/bin/agent-vault.exe" system-setup uninstall
    Remove-LocalUser -Name $testUser
    Remove-Item -Recurse -Force $stage
}
