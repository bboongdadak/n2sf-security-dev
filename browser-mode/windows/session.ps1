# Temporary CurrentUser CA trust for the N2SF Browser Mode demo.
# Invoked from WSL browser.sh via Windows PowerShell. No system proxy or TLS bypass changes.
[CmdletBinding()]
param(
    [ValidateSet('Start','Recover','Status','Stop')][string]$Action = 'Start',
    [ValidatePattern('^[a-zA-Z0-9._-]+$')][string]$Distro,
    [ValidatePattern('^/[^\r\n]+$')][string]$ProjectPath,
    [ValidatePattern('^/[^\r\n]+$')][string]$PythonPath,
    [ValidatePattern('^/[^\r\n]+$')][string]$MitmdumpPath,
    [switch]$AcceptTemporaryUserTrust,
    [switch]$EnableTrackBDemo,
    [switch]$HybridReview,
    [ValidatePattern('^[a-zA-Z0-9._:/-]+$')][string]$ModelName = 'qwen3:4b-instruct-2507-q4_K_M'
)
$ErrorActionPreference = 'Stop'
$identityBytes = [Text.Encoding]::UTF8.GetBytes($Distro + ':' + $ProjectPath)
$sha = [Security.Cryptography.SHA256]::Create()
try { $scope = [BitConverter]::ToString($sha.ComputeHash($identityBytes)).Replace('-','').Substring(0,24) } finally { $sha.Dispose() }
$base = Join-Path (Join-Path $env:LOCALAPPDATA 'N2SF-BrowserSession') $scope
$record = Join-Path $base 'owned-ca.json'
$publicFile = Join-Path $base 'owned-ca.cer'
$lockFile = Join-Path $base 'session.lock'
$stopFile = Join-Path $base 'stop.request'
$chromeProcess = $null
$serviceAttempted = $false
$createdRecord = $false

function Invoke-Browser([string]$Command) {
    $arguments = @()
    if ($Distro) { $arguments += @('-d', $Distro) }
    $arguments += @('--','env', "N2SF_BROWSER_PYTHON=$PythonPath", "N2SF_BROWSER_MITMDUMP=$MitmdumpPath", "LLM_MODEL=$ModelName", 'N2SF_BROWSER_ANALYSIS_TIMEOUT=180', 'LLM_TIMEOUT_SECONDS=150', 'LLM_READ_TIMEOUT_SECONDS=140', 'bash', "$ProjectPath/browser.sh", '_core', $Command)
    $raw = & wsl.exe @arguments
    if ($LASTEXITCODE -ne 0) { throw "browser.sh $Command failed: $($raw -join ' ')" }
    $result = ($raw -join "`n") | ConvertFrom-Json
    if ($result.error) { throw "browser.sh ${Command}: $($result.error)" }
    return $result
}

function Invoke-Pilot([string]$Command) {
    $arguments = @()
    if ($Distro) { $arguments += @('-d', $Distro) }
    $arguments += @('--','python3', "$ProjectPath/browser-mode/pilot_switch.py", $Command)
    if ($Command -eq 'enable') {
        $arguments += @('--synthetic-only','--track-b','--accept-synthetic-external-policy','--allow-session-control','--allow-followups')
        if ($HybridReview) { $arguments += '--hybrid' }
    }
    & wsl.exe @arguments | Write-Host
    if ($LASTEXITCODE -ne 0) { throw "Track B pilot $Command failed." }
}

function Read-OwnedCertificate {
    if (-not (Test-Path -LiteralPath $record)) { return $null }
    $saved = Get-Content -LiteralPath $record -Raw | ConvertFrom-Json
    if ($saved.version -ne 1 -or $saved.thumbprint -cnotmatch '^[0-9A-F]{40}$' -or -not $saved.der) { throw 'Invalid ownership record. Do not delete certificates by name.' }
    $der = [Convert]::FromBase64String($saved.der)
    $cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($der)
    if ($cert.Thumbprint -cne $saved.thumbprint -or $cert.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName,$false) -cne 'N2SF Browser Mode CA' -or $cert.HasPrivateKey) { throw 'Invalid recorded certificate.' }
    return $cert
}

function Remove-OwnedCertificate {
    $cert = Read-OwnedCertificate
    if ($null -eq $cert) { return }
    $path = "Cert:\CurrentUser\Root\$($cert.Thumbprint)"
    if (Test-Path -LiteralPath $path) {
        $actual = Get-Item -LiteralPath $path
        if ([Convert]::ToBase64String($actual.RawData) -cne [Convert]::ToBase64String($cert.RawData)) { throw 'Certificate does not match ownership record.' }
        Remove-Item -LiteralPath $path -Force
    }
    if (Test-Path -LiteralPath $path) { throw "CA removal verification failed: $($cert.Thumbprint)" }
    Remove-Item -LiteralPath $record -Force
    if (Test-Path -LiteralPath $publicFile) { Remove-Item -LiteralPath $publicFile -Force }
    Write-Host "[OK] Temporary CA absent: $($cert.Thumbprint)"
}

function Open-SessionLock {
    return [IO.File]::Open($lockFile,[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
}
function Assert-NoSurvivingDemo {
    # Do not kill other Chrome profiles or broad process groups during recovery.
    $prefix = Join-Path $base 'Chrome-'
    $procs = @(Get-CimInstance Win32_Process -Filter "Name = 'chrome.exe'" | Where-Object { $_.CommandLine -and $_.CommandLine.IndexOf($prefix,[StringComparison]::OrdinalIgnoreCase) -ge 0 })
    if ($procs.Count -gt 0) { throw 'Demo Chrome still running. Close that demo window, then run python3 n2sf.py recover or stop.' }
}
New-Item -ItemType Directory -Path $base -Force | Out-Null
$lock = $null
try { $lock = Open-SessionLock } catch [IO.IOException] {
    if ($Action -eq 'Status') {
        $owned = Read-OwnedCertificate
        if ($null -ne $owned) { Write-Host "Session lock held; CA $($owned.Thumbprint); installed: $(Test-Path -LiteralPath "Cert:\CurrentUser\Root\$($owned.Thumbprint)")" }
        else { Write-Host 'Session lock held; CA ownership record not present (startup/cleanup).' }
        return
    }
    if ($Action -ne 'Stop') { throw 'Another N2SF session is running. Use python3 n2sf.py stop first.' }
    [IO.File]::WriteAllText($stopFile,'stop')
    $deadline = (Get-Date).AddSeconds(90)
    do {
        Start-Sleep -Milliseconds 500
        try { $lock = Open-SessionLock } catch [IO.IOException] {}
    } until ($null -ne $lock -or (Get-Date) -ge $deadline)
    if ($null -eq $lock) { throw 'Session cleanup not confirmed. Close demo Chrome, then retry stop or recover.' }
}
try {
    if ($Action -eq 'Status') {
        $owned = Read-OwnedCertificate
        if ($null -eq $owned) { Write-Host '[OK] No temporary CA ownership record for this project.' }
        else { Write-Host "Recorded CA: $($owned.Thumbprint); installed: $(Test-Path -LiteralPath "Cert:\CurrentUser\Root\$($owned.Thumbprint)")" }
        return
    }
    if ($Action -eq 'Recover' -or $Action -eq 'Stop') {
        $hadRecord = Test-Path -LiteralPath $record
        if ($hadRecord) { Assert-NoSurvivingDemo; Remove-OwnedCertificate }
        if ($Action -eq 'Stop' -or $hadRecord) {
            $stopped = Invoke-Browser 'stop'
            if ($stopped.running -ne $false) { throw 'Browser Mode still running.' }
            $stopped | ConvertTo-Json -Compress
        } else { Write-Host '[OK] No temporary CA ownership record for this project.' }
        return
    }
    if (Test-Path -LiteralPath $stopFile) { Remove-Item -LiteralPath $stopFile -Force }
    if (-not $AcceptTemporaryUserTrust) { throw 'Temporary CurrentUser Root trust affects other apps in this account. Pass -AcceptTemporaryUserTrust to consent.' }
    if (Test-Path -LiteralPath $record) { throw 'Previous session record found. Close its demo Chrome, then run python3 n2sf.py recover first.' }
    Assert-NoSurvivingDemo
    $chrome = @("$env:ProgramFiles\Google\Chrome\Application\chrome.exe", "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe", "$env:LOCALAPPDATA\Google\Chrome\Application\chrome.exe") | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    if (-not $chrome) { throw 'Chrome executable not found.' }
    $net = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    if ($net.ProxyEnable -or $net.AutoConfigURL) { throw 'Existing Windows proxy/PAC detected. No changes made.' }

    $before = Invoke-Browser 'status'
    if ($before.running -ne $false -or $before.ready -ne $false) { throw 'Existing Browser Mode is running. Stop it from WSL before starting this session.' }
    $ca = Invoke-Browser 'prepare'
    if ($ca.thumbprint -cnotmatch '^[0-9A-F]{40}$') { throw 'Invalid CA thumbprint.' }
    $der = [Convert]::FromBase64String($ca.certificate_der_base64)
    $cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($der)
    if ($cert.Thumbprint -cne $ca.thumbprint -or $cert.HasPrivateKey -or $cert.Subject -cne $cert.Issuer -or $cert.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName,$false) -cne 'N2SF Browser Mode CA' -or $cert.NotBefore -gt (Get-Date) -or $cert.NotAfter -le (Get-Date).AddDays(1)) { throw 'Invalid or expired N2SF public CA.' }
    $constraints = $cert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.19' } | Select-Object -First 1
    if (-not $constraints) { throw 'Certificate has no CA basic constraints.' }
    $decodedConstraints = [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($constraints,$constraints.Critical)
    if (-not $decodedConstraints.CertificateAuthority) { throw 'Certificate is not a CA.' }
    $certPath = "Cert:\CurrentUser\Root\$($cert.Thumbprint)"
    if (Test-Path -LiteralPath $certPath) { throw 'CA already trusted before session. Refusing to claim or remove it.' }
    # Start services first so no CA is trusted while waiting for engine startup.
    $serviceAttempted = $true
    $service = Invoke-Browser 'start'
    if ($service.running -ne $true -or $service.ready -ne $true -or $service.proxy_port -ne 28881 -or @($service.hosts).Count -ne 1 -or $service.hosts[0] -cne 'chatgpt.com') { throw 'Unexpected Browser Mode readiness or destination configuration.' }
    if (Test-Path -LiteralPath $stopFile) { throw 'Stop requested during startup.' }
    if ($EnableTrackBDemo) { Invoke-Pilot 'enable'; Write-Host '[READY] Track B active. Dashboard: http://127.0.0.1:28883/' }
    if (Test-Path -LiteralPath $certPath) { throw 'CA became trusted before import. Refusing to claim it.' }
    # Record ownership BEFORE import, for recovery after interruption.
    $json = @{version=1;thumbprint=$cert.Thumbprint;der=[Convert]::ToBase64String($der)} | ConvertTo-Json -Compress
    $tmp = Join-Path $base 'owned-ca.tmp'
    [IO.File]::WriteAllText($tmp,$json,[Text.UTF8Encoding]::new($false))
    [IO.File]::Move($tmp,$record)
    $createdRecord = $true
    [IO.File]::WriteAllBytes($publicFile,$der)
    Import-Certificate -FilePath $publicFile -CertStoreLocation 'Cert:\CurrentUser\Root' | Out-Null
    if (-not (Test-Path -LiteralPath $certPath)) { throw 'CA import did not succeed.' }
    Write-Host "[OK] Temporary CA installed: $($cert.Thumbprint)"
    if (Test-Path -LiteralPath $stopFile) { throw 'Stop requested before Chrome launch.' }
    # Fresh profile: no persisted PAC or login state from previous runs.
    # Stable branded Chrome requires explicit Load unpacked; do not force-install.
    $profile = Join-Path $base ('Chrome-' + [Guid]::NewGuid().ToString('N'))
    $extensionSource = Join-Path (Split-Path -Parent $PSScriptRoot) 'session-extension'
    $extensionDir = Join-Path $base 'SessionExtension'
    New-Item -ItemType Directory -Path $extensionDir -Force | Out-Null
    foreach ($name in @('manifest.json','pac.js','background.js','popup.html','popup.js','guard.js','guard_background.js')) {
        Copy-Item -LiteralPath (Join-Path $extensionSource $name) -Destination (Join-Path $extensionDir $name) -Force
    }
    if (Test-Path -LiteralPath $stopFile) { throw 'Stop requested before Chrome launch.' }
    $uiConfig = Invoke-Browser 'ui-config'
    if ($uiConfig.token -cnotmatch '^[a-f0-9]{64}$') { throw 'Invalid UI capability.' }
    $uiConfigPath = Join-Path $extensionDir 'ui-config.json'
    [IO.File]::WriteAllText($uiConfigPath, ($uiConfig | ConvertTo-Json -Compress), [Text.UTF8Encoding]::new($false))
    # No proxy command-line switch: extension alone owns PAC after explicit ON.
    $chromeProcess = Start-Process -FilePath $chrome -ArgumentList @("--user-data-dir=`"$profile`"",'--disable-background-mode','--no-first-run','https://chatgpt.com/','chrome://extensions/') -PassThru
    Write-Host "[OK] Demo Chrome started with no forced PAC. Profile: $profile"
    Write-Host "[ACTION] Load unpacked extension: $extensionDir"
    Write-Host 'Keep the extension OFF during normal login/logout. Turn ON only for synthetic test prompts.'
    Write-Host 'Close the demo Chrome or press Ctrl+C in N2SF CLI to remove the temporary CA and stop services.'
    $nextHealth = Get-Date
    while (-not $chromeProcess.WaitForExit(1000)) {
        if (Test-Path -LiteralPath $stopFile) { Write-Host 'Stop requested.'; break }
        if ((Get-Date) -lt $nextHealth) { continue }
        $nextHealth = (Get-Date).AddSeconds(5)
        $health = Invoke-Browser 'status'
        if ($health.running -ne $true -or $health.ready -ne $true) {
            throw 'Browser Mode stopped or became unhealthy; closing demo and removing temporary CA.'
        }
    }
} finally {
    # Separate cleanup steps so CA cleanup is attempted even if Chrome closing fails.
    try { if ($uiConfigPath -and (Test-Path -LiteralPath $uiConfigPath)) { Remove-Item -LiteralPath $uiConfigPath -Force } } catch { Write-Warning 'Temporary UI capability file cleanup failed; service shutdown invalidates it.' }
    try {
        if ($null -ne $chromeProcess -and -not $chromeProcess.HasExited) {
            [void]$chromeProcess.CloseMainWindow()
            if (-not $chromeProcess.WaitForExit(5000)) { $chromeProcess.Kill(); if (-not $chromeProcess.WaitForExit(5000)) { throw 'Demo Chrome did not exit.' } }
        }
    } catch { Write-Warning "Demo Chrome close failed: $_" }
    try {
        if ($createdRecord) { Remove-OwnedCertificate }
    } catch { Write-Warning "CA CLEANUP FAILED. Run python3 n2sf.py recover after closing demo Chrome: $_"; throw }
    finally {
        try {
            if ($serviceAttempted) {
                if ($EnableTrackBDemo) { try { Invoke-Pilot 'disable' } catch { Write-Warning 'Pilot cleanup failed; service shutdown invalidates token.' } }
                $stopped = Invoke-Browser 'stop'
                if ($stopped.running -ne $false) { throw 'Browser Mode still running.' }
                Write-Host '[OK] Browser Mode stopped.'
            }
        } finally {
            try { if (Test-Path -LiteralPath $stopFile) { Remove-Item -LiteralPath $stopFile -Force } } finally { $lock.Dispose() }
        }
    }
}
