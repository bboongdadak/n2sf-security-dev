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
    [switch]$RouteDiagnostics,
    [switch]$HybridReview,
    [ValidatePattern('^[1-9][0-9]*:[0-9]+$')][string]$PaidKeyRef,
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
$createdNative = $false
. (Join-Path $PSScriptRoot 'protection.ps1')

function Invoke-Browser([string]$Command) {
    $arguments = @()
    if ($Distro) { $arguments += @('-d', $Distro) }
    $arguments += @('--','env')
    if ($RouteDiagnostics -and $Command -eq 'start') { $arguments += 'N2SF_ROUTE_DIAGNOSTICS=1' }
    if ($PaidKeyRef -and $Command -eq 'start') { $arguments += "N2SF_PAID_KEY_REF=$PaidKeyRef" }
    $arguments += @("N2SF_BROWSER_PYTHON=$PythonPath", "N2SF_BROWSER_MITMDUMP=$MitmdumpPath", "LLM_MODEL=$ModelName", 'N2SF_BROWSER_ANALYSIS_TIMEOUT=180', 'LLM_TIMEOUT_SECONDS=150', 'LLM_READ_TIMEOUT_SECONDS=140', 'bash', "$ProjectPath/browser.sh", '_core', $Command)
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

function Open-DemoRootStore([switch]$Writable) {
    # A missing PowerShell Cert: drive must never be mistaken for an empty trust store.
    $store = [System.Security.Cryptography.X509Certificates.X509Store]::new('Root', 'CurrentUser')
    $flags = [System.Security.Cryptography.X509Certificates.OpenFlags]::OpenExistingOnly
    if ($Writable) { $flags = $flags -bor [System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite }
    $store.Open($flags)
    return $store
}

function Test-DemoCertificate([System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate) {
    $store = Open-DemoRootStore
    try {
        $found = $store.Certificates.Find('FindByThumbprint', $Certificate.Thumbprint, $false)
        if ($found.Count -eq 0) { return $false }
        if ($found.Count -ne 1 -or $found[0].HasPrivateKey -or
            [Convert]::ToBase64String($found[0].RawData) -cne [Convert]::ToBase64String($Certificate.RawData)) {
            throw 'Certificate does not match the expected public certificate.'
        }
        return $true
    } finally { $store.Close() }
}

function Add-DemoCertificate([System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate) {
    $store = Open-DemoRootStore -Writable
    try { $store.Add($Certificate) } finally { $store.Close() }
    if (-not (Test-DemoCertificate $Certificate)) { throw 'CA import did not succeed.' }
}

function Remove-OwnedCertificate {
    $cert = Read-OwnedCertificate
    if ($null -eq $cert) { return }
    if (Test-DemoCertificate $cert) {
        $store = Open-DemoRootStore -Writable
        try { $store.Remove($cert) } finally { $store.Close() }
    }
    if (Test-DemoCertificate $cert) { throw "CA removal verification failed: $($cert.Thumbprint)" }
    if (Test-Path -LiteralPath $publicFile) { Remove-Item -LiteralPath $publicFile -Force }
    Remove-Item -LiteralPath $record -Force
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

function Find-DemoChromeAfterExit([string]$Executable, [string]$ProfilePath) {
    # Chrome can replace its launcher. Only follow the browser for this exact profile.
    $path = [regex]::Escape($ProfilePath)
    $argument = '(?:^|\s)(?:--user-data-dir=(?:"' + $path + '"|' + $path + ')|"--user-data-dir=' + $path + '")(?=\s|$)'
    $timer = [Diagnostics.Stopwatch]::StartNew()
    do {
        $browsers = @(Get-CimInstance Win32_Process -Filter "Name = 'chrome.exe'" | Where-Object {
            $_.ExecutablePath -eq $Executable -and $_.CommandLine -match $argument -and
            $_.CommandLine -notmatch '(?:^|\s)"?--type(?:=|\s)'
        })
        if ($browsers.Count -eq 1) {
            $candidate = Get-Process -Id $browsers[0].ProcessId -ErrorAction SilentlyContinue
            # A process ID may have been reused between the two lookups.
            if ($candidate -and -not $candidate.HasExited -and $candidate.Path -eq $Executable -and
                [math]::Abs(($candidate.StartTime - $browsers[0].CreationDate).TotalMilliseconds) -lt 1) {
                return $candidate
            }
        }
        if (Test-Path -LiteralPath $stopFile) { break }
        Start-Sleep -Milliseconds 250
    } while ($timer.ElapsedMilliseconds -lt 2500)
    return $null
}

New-Item -ItemType Directory -Path $base -Force | Out-Null
$lock = $null
try { $lock = Open-SessionLock } catch [IO.IOException] {
    if ($Action -eq 'Status') {
        $owned = Read-OwnedCertificate
        if ($null -ne $owned) { Write-Host "Session lock held; CA $($owned.Thumbprint); installed: $(Test-DemoCertificate $owned)" }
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
        else { Write-Host "Recorded CA: $($owned.Thumbprint); installed: $(Test-DemoCertificate $owned)" }
        return
    }
    if ($Action -eq 'Recover' -or $Action -eq 'Stop') {
        $hadRecord = Test-Path -LiteralPath $record
        $hadNative = Test-Path -LiteralPath $nativeOwner
        if ($hadRecord -or $hadNative) {
            Assert-NoSurvivingDemo
            try { Remove-SessionHost }
            finally {
                try { Remove-OwnedCertificate }
                finally {
                    $stopped = Invoke-Browser 'stop'
                    if ($stopped.running -ne $false) { throw 'Browser Mode still running.' }
                }
            }
            $stopped | ConvertTo-Json -Compress
        } elseif ($Action -eq 'Stop') {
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

    Assert-SessionConfiguration
    $sessionPython = Find-SessionPython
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
    if (Test-DemoCertificate $cert) { throw 'CA already trusted before session. Refusing to claim or remove it.' }
    # Start services first so no CA is trusted while waiting for engine startup.
    $serviceAttempted = $true
    $service = Invoke-Browser 'start'
    if ($service.running -ne $true -or $service.ready -ne $true -or $service.proxy_port -ne 28881 -or @($service.hosts).Count -ne 1 -or $service.hosts[0] -cne 'chatgpt.com') { throw 'Unexpected Browser Mode readiness or destination configuration.' }
    if (Test-Path -LiteralPath $stopFile) { throw 'Stop requested during startup.' }
    if ($EnableTrackBDemo) {
        Invoke-Pilot 'enable'
        Write-Host "[READY] $ModelName active. Dashboard: http://127.0.0.1:28883/"
    }
    if (Test-DemoCertificate $cert) { throw 'CA became trusted before import. Refusing to claim it.' }
    # Record ownership BEFORE import, for recovery after interruption.
    $json = @{version=1;thumbprint=$cert.Thumbprint;der=[Convert]::ToBase64String($der)} | ConvertTo-Json -Compress
    $tmp = Join-Path $base 'owned-ca.tmp'
    [IO.File]::WriteAllText($tmp,$json,[Text.UTF8Encoding]::new($false))
    [IO.File]::Move($tmp,$record)
    $createdRecord = $true
    Add-DemoCertificate $cert
    Write-Host "[OK] Temporary CA installed: $($cert.Thumbprint)"
    if (Test-Path -LiteralPath $stopFile) { throw 'Stop requested before Chrome launch.' }
    $profile = Join-Path $base 'Chrome-Protected'
    Copy-SessionExtension
    $nativeConfig = Invoke-Browser 'native-config'
    New-SessionHostDirectory
    $createdNative = $true
    Write-SessionHost $sessionPython $nativeConfig
    Register-SessionHost
    if (Test-Path -LiteralPath $stopFile) { throw 'Stop requested before Chrome launch.' }
    $arguments = Get-SessionChromeArguments $profile
    $chromeProcess = Start-Process -FilePath $chrome -ArgumentList $arguments -PassThru
    Write-Host "[OK] Demo Chrome started with a fixed session PAC. Profile: $profile"
    Write-Host "[ACTION] Load this one folder in chrome://extensions if not installed: $extensionDir"
    Write-Host 'The start tab will open ChatGPT automatically once the extension and proxy route are verified.'
    Write-Host 'Close demo Chrome or press Ctrl+C to remove the temporary host and CA. This profile retains sign-in data.'
    $protectionState = 'waiting'
    $nextHealth = Get-Date
    while ($true) {
        if ($chromeProcess.WaitForExit(1000)) {
            $chromeProcess = Find-DemoChromeAfterExit $chrome $profile
            if ($null -eq $chromeProcess) {
                Write-Host '[INFO] No active browser found for this demo profile. Ending session.'
                break
            }
            Write-Host '[OK] Chrome changed processes. Continuing with the same demo profile.'
        }
        if (Test-Path -LiteralPath $stopFile) { Write-Host 'Stop requested.'; break }
        if ((Get-Date) -lt $nextHealth) { continue }
        $nextHealth = (Get-Date).AddSeconds(5)
        $health = Invoke-Browser 'status'
        $mode = if ($health.protected) { 'protected' } elseif ($health.paused) { 'paused' } else { 'waiting' }
        if ($mode -ne $protectionState) {
            $protectionState = $mode
            if ($mode -eq 'protected') { Write-Host '[PROTECTED] ChatGPT inspection is active. Synthetic prompts only.' }
            elseif ($mode -eq 'paused') { Write-Warning 'Administrator paused ChatGPT inspection. Sign in only. Re-enable inspection before handoff.' }
            else { Write-Warning 'Protection lost. ChatGPT traffic is blocked.' }
        }
        if ($health.running -ne $true -or $health.ready -ne $true) {
            throw 'Browser Mode stopped or became unhealthy; closing demo and removing temporary CA.'
        }
    }
} finally {
    # Separate cleanup steps so CA cleanup is attempted even if Chrome closing fails.
    try {
        if ($null -ne $chromeProcess -and -not $chromeProcess.HasExited) {
            [void]$chromeProcess.CloseMainWindow()
            if (-not $chromeProcess.WaitForExit(5000)) { $chromeProcess.Kill(); if (-not $chromeProcess.WaitForExit(5000)) { throw 'Demo Chrome did not exit.' } }
        }
    } catch { Write-Warning "Demo Chrome close failed: $_" }
    try {
        if ($createdNative) {
            try { Remove-SessionHost }
            catch { Write-Warning "Native host cleanup failed. Run python3 n2sf.py recover: $_" }
        }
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
