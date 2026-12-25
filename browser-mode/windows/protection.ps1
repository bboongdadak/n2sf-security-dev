# Called only by the demo launcher. The Windows system proxy is never modified.
$nativeKey = 'HKCU:\Software\Google\Chrome\NativeMessagingHosts\com.n2sf.session'
$nativeDirectory = Join-Path $base 'SessionNative'
$nativeOwner = Join-Path $base 'owned-native.txt'
$nativeManifest = Join-Path $nativeDirectory 'manifest.json'
$extensionDir = Join-Path $base 'SessionExtension'
$extensionSource = Join-Path (Split-Path -Parent $PSScriptRoot) 'session-extension'
$nativeFiles = @('session.json','manifest.json','host.cmd','native_host.py','session_host.py')

function Find-SessionPython {
    $candidates = @()
    foreach ($parent in @("$env:LOCALAPPDATA\Python", "$env:LOCALAPPDATA\Programs\Python", "$env:ProgramFiles")) {
        $candidates += @(Get-ChildItem -LiteralPath $parent -Filter 'Python*' -Directory -ErrorAction SilentlyContinue |
            ForEach-Object { Join-Path $_.FullName 'python.exe' })
    }
    $candidates += @(Get-Command python.exe -All -ErrorAction SilentlyContinue |
        Where-Object { $_.Source -notmatch '\\WindowsApps\\' } | ForEach-Object { $_.Source })
    foreach ($candidate in $candidates) {
        if (-not (Test-Path -LiteralPath $candidate -PathType Leaf)) { continue }
        $valid = & $candidate -I -B -c 'import sys; print(int(sys.version_info >= (3, 10)))'
        if ($LASTEXITCODE -eq 0 -and $valid -eq '1') { return $candidate }
    }
    throw 'Windows Python 3.10 or later is required for the Native Messaging host.'
}

function Assert-SessionConfiguration {
    foreach ($path in @('HKLM:\Software\Policies\Google\Chrome','HKCU:\Software\Policies\Google\Chrome')) {
        if (Test-Path -LiteralPath $path) {
            $names = (Get-Item -LiteralPath $path).GetValueNames()
            if (@($names | Where-Object { $_ -in @('ProxySettings','ProxyMode','ProxyServer','ProxyPacUrl','ProxyServerMode') }).Count -or
                (Test-Path -LiteralPath (Join-Path $path 'ProxySettings'))) {
                throw 'A Chrome proxy policy already exists. Refusing to override it.'
            }
        }
    }
    if ((Test-Path -LiteralPath $nativeKey) -or (Test-Path -LiteralPath $nativeDirectory) -or (Test-Path -LiteralPath $nativeOwner)) {
        throw 'Native host already registered or previous session present. Close demo Chrome and run python3 n2sf.py recover.'
    }
}

function Get-ExtensionIdentity([string]$Directory) {
    $manifest = Get-Content -LiteralPath (Join-Path $Directory 'manifest.json') -Encoding UTF8 -Raw | ConvertFrom-Json
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $bytes = $sha.ComputeHash([Convert]::FromBase64String($manifest.key)) } finally { $sha.Dispose() }
    $id = ''
    foreach ($byte in $bytes[0..15]) {
        $id += [char](97 + ($byte -shr 4))
        $id += [char](97 + ($byte -band 15))
    }
    return $id
}

function Copy-SessionExtension {
    New-Item -ItemType Directory -Path $extensionDir -Force | Out-Null
    foreach ($name in @('manifest.json','background.js','protection.js','popup.html','popup.js','guard.js','attachment_picker.js','guard_background.js')) {
        Copy-Item -LiteralPath (Join-Path $extensionSource $name) -Destination $extensionDir -Force
    }
}

function New-SessionHostDirectory {
    if (Test-Path -LiteralPath $nativeDirectory) { throw 'Existing native host directory.' }
    [IO.File]::WriteAllText($nativeOwner, $nativeManifest, [Text.UTF8Encoding]::new($false))
    New-Item -ItemType Directory -Path $nativeDirectory | Out-Null
}

function Write-SessionHost([string]$Python, $Config) {
    if ($Config.token -cnotmatch '^[a-f0-9]{64}$' -or $Config.port -ne 28885 -or
        $Config.guard_id -cne (Get-ExtensionIdentity $extensionDir)) { throw 'Invalid native host configuration.' }
    $utf8 = [Text.UTF8Encoding]::new($false)
    $hostPath = Join-Path $nativeDirectory 'host.cmd'
    foreach ($name in @('native_host.py','session_host.py')) {
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot $name) -Destination $nativeDirectory
    }
    $command = '@echo off' + [Environment]::NewLine + 'setlocal DisableDelayedExpansion' + [Environment]::NewLine +
        'chcp 65001 >nul' + [Environment]::NewLine + '"' + $Python.Replace('%','%%') + '" -I -B "%~dp0session_host.py" "%~1"'
    [IO.File]::WriteAllText($hostPath, $command + [Environment]::NewLine, $utf8)
    [IO.File]::WriteAllText((Join-Path $nativeDirectory 'session.json'), ($Config | ConvertTo-Json -Compress), $utf8)
    $manifest = @{
        name='com.n2sf.session'; description='N2SF session health'; path=$hostPath; type='stdio'
        allowed_origins=@("chrome-extension://$($Config.guard_id)/")
    }
    [IO.File]::WriteAllText($nativeManifest, ($manifest | ConvertTo-Json -Compress), $utf8)
}

function Register-SessionHost {
    if (Test-Path -LiteralPath $nativeKey) { throw 'Existing native host. Refusing to replace it.' }
    $parent = Split-Path -Parent $nativeKey
    if (-not (Test-Path -LiteralPath $parent)) { New-Item -Path $parent -Force | Out-Null }
    New-Item -Path $nativeKey -Value $nativeManifest -ErrorAction Stop | Out-Null
    if ((Get-Item -LiteralPath $nativeKey).GetValue('') -ne $nativeManifest) { throw 'Native host registration failed.' }
}

function Remove-SessionHost {
    if (-not (Test-Path -LiteralPath $nativeOwner -PathType Leaf)) { return }
    if ([IO.File]::ReadAllText($nativeOwner) -cne $nativeManifest) { throw 'Invalid native host ownership record.' }
    if (Test-Path -LiteralPath $nativeKey) {
        $key = Get-Item -LiteralPath $nativeKey
        if ($key.GetValue('') -eq $nativeManifest -and $key.SubKeyCount -eq 0 -and $key.ValueCount -eq 1) {
            Remove-Item -LiteralPath $nativeKey -ErrorAction Stop
        } elseif ($key.GetValue('') -eq $nativeManifest) {
            throw 'Native registry key changed. Refusing to remove unknown entries.'
        }
    }
    if (Test-Path -LiteralPath $nativeDirectory) {
        $dir = Get-Item -LiteralPath $nativeDirectory
        if ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected native host directory.' }
        foreach ($name in $nativeFiles) {
            $file = Join-Path $nativeDirectory $name
            if (Test-Path -LiteralPath $file -PathType Leaf) { Remove-Item -LiteralPath $file -Force }
        }
        [IO.Directory]::Delete($nativeDirectory, $false)
    }
    Remove-Item -LiteralPath $nativeOwner -ErrorAction Stop
}

function Get-SessionProxyArguments {
    $pac = [Convert]::ToBase64String([IO.File]::ReadAllBytes((Join-Path $extensionSource 'pac.js')))
    return @("--proxy-pac-url=data:application/x-ns-proxy-autoconfig;base64,$pac", '--disable-quic')
}

function Get-SessionChromeArguments([string]$ProfilePath) {
    # The local page waits for the extension before sending Chrome to ChatGPT.
    return @("--user-data-dir=`"$ProfilePath`"",'--disable-background-mode','--no-first-run') +
        (Get-SessionProxyArguments) + @('http://127.0.0.1:28881/start')
}
