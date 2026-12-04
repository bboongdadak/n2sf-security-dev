# Run ONLY inside a dedicated Windows VM with direct networking.
[CmdletBinding(SupportsShouldProcess=$true,ConfirmImpact='High')]
param(
  [Parameter(Mandatory=$true)][ValidatePattern('^[a-zA-Z0-9._-]+$')][string]$Distro,
  [Parameter(Mandatory=$true)][ValidatePattern('^/[^\r\n]+$')][string]$ProjectPath,
  [Parameter(Mandatory=$true)][ValidatePattern('^[a-p]{32}$')][string]$ExtensionId,
  [Parameter(Mandatory=$true)][switch]$IsolatedDirectEnvironment
)
$ErrorActionPreference = 'Stop'
if (-not $IsolatedDirectEnvironment) { throw 'Use an isolated Windows VM; do not install on a daily-use Windows account.' }
$base = Join-Path $env:LOCALAPPDATA 'N2SF-BrowserMode'
$key = 'HKCU:\Software\Google\Chrome\NativeMessagingHosts\com.n2sf.browser'
if ((Test-Path $base) -or (Test-Path $key)) { throw 'Existing installation found. Uninstall it first.' }
$net = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
if ($net.ProxyEnable -or $net.AutoConfigURL -or $net.AutoDetect) { throw 'Existing Windows proxy/PAC detected; no changes made.' }
if (-not (Get-Command py.exe -ErrorAction SilentlyContinue)) { throw 'Windows Python launcher py.exe is required.' }
& py -3 -c 'import ssl,sys; assert sys.version_info >= (3,10)'
if ($LASTEXITCODE -ne 0) { throw 'Windows Python 3.10+ is required.' }
if (-not $PSCmdlet.ShouldProcess('isolated Windows CurrentUser Root store and Chrome native host','Install N2SF')) { return }
$raw = & wsl.exe -d $Distro -- bash "$ProjectPath/browser.sh" prepare
if ($LASTEXITCODE -ne 0) { throw 'WSL CA preparation failed.' }
$ca = ($raw -join "`n") | ConvertFrom-Json
if ($ca.thumbprint -notmatch '^[0-9A-F]{40}$') { throw 'Invalid CA response.' }
$der = [Convert]::FromBase64String($ca.certificate_der_base64)
$cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($der)
if ($cert.Thumbprint -ne $ca.thumbprint -or $cert.HasPrivateKey -or $cert.NotAfter -le (Get-Date).AddDays(1)) { throw 'Invalid public certificate.' }
$certPath = "Cert:\CurrentUser\Root\$($cert.Thumbprint)"
if (Test-Path $certPath) { throw 'Certificate already exists; refusing to claim ownership.' }
$imported = $false
try {
  New-Item -ItemType Directory -Path $base | Out-Null
  Copy-Item (Join-Path $PSScriptRoot 'native_host.py') $base
  Copy-Item (Join-Path $PSScriptRoot 'host.cmd') $base
  [IO.File]::WriteAllBytes((Join-Path $base 'n2sf-ca.cer'),$der)
  @{distro=$Distro;project_path=$ProjectPath;thumbprint=$cert.Thumbprint;isolated_direct_environment=$true} | ConvertTo-Json | Set-Content -Encoding UTF8 (Join-Path $base 'config.json')
  $manifest = @{name='com.n2sf.browser';description='N2SF Browser Mode';path=(Join-Path $base 'host.cmd');type='stdio';allowed_origins=@("chrome-extension://$ExtensionId/")} | ConvertTo-Json
  [IO.File]::WriteAllText((Join-Path $base 'manifest.json'), $manifest, [Text.UTF8Encoding]::new($false))
  Import-Certificate -FilePath (Join-Path $base 'n2sf-ca.cer') -CertStoreLocation 'Cert:\CurrentUser\Root' | Out-Null
  $imported = $true
  if (-not (Test-Path $certPath)) { throw 'Certificate import verification failed.' }
  New-Item -Path $key -Force | Out-Null
  Set-Item -Path $key -Value (Join-Path $base 'manifest.json')
  Write-Host 'Installed. Enable the extension only in the isolated Chrome environment.'
} catch {
  if ($imported -and (Test-Path $certPath)) { Remove-Item $certPath -Force }
  if (Test-Path $key) { Remove-Item $key -Force }
  if (Test-Path $base) { Remove-Item $base -Recurse -Force }
  throw
}
