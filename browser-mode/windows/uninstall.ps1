[CmdletBinding(SupportsShouldProcess=$true,ConfirmImpact='High')]
param()
$ErrorActionPreference='Stop'
$base=Join-Path $env:LOCALAPPDATA 'N2SF-BrowserMode'
$key='HKCU:\Software\Google\Chrome\NativeMessagingHosts\com.n2sf.browser'
if (-not (Test-Path (Join-Path $base 'config.json'))) { throw 'No installation record found.' }
$config=Get-Content (Join-Path $base 'config.json') -Raw | ConvertFrom-Json
if ($config.thumbprint -notmatch '^[0-9A-F]{40}$') { throw 'Invalid ownership record.' }
if ((Read-Host 'Turn OFF and remove the N2SF Chrome extension first. Type REMOVE to continue') -ne 'REMOVE') { return }
if (-not $PSCmdlet.ShouldProcess('N2SF owned certificate and native host','Remove')) { return }
& wsl.exe -d $config.distro -- bash "$($config.project_path)/browser.sh" stop
if ($LASTEXITCODE -ne 0) { throw 'Stop failed. No certificate removed.' }
$certPath="Cert:\CurrentUser\Root\$($config.thumbprint)"
if ((Test-Path $key) -and ((Get-Item $key).GetValue('') -ne (Join-Path $base 'manifest.json'))) { throw 'Registry ownership changed; refusing to remove.' }
if (Test-Path $certPath) { Remove-Item $certPath -Force }
if (Test-Path $key) {
  Remove-Item $key -Force
}
Remove-Item $base -Recurse -Force
Write-Host 'Removed owned Windows certificate and native host. WSL private CA and audit data remain; delete manually only if no longer needed.'
