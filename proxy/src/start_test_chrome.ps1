# Run in Windows PowerShell, not WSL.
# Start mitmweb in WSL first.
$ErrorActionPreference = "Stop"

$chrome = "$env:ProgramFiles\Google\Chrome\Application\chrome.exe"

if (-not (Test-Path $chrome)) {
    throw "Chrome executable not found: $chrome"
}

# Use a separate test profile. Do not sign in or use real work data.
# This does not install a CA or disable certificate verification.
& $chrome `
    "--user-data-dir=$env:LOCALAPPDATA\n2sf-chrome-test" `
    "--proxy-server=http://127.0.0.1:8080" `
    '--proxy-bypass-list=<-loopback>' `
    --disable-quic `
    'http://127.0.0.1:18000/openapi.json'
