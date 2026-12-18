# kube-passkey one-line installer (Windows):
#   irm https://github.com/frane/kube-tools/releases/latest/download/install.ps1 | iex
# Downloads the prebuilt binary and runs it. Nothing is installed system-wide.
$ErrorActionPreference = "Stop"
$repo = "frane/kube-tools"
$asset = "kube-passkey-windows-x64.exe"
$url = "https://github.com/$repo/releases/latest/download/$asset"
$dest = Join-Path $env:TEMP "kube-passkey.exe"
Write-Host "Downloading $asset ..."
Invoke-WebRequest -Uri $url -OutFile $dest
Write-Host "Starting kube-passkey - open http://localhost:7337 when it's up."
& $dest @args
