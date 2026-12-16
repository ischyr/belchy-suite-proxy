# Packages the Firefox extension: dist\belchy-proxy-firefox-<version>.xpi
#
#   powershell -ExecutionPolicy Bypass -File scripts\build-firefox-extension.ps1
#   powershell -ExecutionPolicy Bypass -File scripts\build-firefox-extension.ps1 -Sign
#
# -Sign has Mozilla sign it as an unlisted (self-distributed) add-on so regular Firefox installs it
# permanently. It needs AMO API credentials (addons.mozilla.org > Developer Hub > Manage API Keys)
# in $env:AMO_JWT_ISSUER and $env:AMO_JWT_SECRET, and uploads the extension to Mozilla for review.
param([switch]$Sign)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$src = Join-Path $root 'firefox-extension'
$manifest = Get-Content (Join-Path $src 'manifest.json') -Raw | ConvertFrom-Json
$version = $manifest.version
$dist = Join-Path $root 'dist'
New-Item -ItemType Directory -Force $dist | Out-Null

if ($Sign) {
  if (-not $env:AMO_JWT_ISSUER -or -not $env:AMO_JWT_SECRET) { throw 'Set AMO_JWT_ISSUER and AMO_JWT_SECRET (addons.mozilla.org API keys) to sign.' }
  Write-Host "==> Signing Belchy Proxy $version with Mozilla (unlisted)" -ForegroundColor Yellow
  npx --yes web-ext sign --source-dir $src --artifacts-dir $dist --channel unlisted --api-key $env:AMO_JWT_ISSUER --api-secret $env:AMO_JWT_SECRET
  if ($LASTEXITCODE) { throw 'Signing failed' }
  Write-Host "==> Signed .xpi written to $dist" -ForegroundColor Green
  exit 0
}

# an .xpi is a zip with forward-slash entry names (Compress-Archive on PowerShell 5 writes backslashes)
Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
$out = Join-Path $dist "belchy-proxy-firefox-$version.xpi"
if (Test-Path $out) { Remove-Item $out -Force }
$zip = [System.IO.Compression.ZipFile]::Open($out, 'Create')
try {
  foreach ($f in @('manifest.json') + (Get-ChildItem (Join-Path $src 'icons'), (Join-Path $src 'src') -File -Recurse | ForEach-Object { $_.FullName.Substring($src.Length + 1) })) {
    $name = $f -replace '\\', '/'
    [void][System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, (Join-Path $src $f), $name, 'Optimal')
  }
} finally { $zip.Dispose() }
$size = '{0:N0} KB' -f ((Get-Item $out).Length / 1KB)
Write-Host "==> $out ($size, unsigned)" -ForegroundColor Green
Write-Host '    Try it now: Firefox > about:debugging > This Firefox > Load Temporary Add-on > pick the .xpi (or manifest.json)'
Write-Host '    Install permanently: sign it with -Sign, or use Firefox Developer Edition / Nightly with xpinstall.signatures.required = false'
