# Builds the Windows installer: dist\Belchy-Setup-<version>.exe
#
#   powershell -ExecutionPolicy Bypass -File scripts\build-installer.ps1
#   powershell -ExecutionPolicy Bypass -File scripts\build-installer.ps1 -SkipApp       # reuse the last release build of Belchy
#   powershell -ExecutionPolicy Bypass -File scripts\build-installer.ps1 -Unprotected   # no licence protection (testing only)
#
# 1. the licensing CLI (seal + unlock key)
# 2. cargo build --release (src-tauri) with the licence protection on -> belchy.exe
#    (built-in data encrypted with ~/.belchy/unlock.key; the build insists on its owner seal)
# 3. seal belchy.exe with the issuer key (~/.belchy/issuer.key)
# 4. cargo build --release (installer) -> belchy-setup.exe with belchy.exe packed inside
# 5. copies it to dist\ with the version in the name
param([switch]$SkipApp, [switch]$Unprotected)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot

# Keep local paths (user profile, checkout folder) out of the binaries: Rust stores the source
# path of every crate in panic messages, e.g. C:\Users\<you>\.cargo\registry\src\...
$cargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $env:USERPROFILE '.cargo' }
$rustupHome = if ($env:RUSTUP_HOME) { $env:RUSTUP_HOME } else { Join-Path $env:USERPROFILE '.rustup' }
$env:CARGO_ENCODED_RUSTFLAGS = @(
  "--remap-path-prefix=$cargoHome=/cargo",
  "--remap-path-prefix=$rustupHome=/rustup",
  "--remap-path-prefix=$root=/belchy"
) -join [char]0x1f

$conf = Get-Content (Join-Path $root 'src-tauri\tauri.conf.json') -Raw | ConvertFrom-Json
$version = $conf.version

$appTarget = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $root 'src-tauri\target' }
$payload = Join-Path $appTarget 'release\belchy.exe'

if (-not $Unprotected) {
  Write-Host "==> Licensing tool (seal + unlock key)" -ForegroundColor Yellow
  Push-Location (Join-Path $root 'licensing')
  try {
    $saved = $env:CARGO_TARGET_DIR; Remove-Item Env:CARGO_TARGET_DIR -ErrorAction SilentlyContinue
    cargo build --release; if ($LASTEXITCODE) { throw "licensing tool build failed" }
  } finally { Pop-Location; if ($saved) { $env:CARGO_TARGET_DIR = $saved } }
  $licgen = Join-Path $root 'licensing\target\release\belchy-licensegen.exe'
  & $licgen unlock-key | Out-Null
  if ($LASTEXITCODE) { throw "could not prepare ~/.belchy/unlock.key" }
}

if (-not $SkipApp) {
  Write-Host "==> Building Belchy $version (release$(if ($Unprotected) { ', UNPROTECTED' } else { ', protected' }))" -ForegroundColor Yellow
  Push-Location (Join-Path $root 'src-tauri')
  try {
    if (-not $Unprotected) { $env:BELCHY_PROTECT = '1'; $env:BELCHY_REQUIRE_SEAL = '1' }
    cargo build --release; if ($LASTEXITCODE) { throw "Belchy build failed" }
  } finally {
    Pop-Location
    Remove-Item Env:BELCHY_PROTECT, Env:BELCHY_REQUIRE_SEAL -ErrorAction SilentlyContinue
  }
}

if (-not (Test-Path $payload)) { throw "Missing ${payload}: build Belchy first (drop -SkipApp)" }

if (-not $Unprotected) {
  Write-Host "==> Sealing belchy.exe with the issuer key" -ForegroundColor Yellow
  & $licgen seal --exe $payload
  if ($LASTEXITCODE) { throw "sealing failed" }
}
$env:BELCHY_PAYLOAD = $payload

Write-Host "==> Building Belchy Setup" -ForegroundColor Yellow
Push-Location (Join-Path $root 'installer')
try {
  # separate target dir so a CARGO_TARGET_DIR meant for the app isn't shared
  $env:CARGO_TARGET_DIR = Join-Path $root 'installer\target'
  cargo build --release
  if ($LASTEXITCODE) { throw "Installer build failed" }
} finally { Pop-Location; Remove-Item Env:CARGO_TARGET_DIR -ErrorAction SilentlyContinue }

$dist = Join-Path $root 'dist'
New-Item -ItemType Directory -Force $dist | Out-Null
$out = Join-Path $dist "Belchy-Setup-$version.exe"
Copy-Item (Join-Path $root 'installer\target\release\belchy-setup.exe') $out -Force
$size = '{0:N1} MB' -f ((Get-Item $out).Length / 1MB)
Write-Host "==> $out ($size)" -ForegroundColor Green
