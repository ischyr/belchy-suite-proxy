# Builds the Linux release binary in Docker (image belchy-kali-build) and seals it:
# dist\belchy-linux-x86_64
#
#   powershell -ExecutionPolicy Bypass -File scripts\build-linux.ps1
#   powershell -ExecutionPolicy Bypass -File scripts\build-linux.ps1 -Unprotected   # testing only
#
# Protected like the Windows build: the built-in data is encrypted with ~/.belchy/unlock.key
# (mounted read-only into the container; the private issuer.key is NOT), and the binary is
# sealed here on Windows with the issuer key afterwards.
param([switch]$Unprotected)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$dist = Join-Path $root 'dist'
New-Item -ItemType Directory -Force $dist | Out-Null

docker image inspect belchy-kali-build *> $null
if ($LASTEXITCODE) { throw "Docker image belchy-kali-build not found (start Docker Desktop; the image holds the Rust + WebKitGTK toolchain)" }

$protect = if ($Unprotected) { '0' } else { '1' }
$mounts = @('-v', "${root}:/src:ro", '-v', "${dist}:/dist", '-v', 'belchy-kali-cargo:/root/.cargo/registry', '-v', 'belchy-kali-target:/target')
if (-not $Unprotected) {
  Write-Host "==> Licensing tool (seal + unlock key)" -ForegroundColor Yellow
  cargo build --release --manifest-path (Join-Path $root 'licensing\Cargo.toml'); if ($LASTEXITCODE) { throw "licensing tool build failed" }
  $licgen = Join-Path $root 'licensing\target\release\belchy-licensegen.exe'
  $unlock = (& $licgen unlock-key | Select-Object -Last 1).Trim()
  if ($LASTEXITCODE -or -not (Test-Path $unlock)) { throw "could not prepare ~/.belchy/unlock.key" }
  $mounts += @('-v', "${unlock}:/keys/unlock.key:ro")
}

Write-Host "==> Building Belchy for Linux in Docker$(if ($Unprotected) { ' (UNPROTECTED)' })" -ForegroundColor Yellow
docker run --rm @mounts -e BELCHY_PROTECT=$protect -e BELCHY_REQUIRE_SEAL=$protect -e BELCHY_UNLOCK_KEY_FILE=/keys/unlock.key belchy-kali-build bash /src/scripts/linux-docker-build.sh
if ($LASTEXITCODE) { throw "Linux build failed" }

$bin = Join-Path $dist 'belchy-linux-x86_64'
if (-not $Unprotected) {
  Write-Host "==> Sealing the Linux binary with the issuer key" -ForegroundColor Yellow
  & $licgen seal --exe $bin; if ($LASTEXITCODE) { throw "sealing failed" }
}
$size = '{0:N1} MB' -f ((Get-Item $bin).Length / 1MB)
Write-Host "==> $bin ($size)" -ForegroundColor Green
