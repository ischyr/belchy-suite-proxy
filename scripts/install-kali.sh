#!/usr/bin/env bash
# Build and install Belchy on Kali Linux (works on other Debian/Ubuntu-based distros too).
#
#   ./scripts/install-kali.sh              # install deps, build release, install for this user
#   ./scripts/install-kali.sh --with-mongo # same, plus a local MongoDB (Docker) for projects
#   ./scripts/install-kali.sh --deps-only  # only install the system packages
#   ./scripts/install-kali.sh --mongo-only # only set up the MongoDB container
#
# Result: ~/.local/bin/belchy + an application-menu entry ("Belchy").
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SUDO=""
if [ "$(id -u)" -ne 0 ]; then SUDO="sudo"; fi

step() { printf '\n\033[1;33m==> %s\033[0m\n' "$*"; }

# Belchy projects are stored in MongoDB. Kali has no MongoDB package, so run the official image.
setup_mongo() {
  step "MongoDB for Belchy projects (Docker container 'belchy-mongo' on 127.0.0.1:27017)"
  if ! command -v docker >/dev/null 2>&1; then
    $SUDO apt-get update
    $SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y docker.io
  fi
  $SUDO systemctl enable --now docker >/dev/null 2>&1 || $SUDO service docker start || true
  if $SUDO docker ps -a --format '{{.Names}}' | grep -qx belchy-mongo; then
    $SUDO docker start belchy-mongo >/dev/null
  else
    # MongoDB 5+ needs a CPU with AVX; many VMs don't expose it, so fall back to 4.4
    IMAGE=mongo:7
    grep -qw avx /proc/cpuinfo || { IMAGE=mongo:4.4; echo "CPU has no AVX (common in VMs) → using $IMAGE"; }
    $SUDO docker run -d --name belchy-mongo --restart unless-stopped \
      -p 127.0.0.1:27017:27017 -v belchy-mongo-data:/data/db "$IMAGE" >/dev/null
  fi
  sleep 3
  if $SUDO docker ps --format '{{.Names}}' | grep -qx belchy-mongo; then
    echo "MongoDB is running → in Belchy use mongodb://127.0.0.1:27017"
  else
    echo "MongoDB container failed to start; see: sudo docker logs belchy-mongo" >&2
  fi
}

if [ "${1:-}" = "--mongo-only" ]; then setup_mongo; exit 0; fi

step "[1/4] Installing system packages (WebKitGTK, build tools, NSS tools)"
$SUDO apt-get update
# `env` keeps the variable assignment valid both with sudo and when already root ($SUDO empty)
$SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
  build-essential curl wget file pkg-config ca-certificates \
  libwebkit2gtk-4.1-dev libgtk-3-dev libxdo-dev libssl-dev librsvg2-dev \
  libnss3-tools fonts-dejavu-core
if [ "${1:-}" = "--deps-only" ]; then exit 0; fi

step "[2/4] Rust toolchain"
if ! command -v cargo >/dev/null 2>&1; then
  if [ ! -x "$HOME/.cargo/bin/cargo" ]; then
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
  fi
  # shellcheck disable=SC1091
  . "$HOME/.cargo/env"
fi
cargo --version

step "[3/4] Building Belchy (release, first build takes a few minutes)"
cd "$ROOT/src-tauri"
cargo build --release
BIN="${CARGO_TARGET_DIR:-target}/release/belchy"

step "[4/4] Installing for $(id -un)"
install -Dm755 "$BIN" "$HOME/.local/bin/belchy"
install -Dm644 icons/128x128@2x.png "$HOME/.local/share/icons/hicolor/256x256/apps/belchy.png"
install -Dm644 icons/128x128.png "$HOME/.local/share/icons/hicolor/128x128/apps/belchy.png"
mkdir -p "$HOME/.local/share/applications"
cat > "$HOME/.local/share/applications/belchy.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=Belchy
GenericName=Intercepting Proxy
Comment=Intercepting HTTP(S) proxy for web security testing
Exec=$HOME/.local/bin/belchy
Icon=belchy
Terminal=false
Categories=Network;Security;Development;
StartupWMClass=belchy
EOF
command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database "$HOME/.local/share/applications" || true
command -v gtk-update-icon-cache >/dev/null 2>&1 && gtk-update-icon-cache -q "$HOME/.local/share/icons/hicolor" 2>/dev/null || true

if [ "${1:-}" = "--with-mongo" ]; then setup_mongo; fi

echo
echo "Belchy installed: $HOME/.local/bin/belchy"
case ":$PATH:" in
  *":$HOME/.local/bin:"*) echo "Start it with:  belchy   (or from the applications menu)";;
  *) echo "Start it with:  ~/.local/bin/belchy   (add ~/.local/bin to your PATH to just type 'belchy')";;
esac
