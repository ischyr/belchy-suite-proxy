#!/usr/bin/env bash
# Runs INSIDE the belchy-kali-build container (see build-linux.ps1): copies the read-only source
# mount to a work dir, builds the release binary, and copies it to /dist.
set -euo pipefail
rm -rf /work/src && mkdir -p /work/src
cd /src
tar --exclude=./target --exclude=./target-test --exclude=./wv2-test-profile --exclude=./src-tauri/target \
    --exclude=./dist --exclude=./licensing/target --exclude=./licensing/gui/target --exclude=./license-core/target \
    --exclude=./installer/target --exclude=./.git -cf - . | tar -xf - -C /work/src
cd /work/src/src-tauri
CARGO_TARGET_DIR=/target cargo build --release
cp /target/release/belchy /dist/belchy-linux-x86_64
echo "built /dist/belchy-linux-x86_64"
