//! Packs the release `belchy.exe` into the setup binary (deflate) and exposes the version.
//!
//! Payload: `$BELCHY_PAYLOAD`, else `../src-tauri/target/release/belchy.exe`.
//! Build it first: `cd src-tauri; cargo build --release` (scripts/build-installer.ps1 does both).

use std::io::Write;
use std::path::PathBuf;

fn main() {
    let root = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let payload = std::env::var("BELCHY_PAYLOAD").map(PathBuf::from).unwrap_or_else(|_| root.join("../src-tauri/target/release/belchy.exe"));
    println!("cargo:rerun-if-env-changed=BELCHY_PAYLOAD");
    println!("cargo:rerun-if-changed={}", payload.display());
    println!("cargo:rerun-if-changed=../src-tauri/tauri.conf.json");
    println!("cargo:rerun-if-changed=ui");

    // version + product name come from the app's own config
    let conf: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(root.join("../src-tauri/tauri.conf.json")).unwrap()).unwrap();
    println!("cargo:rustc-env=BELCHY_VERSION={}", conf["version"].as_str().unwrap_or("0.0.0"));

    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("belchy.exe.deflate");
    let data = std::fs::read(&payload).unwrap_or_else(|_| {
        panic!(
            "\n\nBelchy Setup needs the release build of Belchy to pack:\n  {}\nBuild it first:  cd src-tauri; cargo build --release\n(or set BELCHY_PAYLOAD to a belchy.exe)\n\n",
            payload.display()
        )
    });
    let mut enc = flate2::write::DeflateEncoder::new(Vec::with_capacity(data.len() / 2), flate2::Compression::best());
    enc.write_all(&data).unwrap();
    std::fs::write(&out, enc.finish().unwrap()).unwrap();
    println!("cargo:rustc-env=BELCHY_PAYLOAD_SIZE={}", data.len());
    println!("cargo:rustc-env=BELCHY_PAYLOAD_FILE={}", out.display());

    tauri_build::build()
}
