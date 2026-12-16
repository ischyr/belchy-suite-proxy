// The window uses Belchy's own stylesheet, icons and title bar: copy them from ../../ui into
// ui/vendor/ (gitignored) before Tauri embeds ui/, so there is one source of truth for the look.
use std::fs;
use std::path::Path;

fn main() {
    let src = Path::new("../../ui");
    let dst = Path::new("ui/vendor");
    let _ = fs::create_dir_all(dst);
    for (from, to) in [("styles.css", "styles.css"), ("js/icons.js", "icons.js"), ("js/titlebar.js", "titlebar.js"), ("js/theme-boot.js", "theme-boot.js")] {
        let f = src.join(from);
        println!("cargo:rerun-if-changed={}", f.display());
        fs::copy(&f, dst.join(to)).unwrap_or_else(|e| panic!("copy {}: {e}", f.display()));
    }
    println!("cargo:rerun-if-changed=ui");
    tauri_build::build()
}
