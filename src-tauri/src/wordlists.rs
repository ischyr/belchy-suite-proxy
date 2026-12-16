//! Wordlist library: categorised payload/wordlist files under `<data>/wordlists/<category>/`,
//! with a few small starter lists written on first run. Imported lists are copied in; the
//! files themselves are streamed when used (see payloadfile.rs), never loaded whole into the UI.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use regex::Regex;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Clone)]
pub struct WlInfo {
    pub category: String,
    pub name: String,
    pub path: String,
    pub lines: usize,
    pub bytes: u64,
}

pub struct Wordlists {
    dir: PathBuf,
}

impl Wordlists {
    pub fn new(data_dir: &Path) -> Self {
        let dir = data_dir.join("wordlists");
        let fresh = !dir.exists();
        let _ = std::fs::create_dir_all(&dir);
        if !fresh && !dir.join(SEEDED).exists() {
            // an install from before the marker: its starters were written back then
            let _ = std::fs::write(dir.join(SEEDED), "");
        }
        let w = Self { dir };
        w.seed();
        w
    }

    /// Writes the bundled starter lists once (protected builds can read them only after
    /// activation, so this runs again then).
    pub fn seed(&self) {
        if self.dir.join(SEEDED).exists() {
            return;
        }
        let starters = crate::protect::assets_under("wordlists/");
        if starters.is_empty() {
            return;
        }
        for (file, body) in starters {
            // "NN-<category>--<name>.txt"
            let stem = file.trim_end_matches(".txt");
            let stem = stem.split_once('-').map_or(stem, |(_, s)| s);
            let Some((cat, name)) = stem.split_once("--") else { continue };
            let cdir = self.dir.join(cat);
            if std::fs::create_dir_all(&cdir).is_ok() {
                let path = cdir.join(format!("{name}.txt"));
                if !path.exists() {
                    let _ = std::fs::write(path, body.trim_start_matches('\n'));
                }
            }
        }
        let _ = std::fs::write(self.dir.join(SEEDED), "");
    }

    fn safe(part: &str) -> Option<String> {
        let p = part.trim();
        if p.is_empty() || p.contains('/') || p.contains('\\') || p.contains("..") {
            return None;
        }
        if p.chars().all(|c| c.is_alphanumeric() || " -_.".contains(c)) {
            Some(p.to_string())
        } else {
            None
        }
    }

    fn file_path(&self, category: &str, name: &str) -> Result<PathBuf, String> {
        let c = Self::safe(category).ok_or("invalid category name")?;
        let n = Self::safe(name).ok_or("invalid list name")?;
        Ok(self.dir.join(c).join(format!("{n}.txt")))
    }

    pub fn info(&self, category: &str, name: &str) -> Result<WlInfo, String> {
        let path = self.file_path(category, name)?;
        let list = crate::payloadfile::FileList::open(&path)?;
        let i = list.info();
        Ok(WlInfo { category: category.to_string(), name: name.to_string(), path: i.path, lines: i.lines, bytes: i.size })
    }

    pub fn list(&self) -> Vec<WlInfo> {
        let mut out = Vec::new();
        if let Ok(cats) = std::fs::read_dir(&self.dir) {
            for cat in cats.flatten().filter(|e| e.path().is_dir()) {
                let category = cat.file_name().to_string_lossy().into_owned();
                if let Ok(files) = std::fs::read_dir(cat.path()) {
                    for f in files.flatten() {
                        let path = f.path();
                        if !path.extension().map_or(false, |x| x == "txt" || x == "lst" || x == "list" || x == "dic") {
                            continue;
                        }
                        let name = path.file_stem().unwrap_or_default().to_string_lossy().into_owned();
                        if let Ok(list) = crate::payloadfile::FileList::open(&path) {
                            let i = list.info();
                            out.push(WlInfo { category: category.clone(), name, path: i.path, lines: i.lines, bytes: i.size });
                        }
                    }
                }
            }
        }
        out.sort_by(|a, b| (&a.category, &a.name).cmp(&(&b.category, &b.name)));
        out
    }

    pub fn add(&self, category: &str, name: &str, content: &str) -> Result<WlInfo, String> {
        let path = self.file_path(category, name)?;
        if let Some(p) = path.parent() {
            std::fs::create_dir_all(p).map_err(|e| e.to_string())?;
        }
        std::fs::write(&path, content).map_err(|e| e.to_string())?;
        self.info(category, name)
    }

    pub fn import_file(&self, category: &str, src: &Path) -> Result<WlInfo, String> {
        let stem = src.file_stem().ok_or("could not read the file name")?.to_string_lossy().into_owned();
        let path = self.file_path(category, &stem)?;
        if let Some(p) = path.parent() {
            std::fs::create_dir_all(p).map_err(|e| e.to_string())?;
        }
        std::fs::copy(src, &path).map_err(|e| format!("could not copy the file: {e}"))?;
        self.info(category, &stem)
    }

    pub fn delete(&self, category: &str, name: &str) -> Result<(), String> {
        std::fs::remove_file(self.file_path(category, name)?).map_err(|e| e.to_string())
    }

    pub fn preview(&self, category: &str, name: &str, limit: usize) -> Result<Vec<String>, String> {
        use std::io::{BufRead, BufReader};
        let path = self.file_path(category, name)?;
        let f = std::fs::File::open(&path).map_err(|e| e.to_string())?;
        Ok(BufReader::new(f).lines().take(limit).map_while(Result::ok).collect())
    }
}

// ---------------------------------------------------------------------------- generators

const GEN_CAP: usize = 500_000;

fn add_line(out: &mut Vec<String>, seen: &mut HashSet<String>, s: String) {
    let s = s.trim().to_string();
    if !s.is_empty() && s.len() <= 120 && out.len() < GEN_CAP && seen.insert(s.clone()) {
        out.push(s);
    }
}

fn capitalize(w: &str) -> String {
    let mut c = w.chars();
    match c.next() {
        Some(f) => f.to_uppercase().chain(c.flat_map(|x| x.to_lowercase())).collect(),
        None => String::new(),
    }
}

fn leet(w: &str) -> String {
    w.chars()
        .map(|c| match c.to_ascii_lowercase() {
            'a' => '4',
            'e' => '3',
            'i' => '1',
            'o' => '0',
            's' => '5',
            't' => '7',
            _ => c,
        })
        .collect()
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct MangleOpts {
    pub lowercase: bool,
    pub uppercase: bool,
    pub capitalize: bool,
    pub leet: bool,
    pub numbers: bool,
    pub years: bool,
    pub common_suffixes: bool,
    pub keep_original: bool,
    pub prefixes: Vec<String>,
    pub suffixes: Vec<String>,
}

/// Mangles a base list: case/leet forms plus number/year/suffix/prefix mutations, de-duplicated.
pub fn mangle(base: &[String], o: &MangleOpts) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let years: Vec<String> = (2019..=2026).map(|y| y.to_string()).collect();
    let num_suffixes = ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "123", "1234", "12345"];
    let common = ["_bak", ".bak", "-bak", "_old", ".old", "-old", "~", ".txt", ".zip", ".json", ".orig", ".save", ".swp", ".php.bak", "1", "2"];

    for word in base {
        let w = word.trim();
        if w.is_empty() {
            continue;
        }
        let mut stems: Vec<String> = vec![w.to_string()];
        let case_form = |x: String, out: &mut Vec<String>, seen: &mut HashSet<String>, stems: &mut Vec<String>| {
            add_line(out, seen, x.clone());
            if !stems.contains(&x) {
                stems.push(x);
            }
        };
        if o.lowercase {
            case_form(w.to_lowercase(), &mut out, &mut seen, &mut stems);
        }
        if o.uppercase {
            case_form(w.to_uppercase(), &mut out, &mut seen, &mut stems);
        }
        if o.capitalize {
            case_form(capitalize(w), &mut out, &mut seen, &mut stems);
        }
        if o.leet {
            case_form(leet(w), &mut out, &mut seen, &mut stems);
        }
        if o.keep_original {
            add_line(&mut out, &mut seen, w.to_string());
        }
        for f in &stems {
            if o.numbers {
                for n in num_suffixes {
                    add_line(&mut out, &mut seen, format!("{f}{n}"));
                }
            }
            if o.years {
                for y in &years {
                    add_line(&mut out, &mut seen, format!("{f}{y}"));
                }
            }
            if o.common_suffixes {
                for s in common {
                    add_line(&mut out, &mut seen, format!("{f}{s}"));
                }
            }
            for p in &o.prefixes {
                let p = p.trim();
                if !p.is_empty() {
                    add_line(&mut out, &mut seen, format!("{p}{f}"));
                }
            }
            for s in &o.suffixes {
                let s = s.trim();
                if !s.is_empty() {
                    add_line(&mut out, &mut seen, format!("{f}{s}"));
                }
            }
        }
        if out.len() >= GEN_CAP {
            break;
        }
    }
    out
}

#[derive(Deserialize, Clone, Copy, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum ExtractMode {
    Words,
    Paths,
    Params,
    All,
}

fn push_path(out: &mut Vec<String>, seen: &mut HashSet<String>, raw: &str) {
    let mut p = raw;
    if let Some(i) = p.find("://") {
        match p[i + 3..].find('/') {
            Some(j) => p = &p[i + 3 + j..],
            None => return,
        }
    }
    let p = p.split(['?', '#']).next().unwrap_or(p);
    if p.len() >= 2 && p.starts_with('/') {
        add_line(out, seen, p.to_string());
        for seg in p.split('/') {
            if seg.len() >= 3 && seg.chars().all(|c| c.is_alphanumeric() || "._-".contains(c)) {
                add_line(out, seen, seg.to_string());
            }
        }
    }
}

/// Harvests words / paths / parameter names from captured text (a response or request).
pub fn extract(text: &str, mode: ExtractMode) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let want = |m: ExtractMode| mode == ExtractMode::All || mode == m;

    if want(ExtractMode::Words) {
        if let Ok(re) = Regex::new(r"[A-Za-z][A-Za-z0-9_-]{2,}") {
            for m in re.find_iter(text) {
                add_line(&mut out, &mut seen, m.as_str().to_string());
            }
        }
    }
    if want(ExtractMode::Paths) {
        if let Ok(re) = Regex::new(r#"(?:href|src|action|data-url)\s*=\s*["']([^"'>\s]+)["']"#) {
            for c in re.captures_iter(text) {
                if let Some(v) = c.get(1) {
                    push_path(&mut out, &mut seen, v.as_str());
                }
            }
        }
        if let Ok(re) = Regex::new(r"/[A-Za-z0-9._~%/-]{2,}") {
            for m in re.find_iter(text) {
                push_path(&mut out, &mut seen, m.as_str());
            }
        }
    }
    if want(ExtractMode::Params) {
        for pat in [r"[?&]([A-Za-z0-9_\-\[\].]+)=", r#"name\s*=\s*["']([A-Za-z0-9_\-\[\].]+)["']"#, r#""([A-Za-z_][A-Za-z0-9_-]*)"\s*:"#] {
            if let Ok(re) = Regex::new(pat) {
                for c in re.captures_iter(text) {
                    if let Some(v) = c.get(1) {
                        add_line(&mut out, &mut seen, v.as_str().to_string());
                    }
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mangle_permutations() {
        let base = vec!["admin".to_string()];
        let o = MangleOpts { uppercase: true, numbers: true, common_suffixes: true, keep_original: true, suffixes: vec![".php".into()], ..Default::default() };
        let out = mangle(&base, &o);
        for want in ["admin", "ADMIN", "admin1", "admin_bak", "admin.php"] {
            assert!(out.contains(&want.to_string()), "missing {want}");
        }
        let set: HashSet<_> = out.iter().collect();
        assert_eq!(out.len(), set.len(), "output must be de-duplicated");
    }

    #[test]
    fn extract_modes() {
        let html = r#"<a href="/admin/panel?id=1">x</a><input name="csrf_token"><script src="https://cdn.x/app.js"></script> {"userId": 5}"#;
        assert!(extract(html, ExtractMode::Paths).iter().any(|p| p == "/admin/panel"));
        let params = extract(html, ExtractMode::Params);
        for want in ["id", "csrf_token", "userId"] {
            assert!(params.contains(&want.to_string()), "missing param {want}");
        }
        assert!(extract("hello world foo", ExtractMode::Words).contains(&"hello".to_string()));
    }
}

// ---- small starter lists (assets/protected/wordlists; import the full SecLists for anything serious)
const SEEDED: &str = ".starters-seeded";
