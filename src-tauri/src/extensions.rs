//! Extensions: JavaScript files in the app data folder (`extensions/<id>.js`).
//!
//! An extension starts with a header block, like a userscript:
//!
//! ```js
//! // ==BelchyExtension==
//! // @id          jwt-finder
//! // @name        JWT finder
//! // @version     1.0.0
//! // @author      you
//! // @description Reports JWTs seen in requests
//! // ==/BelchyExtension==
//! ```
//!
//! The UI runs each enabled extension in its own Web Worker with the `belchy` API
//! (see ui/js/extensions.js); this module only stores and lists them.

use std::collections::HashMap;
use std::path::PathBuf;

use parking_lot::Mutex;
use serde::Serialize;

#[derive(Serialize, Clone, Debug, Default, PartialEq)]
pub struct ExtInfo {
    pub id: String,
    pub name: String,
    pub version: String,
    pub author: String,
    pub description: String,
    pub enabled: bool,
    pub file: String,
    pub size: usize,
}

/// Reads the `// ==BelchyExtension==` header.
pub fn parse_header(source: &str) -> Result<ExtInfo, String> {
    let start = source.find("==BelchyExtension==").ok_or("Missing the // ==BelchyExtension== header block")?;
    let end = source[start..].find("==/BelchyExtension==").map(|e| start + e).ok_or("The header block is not closed with // ==/BelchyExtension==")?;
    let mut info = ExtInfo::default();
    for line in source[start..end].lines() {
        let l = line.trim().trim_start_matches("//").trim();
        let Some(rest) = l.strip_prefix('@') else { continue };
        let (key, value) = rest.split_once(char::is_whitespace).map(|(k, v)| (k, v.trim())).unwrap_or((rest, ""));
        match key {
            "id" => info.id = value.to_string(),
            "name" => info.name = value.to_string(),
            "version" => info.version = value.to_string(),
            "author" => info.author = value.to_string(),
            "description" => info.description = value.to_string(),
            _ => {}
        }
    }
    if info.id.is_empty() || info.id.len() > 64 || !info.id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        return Err("@id is required: letters, digits, - and _ (max 64)".into());
    }
    if info.name.is_empty() {
        info.name = info.id.clone();
    }
    if info.version.is_empty() {
        info.version = "0.0.0".into();
    }
    Ok(info)
}

pub struct Extensions {
    dir: PathBuf,
    enabled: Mutex<HashMap<String, bool>>,
}

const STATE: &str = "_state.json";
const MAX_SIZE: usize = 2 * 1024 * 1024;

impl Extensions {
    pub fn new(data_dir: &std::path::Path) -> Self {
        let dir = data_dir.join("extensions");
        let _ = std::fs::create_dir_all(&dir);
        let enabled = std::fs::read_to_string(dir.join(STATE)).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
        Self { dir, enabled: Mutex::new(enabled) }
    }

    pub fn dir(&self) -> PathBuf {
        self.dir.clone()
    }

    fn save_state(&self) {
        if let Ok(s) = serde_json::to_string(&*self.enabled.lock()) {
            let _ = std::fs::write(self.dir.join(STATE), s);
        }
    }

    pub fn list(&self) -> Vec<ExtInfo> {
        let mut out = Vec::new();
        let Ok(rd) = std::fs::read_dir(&self.dir) else { return out };
        let enabled = self.enabled.lock().clone();
        for e in rd.flatten() {
            let p = e.path();
            if p.extension().map_or(true, |x| x != "js") {
                continue;
            }
            let Ok(src) = std::fs::read_to_string(&p) else { continue };
            let file = p.file_name().unwrap_or_default().to_string_lossy().into_owned();
            let mut info = parse_header(&src).unwrap_or_else(|_| ExtInfo { id: file.trim_end_matches(".js").into(), name: file.clone(), ..Default::default() });
            info.enabled = *enabled.get(&info.id).unwrap_or(&true);
            info.size = src.len();
            info.file = file;
            out.push(info);
        }
        out.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
        out
    }

    /// Installs (or updates) an extension from its source. `previous_id` renames.
    pub fn install(&self, source: &str, previous_id: Option<&str>) -> Result<ExtInfo, String> {
        if source.len() > MAX_SIZE {
            return Err("Extension is larger than 2 MB".into());
        }
        let mut info = parse_header(source)?;
        let file = format!("{}.js", info.id);
        std::fs::write(self.dir.join(&file), source).map_err(|e| format!("Could not save: {e}"))?;
        if let Some(prev) = previous_id.filter(|p| *p != info.id) {
            let _ = std::fs::remove_file(self.dir.join(format!("{prev}.js")));
            let was = self.enabled.lock().remove(prev);
            if let Some(v) = was {
                self.enabled.lock().insert(info.id.clone(), v);
            }
        }
        info.enabled = *self.enabled.lock().get(&info.id).unwrap_or(&true);
        info.file = file;
        info.size = source.len();
        self.save_state();
        Ok(info)
    }

    pub fn source(&self, id: &str) -> Result<String, String> {
        if !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
            return Err("invalid id".into());
        }
        std::fs::read_to_string(self.dir.join(format!("{id}.js"))).map_err(|e| e.to_string())
    }

    pub fn remove(&self, id: &str) -> Result<(), String> {
        self.source(id)?;
        std::fs::remove_file(self.dir.join(format!("{id}.js"))).map_err(|e| e.to_string())?;
        self.enabled.lock().remove(id);
        self.save_state();
        Ok(())
    }

    pub fn set_enabled(&self, id: &str, enabled: bool) {
        self.enabled.lock().insert(id.to_string(), enabled);
        self.save_state();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header() {
        let src = "// ==BelchyExtension==\n// @id jwt-finder\n// @name   JWT finder\n// @version 1.2.0\n// @description Finds JWTs\n// ==/BelchyExtension==\nbelchy.log('hi');";
        let i = parse_header(src).unwrap();
        assert_eq!((i.id.as_str(), i.name.as_str(), i.version.as_str(), i.description.as_str()), ("jwt-finder", "JWT finder", "1.2.0", "Finds JWTs"));
        assert!(parse_header("belchy.log(1)").is_err());
        assert!(parse_header("// ==BelchyExtension==\n// @id ../x\n// ==/BelchyExtension==").is_err());
    }
}
