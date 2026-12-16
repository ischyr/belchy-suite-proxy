//! Trash for history deletions: "Delete" and "Clear history" move the entries into an encrypted
//! batch file (`<data>/trash/<id>.bjl`, the journal's record format) instead of discarding them,
//! so they can be restored — from the Trash dialog, the Undo toast, or Ctrl+Z for the last one.
//! Batches belong to a project; a temporary project's trash goes when the project does, a saved
//! project's is kept for a week (at most 20 batches).

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::engine::Entry;

const KEEP_DAYS: u64 = 7;
const KEEP_BATCHES: usize = 20;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Batch {
    pub id: String,
    /// which project it came from (see `Engine::project_tag`)
    pub project: String,
    /// "delete" | "clear"
    pub kind: String,
    pub count: usize,
    pub at: u64,
    /// a few of the hosts, for the list
    pub hosts: Vec<String>,
}

fn dir(data: &Path) -> PathBuf {
    data.join("trash")
}

fn index_path(data: &Path) -> PathBuf {
    dir(data).join("index.json")
}

fn file_of(data: &Path, id: &str) -> PathBuf {
    dir(data).join(format!("{id}.bjl"))
}

fn load(data: &Path) -> Vec<Batch> {
    std::fs::read_to_string(index_path(data)).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
}

fn store(data: &Path, list: &[Batch]) {
    let _ = std::fs::create_dir_all(dir(data));
    if let Ok(t) = serde_json::to_string(list) {
        let tmp = index_path(data).with_extension("tmp");
        if std::fs::write(&tmp, t).is_ok() {
            let _ = std::fs::rename(&tmp, index_path(data));
        }
    }
}

/// Moves `entries` (with their bodies) into a new trash batch.
pub fn put(data: &Path, project: &str, kind: &str, entries: &[Entry]) -> Result<Batch, String> {
    let at = crate::engine::now_ms();
    let id = format!("{at}-{}", std::process::id());
    crate::journal::write_entries(data, &file_of(data, &id), entries.iter())?;
    let mut hosts: Vec<String> = Vec::new();
    for e in entries {
        if hosts.len() < 5 && !hosts.contains(&e.target.host) {
            hosts.push(e.target.host.clone());
        }
    }
    let b = Batch { id, project: project.to_string(), kind: kind.to_string(), count: entries.len(), at, hosts };
    let mut list = load(data);
    list.push(b.clone());
    store(data, &list);
    prune(data);
    Ok(b)
}

/// This project's batches, newest first.
pub fn list(data: &Path, project: &str) -> Vec<Batch> {
    let mut v: Vec<Batch> = load(data).into_iter().filter(|b| b.project == project).collect();
    v.sort_by(|a, b| b.at.cmp(&a.at));
    v
}

/// Reads a batch back and removes it from the trash.
pub fn take(data: &Path, project: &str, id: &str) -> Result<Vec<Entry>, String> {
    let mut list = load(data);
    let Some(pos) = list.iter().position(|b| b.id == id && b.project == project) else { return Err("That trash batch is gone".into()) };
    let entries = crate::journal::read_entries(data, &file_of(data, id))?;
    list.remove(pos);
    store(data, &list);
    let _ = std::fs::remove_file(file_of(data, id));
    Ok(entries)
}

pub fn remove(data: &Path, project: &str, id: &str) {
    let mut list = load(data);
    list.retain(|b| {
        let gone = b.id == id && b.project == project;
        if gone {
            let _ = std::fs::remove_file(file_of(data, &b.id));
        }
        !gone
    });
    store(data, &list);
}

/// Empties a project's trash.
pub fn empty(data: &Path, project: &str) {
    let mut list = load(data);
    list.retain(|b| {
        if b.project == project {
            let _ = std::fs::remove_file(file_of(data, &b.id));
            false
        } else {
            true
        }
    });
    store(data, &list);
}

/// Drops batches older than a week, beyond the last 20 per project, and those of temporary
/// projects whose Belchy process is gone.
pub fn prune(data: &Path) {
    let now = crate::engine::now_ms();
    let mut list = load(data);
    list.sort_by(|a, b| b.at.cmp(&a.at));
    let mut per: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    list.retain(|b| {
        let n = per.entry(b.project.clone()).or_insert(0);
        *n += 1;
        let dead_temp = b.project.starts_with("temp-")
            && b.project.split('-').nth(1).and_then(|p| p.parse::<u32>().ok()).map_or(false, |pid| pid != std::process::id() && !crate::bodystore::process_alive(pid));
        let keep = *n <= KEEP_BATCHES && now.saturating_sub(b.at) < KEEP_DAYS * 86_400_000 && !dead_temp;
        if !keep {
            let _ = std::fs::remove_file(file_of(data, &b.id));
        }
        keep
    });
    store(data, &list);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn put_list_take() {
        let data = std::env::temp_dir().join(format!("belchy-trash-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&data);
        let mut e = Entry::new(5, 1, crate::http::Target { host: "lab".into(), port: 80, tls: false }, b"GET /x HTTP/1.1\r\n\r\n".to_vec());
        e.response = Some(b"HTTP/1.1 200 OK\r\n\r\nbody".to_vec());
        e.status = Some(200);
        let b = put(&data, "p1", "delete", &[e]).unwrap();
        assert_eq!(list(&data, "p1").len(), 1);
        assert!(list(&data, "other").is_empty());
        assert!(take(&data, "other", &b.id).is_err(), "another project can't take it");
        let back = take(&data, "p1", &b.id).unwrap();
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].id, 5);
        assert_eq!(back[0].response.as_deref(), Some(&b"HTTP/1.1 200 OK\r\n\r\nbody"[..]));
        assert!(list(&data, "p1").is_empty());
        assert!(!file_of(&data, &b.id).exists());
        let _ = std::fs::remove_dir_all(&data);
    }
}
