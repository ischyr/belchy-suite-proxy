//! Crash-safe temporary projects. A temporary project lives in memory; with this, every change
//! (history entries, deletions, project settings such as Repeater tabs) is also appended to an
//! encrypted journal on disk, synced every ~250 ms. Closing Belchy or switching projects deletes
//! the journal — only a crash or power cut leaves one behind, and the project chooser then offers
//! to recover it.
//!
//! File: `<data>/journal/temp-<pid>-<started ms>.bjl`
//!   "BLCHJRN1" | u32 header length | header JSON (pid, start, wrapped key) | records…
//!   record: u32 length | 12-byte nonce | AES-256-GCM(kind byte + payload)
//! Kinds: 1 entry (the same BSON document saved projects use), 2 delete (JSON ids), 3 clear,
//! 4 project setting (JSON [key, value]). A torn last record (power cut mid-write) is ignored.
//!
//! The per-journal key is wrapped with the Windows account (DPAPI) — or, elsewhere, with a key
//! file next to the journals readable only by the user.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Weak;
use std::time::Duration;

use base64::Engine as _;
use mongodb::bson::Document;
use ring::aead;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

use crate::engine::{Engine, Entry};
use crate::project::Op;

const MAGIC: &[u8; 8] = b"BLCHJRN1";
const AAD: &[u8] = b"belchy.journal.v1";
const B64: base64::engine::general_purpose::GeneralPurpose = base64::engine::general_purpose::STANDARD;
/// compact once the file passes this, and is at least 3x its size after the last compaction
const COMPACT_MIN: u64 = 64 * 1024 * 1024;

const K_ENTRY: u8 = 1;
const K_DELETE: u8 = 2;
const K_CLEAR: u8 = 3;
const K_KV: u8 = 4;

#[derive(Serialize, Deserialize)]
struct Header {
    v: u32,
    pid: u32,
    started_ms: u64,
    /// "dpapi" | "keyfile"
    wrap: String,
    key: String,
}

pub fn dir(data_dir: &Path) -> PathBuf {
    data_dir.join("journal")
}

// ---- key wrapping ------------------------------------------------------------------------------

fn wrap_key(data_dir: &Path, key: &[u8; 32]) -> Result<(String, String), String> {
    #[cfg(windows)]
    {
        let _ = data_dir;
        Ok(("dpapi".into(), B64.encode(crate::vault::dpapi_with(key, true, b"belchy-journal")?)))
    }
    #[cfg(not(windows))]
    {
        let kf = keyfile(data_dir)?;
        Ok(("keyfile".into(), B64.encode(seal_raw(&kf, key, &random_nonce())?)))
    }
}

fn unwrap_key(data_dir: &Path, h: &Header) -> Result<[u8; 32], String> {
    let blob = B64.decode(h.key.as_bytes()).map_err(|_| "corrupt journal header".to_string())?;
    let raw = match h.wrap.as_str() {
        #[cfg(windows)]
        "dpapi" => crate::vault::dpapi_with(&blob, false, b"belchy-journal")?,
        "keyfile" => {
            let kf = keyfile(data_dir)?;
            open_raw(&kf, &blob)?
        }
        _ => return Err("this journal was written on another system".into()),
    };
    raw.try_into().map_err(|_| "corrupt journal key".to_string())
}

/// A random key in `<data>/journal/.key`, readable only by this user (non-Windows systems).
#[cfg_attr(windows, allow(dead_code))]
fn keyfile(data_dir: &Path) -> Result<[u8; 32], String> {
    let p = dir(data_dir).join(".key");
    if let Ok(b) = fs::read(&p) {
        return b.try_into().map_err(|_| "corrupt journal key file".to_string());
    }
    let mut k = [0u8; 32];
    SystemRandom::new().fill(&mut k).map_err(|_| "no randomness")?;
    let _ = fs::create_dir_all(dir(data_dir));
    fs::write(&p, k).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o600));
    }
    Ok(k)
}

#[cfg_attr(windows, allow(dead_code))]
fn random_nonce() -> [u8; 12] {
    let mut n = [0u8; 12];
    let _ = SystemRandom::new().fill(&mut n);
    n
}

fn seal_raw(key: &[u8; 32], plain: &[u8], nonce: &[u8; 12]) -> Result<Vec<u8>, String> {
    let k = aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, key).map_err(|_| "bad key")?);
    let mut buf = plain.to_vec();
    k.seal_in_place_append_tag(aead::Nonce::assume_unique_for_key(*nonce), aead::Aad::from(AAD), &mut buf).map_err(|_| "encryption failed")?;
    let mut out = nonce.to_vec();
    out.extend(buf);
    Ok(out)
}

fn open_raw(key: &[u8; 32], data: &[u8]) -> Result<Vec<u8>, String> {
    if data.len() < 28 {
        return Err("truncated".into());
    }
    let (nonce, ct) = data.split_at(12);
    let k = aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, key).map_err(|_| "bad key")?);
    let mut buf = ct.to_vec();
    let n = aead::Nonce::try_assume_unique_for_key(nonce).map_err(|_| "bad nonce")?;
    Ok(k.open_in_place(n, aead::Aad::from(AAD), &mut buf).map_err(|_| "unreadable record")?.to_vec())
}

// ---- writing -----------------------------------------------------------------------------------

/// An open journal: path, key and the nonce sequence (random prefix + counter).
struct Journal {
    path: PathBuf,
    key: [u8; 32],
    prefix: [u8; 4],
    counter: u64,
    size: u64,
    compacted: u64,
}

impl Journal {
    fn create(data_dir: &Path) -> Result<Journal, String> {
        let d = dir(data_dir);
        fs::create_dir_all(&d).map_err(|e| e.to_string())?;
        let started_ms = crate::engine::now_ms();
        let path = d.join(format!("temp-{}-{started_ms}.bjl", std::process::id()));
        let mut j = Journal::fresh(data_dir, path)?;
        j.write_header(data_dir, started_ms)?;
        Ok(j)
    }

    fn fresh(_data_dir: &Path, path: PathBuf) -> Result<Journal, String> {
        let mut key = [0u8; 32];
        let mut prefix = [0u8; 4];
        let rng = SystemRandom::new();
        rng.fill(&mut key).map_err(|_| "no randomness")?;
        rng.fill(&mut prefix).map_err(|_| "no randomness")?;
        Ok(Journal { path, key, prefix, counter: 0, size: 0, compacted: 0 })
    }

    fn header_bytes(&self, data_dir: &Path, started_ms: u64) -> Result<Vec<u8>, String> {
        let (wrap, key) = wrap_key(data_dir, &self.key)?;
        let h = serde_json::to_vec(&Header { v: 1, pid: std::process::id(), started_ms, wrap, key }).map_err(|e| e.to_string())?;
        let mut out = MAGIC.to_vec();
        out.extend_from_slice(&(h.len() as u32).to_le_bytes());
        out.extend(h);
        Ok(out)
    }

    fn write_header(&mut self, data_dir: &Path, started_ms: u64) -> Result<(), String> {
        let h = self.header_bytes(data_dir, started_ms)?;
        fs::write(&self.path, &h).map_err(|e| e.to_string())?;
        self.size = h.len() as u64;
        Ok(())
    }

    fn record(&mut self, kind: u8, payload: &[u8]) -> Result<Vec<u8>, String> {
        let mut nonce = [0u8; 12];
        nonce[..4].copy_from_slice(&self.prefix);
        nonce[4..].copy_from_slice(&self.counter.to_le_bytes());
        self.counter += 1;
        let mut plain = Vec::with_capacity(payload.len() + 1);
        plain.push(kind);
        plain.extend_from_slice(payload);
        let sealed = seal_raw(&self.key, &plain, &nonce)?;
        let mut out = (sealed.len() as u32).to_le_bytes().to_vec();
        out.extend(sealed);
        Ok(out)
    }

    /// Appends records and syncs them to disk. The file is opened per batch, so it can be deleted
    /// at any time (no handle is held between batches).
    fn append(&mut self, recs: &[u8]) -> Result<(), String> {
        if recs.is_empty() {
            return Ok(());
        }
        let mut f = fs::OpenOptions::new().append(true).open(&self.path).map_err(|e| e.to_string())?;
        f.write_all(recs).map_err(|e| e.to_string())?;
        f.sync_data().map_err(|e| e.to_string())?;
        self.size += recs.len() as u64;
        Ok(())
    }
}

fn entry_record(j: &mut Journal, e: &Entry) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    crate::project::entry_to_doc(e).to_writer(&mut buf).map_err(|e| e.to_string())?;
    j.record(K_ENTRY, &buf)
}

/// Rewrites the journal from the current state (all entries + settings), replacing the file.
fn compact(j: &mut Journal, data_dir: &Path, eng: &Engine) -> Result<(), String> {
    let started = crate::engine::now_ms();
    let tmp = j.path.with_extension("compact");
    let mut fresh = Journal::fresh(data_dir, tmp.clone())?;
    fresh.write_header(data_dir, started)?;
    let mut recs = Vec::new();
    for s in eng.summaries() {
        if let Some(Ok(r)) = eng.with_entry(s.id, |e| entry_record(&mut fresh, e)) {
            recs.extend(r);
        }
        if recs.len() > 8 * 1024 * 1024 {
            fresh.append(&recs)?;
            recs.clear();
        }
    }
    for (k, v) in eng.kv_all() {
        recs.extend(fresh.record(K_KV, &serde_json::to_vec(&(k, v)).unwrap_or_default())?);
    }
    fresh.append(&recs)?;
    fs::rename(&tmp, &j.path).map_err(|e| e.to_string())?;
    fresh.path = j.path.clone();
    fresh.compacted = fresh.size;
    *j = fresh;
    Ok(())
}

/// Starts a journal for a new temporary project; returns the write channel for `Engine::persist`
/// and the journal's path. With `replaces` (recovery), the journal starts with the current state
/// and the crashed journal is deleted once that is on disk.
pub fn start(data_dir: &Path, eng: Weak<Engine>, replaces: Option<PathBuf>) -> Result<(mpsc::UnboundedSender<Op>, PathBuf), String> {
    let mut j = Journal::create(data_dir)?;
    let path = j.path.clone();
    let data_dir = data_dir.to_path_buf();
    let (tx, mut rx) = mpsc::unbounded_channel::<Op>();
    tauri::async_runtime::spawn(async move {
        // recovery: write the recovered state into this journal first, then drop the crashed one
        if let Some(old) = replaces {
            if let Some(e) = eng.upgrade() {
                match compact(&mut j, &data_dir, &e) {
                    Ok(()) => discard(&old),
                    Err(err) => e.report_db_error(&format!("recovery journal: {err}")),
                }
            }
        }
        while let Some(first) = rx.recv().await {
            let mut ops = vec![first];
            if !matches!(ops[0], Op::Flush(_)) {
                let sleep = tokio::time::sleep(Duration::from_millis(250));
                tokio::pin!(sleep);
                loop {
                    tokio::select! {
                        op = rx.recv() => match op {
                            Some(op) => {
                                let flush = matches!(op, Op::Flush(_));
                                ops.push(op);
                                if flush { break; }
                            }
                            None => break,
                        },
                        _ = &mut sleep => break,
                    }
                }
            }
            let Some(e) = eng.upgrade() else { break };
            if !j.path.exists() {
                break; // discarded (project closed / switched) while this batch was queued
            }
            let mut recs = Vec::new();
            let mut seen = std::collections::HashSet::new();
            let mut flushes = Vec::new();
            for op in ops {
                let r = match op {
                    Op::Upsert(id) => {
                        if !seen.insert(id) {
                            continue;
                        }
                        e.with_entry(id, |en| entry_record(&mut j, en)).unwrap_or(Ok(Vec::new()))
                    }
                    Op::Delete(ids) => {
                        for id in &ids {
                            seen.remove(id);
                        }
                        j.record(K_DELETE, &serde_json::to_vec(&ids).unwrap_or_default())
                    }
                    Op::Clear => {
                        seen.clear();
                        j.record(K_CLEAR, &[])
                    }
                    Op::Kv(k, v) => j.record(K_KV, &serde_json::to_vec(&(k, v)).unwrap_or_default()),
                    Op::Issues(_) | Op::Stats(_) => Ok(Vec::new()), // saved projects only
                    Op::Flush(done) => {
                        flushes.push(done);
                        Ok(Vec::new())
                    }
                };
                match r {
                    Ok(b) => recs.extend(b),
                    Err(err) => e.report_db_error(&format!("recovery journal: {err}")),
                }
            }
            if let Err(err) = j.append(&recs) {
                e.report_db_error(&format!("recovery journal: {err}"));
            }
            if j.size > COMPACT_MIN && j.size > j.compacted.max(1) * 3 {
                if let Err(err) = compact(&mut j, &data_dir, &e) {
                    e.report_db_error(&format!("recovery journal compaction: {err}"));
                }
            }
            for f in flushes {
                let _ = f.send(());
            }
        }
    });
    Ok((tx, path))
}

/// Deletes a journal (the temporary project was closed on purpose). Retries briefly in case a
/// batch is being written at that moment.
pub fn discard(path: &Path) {
    for _ in 0..20 {
        if fs::remove_file(path).is_ok() || !path.exists() {
            let _ = fs::remove_file(path.with_extension("compact"));
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

// ---- reading / recovery ------------------------------------------------------------------------

/// What the project chooser shows for a recoverable journal.
#[derive(Serialize, Clone)]
pub struct Recoverable {
    /// file name (the id used to recover / discard it)
    pub file: String,
    pub started_ms: u64,
    /// last write (file modification time)
    pub updated_ms: u64,
    pub requests: usize,
    pub hosts: Vec<String>,
    pub bytes: u64,
    /// some records at the end could not be read (cut off by the crash)
    pub torn: bool,
    /// the project data besides history it holds (kv keys: Repeater tabs, scope, …)
    pub kv_keys: Vec<String>,
}

pub struct Recovered {
    pub entries: Vec<Entry>,
    pub kv: HashMap<String, String>,
    pub started_ms: u64,
}

fn read_header(b: &[u8]) -> Option<(Header, usize)> {
    if b.len() < 12 || &b[..8] != MAGIC {
        return None;
    }
    let hl = u32::from_le_bytes(b[8..12].try_into().ok()?) as usize;
    let h: Header = serde_json::from_slice(b.get(12..12 + hl)?).ok()?;
    Some((h, 12 + hl))
}

/// Replays a journal. Returns the state and whether the tail was torn.
fn replay(data_dir: &Path, path: &Path) -> Result<(Recovered, bool), String> {
    let b = fs::read(path).map_err(|e| e.to_string())?;
    let (h, mut at) = read_header(&b).ok_or("not a Belchy journal")?;
    let key = unwrap_key(data_dir, &h)?;
    let mut entries: BTreeMap<u64, Entry> = BTreeMap::new();
    let mut kv = HashMap::new();
    let mut torn = false;
    while at < b.len() {
        let Some(len) = b.get(at..at + 4).and_then(|x| x.try_into().ok()).map(u32::from_le_bytes) else {
            torn = true;
            break;
        };
        let Some(rec) = b.get(at + 4..at + 4 + len as usize) else {
            torn = true;
            break;
        };
        let Ok(plain) = open_raw(&key, rec) else {
            torn = true;
            break;
        };
        at += 4 + len as usize;
        let (kind, payload) = match plain.split_first() {
            Some((k, p)) => (*k, p),
            None => continue,
        };
        match kind {
            K_ENTRY => {
                if let Some(e) = Document::from_reader(payload).ok().as_ref().and_then(crate::project::doc_to_entry) {
                    entries.insert(e.id, e);
                }
            }
            K_DELETE => {
                for id in serde_json::from_slice::<Vec<u64>>(payload).unwrap_or_default() {
                    entries.remove(&id);
                }
            }
            K_CLEAR => entries.clear(),
            K_KV => {
                if let Ok((k, v)) = serde_json::from_slice::<(String, String)>(payload) {
                    kv.insert(k, v);
                }
            }
            _ => {}
        }
    }
    Ok((Recovered { entries: entries.into_values().collect(), kv, started_ms: h.started_ms }, torn))
}

fn file_of(data_dir: &Path, name: &str) -> Result<PathBuf, String> {
    if name.contains(['/', '\\']) || name.contains("..") || !name.ends_with(".bjl") {
        return Err("invalid journal name".into());
    }
    Ok(dir(data_dir).join(name))
}

/// Journals left by Belchy runs that are no longer running (crashes), newest first. Empty ones
/// (nothing was captured) are removed on the way.
pub fn recoverable(data_dir: &Path) -> Vec<Recoverable> {
    let Ok(rd) = fs::read_dir(dir(data_dir)) else { return Vec::new() };
    let files: Vec<fs::DirEntry> = rd.flatten().filter(|e| e.file_name().to_string_lossy().ends_with(".bjl")).collect();
    // every journal is decrypted and replayed: spread the work over a few threads
    let workers = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4).clamp(1, 8);
    let next = std::sync::atomic::AtomicUsize::new(0);
    let mut out: Vec<Recoverable> = std::thread::scope(|s| {
        let hs: Vec<_> = (0..workers)
            .map(|_| {
                s.spawn(|| {
                    let mut mine = Vec::new();
                    loop {
                        let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let Some(e) = files.get(i) else { break };
                        if let Some(r) = recoverable_one(data_dir, e) {
                            mine.push(r);
                        }
                    }
                    mine
                })
            })
            .collect();
        hs.into_iter().flat_map(|h| h.join().unwrap_or_default()).collect()
    });
    out.sort_by(|a, b| b.updated_ms.cmp(&a.updated_ms));
    out
}

fn recoverable_one(data_dir: &Path, e: &fs::DirEntry) -> Option<Recoverable> {
    let p = e.path();
    let name = e.file_name().to_string_lossy().to_string();
    let len = e.metadata().ok()?.len();
    let mut head = vec![0u8; 4096];
    let n = std::io::Read::read(&mut fs::File::open(&p).ok()?, &mut head).ok()?;
    let (h, _) = read_header(&head[..n])?;
    if h.pid == std::process::id() || crate::bodystore::process_alive(h.pid) {
        return None; // this run's journal, or another Belchy still running
    }
    // e.g. written by another Windows account: leave it alone
    let (r, torn) = replay(data_dir, &p).ok()?;
    if r.entries.is_empty() && r.kv.is_empty() {
        let _ = fs::remove_file(&p);
        return None;
    }
    let mut hosts: Vec<String> = Vec::new();
    for en in &r.entries {
        if !hosts.contains(&en.target.host) {
            hosts.push(en.target.host.clone());
        }
    }
    let updated_ms = e.metadata().ok().and_then(|m| m.modified().ok()).and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_millis() as u64).unwrap_or(r.started_ms);
    let mut kv_keys: Vec<String> = r.kv.keys().cloned().collect();
    kv_keys.sort();
    Some(Recoverable { file: name, started_ms: r.started_ms, updated_ms, requests: r.entries.len(), hosts: hosts.into_iter().take(6).collect(), bytes: len, torn, kv_keys })
}

/// Reads a crashed journal back. The file is kept until the recovered project has its own journal.
/// Writes entries to a new encrypted file at `path` (same format as a journal). Used by the trash.
pub fn write_entries<'a>(data_dir: &Path, path: &Path, entries: impl Iterator<Item = &'a Entry>) -> Result<usize, String> {
    if let Some(d) = path.parent() {
        fs::create_dir_all(d).map_err(|e| e.to_string())?;
    }
    let mut j = Journal::fresh(data_dir, path.to_path_buf())?;
    j.write_header(data_dir, crate::engine::now_ms())?;
    let mut recs = Vec::new();
    let mut n = 0;
    for e in entries {
        recs.extend(entry_record(&mut j, e)?);
        n += 1;
        if recs.len() > 8 * 1024 * 1024 {
            j.append(&recs)?;
            recs.clear();
        }
    }
    j.append(&recs)?;
    Ok(n)
}

/// Reads back a file written by `write_entries` (entries sorted by id).
pub fn read_entries(data_dir: &Path, path: &Path) -> Result<Vec<Entry>, String> {
    replay(data_dir, path).map(|(r, _)| r.entries)
}

pub fn recover(data_dir: &Path, name: &str) -> Result<(Recovered, PathBuf), String> {
    let p = file_of(data_dir, name)?;
    let (r, _) = replay(data_dir, &p)?;
    Ok((r, p))
}

/// Deletes a crashed run's journal. A file that is already gone counts as discarded (a second
/// click, or another window discarded it first). Refuses the journal of a Belchy that is running.
pub fn discard_named(data_dir: &Path, name: &str) -> Result<(), String> {
    let p = file_of(data_dir, name)?;
    if let Ok(mut f) = fs::File::open(&p) {
        let mut head = vec![0u8; 4096];
        let n = std::io::Read::read(&mut f, &mut head).unwrap_or(0);
        drop(f);
        if let Some((h, _)) = read_header(&head[..n]) {
            if h.pid == std::process::id() || crate::bodystore::process_alive(h.pid) {
                return Err("This project belongs to a Belchy window that is still open".into());
            }
        }
    }
    match fs::remove_file(&p) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("Could not delete {name}: {e}")),
    }
    let _ = fs::remove_file(p.with_extension("compact"));
    Ok(())
}

/// Discards several journals; returns how many are gone and the errors of the others.
pub fn discard_many(data_dir: &Path, names: &[String]) -> (usize, Vec<String>) {
    let mut ok = 0;
    let mut errs = Vec::new();
    for n in names {
        match discard_named(data_dir, n) {
            Ok(()) => ok += 1,
            Err(e) => errs.push(e),
        }
    }
    (ok, errs)
}

/// What a crashed journal holds, for the preview in the project chooser.
#[derive(Serialize)]
pub struct Preview {
    pub total: usize,
    /// newest first, at most `limit`
    pub entries: Vec<crate::engine::Summary>,
    pub kv_keys: Vec<String>,
}

pub fn preview(data_dir: &Path, name: &str, limit: usize) -> Result<Preview, String> {
    let p = file_of(data_dir, name)?;
    if !p.exists() {
        return Err("This recovery journal no longer exists".into());
    }
    let (r, _) = replay(data_dir, &p)?;
    let total = r.entries.len();
    let entries = r.entries.iter().rev().take(limit).map(|e| e.summary()).collect();
    let mut kv_keys: Vec<String> = r.kv.keys().cloned().collect();
    kv_keys.sort();
    Ok(Preview { total, entries, kv_keys })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discard_is_idempotent_and_guards_running_journals() {
        let data = std::env::temp_dir().join(format!("belchy-jdiscard-{}", std::process::id()));
        let _ = fs::remove_dir_all(&data);
        // this run's own journal is refused
        let j = Journal::create(&data).unwrap();
        let own = j.path.file_name().unwrap().to_string_lossy().to_string();
        assert!(discard_named(&data, &own).is_err());
        assert!(j.path.exists());
        // a journal of a dead process: write one with a fake pid
        let dead = dir(&data).join("temp-1-1.bjl");
        let mut b = fs::read(&j.path).unwrap();
        let (mut h, at) = read_header(&b).unwrap();
        h.pid = 0x7fff_fff0;
        let hj = serde_json::to_vec(&h).unwrap();
        let mut nb = MAGIC.to_vec();
        nb.extend((hj.len() as u32).to_le_bytes());
        nb.extend(hj);
        nb.extend(b.split_off(at));
        fs::write(&dead, nb).unwrap();
        fs::write(dead.with_extension("compact"), b"x").unwrap();
        let (n, errs) = discard_many(&data, &["temp-1-1.bjl".into(), "temp-1-1.bjl".into(), "../x.bjl".into()]);
        assert_eq!(n, 2, "{errs:?}"); // the second (already gone) also counts
        assert_eq!(errs.len(), 1); // invalid name
        assert!(!dead.exists() && !dead.with_extension("compact").exists());
        assert!(discard_named(&data, "temp-2-2.bjl").is_ok()); // never existed
        drop(j);
        let _ = fs::remove_dir_all(&data);
    }

    #[test]
    fn records_round_trip_and_torn_tail_is_ignored() {
        let data = std::env::temp_dir().join(format!("belchy-journal-{}", std::process::id()));
        let _ = fs::remove_dir_all(&data);
        let mut j = Journal::create(&data).unwrap();
        let mut e = Entry::new(7, 1, crate::http::Target { host: "lab".into(), port: 80, tls: false }, b"GET / HTTP/1.1\r\n\r\n".to_vec());
        let mut recs = entry_record(&mut j, &e).unwrap();
        e.response = Some(b"HTTP/1.1 200 OK\r\n\r\nhi".to_vec());
        e.status = Some(200);
        recs.extend(entry_record(&mut j, &e).unwrap());
        let e2 = Entry::new(8, 2, crate::http::Target { host: "other".into(), port: 443, tls: true }, b"GET /x HTTP/1.1\r\n\r\n".to_vec());
        recs.extend(entry_record(&mut j, &e2).unwrap());
        recs.extend(j.record(K_DELETE, b"[8]").unwrap());
        recs.extend(j.record(K_KV, &serde_json::to_vec(&("rep.tabs", "[1]")).unwrap()).unwrap());
        j.append(&recs).unwrap();
        // a half-written record at the end (power cut)
        let mut f = fs::OpenOptions::new().append(true).open(&j.path).unwrap();
        f.write_all(&[200, 0, 0, 0, 1, 2, 3]).unwrap();
        drop(f);
        let (r, torn) = replay(&data, &j.path).unwrap();
        assert!(torn);
        assert_eq!(r.entries.len(), 1);
        assert_eq!(r.entries[0].status, Some(200)); // the later version of entry 7
        assert_eq!(r.kv.get("rep.tabs").map(String::as_str), Some("[1]"));
        // the file holds no plaintext
        let raw = fs::read(&j.path).unwrap();
        assert!(!raw.windows(5).any(|w| w == b"GET /"));
        // this run's own journal is not offered for recovery
        assert!(recoverable(&data).is_empty());
        let _ = fs::remove_dir_all(&data);
    }
}
