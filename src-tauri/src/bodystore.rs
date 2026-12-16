//! On-disk cache for HTTP history bodies, so long sessions don't keep every request and
//! response in RAM.
//!
//! Older history entries have their bodies zstd-compressed and appended to one cache file per
//! app run (in the OS temp folder, `belchy-cache/`); the entry keeps only a [`Spilled`] pointer
//! plus the few fields the History table needs. Opening an entry reads its bodies back. The file
//! is replaced when the history is cleared or the project changes, and deleted when Belchy exits.
//! Projects saved in MongoDB keep their own copy of every body; this cache only bounds memory.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, SystemTime};

use parking_lot::Mutex;

/// zstd level: fast, and HTML / JSON / JS still shrink several times over
const LEVEL: i32 = 3;
/// cache files of crashed runs are removed at the next start once they are this old
const STALE_AFTER: Duration = Duration::from_secs(12 * 3600);

/// Where one body lives in the cache file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlobRef {
    offset: u64,
    len: u32,
    raw_len: u32,
}

/// The bodies of one spilled history entry. `gen` ties it to one cache file.
#[derive(Clone, Copy, Debug)]
pub struct Spilled {
    pub gen: u64,
    pub request: BlobRef,
    pub response: Option<BlobRef>,
}

struct Store {
    file: Option<File>,
    path: PathBuf,
    len: u64,
}

static GEN: AtomicU64 = AtomicU64::new(1);
static BYTES_RAW: AtomicU64 = AtomicU64::new(0);

fn dir() -> PathBuf {
    std::env::temp_dir().join("belchy-cache")
}

fn store() -> &'static Mutex<Store> {
    static S: OnceLock<Mutex<Store>> = OnceLock::new();
    S.get_or_init(|| {
        let _ = fs::create_dir_all(dir());
        remove_stale();
        Mutex::new(open(GEN.load(Ordering::SeqCst)))
    })
}

fn open(gen: u64) -> Store {
    let path = dir().join(format!("history-{}-{gen}.bin", std::process::id()));
    let file = OpenOptions::new().create(true).truncate(true).read(true).write(true).open(&path).ok();
    Store { file, path, len: 0 }
}

/// Deletes cache files left behind by runs that ended without cleaning up (crashed, killed):
/// files of processes that no longer run, and anything older than `STALE_AFTER`.
fn remove_stale() {
    let Ok(rd) = fs::read_dir(dir()) else { return };
    let now = SystemTime::now();
    let me = std::process::id();
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let pid: Option<u32> = name.strip_prefix("history-").and_then(|r| r.split('-').next()).and_then(|p| p.parse().ok());
        let orphan = pid.map_or(false, |p| p != me && !process_alive(p));
        let old = e.metadata().and_then(|m| m.modified()).ok().and_then(|t| now.duration_since(t).ok()).map_or(false, |age| age > STALE_AFTER);
        if orphan || old {
            let _ = fs::remove_file(e.path());
        }
    }
}

#[cfg(windows)]
pub(crate) fn process_alive(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
    // SAFETY: plain Win32 calls; the handle is closed right away
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return false;
        }
        CloseHandle(h);
        true
    }
}

#[cfg(not(windows))]
pub(crate) fn process_alive(pid: u32) -> bool {
    // Linux; elsewhere fall back to "alive" (the age rule still cleans up)
    std::path::Path::new("/proc").exists().then(|| std::path::Path::new(&format!("/proc/{pid}")).exists()).unwrap_or(true)
}

/// The current cache file generation (a [`Spilled`] from an older one is no longer readable).
pub fn generation() -> u64 {
    store();
    GEN.load(Ordering::SeqCst)
}

/// Starts a fresh, empty cache file (history cleared, project switched).
pub fn reset() {
    let mut s = store().lock();
    let old = std::mem::replace(&mut s.path, PathBuf::new());
    s.file = None;
    let _ = fs::remove_file(old);
    let gen = GEN.fetch_add(1, Ordering::SeqCst) + 1;
    *s = open(gen);
    BYTES_RAW.store(0, Ordering::Relaxed);
}

/// Removes this run's cache file (on exit).
pub fn shutdown() {
    let mut s = store().lock();
    s.file = None;
    let _ = fs::remove_file(&s.path);
}

fn write_one(s: &mut Store, data: &[u8]) -> std::io::Result<BlobRef> {
    let packed = zstd::bulk::compress(data, LEVEL)?;
    let f = s.file.as_mut().ok_or_else(|| std::io::Error::other("cache file unavailable"))?;
    f.seek(SeekFrom::Start(s.len))?;
    f.write_all(&packed)?;
    let r = BlobRef { offset: s.len, len: packed.len() as u32, raw_len: data.len() as u32 };
    s.len += packed.len() as u64;
    Ok(r)
}

/// Compresses and stores one entry's bodies. `None` when the cache can't be written (the
/// caller then keeps the bodies in memory).
pub fn put(request: &[u8], response: Option<&[u8]>) -> Option<Spilled> {
    if request.len() > u32::MAX as usize || response.map_or(false, |r| r.len() > u32::MAX as usize) {
        return None;
    }
    let mut s = store().lock();
    let gen = GEN.load(Ordering::SeqCst);
    let req = write_one(&mut s, request).ok()?;
    let resp = match response {
        Some(r) => Some(write_one(&mut s, r).ok()?),
        None => None,
    };
    BYTES_RAW.fetch_add((request.len() + response.map_or(0, |r| r.len())) as u64, Ordering::Relaxed);
    Some(Spilled { gen, request: req, response: resp })
}

fn read_one(s: &mut Store, r: BlobRef) -> std::io::Result<Vec<u8>> {
    let f = s.file.as_mut().ok_or_else(|| std::io::Error::other("cache file unavailable"))?;
    f.seek(SeekFrom::Start(r.offset))?;
    let mut packed = vec![0u8; r.len as usize];
    f.read_exact(&mut packed)?;
    zstd::bulk::decompress(&packed, r.raw_len as usize)
}

/// Reads an entry's bodies back.
pub fn get(sp: &Spilled) -> std::io::Result<(Vec<u8>, Option<Vec<u8>>)> {
    let mut s = store().lock();
    if sp.gen != GEN.load(Ordering::SeqCst) {
        return Err(std::io::Error::other("the history cache was reset"));
    }
    let req = read_one(&mut s, sp.request)?;
    let resp = match sp.response {
        Some(r) => Some(read_one(&mut s, r)?),
        None => None,
    };
    Ok((req, resp))
}

/// (bytes of bodies stored, size of the cache file)
pub fn stats() -> (u64, u64) {
    (BYTES_RAW.load(Ordering::Relaxed), store().lock().len)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_reset() {
        let html = b"<html><body>".iter().chain(b"hello world ".repeat(500).iter()).chain(b"</body></html>").copied().collect::<Vec<u8>>();
        let a = put(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n", Some(&html)).unwrap();
        let b = put(b"POST /p HTTP/1.1\r\n\r\nbody", None).unwrap();
        let (rq, rs) = get(&a).unwrap();
        assert_eq!(rq, b"GET / HTTP/1.1\r\nHost: x\r\n\r\n");
        assert_eq!(rs.unwrap(), html);
        assert!(a.response.unwrap().len < (html.len() / 10) as u32, "compressed");
        let (rq, rs) = get(&b).unwrap();
        assert_eq!(rq, b"POST /p HTTP/1.1\r\n\r\nbody");
        assert!(rs.is_none());
        // empty bodies too
        let c = put(b"", Some(b"")).unwrap();
        assert_eq!(get(&c).unwrap(), (Vec::new(), Some(Vec::new())));
        reset();
        assert!(get(&a).is_err(), "a reset invalidates older pointers");
        let d = put(b"x", None).unwrap();
        assert_eq!(get(&d).unwrap().0, b"x");
    }
}
