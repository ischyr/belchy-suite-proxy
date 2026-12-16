//! File-backed payload lists (Fuzzer wordlists). A list can be hundreds of MB, so it is never
//! loaded into memory nor sent to the UI: one scan counts the lines and records the byte offset of
//! every STRIDE-th line (a sparse index), and payloads are read on demand in blocks of STRIDE
//! lines. Workers mostly take consecutive indices, so one cached block serves many requests.

use std::fs::File;
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use parking_lot::Mutex;
use serde::Serialize;

const STRIDE: usize = 256;
/// Longest line kept as a payload; longer lines are cut (a stray binary file can't blow up memory).
const MAX_LINE: usize = 64 * 1024;

pub struct FileList {
    pub path: PathBuf,
    pub size: u64,
    /// number of payloads (lines)
    pub len: usize,
    /// byte offset of line k*STRIDE
    index: Vec<u64>,
    /// (block number, its lines)
    block: Mutex<(usize, Vec<String>)>,
    file: Mutex<BufReader<File>>,
}

#[derive(Serialize, Clone)]
pub struct FileInfo {
    pub path: String,
    pub name: String,
    pub size: u64,
    pub lines: usize,
}

impl FileList {
    fn build(path: &Path) -> Result<FileList, String> {
        let f = File::open(path).map_err(|e| format!("Cannot open {}: {e}", path.display()))?;
        let size = f.metadata().map_err(|e| e.to_string())?.len();
        let mut r = BufReader::with_capacity(1 << 20, f);
        let mut index = vec![0u64];
        let mut lines = 0usize;
        let mut pos = 0u64;
        let mut ends_with_newline = true;
        loop {
            let buf = r.fill_buf().map_err(|e| format!("Cannot read {}: {e}", path.display()))?;
            if buf.is_empty() {
                break;
            }
            for i in memchr::memchr_iter(b'\n', buf) {
                lines += 1;
                if lines % STRIDE == 0 {
                    index.push(pos + i as u64 + 1);
                }
            }
            let n = buf.len();
            ends_with_newline = buf[n - 1] == b'\n';
            pos += n as u64;
            r.consume(n);
        }
        if size > 0 && !ends_with_newline {
            lines += 1; // last line without a trailing newline
        }
        let file = BufReader::with_capacity(64 * 1024, File::open(path).map_err(|e| e.to_string())?);
        Ok(FileList { path: path.to_path_buf(), size, len: lines, index, block: Mutex::new((usize::MAX, Vec::new())), file: Mutex::new(file) })
    }

    /// Opens (or reuses) the index for a file; rebuilt when the file changed.
    pub fn open(path: &Path) -> Result<Arc<FileList>, String> {
        static CACHE: Mutex<Vec<(PathBuf, u64, Option<SystemTime>, Arc<FileList>)>> = Mutex::new(Vec::new());
        let meta = std::fs::metadata(path).map_err(|e| format!("Cannot open {}: {e}", path.display()))?;
        if !meta.is_file() {
            return Err(format!("{} is not a file", path.display()));
        }
        let (size, mtime) = (meta.len(), meta.modified().ok());
        if let Some(hit) = CACHE.lock().iter().find(|(p, s, m, _)| p == path && *s == size && *m == mtime) {
            return Ok(hit.3.clone());
        }
        let list = Arc::new(Self::build(path)?);
        let mut c = CACHE.lock();
        c.retain(|(p, _, _, _)| p != path);
        c.push((path.to_path_buf(), size, mtime, list.clone()));
        if c.len() > 8 {
            c.remove(0);
        }
        Ok(list)
    }

    pub fn info(&self) -> FileInfo {
        FileInfo {
            path: self.path.to_string_lossy().into_owned(),
            name: self.path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
            size: self.size,
            lines: self.len,
        }
    }

    /// Payload number `i` (0-based). Out of range → empty string.
    pub fn get(&self, i: usize) -> String {
        if i >= self.len {
            return String::new();
        }
        let b = i / STRIDE;
        let mut cache = self.block.lock();
        if cache.0 != b {
            let mut lines = Vec::with_capacity(STRIDE);
            let mut f = self.file.lock();
            if f.seek(SeekFrom::Start(self.index[b])).is_ok() {
                let mut buf = Vec::new();
                while lines.len() < STRIDE {
                    buf.clear();
                    match f.read_until(b'\n', &mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {
                            while matches!(buf.last(), Some(b'\n') | Some(b'\r')) {
                                buf.pop();
                            }
                            buf.truncate(MAX_LINE);
                            lines.push(String::from_utf8_lossy(&buf).into_owned());
                        }
                    }
                }
            }
            *cache = (b, lines);
        }
        cache.1.get(i % STRIDE).cloned().unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str, content: &[u8]) -> PathBuf {
        let p = std::env::temp_dir().join(format!("belchy-test-{}-{name}", std::process::id()));
        std::fs::write(&p, content).unwrap();
        p
    }

    #[test]
    fn counts_and_reads_lines() {
        // 1000 lines crosses several index blocks; CRLF and a missing final newline handled
        let mut s = String::new();
        for i in 0..999 {
            s.push_str(&format!("payload-{i}\r\n"));
        }
        s.push_str("last-without-newline");
        let p = tmp("list.txt", s.as_bytes());
        let l = FileList::open(&p).unwrap();
        assert_eq!(l.len, 1000);
        assert_eq!(l.get(0), "payload-0");
        assert_eq!(l.get(255), "payload-255");
        assert_eq!(l.get(256), "payload-256");
        assert_eq!(l.get(998), "payload-998");
        assert_eq!(l.get(999), "last-without-newline");
        assert_eq!(l.get(5), "payload-5"); // jump back to an earlier block
        assert_eq!(l.get(1000), "");
        // reopening an unchanged file reuses the index
        assert!(Arc::ptr_eq(&l, &FileList::open(&p).unwrap()));
        std::fs::remove_file(&p).ok();
    }

    #[test]
    fn edge_cases() {
        let p = tmp("empty.txt", b"");
        assert_eq!(FileList::open(&p).unwrap().len, 0);
        let p2 = tmp("blank.txt", b"a\n\nb\n");
        let l = FileList::open(&p2).unwrap();
        assert_eq!((l.len, l.get(0).as_str(), l.get(1).as_str(), l.get(2).as_str()), (3, "a", "", "b"));
        let p3 = tmp("latin1.txt", b"caf\xe9\n");
        assert_eq!(FileList::open(&p3).unwrap().get(0), "caf\u{fffd}");
        for x in [p, p2, p3] {
            std::fs::remove_file(x).ok();
        }
    }
}
