//! Builds the CVE list that ships inside Belchy (`assets/cve.bin`) from downloaded NVD feeds.
//!
//! cargo run --release --example cvepack -- <folder> [web|full] <out>
//!
//! The folder holds `*.json.gz` feeds from https://nvd.nist.gov/feeds/json/cve/2.0/ and `kev.json`
//! (https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json).
#![allow(dead_code)]

#[path = "../src/cvedb.rs"]
mod cvedb;

use std::sync::Mutex;

fn main() -> anyhow::Result<()> {
    let a: Vec<String> = std::env::args().skip(1).collect();
    anyhow::ensure!(a.len() == 3, "usage: cvepack <folder> web|full <out>");
    let t = std::time::Instant::now();
    let mut feeds: Vec<_> = std::fs::read_dir(&a[0])?.flatten().map(|e| e.path()).filter(|p| p.to_string_lossy().ends_with(".json.gz")).collect();
    feeds.sort_by_key(|p| std::fs::metadata(p).map(|m| m.len()).unwrap_or(0));
    let queue = Mutex::new(feeds);
    let all = Mutex::new(Vec::new());
    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| loop {
                let Some(p) = queue.lock().unwrap().pop() else { break };
                let mut mine = Vec::new();
                let f = std::fs::File::open(&p).unwrap();
                cvedb::read_feed(flate2::read::GzDecoder::new(f), &mut |_, r| {
                    mine.extend(r);
                    true
                })
                .unwrap();
                eprintln!("{}: {}", p.display(), mine.len());
                all.lock().unwrap().extend(mine);
            });
        }
    });
    let mut recs = all.into_inner().unwrap();
    cvedb::apply_kev(&mut recs, &cvedb::read_kev(&std::fs::read(std::path::Path::new(&a[0]).join("kev.json"))?)?);
    if a[1] == "web" {
        recs = cvedb::built_in(recs);
    }
    let date = time::OffsetDateTime::now_utc().date().to_string();
    let out = cvedb::pack(recs, &a[1], &date, 19)?;
    std::fs::write(&a[2], &out)?;
    let db = cvedb::Db::open(out.into())?;
    eprintln!("{:?} in {:.1}s, {} bytes", db.head, t.elapsed().as_secs_f32(), std::fs::metadata(&a[2])?.len());
    Ok(())
}
