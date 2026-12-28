//! The issue list: one row per finding and host, with every address where it was seen.
//!
//! A header that is missing on 80 pages is one issue with 80 addresses. Each address keeps its own
//! id, evidence, insertion point and report text, so "open issue #12" and snapshots point at the
//! exact place even when several share a row. The row's id is the id of its first address and stays
//! the same when that address is removed.
//!
//! Saved projects keep their issues: `track` records what changed since the last `take_changes`,
//! which project.rs writes to the database, and `load` puts everything back.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::checks::{Issue, Severity};

const MAX_ROWS: usize = 5000;
/// Addresses listed for one issue; a check that fires on more only says so.
pub const MAX_PLACES: usize = 1000;
/// Passive findings keep the exchange itself for this many addresses; the others are read from History.
pub const KEEP_EVIDENCE: usize = 40;

pub type Bytes = Arc<Vec<u8>>;

/// What makes two findings one issue, and what makes two addresses the same.
pub struct Key {
    /// None: the same check, name, severity, confidence and origin
    pub group: Option<String>,
    pub place: String,
}

impl From<String> for Key {
    fn from(place: String) -> Self {
        Key { group: None, place }
    }
}

impl Key {
    /// A passive finding: `what` names the finding on its host, the path tells the addresses apart.
    pub fn passive(what: String, path: &str) -> Self {
        Key { place: format!("{what}\u{1}{path}"), group: Some(what) }
    }
}

struct Place {
    id: u64,
    /// what makes this address the same as another (`Key::place`)
    key: String,
    url: String,
    param: Option<String>,
    payload: Option<String>,
    detail: String,
    time: u64,
    entry_id: Option<u64>,
    evidence: Option<(Bytes, Option<Bytes>)>,
}

struct Row {
    /// as raised at its first address; `id`, `addresses` and `more` belong to the row
    issue: Issue,
    group: String,
    places: Vec<Place>,
}

/// An issue as a saved project keeps it (its addresses are saved one by one).
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct SavedRow {
    pub group: String,
    pub issue: Issue,
}

/// One address as a saved project keeps it.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct SavedPlace {
    pub id: u64,
    pub row: u64,
    pub key: String,
    pub url: String,
    pub param: Option<String>,
    pub payload: Option<String>,
    pub detail: String,
    pub time: u64,
    pub entry_id: Option<u64>,
    /// the exchange, for findings whose requests are not in History
    #[serde(skip)]
    pub evidence: Option<(Bytes, Option<Bytes>)>,
}

/// What the user deleted: it stays away after reopening the project too.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(default)]
pub struct Marks {
    /// whole passive issues
    pub gone: HashSet<String>,
    /// single addresses
    pub dropped: HashSet<String>,
}

/// Changes to write to the project, in this order: clear, delete, write.
#[derive(Clone, Debug, Default)]
pub struct Changes {
    pub cleared: bool,
    pub gone_rows: Vec<u64>,
    pub gone_places: Vec<u64>,
    pub rows: Vec<SavedRow>,
    pub places: Vec<SavedPlace>,
    pub marks: Option<Marks>,
}

impl Changes {
    pub fn is_empty(&self) -> bool {
        !self.cleared && self.gone_rows.is_empty() && self.gone_places.is_empty() && self.rows.is_empty() && self.places.is_empty() && self.marks.is_none()
    }
}

#[derive(Default)]
struct Dirty {
    cleared: bool,
    gone_rows: Vec<u64>,
    gone_places: Vec<u64>,
    rows: HashSet<u64>,
    places: HashSet<u64>,
    marks: bool,
}

/// One address of an issue, for the list in the detail panel.
#[derive(Serialize, Clone, Debug)]
pub struct PlaceRow {
    pub id: u64,
    pub url: String,
    pub param: Option<String>,
    pub payload: Option<String>,
    /// first line of the report where it differs from the other addresses
    pub note: String,
    pub time: u64,
    pub entry_id: Option<u64>,
}

#[derive(PartialEq, Debug)]
pub enum Added {
    New,
    /// a further address of the issue with this id
    Address { row: u64 },
    Known,
}

#[derive(Default)]
pub struct Findings {
    rows: Vec<Row>,
    by_group: HashMap<String, u64>,
    seen: HashSet<String>,
    /// what the user deleted stays away until the list is cleared
    marks: Marks,
    /// Some while a saved project is open
    dirty: Option<Dirty>,
}

impl Findings {
    fn row(&self, id: u64) -> Option<&Row> {
        self.rows.iter().find(|r| r.issue.id == id)
    }

    /// Whether this finding is worth building at all: None when it is known already, otherwise
    /// whether its exchange has to be kept.
    pub fn wants(&self, key: &Key) -> Option<bool> {
        let group = key.group.as_deref()?;
        if self.marks.gone.contains(group) || self.seen.contains(&key.place) {
            return None;
        }
        let Some(row) = self.by_group.get(group).and_then(|id| self.row(*id)) else { return Some(true) };
        (!row.issue.more).then_some(row.places.len() < KEEP_EVIDENCE)
    }

    pub fn add(&mut self, mut issue: Issue, evidence: Option<(Bytes, Option<Bytes>)>, key: Key) -> Added {
        let group = key.group.unwrap_or_else(|| format!("x|{}|{}|{:?}|{:?}|{}|{}", issue.check_id, issue.name, issue.severity, issue.confidence, issue.source, issue.target.origin()));
        if self.marks.gone.contains(&group) || self.seen.contains(&key.place) {
            return Added::Known;
        }
        let place = Place {
            id: issue.id,
            key: key.place.clone(),
            url: issue.url.clone(),
            param: issue.param.clone(),
            payload: issue.payload.clone(),
            detail: issue.detail.clone(),
            time: issue.time,
            entry_id: issue.entry_id,
            evidence,
        };
        let known = self.by_group.get(&group).copied();
        if let Some(row) = known.and_then(|id| self.rows.iter_mut().find(|r| r.issue.id == id)) {
            if row.places.len() >= MAX_PLACES {
                let first = !row.issue.more;
                row.issue.more = true;
                if let (true, Some(d)) = (first, &mut self.dirty) {
                    d.rows.insert(row.issue.id);
                }
                return if first { Added::Address { row: row.issue.id } } else { Added::Known };
            }
            self.seen.insert(key.place);
            if let Some(d) = &mut self.dirty {
                d.places.insert(place.id);
            }
            row.places.push(place);
            row.issue.addresses = row.places.len();
            return Added::Address { row: row.issue.id };
        }
        self.seen.insert(key.place);
        issue.addresses = 1;
        issue.more = false;
        self.by_group.insert(group.clone(), issue.id);
        if let Some(d) = &mut self.dirty {
            d.places.insert(place.id);
            d.rows.insert(issue.id);
        }
        self.rows.push(Row { issue, group, places: vec![place] });
        // full: the oldest of the least important ones go
        while self.rows.len() > MAX_ROWS {
            let last = self.rows.len() - 1;
            let at = [Severity::Info, Severity::Low].iter().find_map(|s| self.rows[..last].iter().position(|d| d.issue.severity == *s)).unwrap_or(0);
            let r = self.rows.remove(at);
            self.by_group.remove(&r.group);
            if let Some(d) = &mut self.dirty {
                d.gone_rows.push(r.issue.id);
            }
        }
        Added::New
    }

    pub fn len(&self) -> usize {
        self.rows.len()
    }

    /// The issues, one per row.
    pub fn rows(&self) -> Vec<Issue> {
        self.rows.iter().map(|r| r.issue.clone()).collect()
    }

    pub fn count(&self, row: u64) -> Option<(usize, bool)> {
        self.row(row).map(|r| (r.issue.addresses, r.issue.more))
    }

    fn at(r: &Row, p: &Place) -> Issue {
        Issue { id: p.id, url: p.url.clone(), param: p.param.clone(), payload: p.payload.clone(), detail: p.detail.clone(), time: p.time, entry_id: p.entry_id, ..r.issue.clone() }
    }

    /// Every address as an issue of its own (for the pages that work per endpoint).
    pub fn flat(&self) -> Vec<Issue> {
        self.rows.iter().flat_map(|r| r.places.iter().map(move |p| Self::at(r, p))).collect()
    }

    /// The issue at the address with this id (or, for the id of a row, its first one), the id of its
    /// row, and the exchange if it was kept.
    #[allow(clippy::type_complexity)]
    pub fn get(&self, id: u64) -> Option<(Issue, u64, Option<(Bytes, Option<Bytes>)>)> {
        let (r, p) = self
            .rows
            .iter()
            .find_map(|r| r.places.iter().find(|p| p.id == id).map(|p| (r, p)))
            .or_else(|| self.row(id).and_then(|r| r.places.first().map(|p| (r, p))))?;
        Some((Self::at(r, p), r.issue.id, p.evidence.clone()))
    }

    pub fn places(&self, row: u64) -> Vec<PlaceRow> {
        let Some(r) = self.row(row) else { return Vec::new() };
        let line = |p: &Place| p.detail.lines().next().unwrap_or("").chars().take(140).collect::<String>();
        let first = r.places.first().map(line).unwrap_or_default();
        let differ = r.places.iter().any(|p| line(p) != first);
        r.places
            .iter()
            .map(|p| PlaceRow {
                id: p.id,
                url: p.url.clone(),
                param: p.param.clone(),
                payload: p.payload.clone(),
                note: if differ { line(p) } else { String::new() },
                time: p.time,
                entry_id: p.entry_id,
            })
            .collect()
    }

    /// Rows with an address, insertion point or report that contains `q`.
    pub fn search(&self, q: &str) -> Vec<u64> {
        let q = q.to_lowercase();
        let has = |s: &str| s.to_lowercase().contains(&q);
        self.rows.iter().filter(|r| r.places.iter().any(|p| has(&p.url) || p.param.as_deref().is_some_and(has) || has(&p.detail))).map(|r| r.issue.id).collect()
    }

    /// Deletes whole issues.
    pub fn delete(&mut self, rows: &[u64]) {
        let (by_group, marks, dirty) = (&mut self.by_group, &mut self.marks, &mut self.dirty);
        self.rows.retain(|r| {
            let drop = rows.contains(&r.issue.id);
            if drop {
                by_group.remove(&r.group);
                if r.issue.source == "passive" {
                    marks.gone.insert(r.group.clone());
                } else {
                    marks.dropped.extend(r.places.iter().map(|p| p.key.clone()));
                }
                if let Some(d) = dirty {
                    d.gone_rows.push(r.issue.id);
                    d.marks = true;
                }
            }
            !drop
        });
    }

    /// Deletes single addresses; an issue without any left goes too. Returns the rows that changed.
    pub fn delete_places(&mut self, ids: &[u64]) -> Vec<u64> {
        let mut changed = Vec::new();
        for r in &mut self.rows {
            let n = r.places.len();
            let (marks, dirty) = (&mut self.marks, &mut self.dirty);
            r.places.retain(|p| {
                let drop = ids.contains(&p.id);
                if drop {
                    marks.dropped.insert(p.key.clone());
                    if let Some(d) = dirty {
                        d.gone_places.push(p.id);
                        d.marks = true;
                    }
                }
                !drop
            });
            if r.places.len() == n {
                continue;
            }
            changed.push(r.issue.id);
            if let Some(d) = &mut self.dirty {
                if r.places.is_empty() {
                    d.gone_rows.push(r.issue.id);
                } else {
                    d.rows.insert(r.issue.id);
                }
            }
            // the row shows its first address
            if let Some(p) = r.places.first() {
                let id = r.issue.id;
                r.issue = Self::at(r, p);
                r.issue.id = id;
                r.issue.addresses = r.places.len();
            }
        }
        let by_group = &mut self.by_group;
        self.rows.retain(|r| {
            if r.places.is_empty() {
                by_group.remove(&r.group);
            }
            !r.places.is_empty()
        });
        changed
    }

    pub fn clear(&mut self) {
        let dirty = self.dirty.is_some().then(|| Dirty { cleared: true, ..Default::default() });
        *self = Self { dirty, ..Default::default() };
    }

    /// Issues per severity: critical, high, medium, low, info.
    pub fn tally(&self) -> [u32; 5] {
        let mut n = [0; 5];
        for r in &self.rows {
            n[4 - r.issue.severity as usize] += 1;
        }
        n
    }

    // ---- saved projects

    /// Everything in the list, as changes to an empty project; from now on changes are recorded.
    pub fn track_all(&mut self) {
        let rows = self.rows.iter().map(|r| r.issue.id).collect();
        let places = self.rows.iter().flat_map(|r| r.places.iter().map(|p| p.id)).collect();
        self.dirty = Some(Dirty { rows, places, marks: self.marks != Marks::default(), ..Default::default() });
    }

    /// Replaces the list with a saved project's (`track`) or an empty one. Returns the highest id.
    pub fn load(&mut self, rows: Vec<SavedRow>, places: Vec<SavedPlace>, marks: Marks, track: bool) -> u64 {
        *self = Self { dirty: track.then(Dirty::default), marks, ..Default::default() };
        let mut top = 0;
        let mut by_row: HashMap<u64, Vec<Place>> = HashMap::new();
        for p in places {
            top = top.max(p.id);
            let place = Place { id: p.id, key: p.key, url: p.url, param: p.param, payload: p.payload, detail: p.detail, time: p.time, entry_id: p.entry_id, evidence: p.evidence };
            by_row.entry(p.row).or_default().push(place);
        }
        self.seen.extend(self.marks.dropped.iter().cloned());
        for SavedRow { group, mut issue } in rows {
            top = top.max(issue.id);
            let Some(mut places) = by_row.remove(&issue.id) else { continue };
            places.sort_by_key(|p| p.id);
            self.seen.extend(places.iter().map(|p| p.key.clone()));
            issue.addresses = places.len();
            self.by_group.insert(group.clone(), issue.id);
            self.rows.push(Row { issue, group, places });
        }
        self.rows.sort_by_key(|r| r.issue.id);
        top
    }

    /// What changed since the last call (nothing unless a saved project is open).
    pub fn take_changes(&mut self) -> Changes {
        let Some(d) = self.dirty.as_mut().map(std::mem::take) else { return Changes::default() };
        if d.rows.is_empty() && d.places.is_empty() && d.gone_rows.is_empty() && d.gone_places.is_empty() && !d.cleared && !d.marks {
            return Changes::default();
        }
        let mut out = Changes { cleared: d.cleared, gone_rows: d.gone_rows, gone_places: d.gone_places, marks: d.marks.then(|| self.marks.clone()), ..Default::default() };
        // new findings are at the end of the list; stop as soon as all of them are found
        let (mut rows, mut places) = (d.rows.len(), d.places.len());
        for r in self.rows.iter().rev() {
            if rows == 0 && places == 0 {
                break;
            }
            if d.rows.contains(&r.issue.id) {
                rows -= 1;
                out.rows.push(SavedRow { group: r.group.clone(), issue: r.issue.clone() });
            }
            for p in r.places.iter().rev() {
                if places == 0 {
                    break;
                }
                if !d.places.contains(&p.id) {
                    continue;
                }
                places -= 1;
                // passive findings are about a request in History: no second copy of it
                let in_history = r.issue.source == "passive" && p.entry_id.is_some();
                out.places.push(SavedPlace {
                    id: p.id,
                    row: r.issue.id,
                    key: p.key.clone(),
                    url: p.url.clone(),
                    param: p.param.clone(),
                    payload: p.payload.clone(),
                    detail: p.detail.clone(),
                    time: p.time,
                    entry_id: p.entry_id,
                    evidence: p.evidence.clone().filter(|_| !in_history),
                });
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::Confidence;
    use crate::http::Target;

    fn issue(id: u64, url: &str, severity: Severity) -> Issue {
        let target = Target { host: "shop.example".into(), port: 443, tls: true };
        Issue {
            id,
            check_id: "missing-x".into(),
            name: "Missing X".into(),
            severity,
            confidence: Confidence::Firm,
            source: "passive".into(),
            host: target.host.clone(),
            url: format!("https://shop.example{url}"),
            param: None,
            payload: None,
            detail: format!("Seen: {url}"),
            description: String::new(),
            remediation: String::new(),
            time: id,
            entry_id: Some(id),
            addresses: 1,
            more: false,
            target,
        }
    }

    fn add(f: &mut Findings, id: u64, path: &str) -> Added {
        let key = Key::passive("p|missing-x|https://shop.example".into(), path);
        let keep = f.wants(&key);
        f.add(issue(id, path, Severity::Low), keep.unwrap_or(false).then(|| (Arc::new(vec![id as u8]), None)), key)
    }

    #[test]
    fn eighty_pages_are_one_issue() {
        let mut f = Findings::default();
        assert_eq!(add(&mut f, 1, "/p1"), Added::New);
        for i in 2..=80 {
            assert_eq!(add(&mut f, i, &format!("/p{i}")), Added::Address { row: 1 });
        }
        assert_eq!(add(&mut f, 99, "/p7"), Added::Known);
        assert_eq!((f.len(), f.count(1), f.flat().len()), (1, Some((80, false)), 80));
        let p = f.places(1);
        assert_eq!((p.len(), p[79].url.as_str(), p[79].note.as_str()), (80, "https://shop.example/p80", "Seen: /p80"));
        // each address has its own id and evidence; late ones are read from History
        let (i, row, ev) = f.get(40).unwrap();
        assert_eq!((i.url.as_str(), i.id, row, ev.unwrap().0[0]), ("https://shop.example/p40", 40, 1, 40));
        let (i, row, ev) = f.get(41).unwrap();
        assert!(ev.is_none());
        assert_eq!((i.entry_id, row), (Some(41), 1));
        assert_eq!(f.search("/P80"), vec![1]);
        assert!(f.search("/p81").is_empty());
    }

    #[test]
    fn the_list_of_addresses_ends_somewhere() {
        let mut f = Findings::default();
        for i in 1..=MAX_PLACES as u64 {
            add(&mut f, i, &format!("/p{i}"));
        }
        assert_eq!(add(&mut f, 5000, "/one-more"), Added::Address { row: 1 }, "tells the page once that there are more");
        assert_eq!(add(&mut f, 5001, "/two-more"), Added::Known);
        assert_eq!(f.count(1), Some((MAX_PLACES, true)));
        assert!(f.wants(&Key::passive("p|missing-x|https://shop.example".into(), "/three-more")).is_none());
    }

    #[test]
    fn different_findings_stay_apart() {
        let mut f = Findings::default();
        assert_eq!(f.add(issue(1, "/a", Severity::High), None, "a|/a".to_string().into()), Added::New);
        assert_eq!(f.add(issue(2, "/b", Severity::High), None, "a|/b".to_string().into()), Added::Address { row: 1 });
        assert_eq!(f.add(issue(3, "/b", Severity::Low), None, "a|/b|low".to_string().into()), Added::New, "another severity");
        let mut other = issue(4, "/c", Severity::High);
        other.name = "Something else".into();
        assert_eq!(f.add(other, None, "a|/c".to_string().into()), Added::New);
        let mut host = issue(5, "/d", Severity::High);
        host.target.port = 8443;
        assert_eq!(f.add(host, None, "a|/d".to_string().into()), Added::New, "another origin");
    }

    #[test]
    fn a_saved_project_gets_its_issues_back() {
        // the database, as project.rs keeps it
        #[derive(Default)]
        struct Db(std::collections::BTreeMap<u64, SavedRow>, std::collections::BTreeMap<u64, SavedPlace>, Marks);
        impl Db {
            fn write(&mut self, c: Changes) {
                if c.cleared {
                    *self = Db::default();
                }
                for id in c.gone_rows {
                    self.0.remove(&id);
                    self.1.retain(|_, p| p.row != id);
                }
                for id in c.gone_places {
                    self.1.remove(&id);
                }
                self.0.extend(c.rows.into_iter().map(|r| (r.issue.id, r)));
                self.1.extend(c.places.into_iter().map(|p| (p.id, p)));
                self.2 = c.marks.unwrap_or(std::mem::take(&mut self.2));
            }
            fn open(&self) -> (Findings, u64) {
                let mut f = Findings::default();
                let top = f.load(self.0.values().cloned().collect(), self.1.values().cloned().collect(), self.2.clone(), true);
                (f, top)
            }
        }
        let mut db = Db::default();
        let mut f = Findings::default();
        add(&mut f, 1, "/before-saving");
        assert!(f.take_changes().is_empty(), "a temporary project records nothing");
        f.track_all();
        db.write(f.take_changes());
        for i in 2..=5 {
            add(&mut f, i, &format!("/p{i}"));
        }
        let mut active = issue(6, "/login", Severity::High);
        active.source = "active".into();
        f.add(active, Some((Arc::new(b"GET".to_vec()), None)), "sqli|/login".to_string().into());
        f.delete_places(&[1]);
        let c = f.take_changes();
        assert!(c.places.iter().all(|p| p.evidence.is_some() == (p.id == 6)), "passive evidence is in History already");
        db.write(c);
        assert!(f.take_changes().is_empty());

        let (mut g, top) = db.open();
        assert_eq!((top, g.len(), g.tally()), (6, 2, [0, 1, 0, 1, 0]));
        assert_eq!((g.rows()[0].id, g.rows()[0].url.as_str(), g.rows()[0].addresses), (1, "https://shop.example/p2", 4));
        assert_eq!(g.get(6).unwrap().2.unwrap().0.as_slice(), b"GET");
        assert!(g.take_changes().is_empty(), "opening is not a change");
        assert_eq!(add(&mut g, 7, "/p3"), Added::Known);
        assert_eq!(add(&mut g, 7, "/before-saving"), Added::Known, "a deleted address stays away");
        assert_eq!(add(&mut g, 7, "/p7"), Added::Address { row: 1 });
        g.delete(&[1, 6]);
        db.write(g.take_changes());
        let (mut g, _) = db.open();
        assert_eq!((g.len(), db.1.len()), (0, 0));
        assert_eq!(add(&mut g, 8, "/p8"), Added::Known, "so does a deleted issue");
        g.clear();
        db.write(g.take_changes());
        assert_eq!(add(&mut db.open().0, 9, "/p8"), Added::New);
    }

    #[test]
    fn deleting() {
        let mut f = Findings::default();
        for i in 1..=3 {
            add(&mut f, i, &format!("/p{i}"));
        }
        // the first address goes: the row keeps its id and shows the next one
        assert_eq!(f.delete_places(&[1]), vec![1]);
        assert_eq!((f.rows()[0].id, f.rows()[0].url.as_str(), f.rows()[0].addresses), (1, "https://shop.example/p2", 2));
        assert_eq!(f.get(1).unwrap().0.id, 2);
        assert_eq!(add(&mut f, 9, "/p1"), Added::Known, "a deleted address does not come back");
        f.delete_places(&[2, 3]);
        assert_eq!(f.len(), 0);
        assert_eq!(add(&mut f, 10, "/p10"), Added::New, "new pages are still reported");
        // the whole issue goes: other pages do not bring it back, clearing does
        f.delete(&[10]);
        assert_eq!(add(&mut f, 11, "/p11"), Added::Known);
        f.clear();
        assert_eq!(add(&mut f, 12, "/p11"), Added::New);
    }
}
