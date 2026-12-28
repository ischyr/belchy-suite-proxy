//! Projects persisted in MongoDB — one database per project, named `belchy_<slug>`.
//!
//! Collections:
//!   meta     { _id: "project", name, client, color, stats, created_ms, opened_ms, belchy }
//!   history  { _id: <entry id>, time_ms, host, port, tls, request, response, status, ... }
//!   kv       { _id: <key>, value: <json string> }   (scope, Repeater tabs, Intruder config, …)
//!   issues   { _id: <issue id>, data: <json string> }, plus { _id: "marks" } for what was deleted
//!   places   { _id: <address id>, row, data: <json string>, request?, response? }
//!
//! Writes are queued and applied by a background task in small batches, so the proxy
//! never waits on the database.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Weak};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use futures_util::TryStreamExt;
use mongodb::bson::{doc, spec::BinarySubtype, Binary, Bson, Document};
use mongodb::options::ClientOptions;
use mongodb::{Client, Collection, Database};
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot};

use crate::findings::{Changes, Marks, SavedPlace, SavedRow};
use crate::engine::{now_ms, Engine, Entry, EntryState};
use crate::http::Target;

pub const DB_PREFIX: &str = "belchy_";
pub const DEFAULT_URI: &str = "mongodb://127.0.0.1:27017";
/// MongoDB documents are limited to 16 MB; larger bodies are truncated in the stored copy.
const MAX_REQUEST: usize = 3 * 1024 * 1024;
const MAX_RESPONSE: usize = 12 * 1024 * 1024;
/// The request / response kept with an issue that isn't about a request in History.
const MAX_EVIDENCE: usize = 1024 * 1024;

#[derive(Clone, Debug, Serialize, Default)]
pub struct ProjectInfo {
    /// "none" (not chosen yet) | "temp" | "mongo"
    pub kind: String,
    pub name: String,
    pub db: Option<String>,
    pub uri: Option<String>,
    /// who the work is for, and the colour that marks it ("" = none)
    pub client: String,
    pub color: String,
}

/// What a project is called and how it is marked.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Label {
    pub name: String,
    pub client: String,
    /// "#rrggbb"
    pub color: String,
}

/// A project in numbers, kept in its meta document so the list needn't open it.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Stats {
    pub requests: i64,
    pub hosts: i64,
    /// the host with the most requests
    pub host: String,
    /// critical, high, medium, low, info
    pub issues: [u32; 5],
    pub activity_ms: i64,
}

#[derive(Default)]
pub struct SavedIssues {
    pub rows: Vec<SavedRow>,
    pub places: Vec<SavedPlace>,
    pub marks: Marks,
}

#[derive(Serialize)]
pub struct ProjectSummary {
    pub db: String,
    pub name: String,
    pub items: u64,
    pub created_ms: i64,
    pub opened_ms: i64,
    pub client: String,
    pub color: String,
    /// last captured, sent or found
    pub activity_ms: i64,
    /// None for a project last used by a version that didn't keep them
    pub stats: Option<Stats>,
    /// listener port of the window that has it open
    pub open_port: Option<u16>,
}

pub enum Op {
    Upsert(u64),
    Delete(Vec<u64>),
    Clear,
    Kv(String, String),
    Issues(Box<Changes>),
    Stats(Stats),
    Flush(oneshot::Sender<()>),
}

/// Connects and pings, failing fast when the server is unreachable.
pub async fn connect(uri: &str) -> Result<Client> {
    let mut opts = ClientOptions::parse(uri).await.context("invalid MongoDB connection string")?;
    opts.app_name = Some("Belchy".into());
    opts.server_selection_timeout = Some(Duration::from_secs(4));
    opts.connect_timeout = Some(Duration::from_secs(4));
    let client = Client::with_options(opts)?;
    ping(&client).await.with_context(|| format!("cannot reach MongoDB at {uri}"))?;
    Ok(client)
}

pub async fn ping(client: &Client) -> Result<()> {
    client.database("admin").run_command(doc! { "ping": 1 }).await?;
    Ok(())
}

/// Lower-case, [a-z0-9_-], max 40 chars — valid in a MongoDB database name.
pub fn slug(name: &str) -> String {
    let mut s = String::new();
    for c in name.trim().chars() {
        if c.is_ascii_alphanumeric() {
            s.push(c.to_ascii_lowercase());
        } else if (c == ' ' || c == '-' || c == '_' || c == '.') && !s.ends_with('_') {
            s.push('_');
        }
    }
    s.trim_matches('_').chars().take(40).collect()
}

fn meta(db: &Database) -> Collection<Document> {
    db.collection("meta")
}

pub fn history(db: &Database) -> Collection<Document> {
    db.collection("history")
}

fn kv(db: &Database) -> Collection<Document> {
    db.collection("kv")
}

pub fn check_db_name(db: &str) -> Result<()> {
    if !db.starts_with(DB_PREFIX) || db.len() <= DB_PREFIX.len() {
        bail!("{db} is not a Belchy project database");
    }
    Ok(())
}

pub async fn list(client: &Client) -> Result<Vec<ProjectSummary>> {
    let names = client
        .list_database_names()
        .filter(doc! { "name": { "$regex": format!("^{DB_PREFIX}") } })
        .await?;
    let all = futures_util::future::try_join_all(names.into_iter().map(|name| summary(client.database(&name), name))).await?;
    let mut out: Vec<ProjectSummary> = all.into_iter().flatten().collect();
    out.sort_by(|a, b| b.opened_ms.cmp(&a.opened_ms));
    Ok(out)
}

async fn summary(db: Database, name: String) -> Result<Option<ProjectSummary>> {
    let Some(m) = meta(&db).find_one(doc! { "_id": "project" }).await? else { return Ok(None) };
    let l = label_of(&m, &name);
    let stats: Option<Stats> = m.get_document("stats").ok().and_then(|d| mongodb::bson::from_document(d.clone()).ok());
    let created_ms = m.get_i64("created_ms").unwrap_or(0);
    let activity_ms = match &stats {
        Some(s) => s.activity_ms,
        // last used by a version without these numbers: its newest request
        None => match history(&db).find_one(doc! {}).sort(doc! { "_id": -1 }).projection(doc! { "time_ms": 1 }).await? {
            Some(d) => d.get_i64("time_ms").unwrap_or(0),
            None => created_ms,
        },
    };
    Ok(Some(ProjectSummary {
        items: history(&db).estimated_document_count().await.unwrap_or(0),
        opened_ms: m.get_i64("opened_ms").unwrap_or(0),
        created_ms,
        activity_ms,
        stats,
        name: l.name,
        client: l.client,
        color: l.color,
        open_port: None,
        db: name,
    }))
}

fn label_of(m: &Document, db: &str) -> Label {
    let s = |k: &str| m.get_str(k).unwrap_or("").to_string();
    Label { name: m.get_str("name").unwrap_or(db).to_string(), client: s("client"), color: s("color") }
}

/// Only "#rrggbb": the value ends up in the page's styles.
fn clean_color(c: &str) -> &str {
    if c.len() == 7 && c.starts_with('#') && c[1..].bytes().all(|b| b.is_ascii_hexdigit()) { c } else { "" }
}

pub async fn set_label(client: &Client, db_name: &str, l: &Label) -> Result<()> {
    check_db_name(db_name)?;
    let name = l.name.trim();
    if name.is_empty() {
        bail!("Please enter a project name");
    }
    let r = meta(&client.database(db_name))
        .update_one(doc! { "_id": "project" }, doc! { "$set": { "name": name, "client": l.client.trim(), "color": clean_color(&l.color) } })
        .await?;
    if r.matched_count == 0 {
        bail!("{db_name} is not a Belchy project");
    }
    Ok(())
}

/// Creates the project database (with its meta document) and returns its name.
pub async fn create(client: &Client, label: &Label) -> Result<String> {
    let name = label.name.trim();
    let s = slug(name);
    if s.is_empty() {
        bail!("Please enter a project name (letters or digits)");
    }
    let db_name = format!("{DB_PREFIX}{s}");
    if client.list_database_names().await?.contains(&db_name) {
        bail!("A project database named {db_name} already exists — open it instead or choose another name");
    }
    let now = now_ms() as i64;
    meta(&client.database(&db_name))
        .insert_one(doc! { "_id": "project", "name": name, "client": label.client.trim(), "color": clean_color(&label.color), "stats": mongodb::bson::to_bson(&Stats { activity_ms: now, ..Default::default() })?, "created_ms": now, "opened_ms": now, "belchy": env!("CARGO_PKG_VERSION") })
        .await?;
    Ok(db_name)
}

/// Loads a project: label, all history entries, the key/value store and the issues.
pub async fn load(db: &Database) -> Result<(Label, Vec<Entry>, HashMap<String, String>, SavedIssues)> {
    let m = meta(db)
        .find_one(doc! { "_id": "project" })
        .await?
        .ok_or_else(|| anyhow!("{} is not a Belchy project", db.name()))?;
    let label = label_of(&m, db.name());
    meta(db)
        .update_one(doc! { "_id": "project" }, doc! { "$set": { "opened_ms": now_ms() as i64 } })
        .await?;

    let mut entries = Vec::new();
    let mut cur = history(db).find(doc! {}).sort(doc! { "_id": 1 }).await?;
    while let Some(d) = cur.try_next().await? {
        if let Some(e) = doc_to_entry(&d) {
            entries.push(e);
        }
    }
    let mut map = HashMap::new();
    let mut cur = kv(db).find(doc! {}).await?;
    while let Some(d) = cur.try_next().await? {
        if let (Ok(k), Ok(v)) = (d.get_str("_id"), d.get_str("value")) {
            map.insert(k.to_string(), v.to_string());
        }
    }
    Ok((label, entries, map, load_issues(db).await?))
}

fn issue_rows(db: &Database) -> Collection<Document> {
    db.collection("issues")
}

fn issue_places(db: &Database) -> Collection<Document> {
    db.collection("places")
}

async fn load_issues(db: &Database) -> Result<SavedIssues> {
    let mut out = SavedIssues::default();
    let mut cur = issue_rows(db).find(doc! {}).await?;
    while let Some(d) = cur.try_next().await? {
        let data = d.get_str("data").unwrap_or("");
        if d.get_str("_id") == Ok("marks") {
            out.marks = serde_json::from_str(data).unwrap_or_default();
        } else if let Ok(r) = serde_json::from_str(data) {
            out.rows.push(r);
        }
    }
    let mut cur = issue_places(db).find(doc! {}).await?;
    while let Some(d) = cur.try_next().await? {
        let Some(mut p) = d.get_str("data").ok().and_then(|s| serde_json::from_str::<SavedPlace>(s).ok()) else { continue };
        let bytes = |k: &str| match d.get(k) {
            Some(Bson::Binary(b)) => Some(Arc::new(b.bytes.clone())),
            _ => None,
        };
        p.evidence = bytes("request").map(|r| (r, bytes("response")));
        out.places.push(p);
    }
    Ok(out)
}

async fn write_issues(db: &Database, c: Changes) -> Result<()> {
    let ids = |v: &[u64]| v.iter().map(|i| *i as i64).collect::<Vec<i64>>();
    if c.cleared {
        issue_rows(db).delete_many(doc! {}).await?;
        issue_places(db).delete_many(doc! {}).await?;
    }
    if !c.gone_rows.is_empty() {
        issue_rows(db).delete_many(doc! { "_id": { "$in": ids(&c.gone_rows) } }).await?;
        issue_places(db).delete_many(doc! { "row": { "$in": ids(&c.gone_rows) } }).await?;
    }
    if !c.gone_places.is_empty() {
        issue_places(db).delete_many(doc! { "_id": { "$in": ids(&c.gone_places) } }).await?;
    }
    if let Some(m) = &c.marks {
        issue_rows(db).replace_one(doc! { "_id": "marks" }, doc! { "_id": "marks", "data": serde_json::to_string(m)? }).upsert(true).await?;
    }
    for r in &c.rows {
        let id = r.issue.id as i64;
        issue_rows(db).replace_one(doc! { "_id": id }, doc! { "_id": id, "data": serde_json::to_string(r)? }).upsert(true).await?;
    }
    for chunk in c.places.chunks(200) {
        let mut docs = Vec::new();
        for p in chunk {
            let mut d = doc! { "_id": p.id as i64, "row": p.row as i64, "data": serde_json::to_string(p)? };
            if let Some((req, resp)) = &p.evidence {
                d.insert("request", bin(req, MAX_EVIDENCE));
                if let Some(r) = resp {
                    d.insert("response", bin(r, MAX_EVIDENCE));
                }
            }
            docs.push(d);
        }
        // an address is written once and never changes
        issue_places(db).insert_many(docs).await?;
    }
    Ok(())
}

pub async fn drop_project(client: &Client, db_name: &str) -> Result<()> {
    check_db_name(db_name)?;
    let db = client.database(db_name);
    if meta(&db).find_one(doc! { "_id": "project" }).await?.is_none() {
        bail!("{db_name} is not a Belchy project");
    }
    db.drop().await?;
    Ok(())
}

/// Writes every current history entry and key/value pair into a (new) project database.
pub async fn write_all(db: &Database, eng: &Engine, kv_map: &HashMap<String, String>) -> Result<()> {
    let ids: Vec<u64> = eng.summaries().iter().map(|s| s.id).collect();
    for chunk in ids.chunks(250) {
        let docs: Vec<Document> = chunk.iter().filter_map(|&id| eng.with_entry(id, entry_to_doc)).collect();
        if !docs.is_empty() {
            history(db).insert_many(docs).await?;
        }
    }
    for (k, v) in kv_map {
        kv(db).update_one(doc! { "_id": k }, doc! { "$set": { "value": v } }).upsert(true).await?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------- mapping

fn bin(bytes: &[u8], max: usize) -> Bson {
    Bson::Binary(Binary { subtype: BinarySubtype::Generic, bytes: bytes[..bytes.len().min(max)].to_vec() })
}

fn state_str(s: EntryState) -> &'static str {
    match s {
        EntryState::Pending => "pending",
        EntryState::Intercepted => "intercepted",
        EntryState::Done => "done",
        EntryState::Error => "error",
        EntryState::Dropped => "dropped",
    }
}

pub fn entry_to_doc(e: &Entry) -> Document {
    let mut d = doc! {
        "_id": e.id as i64,
        "time_ms": e.time_ms as i64,
        "host": e.target.host.clone(),
        "port": e.target.port as i32,
        "tls": e.target.tls,
        "request": bin(&e.request, MAX_REQUEST),
        "state": state_str(e.state),
        "edited": e.edited,
        "comment": e.comment.clone(),
    };
    let mut truncated = e.request.len() > MAX_REQUEST;
    if let Some(r) = &e.response {
        d.insert("response", bin(r, MAX_RESPONSE));
        truncated |= r.len() > MAX_RESPONSE;
    }
    if let Some(s) = e.status {
        d.insert("status", s as i32);
    }
    if let Some(ms) = e.duration_ms {
        d.insert("duration_ms", ms as i64);
    }
    if let Some(err) = &e.error {
        d.insert("error", err.clone());
    }
    if let Some(hl) = &e.highlight {
        d.insert("highlight", hl.clone());
    }
    if !e.ai_note.is_empty() {
        d.insert("ai_note", e.ai_note.clone());
    }
    if truncated {
        d.insert("truncated", true);
    }
    d
}

pub fn doc_to_entry(d: &Document) -> Option<Entry> {
    let bytes = |k: &str| match d.get(k) {
        Some(Bson::Binary(b)) => Some(b.bytes.clone()),
        _ => None,
    };
    let mut error = d.get_str("error").ok().map(String::from);
    let state = match d.get_str("state").unwrap_or("done") {
        "done" => EntryState::Done,
        "error" => EntryState::Error,
        "dropped" => EntryState::Dropped,
        _ => {
            // was in flight when Belchy closed
            error.get_or_insert_with(|| "Interrupted: Belchy was closed before the response arrived".into());
            EntryState::Error
        }
    };
    Some(Entry {
        id: d.get_i64("_id").ok()? as u64,
        time_ms: d.get_i64("time_ms").unwrap_or(0) as u64,
        target: Target {
            host: d.get_str("host").ok()?.to_string(),
            port: d.get_i32("port").unwrap_or(80) as u16,
            tls: d.get_bool("tls").unwrap_or(false),
        },
        request: bytes("request")?,
        response: bytes("response"),
        status: d.get_i32("status").ok().map(|s| s as u16),
        duration_ms: d.get_i64("duration_ms").ok().map(|v| v as u64),
        state,
        error,
        edited: d.get_bool("edited").unwrap_or(false),
        highlight: d.get_str("highlight").ok().map(String::from),
        comment: d.get_str("comment").unwrap_or("").to_string(),
        ai_note: d.get_str("ai_note").unwrap_or("").to_string(),
        ..Entry::new(0, 0, Target { host: String::new(), port: 0, tls: false }, Vec::new())
    })
}

// ---------------------------------------------------------------------------- writer

/// Starts the background writer for a project database; drop the sender to stop it
/// (queued operations are still written first).
pub fn spawn_writer(db: Database, eng: Weak<Engine>) -> mpsc::UnboundedSender<Op> {
    let (tx, mut rx) = mpsc::unbounded_channel::<Op>();
    tauri::async_runtime::spawn(async move {
        while let Some(first) = rx.recv().await {
            let mut ops = vec![first];
            if !matches!(ops[0], Op::Flush(_)) {
                // gather a batch for up to 250 ms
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
            if let Err(e) = apply(&db, &eng, ops).await {
                if let Some(eng) = eng.upgrade() {
                    eng.report_db_error(&format!("{e:#}"));
                }
            }
        }
    });
    tx
}

async fn write_entries(db: &Database, eng: &Weak<Engine>, pending: &mut Vec<u64>, seen: &mut HashSet<u64>) -> Result<()> {
    let Some(eng) = eng.upgrade() else { return Ok(()) };
    for id in pending.drain(..) {
        seen.remove(&id);
        // entries deleted from memory meanwhile are simply skipped
        if let Some(d) = eng.with_entry(id, entry_to_doc) {
            history(db).replace_one(doc! { "_id": id as i64 }, d).upsert(true).await?;
        }
    }
    Ok(())
}

async fn apply(db: &Database, eng: &Weak<Engine>, ops: Vec<Op>) -> Result<()> {
    let mut pending: Vec<u64> = Vec::new();
    let mut seen: HashSet<u64> = HashSet::new();
    for op in ops {
        match op {
            Op::Upsert(id) => {
                if seen.insert(id) {
                    pending.push(id);
                }
            }
            Op::Delete(ids) => {
                write_entries(db, eng, &mut pending, &mut seen).await?;
                let ids: Vec<i64> = ids.into_iter().map(|i| i as i64).collect();
                history(db).delete_many(doc! { "_id": { "$in": ids } }).await?;
            }
            Op::Clear => {
                pending.clear();
                seen.clear();
                history(db).delete_many(doc! {}).await?;
            }
            Op::Kv(k, v) => {
                kv(db).update_one(doc! { "_id": k }, doc! { "$set": { "value": v } }).upsert(true).await?;
            }
            Op::Issues(c) => write_issues(db, *c).await?,
            Op::Stats(s) => {
                meta(db).update_one(doc! { "_id": "project" }, doc! { "$set": { "stats": mongodb::bson::to_bson(&s)? } }).await?;
            }
            Op::Flush(ack) => {
                write_entries(db, eng, &mut pending, &mut seen).await?;
                let _ = ack.send(());
            }
        }
    }
    write_entries(db, eng, &mut pending, &mut seen).await
}
