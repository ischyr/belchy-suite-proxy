//! Tauri commands invoked from the UI.

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, State};

use crate::ca;
use crate::engine::{Engine, ProxyStatus, Settings, Summary};
use crate::http::{self, MessageView, Target};
use crate::intercept::{Decision, Kind, PendingView};
use crate::intruder::{AttackConfig, AttackInfo, GrepRow, GrepRule, ResultView, StartInfo};
use crate::tools::{self, DiffResult};
use crate::project::{self, ProjectInfo, ProjectSummary};
use crate::trust::{self, TrustStatus};

// ---- projects (MongoDB) ---------------------------------------------------------

#[derive(Serialize)]
pub struct ProjectList {
    uri: String,
    connected: bool,
    error: Option<String>,
    projects: Vec<ProjectSummary>,
}

/// Connects to MongoDB (default: the saved URI) and lists Belchy projects.
#[tauri::command]
pub async fn project_list(eng: Eng<'_>, uri: Option<String>) -> Res<ProjectList> {
    let uri = uri.filter(|u| !u.trim().is_empty()).unwrap_or_else(|| eng.settings().mongo_uri);
    // not in this edition: say so in the chooser instead of connecting
    if let Err(e) = crate::license::require_projects(&uri) {
        return Ok(ProjectList { uri, connected: false, error: Some(e), projects: Vec::new() });
    }
    let result = async {
        let client = eng.mongo_client(&uri).await?;
        let mut list = project::list(&client).await?;
        for p in &mut list {
            p.open_port = crate::instances::holding(&eng.data_dir, &uri, &p.db).map(|i| i.port);
        }
        Ok::<_, anyhow::Error>(list)
    }
    .await;
    Ok(match result {
        Ok(projects) => ProjectList { uri, connected: true, error: None, projects },
        Err(e) => ProjectList { uri, connected: false, error: Some(format!("{e:#}")), projects: Vec::new() },
    })
}

/// The proxy only ever starts through a project, so gating project creation here means no traffic
/// is captured until the app is licensed — the enforcement behind the activation window.
fn gate(lic: &crate::license::Manager) -> Res<()> {
    if lic.is_licensed() {
        Ok(())
    } else {
        Err(crate::obf!("Belchy is not activated."))
    }
}

#[tauri::command]
pub async fn project_temp(eng: Eng<'_>, lic: Lic<'_>) -> Res<ProjectInfo> {
    crate::guard!();
    gate(&lic)?;
    Ok(eng.inner().open_temporary())
}

fn label(name: String, client: Option<String>, color: Option<String>) -> project::Label {
    project::Label { name, client: client.unwrap_or_default(), color: color.unwrap_or_default() }
}

/// Renames a saved project, or changes its client or colour.
#[tauri::command]
pub async fn project_edit(eng: Eng<'_>, uri: String, db: String, label: project::Label) -> Res<()> {
    crate::license::require_projects(&uri)?;
    eng.edit_project(&uri, &db, &label).await.map_err(|e| format!("{e:#}"))
}

/// The privacy screen went on or off: window titles and desktop notifications follow, and the
/// other windows (intercept bar, attack windows) are told.
#[tauri::command]
pub async fn privacy_set(eng: Eng<'_>, on: bool) -> Res<()> {
    if crate::notify::set_private(on) != on {
        eng.window_title();
        let _ = tauri::Emitter::emit(&eng.app, "privacy:changed", on);
    }
    Ok(())
}

/// Starts the practice shop of the guided first run on this computer; returns its address.
#[tauri::command]
pub async fn practice_start() -> Res<String> {
    crate::practice::start().await
}

#[tauri::command]
pub async fn practice_stop() -> Res<()> {
    crate::practice::stop();
    Ok(())
}

#[tauri::command]
pub async fn project_create(eng: Eng<'_>, lic: Lic<'_>, uri: String, name: String, client: Option<String>, color: Option<String>) -> Res<ProjectInfo> {
    crate::guard!();
    crate::license::require_projects(&uri)?;
    gate(&lic)?;
    eng.inner().create_mongo(&uri, &label(name, client, color)).await.map_err(|e| format!("{e:#}"))
}

#[tauri::command]
pub async fn project_open(eng: Eng<'_>, lic: Lic<'_>, uri: String, db: String) -> Res<ProjectInfo> {
    crate::guard!();
    if let Some(other) = crate::instances::holding(&eng.data_dir, &uri, &db) {
        return Err(format!("“{}” is already open in another Belchy window (listening on port {}). Switch to it from the project menu.", other.project, other.port));
    }
    crate::license::require_projects(&uri)?;
    gate(&lic)?;
    eng.inner().open_mongo(&uri, &db).await.map_err(|e| format!("{e:#}"))
}

#[derive(Serialize)]
pub struct WindowList {
    pid: u32,
    port: u16,
    secondary: bool,
    others: Vec<crate::instances::Instance>,
}

/// This project window and the other open ones.
#[tauri::command]
pub async fn window_list(eng: Eng<'_>) -> Res<WindowList> {
    Ok(WindowList { pid: std::process::id(), port: eng.settings().listen_port, secondary: eng.secondary, others: crate::instances::others(&eng.data_dir) })
}

/// Opens another project window (its own process: listener, scope and history).
#[tauri::command]
pub async fn window_new() -> Res<()> {
    crate::instances::spawn_window()
}

/// Brings another project window to the front.
#[tauri::command]
pub async fn window_focus(pid: u32) -> Res<bool> {
    Ok(crate::instances::focus(pid))
}

/// Never touched: links, buttons and forms on visited pages, compared with the requests in History.
#[tauri::command]
pub async fn untouched_view(eng: Eng<'_>, in_scope_only: bool) -> Res<crate::untouched::View> {
    let e = eng.inner().clone();
    tauri::async_runtime::spawn_blocking(move || crate::untouched::build(&e, in_scope_only)).await.map_err(err)
}

/// Ticks rows off: "done" | "ignored" | "" (automatic again).
#[tauri::command]
pub async fn untouched_mark(eng: Eng<'_>, ids: Vec<String>, status: String) -> Res<()> {
    crate::untouched::mark(eng.inner(), &ids, &status)
}

/// The request the browser would send for a row.
#[tauri::command]
pub async fn untouched_request(eng: Eng<'_>, id: String, url: Option<String>) -> Res<crate::untouched::Built> {
    let e = eng.inner().clone();
    tauri::async_runtime::spawn_blocking(move || crate::untouched::request(&e, &id, url.as_deref())).await.map_err(err)?
}

/// The coverage map: endpoints with their status, per host and overall.
#[tauri::command]
pub async fn coverage_map(eng: Eng<'_>, in_scope_only: bool) -> Res<crate::coverage::Map> {
    let e = eng.inner().clone();
    tauri::async_runtime::spawn_blocking(move || crate::coverage::build(&e, in_scope_only)).await.map_err(err)
}

/// Sets the status ("untested" | "tested" | "finding" | "na", "" = automatic) and/or the note of endpoints.
#[tauri::command]
pub async fn coverage_set(eng: Eng<'_>, keys: Vec<String>, status: Option<String>, note: Option<String>) -> Res<()> {
    eng.coverage.set(eng.inner(), &keys, status, note)
}

/// The coverage map for the report: "markdown" | "csv".
#[tauri::command]
pub async fn coverage_export(eng: Eng<'_>, format: String, in_scope_only: bool, title: Option<String>) -> Res<String> {
    let e = eng.inner().clone();
    let m = tauri::async_runtime::spawn_blocking(move || crate::coverage::build(&e, in_scope_only)).await.map_err(err)?;
    Ok(if format == "csv" { crate::coverage::csv(&m) } else { crate::coverage::markdown(&m, title.as_deref().unwrap_or("")) })
}

/// Builds an OpenAPI document from the history (API spec page).
#[tauri::command]
pub async fn apispec_build(eng: Eng<'_>, options: crate::apispec::SpecOptions) -> Res<crate::apispec::SpecResult> {
    let e = eng.inner().clone();
    tauri::async_runtime::spawn_blocking(move || crate::apispec::build(&e, &options)).await.map_err(err)
}

// ---- the client's API file: compare, right order, learn an endpoint ---------------------------

/// The project's API file, if one was loaded.
#[tauri::command]
pub async fn apidoc_get(eng: Eng<'_>) -> Res<Option<crate::apidoc::DocInfo>> {
    let e = eng.inner().clone();
    tauri::async_runtime::spawn_blocking(move || crate::apidoc::current(&e).map(|(s, d)| crate::apidoc::info(&s, &d))).await.map_err(err)
}

#[tauri::command]
pub async fn apidoc_clear(eng: Eng<'_>) -> Res<()> {
    crate::apidoc::remove(eng.inner());
    Ok(())
}

/// The API files of the project.
#[tauri::command]
pub async fn apidoc_files(eng: Eng<'_>) -> Res<Vec<crate::apidoc::Filed>> {
    let e = eng.inner().clone();
    tauri::async_runtime::spawn_blocking(move || crate::apidoc::files(&e)).await.map_err(err)
}

#[tauri::command]
pub async fn apidoc_use(eng: Eng<'_>, id: String) -> Res<crate::apidoc::DocInfo> {
    let e = eng.inner().clone();
    tauri::async_runtime::spawn_blocking(move || crate::apidoc::use_file(&e, &id)).await.map_err(err)?
}

/// An API file as text (pasted, or dropped on the page).
#[tauri::command]
pub async fn apidoc_open_text(eng: Eng<'_>, name: String, text: String) -> Res<crate::apidoc::DocInfo> {
    crate::guard!();
    let e = eng.inner().clone();
    tauri::async_runtime::spawn_blocking(move || crate::apidoc::store(&e, &name, &name, text)).await.map_err(err)?
}

/// The endpoints of the API file, with their last answers and issues.
#[tauri::command]
pub async fn apitry_view(eng: Eng<'_>, options: crate::apichain::ModelOptions) -> Res<crate::apitry::View> {
    let e = eng.inner().clone();
    tauri::async_runtime::spawn_blocking(move || crate::apitry::view(&e, &options)).await.map_err(err)?
}

/// Everything about one endpoint: its fields with values to send, its body and its answers.
#[tauri::command]
pub async fn apitry_detail(eng: Eng<'_>, key: String, options: crate::apichain::ModelOptions) -> Res<crate::apitry::Detail> {
    let e = eng.inner().clone();
    tauri::async_runtime::spawn_blocking(move || crate::apitry::detail(&e, &key, &options)).await.map_err(err)?
}

#[tauri::command]
pub async fn apitry_send(eng: Eng<'_>, key: String, target: crate::http::Target, request: String, who: String) -> Res<crate::apitry::Tried> {
    crate::guard!();
    crate::apitry::send(eng.inner(), &key, &target, &request, &who).await
}

/// The request with the login it would be sent with, for the other tools.
#[tauri::command]
pub async fn apitry_dress(eng: Eng<'_>, target: crate::http::Target, request: String, who: String) -> Res<String> {
    let w = crate::apisend::who(eng.inner(), &target, &who)?;
    Ok(String::from_utf8_lossy(&crate::apisend::dress(&http::text_to_message(&request, false, false), &w)).replace("\r\n", "\n"))
}

/// The login typed on the API page.
#[tauri::command]
pub async fn apitry_login(eng: Eng<'_>) -> Res<Vec<crate::apisend::Typed>> {
    Ok(crate::apisend::typed(eng.inner()))
}

#[tauri::command]
pub async fn apitry_login_set(eng: Eng<'_>, parts: Vec<crate::apisend::Typed>) -> Res<()> {
    let bad = |s: &str| s.contains(['\r', '\n']);
    if parts.iter().any(|p| p.name.trim().is_empty() || bad(&p.name) || bad(&p.value)) {
        return Err("A login has a name and no line breaks in it".into());
    }
    eng.kv_set(crate::apidoc::login_key(eng.inner()), if parts.is_empty() { String::new() } else { serde_json::to_string(&parts).map_err(err)? });
    Ok(())
}

/// Loads an OpenAPI, Swagger, Postman, Insomnia or HAR file chosen in the native dialog.
#[tauri::command]
pub async fn apidoc_open(app: AppHandle, eng: Eng<'_>) -> Res<Option<crate::apidoc::DocInfo>> {
    use tauri_plugin_dialog::DialogExt;
    let picked = tauri::async_runtime::spawn_blocking(move || {
        app.dialog().file().set_title("Import an API file (OpenAPI, Swagger, Postman, Insomnia or HAR)").add_filter("API files", &["json", "yaml", "yml", "har"]).add_filter("All files", &["*"]).blocking_pick_file()
    })
    .await
    .map_err(err)?;
    let Some(fp) = picked else { return Ok(None) };
    apidoc_open_path(eng, fp.into_path().map_err(err)?.to_string_lossy().into_owned()).await.map(Some)
}

/// The same from a known path.
#[tauri::command]
pub async fn apidoc_open_path(eng: Eng<'_>, path: String) -> Res<crate::apidoc::DocInfo> {
    crate::guard!();
    let e = eng.inner().clone();
    tauri::async_runtime::spawn_blocking(move || crate::apitry::import_path(&e, &path)).await.map_err(err)?
}

/// Downloads an API file (through Belchy's own client). The address of a documentation page works too.
#[tauri::command]
pub async fn apidoc_open_url(eng: Eng<'_>, url: String) -> Res<crate::apidoc::DocInfo> {
    crate::guard!();
    crate::apitry::import_url(eng.inner(), &url).await
}

/// The API file captured in a History entry.
#[tauri::command]
pub async fn apidoc_open_history(eng: Eng<'_>, id: u64) -> Res<crate::apidoc::DocInfo> {
    crate::guard!();
    let (url, body) = eng
        .with_entry(id, |e| {
            let (_, p, _) = http::request_line_parts(&e.request);
            (format!("{}{p}", e.target.origin()), e.response.as_ref().map(|r| crate::apidoc::split(r).1))
        })
        .ok_or("History entry not found")?;
    let name = url.rsplit('/').next().unwrap_or("API file").to_string();
    crate::apidoc::store(eng.inner(), &name, &url, String::from_utf8_lossy(&body.ok_or("That entry has no response")?).into_owned())
}

/// API files that went through the proxy (swagger.json, openapi.yaml, …), newest first.
#[tauri::command]
pub async fn apidoc_seen(eng: Eng<'_>) -> Res<Vec<(u64, String)>> {
    let e = eng.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let mut rows = e.summaries();
        rows.sort_by_key(|s| std::cmp::Reverse(s.id));
        let mut seen = std::collections::HashSet::new();
        let mut out = Vec::new();
        for s in rows.iter().filter(|s| s.status == Some(200) && s.length.unwrap_or(0) > 40) {
            let p = s.path.to_ascii_lowercase();
            let likely = ["openapi", "swagger", "api-docs", "apidocs", "postman_collection"].iter().any(|w| p.contains(w)) && !["js", "css", "html", "png", "map", "ico", "svg"].contains(&s.ext.as_str());
            if !likely || !seen.insert((s.host.clone(), s.port, s.path.clone())) {
                continue;
            }
            let body = e.with_entry(s.id, |x| x.response.as_ref().map(|r| crate::apidoc::split(r).1)).flatten().unwrap_or_default();
            if crate::apidoc::parse(&String::from_utf8_lossy(&body), "").is_ok() {
                out.push((s.id, format!("{}{}", crate::apidoc::origin_of(s), s.path)));
            }
            if out.len() >= 8 {
                break;
            }
        }
        out
    })
    .await
    .map_err(err)
}

#[tauri::command]
pub async fn apidoc_compare(eng: Eng<'_>, options: crate::apidoc::CompareOptions) -> Res<crate::apidoc::Compared> {
    crate::guard!();
    let e = eng.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let (_, d) = crate::apidoc::current(&e).ok_or("Open the client's API file first")?;
        Ok(crate::apidoc::compare(&e, &d, &options))
    })
    .await
    .map_err(err)?
}

/// Sends the given GET requests again without the documented login. Returns the run id; rows
/// arrive as `apilogin:row`, then `apilogin:done`.
#[tauri::command]
pub async fn apidoc_check_logins(eng: Eng<'_>, ids: Vec<u64>, base: String) -> Res<u64> {
    crate::guard!();
    let e = eng.inner().clone();
    let id = crate::engine::now_ms();
    tauri::async_runtime::spawn(async move { crate::apichain::check_logins(&e, id, ids, base).await });
    Ok(id)
}

/// A request for a documented endpoint, built from the document.
#[tauri::command]
pub async fn apidoc_request(eng: Eng<'_>, key: String, options: crate::apichain::ModelOptions) -> Res<(crate::http::Target, String)> {
    let e = eng.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let (_, d) = crate::apidoc::current(&e).ok_or("Open the client's API file first")?;
        let op = d.ops.iter().find(|o| o.key == key).ok_or("This endpoint is not in the document")?;
        let m = crate::apidoc::Matcher::new(&d.ops);
        let rows = crate::apidoc::traffic(&e, &options.hosts, options.in_scope_only);
        let base = crate::apidoc::find_bases(&d, &m, &options.base, &crate::apidoc::seen_paths(&rows)).into_iter().next().or_else(|| d.servers.iter().find(|s| s.contains("://")).and_then(|s| crate::apidoc::Base::parse(s)));
        let base = base.ok_or("The document doesn't say where the API runs. Type the API address first.")?;
        let t = base.target().ok_or("The API address is not valid")?;
        let text = crate::apidoc::build_request(&d.root, op, &base, &Default::default(), None, crate::engine::now_ms());
        let raw = crate::apisend::dress(&http::text_to_message(&text, true, true), &crate::apisend::who(&e, &t, "latest")?);
        Ok((t, String::from_utf8_lossy(&raw).replace("\r\n", "\n")))
    })
    .await
    .map_err(err)?
}

/// Which endpoint gives the IDs another one needs, in the order to call them.
#[tauri::command]
pub async fn apichain_model(eng: Eng<'_>, options: crate::apichain::ModelOptions, fresh: bool) -> Res<crate::apichain::ModelView> {
    let e = eng.inner().clone();
    tauri::async_runtime::spawn_blocking(move || crate::apichain::view(&crate::apichain::build(&e, &options), fresh)).await.map_err(err)
}

/// Calls the chosen endpoints in order, with real IDs. `apichain:row` events, then `apichain:done`.
#[tauri::command]
pub async fn apichain_run(eng: Eng<'_>, spec: crate::apichain::RunSpec) -> Res<u64> {
    crate::guard!();
    let e = eng.inner().clone();
    let id = crate::engine::now_ms();
    tauri::async_runtime::spawn(async move { crate::apichain::run(&e, id, spec).await });
    Ok(id)
}

/// Real IDs for the request in an editor.
#[tauri::command]
pub async fn apichain_fill(eng: Eng<'_>, target: crate::http::Target, request: String, who: String, fresh: bool) -> Res<crate::apichain::Filled> {
    crate::guard!();
    crate::apichain::fill(eng.inner(), &target, &request, &who, fresh).await
}

/// Learns what an endpoint wants from its error messages. `apiteach:step` events, then
/// `apiteach:done`.
#[tauri::command]
pub async fn apiteach_run(eng: Eng<'_>, spec: crate::apiteach::TeachSpec) -> Res<u64> {
    crate::guard!();
    let e = eng.inner().clone();
    if let Some(t) = &spec.target {
        eng.coverage.touch(eng.inner(), "Learn an endpoint", t, spec.request.as_bytes());
    }
    let id = crate::engine::now_ms();
    tauri::async_runtime::spawn(async move { crate::apiteach::run(&e, id, spec).await });
    Ok(id)
}

/// Follows IDs and links from the GET endpoints until nothing new appears. `apicrawl:row` events,
/// then `apicrawl:done`.
#[tauri::command]
pub async fn apicrawl_run(eng: Eng<'_>, spec: crate::apicrawl::CrawlSpec) -> Res<u64> {
    crate::guard!();
    let e = eng.inner().clone();
    let id = crate::engine::now_ms();
    tauri::async_runtime::spawn(async move { crate::apicrawl::run(&e, id, spec).await });
    Ok(id)
}

/// Every resource against GET, POST, PUT, PATCH and DELETE.
#[tauri::command]
pub async fn apigrid_build(eng: Eng<'_>, options: crate::apichain::ModelOptions) -> Res<crate::apigrid::Grid> {
    let e = eng.inner().clone();
    tauri::async_runtime::spawn_blocking(move || crate::apigrid::build(&e, &options)).await.map_err(err)
}

/// Checks the open squares. `apigrid:row` events, then `apigrid:done`.
#[tauri::command]
pub async fn apigrid_run(eng: Eng<'_>, spec: crate::apigrid::GridSpec) -> Res<u64> {
    crate::guard!();
    let e = eng.inner().clone();
    let id = crate::engine::now_ms();
    tauri::async_runtime::spawn(async move { crate::apigrid::run(&e, id, spec).await });
    Ok(id)
}

/// A request for one square, for Repeater.
#[tauri::command]
pub async fn apigrid_request(eng: Eng<'_>, key: String, method: String, options: crate::apichain::ModelOptions) -> Res<(crate::http::Target, String)> {
    let e = eng.inner().clone();
    tauri::async_runtime::spawn_blocking(move || crate::apigrid::request(&e, &key, &method, &options)).await.map_err(err)?
}

/// Params › Discover › Every captured request: what there is to look at.
#[tauri::command]
pub async fn params_queue(eng: Eng<'_>, options: crate::paramqueue::QueueOptions) -> Res<crate::paramqueue::Queue> {
    let e = eng.inner().clone();
    tauri::async_runtime::spawn_blocking(move || crate::paramqueue::build(&e, &options)).await.map_err(err)
}

/// A captured request with the chosen login in place of its own: "latest", "none" or a test
/// account's id. What makes a server answer "not changed" or with a part goes too.
#[tauri::command]
pub async fn api_login(eng: Eng<'_>, entry: u64, who: String) -> Res<(crate::http::Target, String)> {
    crate::guard!();
    let e = eng.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let (t, raw) = e.with_entry(entry, |x| (x.target.clone(), x.request.clone())).ok_or("This request is no longer in History")?;
        let raw = crate::apisend::relogin(&e, &t, &raw, &who)?;
        Ok((t, String::from_utf8_lossy(&raw).replace("\r\n", "\n")))
    })
    .await
    .map_err(err)?
}

/// Invisible proxying: listener / DNS state and the host names seen.
#[tauri::command]
pub async fn invisible_status() -> Res<crate::invisible::InvStatus> {
    Ok(crate::invisible::status())
}

#[tauri::command]
pub async fn invisible_clear_seen() -> Res<()> {
    crate::invisible::clear_seen();
    Ok(())
}

/// Temporary projects a crashed run left behind (offered in the project chooser).
#[tauri::command]
pub async fn journal_recoverable(eng: Eng<'_>) -> Res<Vec<crate::journal::Recoverable>> {
    let dir = eng.data_dir.clone();
    tauri::async_runtime::spawn_blocking(move || crate::journal::recoverable(&dir)).await.map_err(err)
}

/// Reopens a crashed temporary project from its journal.
#[tauri::command]
pub async fn project_recover(eng: Eng<'_>, lic: Lic<'_>, file: String) -> Res<ProjectInfo> {
    gate(&lic)?;
    crate::guard!();
    eng.inner().open_recovered(&file)
}

#[tauri::command]
pub async fn journal_discard(eng: Eng<'_>, file: String) -> Res<()> {
    crate::journal::discard_named(&eng.data_dir, &file)
}

#[derive(Serialize)]
pub struct DiscardManyResp {
    discarded: usize,
    errors: Vec<String>,
}

/// Bulk discard from the project chooser's recovery list.
#[tauri::command]
pub async fn journal_discard_many(eng: Eng<'_>, files: Vec<String>) -> Res<DiscardManyResp> {
    let dir = eng.data_dir.clone();
    let (discarded, errors) = tauri::async_runtime::spawn_blocking(move || crate::journal::discard_many(&dir, &files)).await.map_err(err)?;
    Ok(DiscardManyResp { discarded, errors })
}

/// The requests a crashed temporary project holds (newest first), to decide whether to recover it.
#[tauri::command]
pub async fn journal_preview(eng: Eng<'_>, file: String) -> Res<crate::journal::Preview> {
    let dir = eng.data_dir.clone();
    tauri::async_runtime::spawn_blocking(move || crate::journal::preview(&dir, &file, 2000)).await.map_err(err)?
}

#[tauri::command]
pub async fn project_save_as(eng: Eng<'_>, uri: String, name: String, client: Option<String>, color: Option<String>) -> Res<ProjectInfo> {
    crate::license::require_projects(&uri)?;
    eng.inner().save_as_mongo(&uri, &label(name, client, color)).await.map_err(|e| format!("{e:#}"))
}

#[tauri::command]
pub async fn project_delete(eng: Eng<'_>, uri: String, db: String) -> Res<()> {
    crate::license::require_projects(&uri)?;
    if eng.project().db.as_deref() == Some(db.as_str()) {
        return Err("This project is currently open — switch to another project first".into());
    }
    let client = eng.mongo_client(&uri).await.map_err(|e| format!("{e:#}"))?;
    project::drop_project(&client, &db).await.map_err(|e| format!("{e:#}"))
}

#[tauri::command]
pub async fn project_kv_all(eng: Eng<'_>) -> Res<std::collections::HashMap<String, String>> {
    let mut all = eng.kv_all();
    all.retain(|k, _| !crate::proofs::private(k) && !crate::testcases::private(k));
    Ok(all)
}

#[tauri::command]
pub async fn project_kv_set(eng: Eng<'_>, key: String, value: String) -> Res<()> {
    eng.kv_set(key, value);
    Ok(())
}

type Eng<'a> = State<'a, Arc<Engine>>;
type Res<T> = Result<T, String>;

fn err<E: std::fmt::Display>(e: E) -> String {
    e.to_string()
}

#[derive(Serialize)]
pub struct CaInfo {
    name: &'static str,
    fingerprint: String,
    cert_path: String,
    dir: String,
}

fn ca_info(eng: &Engine) -> CaInfo {
    CaInfo {
        name: ca::CA_NAME,
        fingerprint: eng.ca().fingerprint(),
        cert_path: eng.data_dir.join(ca::DER_FILE).display().to_string(),
        dir: eng.data_dir.display().to_string(),
    }
}

#[derive(Serialize)]
pub struct AppState {
    status: ProxyStatus,
    settings: Settings,
    intercept: bool,
    intercept_responses: bool,
    ca: CaInfo,
    version: &'static str,
    next_id: u64,
    /// "windows" | "linux" | "macos"
    platform: &'static str,
    is_root: bool,
    project: ProjectInfo,
}

#[tauri::command]
pub async fn get_state(eng: Eng<'_>) -> Res<AppState> {
    Ok(AppState {
        project: eng.project(),
        platform: std::env::consts::OS,
        is_root: trust::is_root(),
        status: eng.status(),
        settings: eng.settings(),
        intercept: eng.intercept.enabled(),
        intercept_responses: eng.intercept.responses(),
        ca: ca_info(&eng),
        version: env!("CARGO_PKG_VERSION"),
        next_id: eng.next_id(),
    })
}

// ---- history ----------------------------------------------------------------

/// Where the history's bodies are: RAM (newest entries) or the compressed disk cache.
#[derive(Serialize)]
pub struct HistoryMemory {
    entries: usize,
    ram_bytes: u64,
    disk_bytes: u64,
    cache_file_bytes: u64,
}

#[tauri::command]
pub async fn history_memory(eng: Eng<'_>) -> Res<HistoryMemory> {
    let (entries, ram_bytes, disk_bytes, cache_file_bytes) = eng.history_memory();
    Ok(HistoryMemory { entries, ram_bytes, disk_bytes, cache_file_bytes })
}

#[tauri::command]
pub async fn history_list(eng: Eng<'_>) -> Res<Vec<Summary>> {
    Ok(eng.summaries())
}

#[derive(Serialize)]
pub struct EntryView {
    summary: Summary,
    target: Target,
    url: String,
    request: MessageView,
    response: Option<MessageView>,
    error: Option<String>,
}

#[tauri::command]
pub async fn history_get(eng: Eng<'_>, id: u64) -> Res<Option<EntryView>> {
    let data = eng.with_entry(id, |e| {
        (e.summary(), e.target.clone(), e.request.clone(), e.response.clone(), e.error.clone())
    });
    Ok(data.map(|(summary, target, req, resp, error)| EntryView {
        url: format!("{}{}", target.origin(), summary.full_path()),
        request: http::view(&req),
        response: resp.as_deref().map(http::view),
        target,
        error,
        summary,
    }))
}

/// History filter body search (`req:` / `resp:` / `body:` terms): which of `ids` contain `needle`.
#[tauri::command]
pub async fn history_grep(eng: Eng<'_>, ids: Vec<u64>, needle: String, regex: bool, part: String) -> Res<Vec<u64>> {
    if needle.is_empty() {
        return Ok(ids);
    }
    let e = eng.inner().clone();
    tauri::async_runtime::spawn_blocking(move || e.grep(&ids, &needle, regex, &part, 20_000))
        .await
        .map_err(err)?
        .map_err(|e| format!("{e:#}"))
}

#[tauri::command]
pub async fn history_clear(eng: Eng<'_>) -> Res<u64> {
    let e = eng.inner().clone();
    tauri::async_runtime::spawn_blocking(move || e.clear_history()).await.map_err(err)
}

#[tauri::command]
pub async fn history_delete(eng: Eng<'_>, ids: Vec<u64>) -> Res<()> {
    let e = eng.inner().clone();
    tauri::async_runtime::spawn_blocking(move || e.delete_entries(&ids)).await.map_err(err)
}

/// The current project's trash (newest first).
#[tauri::command]
pub async fn trash_list(eng: Eng<'_>) -> Res<Vec<crate::trash::Batch>> {
    Ok(eng.trash_list())
}

/// Puts a trash batch back into the history; `id` None = the latest one (Ctrl+Z).
#[tauri::command]
pub async fn trash_restore(eng: Eng<'_>, id: Option<String>) -> Res<usize> {
    let id = match id {
        Some(id) => id,
        None => eng.trash_list().first().map(|b| b.id.clone()).ok_or("Nothing to undo")?,
    };
    let e = eng.inner().clone();
    tauri::async_runtime::spawn_blocking(move || e.trash_restore(&id)).await.map_err(err)?
}

#[tauri::command]
pub async fn trash_delete(eng: Eng<'_>, id: String) -> Res<()> {
    eng.trash_remove(&id);
    Ok(())
}

#[tauri::command]
pub async fn trash_empty(eng: Eng<'_>) -> Res<()> {
    eng.trash_empty();
    Ok(())
}

/// Sets a highlight colour ("" clears) or a comment on a history entry.
#[tauri::command]
pub async fn history_annotate(eng: Eng<'_>, id: u64, field: String, value: String) -> Res<()> {
    let value = value.trim().to_string();
    eng.update_entry(id, move |e| match field.as_str() {
        "highlight" => e.highlight = (!value.is_empty()).then_some(value),
        _ => e.comment = value,
    });
    Ok(())
}

/// The same change on several history entries at once.
#[tauri::command]
pub async fn history_annotate_many(eng: Eng<'_>, ids: Vec<u64>, field: String, value: String) -> Res<()> {
    if !matches!(field.as_str(), "highlight" | "comment") {
        return Err(format!("unknown field {field}"));
    }
    let value = value.trim().to_string();
    let e = eng.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        for id in ids {
            let v = value.clone();
            e.update_entry(id, |x| if field == "highlight" { x.highlight = (!v.is_empty()).then_some(v) } else { x.comment = v });
        }
    })
    .await
    .map_err(err)
}

/// Shows a save dialog and writes `content` to the chosen file.
#[tauri::command]
pub async fn save_text(app: AppHandle, name: String, content: String) -> Res<Option<String>> {
    crate::guard!();
    use tauri_plugin_dialog::DialogExt;
    let picked = tauri::async_runtime::spawn_blocking(move || app.dialog().file().set_file_name(name).blocking_save_file())
        .await
        .map_err(err)?;
    let Some(fp) = picked else { return Ok(None) };
    let path = fp.into_path().map_err(err)?;
    std::fs::write(&path, content).map_err(err)?;
    Ok(Some(path.display().to_string()))
}

// ---- intercept --------------------------------------------------------------

#[tauri::command]
pub async fn intercept_set(eng: Eng<'_>, enabled: bool, responses: bool) -> Res<()> {
    eng.intercept.set(&eng.app, enabled, responses);
    Ok(())
}

#[tauri::command]
pub async fn intercept_list(eng: Eng<'_>) -> Res<Vec<PendingView>> {
    Ok(eng.intercept.list())
}

#[tauri::command]
pub async fn intercept_decide(eng: Eng<'_>, iid: u64, action: String, text: Option<String>) -> Res<bool> {
    let decision = if action == "drop" {
        Decision::Drop
    } else {
        match text {
            Some(t) => {
                let kind = eng.intercept.kind_of(iid).unwrap_or(Kind::Request);
                // an edited chunked response: the editor's LF line endings broke its chunk framing
                let t = if kind == Kind::Response { http::unchunk_text(&t).unwrap_or(t) } else { crate::vault::expand(&t) };
                Decision::Forward(Some(http::text_to_message(&t, true, kind == Kind::Request)))
            }
            None => Decision::Forward(None),
        }
    };
    Ok(eng.intercept.decide(&eng.app, iid, decision))
}

#[tauri::command]
pub async fn intercept_forward_all(eng: Eng<'_>) -> Res<()> {
    eng.intercept.release_all(&eng.app);
    Ok(())
}

/// What Intercept stops: the project's rules, in words and with their counters.
#[tauri::command]
pub async fn intercept_rules(eng: Eng<'_>) -> Res<crate::stoprules::RulesView> {
    Ok(eng.intercept.rules().view())
}

/// Saves the rules with the project. Returns how many held messages they would let pass.
#[tauri::command]
pub async fn intercept_rules_set(eng: Eng<'_>, rules: crate::stoprules::Rules) -> Res<usize> {
    crate::stoprules::validate(&rules)?;
    eng.kv_set(crate::stoprules::KV.into(), serde_json::to_string(&rules).map_err(err)?);
    eng.intercept.set_rules(&eng.app, &rules, false);
    let e = eng.inner().clone();
    tauri::async_runtime::spawn_blocking(move || e.held_unmatched().len()).await.map_err(err)
}

#[tauri::command]
pub async fn intercept_forward_unmatched(eng: Eng<'_>) -> Res<usize> {
    let e = eng.inner().clone();
    let ids = tauri::async_runtime::spawn_blocking(move || e.held_unmatched()).await.map_err(err)?;
    Ok(ids.into_iter().filter(|id| eng.intercept.decide(&eng.app, *id, Decision::Forward(None))).count())
}

#[derive(Serialize)]
pub struct RuleTry {
    /// the rule in words
    text: String,
    /// it is about the response
    response: bool,
    count: usize,
    total: usize,
    last: Vec<(u64, String)>,
}

/// Reads a rule while it is typed and tries it on the newest requests in History.
#[tauri::command]
pub async fn intercept_rule_try(eng: Eng<'_>, filter: String) -> Res<RuleTry> {
    let f = crate::stoprules::Filter::compile(&filter)?;
    let e = eng.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let (count, total, last) = e.try_stop_rule(&f, 2000);
        RuleTry { text: f.text.clone(), response: f.response, count, total, last }
    })
    .await
    .map_err(err)
}

// ---- repeater ---------------------------------------------------------------

#[derive(Deserialize)]
pub struct SendReq {
    target: Target,
    text: String,
    update_cl: bool,
    /// the tool that repeats a request many times: sends at the allowed speed, named in Coverage
    #[serde(default)]
    tool: Option<String>,
}

#[derive(Serialize)]
pub struct SendResp {
    response: MessageView,
    status: u16,
    ms: u64,
    size: usize,
}

#[tauri::command]
pub async fn repeater_send(eng: Eng<'_>, req: SendReq) -> Res<SendResp> {
    crate::guard!();
    eng.coverage.touch(eng.inner(), req.tool.as_deref().unwrap_or("Repeater"), &req.target, req.text.as_bytes());
    if req.target.host.trim().is_empty() {
        return Err("No target host set".into());
    }
    if req.tool.is_some() {
        crate::throttle::wait(&req.target.host).await;
    }
    // {{oob}} → a fresh out-of-band callback URL, correlated to this Repeater request
    let url = format!("{}{}", req.target.origin(), http::request_line_parts(req.text.as_bytes()).1);
    let text = if crate::oob::Oob::has_token(&req.text) {
        eng.oob.expand(&req.text, "Repeater", &url, Some(req.target.clone()), Some(http::text_to_message(&req.text, req.update_cl, true))).0
    } else {
        req.text.clone()
    };
    // Hackvertor tags (<@base64>…<@/base64>, generators) are expanded just before sending
    let text = crate::hackvertor::apply(&text);
    let raw = http::text_to_message(&text, req.update_cl, true);
    let ex = crate::client::send(&req.target, &raw, eng.timeout())
        .await
        .map_err(|e| format!("{e:#}"))?;
    Ok(SendResp {
        size: ex.response.len(),
        status: ex.status,
        ms: ex.duration.as_millis() as u64,
        response: http::view(&ex.response),
    })
}

/// Rebuilds a message view from its saved bytes (Repeater keeps each send's response as base64
/// with the project, not the decoded text, and shows it again when you step back to it).
#[tauri::command]
pub async fn message_view(b64: String) -> Res<http::MessageView> {
    use base64::Engine as _;
    let bytes = base64::engine::general_purpose::STANDARD.decode(b64.trim()).map_err(|e| format!("bad message bytes: {e}"))?;
    Ok(http::view(&bytes))
}

/// Byte-exact send (file uploads: magic bytes and binary bodies don't survive a text editor).
/// `b64` is the whole request; Content-Length is set to the real body size unless chunked.
#[tauri::command]
pub async fn raw_send(eng: Eng<'_>, target: Target, b64: String) -> Res<SendResp> {
    crate::guard!();
    use base64::Engine as _;
    let bytes = base64::engine::general_purpose::STANDARD.decode(b64.trim()).map_err(|e| format!("bad request bytes: {e}"))?;
    if target.host.trim().is_empty() {
        return Err("No target host set".into());
    }
    eng.coverage.touch(eng.inner(), "Upload tester", &target, &bytes);
    let raw = fix_content_length(&bytes);
    let ex = crate::client::send(&target, &raw, eng.timeout()).await.map_err(|e| format!("{e:#}"))?;
    Ok(SendResp { size: ex.response.len(), status: ex.status, ms: ex.duration.as_millis() as u64, response: http::view(&ex.response) })
}

/// Rewrites Content-Length to the body's real size (dropping duplicates); chunked bodies are left alone.
fn fix_content_length(raw: &[u8]) -> Vec<u8> {
    let bs = http::split_head(raw);
    let head = http::Head::parse(&raw[..bs]);
    if head.chunked() {
        return raw.to_vec();
    }
    let body = &raw[bs..];
    let head_text = String::from_utf8_lossy(&raw[..bs]);
    let lines: Vec<&str> = head_text.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l)).filter(|l| !l.is_empty()).collect();
    let mut out: Vec<u8> = Vec::with_capacity(raw.len() + 32);
    for (i, l) in lines.iter().enumerate() {
        if i > 0 && l.split_once(':').map(|(k, _)| k.trim().eq_ignore_ascii_case("content-length")).unwrap_or(false) {
            continue;
        }
        out.extend_from_slice(l.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    let method = lines.first().and_then(|l| l.split_whitespace().next()).unwrap_or("GET");
    if !body.is_empty() || !matches!(method, "GET" | "HEAD" | "OPTIONS" | "DELETE") {
        out.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body);
    out
}

#[cfg(test)]
mod raw_send_tests {
    #[test]
    fn content_length_fixed() {
        let r = super::fix_content_length(b"POST /u HTTP/1.1\r\nHost: x\r\nContent-Length: 999\r\n\r\n\x89PNG\x00\xff");
        assert_eq!(r, b"POST /u HTTP/1.1\r\nHost: x\r\nContent-Length: 6\r\n\r\n\x89PNG\x00\xff".to_vec());
        let g = super::fix_content_length(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n");
        assert_eq!(g, b"GET / HTTP/1.1\r\nHost: x\r\n\r\n".to_vec());
    }
}

/// Sends a group of requests with controlled timing (race-condition testing).
#[tauri::command]
pub async fn race_send(eng: Eng<'_>, items: Vec<crate::race::RaceItem>, mode: crate::race::Mode) -> Res<Vec<crate::race::RaceResult>> {
    crate::guard!(strong);
    for it in &items {
        eng.coverage.touch(eng.inner(), "Race", &it.target, it.text.as_bytes());
    }
    if items.is_empty() {
        return Err("The group has no requests".into());
    }
    Ok(crate::race::send_group(items, mode, eng.timeout()).await)
}

// ---- intruder ---------------------------------------------------------------

#[tauri::command]
pub async fn intruder_start(eng: Eng<'_>, config: AttackConfig) -> Res<StartInfo> {
    crate::guard!(strong);
    eng.coverage.touch(eng.inner(), "Intruder / Fuzzer", &config.target, config.template.replace('§', "").as_bytes());
    if config.target.host.trim().is_empty() {
        return Err("No target host set".into());
    }
    // indexing wordlist files can take a moment: keep it off the async runtime
    let eng = eng.inner().clone();
    let oob = eng.oob.clone();
    tauri::async_runtime::spawn_blocking(move || eng.intruder.start(eng.app.clone(), eng.timeout(), config, Some(oob))).await.map_err(err)?
}

/// Picks a payload file. Only its name, size and line count come back — never the contents.
#[tauri::command]
pub async fn fuzz_pick_file(app: AppHandle) -> Res<Option<crate::payloadfile::FileInfo>> {
    use tauri_plugin_dialog::DialogExt;
    let picked = tauri::async_runtime::spawn_blocking(move || {
        app.dialog().file().set_title("Choose a payload list").add_filter("Wordlists", &["txt", "lst", "list", "dic", "wordlist"]).add_filter("All files", &["*"]).blocking_pick_file()
    })
    .await
    .map_err(err)?;
    let Some(fp) = picked else { return Ok(None) };
    let path = fp.into_path().map_err(err)?;
    let list = tauri::async_runtime::spawn_blocking(move || crate::payloadfile::FileList::open(&path)).await.map_err(err)??;
    Ok(Some(list.info()))
}

/// Tries the secrets Belchy knows on an HS256/384/512 token (offline, takes milliseconds).
#[tauri::command]
pub async fn jwt_crack(token: String, hints: Option<Vec<String>>) -> Res<Option<crate::jwt::Found>> {
    tauri::async_runtime::spawn_blocking(move || crate::jwt::quick(&token, &hints.unwrap_or_default())).await.map_err(err)?
}

/// Searches a wordlist file for the secret in the background: `jwtcrack:progress` / `jwtcrack:done`.
#[tauri::command]
pub async fn jwt_crack_file(app: AppHandle, token: String, file: String, name: String) -> Res<u64> {
    let id = crate::engine::now_ms();
    std::thread::spawn(move || crate::jwt::search_job(app, id, token, file, name));
    Ok(id)
}

/// Sends the versions of a token the page prepared and says which ones are accepted. Streams
/// `authtest:row` events and a final `authtest:done`.
#[tauri::command]
pub async fn authtest_run(eng: Eng<'_>, plan: crate::authtest::Plan) -> Res<u64> {
    crate::guard!();
    if plan.target.host.trim().is_empty() {
        return Err("No target host set".into());
    }
    eng.coverage.touch(eng.inner(), &plan.title, &plan.target, plan.baseline.as_bytes());
    let e = eng.inner().clone();
    let id = crate::engine::now_ms();
    tauri::async_runtime::spawn(async move {
        crate::authtest::run(&e, id, plan).await;
    });
    Ok(id)
}

/// Line count / size of a payload file (re-checked when a saved Fuzzer config is opened).
#[tauri::command]
pub async fn fuzz_file_info(path: String) -> Res<crate::payloadfile::FileInfo> {
    let list = tauri::async_runtime::spawn_blocking(move || crate::payloadfile::FileList::open(std::path::Path::new(&path))).await.map_err(err)??;
    Ok(list.info())
}

#[tauri::command]
pub async fn intruder_stop(eng: Eng<'_>, id: u64) -> Res<()> {
    eng.intruder.stop(id);
    Ok(())
}

#[tauri::command]
pub async fn intruder_get(eng: Eng<'_>, id: u64, idx: usize) -> Res<Option<ResultView>> {
    Ok(eng.intruder.get(id, idx))
}

/// Grep – Match / Extract and results filtering, evaluated over the stored responses.
#[tauri::command]
pub async fn intruder_grep(eng: Eng<'_>, id: u64, rules: Vec<GrepRule>, idxs: Option<Vec<usize>>) -> Res<Vec<GrepRow>> {
    let eng = eng.inner().clone();
    tauri::async_runtime::spawn_blocking(move || eng.intruder.grep(id, &rules, idxs))
        .await
        .map_err(err)?
}

#[tauri::command]
pub async fn intruder_info(eng: Eng<'_>, id: u64) -> Res<Option<AttackInfo>> {
    Ok(eng.intruder.info(id))
}

/// Opens (or focuses) a separate OS window showing one attack's results.
#[tauri::command]
pub async fn open_attack_window(app: AppHandle, eng: Eng<'_>, id: u64) -> Res<()> {
    use tauri::Manager;
    let label = format!("attack-{id}");
    if let Some(w) = app.get_webview_window(&label) {
        let _ = w.unminimize();
        let _ = w.set_focus();
        return Ok(());
    }
    let title = eng
        .intruder
        .info(id)
        .map(|i| format!("Belchy — Intruder attack {}", i.name))
        .ok_or("Unknown attack")?;
    tauri::WebviewWindowBuilder::new(&app, &label, tauri::WebviewUrl::App("attack.html".into()))
        .title(title)
        .inner_size(1360.0, 860.0)
        .min_inner_size(820.0, 520.0)
        .theme(Some(tauri::Theme::Dark))
        .initialization_script(&format!("window.__ATTACK_ID__ = {id};"))
        .build()
        .map_err(err)?;
    Ok(())
}

// ---- decoder / comparer -----------------------------------------------------

#[tauri::command]
pub async fn transform(op: String, input: String) -> Res<String> {
    tools::transform(&op, &input)
}

#[tauri::command]
pub async fn diff_text(a: String, b: String) -> Res<DiffResult> {
    Ok(tools::diff(&a, &b))
}

/// Comparer › field by field.
#[tauri::command]
pub async fn compare_fields(items: Vec<crate::fieldcompare::Item>) -> Res<crate::fieldcompare::Compared> {
    tauri::async_runtime::spawn_blocking(move || crate::fieldcompare::compare(&items)).await.map_err(err)?
}

// ---- match & replace ----------------------------------------------------------

/// Applies (unsaved) Match & Replace rules to a sample message for the Settings preview.
/// Returns None when no rule changes it.
#[tauri::command]
pub async fn rewrite_preview(rules: Vec<crate::rewrite::MatchRule>, text: String, response: bool) -> Res<Option<String>> {
    crate::rewrite::validate(&rules)?;
    let raw = crate::http::text_to_message(&text, false, !response);
    let dir = if response { crate::rewrite::Dir::Response } else { crate::rewrite::Dir::Request };
    Ok(crate::rewrite::apply(&rules, dir, &raw).map(|v| String::from_utf8_lossy(&v).replace("\r\n", "\n")))
}

// ---- security checks (YAML) + issues ------------------------------------------

#[tauri::command]
pub async fn checks_list(eng: Eng<'_>) -> Res<Vec<crate::checks::CheckInfo>> {
    eng.checks.reload();
    Ok(eng.checks.list())
}

#[tauri::command]
pub async fn checks_save(eng: Eng<'_>, source: String, previous_file: Option<String>) -> Res<crate::checks::CheckInfo> {
    eng.checks.save(&source, previous_file.as_deref())
}

#[tauri::command]
pub async fn checks_delete(eng: Eng<'_>, file: String) -> Res<()> {
    eng.checks.delete(&file)
}

#[tauri::command]
pub async fn checks_set_enabled(eng: Eng<'_>, id: String, enabled: bool) -> Res<()> {
    eng.checks.set_enabled(&[id], enabled);
    Ok(())
}

/// Turns several checks (a category) on or off.
#[tauri::command]
pub async fn checks_set_many(eng: Eng<'_>, ids: Vec<String>, enabled: bool) -> Res<()> {
    eng.checks.set_enabled(&ids, enabled);
    Ok(())
}

/// A built-in pack check as YAML, to read or to copy.
#[tauri::command]
pub async fn checks_source(eng: Eng<'_>, id: String) -> Res<String> {
    eng.checks.pack_source(&id).ok_or_else(|| "That check no longer exists".into())
}

/// Enable (or disable) every check at once — the Audit cockpit's master toggle.
#[tauri::command]
pub async fn checks_enable_all(eng: Eng<'_>, enabled: bool) -> Res<()> {
    eng.checks.set_all_enabled(enabled);
    Ok(())
}

/// Files log: every file / endpoint seen in proxied traffic, de-duplicated.
#[tauri::command]
pub async fn files_list(eng: Eng<'_>) -> Res<Vec<crate::files::FileRow>> {
    let eng = eng.inner().clone();
    tokio::task::spawn_blocking(move || crate::files::list(&eng)).await.map_err(err)
}

/// Guess absolute filesystem paths for a URL path (web-root layouts + hostname) — for LFI.
#[tauri::command]
pub async fn files_candidates(path: String, host: String, os: String) -> Res<Vec<crate::files::Candidate>> {
    Ok(crate::files::candidates(&host, &path, &os))
}

/// Cookie & token jar: every cookie / bearer / API token / JWT seen, decoded, with backlinks.
#[tauri::command]
pub async fn tokenjar_build(eng: Eng<'_>) -> Res<crate::tokenjar::Jar> {
    let eng = eng.inner().clone();
    tokio::task::spawn_blocking(move || crate::tokenjar::build(&eng)).await.map_err(err)
}

/// Exploration knowledge graph built from History, the JS analyzer, findings and identities.
#[tauri::command]
pub async fn graph_build(eng: Eng<'_>, include_all: bool, goal: String) -> Res<crate::graph::Graph> {
    let eng = eng.inner().clone();
    tokio::task::spawn_blocking(move || crate::graph::build(&eng, include_all, &goal)).await.map_err(err)
}

/// Enumeration plan (tasks) for a graph node, tailored to its kind / tags / hypothesis class.
#[tauri::command]
pub async fn graph_enum(kind: String, tags: Vec<String>, class: String) -> Res<Vec<crate::graph::EnumTask>> {
    Ok(crate::graph::enum_tasks(&kind, &tags, &class))
}

/// HTTP request-smuggling probes (safe timing-only CL.TE / TE.CL / CL.CL). Streams `smuggle:row`
/// events and a final `smuggle:done`; returns the run id.
#[tauri::command]
pub async fn smuggle_run(eng: Eng<'_>, target: Target, request: String, opts: Option<crate::smuggle::SmuggleOpts>) -> Res<u64> {
    crate::guard!();
    if target.host.trim().is_empty() {
        return Err("No target host set".into());
    }
    eng.coverage.touch(eng.inner(), "Request smuggling", &target, request.as_bytes());
    let e = eng.inner().clone();
    let id = crate::engine::now_ms();
    tauri::async_runtime::spawn(async move {
        crate::smuggle::run(&e, &target, request.as_bytes(), id, opts.unwrap_or_default()).await;
    });
    Ok(id)
}

/// Web cache poisoning: finds unkeyed request headers that are reflected into a cacheable response
/// (safe cache-buster per probe). Streams `cachepoison:row` events and a final `cachepoison:done`.
#[tauri::command]
pub async fn cache_poison_run(eng: Eng<'_>, target: Target, request: String, opts: Option<crate::cache::PoisonOpts>) -> Res<u64> {
    crate::guard!();
    if target.host.trim().is_empty() {
        return Err("No target host set".into());
    }
    eng.coverage.touch(eng.inner(), "Cache poisoning", &target, request.as_bytes());
    let e = eng.inner().clone();
    let id = crate::engine::now_ms();
    tauri::async_runtime::spawn(async move {
        crate::cache::poison_run(&e, &target, request.as_bytes(), id, opts.unwrap_or_default()).await;
    });
    Ok(id)
}

/// Web cache deception: path-confusion tricks that cache an authenticated page at a public URL.
/// Streams `cachedecept:row` events and a final `cachedecept:done`.
#[tauri::command]
pub async fn cache_decept_run(eng: Eng<'_>, target: Target, request: String) -> Res<u64> {
    crate::guard!();
    if target.host.trim().is_empty() {
        return Err("No target host set".into());
    }
    eng.coverage.touch(eng.inner(), "Cache deception", &target, request.as_bytes());
    let e = eng.inner().clone();
    let id = crate::engine::now_ms();
    tauri::async_runtime::spawn(async move {
        crate::cache::deception_run(&e, &target, request.as_bytes(), id).await;
    });
    Ok(id)
}

/// Stops a one-shot background run (cache poisoning/deception, request smuggling) at its next
/// probe; it then reports what it has so far.
#[tauri::command]
pub async fn run_cancel(id: u64) -> Res<()> {
    crate::runctl::cancel(id);
    Ok(())
}

// ---- running jobs (one list for every tool, see jobs.rs) ----------------------

#[tauri::command]
pub async fn jobs_list() -> Res<Vec<crate::jobs::Info>> {
    Ok(crate::jobs::list())
}

#[tauri::command]
pub async fn job_stop(eng: Eng<'_>, key: String) -> Res<()> {
    eng.job_stop(&key);
    Ok(())
}

/// Pauses / resumes a job; false when it can't be paused (or is over).
#[tauri::command]
pub async fn job_pause(key: String, paused: bool) -> Res<bool> {
    Ok(crate::jobs::set_paused(&key, paused))
}

#[tauri::command]
pub async fn jobs_pause_all(paused: bool) -> Res<()> {
    for k in crate::jobs::active_keys() {
        crate::jobs::set_paused(&k, paused);
    }
    Ok(())
}

#[tauri::command]
pub async fn jobs_stop_all(eng: Eng<'_>) -> Res<()> {
    eng.jobs_stop_all();
    Ok(())
}

/// Removes finished jobs from the list (every finished one when `keys` is empty).
#[tauri::command]
pub async fn jobs_dismiss(keys: Vec<String>) -> Res<()> {
    crate::jobs::dismiss(&keys);
    Ok(())
}

/// Parses a check without saving it (editor feedback).
#[tauri::command]
pub async fn checks_validate(source: String) -> Res<String> {
    crate::checks::compile(&source).map(|c| c.def.name)
}

#[tauri::command]
pub async fn checks_scan(eng: Eng<'_>, items: Vec<crate::checks::ScanItem>, only: Option<Vec<String>>) -> Res<crate::checks::ScanStart> {
    crate::guard!(strong);
    for it in &items {
        eng.coverage.touch(eng.inner(), "Active scan", &it.target, it.request.as_bytes());
    }
    eng.checks.start_scan(eng.app.clone(), eng.timeout(), items, only, Some(eng.oob.clone()), false)
}

/// Stop every running active scan (incl. live-audit batches) and clear the live-audit queue.
#[tauri::command]
pub async fn checks_scan_stop_all(eng: Eng<'_>) -> Res<()> {
    eng.checks.stop_all();
    eng.live_audit.reset();
    Ok(())
}

#[tauri::command]
pub async fn checks_scan_stop(eng: Eng<'_>, id: u64) -> Res<()> {
    eng.checks.stop_scan(id);
    Ok(())
}

#[tauri::command]
pub async fn checks_open_folder(eng: Eng<'_>) -> Res<()> {
    open_folder(eng.checks.dir())
}

#[tauri::command]
pub async fn checks_set_extension(eng: Eng<'_>, ext: String, sources: Vec<String>) -> Res<Vec<String>> {
    Ok(eng.checks.set_extension_checks(&format!("ext:{ext}"), &sources))
}

#[tauri::command]
pub async fn issues_list(eng: Eng<'_>) -> Res<Vec<crate::checks::Issue>> {
    Ok(eng.checks.issues())
}

#[tauri::command]
pub async fn issue_get(eng: Eng<'_>, id: u64) -> Res<Option<crate::checks::IssueView>> {
    let Some((_, row, _)) = eng.checks.issue_at(id) else { return Ok(None) };
    Ok(eng.issue_raw(id).map(|(issue, req, resp)| crate::checks::IssueView { issue, row, request: http::view(&req), response: resp.map(|r| http::view(&r)) }))
}

/// Every address of one issue.
#[tauri::command]
pub async fn issue_places(eng: Eng<'_>, id: u64) -> Res<Vec<crate::findings::PlaceRow>> {
    Ok(eng.checks.issue_places(id))
}

/// Issues with an address, insertion point or report that contains the text.
#[tauri::command]
pub async fn issues_search(eng: Eng<'_>, q: String) -> Res<Vec<u64>> {
    Ok(eng.checks.search_issues(&q))
}

/// Removes single addresses from their issues.
#[tauri::command]
pub async fn issue_places_delete(eng: Eng<'_>, ids: Vec<u64>) -> Res<()> {
    eng.checks.delete_places(&eng.app, &ids);
    eng.persist_issues();
    Ok(())
}

#[tauri::command]
pub async fn issues_delete(eng: Eng<'_>, ids: Vec<u64>) -> Res<()> {
    eng.checks.delete_issues(&ids);
    eng.persist_issues();
    Ok(())
}

#[tauri::command]
pub async fn issues_clear(eng: Eng<'_>) -> Res<()> {
    eng.checks.clear_issues();
    eng.persist_issues();
    Ok(())
}

/// An issue reported by an extension.
#[tauri::command]
pub async fn issue_add(eng: Eng<'_>, source: String, name: String, severity: crate::checks::Severity, detail: String, target: Target, request: String, response: Option<String>) -> Res<()> {
    let req = http::text_to_message(&request, false, true);
    let resp = response.map(|r| http::text_to_message(&r, false, false));
    eng.checks.add_external(&eng.app, &source, &name, severity, &detail, target, req, resp);
    Ok(())
}

// ---- findings (what the user has proven) -------------------------------------

#[tauri::command]
pub async fn finding_list(eng: Eng<'_>) -> Res<Vec<crate::proofs::Finding>> {
    Ok(crate::proofs::list(eng.inner()))
}

#[tauri::command]
pub async fn finding_save(eng: Eng<'_>, req: crate::proofs::Save) -> Res<u64> {
    let e = eng.inner().clone();
    tauri::async_runtime::spawn_blocking(move || crate::proofs::save(&e, req)).await.map_err(err)?
}

#[tauri::command]
pub async fn finding_update(eng: Eng<'_>, ids: Vec<u64>, patch: crate::proofs::Patch) -> Res<()> {
    crate::proofs::update(eng.inner(), &ids, patch)
}

#[tauri::command]
pub async fn finding_delete(eng: Eng<'_>, ids: Vec<u64>) -> Res<()> {
    crate::proofs::delete(eng.inner(), &ids)
}

#[tauri::command]
pub async fn finding_undo(eng: Eng<'_>) -> Res<bool> {
    crate::proofs::undo(eng.inner())
}

/// The messages (or the picture) of one proof.
#[tauri::command]
pub async fn finding_proof(eng: Eng<'_>, proof: u64) -> Res<Option<crate::proofs::ProofView>> {
    let e = eng.inner().clone();
    tauri::async_runtime::spawn_blocking(move || crate::proofs::view(&e, proof)).await.map_err(err)
}

#[tauri::command]
pub async fn finding_proof_update(eng: Eng<'_>, proof: u64, caption: Option<String>, marker: Option<String>) -> Res<()> {
    crate::proofs::update_proof(eng.inner(), proof, caption, marker)
}

#[tauri::command]
pub async fn finding_proof_delete(eng: Eng<'_>, proof: u64) -> Res<()> {
    crate::proofs::delete_proof(eng.inner(), proof)
}

/// Sends the saved requests of these findings (or just one of them) again.
#[tauri::command]
pub async fn finding_retest(eng: Eng<'_>, ids: Vec<u64>, proof: Option<u64>, who: String) -> Res<u64> {
    crate::guard!();
    let list = crate::proofs::plan(eng.inner(), &ids, proof);
    crate::proofs::check_scope(eng.inner(), &list)?;
    let e = eng.inner().clone();
    let id = crate::engine::now_ms();
    tauri::async_runtime::spawn(async move { crate::proofs::retest(&e, id, list, who).await });
    Ok(id)
}

#[tauri::command]
pub async fn finding_report(eng: Eng<'_>, ids: Vec<u64>, hide: bool, full: bool) -> Res<Vec<crate::proofs::ReportFinding>> {
    let e = eng.inner().clone();
    tauri::async_runtime::spawn_blocking(move || crate::proofs::report(&e, &ids, hide, full)).await.map_err(err)
}

/// Saves a report where the user says; `images` go into a folder next to it.
#[tauri::command]
pub async fn finding_report_save(app: AppHandle, name: String, content: String, images: Vec<(String, String)>) -> Res<Option<String>> {
    crate::guard!();
    use tauri_plugin_dialog::DialogExt;
    let picked = tauri::async_runtime::spawn_blocking(move || app.dialog().file().set_file_name(name).blocking_save_file())
        .await
        .map_err(err)?;
    let Some(fp) = picked else { return Ok(None) };
    let path = fp.into_path().map_err(err)?;
    crate::proofs::write_report(&path, &content, &images)?;
    Ok(Some(path.display().to_string()))
}

// ---- test cases (what to try on a feature the user went through) --------------

#[tauri::command]
pub async fn cases_list(eng: Eng<'_>) -> Res<Vec<crate::testcases::Set>> {
    Ok(crate::testcases::list(eng.inner()))
}

/// Which of these History rows belong to the feature, and why the others don't.
#[tauri::command]
pub async fn cases_pick(eng: Eng<'_>, ids: Vec<u64>) -> Res<Vec<crate::testcases::Pick>> {
    let e = eng.inner().clone();
    tauri::async_runtime::spawn_blocking(move || crate::testcases::pick(&e, &ids)).await.map_err(err)
}

/// Asks the model for test cases on these requests. Returns the id of the new set.
#[tauri::command]
pub async fn cases_make(eng: Eng<'_>, run: u64, name: String, hint: String, ids: Vec<u64>) -> Res<u64> {
    crate::guard!(strong);
    crate::license::require(crate::license::Feature::Assistant)?;
    crate::testcases::make(eng.inner(), run, name, hint, ids).await
}

#[tauri::command]
pub async fn cases_more(eng: Eng<'_>, run: u64, set: u64, wish: String) -> Res<usize> {
    crate::guard!(strong);
    crate::license::require(crate::license::Feature::Assistant)?;
    crate::testcases::more(eng.inner(), run, set, wish).await
}

#[tauri::command]
pub async fn cases_stop(run: u64) -> Res<()> {
    crate::testcases::stop(run);
    Ok(())
}

/// One request of a test case with its edits made, ready to send.
#[tauri::command]
pub async fn cases_ready(eng: Eng<'_>, set: u64, case: u64, n: usize, account: Option<String>) -> Res<crate::testcases::Ready> {
    crate::testcases::ready(eng.inner(), set, case, n, account.as_deref())
}

#[tauri::command]
pub async fn cases_update(eng: Eng<'_>, set: u64, cases: Vec<u64>, patch: crate::testcases::Patch) -> Res<()> {
    crate::testcases::update(eng.inner(), set, &cases, patch)
}

/// Deletes these cases, or the whole set when none are named.
#[tauri::command]
pub async fn cases_delete(eng: Eng<'_>, set: u64, cases: Vec<u64>) -> Res<()> {
    crate::testcases::delete(eng.inner(), set, &cases)
}

#[tauri::command]
pub async fn cases_undo(eng: Eng<'_>) -> Res<bool> {
    crate::testcases::undo(eng.inner())
}

// ---- organizer (request shelf) ----------------------------------------------

#[tauri::command]
pub async fn organizer_add(eng: Eng<'_>, req: crate::organizer::AddReq) -> Res<()> {
    eng.organizer.add(req);
    eng.kv_set("organizer".into(), eng.organizer.to_json());
    Ok(())
}

#[tauri::command]
pub async fn organizer_list(eng: Eng<'_>) -> Res<Vec<crate::organizer::OrgSummary>> {
    Ok(eng.organizer.list())
}

#[tauri::command]
pub async fn organizer_get(eng: Eng<'_>, id: u64) -> Res<Option<crate::organizer::OrgView>> {
    Ok(eng.organizer.get(id))
}

#[tauri::command]
pub async fn organizer_set_note(eng: Eng<'_>, id: u64, note: String) -> Res<()> {
    eng.organizer.set_note(id, note);
    eng.kv_set("organizer".into(), eng.organizer.to_json());
    Ok(())
}

#[tauri::command]
pub async fn organizer_delete(eng: Eng<'_>, ids: Vec<u64>) -> Res<()> {
    eng.organizer.delete(&ids);
    eng.kv_set("organizer".into(), eng.organizer.to_json());
    Ok(())
}

#[tauri::command]
pub async fn organizer_clear(eng: Eng<'_>) -> Res<()> {
    eng.organizer.clear();
    eng.kv_set("organizer".into(), eng.organizer.to_json());
    Ok(())
}

// ---- JS analyzer (Recon page) ------------------------------------------------------

#[derive(Serialize)]
pub struct ReconRequest {
    target: Target,
    text: String,
}

/// Everything the analyzer found, each item matched against History (never requested / requested).
#[tauri::command]
pub async fn jsrecon_list(eng: Eng<'_>) -> Res<crate::jsrecon::ListResp> {
    let e = eng.inner().clone();
    tauri::async_runtime::spawn_blocking(move || e.js_recon.list(&e)).await.map_err(err)
}

#[tauri::command]
pub async fn jsrecon_clear(eng: Eng<'_>) -> Res<()> {
    eng.js_recon.clear();
    eng.kv_set("jsrecon".into(), eng.js_recon.to_json());
    Ok(())
}

/// Evidence (code, file, line, role check), the request the code would send, and the probe.
#[tauri::command]
pub async fn jsrecon_detail(eng: Eng<'_>, id: u64) -> Res<crate::jsrecon::Detail> {
    let e = eng.inner().clone();
    tauri::async_runtime::spawn_blocking(move || e.js_recon.detail(&e, id)).await.map_err(err)?.ok_or_else(|| "No such item".to_string())
}

#[tauri::command]
pub async fn jsrecon_sources(eng: Eng<'_>, url: String) -> Res<Vec<String>> {
    Ok(eng.js_recon.file_sources(&url))
}

/// Builds a ready-to-send request for a discovered endpoint (for Repeater/Fuzzer/Intruder).
#[tauri::command]
pub async fn jsrecon_request(eng: Eng<'_>, id: u64) -> Res<ReconRequest> {
    let e = eng.inner().clone();
    let d = tauri::async_runtime::spawn_blocking(move || e.js_recon.detail(&e, id)).await.map_err(err)?.ok_or("No such endpoint")?;
    Ok(ReconRequest { target: d.target, text: d.request })
}

/// Re-analyses every HTML / JS response already in History (e.g. captured before an update).
#[tauri::command]
pub async fn jsrecon_rescan(eng: Eng<'_>) -> Res<usize> {
    crate::guard!();
    use tauri::Emitter;
    let e = eng.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let s = e.settings();
        let mut ids: Vec<u64> = e.summaries().into_iter().filter(|x| (x.mime.contains("script") || x.mime.contains("html") || x.ext == "js" || x.ext == "mjs" || x.ext == "map") && x.status.map_or(false, |c| (200..300).contains(&c)) && (!s.checks_in_scope_only || e.in_scope(&x.host))).map(|x| x.id).collect();
        ids.sort();
        let total = ids.len();
        for (k, id) in ids.iter().enumerate() {
            if k % 20 == 0 {
                let _ = e.app.emit("jsrecon:progress", serde_json::json!({ "phase": "rescan", "done": k, "total": total }));
            }
            if let Some((t, rq, Some(rs))) = e.with_entry(*id, |x| (x.target.clone(), x.request.clone(), x.response.clone())) {
                e.js_recon.analyze(&e, &t, &rq, &rs);
            }
        }
        let _ = e.app.emit("jsrecon:progress", serde_json::json!({ "phase": "rescan", "done": total, "total": total }));
        e.js_recon.save(&e, true);
        let _ = e.app.emit("jsrecon:changed", ());
        total
    })
    .await
    .map_err(err)
}

/// Fetches pending source maps and lazy chunks (in scope only) and analyses them.
#[tauri::command]
pub async fn jsrecon_fetch(eng: Eng<'_>, guess_maps: bool) -> Res<crate::jsrecon::FetchSummary> {
    crate::guard!();
    crate::jsrecon::JsRecon::fetch(eng.inner().clone(), guess_maps).await
}

/// Probes endpoints / GraphQL queries once each to see which exist (DELETE never; writes opt-in).
#[tauri::command]
pub async fn jsrecon_probe(eng: Eng<'_>, ids: Vec<u64>, writes: bool) -> Res<crate::jsrecon::ProbeSummary> {
    crate::guard!();
    crate::jsrecon::JsRecon::probe(eng.inner().clone(), ids, writes).await
}

#[tauri::command]
pub async fn jsrecon_stop(eng: Eng<'_>) -> Res<()> {
    eng.js_recon.stop();
    Ok(())
}

// ---- access-control testing (Autorize-style) -----------------------------------

#[tauri::command]
pub async fn authz_config(eng: Eng<'_>) -> Res<crate::authz::AuthzConfig> {
    Ok(eng.authz.config())
}

#[tauri::command]
pub async fn authz_set(eng: Eng<'_>, config: crate::authz::AuthzConfig) -> Res<()> {
    eng.authz.set_config(config.clone());
    // persisted with the project (disk projects), like scope / match_replace
    eng.kv_set("authz".into(), serde_json::to_string(&config).map_err(err)?);
    Ok(())
}

#[tauri::command]
pub async fn authz_list(eng: Eng<'_>) -> Res<Vec<crate::authz::AuthzRow>> {
    Ok(eng.authz.rows())
}

#[tauri::command]
pub async fn authz_get(eng: Eng<'_>, id: u64) -> Res<Option<crate::authz::AuthzView>> {
    Ok(eng.authz.view(id))
}

#[tauri::command]
pub async fn authz_clear(eng: Eng<'_>) -> Res<()> {
    eng.authz.clear();
    Ok(())
}

/// 403/401 bypass tester: start a run (rows stream in as `bypass:row` events).
#[tauri::command]
pub async fn bypass_run(eng: Eng<'_>, target: Target, request: String) -> Res<crate::bypass::BypassStart> {
    crate::guard!();
    eng.coverage.touch(eng.inner(), "Bypasser", &target, request.as_bytes());
    let e = eng.inner().clone();
    let id = e.bypasser.begin();
    let total = crate::bypass::count(&request);
    let app = e.app.clone();
    let timeout = e.timeout();
    tauri::async_runtime::spawn(async move {
        e.bypasser.run_streaming(app, target, request, timeout, id).await;
    });
    Ok(crate::bypass::BypassStart { id, total })
}

#[tauri::command]
pub async fn bypass_stop(eng: Eng<'_>) -> Res<()> {
    eng.bypasser.cancel();
    Ok(())
}

#[tauri::command]
pub async fn bypass_get(eng: Eng<'_>, idx: usize) -> Res<Option<crate::bypass::BypassView>> {
    Ok(eng.bypasser.get(idx))
}

#[tauri::command]
pub async fn live_audit_queued(eng: Eng<'_>) -> Res<usize> {
    Ok(eng.live_audit.queued())
}

// ---- wordlist library -------------------------------------------------------

#[tauri::command]
pub async fn wordlist_list(eng: Eng<'_>) -> Res<Vec<crate::wordlists::WlInfo>> {
    Ok(eng.wordlists.list())
}

#[tauri::command]
pub async fn wordlist_add(eng: Eng<'_>, category: String, name: String, content: String) -> Res<crate::wordlists::WlInfo> {
    eng.wordlists.add(&category, &name, &content).map_err(err)
}

#[tauri::command]
pub async fn wordlist_delete(eng: Eng<'_>, category: String, name: String) -> Res<()> {
    eng.wordlists.delete(&category, &name).map_err(err)
}

#[tauri::command]
pub async fn wordlist_preview(eng: Eng<'_>, category: String, name: String, limit: usize) -> Res<Vec<String>> {
    eng.wordlists.preview(&category, &name, limit).map_err(err)
}

#[tauri::command]
pub async fn wordlist_use(eng: Eng<'_>, category: String, name: String) -> Res<crate::wordlists::WlInfo> {
    eng.wordlists.info(&category, &name).map_err(err)
}

/// Generate a new list by mangling a base (case/leet/number/suffix permutations).
#[tauri::command]
pub async fn wordlist_mangle(eng: Eng<'_>, category: String, name: String, base: String, opts: crate::wordlists::MangleOpts) -> Res<crate::wordlists::WlInfo> {
    let base_lines: Vec<String> = base.lines().map(|s| s.to_string()).collect();
    let lines = crate::wordlists::mangle(&base_lines, &opts);
    if lines.is_empty() {
        return Err("Nothing was generated — add some base words and pick at least one option.".into());
    }
    eng.wordlists.add(&category, &name, &lines.join("\n")).map_err(err)
}

/// Generate a new list by harvesting words / paths / params from captured text.
#[tauri::command]
pub async fn wordlist_extract(eng: Eng<'_>, category: String, name: String, text: String, mode: String) -> Res<crate::wordlists::WlInfo> {
    let mode = match mode.as_str() {
        "words" => crate::wordlists::ExtractMode::Words,
        "paths" => crate::wordlists::ExtractMode::Paths,
        "params" => crate::wordlists::ExtractMode::Params,
        _ => crate::wordlists::ExtractMode::All,
    };
    let lines = crate::wordlists::extract(&text, mode);
    if lines.is_empty() {
        return Err("Nothing was extracted from that text.".into());
    }
    eng.wordlists.add(&category, &name, &lines.join("\n")).map_err(err)
}

#[tauri::command]
pub async fn wordlist_import(app: AppHandle, eng: Eng<'_>, category: String) -> Res<Option<crate::wordlists::WlInfo>> {
    use tauri_plugin_dialog::DialogExt;
    let e = eng.inner().clone();
    let picked = tauri::async_runtime::spawn_blocking(move || {
        app.dialog().file().set_title("Import a wordlist").add_filter("Wordlists", &["txt", "lst", "list", "dic", "wordlist"]).add_filter("All files", &["*"]).blocking_pick_file()
    })
    .await
    .map_err(err)?;
    let Some(fp) = picked else { return Ok(None) };
    let path = fp.into_path().map_err(err)?;
    Ok(Some(e.wordlists.import_file(&category, &path).map_err(err)?))
}

/// Manually run one request through the access-control tester ("Send to Access Control").
#[tauri::command]
pub async fn authz_test(eng: Eng<'_>, target: Target, request: String, response: Option<String>) -> Res<()> {
    crate::guard!();
    let req = http::text_to_message(&request, true, true);
    let resp = response.filter(|r| !r.trim().is_empty()).map(|r| http::text_to_message(&r, false, false));
    eng.authz.clone().run_manual(eng.app.clone(), eng.checks.clone(), target, req, resp, eng.timeout()).await
}

// ---- out-of-band (Collaborator-style) ------------------------------------------

#[tauri::command]
pub async fn oob_config(eng: Eng<'_>) -> Res<crate::oob::OobConfig> {
    Ok(eng.oob.config())
}

#[tauri::command]
pub async fn oob_status(eng: Eng<'_>) -> Res<crate::oob::OobStatus> {
    Ok(eng.oob.status())
}

/// Confirms the OOB listener answers on the LAN IP targets call back to (offline reachability).
#[tauri::command]
pub async fn oob_selftest(eng: Eng<'_>) -> Res<crate::oob::SelfTest> {
    let oob = eng.inner().oob.clone();
    Ok(oob.self_test().await)
}

#[tauri::command]
pub async fn oob_set(eng: Eng<'_>, config: crate::oob::OobConfig) -> Res<crate::oob::OobStatus> {
    let eng = eng.inner().clone();
    eng.oob.set_config(config.clone());
    eng.kv_set("oob".into(), serde_json::to_string(&config).map_err(err)?);
    // the listener binds asynchronously; give it a moment so the returned status is accurate
    tokio::time::sleep(std::time::Duration::from_millis(120)).await;
    Ok(eng.oob.status())
}

/// A fresh callback URL, e.g. for a "copy OOB payload" button.
#[tauri::command]
pub async fn oob_payload(eng: Eng<'_>) -> Res<String> {
    Ok(eng.oob.new_payload("Manual", "manual payload", None, None))
}

#[tauri::command]
pub async fn oob_interactions(eng: Eng<'_>) -> Res<Vec<crate::oob::Interaction>> {
    Ok(eng.oob.interactions())
}

#[tauri::command]
pub async fn oob_clear(eng: Eng<'_>) -> Res<()> {
    eng.oob.clear();
    Ok(())
}

// ---- extensions ----------------------------------------------------------------

#[tauri::command]
pub async fn ext_list(eng: Eng<'_>) -> Res<Vec<crate::extensions::ExtInfo>> {
    Ok(eng.extensions.list())
}

#[tauri::command]
pub async fn ext_install(eng: Eng<'_>, source: String, previous_id: Option<String>) -> Res<crate::extensions::ExtInfo> {
    eng.extensions.install(&source, previous_id.as_deref())
}

#[tauri::command]
pub async fn ext_source(eng: Eng<'_>, id: String) -> Res<String> {
    eng.extensions.source(&id)
}

#[tauri::command]
pub async fn ext_remove(eng: Eng<'_>, id: String) -> Res<()> {
    eng.checks.set_extension_checks(&format!("ext:{id}"), &[]);
    eng.extensions.remove(&id)
}

#[tauri::command]
pub async fn ext_set_enabled(eng: Eng<'_>, id: String, enabled: bool) -> Res<()> {
    if !enabled {
        eng.checks.set_extension_checks(&format!("ext:{id}"), &[]);
    }
    eng.extensions.set_enabled(&id, enabled);
    Ok(())
}

#[tauri::command]
pub async fn ext_open_folder(eng: Eng<'_>) -> Res<()> {
    open_folder(eng.extensions.dir())
}

fn open_folder(dir: std::path::PathBuf) -> Res<()> {
    #[cfg(windows)]
    let cmd = "explorer";
    #[cfg(target_os = "macos")]
    let cmd = "open";
    #[cfg(all(unix, not(target_os = "macos")))]
    let cmd = "xdg-open";
    std::process::Command::new(cmd).arg(dir).spawn().map_err(err)?;
    Ok(())
}

// ---- JWT keys ---------------------------------------------------------------

/// The JWT key library (JSON array text), or null before the first save.
#[tauri::command]
pub async fn jwt_keys_load(eng: Eng<'_>) -> Res<Option<String>> {
    Ok(crate::jwtrsa::load_keys(&eng.data_dir))
}

#[tauri::command]
pub async fn jwt_keys_save(eng: Eng<'_>, json: String) -> Res<()> {
    crate::jwtrsa::save_keys(&eng.data_dir, &json)
}

/// rsa_sign2n (third_party): can it run here — Belchy's Python environment, or Docker?
#[tauri::command]
pub async fn jwt_sig2n_status(eng: Eng<'_>) -> Res<crate::sig2n::Status> {
    Ok(crate::sig2n::status(&eng.data_dir).await)
}

/// Creates Belchy's Python environment for rsa_sign2n (pip install of its requirements).
#[tauri::command]
pub async fn jwt_sig2n_setup(eng: Eng<'_>) -> Res<String> {
    crate::sig2n::setup_venv(&eng.data_dir).await
}

/// Builds rsa_sign2n's Docker image from its Dockerfile.
#[tauri::command]
pub async fn jwt_sig2n_build(eng: Eng<'_>) -> Res<String> {
    crate::sig2n::build_image(&eng.data_dir).await
}

/// Runs rsa_sign2n on two RS256/384/512 tokens; returns the public keys it found.
#[tauri::command]
pub async fn jwt_sig2n_run(eng: Eng<'_>, token1: String, token2: String, runner: String) -> Res<Vec<crate::sig2n::Candidate>> {
    crate::sig2n::run(&eng.data_dir, &token1, &token2, &runner).await
}

// ---- custom actions ---------------------------------------------------------

/// The custom actions library (JSON array text), or null before the first save.
#[tauri::command]
pub async fn actions_load(eng: Eng<'_>) -> Res<Option<String>> {
    Ok(crate::scripts::load(&eng.data_dir))
}

#[tauri::command]
pub async fn actions_save(eng: Eng<'_>, json: String) -> Res<()> {
    crate::scripts::save(&eng.data_dir, &json)
}

/// The main window's answer to a `script:run` request from a macro run.
#[tauri::command]
pub async fn script_result(id: u64, result: crate::scripts::Outcome) -> Res<bool> {
    Ok(crate::scripts::resolve(id, result))
}

// ---- macros -----------------------------------------------------------------

/// Finds the values a recorded macro must re-derive on every run (CSRF tokens, nonces,
/// access tokens…) and proposes the extract rules + {{variables}}. Runs the macro twice.
#[tauri::command]
pub async fn macro_autovars(eng: Eng<'_>, def: crate::macros::MacroDef) -> Res<crate::autovars::Report> {
    def.validate()?;
    // where do the recorded values come from? the newest proxy-history response that has each
    let values: std::collections::HashSet<String> = def.requests.iter().flat_map(|r| crate::autovars::request_tokens(&r.text)).map(|t| t.value).collect();
    let e2 = eng.inner().clone();
    let history = tauri::async_runtime::spawn_blocking(move || {
        let mut hits: std::collections::HashMap<String, (String, String)> = std::collections::HashMap::new();
        if values.is_empty() {
            return hits;
        }
        let ids: Vec<u64> = e2.summaries().iter().rev().filter(|s| s.length.is_some()).take(3000).map(|s| s.id).collect();
        for id in ids {
            if hits.len() == values.len() {
                break;
            }
            let Some(Some(resp)) = e2.with_entry(id, |e| e.response.clone()) else { continue };
            let (h, b) = crate::autovars::response_text(&resp);
            for v in &values {
                if !hits.contains_key(v) && (b.contains(v.as_str()) || h.contains(v.as_str())) {
                    hits.insert(v.clone(), (h.clone(), b.clone()));
                }
            }
        }
        hits
    })
    .await
    .unwrap_or_default();
    let timeout = eng.timeout();
    let send: Box<crate::autovars::Sender> = Box::new(move |t, raw| {
        Box::pin(async move {
            crate::throttle::wait(&t.host).await;
            crate::client::send(&t, &raw, timeout).await.ok().map(|ex| ex.response)
        })
    });
    let (suggestions, unresolved, sent, normalized) = crate::autovars::discover(&def, &history, &*send).await;
    Ok(crate::autovars::Report { suggestions, normalized, unresolved, requests_sent: sent, error: None })
}

#[tauri::command]
pub async fn macro_run(eng: Eng<'_>, def: crate::macros::MacroDef) -> Res<crate::macros::RunStart> {
    crate::guard!();
    eng.macros.run(eng.app.clone(), eng.timeout(), def)
}

#[tauri::command]
pub async fn macro_stop(eng: Eng<'_>, id: u64) -> Res<()> {
    eng.macros.stop(id);
    Ok(())
}

#[tauri::command]
pub async fn macro_get(eng: Eng<'_>, id: u64, idx: usize) -> Res<Option<crate::macros::StepView>> {
    Ok(eng.macros.get(id, idx))
}

/// Prepares a response for the Render view; the page is then loaded from the render scheme.
#[tauri::command]
pub async fn render_prepare(b64: String, url: Option<String>) -> Res<crate::render::Prepared> {
    crate::render::prepare(&b64, url.as_deref())
}

// ---- settings ---------------------------------------------------------------

#[tauri::command]
pub async fn settings_set(eng: Eng<'_>, settings: Settings) -> Res<()> {
    eng.inner().set_settings(settings).map_err(err)
}

// ---- CA certificate ---------------------------------------------------------

#[tauri::command]
pub async fn ca_regenerate(eng: Eng<'_>) -> Res<CaInfo> {
    eng.regenerate_ca().map_err(err)?;
    Ok(ca_info(&eng))
}

#[tauri::command]
pub async fn ca_export(app: AppHandle, eng: Eng<'_>, format: String) -> Res<Option<String>> {
    use tauri_plugin_dialog::DialogExt;
    let ca = eng.ca();
    let (name, ext, data) = if format == "pem" {
        ("belchy-ca.pem", "pem", ca.cert_pem.clone().into_bytes())
    } else {
        ("belchy-ca.cer", "cer", ca.cert_der.clone())
    };
    let picked = tauri::async_runtime::spawn_blocking(move || {
        app.dialog()
            .file()
            .set_file_name(name)
            .add_filter("Certificate", &[ext])
            .blocking_save_file()
    })
    .await
    .map_err(err)?;
    let Some(fp) = picked else { return Ok(None) };
    let path = fp.into_path().map_err(err)?;
    std::fs::write(&path, data).map_err(err)?;
    Ok(Some(path.display().to_string()))
}

/// Which trust stores (OS / browsers) contain the current Belchy CA.
#[tauri::command]
pub async fn ca_status(eng: Eng<'_>) -> Res<TrustStatus> {
    let files = eng.ca_files();
    tauri::async_runtime::spawn_blocking(move || trust::status(&files)).await.map_err(err)
}

/// scope: "user" (default — Windows user store / Linux browser NSS DBs / macOS keychain) or "system" (Linux).
#[tauri::command]
pub async fn ca_install(eng: Eng<'_>, scope: Option<String>) -> Res<String> {
    let files = eng.ca_files();
    let scope = scope.unwrap_or_else(|| "user".into());
    tauri::async_runtime::spawn_blocking(move || trust::install(&files, &scope)).await.map_err(err)?
}

#[tauri::command]
pub async fn ca_uninstall(scope: Option<String>) -> Res<String> {
    let scope = scope.unwrap_or_else(|| "user".into());
    tauri::async_runtime::spawn_blocking(move || trust::uninstall(&scope)).await.map_err(err)?
}

// ---- clipboard (native, reliable on WebKitGTK too) ----------------------------------

#[tauri::command]
pub async fn clipboard_write(app: AppHandle, text: String) -> Res<()> {
    use tauri_plugin_clipboard_manager::ClipboardExt;
    app.clipboard().write_text(text).map_err(err)
}

#[tauri::command]
pub async fn clipboard_read(app: AppHandle) -> Res<String> {
    use tauri_plugin_clipboard_manager::ClipboardExt;
    app.clipboard().read_text().map_err(err)
}

// ---- misc -------------------------------------------------------------------

#[tauri::command]
pub async fn open_data_dir(eng: Eng<'_>) -> Res<()> {
    let dir = eng.data_dir.clone();
    #[cfg(windows)]
    let cmd = "explorer";
    #[cfg(target_os = "macos")]
    let cmd = "open";
    #[cfg(all(unix, not(target_os = "macos")))]
    let cmd = "xdg-open";
    std::process::Command::new(cmd).arg(dir).spawn().map_err(err)?;
    Ok(())
}

/// Launches a browser (Chromium family, else Firefox) with a dedicated profile routed through Belchy.
#[tauri::command]
pub async fn launch_browser(eng: Eng<'_>, url: Option<String>) -> Res<String> {
    let s = eng.settings();
    let host = match s.listen_host.as_str() {
        "0.0.0.0" | "::" => "127.0.0.1".to_string(),
        h => h.to_string(),
    };
    let files = eng.ca_files();
    let dir = eng.data_dir.clone();
    let url = url.unwrap_or_default();
    tauri::async_runtime::spawn_blocking(move || crate::browser::launch(&host, s.listen_port, &dir, &files, &url))
        .await
        .map_err(err)?
}

// ---- AI assistant -----------------------------------------------------------

#[tauri::command]
pub async fn assistant_config(eng: Eng<'_>) -> Res<crate::assistant::ConfigView> {
    Ok(eng.assistant.view())
}

#[tauri::command]
pub async fn assistant_config_set(app: tauri::AppHandle, eng: Eng<'_>, config: crate::assistant::ConfigInput) -> Res<crate::assistant::ConfigView> {
    let before = eng.assistant.config().prices;
    let v = eng.assistant.set(config).map_err(|e| format!("{e:#}"))?;
    // a new price also counts for the calls already made in this project
    let cfg = eng.assistant.config();
    let models: std::collections::BTreeSet<&String> = before.keys().chain(cfg.prices.keys()).filter(|m| before.get(*m) != cfg.prices.get(*m)).collect();
    if models.into_iter().fold(false, |any, m| eng.ai_usage.reprice(m, cfg.price_for(m)) || any) {
        eng.persist_ai_usage();
        let _ = tauri::Emitter::emit(&app, "ai:usage", eng.ai_usage.view());
    }
    // a new model / endpoint / job routing changes where calls go: the AI privacy card and badge re-check
    let _ = tauri::Emitter::emit(&app, "ai-privacy-changed", ());
    Ok(v)
}

/// Models offered by the active provider (`GET /models`).
#[tauri::command]
pub async fn assistant_models(eng: Eng<'_>) -> Res<Vec<String>> {
    crate::license::require(crate::license::Feature::Assistant)?;
    crate::assistant::models(&eng.assistant.config().active()).await.map_err(|e| format!("{e:#}"))
}

/// One tiny completion to check the endpoint, key and model.
#[tauri::command]
pub async fn assistant_test(eng: Eng<'_>) -> Res<serde_json::Value> {
    crate::license::require(crate::license::Feature::Assistant)?;
    let p = eng.assistant.config().active();
    // the connection test sends no project data, but "local only" means no calls to the cloud at all
    let rules = crate::aigate::rules(&eng);
    if rules.ai_off {
        return Err("AI is turned off for this project (Assistant › AI privacy).".into());
    }
    if rules.local_only && !crate::aigate::is_local(&p.base_url) {
        return Err(format!("Local models only (Assistant › AI privacy): {} is not on this machine or network.", crate::aigate::url_host(&p.base_url)));
    }
    crate::assistant::test(&p).await.map_err(|e| format!("{e:#}"))
}

/// Runs the assistant on a conversation; streams `assistant:event`s and returns the new messages.
#[tauri::command]
pub async fn assistant_run(eng: Eng<'_>, run: u64, messages: Vec<serde_json::Value>, mode: crate::assistant::Mode) -> Res<crate::assistant::RunResult> {
    crate::guard!();
    crate::license::require(crate::license::Feature::Assistant)?;
    Ok(crate::assistant::run(eng.inner().clone(), run, messages, mode).await)
}

#[tauri::command]
pub async fn assistant_stop(eng: Eng<'_>, run: u64) -> Res<()> {
    eng.assistant.stop(run);
    Ok(())
}

/// Answers an approval prompt: decision = allow | deny | all.
#[tauri::command]
pub async fn assistant_approve(eng: Eng<'_>, run: u64, id: String, decision: String) -> Res<()> {
    eng.assistant.approve(run, &id, &decision);
    Ok(())
}

/// Drafts a YAML check (with the AI provider) from an issue or a history item; never saves it.
#[tauri::command]
pub async fn assistant_draft_check(eng: Eng<'_>, issue_id: Option<u64>, history_id: Option<u64>, title: Option<String>, detail: Option<String>, hint: Option<String>) -> Res<crate::assistant::DraftCheck> {
    crate::license::require(crate::license::Feature::Assistant)?;
    let ev = if let Some(id) = issue_id {
        let (i, request, response) = eng.issue_raw(id).ok_or("That issue no longer exists")?;
        crate::assistant::Evidence {
            title: i.name,
            severity: serde_json::to_value(i.severity).ok().and_then(|v| v.as_str().map(String::from)).unwrap_or_default(),
            detail: if i.description.is_empty() { i.detail } else { format!("{}
{}", i.detail, i.description) },
            param: i.param,
            payload: i.payload,
            target: i.target,
            request,
            response,
        }
    } else if let Some(id) = history_id {
        let (target, request, response) = eng.with_entry(id, |e| (e.target.clone(), e.request.clone(), e.response.clone())).ok_or("That history item no longer exists")?;
        crate::assistant::Evidence { title: title.unwrap_or_else(|| "Finding".into()), severity: "medium".into(), detail: detail.unwrap_or_default(), param: None, payload: None, target, request, response }
    } else {
        return Err("Pick an issue or a request to build the check from".into());
    };
    crate::assistant::draft_check(eng.inner(), ev, hint.as_deref().unwrap_or("")).await.map_err(|e| format!("{e:#}"))
}

/// Every parameter seen in History, with types, samples, endpoints and flags.
#[tauri::command]
pub async fn params_inventory(eng: Eng<'_>, scope_only: bool, host: Option<String>) -> Res<crate::params::Inventory> {
    let eng = eng.inner().clone();
    tauri::async_runtime::spawn_blocking(move || crate::params::build(&eng, scope_only, host.as_deref())).await.map_err(err)
}

#[derive(serde::Deserialize)]
pub struct FlagReq {
    name: String,
    location: String,
    #[serde(default)]
    reflected: bool,
}

/// Inventory flags (idor, debug, privilege, …) for names found by hidden-parameter discovery.
#[tauri::command]
pub async fn params_flags(items: Vec<FlagReq>) -> Res<Vec<Vec<String>>> {
    Ok(items.iter().map(|i| crate::params::flags_for(&i.name, &i.location, &[], i.reflected)).collect())
}

/// Picks a Burp Suite XML export or a HAR file and imports it into History.
#[tauri::command]
pub async fn history_import(app: AppHandle, eng: Eng<'_>, analyze: bool) -> Res<Option<crate::importer::ImportStats>> {
    use tauri_plugin_dialog::DialogExt;
    let picked = tauri::async_runtime::spawn_blocking(move || {
        app.dialog().file().set_title("Import traffic (Burp XML or HAR)").add_filter("Burp XML / HAR", &["xml", "har", "json"]).add_filter("All files", &["*"]).blocking_pick_file()
    })
    .await
    .map_err(err)?;
    let Some(fp) = picked else { return Ok(None) };
    let path = fp.into_path().map_err(err)?;
    let eng = eng.inner().clone();
    tauri::async_runtime::spawn_blocking(move || crate::importer::import_file(&eng, &path, analyze)).await.map_err(err)?.map(Some).map_err(|e| format!("{e:#}"))
}

/// Imports a Burp XML / HAR file from a known path (drag & drop, tests).
#[tauri::command]
pub async fn history_import_file(eng: Eng<'_>, path: String, analyze: bool) -> Res<crate::importer::ImportStats> {
    crate::guard!(strong);
    let eng = eng.inner().clone();
    tauri::async_runtime::spawn_blocking(move || crate::importer::import_file(&eng, std::path::Path::new(&path), analyze)).await.map_err(err)?.map_err(|e| format!("{e:#}"))
}

// ---- upstream proxies & client certificates ---------------------------------

/// Parses a client certificate (PEM text, or a base64 .p12/.pfx + password) and stores it under
/// <data>/client-certs/. Returns the rule to add to Settings.client_certs (enabled).
#[tauri::command]
pub async fn client_cert_import(eng: Eng<'_>, hosts: String, label: String, pem: Option<String>, p12: Option<String>, password: Option<String>) -> Res<crate::upstream::ClientCertRule> {
    use base64::Engine as _;
    let eng = eng.inner().clone();
    tauri::async_runtime::spawn_blocking(move || -> Result<crate::upstream::ClientCertRule, String> {
        let text = match (pem, p12) {
            (Some(p), _) if !p.trim().is_empty() => crate::upstream::open_pem(&p, password.as_deref().unwrap_or("")).map_err(|e| format!("{e:#}"))?,
            (_, Some(b)) => {
                let bytes = base64::engine::general_purpose::STANDARD.decode(b.trim()).map_err(|e| format!("bad .p12 data: {e}"))?;
                crate::upstream::p12_to_pem(&bytes, password.as_deref().unwrap_or("")).map_err(|e| format!("{e:#}"))?
            }
            _ => return Err("Choose a certificate (PEM, or .p12/.pfx)".into()),
        };
        let probe = crate::upstream::parse_identity("probe", &text).map_err(|e| format!("{e:#}"))?;
        let (subject, issuer, not_after, fingerprint) = crate::upstream::describe(&probe.chain[0]);
        let id = format!("{}-{}", fingerprint.replace(':', "")[..12].to_lowercase(), crate::engine::now_ms() % 100_000);
        let dir = crate::upstream::cert_dir(&eng.data_dir);
        std::fs::create_dir_all(&dir).map_err(err)?;
        let file = format!("{id}.pem");
        std::fs::write(dir.join(&file), text.as_bytes()).map_err(err)?;
        Ok(crate::upstream::ClientCertRule {
            id,
            enabled: true,
            hosts: hosts.trim().to_string(),
            label: if label.trim().is_empty() { subject.clone() } else { label.trim().to_string() },
            subject,
            issuer,
            not_after,
            fingerprint,
            file,
            ..Default::default()
        })
    })
    .await
    .map_err(err)?
}

/// Lists certificates in the Windows store that have a usable private key (software keys, smartcards
/// and USB tokens with a Windows minidriver — SafeNet/Thales, YubiKey, PIV, eID).
#[tauri::command]
pub async fn token_list_windows() -> Res<Vec<crate::tokenauth::TokenCert>> {
    tauri::async_runtime::spawn_blocking(|| crate::tokenauth::list_windows_certs().map_err(|e| format!("{e:#}")))
        .await
        .map_err(err)?
}

/// Builds the client-cert rule for a Windows-store / token certificate (by SHA-1 thumbprint).
/// The private key stays on the device; Belchy asks it to sign each upstream handshake.
#[tauri::command]
pub async fn token_windows_rule(hosts: String, label: String, thumbprint: String, tls12_only: bool, late_cert: Option<bool>) -> Res<crate::upstream::ClientCertRule> {
    tauri::async_runtime::spawn_blocking(move || -> Result<crate::upstream::ClientCertRule, String> {
        // verify it really loads (and surfaces a clear error early) before adding the rule
        let id = crate::tokenauth::load_windows_identity("probe", &thumbprint).map_err(|e| format!("{e:#}"))?;
        let (subject, issuer, not_after, fingerprint) = crate::upstream::describe(&id.chain[0]);
        Ok(crate::upstream::ClientCertRule {
            id: format!("win-{}-{}", &thumbprint[..thumbprint.len().min(12)], crate::engine::now_ms() % 100_000),
            enabled: true,
            hosts: hosts.trim().to_string(),
            label: if label.trim().is_empty() { subject.clone() } else { label.trim().to_string() },
            subject,
            issuer,
            not_after,
            fingerprint,
            source: "windows".into(),
            thumbprint,
            tls12_only,
            late_cert: late_cert.unwrap_or(false),
            ..Default::default()
        })
    })
    .await
    .map_err(err)?
}

/// Lists the certificates on a PKCS#11 token (vendor module + PIN). Cross-platform (Linux/Windows).
#[tauri::command]
pub async fn token_list_pkcs11(module: String, token: Option<String>, pin: String, last_try: Option<bool>) -> Res<Vec<crate::tokenauth::TokenCert>> {
    tauri::async_runtime::spawn_blocking(move || crate::tokenauth::list_pkcs11(&module, &token.unwrap_or_default(), &pin, last_try.unwrap_or(false)).map_err(|e| format!("{e:#}")))
        .await
        .map_err(err)?
}

/// The PKCS#11 modules of token makers installed on this computer (only looks for the files).
#[tauri::command]
pub async fn token_modules() -> Res<Vec<crate::tokenauth::Module>> {
    tauri::async_runtime::spawn_blocking(crate::tokenauth::installed_modules).await.map_err(err)
}

/// Chooses a PKCS#11 module by hand (a token whose maker isn't in the list).
#[tauri::command]
pub async fn token_pick_module(app: AppHandle) -> Res<Option<String>> {
    use tauri_plugin_dialog::DialogExt;
    let picked = tauri::async_runtime::spawn_blocking(move || {
        app.dialog().file().set_title("Choose the PKCS#11 module of the token").add_filter("Modules", &["dll", "so"]).add_filter("All files", &["*"]).blocking_pick_file()
    })
    .await
    .map_err(err)?;
    Ok(picked.and_then(|p| p.into_path().ok()).map(|p| p.display().to_string()))
}

/// The tokens a module sees, with the state of their PIN and the certificates that can be read
/// without it. No login.
#[tauri::command]
pub async fn token_slots(module: String) -> Res<Vec<crate::tokenauth::TokenSlot>> {
    tauri::async_runtime::spawn_blocking(move || crate::tokenauth::slots_pkcs11(&module).map_err(|e| format!("{e:#}"))).await.map_err(err)?
}

/// Logs a rule's token out: the PIN is forgotten and asked again on the next use.
#[tauri::command]
pub async fn token_logout(eng: Eng<'_>, id: String) -> Res<()> {
    let eng = eng.inner().clone();
    tauri::async_runtime::spawn_blocking(move || -> Result<(), String> {
        let s = eng.settings();
        let r = s.client_certs.iter().find(|r| r.id == id).cloned().ok_or("No such certificate")?;
        match r.source.as_str() {
            "pkcs11" => crate::tokenauth::logout_pkcs11(&r.module, &r.token),
            "windows" => crate::tokenauth::logout_windows(&r.thumbprint),
            _ => return Err("This certificate is not on a token".into()),
        }
        eng.set_settings(s).map_err(err) // reloads the certificates and closes open connections
    })
    .await
    .map_err(err)?
}

/// The state of every client certificate rule: ready, needs the PIN, unplugged, expired …
#[tauri::command]
pub async fn client_cert_status(eng: Eng<'_>) -> Res<Vec<crate::certs::Status>> {
    let eng = eng.inner().clone();
    tauri::async_runtime::spawn_blocking(move || crate::certs::status(&eng.data_dir, &eng.settings().client_certs)).await.map_err(err)
}

/// Connects to an address without and with a certificate and says what the server makes of it.
/// Without `id` it only finds out whether the server asks for one.
#[tauri::command]
pub async fn client_cert_test(app: AppHandle, eng: Eng<'_>, id: Option<String>, address: String) -> Res<crate::certs::Test> {
    crate::guard!();
    crate::tokenauth::set_parent_window(main_hwnd(&app));
    let s = eng.settings();
    let rule = match &id {
        Some(id) => Some(s.client_certs.iter().find(|r| r.id == *id).cloned().ok_or("No such certificate")?),
        None => None,
    };
    crate::certs::test(&eng.data_dir, rule.as_ref(), &address, eng.timeout().min(std::time::Duration::from_secs(20))).await
}

/// Unlocks a PKCS#11 identity (PIN kept in memory only) and builds its client-cert rule.
#[tauri::command]
pub async fn token_pkcs11_rule(hosts: String, label: String, module: String, token: Option<String>, key_id: String, pin: String, tls12_only: bool, last_try: Option<bool>) -> Res<crate::upstream::ClientCertRule> {
    tauri::async_runtime::spawn_blocking(move || -> Result<crate::upstream::ClientCertRule, String> {
        let token = token.unwrap_or_default();
        // the time makes it unique: one certificate can have several rules
        let rule_id = format!("p11-{}-{}", key_id.chars().take(12).collect::<String>(), crate::engine::now_ms() % 100_000);
        let info = crate::tokenauth::unlock_pkcs11(&module, &token, &key_id, &pin, last_try.unwrap_or(false)).map_err(|e| format!("{e:#}"))?;
        Ok(crate::upstream::ClientCertRule {
            id: rule_id,
            enabled: true,
            hosts: hosts.trim().to_string(),
            label: if label.trim().is_empty() { info.subject.clone() } else { label.trim().to_string() },
            subject: info.subject,
            issuer: info.issuer,
            not_after: info.not_after,
            fingerprint: String::new(),
            source: "pkcs11".into(),
            module,
            key_id,
            token,
            // the token told us it lacks PSS, or the user forced it
            tls12_only: tls12_only || info.tls12,
            ..Default::default()
        })
    })
    .await
    .map_err(err)?
}

/// Re-unlocks an existing PKCS#11 client-cert rule after a restart (the PIN is never stored).
#[tauri::command]
pub async fn token_pkcs11_unlock(eng: Eng<'_>, id: String, pin: String, last_try: Option<bool>) -> Res<()> {
    let eng = eng.inner().clone();
    tauri::async_runtime::spawn_blocking(move || -> Result<(), String> {
        let s = eng.settings();
        let r = s.client_certs.iter().find(|r| r.id == id).ok_or("No such certificate")?;
        crate::tokenauth::unlock_pkcs11(&r.module, &r.token, &r.key_id, &pin, last_try.unwrap_or(false)).map_err(|e| format!("{e:#}"))?;
        // reload settings so configure() picks up the now-unlocked identity
        eng.set_settings(s).map_err(err)
    })
    .await
    .map_err(err)?
}

/// Deletes a stored client certificate file (call after removing its rule from Settings).
#[tauri::command]
pub async fn client_cert_delete(eng: Eng<'_>, file: String) -> Res<()> {
    if file.contains(['/', '\\']) || file.contains("..") {
        return Err("bad file name".into());
    }
    let _ = std::fs::remove_file(crate::upstream::cert_dir(&eng.data_dir).join(file));
    Ok(())
}

/// Settings › Listener security: the listeners other machines can reach, and the machines that
/// connected (or were refused) this session.
#[tauri::command]
pub async fn guard_state(eng: Eng<'_>) -> Res<serde_json::Value> {
    let s = eng.settings();
    let mut exposed = Vec::new();
    if crate::guard::exposed(&s.listen_host) {
        exposed.push(format!("proxy {}:{}", s.listen_host, s.listen_port));
    }
    if s.invisible.enabled {
        let host = |b: &str| b.rsplit_once(':').map(|(h, _)| h.to_string()).unwrap_or_default();
        for l in &s.invisible.listeners {
            if crate::guard::exposed(&host(&l.bind)) {
                exposed.push(format!("invisible {}", l.bind));
            }
        }
        if s.invisible.dns_enabled && crate::guard::exposed(&host(&s.invisible.dns_bind)) {
            exposed.push(format!("DNS {}", s.invisible.dns_bind));
        }
    }
    Ok(serde_json::json!({ "exposed": exposed, "seen": crate::guard::seen_list() }))
}

#[tauri::command]
pub async fn guard_forget(ip: String) -> Res<()> {
    crate::guard::forget(&ip);
    Ok(())
}

/// Settings › Windows authentication › Test: the URL without, then with Windows sign-in.
#[tauri::command]
pub async fn winauth_test(rule: crate::winauth::WinAuthRule, url: String) -> Res<crate::winauth::TestResult> {
    crate::winauth::test(rule, &url, std::time::Duration::from_secs(20)).await.map_err(|e| format!("{e:#}"))
}

/// Opens a tunnel to `target` (host[:port], default port 443) through `rule` to check it works.
#[tauri::command]
pub async fn upstream_test(rule: crate::upstream::UpstreamRule, target: String) -> Res<serde_json::Value> {
    let t = target.trim().trim_start_matches("https://").trim_start_matches("http://").split('/').next().unwrap_or("").to_string();
    let (host, port) = match t.rsplit_once(':') {
        Some((h, p)) if p.parse::<u16>().is_ok() && !h.contains(':') => (h.to_string(), p.parse().unwrap()),
        _ => (t.clone(), 443),
    };
    if host.is_empty() {
        return Err("Enter a host to test with".into());
    }
    let start = std::time::Instant::now();
    match crate::upstream::dial_via(Some(&rule), &host, port, std::time::Duration::from_secs(15)).await {
        Ok(_) => Ok(serde_json::json!({ "ok": true, "ms": start.elapsed().as_millis() as u64, "message": format!("Tunnel to {host}:{port} established") })),
        Err(e) => Err(format!("{e:#}")),
    }
}

// ---- rate-limit tester -------------------------------------------------------

/// Starts a rate-limit test; rows stream as `ratelimit:row` events, the last carries the summary.
#[tauri::command]
pub async fn ratelimit_run(eng: Eng<'_>, target: Target, request: String, config: crate::ratelimit::RlConfig) -> Res<crate::ratelimit::RlStart> {
    crate::guard!();
    eng.coverage.touch(eng.inner(), "Rate limit", &target, request.as_bytes());
    if target.host.trim().is_empty() {
        return Err("No target host set".into());
    }
    let e = eng.inner().clone();
    let rl = e.ratelimit.clone();
    let id = rl.begin();
    let total = config.requests.clamp(1, 5000) as usize;
    tauri::async_runtime::spawn(async move {
        rl.run(e, target, request, config, id).await;
    });
    Ok(crate::ratelimit::RlStart { id, total })
}

#[tauri::command]
pub async fn ratelimit_stop(eng: Eng<'_>) -> Res<()> {
    eng.ratelimit.cancel();
    Ok(())
}

#[tauri::command]
pub async fn ratelimit_get(eng: Eng<'_>, idx: usize) -> Res<Option<crate::ratelimit::RlView>> {
    Ok(eng.ratelimit.get(idx))
}

// ---- live Assistant commentary ----------------------------------------------

#[tauri::command]
pub async fn assistant_live_status(eng: Eng<'_>) -> Res<crate::livenotes::LiveStatus> {
    Ok(eng.live_notes.status(&eng))
}

/// Turns live commentary on/off (persisted with the Assistant config).
#[tauri::command]
pub async fn assistant_live_set(eng: Eng<'_>, enabled: bool) -> Res<crate::livenotes::LiveStatus> {
    if enabled {
        crate::license::require(crate::license::Feature::Assistant)?;
    }
    eng.assistant.set_live(enabled).map_err(|e| format!("{e:#}"))?;
    if enabled {
        eng.live_notes.wake();
    }
    Ok(eng.live_notes.status(&eng))
}

/// Queues the in-scope endpoints already in History (newest first, up to `limit`).
#[tauri::command]
pub async fn assistant_live_backfill(eng: Eng<'_>, limit: Option<usize>) -> Res<usize> {
    crate::license::require(crate::license::Feature::Assistant)?;
    if !crate::livenotes::scope_ok(&eng) {
        return Err("Add the target to Scope first: live notes only cover in-scope hosts".into());
    }
    let e = eng.inner().clone();
    let limit = limit.unwrap_or(150).clamp(1, 1000);
    let n = tauri::async_runtime::spawn_blocking(move || {
        let mut queued = 0usize;
        for s in e.summaries().iter().rev() {
            if queued >= limit {
                break;
            }
            if !e.in_scope(&s.host) || !s.ai_note.is_empty() {
                continue;
            }
            let Some((t, rq, rs)) = e.with_entry(s.id, |en| (en.target.clone(), en.request.clone(), en.response.clone())) else { continue };
            if e.live_notes.observe(&e, s.id, &t, &rq, rs.as_deref()) {
                queued += 1;
            }
        }
        queued
    })
    .await
    .map_err(err)?;
    eng.live_notes.wake();
    Ok(n)
}

// ---- Nuclei templates ---------------------------------------------------------

/// The template library (community clone, My templates, added folders). `reload` re-scans disk.
#[tauri::command]
pub async fn nuclei_index(eng: Eng<'_>, reload: bool) -> Res<crate::nuclei::IndexView> {
    crate::license::require(crate::license::Feature::Nuclei)?;
    let n = eng.nuclei.clone();
    tauri::async_runtime::spawn_blocking(move || n.index_view(reload)).await.map_err(err)
}

/// Library generation: changes when templates were added / removed / re-scanned.
#[tauri::command]
pub async fn nuclei_gen(eng: Eng<'_>) -> Res<u64> {
    Ok(eng.nuclei.generation())
}

#[tauri::command]
pub async fn nuclei_template(eng: Eng<'_>, key: String) -> Res<crate::nuclei::TemplateView> {
    crate::license::require(crate::license::Feature::Nuclei)?;
    let n = eng.nuclei.clone();
    tauri::async_runtime::spawn_blocking(move || n.template(&key)).await.map_err(err)?
}

#[tauri::command]
pub async fn nuclei_validate(source: String) -> Res<crate::nuclei::Meta> {
    crate::license::require(crate::license::Feature::Nuclei)?;
    crate::nuclei::Nuclei::validate(&source)
}

#[tauri::command]
pub async fn nuclei_save(eng: Eng<'_>, source: String, previous: Option<String>) -> Res<crate::nuclei::Meta> {
    crate::license::require(crate::license::Feature::Nuclei)?;
    let n = eng.nuclei.clone();
    tauri::async_runtime::spawn_blocking(move || n.save_custom(&source, previous.as_deref())).await.map_err(err)?
}

#[tauri::command]
pub async fn nuclei_delete(eng: Eng<'_>, key: String) -> Res<()> {
    crate::license::require(crate::license::Feature::Nuclei)?;
    eng.nuclei.delete_custom(&key)
}

#[derive(Deserialize)]
pub struct NucleiFile {
    name: String,
    text: String,
}

#[derive(Serialize)]
pub struct NucleiImport {
    saved: usize,
    errors: Vec<String>,
}

/// Imports template files (read in the webview) into My templates.
#[tauri::command]
pub async fn nuclei_import(eng: Eng<'_>, files: Vec<NucleiFile>) -> Res<NucleiImport> {
    crate::license::require(crate::license::Feature::Nuclei)?;
    let n = eng.nuclei.clone();
    let (saved, errors) = tauri::async_runtime::spawn_blocking(move || n.import(files.into_iter().map(|f| (f.name, f.text)).collect())).await.map_err(err)?;
    Ok(NucleiImport { saved, errors })
}

/// Adds a folder of templates (picked with the native dialog when `path` is None).
#[tauri::command]
pub async fn nuclei_add_folder(app: AppHandle, eng: Eng<'_>, path: Option<String>) -> Res<bool> {
    crate::license::require(crate::license::Feature::Nuclei)?;
    use tauri_plugin_dialog::DialogExt;
    let path = match path {
        Some(p) => p,
        None => {
            let picked = tauri::async_runtime::spawn_blocking(move || app.dialog().file().set_title("Choose a folder of Nuclei templates").blocking_pick_folder()).await.map_err(err)?;
            let Some(fp) = picked else { return Ok(false) };
            fp.into_path().map_err(err)?.to_string_lossy().into_owned()
        }
    };
    eng.nuclei.add_folder(&path)?;
    Ok(true)
}

#[tauri::command]
pub async fn nuclei_remove_folder(eng: Eng<'_>, path: String) -> Res<()> {
    crate::license::require(crate::license::Feature::Nuclei)?;
    eng.nuclei.remove_folder(&path)
}

/// Clones / updates the community templates with git; progress arrives as `nuclei:download`.
#[tauri::command]
pub async fn nuclei_download(eng: Eng<'_>) -> Res<()> {
    crate::license::require(crate::license::Feature::Nuclei)?;
    let app = eng.app.clone();
    eng.nuclei.download(app)
}

/// Runs templates (library keys) against target URLs; progress = `nuclei:progress`, matches = `nuclei:hit`.
#[tauri::command]
pub async fn nuclei_run(eng: Eng<'_>, targets: Vec<String>, keys: Vec<String>, config: crate::nuclei::RunConfig) -> Res<crate::nuclei::RunStart> {
    crate::guard!(strong);
    crate::license::require(crate::license::Feature::Nuclei)?;
    let e = eng.inner().clone();
    let n = e.nuclei.clone();
    tauri::async_runtime::spawn_blocking(move || n.start(e, targets, keys, config)).await.map_err(err)?
}

#[tauri::command]
pub async fn nuclei_stop(eng: Eng<'_>) -> Res<()> {
    eng.nuclei.cancel();
    Ok(())
}

#[derive(Serialize)]
pub struct NucleiHits {
    progress: Option<crate::nuclei::Progress>,
    hits: Vec<crate::nuclei::HitRow>,
}

#[tauri::command]
pub async fn nuclei_hits(eng: Eng<'_>) -> Res<NucleiHits> {
    let (progress, hits) = eng.nuclei.hits();
    Ok(NucleiHits { progress, hits })
}

#[tauri::command]
pub async fn nuclei_hit(eng: Eng<'_>, idx: usize) -> Res<Option<crate::nuclei::HitView>> {
    Ok(eng.nuclei.hit(idx))
}

/// Every request the current Nuclei run sent (newest last).
#[tauri::command]
pub async fn nuclei_requests(eng: Eng<'_>) -> Res<Vec<crate::nuclei::ReqRow>> {
    Ok(eng.nuclei.requests())
}

#[tauri::command]
pub async fn nuclei_request(eng: Eng<'_>, seq: u64) -> Res<Option<crate::nuclei::ReqView>> {
    Ok(eng.nuclei.request(seq))
}

// ---- test-account vault -----------------------------------------------------

fn vault_changed(eng: &Engine) {
    use tauri::Emitter;
    let _ = eng.app.emit("vault:changed", eng.vault.status());
}

#[tauri::command]
pub async fn vault_status(eng: Eng<'_>) -> Res<crate::vault::Status> {
    Ok(eng.vault.status())
}

#[tauri::command]
pub async fn vault_unlock(eng: Eng<'_>, password: String) -> Res<()> {
    let v = eng.vault.clone();
    tauri::async_runtime::spawn_blocking(move || v.unlock(&password)).await.map_err(err)??;
    vault_changed(&eng);
    Ok(())
}

#[tauri::command]
pub async fn vault_lock(eng: Eng<'_>) -> Res<()> {
    eng.vault.lock()?;
    vault_changed(&eng);
    Ok(())
}

/// Sets / changes (`new`) or removes (`new` = null) the master password.
#[tauri::command]
pub async fn vault_set_password(eng: Eng<'_>, current: Option<String>, new: Option<String>) -> Res<()> {
    let v = eng.vault.clone();
    tauri::async_runtime::spawn_blocking(move || v.set_password(current.as_deref(), new.as_deref())).await.map_err(err)??;
    vault_changed(&eng);
    Ok(())
}

#[tauri::command]
pub async fn vault_list(eng: Eng<'_>) -> Res<Vec<crate::vault::AccountSummary>> {
    Ok(eng.vault.list())
}

/// The newest cookies and login headers sent to this address (Repeater › Change many tabs).
#[tauri::command]
pub async fn latest_login(eng: Eng<'_>, target: crate::http::Target) -> Res<Vec<(String, String)>> {
    crate::guard!();
    Ok(crate::jsrecon::session_headers(&eng, &target))
}

#[tauri::command]
pub async fn vault_get(eng: Eng<'_>, id: String) -> Res<Option<crate::vault::Account>> {
    Ok(eng.vault.get(&id))
}

#[tauri::command]
pub async fn vault_save(eng: Eng<'_>, account: crate::vault::Account) -> Res<crate::vault::Account> {
    let a = eng.vault.save(account)?;
    vault_changed(&eng);
    Ok(a)
}

#[tauri::command]
pub async fn vault_delete(eng: Eng<'_>, id: String) -> Res<()> {
    eng.vault.delete(&id)?;
    vault_changed(&eng);
    Ok(())
}

/// Current + next 2FA code of every account (the UI counts down and asks again at the boundary).
#[tauri::command]
pub async fn vault_codes(eng: Eng<'_>) -> Res<Vec<crate::vault::Code>> {
    Ok(eng.vault.codes())
}

/// HOTP accounts: the shown code was used, move to the next counter.
#[tauri::command]
pub async fn vault_hotp_used(eng: Eng<'_>, id: String) -> Res<()> {
    eng.vault.hotp_advance(&id)
}

/// Parses pasted text: otpauth:// URIs, Google Authenticator exports, or a bare base32 secret.
#[tauri::command]
pub async fn vault_parse(text: String) -> Res<Vec<crate::vault::OtpInfo>> {
    Ok(crate::vault::parse_any(&text, ""))
}

#[derive(Serialize)]
pub struct QrResult {
    texts: Vec<String>,
    found: Vec<crate::vault::OtpInfo>,
}

/// Decodes QR codes in an image (base64 PNG / JPEG / GIF / BMP — pasted screenshot or file).
#[tauri::command]
pub async fn vault_decode_qr(data: String) -> Res<QrResult> {
    use base64::Engine as _;
    let raw = data.split_once("base64,").map(|x| x.1).unwrap_or(&data).to_string();
    let bytes = base64::engine::general_purpose::STANDARD.decode(raw.trim()).map_err(|e| format!("bad image data: {e}"))?;
    tauri::async_runtime::spawn_blocking(move || {
        let texts = crate::vault::decode_qr(&bytes)?;
        let found = texts.iter().flat_map(|t| crate::vault::parse_any(t, "QR image")).collect();
        Ok(QrResult { texts, found })
    })
    .await
    .map_err(err)?
}

#[tauri::command]
pub async fn vault_detected(eng: Eng<'_>) -> Res<Vec<crate::vault::Detected>> {
    Ok(eng.vault.detected())
}

#[tauri::command]
pub async fn vault_dismiss(eng: Eng<'_>, id: u64) -> Res<()> {
    eng.vault.dismiss(id);
    Ok(())
}


// ---- SOAP workbench ------------------------------------------------------------

async fn soap_build_def(eng: &Arc<Engine>, entry: String, first: Option<String>, headers: Vec<String>) -> Res<crate::soap::Definition> {
    let (docs, warnings) = crate::soap::load_texts(&entry, first, &headers, eng.timeout()).await?;
    tauri::async_runtime::spawn_blocking(move || crate::soap::build(&entry, &docs, warnings)).await.map_err(err)?
}

/// Loads a WSDL (and everything it imports) from a URL; `headers` = extra request headers (auth).
#[tauri::command]
pub async fn soap_load_url(eng: Eng<'_>, url: String, headers: Vec<String>) -> Res<crate::soap::Definition> {
    soap_build_def(eng.inner(), url.trim().to_string(), None, headers).await
}

/// Loads a WSDL file chosen in the native dialog (relative imports are read from disk).
#[tauri::command]
pub async fn soap_load_file(app: AppHandle, eng: Eng<'_>) -> Res<Option<crate::soap::Definition>> {
    use tauri_plugin_dialog::DialogExt;
    let picked = tauri::async_runtime::spawn_blocking(move || {
        app.dialog().file().set_title("Open a WSDL").add_filter("WSDL / XML", &["wsdl", "xml", "xsd"]).add_filter("All files", &["*"]).blocking_pick_file()
    })
    .await
    .map_err(err)?;
    let Some(fp) = picked else { return Ok(None) };
    let path = fp.into_path().map_err(err)?.to_string_lossy().into_owned();
    soap_build_def(eng.inner(), path, None, Vec::new()).await.map(Some)
}

#[tauri::command]
pub async fn soap_load_path(eng: Eng<'_>, path: String) -> Res<crate::soap::Definition> {
    soap_build_def(eng.inner(), path, None, Vec::new()).await
}

/// Loads the WSDL captured in a History entry (imports are fetched relative to its URL).
#[tauri::command]
pub async fn soap_load_history(eng: Eng<'_>, id: u64) -> Res<crate::soap::Definition> {
    let (url, body) = eng
        .with_entry(id, |e| {
            let (_, p, q) = http::request_line_parts(&e.request);
            let url = format!("{}{}{}", e.target.origin(), p, if q.is_empty() { String::new() } else { format!("?{q}") });
            let body = e.response.as_ref().map(|r| {
                let bs = http::split_head(r);
                let head = http::Head::parse(&r[..bs]);
                String::from_utf8_lossy(&http::decode_body(&head, &r[bs..]).0).into_owned()
            });
            (url, body)
        })
        .ok_or("History entry not found")?;
    let body = body.ok_or("That entry has no response")?;
    soap_build_def(eng.inner(), url, Some(body), Vec::new()).await
}

#[tauri::command]
pub async fn soap_send(eng: Eng<'_>, req: crate::soap::SoapReq) -> Res<crate::soap::SoapResp> {
    crate::guard!();
    crate::soap::send(eng.inner(), &req).await
}

/// The exact HTTP request that would be sent (WS-Security applied) — for Repeater / Intruder.
#[tauri::command]
pub async fn soap_build(eng: Eng<'_>, req: crate::soap::SoapReq) -> Res<crate::soap::Built> {
    let e = eng.inner().clone();
    let (target, text) = tauri::async_runtime::spawn_blocking(move || crate::soap::build_request(&e, &req)).await.map_err(err)??;
    Ok(crate::soap::Built { target, text: text.replace("\r\n", "\n") })
}

#[tauri::command]
pub async fn soap_attack(eng: Eng<'_>, req: crate::soap::SoapReq, opts: crate::soap::AttackOpts) -> Res<Vec<crate::soap::Probe>> {
    crate::soap::attack(eng.inner(), &req, &opts).await
}

/// Pretty-prints XML (keeps comments); returns the input unchanged when it doesn't parse.
#[tauri::command]
pub async fn soap_format(xml: String) -> Res<String> {
    Ok(crate::xmlmini::pretty(&xml))
}

// ---------------------------------------------------------------------------- browser impersonation + CAPTCHA

#[tauri::command]
pub async fn impersonate_status() -> Res<crate::impersonate::Status> {
    Ok(crate::impersonate::status())
}

#[derive(Serialize)]
pub struct ProbeResult {
    pub status: u16,
    pub http2: bool,
    pub ms: u64,
    pub body: String,
    pub challenge: Option<crate::captcha::Detection>,
}

/// GET `url` the way Intruder would (current impersonation settings) — e.g. against a
/// fingerprint echo service, or a protected site to see whether it still challenges Belchy.
#[tauri::command]
pub async fn impersonate_probe(eng: Eng<'_>, url: String) -> Res<ProbeResult> {
    let (t, path) = http::parse_absolute(url.trim()).ok_or_else(|| "Enter an absolute http(s) URL".to_string())?;
    let host = if t.port == if t.tls { 443 } else { 80 } { t.host.clone() } else { format!("{}:{}", t.host, t.port) };
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nsec-ch-ua: \"Chromium\";v=\"158\", \"Not.A/Brand\";v=\"24\", \"Google Chrome\";v=\"158\"\r\nsec-ch-ua-mobile: ?0\r\nsec-ch-ua-platform: \"Windows\"\r\nUpgrade-Insecure-Requests: 1\r\nUser-Agent: {}\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,image/jxl,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7\r\nSec-Fetch-Site: none\r\nSec-Fetch-Mode: navigate\r\nSec-Fetch-User: ?1\r\nSec-Fetch-Dest: document\r\nAccept-Encoding: gzip, deflate, br\r\nAccept-Language: en-US,en;q=0.9\r\n\r\n",
        crate::impersonate::CHROME_UA
    );
    let ex = crate::client::send(&t, req.as_bytes(), eng.timeout()).await.map_err(|e| format!("{e:#}"))?;
    let head = http::Head::parse(&ex.response[..http::split_head(&ex.response)]);
    let (body, _) = http::decode_body(&head, &ex.response[http::split_head(&ex.response)..]);
    Ok(ProbeResult {
        status: ex.status,
        http2: ex.http1_for_client.is_some(),
        ms: ex.duration.as_millis() as u64,
        body: String::from_utf8_lossy(&body[..body.len().min(64 * 1024)]).into_owned(),
        challenge: crate::captcha::detect(&ex.response),
    })
}

#[tauri::command]
pub async fn captcha_pending() -> Res<Vec<crate::captcha::Prompt>> {
    Ok(crate::captcha::pending())
}

#[tauri::command]
pub async fn captcha_resolve(id: u64, answer: crate::captcha::Answer) -> Res<bool> {
    Ok(crate::captcha::resolve(id, answer))
}

#[tauri::command]
pub async fn captcha_harvest(host: String) -> Res<crate::captcha::Harvest> {
    Ok(crate::captcha::harvested(&host))
}

// ---- Auth matrix (every saved account × the in-scope history) ------------------------------

fn need_matrix() -> Res<()> {
    crate::license::require(crate::license::Feature::AuthMatrix)
}

#[tauri::command]
pub async fn authmatrix_config(eng: Eng<'_>) -> Res<crate::authmatrix::MatrixConfig> {
    Ok(eng.authmatrix.config())
}

#[tauri::command]
pub async fn authmatrix_set(eng: Eng<'_>, config: crate::authmatrix::MatrixConfig) -> Res<()> {
    need_matrix()?;
    eng.authmatrix.set_config(config.clone());
    eng.kv_set("authmatrix".into(), serde_json::to_string(&config).map_err(err)?);
    Ok(())
}

#[tauri::command]
pub async fn authmatrix_state(eng: Eng<'_>) -> Res<crate::authmatrix::MatrixState> {
    Ok(eng.authmatrix.state())
}

/// Runs the matrix over the in-scope history, or only the given history ids.
#[tauri::command]
pub async fn authmatrix_start(eng: Eng<'_>, ids: Option<Vec<u64>>) -> Res<usize> {
    crate::guard!(strong);
    need_matrix()?;
    eng.authmatrix.start(eng.inner().clone(), ids)
}

#[tauri::command]
pub async fn authmatrix_stop(eng: Eng<'_>) -> Res<()> {
    eng.authmatrix.stop();
    Ok(())
}

#[tauri::command]
pub async fn authmatrix_clear(eng: Eng<'_>) -> Res<()> {
    eng.authmatrix.clear();
    Ok(())
}

#[tauri::command]
pub async fn authmatrix_cell(eng: Eng<'_>, row: u64, col: Option<usize>) -> Res<Option<crate::authmatrix::CellView>> {
    Ok(eng.authmatrix.cell(row, col))
}

/// Marks an identity as allowed (or not) to reach a row's endpoint, so it isn't flagged.
#[tauri::command]
pub async fn authmatrix_allow(eng: Eng<'_>, row: u64, col: usize, allowed: bool) -> Res<Option<crate::authmatrix::MRow>> {
    need_matrix()?;
    let out = eng.authmatrix.set_allowed(row, col, allowed);
    eng.kv_set("authmatrix.allowed".into(), eng.authmatrix.allowed_json());
    Ok(out)
}

#[tauri::command]
pub async fn authmatrix_csv(eng: Eng<'_>) -> Res<String> {
    need_matrix()?;
    Ok(eng.authmatrix.csv())
}

/// Sets an account's session headers by hand (empty = clear it).
#[tauri::command]
pub async fn vault_set_session(eng: Eng<'_>, id: String, lines: Vec<String>) -> Res<crate::vault::AccountSummary> {
    let a = eng.vault.set_session(&id, lines, "entered by hand")?;
    vault_changed(&eng);
    Ok(eng.vault.list().into_iter().find(|x| x.id == a.id).ok_or("No such account")?)
}

/// Uses a history request's credentials (its cookies with the response's Set-Cookie applied, and
/// its Authorization header) as an account's session.
#[tauri::command]
pub async fn vault_session_from_history(eng: Eng<'_>, id: String, history_id: u64) -> Res<crate::vault::AccountSummary> {
    let (lines, url) = eng
        .with_entry(history_id, |e| {
            let rq_bs = http::split_head(&e.request);
            let rq = http::Head::parse(&e.request[..rq_bs]);
            let (rs, body) = match &e.response {
                Some(r) => {
                    let bs = http::split_head(r);
                    let head = http::Head::parse(&r[..bs]);
                    let (body, _) = http::decode_body(&head, &r[bs..]);
                    (head, body)
                }
                None => (http::Head::parse(b""), Vec::new()),
            };
            let (_, path, _) = http::request_line_parts(&e.request);
            (crate::vault::session_lines(&rq, &rs, &body), format!("{}{}", e.target.origin(), path))
        })
        .ok_or("That history item no longer exists")?;
    if lines.is_empty() {
        return Err("That request carries no Cookie or Authorization header — pick one sent while logged in as the account.".into());
    }
    let a = eng.vault.set_session(&id, lines, &format!("from history #{history_id} ({url})"))?;
    vault_changed(&eng);
    Ok(eng.vault.list().into_iter().find(|x| x.id == a.id).ok_or("No such account")?)
}

// ---- offline license gate ---------------------------------------------------

type Lic<'a> = State<'a, Arc<crate::license::Manager>>;

/// Current license status: is the app licensed, and for how long?
#[tauri::command]
pub fn license_status(lic: Lic<'_>) -> crate::license::Status {
    lic.refresh()
}

/// Opens the activation window from a running app, to enter a new key (an upgrade or renewal).
#[tauri::command]
pub fn license_change_key(app: AppHandle) -> Res<()> {
    use tauri::Manager as _;
    if let Some(w) = app.get_webview_window("license") {
        let _ = w.set_focus();
        return Ok(());
    }
    tauri::WebviewWindowBuilder::new(&app, "license", tauri::WebviewUrl::App("license.html".into()))
        .title("Belchy — Activation")
        .inner_size(1480.0, 920.0)
        .min_inner_size(1000.0, 620.0)
        .theme(Some(tauri::Theme::Dark))
        .decorations(false)
        .center()
        .build()
        .map_err(err)?;
    Ok(())
}

/// Re-activation (an activation that predates this version's protection): a fresh request for the
/// licence key already stored on this machine.
#[tauri::command]
pub fn license_reactivate(lic: Lic<'_>) -> Res<crate::license::Request> {
    lic.begin_reactivation()
}

/// Verify a pasted license key and return this machine's activation request for the owner to sign.
#[tauri::command]
pub fn license_begin(lic: Lic<'_>, key: String) -> Res<crate::license::Request> {
    lic.begin_activation(&key)
}

/// Verify the owner's activation response; on success, store it, start the app and open the main window.
#[tauri::command]
pub fn license_activate(app: AppHandle, eng: Eng<'_>, lic: Lic<'_>, response: String) -> Res<crate::license::Status> {
    use tauri::Manager as _;
    let was_licensed = lic.is_licensed();
    let status = lic.complete_activation(&response)?;
    // the gate has opened: start the engine's background work and reveal the main window
    // (a new key while already running — e.g. an upgrade — only reloads the UI for its edition)
    if !was_licensed {
        eng.inner().clone().start();
    }
    if let Some(w) = app.get_webview_window("main") {
        // re-init the main UI now that the engine is running, then reveal it
        let _ = w.eval("window.location.reload()");
        let _ = w.show();
        let _ = w.set_focus();
    }
    if let Some(w) = app.get_webview_window("license") {
        let _ = w.close();
    }
    Ok(status)
}

// ---- client-certificate prompt ("identify yourself with a certificate") ---------------------

#[derive(Serialize)]
pub struct CertPrompt {
    host: String,
    /// still waiting for an answer (false if it timed out / was answered elsewhere)
    pending: bool,
    /// acceptable CA names the server sent (readable), to preselect a matching certificate
    cas: Vec<String>,
    certs: Vec<crate::tokenauth::TokenCert>,
}

/// What the certificate prompt window shows: the server's acceptable CAs + the user's certificates.
#[tauri::command]
pub async fn clientcert_prompt(host: String) -> Res<CertPrompt> {
    let cas = crate::certprompt::pending_cas(&host);
    let certs = tauri::async_runtime::spawn_blocking(crate::tokenauth::list_windows_certs).await.map_err(err)?.unwrap_or_default();
    Ok(CertPrompt { host, pending: cas.is_some(), cas: cas.unwrap_or_default(), certs })
}

/// A window's native handle (Windows), for parenting the token's PIN dialog; 0 elsewhere.
fn window_hwnd(app: &AppHandle, label: &str) -> isize {
    #[cfg(windows)]
    {
        use tauri::Manager;
        if let Some(h) = app.get_webview_window(label).and_then(|w| w.hwnd().ok()) {
            return h.0 as isize;
        }
    }
    let _ = (app, label);
    0
}

/// The main window's handle: where token PIN dialogs are parented outside the prompt.
fn main_hwnd(app: &AppHandle) -> isize {
    window_hwnd(app, "main")
}

/// OK in the prompt: use this certificate for `host` — log the token in (its PIN dialog opens in
/// front of the prompt), then remember it for this session or always, and release the waiting
/// connections so the page loads. `rule` instead of `thumbprint`: a certificate file that was just
/// imported, or a PKCS#11 token that was just unlocked.
#[tauri::command]
pub async fn clientcert_choose(app: AppHandle, eng: Eng<'_>, host: String, thumbprint: String, rule: Option<crate::upstream::ClientCertRule>, remember: String, tls12_only: bool) -> Res<()> {
    use tauri::Emitter;
    // the token's PIN dialog opens in front of the prompt the user just clicked OK in
    let prompt = window_hwnd(&app, &crate::certprompt::window_label(&host));
    if prompt != 0 {
        crate::tokenauth::set_parent_window(prompt);
    }
    let host_tag: String = { use sha2::Digest; sha2::Sha256::digest(host.as_bytes()).iter().take(3).map(|b| format!("{b:02x}")).collect() };
    let rule_id = format!("win-{}-{host_tag}", &thumbprint[..thumbprint.len().min(12)]);
    let given = rule;
    let (rid, tp, g, dir) = (rule_id.clone(), thumbprint.clone(), given.clone(), eng.data_dir.clone());
    let loaded = tauri::async_runtime::spawn_blocking(move || match g {
        Some(r) => crate::certs::load(&dir, &r),
        None => crate::tokenauth::windows_identity_cached(&rid, &tp),
    })
    .await
    .map_err(err)?;
    let result: Result<(), String> = async {
        let mut identity = loaded.map_err(|e| format!("{e:#}"))?;
        crate::certprompt::ensure_unlocked(&identity).await.map_err(|e| format!("{e:#}"))?;
        let (subject, issuer, not_after, fingerprint) = crate::upstream::describe(&identity.chain[0]);
        let rule = given.map(|r| crate::upstream::ClientCertRule { enabled: true, hosts: host.clone(), tls12_only: tls12_only || r.tls12_only, ..r }).unwrap_or(crate::upstream::ClientCertRule {
            id: rule_id,
            enabled: true,
            hosts: host.clone(),
            label: subject.clone(),
            subject,
            issuer,
            not_after,
            fingerprint,
            source: "windows".into(),
            thumbprint: thumbprint.clone(),
            tls12_only,
            // a site that asked for the certificate on a specific page keeps using SChannel
            late_cert: crate::latecert::enabled(&host),
            ..Default::default()
        });
        if remember == "always" {
            let mut s = eng.settings();
            // a newer choice for this exact host replaces the older one
            s.client_certs.retain(|c| c.hosts.trim() != host);
            s.client_certs.push(rule);
            eng.set_settings(s.clone()).map_err(err)?;
            let _ = app.emit("settings:changed", &s);
        } else {
            identity.force_tls12 = rule.tls12_only;
            identity.late_cert = rule.late_cert;
            let (file, id) = (rule.file.clone(), rule.id.clone());
            crate::upstream::add_session_identity(rule, identity);
            if !file.is_empty() {
                let path = crate::upstream::cert_dir(&eng.data_dir).join(file);
                crate::upstream::keep_session_pem(&id, std::fs::read_to_string(&path).map_err(err)?);
                let _ = std::fs::remove_file(path);
            }
            let _ = app.emit("clientcert:session", ());
        }
        Ok(())
    }
    .await;
    crate::tokenauth::set_parent_window(main_hwnd(&app));
    result?;
    crate::certprompt::resolve(&host, crate::certprompt::Outcome::Use, false);
    Ok(())
}

/// "Don't send a certificate": continue without one (and don't ask again this session).
#[tauri::command]
pub async fn clientcert_decline(app: AppHandle, host: String) -> Res<()> {
    use tauri::Emitter;
    crate::certprompt::resolve(&host, crate::certprompt::Outcome::Decline, true);
    let _ = app.emit("clientcert:session", ());
    Ok(())
}

/// Log a smartcard / USB-token certificate in now (Settings ▸ Unlock) — its PIN dialog appears.
#[tauri::command]
pub async fn client_cert_unlock(app: AppHandle, id: String) -> Res<()> {
    crate::tokenauth::set_parent_window(main_hwnd(&app));
    let identity = crate::upstream::identity_by_id(&id).ok_or("That certificate isn't loaded — is it enabled, and is the token plugged in?")?;
    crate::certprompt::ensure_unlocked(&identity).await.map_err(|e| format!("{e:#}"))
}

#[derive(Serialize)]
pub struct CertSessions {
    /// certificates chosen in the prompt "for this session"
    rules: Vec<crate::upstream::ClientCertRule>,
    /// hosts where "Don't send a certificate" was chosen this session
    declined: Vec<String>,
    /// hosts that ask for the certificate on specific pages (served by Windows SChannel)
    late: Vec<String>,
}

#[tauri::command]
pub async fn client_cert_sessions() -> Res<CertSessions> {
    Ok(CertSessions { rules: crate::upstream::session_rules(), declined: crate::certprompt::declined_hosts(), late: crate::latecert::hosts() })
}

/// "Save" on a session-only certificate: returns its rule, ready to go into Settings.
#[tauri::command]
pub async fn client_cert_keep_session(eng: Eng<'_>, id: String) -> Res<crate::upstream::ClientCertRule> {
    crate::upstream::take_session_rule(&eng.data_dir, &id).map_err(|e| format!("{e:#}"))
}

#[tauri::command]
pub async fn client_cert_forget_session(id: String) -> Res<()> {
    crate::upstream::remove_session_identity(&id);
    Ok(())
}

#[tauri::command]
pub async fn clientcert_reset_declined() -> Res<()> {
    crate::certprompt::reset_declined();
    Ok(())
}


// ---------------------------------------------------------------------------- AI usage & budget

#[tauri::command]
pub async fn ai_usage(eng: Eng<'_>) -> Res<crate::aiuse::UsageView> {
    Ok(eng.ai_usage.view())
}

/// usd / tokens: 0 = no limit.
#[tauri::command]
pub async fn ai_budget_set(eng: Eng<'_>, usd: f64, tokens: u64) -> Res<crate::aiuse::UsageView> {
    eng.ai_usage.set_budget(usd, tokens);
    eng.persist_ai_usage();
    let v = eng.ai_usage.view();
    use tauri::Emitter;
    let _ = eng.app.emit("ai:usage", &v);
    Ok(v)
}

/// Zeroes the counters, or (`cache`) forgets the saved answers and leaves the counters alone.
#[tauri::command]
pub async fn ai_usage_reset(eng: Eng<'_>, cache: bool) -> Res<crate::aiuse::UsageView> {
    if cache {
        eng.ai_usage.clear_cache();
    } else {
        eng.ai_usage.reset();
    }
    eng.persist_ai_usage();
    let v = eng.ai_usage.view();
    use tauri::Emitter;
    let _ = eng.app.emit("ai:usage", &v);
    Ok(v)
}

// ---------------------------------------------------------------------------- IDOR watch

#[tauri::command]
pub async fn idor_state(eng: Eng<'_>) -> Res<crate::idorwatch::IdorView> {
    need_matrix()?;
    let e = eng.inner().clone();
    tauri::async_runtime::spawn_blocking(move || e.idor.view(&e)).await.map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn idor_config_set(eng: Eng<'_>, config: crate::idorwatch::IdorConfig) -> Res<crate::idorwatch::IdorView> {
    need_matrix()?;
    eng.idor.set_config(&eng, config);
    let e = eng.inner().clone();
    tauri::async_runtime::spawn_blocking(move || e.idor.view(&e)).await.map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn idor_owned(eng: Eng<'_>, account: Option<String>, limit: Option<usize>) -> Res<Vec<crate::idorwatch::Owned>> {
    need_matrix()?;
    Ok(eng.idor.owned_list(account.as_deref(), limit.unwrap_or(2000).min(20_000)))
}

/// scope: finding | field | endpoint | value
#[tauri::command]
pub async fn idor_dismiss(eng: Eng<'_>, id: u64, scope: String) -> Res<()> {
    need_matrix()?;
    eng.idor.dismiss(eng.inner(), id, &scope)
}

#[tauri::command]
pub async fn idor_forget(eng: Eng<'_>, value: String) -> Res<()> {
    need_matrix()?;
    eng.idor.forget_value(eng.inner(), &value);
    Ok(())
}

#[tauri::command]
pub async fn idor_rescan(eng: Eng<'_>) -> Res<usize> {
    crate::guard!();
    need_matrix()?;
    eng.idor.rescan(eng.inner())
}

#[tauri::command]
pub async fn idor_reset(eng: Eng<'_>) -> Res<()> {
    need_matrix()?;
    eng.idor.reset(eng.inner());
    Ok(())
}

// ---------------------------------------------------------------------------- Autopilot

#[tauri::command]
pub async fn autopilot_points(request: String) -> Res<Vec<crate::autopilot::PointView>> {
    Ok(crate::autopilot::points(&request))
}

#[tauri::command]
pub async fn autopilot_start(eng: Eng<'_>, spec: crate::autopilot::StartSpec) -> Res<u64> {
    crate::guard!(strong);
    crate::license::require(crate::license::Feature::Assistant)?;
    eng.autopilot.start(eng.inner(), spec)
}

#[tauri::command]
pub async fn autopilot_stop(eng: Eng<'_>, id: u64) -> Res<()> {
    eng.autopilot.stop(id);
    Ok(())
}

#[tauri::command]
pub async fn autopilot_runs(eng: Eng<'_>) -> Res<Vec<crate::autopilot::Run>> {
    Ok(eng.autopilot.list())
}

#[tauri::command]
pub async fn autopilot_run(eng: Eng<'_>, id: u64) -> Res<Option<crate::autopilot::Run>> {
    Ok(eng.autopilot.get(id))
}

#[tauri::command]
pub async fn autopilot_delete(eng: Eng<'_>, id: u64) -> Res<()> {
    eng.autopilot.delete(&eng, id);
    Ok(())
}


// ---------------------------------------------------------------------------- active scan log

#[tauri::command]
pub async fn checks_log(eng: Eng<'_>) -> Res<Vec<crate::checks::ScanLogRow>> {
    Ok(eng.checks.log_rows())
}

#[tauri::command]
pub async fn checks_log_item(eng: Eng<'_>, id: u64) -> Res<Option<crate::checks::ScanLogItem>> {
    Ok(eng.checks.log_item(id))
}

#[tauri::command]
pub async fn checks_log_clear(eng: Eng<'_>) -> Res<()> {
    eng.checks.log_clear();
    Ok(())
}


// ---------------------------------------------------------------------------- save before closing

/// What closing would lose (None: nothing, or a saved project).
#[tauri::command]
pub async fn app_unsaved_work(eng: Eng<'_>) -> Res<Option<crate::engine::UnsavedWork>> {
    Ok(eng.unsaved_work())
}

#[tauri::command]
pub async fn app_close_shown(eng: Eng<'_>) -> Res<()> {
    eng.close_prompt_shown();
    Ok(())
}

#[tauri::command]
pub async fn app_close_cancel(eng: Eng<'_>) -> Res<()> {
    eng.close_cancelled();
    Ok(())
}

/// Close Belchy now (the user saved the project, or chose to close anyway).
#[tauri::command]
pub async fn app_close_now(eng: Eng<'_>) -> Res<()> {
    eng.close_now();
    Ok(())
}



// ---------------------------------------------------------------------------- Scanning › web estate discovery

#[tauri::command]
pub async fn estate_plan(eng: Eng<'_>, config: crate::estate::EstateConfig) -> Res<crate::estate::Plan> {
    crate::estate::plan(&eng, &config)
}

#[tauri::command]
pub async fn estate_start(eng: Eng<'_>, config: crate::estate::EstateConfig) -> Res<String> {
    crate::guard!(strong);
    eng.estate.start(eng.inner(), config)
}

#[tauri::command]
pub async fn estate_stop(eng: Eng<'_>, id: String) -> Res<()> {
    eng.estate.stop(&id);
    Ok(())
}

#[tauri::command]
pub async fn estate_runs(eng: Eng<'_>) -> Res<Vec<crate::estate::RunSummary>> {
    Ok(eng.estate.list())
}

#[tauri::command]
pub async fn estate_run(eng: Eng<'_>, id: String) -> Res<Option<crate::estate::RunData>> {
    let e = eng.inner().clone();
    tauri::async_runtime::spawn_blocking(move || e.estate.run(&e, &id)).await.map_err(|e| e.to_string())
}

/// One service with its stored response (for the viewer / Send to Repeater).
#[tauri::command]
pub async fn estate_service(eng: Eng<'_>, run: String, id: u64) -> Res<Option<serde_json::Value>> {
    let e = eng.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let data = e.estate.run(&e, &run)?;
        let svc = data.services.iter().find(|s| s.id == id)?.clone();
        let resp = e.estate.response(&e, &run, id).map(|r| crate::http::view(&r));
        Some(serde_json::json!({ "service": svc, "response": resp }))
    })
    .await
    .map_err(|e| e.to_string())
}

/// A screenshot as a data: URL.
#[tauri::command]
pub async fn estate_shot(eng: Eng<'_>, run: String, file: String) -> Res<Option<String>> {
    use base64::Engine as _;
    let e = eng.inner().clone();
    tauri::async_runtime::spawn_blocking(move || e.estate.shot(&e, &run, &file).map(|b| format!("data:image/png;base64,{}", base64::engine::general_purpose::STANDARD.encode(b))))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn estate_delete(eng: Eng<'_>, id: String) -> Res<()> {
    eng.estate.delete(&eng, &id);
    Ok(())
}

/// What this machine can do (screenshots need Chrome / Edge / Chromium).
#[tauri::command]
pub async fn estate_capabilities() -> Res<serde_json::Value> {
    let browser = crate::browser::chromium_path().map(|p| p.to_string_lossy().into_owned());
    Ok(serde_json::json!({ "screenshots": browser.is_some(), "browser": browser }))
}

// ---------------------------------------------------------------------------- Scanning › URL extraction

#[tauri::command]
pub async fn urlx_plan(eng: Eng<'_>, config: crate::urlx::UrlxConfig) -> Res<crate::urlx::UrlxPlan> {
    crate::urlx::plan(&eng, &config)
}

#[tauri::command]
pub async fn urlx_start(eng: Eng<'_>, config: crate::urlx::UrlxConfig) -> Res<String> {
    crate::guard!(strong);
    eng.urlx.start(eng.inner(), config)
}

#[tauri::command]
pub async fn urlx_stop(eng: Eng<'_>, id: String) -> Res<()> {
    eng.urlx.stop(&id);
    Ok(())
}

#[tauri::command]
pub async fn urlx_runs(eng: Eng<'_>) -> Res<Vec<crate::urlx::UrlxSummary>> {
    Ok(eng.urlx.list())
}

#[tauri::command]
pub async fn urlx_run(eng: Eng<'_>, id: String) -> Res<Option<crate::urlx::UrlxRun>> {
    let e = eng.inner().clone();
    tauri::async_runtime::spawn_blocking(move || e.urlx.run(&e, &id)).await.map_err(|e| e.to_string())
}

/// One URL's stored response (for the viewer).
#[tauri::command]
pub async fn urlx_item(eng: Eng<'_>, run: String, id: u64) -> Res<Option<serde_json::Value>> {
    let e = eng.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let resp = e.urlx.response(&e, &run, id).map(|r| crate::http::view(&r));
        Some(serde_json::json!({ "response": resp }))
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn urlx_delete(eng: Eng<'_>, id: String) -> Res<()> {
    eng.urlx.delete(&eng, &id);
    Ok(())
}

/// Which source API keys are saved (never the keys themselves).
#[tauri::command]
pub async fn urlx_keys(eng: Eng<'_>) -> Res<serde_json::Value> {
    let k = crate::urlx::load_keys(&eng.data_dir);
    Ok(serde_json::json!({ "urlscan": !k.urlscan.is_empty(), "virustotal": !k.virustotal.is_empty() }))
}

/// Saves source API keys: None keeps a key, "" removes it.
#[tauri::command]
pub async fn urlx_set_keys(eng: Eng<'_>, urlscan: Option<String>, virustotal: Option<String>) -> Res<()> {
    let mut k = crate::urlx::load_keys(&eng.data_dir);
    if let Some(v) = urlscan {
        k.urlscan = v.trim().to_string();
    }
    if let Some(v) = virustotal {
        k.virustotal = v.trim().to_string();
    }
    crate::urlx::save_keys(&eng.data_dir, &k)
}

// ---------------------------------------------------------------------------- CSRF PoC

/// Keeps a generated PoC and returns the address the proxied browser opens it at.
#[tauri::command]
pub async fn csrf_poc_serve(html: String) -> Res<String> {
    let id = crate::csrfpoc::put(html)?;
    Ok(format!("http://belchy/csrf/{id}.html"))
}

/// How the request's cookies were set (SameSite, Secure, HttpOnly), from History.
#[tauri::command]
pub async fn csrf_cookie_flags(eng: Eng<'_>, host: String, names: Vec<String>) -> Res<Vec<crate::csrfpoc::CookieFlags>> {
    let e = eng.inner().clone();
    tauri::async_runtime::spawn_blocking(move || crate::csrfpoc::cookie_flags(&e, &host, &names)).await.map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------- Security headers / TLS

/// testssl-style TLS scan of host:port (protocols, cipher groups, certificate).
#[tauri::command]
pub async fn tls_scan(eng: Eng<'_>, host: String, port: u16) -> Res<crate::tlsscan::TlsScan> {
    crate::guard!();
    let host = host.trim().to_string();
    if host.is_empty() {
        return Err("No host".into());
    }
    let _ = &eng;
    Ok(crate::tlsscan::scan(&host, port).await)
}

/// Security-relevant headers of a host's responses already in History (newest first).
#[tauri::command]
pub async fn sec_host_responses(eng: Eng<'_>, host: String, port: Option<u16>, limit: Option<usize>) -> Res<Vec<crate::secaudit::Seen>> {
    let e = eng.inner().clone();
    tauri::async_runtime::spawn_blocking(move || crate::secaudit::host_responses(&e, &host, port, limit.unwrap_or(300))).await.map_err(err)
}

/// Hosts in History: (host, https?, port, responses).
#[tauri::command]
pub async fn sec_hosts(eng: Eng<'_>) -> Res<Vec<(String, bool, u16, usize)>> {
    let e = eng.inner().clone();
    tauri::async_runtime::spawn_blocking(move || crate::secaudit::hosts(&e)).await.map_err(err)
}

// ---------------------------------------------------------------------------- XXE workbench

/// Sends one XXE payload inside the request (at `{{xml}}`) and returns the exchange and the response text.
#[tauri::command]
pub async fn xxe_send(eng: Eng<'_>, req: crate::xxe::XxeSend) -> Res<crate::xxe::XxeResult> {
    crate::guard!();
    crate::xxe::send(eng.inner(), req).await
}

/// Out-of-band callbacks received for the probes' tokens.
#[tauri::command]
pub async fn xxe_hits(eng: Eng<'_>, tokens: Vec<String>) -> Res<Vec<crate::oob::Interaction>> {
    Ok(tokens.iter().flat_map(|t| eng.oob.hits(t)).collect())
}

/// Writes payload files (each in its own encoding) and their DTDs into a folder the user picks.
#[tauri::command]
pub async fn xxe_export(app: AppHandle, files: Vec<crate::xxe::ExportFile>, index: String) -> Res<Option<String>> {
    crate::guard!();
    use tauri_plugin_dialog::DialogExt;
    let picked = tauri::async_runtime::spawn_blocking(move || app.dialog().file().set_title("Choose a folder for the XXE payloads").blocking_pick_folder())
        .await
        .map_err(err)?;
    let Some(fp) = picked else { return Ok(None) };
    let dir = fp.into_path().map_err(err)?;
    let n = crate::xxe::export(&dir, &files, &index)?;
    Ok(Some(format!("{n} files in {}", dir.display())))
}

// ---------------------------------------------------------------------------- Settings › Network

/// Every step Belchy takes to reach a URL: proxy settings, the route, DNS (system and fallbacks), a connection.
#[tauri::command]
pub async fn net_diagnose(url: String) -> Res<serde_json::Value> {
    Ok(crate::sysnet::diagnose(&url).await)
}

/// Forgets cached proxy decisions and DNS answers (after a network change).
#[tauri::command]
pub async fn net_refresh() -> Res<()> {
    crate::sysnet::refresh();
    crate::client::clear_pool();
    Ok(())
}

// ---- request minimizer -------------------------------------------------------

/// Request minimizer: strips headers / cookies / params while the response stays the same.
/// Streams `minimize:row` and a final `minimize:done`; returns the run id.
#[tauri::command]
pub async fn minimize_run(eng: Eng<'_>, target: Target, request: String, opts: Option<crate::minimize::MinOpts>) -> Res<u64> {
    crate::guard!();
    if target.host.trim().is_empty() {
        return Err("No target host set".into());
    }
    eng.coverage.touch(eng.inner(), "Minimizer", &target, request.as_bytes());
    let raw = http::text_to_message(&request, true, true);
    let e = eng.inner().clone();
    let id = crate::engine::now_ms();
    tauri::async_runtime::spawn(async move {
        crate::minimize::run(&e, &target, &raw, id, opts.unwrap_or_default()).await;
    });
    Ok(id)
}

// ---- evidence snapshots ------------------------------------------------------

/// What to snapshot: an issue, a History entry, or raw request/response text.
#[derive(Deserialize)]
pub struct SnapSource {
    pub issue_id: Option<u64>,
    pub entry_id: Option<u64>,
    pub target: Option<Target>,
    pub request: Option<String>,
    pub response: Option<String>,
    pub title: Option<String>,
}

/// Renders a response (page or HTTP evidence card) to a PNG under `<data>/evidence/` and links
/// it to the issue when one is given.
#[tauri::command]
pub async fn snapshot_capture(eng: Eng<'_>, source: SnapSource, opts: Option<crate::snapshot::SnapOpts>) -> Res<crate::snapshot::Snapshot> {
    crate::guard!();
    let opts = opts.unwrap_or_default();
    let mut title = source.title.clone().unwrap_or_default();
    let mut entry_id = source.entry_id;
    let (target, request, mut response, mut time_ms) = if let Some(iid) = source.issue_id {
        let (issue, req, resp) = eng.issue_raw(iid).ok_or("That issue no longer exists")?;
        if title.is_empty() {
            title = issue.name.clone();
        }
        entry_id = entry_id.or(issue.entry_id);
        (issue.target.clone(), req, resp, issue.time)
    } else if let Some(eid) = source.entry_id {
        eng.with_entry(eid, |e| (e.target.clone(), e.request.clone(), e.response.clone(), e.time_ms)).ok_or("That request is no longer in History")?
    } else {
        let target = source.target.clone().ok_or("No target")?;
        let req = source.request.as_deref().ok_or("No request")?;
        let resp = source.response.as_deref().filter(|r| !r.trim().is_empty()).map(|r| http::text_to_message(r, false, false));
        (target, http::text_to_message(req, false, true), resp, crate::engine::now_ms())
    };
    // an issue raised without a response (e.g. a timing finding) may still have its History entry
    if response.is_none() {
        if let Some(eid) = entry_id {
            if let Some((r, t)) = eng.with_entry(eid, |e| (e.response.clone(), e.time_ms)) {
                response = r;
                time_ms = t;
            }
        }
    }
    let ctx = crate::snapshot::Ctx { target: &target, request: &request, response: response.as_deref(), time_ms, title: &title };
    crate::snapshot::capture(&eng.data_dir, &ctx, &opts, source.issue_id, entry_id).await.map_err(|e| format!("{e:#}"))
}

/// Snapshots (newest first), optionally only those of one issue.
#[tauri::command]
pub async fn snapshot_list(issue_id: Option<u64>) -> Res<Vec<crate::snapshot::Snapshot>> {
    Ok(crate::snapshot::all(issue_id))
}

/// Snapshot counts per issue id.
#[tauri::command]
pub async fn snapshot_counts() -> Res<std::collections::HashMap<u64, usize>> {
    Ok(crate::snapshot::counts())
}

/// The PNG as base64 (for previews / clipboard).
#[tauri::command]
pub async fn snapshot_png(id: u64) -> Res<String> {
    use base64::Engine as _;
    let s = crate::snapshot::get(id).ok_or("Snapshot not found")?;
    let bytes = std::fs::read(&s.file).map_err(|e| format!("{}: {e}", s.file))?;
    Ok(base64::engine::general_purpose::STANDARD.encode(bytes))
}

#[tauri::command]
pub async fn snapshot_delete(id: u64) -> Res<bool> {
    Ok(crate::snapshot::delete(id))
}

/// Re-links a snapshot to another issue (or none).
#[tauri::command]
pub async fn snapshot_attach(id: u64, issue_id: Option<u64>) -> Res<crate::snapshot::Snapshot> {
    crate::snapshot::attach(id, issue_id).ok_or_else(|| "Snapshot not found".into())
}

/// Save a copy of the PNG where the user picks.
#[tauri::command]
pub async fn snapshot_save_as(app: AppHandle, id: u64) -> Res<Option<String>> {
    use tauri_plugin_dialog::DialogExt;
    let s = crate::snapshot::get(id).ok_or("Snapshot not found")?;
    let name = std::path::Path::new(&s.file).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "snapshot.png".into());
    let picked = tauri::async_runtime::spawn_blocking(move || app.dialog().file().add_filter("PNG image", &["png"]).set_file_name(name).blocking_save_file()).await.map_err(err)?;
    let Some(fp) = picked else { return Ok(None) };
    let path = fp.into_path().map_err(err)?;
    std::fs::copy(&s.file, &path).map_err(err)?;
    Ok(Some(path.display().to_string()))
}

#[tauri::command]
pub async fn snapshot_open_folder(eng: Eng<'_>) -> Res<()> {
    let d = crate::snapshot::dir(&eng.data_dir);
    std::fs::create_dir_all(&d).map_err(err)?;
    open_folder(d)
}

// ---- proxy profiles -----------------------------------------------------------------

#[tauri::command]
pub async fn profiles_list(eng: Eng<'_>) -> Res<crate::profiles::ProfilesView> {
    Ok(crate::profiles::list(&eng))
}

/// Saves the current settings as a profile (new when `id` is null).
#[tauri::command]
pub async fn profiles_save(eng: Eng<'_>, id: Option<String>, name: String, parts: Vec<String>, note: Option<String>, color: Option<String>) -> Res<crate::profiles::Profile> {
    crate::profiles::save_current(eng.inner(), id, name, parts, note.unwrap_or_default(), color.unwrap_or_default())
}

#[tauri::command]
pub async fn profiles_apply(eng: Eng<'_>, id: String) -> Res<crate::profiles::Applied> {
    crate::profiles::apply(eng.inner(), &id)
}

#[tauri::command]
pub async fn profiles_delete(eng: Eng<'_>, id: String) -> Res<()> {
    crate::profiles::delete(eng.inner(), &id)
}

#[tauri::command]
pub async fn profiles_edit(eng: Eng<'_>, id: String, name: String, note: Option<String>, color: Option<String>) -> Res<()> {
    crate::profiles::edit(eng.inner(), &id, name, note.unwrap_or_default(), color.unwrap_or_default())
}

#[tauri::command]
pub async fn profiles_reorder(eng: Eng<'_>, ids: Vec<String>) -> Res<()> {
    crate::profiles::reorder(eng.inner(), ids)
}

#[derive(Serialize)]
pub struct ProfileExport {
    pub path: String,
    /// what was left out / needs attention on another machine
    pub notes: Vec<String>,
}

/// Exports one profile (passwords removed). `path` skips the save dialog.
#[tauri::command]
pub async fn profiles_export(app: AppHandle, eng: Eng<'_>, id: String, path: Option<String>) -> Res<Option<ProfileExport>> {
    use tauri_plugin_dialog::DialogExt;
    let (name, text, notes) = crate::profiles::export_json(&eng, &id)?;
    let dest = match path {
        Some(p) => std::path::PathBuf::from(p),
        None => {
            let file: String = name.chars().map(|c| if c.is_alphanumeric() || c == '-' || c == '_' { c } else { '-' }).collect();
            let picked = tauri::async_runtime::spawn_blocking(move || {
                app.dialog().file().set_file_name(format!("{}.belchy-profile.json", file.trim_matches('-'))).add_filter("Belchy profile", &["json"]).blocking_save_file()
            })
            .await
            .map_err(err)?;
            let Some(fp) = picked else { return Ok(None) };
            fp.into_path().map_err(err)?
        }
    };
    std::fs::write(&dest, text).map_err(err)?;
    Ok(Some(ProfileExport { path: dest.display().to_string(), notes }))
}

/// Imports a profile file. `path` skips the open dialog.
#[tauri::command]
pub async fn profiles_import(app: AppHandle, eng: Eng<'_>, path: Option<String>) -> Res<Option<crate::profiles::Profile>> {
    use tauri_plugin_dialog::DialogExt;
    let src = match path {
        Some(p) => std::path::PathBuf::from(p),
        None => {
            let picked = tauri::async_runtime::spawn_blocking(move || app.dialog().file().add_filter("Belchy profile", &["json"]).blocking_pick_file()).await.map_err(err)?;
            let Some(fp) = picked else { return Ok(None) };
            fp.into_path().map_err(err)?
        }
    };
    let text = std::fs::read_to_string(&src).map_err(err)?;
    crate::profiles::import_json(eng.inner(), &text).map(Some)
}

// ---------------------------------------------------------------------------- Intercept copilot

#[tauri::command]
pub async fn copilot_suggest(eng: Eng<'_>, kind: String, target: Target, text: String, entry_id: Option<u64>, fresh: Option<bool>) -> Res<crate::copilot::SuggestResult> {
    crate::guard!(strong);
    crate::license::require(crate::license::Feature::Assistant)?;
    let (request, note) = entry_id
        .and_then(|id| eng.with_entry(id, |e| (crate::aiscan::to_text(&e.request), e.ai_note.clone())))
        .unwrap_or((None, String::new()));
    let request = if kind == "response" { request } else { None };
    crate::copilot::suggest(eng.inner(), &kind, &target, &text, request, Some(note), fresh.unwrap_or(false)).await.map_err(|e| format!("{e:#}"))
}

/// "Explain this block": what a selected piece of a message means, the likely technology behind it
/// and three things to try next (as real edits of the request where possible).
#[tauri::command]
pub async fn explain_block(eng: Eng<'_>, block: crate::explain::Block, fresh: Option<bool>) -> Res<crate::explain::Explanation> {
    crate::guard!(strong);
    crate::license::require(crate::license::Feature::Assistant)?;
    crate::explain::explain(eng.inner(), block, fresh.unwrap_or(false)).await.map_err(|e| format!("{e:#}"))
}

/// Payload helper: a filter described in words → its rules and payloads checked against them.
#[tauri::command]
pub async fn payload_generate(eng: Eng<'_>, ask: crate::payloadhelp::Ask, fresh: Option<bool>) -> Res<crate::payloadhelp::PayloadSet> {
    crate::guard!(strong);
    crate::license::require(crate::license::Feature::Assistant)?;
    crate::payloadhelp::generate(eng.inner(), ask, fresh.unwrap_or(false)).await.map_err(|e| format!("{e:#}"))
}

/// Checks (payload, note) pairs against filter rules. No AI involved.
#[tauri::command]
pub async fn payload_check(eng: Eng<'_>, rules: crate::payloadhelp::Rules, payloads: Vec<(String, String)>) -> Res<Vec<crate::payloadhelp::Item>> {
    crate::payloadhelp::check(&rules, &payloads, crate::payloadhelp::oob_sample(&eng).as_deref())
}

/// Opens a web page (an advisory, an exploit's page) in the user's own browser.
#[tauri::command]
pub async fn open_link(url: String) -> Res<()> {
    crate::guard!();
    // one plain web address: it is handed to the system as a single argument, without a shell
    let ok = (url.starts_with("https://") || url.starts_with("http://")) && url.len() < 1000 && url.bytes().all(|c| c.is_ascii_graphic() && !matches!(c, b'"' | b'<' | b'>' | b'^' | b'`' | b'\\' | b'|'));
    if !ok {
        return Err("This is not a web address that can be opened.".into());
    }
    #[cfg(windows)]
    let r = std::process::Command::new("rundll32.exe").arg("url.dll,FileProtocolHandler").arg(&url).spawn();
    #[cfg(not(windows))]
    let r = std::process::Command::new("xdg-open").arg(&url).stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).spawn();
    r.map(|_| ()).map_err(|e| format!("The browser could not be opened: {e}"))
}

// ---- known vulnerabilities by version (AI feature, offline CVE list) ----------

fn cve_ok() -> Res<()> {
    crate::guard!(strong);
    crate::license::require(crate::license::Feature::Assistant)
}

async fn cve_do<T: Send + 'static>(eng: Eng<'_>, f: impl FnOnce(&crate::engine::Engine) -> anyhow::Result<T> + Send + 'static) -> Res<T> {
    cve_ok()?;
    let e = eng.inner().clone();
    tauri::async_runtime::spawn_blocking(move || f(&e)).await.map_err(err)?.map_err(|e| format!("{e:#}"))
}

#[tauri::command]
pub async fn cve_view(eng: Eng<'_>) -> Res<crate::cvescan::View> {
    cve_do(eng, crate::cvescan::view).await
}

#[tauri::command]
pub async fn cve_matches(eng: Eng<'_>, id: String) -> Res<Vec<crate::cvescan::MatchView>> {
    cve_do(eng, move |e| crate::cvescan::component_matches(e, &id)).await
}

#[tauri::command]
pub async fn cve_start(eng: Eng<'_>, options: crate::cvescan::Options) -> Res<u64> {
    cve_ok()?;
    crate::cvescan::start(eng.inner(), options).map_err(|e| format!("{e:#}"))
}

/// Asks the AI about the next CVEs of one component.
#[tauri::command]
pub async fn cve_review(eng: Eng<'_>, id: String) -> Res<usize> {
    cve_ok()?;
    crate::cvescan::review_more(eng.inner(), &id).await.map_err(|e| format!("{e:#}"))
}

#[tauri::command]
pub async fn cve_put(eng: Eng<'_>, id: Option<String>, host: String, name: String, version: String, key: String) -> Res<String> {
    cve_do(eng, move |e| crate::cvescan::put(e, id, &host, &name, &version, &key)).await
}

#[tauri::command]
pub async fn cve_remove(eng: Eng<'_>, ids: Vec<String>) -> Res<()> {
    cve_do(eng, move |e| Ok(crate::cvescan::remove(e, &ids))).await
}

#[tauri::command]
pub async fn cve_search(eng: Eng<'_>, name: String) -> Res<Vec<crate::cvescan::Candidate>> {
    cve_do(eng, move |e| crate::cvescan::search(e, &name)).await
}

#[tauri::command]
pub async fn cve_issue(eng: Eng<'_>, id: String, cves: Vec<String>) -> Res<Option<u64>> {
    cve_do(eng, move |e| crate::cvescan::create_issue(e, &id, &cves)).await
}

#[tauri::command]
pub async fn cve_templates(eng: Eng<'_>, ids: Vec<String>) -> Res<std::collections::HashMap<String, String>> {
    cve_do(eng, move |e| Ok(crate::cvescan::templates(e, &ids))).await
}

#[tauri::command]
pub async fn cve_list(eng: Eng<'_>) -> Res<crate::cvescan::ListInfo> {
    cve_do(eng, crate::cvescan::list_info).await
}

#[tauri::command]
pub async fn cve_list_update(eng: Eng<'_>) -> Res<u64> {
    cve_ok()?;
    crate::cvescan::update(eng.inner()).map_err(|e| format!("{e:#}"))
}

/// Takes a list from a file (`path`: None asks for it). False: nothing was picked.
#[tauri::command]
pub async fn cve_list_import(app: AppHandle, eng: Eng<'_>, path: Option<String>) -> Res<bool> {
    use tauri_plugin_dialog::DialogExt;
    cve_do(eng, move |e| {
        let p = match path {
            Some(p) => std::path::PathBuf::from(p),
            None => match app.dialog().file().set_title("Import a CVE list").add_filter("Belchy CVE list", &["bin"]).blocking_pick_file() {
                Some(f) => f.into_path()?,
                None => return Ok(false),
            },
        };
        crate::cvescan::import(e, &p).map(|_| true)
    })
    .await
}

#[tauri::command]
pub async fn cve_list_export(app: AppHandle, eng: Eng<'_>, path: Option<String>) -> Res<bool> {
    use tauri_plugin_dialog::DialogExt;
    cve_do(eng, move |e| {
        let p = match path {
            Some(p) => std::path::PathBuf::from(p),
            None => match app.dialog().file().set_title("Save the CVE list").set_file_name("belchy-cve-list.bin").blocking_save_file() {
                Some(f) => f.into_path()?,
                None => return Ok(false),
            },
        };
        crate::cvescan::export(e, &p).map(|_| true)
    })
    .await
}

/// Ctrl+K natural-language command → a plan of runnable steps (nothing runs here; the UI shows
/// the plan and runs it only when the user confirms).
#[tauri::command]
pub async fn palette_plan(eng: Eng<'_>, query: String, context: crate::nlplan::PlanContext, fresh: Option<bool>) -> Res<crate::nlplan::PlanResult> {
    crate::guard!(strong);
    crate::license::require(crate::license::Feature::Assistant)?;
    crate::nlplan::plan(eng.inner(), &query, &context, fresh.unwrap_or(false)).await.map_err(|e| format!("{e:#}"))
}

// ---- AI privacy gate (no activation / edition check: privacy controls always work)

#[derive(Serialize)]
pub struct PrivacyJob {
    job: String,
    label: String,
    provider: String,
    model: String,
    host: String,
    local: bool,
}

#[derive(Serialize)]
pub struct PrivacyView {
    global: crate::aigate::GlobalRules,
    project: crate::aigate::ProjectRules,
    effective: crate::aigate::Effective,
    /// where each kind of job goes, and whether that counts as local
    jobs: Vec<PrivacyJob>,
    /// job kinds allowed without preview for this session
    allowed: Vec<String>,
    pending: usize,
}

fn privacy_view(eng: &Engine) -> PrivacyView {
    let cfg = eng.assistant.config();
    let jobs = [crate::aiuse::Job::Chat, crate::aiuse::Job::Passive, crate::aiuse::Job::Agent]
        .iter()
        .map(|j| {
            let (provider, p) = cfg.for_job(*j);
            PrivacyJob { job: j.key().into(), label: crate::aigate::job_label(*j).into(), provider, model: p.model.clone(), host: crate::aigate::url_host(&p.base_url), local: crate::aigate::is_local(&p.base_url) }
        })
        .collect();
    let global = crate::aigate::normalize_global(cfg.privacy.clone());
    let project = crate::aigate::project_rules(eng);
    PrivacyView { effective: crate::aigate::effective(&global, &project), global, project, jobs, allowed: eng.ai_gate.allowed(), pending: eng.ai_gate.pending().len() }
}

#[tauri::command]
pub async fn ai_privacy_get(eng: Eng<'_>) -> Res<PrivacyView> {
    Ok(privacy_view(&eng))
}

#[tauri::command]
pub async fn ai_privacy_set(app: AppHandle, eng: Eng<'_>, global: Option<crate::aigate::GlobalRules>, project: Option<crate::aigate::ProjectRules>) -> Res<PrivacyView> {
    if let Some(g) = global {
        eng.assistant.set_privacy(g).map_err(|e| format!("{e:#}"))?;
    }
    if let Some(p) = project {
        let p = crate::aigate::normalize_project(p);
        eng.kv_set(crate::aigate::PROJECT_KEY.into(), serde_json::to_string(&p).map_err(err)?);
    }
    let v = privacy_view(&eng);
    let _ = tauri::Emitter::emit(&app, "ai-privacy-changed", ());
    Ok(v)
}

/// The user's answer to an AI privacy preview: send / allow_job / deny, plus values to mask.
#[tauri::command]
pub async fn ai_gate_answer(eng: Eng<'_>, id: u64, decision: crate::aigate::Decision) -> Res<bool> {
    Ok(eng.ai_gate.answer(id, decision))
}

#[tauri::command]
pub async fn ai_gate_pending(eng: Eng<'_>) -> Res<Vec<serde_json::Value>> {
    Ok(eng.ai_gate.pending())
}

#[tauri::command]
pub async fn ai_gate_log(eng: Eng<'_>) -> Res<Vec<crate::aigate::LogEntry>> {
    Ok(eng.ai_gate.log())
}

/// Ask for the preview again for every kind of job ("allowed for this session" forgotten).
#[tauri::command]
pub async fn ai_gate_forget(eng: Eng<'_>) -> Res<()> {
    eng.ai_gate.forget_allowed();
    Ok(())
}

/// Ask the project: a question about this project's own data, answered with links to it.
#[tauri::command]
pub async fn ask_project(eng: Eng<'_>, question: String, context: crate::askproject::AskContext, fresh: Option<bool>) -> Res<crate::askproject::Answer> {
    crate::guard!(strong);
    crate::license::require(crate::license::Feature::Assistant)?;
    crate::askproject::ask(eng.inner(), &question, &context, fresh.unwrap_or(false)).await.map_err(|e| format!("{e:#}"))
}

/// Applies a suggestion's operations to the (possibly edited) message text.
#[tauri::command]
pub async fn copilot_apply(kind: String, text: String, ops: Vec<crate::copilot::Op>) -> Res<String> {
    crate::copilot::apply(&text, &ops, kind != "response")
}

// ---------------------------------------------------------------------------- AI scan

#[tauri::command]
pub async fn aiscan_status(eng: Eng<'_>) -> Res<crate::aiscan::ScanStatus> {
    Ok(eng.ai_scan.status(&eng))
}

#[tauri::command]
pub async fn aiscan_config_set(eng: Eng<'_>, config: crate::aiscan::ScanConfig) -> Res<crate::aiscan::ScanStatus> {
    crate::guard!(strong);
    if config.auto {
        crate::license::require(crate::license::Feature::Assistant)?;
    }
    Ok(eng.ai_scan.set_config(&eng, config))
}

#[tauri::command]
pub async fn aiscan_list(eng: Eng<'_>) -> Res<Vec<crate::aiscan::ItemRow>> {
    Ok(eng.ai_scan.list())
}

#[tauri::command]
pub async fn aiscan_get(eng: Eng<'_>, id: u64) -> Res<Option<crate::aiscan::ScanItem>> {
    Ok(eng.ai_scan.get(id))
}

#[tauri::command]
pub async fn aiscan_add(eng: Eng<'_>, target: Target, request: String, entry: Option<u64>) -> Res<u64> {
    crate::guard!(strong);
    crate::license::require(crate::license::Feature::Assistant)?;
    eng.ai_scan.add(&eng, target, request, entry)
}

#[tauri::command]
pub async fn aiscan_add_entry(eng: Eng<'_>, ids: Vec<u64>) -> Res<Vec<u64>> {
    crate::guard!(strong);
    crate::license::require(crate::license::Feature::Assistant)?;
    let mut out = Vec::new();
    let mut last_err = None;
    for id in ids {
        let Some((t, rq)) = eng.with_entry(id, |e| (e.target.clone(), crate::aiscan::to_text(&e.request))) else { continue };
        let Some(rq) = rq else {
            last_err = Some("The request has a binary body the AI scan can't edit.".to_string());
            continue;
        };
        match eng.ai_scan.add(&eng, t, rq, Some(id)) {
            Ok(n) => out.push(n),
            Err(e) => last_err = Some(e),
        }
    }
    if out.is_empty() {
        return Err(last_err.unwrap_or_else(|| "Nothing to scan.".into()));
    }
    Ok(out)
}

#[tauri::command]
pub async fn aiscan_rescan(eng: Eng<'_>, id: u64) -> Res<u64> {
    crate::guard!(strong);
    crate::license::require(crate::license::Feature::Assistant)?;
    eng.ai_scan.rescan(&eng, id)
}

#[tauri::command]
pub async fn aiscan_stop(eng: Eng<'_>, id: u64) -> Res<()> {
    eng.ai_scan.stop(&eng, id);
    Ok(())
}

#[tauri::command]
pub async fn aiscan_stop_all(eng: Eng<'_>) -> Res<()> {
    eng.ai_scan.stop_all(&eng);
    Ok(())
}

#[tauri::command]
pub async fn aiscan_delete(eng: Eng<'_>, id: u64) -> Res<()> {
    eng.ai_scan.delete(&eng, id);
    Ok(())
}

#[tauri::command]
pub async fn aiscan_clear(eng: Eng<'_>) -> Res<()> {
    eng.ai_scan.clear(&eng);
    Ok(())
}

#[tauri::command]
pub async fn aiscan_raise(eng: Eng<'_>, id: u64, n: usize) -> Res<u64> {
    crate::guard!(strong);
    eng.ai_scan.raise(&eng, id, n)
}
