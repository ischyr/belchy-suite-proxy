//! Request/response interception queue. Proxy tasks park on a oneshot
//! channel until the user forwards (optionally edited) or drops the message.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use std::sync::Arc;

use parking_lot::{Mutex, RwLock};
use serde::Serialize;
use tauri::{AppHandle, Emitter};
use tokio::sync::oneshot;

use crate::http::{self, Target};
use crate::stoprules::{Compiled, Rules, RulesView};

const EDIT_LIMIT: usize = 2 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Request,
    Response,
}

pub enum Decision {
    Forward(Option<Vec<u8>>),
    Drop,
}

struct Pending {
    iid: u64,
    entry_id: u64,
    kind: Kind,
    target: Target,
    raw: Vec<u8>,
    method: String,
    path: String,
    tx: oneshot::Sender<Decision>,
}

#[derive(Clone, Serialize)]
pub struct PendingView {
    iid: u64,
    entry_id: u64,
    kind: Kind,
    tls: bool,
    host: String,
    port: u16,
    method: String,
    path: String,
    status: Option<u16>,
    text: String,
    size: usize,
    editable: bool,
}

#[derive(Clone, Serialize)]
struct StateEvent {
    enabled: bool,
    responses: bool,
}

pub struct Intercept {
    enabled: AtomicBool,
    responses: AtomicBool,
    next: AtomicU64,
    queue: Mutex<Vec<Pending>>,
    /// what to stop (project data)
    rules: RwLock<Arc<Compiled>>,
    /// a counter update is on its way to the page
    telling: AtomicBool,
}

impl Intercept {
    pub fn new() -> Self {
        Self {
            enabled: AtomicBool::new(false),
            responses: AtomicBool::new(false),
            next: AtomicU64::new(0),
            queue: Mutex::new(Vec::new()),
            rules: RwLock::new(Arc::new(Compiled::default())),
            telling: AtomicBool::new(false),
        }
    }

    pub fn rules(&self) -> Arc<Compiled> {
        self.rules.read().clone()
    }

    /// Replaces the rules. `fresh`: start counting again (another project, intercept switched on).
    pub fn set_rules(&self, app: &AppHandle, r: &Rules, fresh: bool) -> RulesView {
        let view = {
            let mut g = self.rules.write();
            let old = g.clone();
            *g = Arc::new(Compiled::new(r, (!fresh).then_some(&*old)));
            g.view()
        };
        let _ = app.emit("intercept:rules", &view);
        view
    }

    /// Counters changed: tells the page, a few times a second at most.
    pub fn tell_counts(app: &AppHandle, eng: &Arc<crate::engine::Engine>) {
        if eng.intercept.telling.swap(true, Ordering::SeqCst) {
            return;
        }
        let (app, eng) = (app.clone(), eng.clone());
        tauri::async_runtime::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(400)).await;
            eng.intercept.telling.store(false, Ordering::SeqCst);
            let _ = app.emit("intercept:rules", eng.intercept.rules().view());
        });
    }

    /// The waiting messages: (iid, history id, kind, target, bytes).
    pub fn held(&self) -> Vec<(u64, u64, Kind, Target, Vec<u8>)> {
        self.queue.lock().iter().map(|p| (p.iid, p.entry_id, p.kind, p.target.clone(), p.raw.clone())).collect()
    }

    pub fn enabled(&self) -> bool {
        self.enabled.load(Ordering::SeqCst)
    }

    /// Messages waiting for a decision.
    pub fn waiting(&self) -> usize {
        self.queue.lock().len()
    }

    pub fn responses(&self) -> bool {
        self.responses.load(Ordering::SeqCst)
    }

    pub fn set(&self, app: &AppHandle, enabled: bool, responses: bool) {
        let was = self.enabled.swap(enabled, Ordering::SeqCst);
        self.responses.store(responses, Ordering::SeqCst);
        if enabled && !was {
            let r = self.rules().rules();
            self.set_rules(app, &r, true);
        }
        let _ = app.emit("intercept:state", StateEvent { enabled, responses });
        if !enabled {
            self.release_all(app);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn wait(
        &self,
        app: &AppHandle,
        entry_id: u64,
        kind: Kind,
        target: Target,
        raw: Vec<u8>,
        method: String,
        path: String,
    ) -> Decision {
        let (tx, rx) = oneshot::channel();
        let iid = self.next.fetch_add(1, Ordering::SeqCst) + 1;
        self.queue.lock().push(Pending {
            iid,
            entry_id,
            kind,
            target,
            raw,
            method,
            path,
            tx,
        });
        if self.enabled() {
            self.emit(app);
        } else {
            // intercept was switched off while we were queuing
            self.decide(app, iid, Decision::Forward(None));
        }
        rx.await.unwrap_or(Decision::Forward(None))
    }

    pub fn kind_of(&self, iid: u64) -> Option<Kind> {
        self.queue.lock().iter().find(|p| p.iid == iid).map(|p| p.kind)
    }

    pub fn decide(&self, app: &AppHandle, iid: u64, d: Decision) -> bool {
        let pending = {
            let mut q = self.queue.lock();
            q.iter().position(|p| p.iid == iid).map(|i| q.remove(i))
        };
        let found = pending.is_some();
        if let Some(p) = pending {
            let _ = p.tx.send(d);
        }
        self.emit(app);
        found
    }

    pub fn release_all(&self, app: &AppHandle) {
        let all: Vec<Pending> = std::mem::take(&mut *self.queue.lock());
        for p in all {
            let _ = p.tx.send(Decision::Forward(None));
        }
        self.emit(app);
    }

    pub fn list(&self) -> Vec<PendingView> {
        self.queue
            .lock()
            .iter()
            .map(|p| PendingView {
                iid: p.iid,
                entry_id: p.entry_id,
                kind: p.kind,
                tls: p.target.tls,
                host: p.target.host.clone(),
                port: p.target.port,
                method: p.method.clone(),
                path: p.path.clone(),
                status: (p.kind == Kind::Response).then(|| http::status_of(&p.raw)),
                text: String::from_utf8_lossy(&p.raw[..p.raw.len().min(EDIT_LIMIT)]).into_owned(),
                size: p.raw.len(),
                editable: p.raw.len() <= EDIT_LIMIT,
            })
            .collect()
    }

    fn emit(&self, app: &AppHandle) {
        let _ = app.emit("intercept:queue", self.list());
    }
}
