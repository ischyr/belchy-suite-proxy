//! AI usage per project: which model each kind of job goes to (routing), what every call cost
//! (tokens, and dollars when the model has a price), a budget that stops AI work once reached,
//! and a cache of answers per endpoint shape so the same question is never paid for twice.
//!
//! Jobs:
//! * `chat`    — Assistant conversations, check drafting (the provider picked on the Assistant page)
//! * `passive` — background work on every new endpoint: live notes, IDOR ownership learning and
//!   double-checks. Meant for a cheap or local model.
//! * `agent`   — the single-parameter autopilot. Meant for the strongest model.
//!
//! Routing and prices are global (assistant.json); usage, budget and cache belong to the project
//! (project kv `ai.usage`, `ai.cache`).

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter};

pub const JOBS: [&str; 3] = ["chat", "passive", "agent"];
const CACHE_MAX: usize = 4000;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Job {
    Chat,
    Passive,
    Agent,
}

impl Job {
    pub fn key(self) -> &'static str {
        match self {
            Job::Chat => "chat",
            Job::Passive => "passive",
            Job::Agent => "agent",
        }
    }
}

/// Where a job's calls go: a provider (empty = the Assistant's provider) and a model (empty = that
/// provider's model).
#[derive(Clone, Serialize, Deserialize, Default, Debug, PartialEq)]
#[serde(default)]
pub struct Route {
    pub provider: String,
    pub model: String,
}

/// USD per million tokens.
#[derive(Clone, Copy, Serialize, Deserialize, Default, Debug, PartialEq)]
#[serde(default)]
pub struct Price {
    pub input: f64,
    pub output: f64,
}

impl Price {
    pub fn cost(self, input: u64, output: u64) -> f64 {
        (input as f64 * self.input + output as f64 * self.output) / 1_000_000.0
    }
}

/// Tokens of one call. `estimated` when the provider didn't report usage (≈ 4 characters a token).
#[derive(Clone, Copy, Default, Debug)]
pub struct Tokens {
    pub input: u64,
    pub output: u64,
    pub estimated: bool,
}

#[derive(Clone, Serialize, Deserialize, Default, Debug)]
#[serde(default)]
pub struct Totals {
    pub calls: u64,
    pub input: u64,
    pub output: u64,
    pub cost: f64,
    /// answers reused from the cache (no call made)
    pub cache_hits: u64,
    /// calls whose token counts were estimated
    pub estimated: u64,
    /// calls to a model with no price set (cost unknown)
    pub unpriced: u64,
}

impl Totals {
    fn add(&mut self, t: Tokens, cost: Option<f64>) {
        self.calls += 1;
        self.input += t.input;
        self.output += t.output;
        if t.estimated {
            self.estimated += 1;
        }
        match cost {
            Some(c) => self.cost += c,
            None => self.unpriced += 1,
        }
    }
}

#[derive(Clone, Serialize, Deserialize, Default, Debug)]
#[serde(default)]
pub struct UsageState {
    pub by_job: BTreeMap<String, Totals>,
    pub by_model: BTreeMap<String, Totals>,
    /// "job|model": lets a price that is set later count for the calls already made
    pub cells: BTreeMap<String, Totals>,
    /// 0 = no limit
    pub budget_usd: f64,
    /// 0 = no limit
    pub budget_tokens: u64,
    /// calls refused because the budget was reached
    pub refused: u64,
    pub since: u64,
}

impl UsageState {
    pub fn total(&self) -> Totals {
        let mut t = Totals::default();
        for x in self.by_job.values() {
            t.calls += x.calls;
            t.input += x.input;
            t.output += x.output;
            t.cost += x.cost;
            t.cache_hits += x.cache_hits;
            t.estimated += x.estimated;
            t.unpriced += x.unpriced;
        }
        t
    }

    /// Usage saved before `cells` existed: rebuilt when it is clear which job used which model.
    fn adopt_old(&mut self) {
        if !self.cells.is_empty() {
            return;
        }
        let jobs: Vec<(String, Totals)> = self.by_job.iter().filter(|(_, t)| t.calls > 0).map(|(k, t)| (k.clone(), t.clone())).collect();
        let models: Vec<(String, Totals)> = self.by_model.iter().map(|(k, t)| (k.clone(), t.clone())).collect();
        let pairs: Vec<(String, Totals)> = match (jobs.as_slice(), models.as_slice()) {
            (all, [(model, _)]) => all.iter().map(|(job, t)| (format!("{job}|{model}"), t.clone())).collect(),
            ([(job, _)], all) => all.iter().map(|(model, t)| (format!("{job}|{model}"), t.clone())).collect(),
            _ => return,
        };
        self.cells = pairs.into_iter().map(|(k, t)| (k, Totals { cache_hits: 0, ..t })).collect();
    }

    /// Counts the calls of `model` again with `price` (None = unknown).
    fn reprice(&mut self, model: &str, price: Option<Price>) {
        for (key, cell) in self.cells.iter_mut() {
            let Some((job, _)) = key.split_once('|').filter(|(_, m)| *m == model) else { continue };
            let (cost, unpriced) = match price {
                Some(p) => (p.cost(cell.input, cell.output), 0),
                None => (0.0, cell.calls),
            };
            for t in [self.by_job.get_mut(job), self.by_model.get_mut(model)].into_iter().flatten() {
                t.cost = (t.cost - cell.cost + cost).max(0.0);
                t.unpriced = (t.unpriced + unpriced).saturating_sub(cell.unpriced);
            }
            cell.cost = cost;
            cell.unpriced = unpriced;
        }
    }

    /// Why the budget refuses a new call, if it does.
    fn over(&self) -> Option<String> {
        let t = self.total();
        if self.budget_usd > 0.0 && t.cost >= self.budget_usd {
            return Some(format!("The AI budget for this project is used up (${:.2} of ${:.2}). Raise it on the Assistant page › Usage.", t.cost, self.budget_usd));
        }
        if self.budget_tokens > 0 && t.input + t.output >= self.budget_tokens {
            return Some(format!("The AI token budget for this project is used up ({} of {} tokens). Raise it on the Assistant page › Usage.", t.input + t.output, self.budget_tokens));
        }
        None
    }

    fn fraction(&self) -> f64 {
        let t = self.total();
        let mut f: f64 = 0.0;
        if self.budget_usd > 0.0 {
            f = f.max(t.cost / self.budget_usd);
        }
        if self.budget_tokens > 0 {
            f = f.max((t.input + t.output) as f64 / self.budget_tokens as f64);
        }
        f
    }
}

#[derive(Serialize, Clone)]
pub struct UsageView {
    pub state: UsageState,
    pub total: Totals,
    /// 0..1 of the budget used (0 when there is no budget)
    pub used: f64,
    pub over: Option<String>,
    pub cache_entries: usize,
}

#[derive(Default)]
pub struct AiUsage {
    state: Mutex<UsageState>,
    cache: Mutex<HashMap<String, (String, u64)>>,
    warned: AtomicBool,
    cache_dirty: AtomicBool,
}

impl AiUsage {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn load(&self, usage: Option<&String>, cache: Option<&String>) {
        let mut st: UsageState = usage.and_then(|s| serde_json::from_str(s).ok()).unwrap_or_default();
        if st.since == 0 {
            st.since = crate::engine::now_ms();
        }
        st.adopt_old();
        *self.state.lock() = st;
        *self.cache.lock() = cache.and_then(|s| serde_json::from_str::<HashMap<String, (String, u64)>>(s).ok()).unwrap_or_default();
        self.warned.store(false, Ordering::SeqCst);
    }

    pub fn usage_json(&self) -> String {
        serde_json::to_string(&*self.state.lock()).unwrap_or_default()
    }

    pub fn cache_json(&self) -> String {
        serde_json::to_string(&*self.cache.lock()).unwrap_or_default()
    }

    pub fn view(&self) -> UsageView {
        let st = self.state.lock().clone();
        UsageView { total: st.total(), used: st.fraction(), over: st.over(), state: st, cache_entries: self.cache.lock().len() }
    }

    /// Refuses a call when the project's budget is used up.
    pub fn admit(&self) -> Result<(), String> {
        let mut st = self.state.lock();
        match st.over() {
            Some(why) => {
                st.refused += 1;
                Err(why)
            }
            None => Ok(()),
        }
    }

    /// Books one call. `price` None = unknown (cost not counted, flagged as unpriced).
    pub fn record(&self, app: &AppHandle, job: Job, model: &str, t: Tokens, price: Option<Price>) {
        let cost = price.map(|p| p.cost(t.input, t.output));
        let model = if model.is_empty() { "(unknown)" } else { model };
        let (warn, fraction) = {
            let mut st = self.state.lock();
            if st.since == 0 {
                st.since = crate::engine::now_ms();
            }
            st.by_job.entry(job.key().into()).or_default().add(t, cost);
            st.by_model.entry(model.into()).or_default().add(t, cost);
            st.cells.entry(format!("{}|{model}", job.key())).or_default().add(t, cost);
            let f = st.fraction();
            (f >= 0.8 && !self.warned.swap(true, Ordering::SeqCst), f)
        };
        let _ = app.emit("ai:usage", self.view());
        if warn {
            let _ = app.emit("ai:budget", serde_json::json!({ "used": fraction }));
        }
    }

    /// A price was set, changed or removed: the calls already made with that model are counted
    /// with it too. Returns true when something changed.
    pub fn reprice(&self, model: &str, price: Option<Price>) -> bool {
        let mut st = self.state.lock();
        let before = (st.total().cost, st.total().unpriced);
        st.reprice(model, price);
        if st.fraction() < 0.8 {
            self.warned.store(false, Ordering::SeqCst);
        }
        before != (st.total().cost, st.total().unpriced)
    }

    /// Calls made before their model had a price (the price may have been set in another project).
    pub fn price_missing(&self, prices: &BTreeMap<String, Price>) {
        let mut st = self.state.lock();
        let models: std::collections::BTreeSet<String> = st.cells.iter().filter(|(_, t)| t.unpriced > 0).filter_map(|(k, _)| k.split_once('|').map(|(_, m)| m.to_string())).collect();
        for m in models {
            if let Some(p) = prices.get(&m) {
                st.reprice(&m, Some(*p));
            }
        }
    }

    pub fn set_budget(&self, usd: f64, tokens: u64) {
        let mut st = self.state.lock();
        st.budget_usd = if usd.is_finite() { usd.max(0.0) } else { 0.0 };
        st.budget_tokens = tokens;
        if st.fraction() < 0.8 {
            self.warned.store(false, Ordering::SeqCst);
        }
    }

    /// Zeroes the counters (the budget stays).
    pub fn reset(&self) {
        let mut st = self.state.lock();
        st.by_job.clear();
        st.by_model.clear();
        st.cells.clear();
        st.refused = 0;
        st.since = crate::engine::now_ms();
        self.warned.store(false, Ordering::SeqCst);
    }

    pub fn clear_cache(&self) {
        self.cache.lock().clear();
        self.cache_dirty.store(true, Ordering::SeqCst);
    }

    /// A cached answer for `key` of `job` (counted as a cache hit).
    pub fn cache_get(&self, job: Job, key: &str) -> Option<String> {
        let v = self.cache.lock().get(&format!("{}|{key}", job.key())).map(|(v, _)| v.clone())?;
        self.state.lock().by_job.entry(job.key().into()).or_default().cache_hits += 1;
        Some(v)
    }

    pub fn cache_put(&self, job: Job, key: &str, value: String) {
        let mut c = self.cache.lock();
        if c.len() >= CACHE_MAX {
            // drop the oldest quarter
            let mut by_age: Vec<(String, u64)> = c.iter().map(|(k, v)| (k.clone(), v.1)).collect();
            by_age.sort_by_key(|x| x.1);
            for (k, _) in by_age.into_iter().take(CACHE_MAX / 4) {
                c.remove(&k);
            }
        }
        c.insert(format!("{}|{key}", job.key()), (value, crate::engine::now_ms()));
        self.cache_dirty.store(true, Ordering::SeqCst);
    }

    /// True once after the cache changed (the caller persists it).
    pub fn take_cache_dirty(&self) -> bool {
        self.cache_dirty.swap(false, Ordering::SeqCst)
    }
}

/// Providers that run on this machine: their calls cost nothing.
pub fn is_local(provider: &str, base_url: &str) -> bool {
    matches!(provider, "ollama" | "lmstudio") || {
        let b = base_url.to_ascii_lowercase();
        b.contains("://127.0.0.1") || b.contains("://localhost") || b.contains("://[::1]")
    }
}

/// The price of `model`: a set price, free for local providers, else unknown.
pub fn price_of(prices: &BTreeMap<String, Price>, provider: &str, base_url: &str, model: &str) -> Option<Price> {
    if let Some(p) = prices.get(model) {
        return Some(*p);
    }
    if is_local(provider, base_url) {
        return Some(Price::default());
    }
    None
}

/// ≈ tokens of a text (4 characters a token).
pub fn estimate(chars: usize) -> u64 {
    (chars as u64).div_ceil(4)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn budget_and_totals() {
        let u = AiUsage::new();
        let mut st = UsageState::default();
        st.budget_usd = 0.01;
        *u.state.lock() = st;
        assert!(u.admit().is_ok());
        // 10k input + 2k output at $0.5 / $1.5 per M = 0.005 + 0.003
        let price = Price { input: 0.5, output: 1.5 };
        let cost = (10_000.0 * price.input + 2_000.0 * price.output) / 1_000_000.0;
        {
            let mut st = u.state.lock();
            st.by_job.entry("passive".into()).or_default().add(Tokens { input: 10_000, output: 2_000, estimated: false }, Some(cost));
        }
        assert!(u.admit().is_ok());
        {
            let mut st = u.state.lock();
            st.by_job.entry("agent".into()).or_default().add(Tokens { input: 10_000, output: 2_000, estimated: true }, Some(cost));
        }
        let v = u.view();
        assert!((v.total.cost - 0.016).abs() < 1e-9, "{}", v.total.cost);
        assert_eq!(v.total.estimated, 1);
        assert!(u.admit().unwrap_err().contains("budget"));
        assert_eq!(u.view().state.refused, 1);
        u.set_budget(0.0, 30_000);
        assert!(u.admit().is_ok(), "24k tokens < 30k");
        u.set_budget(0.0, 20_000);
        assert!(u.admit().is_err());
        u.reset();
        assert!(u.admit().is_ok());
        // unknown price → unpriced, cost not counted
        u.state.lock().by_job.entry("chat".into()).or_default().add(Tokens { input: 5, output: 5, estimated: false }, None);
        assert_eq!(u.view().total.unpriced, 1);
    }

    #[test]
    fn a_price_set_later_counts_for_earlier_calls() {
        let near = |a: f64, b: f64| assert!((a - b).abs() < 1e-9, "{a} != {b}");
        // saved by an older version: no cells, one model
        let old = r#"{"by_job":{"chat":{"calls":24,"input":500000,"output":56300,"unpriced":24}},"by_model":{"deepseek-chat":{"calls":24,"input":500000,"output":56300,"unpriced":24}}}"#.to_string();
        let u = AiUsage::new();
        u.load(Some(&old), None);
        assert_eq!(u.view().total.unpriced, 24);
        assert!(u.reprice("deepseek-chat", Some(Price { input: 1.0, output: 0.0 })));
        near(u.view().total.cost, 0.5);
        assert_eq!(u.view().total.unpriced, 0);
        // the second field of the form: counted again, not on top
        u.reprice("deepseek-chat", Some(Price { input: 1.0, output: 10.0 }));
        near(u.view().total.cost, 1.063);
        near(u.view().state.by_model["deepseek-chat"].cost, 1.063);
        assert!(!u.reprice("another-model", Some(Price { input: 9.0, output: 9.0 })));
        // removed again
        u.reprice("deepseek-chat", None);
        near(u.view().total.cost, 0.0);
        assert_eq!(u.view().total.unpriced, 24);
        // two jobs and two models: only the right cells move
        let two = r#"{"by_job":{"chat":{"calls":1,"input":100,"unpriced":1},"agent":{"calls":1,"input":200,"unpriced":1}},"by_model":{"a":{"calls":1,"input":100,"unpriced":1},"b":{"calls":1,"input":200,"unpriced":1}},"cells":{"chat|a":{"calls":1,"input":100,"unpriced":1},"agent|b":{"calls":1,"input":200,"unpriced":1}}}"#.to_string();
        u.load(Some(&two), None);
        u.price_missing(&BTreeMap::from([("b".to_string(), Price { input: 1000.0, output: 0.0 })]));
        let v = u.view();
        near(v.state.by_job["agent"].cost, 0.2);
        assert_eq!((v.state.by_job["chat"].unpriced, v.state.by_job["agent"].unpriced), (1, 0));
        // unclear which job used which model: left alone
        u.load(Some(&two.replace("cells", "x")), None);
        assert!(!u.reprice("a", Some(Price { input: 1.0, output: 1.0 })));
    }

    #[test]
    fn cache_and_prices() {
        let u = AiUsage::new();
        assert!(u.cache_get(Job::Passive, "GET /a").is_none());
        u.cache_put(Job::Passive, "GET /a", "x".into());
        assert_eq!(u.cache_get(Job::Passive, "GET /a").as_deref(), Some("x"));
        assert!(u.cache_get(Job::Agent, "GET /a").is_none(), "per job");
        assert_eq!(u.view().state.by_job["passive"].cache_hits, 1);
        let json = u.cache_json();
        let u2 = AiUsage::new();
        u2.load(None, Some(&json));
        assert_eq!(u2.cache_get(Job::Passive, "GET /a").as_deref(), Some("x"));

        let mut prices = BTreeMap::new();
        prices.insert("gpt-x".to_string(), Price { input: 1.0, output: 2.0 });
        assert_eq!(price_of(&prices, "openai", "https://api.openai.com/v1", "gpt-x"), Some(Price { input: 1.0, output: 2.0 }));
        assert_eq!(price_of(&prices, "openai", "https://api.openai.com/v1", "other"), None);
        assert_eq!(price_of(&prices, "ollama", "http://127.0.0.1:11434/v1", "llama3.1"), Some(Price::default()));
        assert_eq!(price_of(&prices, "custom", "http://localhost:8000/v1", "m"), Some(Price::default()));
        assert_eq!(estimate(9), 3);
    }
}
