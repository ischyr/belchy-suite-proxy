//! Per-host request throttle for the automated tools.
//!
//! Scans fire a lot of requests very fast, which trips rate limits and WAFs and
//! poisons the results. This caps the outgoing rate *per host* across every
//! automated tool (Intruder, Fuzzer, Checks active scans, Macros, Access-Control
//! replays). The proxy and the manual Repeater are never throttled — a human
//! clicking Send should always go straight through.
//!
//! It is a process-global singleton so the call sites stay a single
//! `crate::throttle::wait(host).await` with no plumbing through every tool.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct ThrottleConfig {
    /// Rate-limit automated tools per host.
    pub enabled: bool,
    /// Max requests per second, per host (0 = unlimited).
    pub rps: f64,
    /// Random extra delay of 0..=jitter_ms added to each request (helps dodge
    /// naive "exactly N/s" rate-limit heuristics).
    pub jitter_ms: u64,
}

impl Default for ThrottleConfig {
    fn default() -> Self {
        Self { enabled: false, rps: 5.0, jitter_ms: 0 }
    }
}

struct Throttle {
    cfg: RwLock<ThrottleConfig>,
    next_at: Mutex<HashMap<String, Instant>>,
}

static THROTTLE: OnceLock<Throttle> = OnceLock::new();

fn get() -> &'static Throttle {
    THROTTLE.get_or_init(|| Throttle {
        cfg: RwLock::new(ThrottleConfig::default()),
        next_at: Mutex::new(HashMap::new()),
    })
}

/// Update the live throttle configuration (called from `engine.set_settings`).
pub fn configure(c: ThrottleConfig) {
    *get().cfg.write().unwrap() = c;
    if !c.enabled || c.rps <= 0.0 {
        // forget per-host timers so a disabled throttle doesn't hold old slots
        get().next_at.lock().unwrap().clear();
    }
}

/// Block until this `host` is allowed its next request under the configured
/// per-host rate. A no-op unless throttling is enabled with a positive rate.
pub async fn wait(host: &str) {
    let cfg = *get().cfg.read().unwrap();
    if !cfg.enabled || cfg.rps <= 0.0 {
        return;
    }
    let interval = Duration::from_secs_f64(1.0 / cfg.rps);
    let now = Instant::now();
    // Reserve this host's next slot while holding the lock, so concurrent workers
    // hitting the same host queue up instead of all firing at once.
    let slot = {
        let mut map = get().next_at.lock().unwrap();
        let slot = map.get(host).copied().map(|t| t.max(now)).unwrap_or(now);
        map.insert(host.to_string(), slot + interval);
        slot
    };
    let mut delay = slot.saturating_duration_since(now);
    if cfg.jitter_ms > 0 {
        delay += Duration::from_millis(next_rand() % (cfg.jitter_ms + 1));
    }
    if !delay.is_zero() {
        tokio::time::sleep(delay).await;
    }
}

/// Tiny xorshift PRNG for jitter (not security-sensitive; avoids a `rand` dep).
fn next_rand() -> u64 {
    static STATE: AtomicU64 = AtomicU64::new(0);
    let mut x = STATE.load(Ordering::Relaxed);
    if x == 0 {
        x = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x9E3779B97F4A7C15)
            | 1;
    }
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    STATE.store(x, Ordering::Relaxed);
    x
}

#[cfg(test)]
mod tests {
    use super::*;

    // One test only: the throttle is a process-global singleton, so separate
    // #[tokio::test]s would race on its shared state.
    #[tokio::test]
    async fn pacing_and_independence() {
        // disabled → every call is immediate
        configure(ThrottleConfig { enabled: false, rps: 1.0, jitter_ms: 0 });
        let t = Instant::now();
        for _ in 0..10 {
            wait("off").await;
        }
        assert!(t.elapsed() < Duration::from_millis(40), "disabled should not wait: {:?}", t.elapsed());

        // enabled at 20 req/s: 5 requests ≈ first free + 4×50ms = ~200ms
        configure(ThrottleConfig { enabled: true, rps: 20.0, jitter_ms: 0 });
        let t = Instant::now();
        for _ in 0..5 {
            wait("alpha").await;
        }
        let el = t.elapsed();
        assert!(el >= Duration::from_millis(180), "paced too fast: {:?}", el);
        assert!(el < Duration::from_millis(500), "paced too slow: {:?}", el);

        // a different host isn't queued behind the first
        let t = Instant::now();
        wait("beta").await;
        assert!(t.elapsed() < Duration::from_millis(40), "other host should be independent: {:?}", t.elapsed());

        configure(ThrottleConfig::default());
    }
}
