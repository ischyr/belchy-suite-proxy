//! Cancellation for one-shot background runs (cache poisoning/deception, request smuggling, …).
//!
//! Those runs are spawned with a numeric run id (`now_ms()`), which the UI already holds. A Stop
//! button calls `run_cancel(id)`; the run checks `cancelled(id)` between probes and finishes early
//! with what it has, then calls `finish(id)` so the set never grows.

use std::collections::HashSet;
use std::sync::{Mutex, OnceLock};

fn set() -> &'static Mutex<HashSet<u64>> {
    static S: OnceLock<Mutex<HashSet<u64>>> = OnceLock::new();
    S.get_or_init(|| Mutex::new(HashSet::new()))
}

/// Asks run `id` to stop at its next checkpoint.
pub fn cancel(id: u64) {
    if let Ok(mut s) = set().lock() {
        s.insert(id);
    }
}

/// Has run `id` been asked to stop?
pub fn cancelled(id: u64) -> bool {
    set().lock().map(|s| s.contains(&id)).unwrap_or(false)
}

/// The run is over — forget its id.
pub fn finish(id: u64) {
    if let Ok(mut s) = set().lock() {
        s.remove(&id);
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn cancel_and_finish() {
        let id = 987_654_321_000;
        assert!(!super::cancelled(id));
        super::cancel(id);
        assert!(super::cancelled(id));
        assert!(!super::cancelled(id + 1));
        super::finish(id);
        assert!(!super::cancelled(id));
    }
}
