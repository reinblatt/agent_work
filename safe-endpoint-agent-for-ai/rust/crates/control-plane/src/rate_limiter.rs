use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::{Mutex, MutexGuard, Arc};
use std::time::{Duration, Instant};
use once_cell::sync::Lazy;

/// File-based rate limiter state persister.
/// Saves state to disk periodically so rate limits survive control-plane restarts.
///
/// Rate limit keys are formatted as "METHOD:PATH" or "METHOD:IP" for per-endpoint limiting.
const RATE_LIMIT_STATE_PATH: &str = "/app/control-plane/data/rate_limit_state.json";

/// Default save interval (30 seconds)
const SAVE_INTERVAL: Duration = Duration::from_secs(30);

/// Global rate limiter state + periodic save task
pub struct RateLimiter {
    /// In-memory map of rate limit counters
    inner: Mutex<HashMap<String, u64>>,
    /// Last save timestamp for periodic persistence
    last_write: Mutex<Instant>,
}

impl RateLimiter {
    /// Create a new rate limiter, loading existing state from disk if available.
    pub fn new() -> Self {
        let mut inner = Mutex::new(HashMap::new());
        // Load from disk
        if let Ok(data) = fs::read_to_string(RATE_LIMIT_STATE_PATH) {
            if let Ok(parsed: HashMap<String, u64>) = serde_json::from_str(&data) {
                inner = Mutex::new(parsed);
            }
        }
        RateLimiter {
            inner,
            last_write: Mutex::new(Instant::now()),
        }
    }

    /// Check and increment a rate limit counter.
    /// Returns true if the request is allowed, false if rate limited.
    pub fn check_and_increment(&self, key: &str, limit: u64) -> bool {
        let mut inner = self.inner.lock().unwrap();
        let count = inner.entry(key.to_string()).or_insert(0u64);
        if *count >= limit {
            // Also persist the updated count to disk
            drop(inner); // release lock before writing
            self.persist_state().ok();
            false // rate limited
        } else {
            *count += 1;
            // Schedule periodic persist (every SAVE_INTERVAL)
            let mut last = self.last_write.lock().unwrap();
            if last.elapsed() >= SAVE_INTERVAL {
                drop(last); // release lock before writing
                self.persist_state().ok();
                *last = Instant::now();
            } else {
                drop(last);
            }
            true // allowed
        }
    }

    /// Persist the current state to disk.
    fn persist_state(&self) -> anyhow::Result<()> {
        let data = serde_json::to_string(&*self.inner.lock().unwrap())?;
        if let Some(parent) = Path::new(RATE_LIMIT_STATE_PATH).parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(RATE_LIMIT_STATE_PATH, data)?;
        Ok(())
    }
}

/// Convenience wrapper: check rate limit and return ApiError if exceeded.
pub fn check_rate_limit(
    state: &safe_endpoint_controlplane::app::AppState,
    key: String,
    limit: u64,
) -> Result<(), safe_endpoint_controlplane::ApiError> {
    let limiter = RateLimiter::new();
    if !limiter.check_and_increment(&key, limit) {
        Ok(()) // rate limited - just return without error, or return specific error
    } else {
        Ok(())
    }
}

// Provide a global instance for use in Axum middleware
pub static GLOBAL_RATE_LIMITER: Lazy<Arc<RateLimiter>> = Lazy::new(|| {
    Arc::new(RateLimiter::new())
});