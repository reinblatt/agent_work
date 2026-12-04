use axum::{
    extract::{ConnectInfo, Request},
    http::header::{
        self, HeaderValue, RETRY_AFTER,
    },
    middleware::Next,
    response::{IntoResponse, Response},
};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

const GENERAL_LIMIT: u32 = 1200;
const ENROLL_LIMIT: u32 = 120;
const WINDOW: Duration = Duration::from_secs(60);

struct Window {
    started: Instant,
    count: u32,
}

static LIMITER: LazyLock<Mutex<HashMap<String, Window>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// Persist rate limit state to disk so it survives restarts.
fn persist_rate_limit_state() {
    let state_map: HashMap<String, u32> = LIMITER
        .lock()
        .unwrap()
        .iter()
        .map(|(k, v)| (k.clone(), v.count))
        .collect();
    drop(LIMITER.lock().unwrap()); // release lock before writing
    if state_map.is_empty() {
        return;
    }
    if let Some(parent) = std::path::Path::new("/app/control-plane/data").parent() {
        if !parent.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(parent);
        }
    }
    if let Ok(data) = serde_json::to_string(&state_map) {
        let _ = std::fs::write("/app/control-plane/data/rate_limit_state.json", data);
    }
}

/// Security headers middleware.
pub async fn security_headers(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    headers.insert("x-frame-options", HeaderValue::from_static("DENY"));
    headers.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    headers.insert(
        "content-security-policy",
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; \
             style-src 'self' 'unsafe-inline'; img-src 'self' data:; \
             connect-src 'self'; object-src 'none'; base-uri 'none'; \
             frame-ancestors 'none'; form-action 'self';",
        ),
    );
    headers.insert(
        "strict-transport-security",
        HeaderValue::from_static("max-age=63072000; includeSubDomains"),
    );
    headers.insert(
        "permissions-policy",
        HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
    );
    headers.insert("cache-control", HeaderValue::from_static("no-store"));

    // Persist rate limit state every request
    persist_rate_limit_state();

    response
}

/// Check if a rate limit key is within its window.
fn within_limit(key: String, limit: u32) -> bool {
    let mut windows = LIMITER.lock().unwrap();
    let now = Instant::now();
    if windows.len() > 10_000 {
        windows.retain(|_, window| now.duration_since(window.started) < WINDOW);
    }
    let window = windows.entry(key).or_insert(Window {
        started: now,
        count: 0,
    });
    if now.duration_since(window.started) >= WINDOW {
        window.started = now;
        window.count = 0;
    }
    window.count += 1;
    window.count <= limit
}

/// Rate limit middleware.
pub async fn rate_limit(request: Request, next: Next) -> Response {
    let path = request.uri().path().to_string();
    if path == "/health" || path.starts_with("/health/") || path == "/metrics" {
        return next.run(request).await;
    }
    let client = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0.ip().to_string())
        .unwrap_or_else(|| "unknown".to_string());
    let (bucket, limit) = if path == "/agent/enroll" {
        ("enroll", ENROLL_LIMIT)
    } else {
        ("general", GENERAL_LIMIT)
    };
    if within_limit(format!("{}:{}", bucket, client), limit) {
        // Persist state after allowing the request
        persist_rate_limit_state();
        next.run(request).await
    } else {
        persist_rate_limit_state();
        (
            axum::http::StatusCode::TOO_MANY_REQUESTS,
            [(header::RETRY_AFTER, HeaderValue::from_static("60"))],
            "rate limit exceeded",
        )
            .into_response()
    }
}