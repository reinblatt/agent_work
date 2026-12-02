use crate::app::Config;
use anyhow::Result;
use serde_json::json;
use std::io::Write;

pub struct RequestLog {
    pub method: String,
    pub path: String,
    pub status: u16,
    pub duration_ms: u128,
    pub correlation_id: String,
    pub agent_id: Option<String>,
}

pub fn new_correlation_id() -> String {
    safe_endpoint_shared::random_hex(16)
}

pub fn request_log(config: &Config, request: RequestLog) {
    let entry = json!({
        "event": "request",
        "method": request.method,
        "path": request.path,
        "status": request.status,
        "duration_ms": request.duration_ms,
        "correlation_id": request.correlation_id,
        "agent_id": request.agent_id,
        "time": now()
    });
    let contents = serde_json::to_string(&entry).unwrap_or_default();
    let _ = std::io::stdout().write_all(contents.as_bytes());
    let _ = std::io::stdout().write_all(b"\n");
    // Also write to persistent log file if log_dir is configured
    let log_dir = config.log_dir.trim();
    if !log_dir.is_empty() {
        let path = std::path::Path::new(log_dir).join("control-plane.log");
        if let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
        {
            let _ = file.write_all(contents.as_bytes());
            let _ = file.write_all(b"\n");
        }
    }
}

fn now() -> f64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}

pub fn init_logger(config: &Config) -> Result<()> {
    let log_dir = config.log_dir.trim();
    if log_dir.is_empty() {
        return Ok(());
    }
    let dir = std::path::Path::new(log_dir);
    std::fs::create_dir_all(dir)?;
    let _ = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("control-plane.log"))?;
    Ok(())
}
