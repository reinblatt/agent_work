use crate::util;
use serde_json::{json, Value};
use std::fs;
use std::process::Command;
use std::time::Duration;
use tokio::time::sleep;

const SERVICE_ALLOWLIST: &str = "nginx";
const FILE_ALLOWLIST: [&str; 4] = [
    "/etc/hostname",
    "/etc/os-release",
    "/etc/nginx/nginx.conf",
    "/var/log/nginx/error.log",
];

pub async fn restart_service(service_name: &str) -> Value {
    if service_name != SERVICE_ALLOWLIST {
        return json!({
            "status": "refused",
            "reason": "service_not_allowlisted",
            "service_name": service_name
        });
    }

    let test = Command::new("nginx").arg("-t").output();
    let test_code = test.as_ref().map(util::exit_code).unwrap_or(-1);
    if test_code != 0 {
        return json!({
            "status": "failed",
            "service_name": service_name,
            "returncode": test_code
        });
    }

    let _ = Command::new("nginx").args(["-s", "quit"]).output();
    sleep(Duration::from_secs(1)).await;
    let start = Command::new("nginx").output();
    let code = start.as_ref().map(util::exit_code).unwrap_or(-1);
    json!({
        "status": if code == 0 { "ok" } else { "failed" },
        "service_name": service_name,
        "returncode": code
    })
}

pub fn fetch_file(path: &str) -> Value {
    if !FILE_ALLOWLIST.contains(&path) {
        return json!({
            "status": "refused",
            "reason": "path_not_allowlisted",
            "path": path
        });
    }
    match fs::read(path) {
        Ok(bytes) => {
            let text = String::from_utf8_lossy(&bytes);
            let content: String = text.chars().take(8192).collect();
            json!({"status": "ok", "path": path, "content": content})
        }
        Err(error) => json!({
            "status": "failed",
            "reason": error.to_string(),
            "path": path
        }),
    }
}
