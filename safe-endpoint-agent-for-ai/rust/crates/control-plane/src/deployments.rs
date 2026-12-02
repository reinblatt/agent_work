use crate::app::{db_lock, get_truthy_string, parse_body, require_api_key, ApiError, ApiResult, AppState};
use crate::db::audit;
use axum::{body::Bytes, extract::{Path, State}, http::HeaderMap, Json};
use rusqlite::{params, OptionalExtension};
use safe_endpoint_shared::{
    base64_encode_wrapped, env_or, now, random_hex, shell_quote,
};
use serde_json::{json, Map, Value};
use std::path::Path as FsPath;
use std::process::Command;
use std::sync::Arc;

fn agent_binary_path() -> String {
    env_or("AGENT_BINARY_PATH", "/app/agent")
}

fn agent_artifact_url() -> String {
    env_or("AGENT_ARTIFACT_URL", "")
}

pub fn agent_binary_available() -> bool {
    FsPath::new(&agent_binary_path()).is_file() || !agent_artifact_url().is_empty()
}

fn agent_binary_section() -> String {
    let path = agent_binary_path();
    if let Ok(bytes) = std::fs::read(&path) {
        return format!(
            "base64 -d > /opt/safe-endpoint/agent <<'AGENT_BINARY'\n{}AGENT_BINARY\n",
            base64_encode_wrapped(&bytes, 76)
        );
    }
    let artifact_url = agent_artifact_url();
    if !artifact_url.is_empty() {
        return format!(
            "curl --proto '=https' --tlsv1.2 -fsSL {} -o /opt/safe-endpoint/agent\n",
            shell_quote(&artifact_url)
        );
    }
    "if [ -f ./agent ]; then cp ./agent /opt/safe-endpoint/agent; \
     elif [ -f ./safe-endpoint-agent ]; then cp ./safe-endpoint-agent /opt/safe-endpoint/agent; \
     else echo 'agent binary not available for deployment' >&2; exit 1; fi\n"
        .to_string()
}

fn ca_bundle_section() -> String {
    let path = env_or("AGENT_CA_BUNDLE", "/app/certs/ca.crt");
    match std::fs::read(&path) {
        Ok(bytes) => format!(
            "base64 -d > /etc/safe-endpoint/ca.crt <<'AGENT_CA'\n{}AGENT_CA\nchmod 0644 /etc/safe-endpoint/ca.crt\n",
            base64_encode_wrapped(&bytes, 76)
        ),
        Err(_) => String::new(),
    }
}

pub fn install_script(control_plane_url: &str, enrollment_token: &str, agent_id: &str) -> String {
    let environment = format!(
        "printf 'CONTROL_PLANE_URL=%s\\nENROLLMENT_TOKEN=%s\\nAGENT_ID=%s\\nAGENT_ROLE=%s\\nREQUESTS_CA_BUNDLE=%s\\n' \
         {url} {token} {agent_id} 'endpoint' '/etc/safe-endpoint/ca.crt' > /etc/safe-endpoint/agent.env\n",
        url = shell_quote(control_plane_url),
        token = shell_quote(enrollment_token),
        agent_id = shell_quote(agent_id),
    );
    format!(
        "#!/bin/sh\nset -eu\numask 077\n\
mkdir -p /etc/safe-endpoint /opt/safe-endpoint /var/log\n\
{binary}\
chmod 0755 /opt/safe-endpoint/agent\n\
install -m 0755 /opt/safe-endpoint/agent /usr/local/bin/safe-endpoint-agent\n\
{ca}\
{environment}\
chmod 0600 /etc/safe-endpoint/agent.env\n\
if command -v systemctl >/dev/null 2>&1; then\n\
  cat > /etc/systemd/system/safe-endpoint-agent.service <<'UNIT'\n\
[Unit]\nDescription=Safe Endpoint Agent\nAfter=network-online.target\nWants=network-online.target\n\
[Service]\nType=simple\nEnvironmentFile=/etc/safe-endpoint/agent.env\nExecStart=/usr/local/bin/safe-endpoint-agent\nRestart=always\nRestartSec=5\n\
NoNewPrivileges=no\n\
[Install]\nWantedBy=multi-user.target\n\
UNIT\n\
  systemctl daemon-reload\n\
  systemctl enable --now safe-endpoint-agent\n\
else\n\
  nohup /usr/local/bin/safe-endpoint-agent >/var/log/safe-endpoint-agent.log 2>&1 &\n\
fi\n",
        binary = agent_binary_section(),
        ca = ca_bundle_section(),
        environment = environment,
    )
}

fn valid_ssh_address(address: &str) -> bool {
    !address.is_empty()
        && address.len() <= 255
        && !address.starts_with('-')
        && address.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | '_' | ':' | '[' | ']')
        })
}

/// Validates that an address is a legitimate hostname or IP suitable for
/// egress connections. Rejects URLs with schemes, shell metacharacters,
/// path traversal patterns, and non-hostname/IP structures.
fn valid_hostname_or_ip(address: &str) -> bool {
    if address.is_empty() || address.len() > 255 {
        return false;
    }
    // Reject bare URLs with schemes
    if address.starts_with("http://") || address.starts_with("https://")
        || address.starts_with("file://") || address.starts_with("ftp://")
    {
        return false;
    }
    // Reject shell metacharacters and path traversal
    if address.contains("..") || address.contains('`') || address.contains(';')
        || address.contains('|') || address.contains('&') || address.contains('$')
        || address.contains('>') || address.contains('<')
        || address.contains('(') || address.contains(')')
    {
        return false;
    }
    // Allow: alphanumeric, dots, hyphens, underscores, colons, brackets (for IPv6)
    // Reject anything else
    address.chars().all(|character| {
        character.is_ascii_alphanumeric()
            || matches!(character, '.' | '-' | '_' | ':' | '[' | ']')
    })
}

fn valid_ssh_user(user: &str) -> bool {
    !user.is_empty()
        && user.len() <= 64
        && !user.starts_with('-')
        && user
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | '_'))
}

pub async fn targets_list(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    require_api_key(&state.config, &headers)?;
    let conn = db_lock(&state)?;
    let mut stmt = conn.prepare(
        "SELECT target_id, hostname, address, os_type, arch, auth_method, status, last_seen, created_at
         FROM deployment_targets ORDER BY created_at DESC",
    )?;
    let rows = stmt.query_map([], |row| {
        Ok(json!({
            "target_id": row.get::<_, String>(0)?,
            "hostname": row.get::<_, String>(1)?,
            "address": row.get::<_, String>(2)?,
            "os_type": row.get::<_, String>(3)?,
            "arch": row.get::<_, String>(4)?,
            "auth_method": row.get::<_, String>(5)?,
            "status": row.get::<_, String>(6)?,
            "last_seen": row.get::<_, f64>(7)?,
            "created_at": row.get::<_, f64>(8)?,
        }))
    })?;
    let mut targets = Vec::new();
    for row in rows {
        targets.push(row?);
    }
    Ok(Json(json!({"targets": targets})))
}

pub async fn targets_register(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    require_api_key(&state.config, &headers)?;
    let data = parse_body(body)?;
    let hostname = get_truthy_string(&data, "hostname")
        .ok_or_else(|| ApiError::bad_request("hostname required"))?;
    let address = get_truthy_string(&data, "address")
        .unwrap_or_else(|| hostname.clone());
    // SSRF/egress allowlist: validate address before storing or using it.
    if !valid_hostname_or_ip(&address) {
        return Err(ApiError::bad_request(
            "invalid target address; scheme or dangerous characters detected",
        ));
    }
    let os_type = get_truthy_string(&data, "os_type").unwrap_or_else(|| "linux".to_string());
    let arch = get_truthy_string(&data, "arch").unwrap_or_else(|| "x86_64".to_string());
    let auth_method = get_truthy_string(&data, "auth_method").unwrap_or_else(|| "ssh".to_string());
    let credentials_ref = get_truthy_string(&data, "credentials_ref").unwrap_or_default();
    let labels = data.get("labels").cloned().unwrap_or(json!({}));
    let target_id = get_truthy_string(&data, "target_id").unwrap_or_else(|| random_hex(8));
    let conn = db_lock(&state)?;
    conn.execute(
        "INSERT INTO deployment_targets
            (target_id, hostname, address, os_type, arch, auth_method, credentials_ref, labels, status, last_seen, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'unknown', 0, ?9)
         ON CONFLICT(target_id) DO UPDATE SET
            hostname = excluded.hostname,
            address = excluded.address,
            os_type = excluded.os_type,
            arch = excluded.arch,
            auth_method = excluded.auth_method,
            credentials_ref = excluded.credentials_ref,
            labels = excluded.labels",
        params![
            target_id,
            hostname,
            address,
            os_type,
            arch,
            auth_method,
            credentials_ref,
            labels.to_string(),
            now()
        ],
    )?;
    let mut details = Map::new();
    details.insert("target_id".to_string(), json!(target_id));
    details.insert("hostname".to_string(), json!(hostname));
    audit(&conn, "deployment_target_registered", &Value::Object(details))?;
    Ok(Json(json!({"target_id": target_id, "status": "registered"})))
}

fn run_ssh(address: &str, key_path: &str, script: &str) -> ApiResult<String> {
    if !valid_hostname_or_ip(address) {
        return Err(ApiError::bad_request("invalid ssh address"));
    }
    if !valid_ssh_address(address) {
        return Err(ApiError::bad_request("invalid ssh address format"));
    }
    let environment = env_or("ENV", "staging").to_ascii_lowercase();
    let strict = if environment == "production" {
        "yes"
    } else {
        "accept-new"
    };
    let known_hosts = env_or("SSH_KNOWN_HOSTS", "logs/ssh_known_hosts");
    if let Some(parent) = FsPath::new(&known_hosts).parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|error| ApiError::internal(format!("ssh known_hosts: {error}")))?;
        }
    }
    let user = env_or("SSH_USER", "root");
    if !valid_ssh_user(&user) {
        return Err(ApiError::internal("invalid SSH_USER configured"));
    }
    if !key_path.is_empty() && (!FsPath::new(key_path).is_absolute() || !FsPath::new(key_path).is_file()) {
        return Err(ApiError::bad_request(
            "ssh key path must be an existing absolute file",
        ));
    }
    let mut command = Command::new("ssh");
    command
        .arg("-o")
        .arg("BatchMode=yes")
        .arg("-o")
        .arg(format!("StrictHostKeyChecking={strict}"))
        .arg("-o")
        .arg(format!("UserKnownHostsFile={known_hosts}"))
        .arg("-o")
        .arg("ConnectTimeout=15")
        .arg("-o")
        .arg("PreferredAuthentications=publickey")
        .arg("-o")
        .arg("PasswordAuthentication=no")
        .arg("-o")
        .arg("ForwardAgent=no")
        .arg("-o")
        .arg("LogLevel=ERROR");
    if !key_path.is_empty() {
        command.arg("-i").arg(key_path);
    }
    command
        .arg("--")
        .arg(format!("{}@{}", user, address))
        .arg("sh -s");
    let mut child = command
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|error| ApiError::internal(format!("ssh failed to start: {}", error)))?;
    if let Some(mut stdin) = child.stdin.take() {
        use std::io::Write;
        let _ = stdin.write_all(script.as_bytes());
    }
    let output = child
        .wait_with_output()
        .map_err(|error| ApiError::internal(format!("ssh wait failed: {}", error)))?;
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    if !output.status.success() {
        return Err(ApiError::internal(format!(
            "ssh exited {}: {}",
            output.status, stderr
        )));
    }
    Ok(format!("{}\n{}", stdout, stderr).trim().to_string())
}

pub async fn deploy_agent(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(target_id): Path<String>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    require_api_key(&state.config, &headers)?;
    let data = parse_body(body)?;
    let conn = db_lock(&state)?;
    let target: Option<(String, String, String, String)> = conn
        .query_row(
            "SELECT hostname, address, credentials_ref, auth_method FROM deployment_targets WHERE target_id = ?1",
            params![target_id],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                ))
            },
        )
        .optional()?;
    let (hostname, address, credentials_ref, auth_method) = target
        .ok_or_else(|| ApiError::not_found("deployment target not found"))?;

    let enrollment_token = get_truthy_string(&data, "enrollment_token")
        .or_else(|| state.config.token_env.keys().next().cloned())
        .ok_or_else(|| ApiError::bad_request("enrollment_token required"))?;
    let agent_id = get_truthy_string(&data, "agent_id").unwrap_or_else(|| hostname.clone());
    let control_plane_url = get_truthy_string(&data, "control_plane_url")
        .unwrap_or_else(|| format!("https://{}:{}", hostname, state.config.port));
    let dry_run = get_truthy_string(&data, "mode").as_deref() == Some("dry-run")
        || data.get("dry_run").and_then(Value::as_bool).unwrap_or(false);
    if !dry_run && auth_method != "manual" {
        if !state.config.allow_remote_deploy {
            return Err(ApiError::forbidden(
                "remote deployment is disabled; set ALLOW_REMOTE_DEPLOY=1 to enable it",
            ));
        }
        if !agent_binary_available() {
            return Err(ApiError::bad_request(
                "AGENT_BINARY_PATH or AGENT_ARTIFACT_URL must be configured before remote deployment",
            ));
        }
        if !valid_ssh_address(&address) {
            return Err(ApiError::bad_request("invalid ssh address"));
        }
        if !credentials_ref.is_empty() && !FsPath::new(&credentials_ref).is_file() {
            return Err(ApiError::bad_request(
                "credentials_ref must point to an existing ssh key file",
            ));
        }
    }
    let script = install_script(&control_plane_url, &enrollment_token, &agent_id);

    let (status, log) = if dry_run || auth_method == "manual" {
        ("dry-run".to_string(), script.clone())
    } else {
        let key_path = FsPath::new(&credentials_ref);
        let key = if key_path.is_file() {
            credentials_ref.clone()
        } else {
            String::new()
        };
        match run_ssh(&address, &key, &script) {
            Ok(output) => ("completed".to_string(), output),
            Err(error) => ("failed".to_string(), error.message),
        }
    };

    let deployment_id = random_hex(8);
    let timestamp = now();
    conn.execute(
        "INSERT INTO deployments
            (deployment_id, target_id, agent_version, method, status, log, requested_by, created_at, completed_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            deployment_id,
            target_id,
            get_truthy_string(&data, "agent_version").unwrap_or_else(|| "latest".to_string()),
            dry_run.then(|| "dry-run".to_string()).unwrap_or(auth_method),
            status,
            log,
            "operator",
            timestamp,
            timestamp
        ],
    )?;
    if status == "completed" {
        conn.execute(
            "UPDATE deployment_targets SET status = 'online', last_seen = ?1 WHERE target_id = ?2",
            params![timestamp, target_id],
        )?;
    }
    let mut details = Map::new();
    details.insert("deployment_id".to_string(), json!(deployment_id));
    details.insert("target_id".to_string(), json!(target_id));
    details.insert("status".to_string(), json!(status));
    audit(&conn, "agent_deployed", &Value::Object(details))?;
    Ok(Json(json!({
        "deployment_id": deployment_id,
        "target_id": target_id,
        "agent_id": agent_id,
        "status": status,
        "script": if dry_run { script } else { String::new() }
    })))
}

pub fn deploy_by_address(
    conn: &rusqlite::Connection,
    config: &crate::app::Config,
    arguments: &Map<String, Value>,
) -> ApiResult<Value> {
    let address = arguments
        .get("address")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| ApiError::bad_request("address required"))?
        .to_string();
    let target_id = format!("addr-{}", address.replace([':', '.', '/'], "-"));
    let timestamp = now();
    conn.execute(
        "INSERT INTO deployment_targets
            (target_id, hostname, address, os_type, arch, auth_method, credentials_ref, labels, status, last_seen, created_at)
         VALUES (?1, ?2, ?3, 'linux', 'x86_64', 'ssh', ?4, '{}', 'unknown', 0, ?5)
         ON CONFLICT(target_id) DO UPDATE SET address = excluded.address",
        params![
            target_id,
            address,
            address,
            arguments
                .get("key_path")
                .and_then(Value::as_str)
                .unwrap_or_default(),
            timestamp
        ],
    )?;
    let enrollment_token = arguments
        .get("enrollment_token")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .or_else(|| config.token_env.keys().next().cloned())
        .ok_or_else(|| ApiError::bad_request("enrollment_token required"))?;
    let agent_id = arguments
        .get("agent_id")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| address.clone());
    let script = install_script(
        &format!("https://{}:{}", address, config.port),
        &enrollment_token,
        &agent_id,
    );
    let dry_run = arguments
        .get("dry_run")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if !dry_run {
        if !config.allow_remote_deploy {
            return Err(ApiError::forbidden(
                "remote deployment is disabled; set ALLOW_REMOTE_DEPLOY=1 to enable it",
            ));
        }
        if !agent_binary_available() {
            return Err(ApiError::bad_request(
                "AGENT_BINARY_PATH or AGENT_ARTIFACT_URL must be configured before remote deployment",
            ));
        }
    }
    let (status, log) = if dry_run {
        ("dry-run".to_string(), script.clone())
    } else {
        let key = arguments
            .get("key_path")
            .and_then(Value::as_str)
            .unwrap_or_default();
        match run_ssh(&address, key, &script) {
            Ok(output) => ("completed".to_string(), output),
            Err(error) => ("failed".to_string(), error.message),
        }
    };
    let deployment_id = random_hex(8);
    conn.execute(
        "INSERT INTO deployments
            (deployment_id, target_id, agent_version, method, status, log, requested_by, created_at, completed_at)
         VALUES (?1, ?2, 'latest', 'ssh', ?3, ?4, 'mcp', ?5, ?5)",
        params![deployment_id, target_id, status, log, timestamp],
    )?;
    Ok(json!({
        "deployment_id": deployment_id,
        "target_id": target_id,
        "status": status,
        "script": if dry_run { script } else { String::new() }
    }))
}

pub async fn deployments_list(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    require_api_key(&state.config, &headers)?;
    let conn = db_lock(&state)?;
    let mut stmt = conn.prepare(
        "SELECT deployment_id, target_id, agent_version, method, status, requested_by, created_at, completed_at
         FROM deployments ORDER BY created_at DESC LIMIT 100",
    )?;
    let rows = stmt.query_map([], |row| {
        Ok(json!({
            "deployment_id": row.get::<_, String>(0)?,
            "target_id": row.get::<_, String>(1)?,
            "agent_version": row.get::<_, String>(2)?,
            "method": row.get::<_, String>(3)?,
            "status": row.get::<_, String>(4)?,
            "requested_by": row.get::<_, String>(5)?,
            "created_at": row.get::<_, f64>(6)?,
            "completed_at": row.get::<_, Option<f64>>(7)?,
        }))
    })?;
    let mut deployments = Vec::new();
    for row in rows {
        deployments.push(row?);
    }
    Ok(Json(json!({"deployments": deployments})))
}

pub async fn deployment_status(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(deployment_id): Path<String>,
) -> ApiResult<Json<Value>> {
    require_api_key(&state.config, &headers)?;
    let conn = db_lock(&state)?;
    let result: Option<(String, String, String)> = conn
        .query_row(
            "SELECT status, log, target_id FROM deployments WHERE deployment_id = ?1",
            params![deployment_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    let (status, log, target_id) =
        result.ok_or_else(|| ApiError::not_found("deployment not found"))?;
    Ok(Json(json!({
        "deployment_id": deployment_id,
        "target_id": target_id,
        "status": status,
        "log": log
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn install_script_contains_service_and_enrollment() {
        let script = install_script("https://cp.example:8443", "token-123", "agent-1");
        assert!(script.contains("https://cp.example:8443"));
        assert!(script.contains("token-123"));
        assert!(script.contains("agent-1"));
        assert!(script.contains("safe-endpoint-agent.service"));
        assert!(script.contains("Restart=always"));
    }

    #[test]
    fn dry_run_deploy_returns_script() {
        let directory = std::env::temp_dir().join(format!("safe-endpoint-deploy-{}", random_hex(6)));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("controlplane.db");
        let conn = crate::db::open_and_init(path.to_str().unwrap()).unwrap();
        let config = crate::app::Config::load();
        let mut arguments = Map::new();
        arguments.insert("address".to_string(), json!("vm-1.example"));
        arguments.insert("dry_run".to_string(), json!(true));
        let outcome = deploy_by_address(&conn, &config, &arguments).unwrap();
        assert_eq!(outcome.get("status"), Some(&json!("dry-run")));
        assert!(outcome.get("script").and_then(Value::as_str).unwrap().contains("vm-1.example"));
        std::fs::remove_dir_all(&directory).ok();
    }
}
