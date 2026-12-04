use axum::{
    body::Bytes,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use rusqlite::Connection;
use safe_endpoint_shared::{
    constant_time_eq, env_or, job_signing_keys_match, job_signing_public_key_hex,
    job_signing_seed_hex, json_object, DEFAULT_SIGNING_PUBLIC_KEY_HEX,
    DEFAULT_SIGNING_SEED_HEX,
};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

pub const DEFAULT_API_KEY: &str = "operator-api-key-12345";

#[derive(Clone)]
pub struct Config {
    pub port: u16,
    pub tls: bool,
    pub cert: String,
    pub key: String,
    pub api_key: String,
    pub require_api_key: bool,
    pub db_path: String,
    pub static_dir: String,
    pub token_env: HashMap<String, String>,
    pub nvd_base_url: String,
    pub nvd_cache_file: String,
    pub nvd_cache_ttl_s: u64,
    pub nvd_disabled: bool,
    pub require_rbac: bool,
    pub bootstrap_api_key: String,
    pub bootstrap_user_id: String,
<<<<<<< HEAD
    pub log_dir: String,
=======
    pub strict: bool,
    pub log_dir: String,
    pub agent_binary_path: String,
    pub allow_remote_deploy: bool,
    pub ssh_timeout_s: u64,
>>>>>>> desktop_branch
}

impl Config {
    pub fn load() -> Self {
        let raw_tokens = env_or(
            "ENROLLMENT_TOKENS",
            &env_or("ENROLLMENT_TOKEN", "test-token-12345"),
        );
        let mut token_env = HashMap::new();
        for entry in raw_tokens.split(',') {
            let entry = entry.trim();
            if entry.is_empty() {
                continue;
            }
            if let Some((env_name, token_value)) = entry.split_once(':') {
                token_env.insert(token_value.trim().to_string(), env_name.trim().to_string());
            } else {
                token_env.insert(entry.to_string(), "staging".to_string());
            }
        }
        let mut config = Self {
            port: env_or("CONTROL_PLANE_PORT", "8443")
                .parse::<u16>()
                .unwrap_or(8443),
            tls: env_or("CONTROL_PLANE_TLS", "1") == "1",
            cert: env_or("TLS_CERT", "/app/certs/server.crt"),
            key: env_or("TLS_KEY", "/app/certs/server.key"),
            api_key: env_or("CONTROL_PLANE_API_KEY", DEFAULT_API_KEY),
            require_api_key: env_or("REQUIRE_API_KEY", "1") != "0",
            db_path: env_or(
                "CONTROL_PLANE_DB",
                "/app/control-plane/data/controlplane.db",
            ),
            static_dir: env_or("STATIC_DIR", "/app/static"),
            token_env,
            nvd_base_url: env_or(
                "NVD_BASE_URL",
                "https://services.nvd.nist.gov/rest/json/cves/2.0",
            ),
            nvd_cache_file: env_or(
                "NVD_CACHE_FILE",
                "/app/control-plane/data/nvd-cache.json",
            ),
            nvd_cache_ttl_s: env_or("NVD_CACHE_TTL_S", "86400")
                .parse::<u64>()
                .unwrap_or(86400),
            nvd_disabled: env_or("NVD_DISABLED", "0") == "1",
            require_rbac: env_or("REQUIRE_RBAC", "0") == "1",
            bootstrap_api_key: env_or("CONTROL_PLANE_API_KEY", DEFAULT_API_KEY),
            bootstrap_user_id: env_or("BOOTSTRAP_USER_ID", "bootstrap-admin"),
<<<<<<< HEAD
            log_dir: env_or("LOG_DIR", "/app/control-plane/logs"),
=======
            strict: env_or("ENV", "staging").eq_ignore_ascii_case("production")
                || env_or("STRICT_SECRETS", "0") == "1",
            log_dir: env_or("LOG_DIR", ""),
            agent_binary_path: env_or("AGENT_BINARY_PATH", ""),
            allow_remote_deploy: env_or("ALLOW_REMOTE_DEPLOY", "0") == "1",
            ssh_timeout_s: env_or("SSH_TIMEOUT_S", "120")
                .parse::<u64>()
                .unwrap_or(120)
                .clamp(5, 3600),
>>>>>>> desktop_branch
        };
        if let Ok(path) = std::env::var("CONFIG_FILE") {
            if let Ok(contents) = std::fs::read_to_string(&path) {
                if let Ok(value) = serde_json::from_str::<Value>(&contents) {
                    apply_config_overrides(&mut config, &value);
                }
            }
        }
        config
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        let environment = env_or("ENV", "staging").to_ascii_lowercase();
        if !self.strict {
            return Ok(());
        }
        let mut problems = Vec::new();
        if self.api_key == DEFAULT_API_KEY {
            problems.push("CONTROL_PLANE_API_KEY is the lab default".to_string());
        }
        if self.bootstrap_api_key == DEFAULT_API_KEY {
            problems.push("bootstrap API key is the lab default".to_string());
        }
        if self.api_key.len() < 32 {
            problems.push("CONTROL_PLANE_API_KEY must be at least 32 characters".to_string());
        }
        if !self.require_api_key {
            problems.push("REQUIRE_API_KEY must not be disabled in production".to_string());
        }
        if !self.require_rbac {
            problems.push("REQUIRE_RBAC must be enabled in production".to_string());
        }
        if self.agent_binary_path.is_empty() && env_or("AGENT_ARTIFACT_URL", "").is_empty() {
            problems.push(
                "AGENT_BINARY_PATH or AGENT_ARTIFACT_URL is required for remote deployments"
                    .to_string(),
            );
        }
        if job_signing_seed_hex() == DEFAULT_SIGNING_SEED_HEX {
            problems.push("JOB_SIGNING_PRIVATE_KEY is the lab default".to_string());
        }
        if job_signing_public_key_hex() == DEFAULT_SIGNING_PUBLIC_KEY_HEX {
            problems.push("JOB_SIGNING_PUBLIC_KEY is the lab default".to_string());
        }
        if !job_signing_keys_match() {
            problems.push(
                "JOB_SIGNING_PUBLIC_KEY does not match JOB_SIGNING_PRIVATE_KEY; agents would reject every job"
                    .to_string(),
            );
        }
        if self.token_env.is_empty() {
            problems.push("no enrollment tokens configured".to_string());
        }
        for token in self.token_env.keys() {
            if token.contains("12345") || token.contains("test-token") {
                problems.push("enrollment tokens look like lab defaults".to_string());
                break;
            }
        }
        if !self.tls {
            problems.push("CONTROL_PLANE_TLS is disabled".to_string());
        }
        if environment == "production" {
            let ssh_user = env_or("SSH_USER", "");
            if ssh_user.is_empty() {
                problems.push("SSH_USER must be set for remote deployments".to_string());
            } else if ssh_user == "root" {
                problems.push("SSH_USER must not be root".to_string());
            }
        }
        if problems.is_empty() {
            Ok(())
        } else {
            anyhow::bail!(
                "refusing to start in production with insecure defaults:\n - {}",
                problems.join("\n - ")
            )
        }
    }
}

fn apply_config_overrides(config: &mut Config, value: &Value) {
    macro_rules! set_str {
        ($field:ident, $key:literal) => {
            if let Some(next) = value.get($key).and_then(Value::as_str) {
                config.$field = next.to_string();
            }
        };
    }
    macro_rules! set_bool {
        ($field:ident, $key:literal) => {
            if let Some(next) = value.get($key).and_then(Value::as_bool) {
                config.$field = next;
            }
        };
    }
    set_str!(cert, "tls_cert");
    set_str!(key, "tls_key");
    set_str!(db_path, "db_path");
    set_str!(static_dir, "static_dir");
    set_str!(nvd_base_url, "nvd_base_url");
    set_str!(nvd_cache_file, "nvd_cache_file");
    set_str!(bootstrap_user_id, "bootstrap_user_id");
    set_str!(log_dir, "log_dir");
    set_str!(agent_binary_path, "agent_binary_path");
    set_bool!(tls, "tls");
    set_bool!(require_api_key, "require_api_key");
    set_bool!(nvd_disabled, "nvd_disabled");
    set_bool!(require_rbac, "require_rbac");
    set_bool!(allow_remote_deploy, "allow_remote_deploy");
    if let Some(next) = value.get("port").and_then(Value::as_u64) {
        config.port = next.min(u16::MAX as u64) as u16;
    }
    if let Some(next) = value.get("nvd_cache_ttl_s").and_then(Value::as_u64) {
        config.nvd_cache_ttl_s = next;
    }
    if let Some(next) = value.get("ssh_timeout_s").and_then(Value::as_u64) {
        config.ssh_timeout_s = next.clamp(5, 3600);
    }
}

pub struct AppState {
    pub db: Mutex<Connection>,
    pub config: Config,
}

#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub message: String,
}

impl ApiError {
    pub fn bad_request<S: Into<String>>(message: S) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: message.into(),
        }
    }

    pub fn unauthorized<S: Into<String>>(message: S) -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            message: message.into(),
        }
    }

    pub fn not_found<S: Into<String>>(message: S) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            message: message.into(),
        }
    }

    pub fn forbidden<S: Into<String>>(message: S) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            message: message.into(),
        }
    }

    pub fn conflict<S: Into<String>>(message: S) -> Self {
        Self {
            status: StatusCode::CONFLICT,
            message: message.into(),
        }
    }

    pub fn internal<S: Into<String>>(message: S) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: message.into(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({"error": self.message}))).into_response()
    }
}

impl From<rusqlite::Error> for ApiError {
    fn from(value: rusqlite::Error) -> Self {
        eprintln!("database error: {value}");
        Self::internal("database operation failed")
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(value: anyhow::Error) -> Self {
        eprintln!("internal error: {value:#}");
        Self::internal("internal server error")
    }
}

impl From<serde_json::Error> for ApiError {
    fn from(value: serde_json::Error) -> Self {
        eprintln!("json error: {value}");
        Self::internal("invalid JSON request or stored data")
    }
}

pub type ApiResult<T> = Result<T, ApiError>;

pub fn obj(fields: Vec<(&str, Value)>) -> Value {
    json_object(fields)
}

pub fn db_lock(state: &AppState) -> ApiResult<MutexGuard<'_, Connection>> {
    state
        .db
        .lock()
        .map_err(|_| ApiError::internal("database lock poisoned"))
}

pub fn truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(value) => *value,
        Value::Number(value) => value.as_f64().unwrap_or(0.0) != 0.0,
        Value::String(value) => !value.is_empty(),
        Value::Array(value) => !value.is_empty(),
        Value::Object(value) => !value.is_empty(),
    }
}

pub fn value_to_string(value: &Value) -> String {
    match value {
        Value::String(value) => value.clone(),
        Value::Null => String::new(),
        _ => value.to_string(),
    }
}

pub fn first_value<'a>(data: &'a Value, keys: &[&str]) -> Option<&'a Value> {
    for key in keys {
        if let Some(value) = data.get(*key) {
            if truthy(value) {
                return Some(value);
            }
        }
    }
    None
}

pub fn first_string(data: &Value, keys: &[&str]) -> Option<String> {
    first_value(data, keys).map(value_to_string)
}

pub fn get_truthy_string(data: &Value, key: &str) -> Option<String> {
    data.get(key).filter(|value| truthy(value)).map(value_to_string)
}

pub fn map_truthy_string(data: &Map<String, Value>, key: &str) -> Option<String> {
    data.get(key).filter(|value| truthy(value)).map(value_to_string)
}

pub fn string_or(value: Option<&Value>, default: &str) -> String {
    value
        .filter(|value| truthy(value))
        .map(value_to_string)
        .unwrap_or_else(|| default.to_string())
}

pub fn json_string(value: Option<String>) -> Value {
    value.map(Value::String).unwrap_or(Value::Null)
}

pub fn json_load_str(value: Option<&str>, default: Value) -> Value {
    match value {
        Some(value) if !value.trim().is_empty() => {
            serde_json::from_str(value).unwrap_or(default)
        }
        _ => default,
    }
}

pub fn merge_json(target: &mut Map<String, Value>, source: Value) {
    if let Value::Object(source) = source {
        for (key, value) in source {
            target.insert(key, value);
        }
    }
}

pub fn parse_body(bytes: Bytes) -> ApiResult<Value> {
    if bytes.is_empty() {
        return Ok(Value::Object(Map::new()));
    }
    Ok(serde_json::from_slice(&bytes)?)
}

pub fn header_string(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string)
}

pub fn require_api_key(config: &Config, headers: &HeaderMap) -> ApiResult<()> {
    if !config.require_api_key {
        return Ok(());
    }
    let supplied = header_string(headers, "X-API-Key").unwrap_or_default();
    if constant_time_eq(supplied.as_bytes(), config.api_key.as_bytes()) {
        Ok(())
    } else {
        Err(ApiError::unauthorized("invalid api key"))
    }
}

#[derive(Clone)]
pub struct Actor {
    pub requested_by: String,
    pub requester_type: String,
    pub on_behalf_of: String,
    pub source: String,
}

impl Actor {
    pub fn insert_into(&self, target: &mut Map<String, Value>) {
        target.insert("requested_by".to_string(), Value::String(self.requested_by.clone()));
        target.insert(
            "requester_type".to_string(),
            Value::String(self.requester_type.clone()),
        );
        target.insert(
            "on_behalf_of".to_string(),
            Value::String(self.on_behalf_of.clone()),
        );
        target.insert("source".to_string(), Value::String(self.source.clone()));
    }
}

pub fn actor_fields(data: &Value, default_type: &str, default_id: &str) -> Actor {
    let actor_object = data.get("actor").filter(|value| value.is_object());
    let actor_id = actor_object
        .and_then(|actor| actor.get("id"))
        .filter(|value| truthy(value));
    let requested_by = actor_id
        .or_else(|| first_value(data, &["actor_id", "requested_by"]))
        .map(value_to_string)
        .unwrap_or_else(|| default_id.to_string());
    let actor_type = actor_object
        .and_then(|actor| actor.get("type"))
        .filter(|value| truthy(value));
    let requester_type = actor_type
        .or_else(|| first_value(data, &["actor_type", "requester_type"]))
        .map(value_to_string)
        .unwrap_or_else(|| default_type.to_string());
    let on_behalf_of = actor_object
        .and_then(|actor| actor.get("on_behalf_of"))
        .filter(|value| truthy(value))
        .or_else(|| first_value(data, &["on_behalf_of"]))
        .map(value_to_string)
        .unwrap_or_default();
    let source = first_string(data, &["source"]).unwrap_or_else(|| {
        if data
            .as_object()
            .map(|map| map.contains_key("actor"))
            .unwrap_or(false)
        {
            "mcp".to_string()
        } else {
            "operator".to_string()
        }
    });
    Actor {
        requested_by,
        requester_type,
        on_behalf_of,
        source,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_file_overrides_non_secret_values() {
        let mut config = Config::load();
        let api_key = config.api_key.clone();
        apply_config_overrides(
            &mut config,
            &json!({
                "port": 7443,
                "db_path": "/tmp/controlplane.db",
                "require_rbac": true,
                "nvd_cache_ttl_s": 60,
                "api_key": "must-not-override"
            }),
        );
        assert_eq!(config.port, 7443);
        assert_eq!(config.db_path, "/tmp/controlplane.db");
        assert!(config.require_rbac);
        assert_eq!(config.nvd_cache_ttl_s, 60);
        assert_eq!(config.api_key, api_key);
    }
}
