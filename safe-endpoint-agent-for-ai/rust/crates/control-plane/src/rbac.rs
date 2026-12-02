use crate::app::{header_string, require_api_key, ApiError, ApiResult, AppState, Config};
use anyhow::Result;
use axum::{
    extract::{Request, State},
    http::{header::AUTHORIZATION, HeaderMap, Method},
    middleware::Next,
    response::{IntoResponse, Response},
    Extension,
};
use rusqlite::{params, Connection, OptionalExtension};
use safe_endpoint_shared::{constant_time_eq, now, sha256_hex};
use serde_json::Value;
use std::collections::HashSet;
use std::sync::Arc;

#[derive(Clone, Debug)]
pub struct Principal {
    pub id: String,
    pub permissions: HashSet<String>,
    pub roles: HashSet<String>,
    pub bootstrap: bool,
}

impl Principal {
    pub fn has(&self, permission: &str) -> bool {
        self.bootstrap
            || self.permissions.contains("*")
            || self.permissions.contains(permission)
    }

    pub fn requester_type(&self) -> &'static str {
        if self.roles.contains("ai_agent") && !self.bootstrap {
            "ai_agent"
        } else {
            "human"
        }
    }

    pub fn is_ai_agent(&self) -> bool {
        self.requester_type() == "ai_agent"
    }
}

pub fn parse_scopes(scopes: &str) -> HashSet<String> {
    scopes
        .split([',', ' '])
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .collect()
}

pub fn permissions_for_user(conn: &Connection, user_id: &str) -> Result<HashSet<String>> {
    let mut stmt = conn.prepare(
        "SELECT rp.permission_id
         FROM user_roles ur
         JOIN role_permissions rp ON rp.role_id = ur.role_id
         WHERE ur.user_id = ?1",
    )?;
    let rows = stmt.query_map(params![user_id], |row| row.get::<_, String>(0))?;
    let mut permissions = HashSet::new();
    for row in rows {
        permissions.insert(row?);
    }
    Ok(permissions)
}

fn roles_for_user(conn: &Connection, user_id: &str) -> Result<HashSet<String>> {
    let mut stmt = conn.prepare("SELECT role_id FROM user_roles WHERE user_id = ?1")?;
    let rows = stmt.query_map(params![user_id], |row| row.get::<_, String>(0))?;
    let mut roles = HashSet::new();
    for row in rows {
        roles.insert(row?);
    }
    Ok(roles)
}

pub fn authenticate(
    conn: &Connection,
    config: &Config,
    headers: &HeaderMap,
) -> ApiResult<Principal> {
    let api_key = header_string(headers, "X-API-Key").unwrap_or_default();
    if !api_key.is_empty()
        && constant_time_eq(api_key.as_bytes(), config.bootstrap_api_key.as_bytes())
    {
        return Ok(Principal {
            id: config.bootstrap_user_id.clone(),
            permissions: HashSet::new(),
            roles: HashSet::new(),
            bootstrap: true,
        });
    }

    let bearer = header_string(headers, AUTHORIZATION.as_str()).and_then(|value| {
        value
            .strip_prefix("Bearer ")
            .or_else(|| value.strip_prefix("bearer "))
            .map(str::to_string)
    });
    let token = header_string(headers, "X-API-Token")
        .or(bearer)
        .unwrap_or_default();
    if token.is_empty() {
        return Err(ApiError::unauthorized("authentication required"));
    }

    let token_hash = format!("sha256:{}", sha256_hex(token.as_bytes()));
    let map_record = |row: &rusqlite::Row<'_>| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, Option<f64>>(2)?,
            row.get::<_, Option<i64>>(3)?,
        ))
    };
    let mut record: Option<(String, String, Option<f64>, Option<i64>)> = conn
        .query_row(
            "SELECT user_id, scopes, expires_at, is_active FROM api_keys WHERE api_key = ?1",
            params![token_hash],
            map_record,
        )
        .optional()?;
    if record.is_none() && !config.strict {
        // Legacy plaintext keys are only accepted outside strict/production
        // mode so they can be migrated without keeping the fallback forever.
        record = conn
            .query_row(
                "SELECT user_id, scopes, expires_at, is_active FROM api_keys WHERE api_key = ?1",
                params![token],
                map_record,
            )
            .optional()?;
    }
    let (user_id, scopes, expires_at, is_active) = record
        .ok_or_else(|| ApiError::unauthorized("invalid api token"))?;
    if is_active.unwrap_or(0) == 0 {
        return Err(ApiError::unauthorized("api token is disabled"));
    }
    if let Some(expires_at) = expires_at {
        if expires_at <= now() {
            return Err(ApiError::unauthorized("api token expired"));
        }
    }

    let mut permissions = parse_scopes(&scopes);
    permissions.extend(
        permissions_for_user(conn, &user_id)
            .map_err(|error| ApiError::internal(error.to_string()))?,
    );
    let roles = roles_for_user(conn, &user_id)
        .map_err(|error| ApiError::internal(error.to_string()))?;
    Ok(Principal {
        id: user_id,
        permissions,
        roles,
        bootstrap: false,
    })
}

pub fn require_permission(principal: &Principal, permission: &str) -> ApiResult<()> {
    if principal.has(permission) {
        Ok(())
    } else {
        Err(ApiError::forbidden(format!(
            "permission '{}' required",
            permission
        )))
    }
}

pub fn request_principal(
    config: &Config,
    headers: &HeaderMap,
    principal: Option<Extension<Principal>>,
) -> ApiResult<Principal> {
    if let Some(Extension(principal)) = principal {
        return Ok(principal);
    }
    require_api_key(config, headers)?;
    Ok(Principal {
        id: config.bootstrap_user_id.clone(),
        permissions: HashSet::new(),
        roles: HashSet::new(),
        bootstrap: true,
    })
}

fn is_public(method: &Method, path: &str) -> bool {
    if method == Method::GET && (path == "/" || path == "/index.html" || path.starts_with("/console/")) {
        return true;
    }
    if path == "/health" || path.starts_with("/health/") {
        return true;
    }
    if path == "/agent/enroll" || path == "/agent/heartbeat" || path == "/agent/jobs" {
        return true;
    }
    path.starts_with("/agent/jobs/") && path.ends_with("/result") && method == Method::POST
}

pub fn required_permission(method: &Method, path: &str) -> Option<&'static str> {
    if is_public(method, path) {
        return None;
    }
    let write = method == Method::POST || method == Method::PUT || method == Method::DELETE;
    if path.starts_with("/agent/jobs/") && path.ends_with("/approve") {
        return Some("jobs.approve");
    }
    if path == "/agent/jobs/submit" {
        return Some("jobs.write");
    }
    if path == "/agent/jobs/pending-approvals" || path.starts_with("/mcp/result") {
        return Some("jobs.read");
    }
    if path == "/jobs" {
        return Some("jobs.read");
    }
    if path.starts_with("/mcp") {
        return Some("mcp.call");
    }
    if path.starts_with("/assets") || path == "/agents" {
        return Some("agents.read");
    }
    if path.starts_with("/vulnerabilities") {
        return Some(if write {
            "vulnerabilities.write"
        } else {
            "vulnerabilities.read"
        });
    }
    if path.starts_with("/patches") || path.starts_with("/shirudo") {
        return Some(if write {
            "patches.write"
        } else {
            "patches.read"
        });
    }
    if path.starts_with("/users") || path.starts_with("/roles") || path.starts_with("/organizations")
    {
        return Some(if write { "users.write" } else { "users.read" });
    }
    if path.starts_with("/deployments") {
        return Some(if write {
            "deployments.write"
        } else {
            "deployments.read"
        });
    }
    if path == "/audit/log" || path == "/metrics" {
        return Some("audit.read");
    }
    if path == "/backup" || path == "/restore" {
        return Some("users.write");
    }
    // Default to a privileged permission rather than silently allowing an
    // unmapped route when RBAC is enabled.
    Some("admin")
}

pub async fn rbac_middleware(
    State(state): State<Arc<AppState>>,
    mut request: Request,
    next: Next,
) -> Response {
    if !state.config.require_rbac {
        return next.run(request).await;
    }

    let path = request.uri().path().to_string();
    let method = request.method().clone();
    let required = match required_permission(&method, &path) {
        Some(permission) => permission,
        None => return next.run(request).await,
    };

    let headers = request.headers().clone();
    let principal = {
        let conn = match crate::app::db_lock(&state) {
            Ok(conn) => conn,
            Err(error) => return error.into_response(),
        };
        match authenticate(&conn, &state.config, &headers) {
            Ok(principal) => principal,
            Err(error) => return error.into_response(),
        }
    };
    if let Err(error) = require_permission(&principal, required) {
        return error.into_response();
    }

    request.extensions_mut().insert(principal);
    next.run(request).await
}

pub fn user_summary(conn: &Connection, user_id: &str) -> Result<Value> {
    let permissions: Vec<String> = permissions_for_user(conn, user_id)?
        .into_iter()
        .collect();
    Ok(serde_json::json!({
        "user_id": user_id,
        "permissions": permissions,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_comma_and_space_separated_scopes() {
        let scopes = parse_scopes("agents.read, jobs.write mcp.call");
        assert_eq!(scopes.len(), 3);
        assert!(scopes.contains("agents.read"));
        assert!(scopes.contains("jobs.write"));
        assert!(scopes.contains("mcp.call"));
    }

    #[test]
    fn principal_permissions_are_enforced() {
        let mut permissions = HashSet::new();
        permissions.insert("jobs.read".to_string());
        let principal = Principal {
            id: "test".to_string(),
            permissions,
            roles: HashSet::new(),
            bootstrap: false,
        };
        assert!(principal.has("jobs.read"));
        assert!(!principal.has("jobs.write"));
        assert!(require_permission(&principal, "jobs.read").is_ok());
        assert!(require_permission(&principal, "jobs.write").is_err());

        let wildcard = Principal {
            id: "test".to_string(),
            permissions: HashSet::from(["*".to_string()]),
            roles: HashSet::new(),
            bootstrap: false,
        };
        assert!(wildcard.has("anything"));
    }

    #[test]
    fn public_routes_are_not_gated() {
        assert!(required_permission(&Method::GET, "/health").is_none());
        assert!(required_permission(&Method::POST, "/agent/enroll").is_none());
        assert_eq!(
            required_permission(&Method::POST, "/agent/jobs/submit"),
            Some("jobs.write")
        );
        assert_eq!(
            required_permission(&Method::GET, "/users"),
            Some("users.read")
        );
    }
}
