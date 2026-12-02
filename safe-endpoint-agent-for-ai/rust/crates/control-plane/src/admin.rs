use crate::app::{
    db_lock, first_string, get_truthy_string, parse_body, require_api_key, ApiError, ApiResult,
    AppState,
};
use crate::db::audit;
use crate::rbac::{authenticate, require_permission, user_summary, Principal};
use axum::{body::Bytes, extract::{Path, State}, http::HeaderMap, Json};
use rusqlite::{params, OptionalExtension};
use safe_endpoint_shared::{hash_password, now, random_hex, sha256_hex};
use serde_json::{json, Map, Value};
use std::sync::Arc;

fn principal(state: &AppState, headers: &HeaderMap) -> ApiResult<Principal> {
    require_api_key(&state.config, headers)?;
    let conn = db_lock(state)?;
    authenticate(&conn, &state.config, headers)
}

pub async fn users_list(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let actor = principal(&state, &headers)?;
    require_permission(&actor, "users.read")?;
    let conn = db_lock(&state)?;
    let mut stmt = conn.prepare(
        "SELECT u.user_id, u.username, u.email, u.created_at, u.is_active
         FROM users u ORDER BY u.created_at DESC",
    )?;
    let rows = stmt.query_map([], |row| {
        let user_id: String = row.get(0)?;
        Ok(json!({
            "user_id": user_id,
            "username": row.get::<_, String>(1)?,
            "email": row.get::<_, String>(2)?,
            "created_at": row.get::<_, f64>(3)?,
            "is_active": row.get::<_, i64>(4)? == 1,
        }))
    })?;
    let mut users = Vec::new();
    for row in rows {
        let mut user = row?;
        let user_id = user
            .get("user_id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let summary = user_summary(&conn, &user_id)?;
        if let Some(object) = user.as_object_mut() {
            object.insert(
                "permissions".to_string(),
                summary.get("permissions").cloned().unwrap_or_else(|| json!([])),
            );
        }
        users.push(user);
    }
    Ok(Json(json!({"users": users})))
}

pub async fn users_create(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let actor = principal(&state, &headers)?;
    require_permission(&actor, "users.write")?;
    let data = parse_body(body)?;
    let username = get_truthy_string(&data, "username")
        .ok_or_else(|| ApiError::bad_request("username required"))?;
    let password = get_truthy_string(&data, "password")
        .ok_or_else(|| ApiError::bad_request("password required"))?;
    if password.chars().count() < 12 {
        return Err(ApiError::bad_request(
            "password must be at least 12 characters",
        ));
    }
    let user_id = get_truthy_string(&data, "user_id").unwrap_or_else(|| random_hex(8));
    let email = get_truthy_string(&data, "email").unwrap_or_default();
    let password_hash = hash_password(&password);
    let role_ids: Vec<String> = data
        .get("roles")
        .and_then(Value::as_array)
        .map(|values| {
            values
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_else(|| vec!["viewer".to_string()]);
    let conn = db_lock(&state)?;
    let timestamp = now();
    conn.execute(
        "INSERT INTO users (user_id, username, email, password_hash, created_at, is_active)
         VALUES (?1, ?2, ?3, ?4, ?5, 1)",
        params![user_id, username, email, password_hash, timestamp],
    )?;
    for role_id in &role_ids {
        conn.execute(
            "INSERT INTO user_roles (user_id, role_id) VALUES (?1, ?2)
             ON CONFLICT(user_id, role_id) DO NOTHING",
            params![user_id, role_id],
        )?;
    }
    let mut details = Map::new();
    details.insert("user_id".to_string(), Value::String(user_id.clone()));
    details.insert("username".to_string(), Value::String(username.clone()));
    details.insert("roles".to_string(), json!(role_ids));
    details.insert("requested_by".to_string(), Value::String(actor.id.clone()));
    audit(&conn, "user_created", &Value::Object(details))?;
    Ok(Json(json!({"user_id": user_id, "username": username, "roles": role_ids})))
}

pub async fn api_keys_create(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let actor = principal(&state, &headers)?;
    require_permission(&actor, "users.write")?;
    let data = parse_body(body)?;
    let user_id = get_truthy_string(&data, "user_id")
        .ok_or_else(|| ApiError::bad_request("user_id required"))?;
    let name = get_truthy_string(&data, "name").unwrap_or_default();
    let scopes = data
        .get("scopes")
        .and_then(Value::as_array)
        .map(|values| {
            values
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(",")
        })
        .unwrap_or_default();
    let expires_at = data.get("expires_at").and_then(Value::as_f64);
    let api_key = random_hex(24);
    let api_key_hash = format!("sha256:{}", sha256_hex(api_key.as_bytes()));
    let key_id = random_hex(8);
    let conn = db_lock(&state)?;
    let exists: Option<String> = conn
        .query_row("SELECT user_id FROM users WHERE user_id = ?1", params![user_id], |row| row.get(0))
        .optional()?;
    if exists.is_none() {
        return Err(ApiError::not_found("user not found"));
    }
    conn.execute(
        "INSERT INTO api_keys (key_id, user_id, api_key, name, scopes, created_at, expires_at, is_active)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 1)",
        params![key_id, user_id, api_key_hash, name, scopes, now(), expires_at],
    )?;
    let mut details = Map::new();
    details.insert("key_id".to_string(), Value::String(key_id.clone()));
    details.insert("user_id".to_string(), Value::String(user_id));
    details.insert("requested_by".to_string(), Value::String(actor.id));
    audit(&conn, "api_key_created", &Value::Object(details))?;
    Ok(Json(json!({"key_id": key_id, "api_key": api_key, "scopes": scopes})))
}

pub async fn api_keys_list(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let actor = principal(&state, &headers)?;
    require_permission(&actor, "users.read")?;
    let conn = db_lock(&state)?;
    let mut stmt = conn.prepare(
        "SELECT key_id, user_id, name, scopes, created_at, expires_at, is_active
         FROM api_keys ORDER BY created_at DESC",
    )?;
    let rows = stmt.query_map([], |row| {
        Ok(json!({
            "key_id": row.get::<_, String>(0)?,
            "user_id": row.get::<_, String>(1)?,
            "name": row.get::<_, String>(2)?,
            "scopes": row.get::<_, String>(3)?,
            "created_at": row.get::<_, f64>(4)?,
            "expires_at": row.get::<_, Option<f64>>(5)?,
            "is_active": row.get::<_, i64>(6)? == 1,
        }))
    })?;
    let mut keys = Vec::new();
    for row in rows {
        keys.push(row?);
    }
    Ok(Json(json!({"api_keys": keys})))
}

pub async fn api_keys_revoke(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(key_id): Path<String>,
) -> ApiResult<Json<Value>> {
    let actor = principal(&state, &headers)?;
    require_permission(&actor, "users.write")?;
    let conn = db_lock(&state)?;
    conn.execute(
        "UPDATE api_keys SET is_active = 0 WHERE key_id = ?1",
        params![key_id],
    )?;
    let mut details = Map::new();
    details.insert("key_id".to_string(), Value::String(key_id.clone()));
    details.insert("requested_by".to_string(), Value::String(actor.id));
    audit(&conn, "api_key_revoked", &Value::Object(details))?;
    Ok(Json(json!({"key_id": key_id, "is_active": false})))
}

pub async fn roles_list(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let actor = principal(&state, &headers)?;
    require_permission(&actor, "users.read")?;
    let conn = db_lock(&state)?;
    let mut stmt = conn.prepare(
        "SELECT r.role_id, r.role_name, r.description,
                COALESCE(GROUP_CONCAT(rp.permission_id), '')
         FROM roles r
         LEFT JOIN role_permissions rp ON rp.role_id = r.role_id
         GROUP BY r.role_id ORDER BY r.role_name",
    )?;
    let rows = stmt.query_map([], |row| {
        Ok(json!({
            "role_id": row.get::<_, String>(0)?,
            "role_name": row.get::<_, String>(1)?,
            "description": row.get::<_, String>(2)?,
            "permissions": first_string(&json!({"p": row.get::<_, String>(3)?}), &["p"])
                .unwrap_or_default(),
        }))
    })?;
    let mut roles = Vec::new();
    for row in rows {
        roles.push(row?);
    }
    Ok(Json(json!({"roles": roles})))
}

pub async fn organizations_list(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let actor = principal(&state, &headers)?;
    require_permission(&actor, "users.read")?;
    let conn = db_lock(&state)?;
    let mut stmt = conn.prepare(
        "SELECT org_id, name, description, created_at FROM organizations ORDER BY created_at",
    )?;
    let rows = stmt.query_map([], |row| {
        Ok(json!({
            "org_id": row.get::<_, String>(0)?,
            "name": row.get::<_, String>(1)?,
            "description": row.get::<_, String>(2)?,
            "created_at": row.get::<_, f64>(3)?,
        }))
    })?;
    let mut organizations = Vec::new();
    for row in rows {
        organizations.push(row?);
    }
    Ok(Json(json!({"organizations": organizations})))
}
