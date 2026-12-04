use crate::app::{
    actor_fields, db_lock, first_string, get_truthy_string, header_string, json_string,
    map_truthy_string, merge_json, obj, parse_body, require_api_key, string_or, truthy,
    value_to_string, ApiError, ApiResult, AppState,
};
use crate::catalog::{patch_by_id, patch_dict, recommended_method, upatch_by_id, vulnerability_dict};
use crate::db::audit;
use crate::inventory::{normalize, sync_asset_vulnerabilities};
use crate::jobs::{
    job_dict, job_meta, job_meta_actor_fields, queue_tool, JobMeta,
};
use crate::rbac::{request_principal, require_permission, Principal};
use crate::tools;
use axum::{
    body::Bytes,
    extract::{Path, Query, State},
    http::{header, HeaderMap},
    response::{IntoResponse, Response},
    Extension, Json,
};
use rusqlite::{params, Connection, OptionalExtension, Result as SqliteResult, Row};
use safe_endpoint_shared::{constant_time_eq, now, random_hex, sha256_hex, sign_job};
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

fn valid_agent_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | '_')
        })
}

fn agent_authorized(
    conn: &Connection,
    headers: &HeaderMap,
    agent_id: Option<&str>,
) -> ApiResult<bool> {
    let agent_id = match agent_id.filter(|value| !value.is_empty()) {
        Some(agent_id) => agent_id,
        None => return Ok(false),
    };
    let supplied = header_string(headers, "X-Agent-Token").unwrap_or_default();
    if supplied.is_empty() {
        return Ok(false);
    }
    let token: Option<String> = conn
        .query_row(
            "SELECT token FROM agents WHERE agent_id = ?1",
            params![agent_id],
            |row| row.get(0),
        )
        .optional()?;
    match token {
        Some(stored) if stored.starts_with("sha256:") => {
            let supplied_hash = format!("sha256:{}", sha256_hex(supplied.as_bytes()));
            Ok(constant_time_eq(
                stored.as_bytes(),
                supplied_hash.as_bytes(),
            ))
        }
        Some(stored) => Ok(constant_time_eq(stored.as_bytes(), supplied.as_bytes())),
        None => Ok(false),
    }
}

fn setdefault_string(map: &mut Map<String, Value>, key: &str, value: String) {
    map.entry(key.to_string()).or_insert(Value::String(value));
}

fn job_actor_from_value(job: &Value, details: &mut Map<String, Value>) {
    for key in ["requested_by", "requester_type", "on_behalf_of", "source"] {
        details.insert(
            key.to_string(),
            job.get(key).cloned().unwrap_or(Value::Null),
        );
    }
}

fn default_shirudo_status(asset_id: &str) -> Value {
    json!({
        "asset_id": asset_id,
        "enforcement": "boot-attached",
        "loaded_upatches": [],
        "pcr": "",
        "tpm_quote": "",
        "last_update": 0
    })
}

fn shirudo_status_from_row(row: Option<&Row<'_>>, asset_id: &str) -> SqliteResult<Value> {
    let row = match row {
        Some(row) => row,
        None => return Ok(default_shirudo_status(asset_id)),
    };
    let loaded: String = row.get("loaded_upatches")?;
    let pcr: String = row.get("pcr")?;
    let quote: String = row.get("tpm_quote")?;
    let last_update: f64 = row.get("last_update")?;
    let last_update_value = serde_json::Number::from_f64(last_update)
        .map(Value::Number)
        .unwrap_or(Value::Null);
    Ok(obj(vec![
        ("asset_id", Value::String(asset_id.to_string())),
        ("enforcement", Value::String(row.get("enforcement")?)),
        (
            "loaded_upatches",
            crate::app::json_load_str(Some(&loaded), json!([])),
        ),
        ("pcr", Value::String(pcr)),
        ("tpm_quote", Value::String(quote)),
        ("last_update", last_update_value),
    ]))
}

fn shirudo_status_value(state: &AppState, asset_id: Option<String>) -> ApiResult<Value> {
    let conn = db_lock(state)?;
    if let Some(asset_id) = asset_id.filter(|value| !value.is_empty()) {
        let mut stmt = conn.prepare(
            "SELECT * FROM shirudo_target_state WHERE asset_id = ?1",
        )?;
        let row = stmt
            .query_row(params![asset_id], |row| {
                shirudo_status_from_row(Some(row), &asset_id)
            })
            .optional()?;
        return Ok(row.unwrap_or_else(|| default_shirudo_status(&asset_id)));
    }
    let mut statuses = Vec::new();
    let mut known_ids = HashSet::new();
    {
        let mut stmt = conn.prepare(
            "SELECT * FROM shirudo_target_state ORDER BY last_update DESC, asset_id",
        )?;
        let rows = stmt.query_map([], |row| {
            let asset_id: String = row.get("asset_id")?;
            shirudo_status_from_row(Some(row), &asset_id)
        })?;
        for row in rows {
            let status = row?;
            if let Some(asset_id) = status.get("asset_id").and_then(Value::as_str) {
                known_ids.insert(asset_id.to_string());
            }
            statuses.push(status);
        }
    }
    let current = now();
    let mut active = Vec::new();
    {
        let mut stmt = conn.prepare("SELECT agent_id, last_heartbeat FROM agents")?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, f64>(1)?))
        })?;
        for row in rows {
            let (agent_id, last_heartbeat) = row?;
            if current - last_heartbeat <= 30.0 {
                active.push(agent_id);
            }
        }
    }
    active.sort();
    for agent_id in active {
        if !known_ids.contains(&agent_id) {
            statuses.push(default_shirudo_status(&agent_id));
        }
    }
    Ok(json!({"statuses": statuses}))
}

fn attestation_value(state: &AppState, asset_id: &str) -> ApiResult<Value> {
    let status = shirudo_status_value(state, Some(asset_id.to_string()))?;
    let loaded = status
        .get("loaded_upatches")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let pcr = status
        .get("pcr")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let quote = status
        .get("tpm_quote")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let last_update = status.get("last_update").cloned().unwrap_or(Value::Null);
    Ok(obj(vec![
        ("asset_id", Value::String(asset_id.to_string())),
        ("pcr", Value::String(pcr.clone())),
        ("quote", Value::String(quote)),
        ("measurement", Value::String(pcr.clone())),
        ("verified", Value::Bool(!pcr.is_empty() && !loaded.is_empty())),
        ("loaded_upatches", Value::Array(loaded)),
        ("evidence_type", Value::String("simulated-tpm".to_string())),
        ("last_update", last_update),
    ]))
}

fn assess_value(
    state: &AppState,
    asset_id: Option<String>,
    severity: Option<String>,
) -> ApiResult<Value> {
    let conn = db_lock(state)?;
    let mut vulnerabilities = Vec::new();
    let asset_id = asset_id.filter(|value| !value.is_empty());
    if let Some(asset_id) = asset_id.as_ref() {
        let mut stmt = conn.prepare(
            "SELECT v.* FROM vulnerabilities v
             JOIN asset_vulnerabilities av ON av.cve_id = v.cve_id
             WHERE av.asset_id = ?1
             ORDER BY v.score DESC, v.cve_id",
        )?;
        let rows = stmt.query_map(params![asset_id], |row| vulnerability_dict(&conn, row))?;
        for row in rows {
            vulnerabilities.push(row?);
        }
    } else {
        let mut stmt = conn.prepare(
            "SELECT * FROM vulnerabilities ORDER BY score DESC, cve_id",
        )?;
        let rows = stmt.query_map([], |row| vulnerability_dict(&conn, row))?;
        for row in rows {
            vulnerabilities.push(row?);
        }
    }
    let severity = severity.filter(|value| !value.is_empty());
    if let Some(severity) = severity.as_ref() {
        let wanted = severity.to_uppercase();
        vulnerabilities.retain(|item| {
            item.get("severity")
                .and_then(Value::as_str)
                .map(|value| value == wanted.as_str())
                .unwrap_or(false)
        });
    }
    Ok(obj(vec![
        ("asset_id", json_string(asset_id)),
        ("severity_filter", json_string(severity)),
        ("vulnerabilities", Value::Array(vulnerabilities)),
    ]))
}

fn update_shirudo_state(
    conn: &Connection,
    job_id: &str,
    asset_id: &str,
    result: &Value,
) -> ApiResult<()> {
    let upatch_id = match get_truthy_string(result, "upatch_id") {
        Some(upatch_id) => upatch_id,
        None => return Ok(()),
    };
    let state = result.get("state").filter(|value| value.is_object());
    let loaded: Vec<Value> = state
        .and_then(|state| state.get("loaded_upatches"))
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter(|value| truthy(value))
                .map(|value| Value::String(value_to_string(value)))
                .collect()
        })
        .unwrap_or_else(|| vec![Value::String(upatch_id.clone())]);
    let enforcement = state
        .map(|state| string_or(state.get("enforcement"), "active"))
        .unwrap_or_else(|| "active".to_string());
    let pcr = state
        .map(|state| string_or(state.get("pcr"), ""))
        .unwrap_or_default();
    let quote = state
        .map(|state| string_or(state.get("tpm_quote"), ""))
        .unwrap_or_default();
    let timestamp = now();
    conn.execute(
        "INSERT INTO shirudo_target_state
            (asset_id, enforcement, loaded_upatches, pcr, tpm_quote, last_update)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(asset_id) DO UPDATE SET
            enforcement = excluded.enforcement,
            loaded_upatches = excluded.loaded_upatches,
            pcr = excluded.pcr,
            tpm_quote = excluded.tpm_quote,
            last_update = excluded.last_update",
        params![
            asset_id,
            enforcement,
            serde_json::to_string(&loaded)?,
            pcr,
            quote,
            timestamp
        ],
    )?;
    let verified = result
        .get("signature_verified")
        .map(truthy)
        .unwrap_or(false);
    let mut details = Map::new();
    details.insert("job_id".to_string(), Value::String(job_id.to_string()));
    details.insert("asset_id".to_string(), Value::String(asset_id.to_string()));
    details.insert("upatch_id".to_string(), Value::String(upatch_id));
    details.insert("signature_verified".to_string(), Value::Bool(verified));
    details.insert("pcr".to_string(), Value::String(pcr));
    audit(conn, "upatch_deployed", &Value::Object(details))?;
    Ok(())
}

pub async fn health(State(state): State<Arc<AppState>>) -> Json<Value> {
    Json(json!({
        "status": "ok",
        "tls": state.config.tls,
        "api_key_required": state.config.require_api_key,
        "time": now()
    }))
}

pub async fn index() -> Response {
    (
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        crate::console::index_html().as_bytes().to_vec(),
    )
        .into_response()
}

pub async fn console_asset(
    State(state): State<Arc<AppState>>,
    Path(asset): Path<String>,
) -> Response {
    if asset == "boot.js" {
        return (
            [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
            crate::console::boot_js().as_bytes().to_vec(),
        )
            .into_response();
    }
    let content_type = match asset.as_str() {
        "safe_endpoint_console.js" => "text/javascript; charset=utf-8",
        "safe_endpoint_console_bg.wasm" => "application/wasm",
        _ => return ApiError::not_found("console asset not found").into_response(),
    };
    let path = std::path::Path::new(&state.config.static_dir).join(&asset);
    match std::fs::read(path) {
        Ok(content) => ([(header::CONTENT_TYPE, content_type)], content).into_response(),
        Err(_) => ApiError::not_found("console asset not found").into_response(),
    }
}

pub async fn enroll(
    State(state): State<Arc<AppState>>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let data = parse_body(body)?;
    let agent_id = get_truthy_string(&data, "agent_id")
        .ok_or_else(|| ApiError::bad_request("agent_id and token required"))?;
    let token = get_truthy_string(&data, "token")
        .ok_or_else(|| ApiError::bad_request("agent_id and token required"))?;
    if !valid_agent_id(&agent_id) {
        return Err(ApiError::bad_request(
            "agent_id may only contain letters, digits, '.', '-', and '_' (max 128 chars)",
        ));
    }
    let env_name = state
        .config
        .token_env
        .get(&token)
        .cloned()
        .ok_or_else(|| ApiError::unauthorized("invalid enrollment token"))?;
    // The role is bound to the enrollment token's environment; never trust a
    // client-supplied role, which would allow privilege escalation.
    let role = env_name.clone();
    let submitted_public_key = string_or(data.get("public_key"), "");
    let agent_token = random_hex(16);
    let agent_token_hash = format!("sha256:{}", sha256_hex(agent_token.as_bytes()));
    let timestamp = now();
    let conn = db_lock(&state)?;
    let existing: Option<(String, String)> = conn
        .query_row(
            "SELECT env, public_key FROM agents WHERE agent_id = ?1",
            params![agent_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let public_key = if submitted_public_key.is_empty() {
        existing
            .as_ref()
            .map(|(_, public_key)| public_key.clone())
            .unwrap_or_default()
    } else {
        submitted_public_key
    };
    if let Some((existing_env, _)) = &existing {
        if existing_env != &env_name {
            return Err(ApiError::conflict(
                "agent_id is already enrolled in a different environment",
            ));
        }
    }
    conn.execute(
        "INSERT INTO agents
            (agent_id, token, public_key, env, role, enrolled_at, last_heartbeat)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(agent_id) DO UPDATE SET
            token = excluded.token,
            public_key = excluded.public_key,
            env = excluded.env,
            role = excluded.role,
            enrolled_at = excluded.enrolled_at,
            last_heartbeat = excluded.last_heartbeat",
        params![
            agent_id,
            agent_token_hash,
            public_key,
            env_name,
            role,
            timestamp,
            timestamp
        ],
    )?;
    let mut details = Map::new();
    details.insert("agent_id".to_string(), Value::String(agent_id.clone()));
    details.insert("env".to_string(), Value::String(env_name.clone()));
    details.insert("role".to_string(), Value::String(role.clone()));
    details.insert("requested_by".to_string(), Value::String(agent_id.clone()));
    details.insert("requester_type".to_string(), Value::String("agent".to_string()));
    details.insert("source".to_string(), Value::String("enrollment".to_string()));
    audit(&conn, "agent_enrolled", &Value::Object(details))?;
    Ok(Json(json!({
        "agent_id": agent_id,
        "token": agent_token,
        "status": "enrolled",
        "env": env_name,
        "role": role
    })))
}

pub async fn heartbeat(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let data = parse_body(body)?;
    let agent_id = get_truthy_string(&data, "agent_id")
        .ok_or_else(|| ApiError::bad_request("agent_id required"))?;
    let conn = db_lock(&state)?;
    if !agent_authorized(&conn, &headers, Some(&agent_id))? {
        return Err(ApiError::unauthorized("invalid agent token"));
    }
    let inventory_value = data.get("inventory").filter(|value| value.is_object());
    let normalized = normalize(inventory_value);
    let inventory_json = inventory_value
        .map(serde_json::to_string)
        .transpose()?;
    conn.execute(
        "UPDATE agents
         SET last_heartbeat = ?1, hostname = ?2, cpe = ?3, inventory = ?4, package_count = ?5
         WHERE agent_id = ?6",
        params![
            now(),
            normalized.hostname,
            normalized.os_cpe,
            inventory_json,
            normalized.package_count as i64,
            agent_id
        ],
    )?;
    if !normalized.cpes.is_empty() {
        sync_asset_vulnerabilities(&conn, &agent_id, &normalized.cpes)?;
    }
    Ok(Json(json!({
        "status": "ok",
        "agent_id": agent_id,
        "cpes": normalized.cpes.len()
    })))
}

pub async fn agent_jobs(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    let agent_id = params
        .get("agent_id")
        .filter(|value| !value.is_empty())
        .cloned()
        .ok_or_else(|| ApiError::unauthorized("invalid agent token"))?;
    let conn = db_lock(&state)?;
    if !agent_authorized(&conn, &headers, Some(&agent_id))? {
        return Err(ApiError::unauthorized("invalid agent token"));
    }
    let mut jobs = Vec::new();
    {
        let mut stmt = conn.prepare(
            "SELECT * FROM jobs WHERE agent_id = ?1 AND status IN ('pending', 'approved') ORDER BY submitted_at",
        )?;
        let rows = stmt.query_map(rusqlite::params![agent_id], |row| job_dict(row))?;
        for row in rows {
            jobs.push(row?);
        }
    }
    let dispatched_at = now();
    for job in jobs.iter_mut() {
        let job_id = job
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let action = job
            .get("action")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        conn.execute(
            "UPDATE jobs SET status = 'dispatched', dispatched_at = ?1 WHERE id = ?2",
            params![dispatched_at, job_id],
        )?;
        let mut details = Map::new();
        details.insert("job_id".to_string(), Value::String(job_id));
        details.insert("agent_id".to_string(), Value::String(agent_id.clone()));
        details.insert("action".to_string(), Value::String(action));
        job_actor_from_value(job, &mut details);
        audit(&conn, "job_dispatched", &Value::Object(details))?;
        if let Some(job_object) = job.as_object_mut() {
            job_object.insert("status".to_string(), Value::String("dispatched".to_string()));
            job_object.insert(
                "dispatched_at".to_string(),
                serde_json::Number::from_f64(dispatched_at)
                    .map(Value::Number)
                    .unwrap_or(Value::Null),
            );
        }
        *job = sign_job(job)
            .map_err(|error| ApiError::internal(format!("unable to sign job: {error}")))?;
    }
    Ok(Json(Value::Array(jobs)))
}

pub async fn submit_job(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    principal: Option<Extension<Principal>>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let principal = request_principal(&state.config, &headers, principal)?;
    let data = parse_body(body)?;

    // Generate or extract correlation ID for this request
    let correlation_id = headers
        .get("X-Correlation-Id")
        .and_then(|h| h.to_str().ok())
        .map(|s| s.to_string())
        .unwrap_or_else(|| safe_endpoint_shared::random_hex(16));

    let action = get_truthy_string(&data, "action")
        .ok_or_else(|| ApiError::bad_request("action required"))?;
    if tools::find_tool(&action).is_none() {
        return Err(ApiError::bad_request("unknown tool"));
    }
    let mut arguments = data
        .get("payload")
        .or_else(|| data.get("arguments"))
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    if let Some(agent_id) = get_truthy_string(&data, "agent_id") {
        arguments.insert("agent_id".to_string(), Value::String(agent_id));
    }
    if let Some(asset_id) = get_truthy_string(&data, "asset_id") {
        arguments.insert("asset_id".to_string(), Value::String(asset_id));
    }
    let mut actor = actor_fields(&data, "human", &principal.id);
    if !principal.bootstrap {
        actor.requester_type = principal.requester_type().to_string();
        actor.requested_by = principal.id.clone();
    }
    let source = actor.source.clone();
    let conn = db_lock(&state)?;

    // Queue the tool with actor metadata that includes the correlation ID
    let queued = queue_tool(&conn, &action, &mut arguments, &actor, &source)?
        .ok_or_else(|| ApiError::bad_request("agent not enrolled"))?;

    // Log the job submission with correlation ID
    audit(
        &*conn,
        "job_submitted",
        &json!({
            "job_id": queued.get("job_id"),
            "status": queued.get("status"),
            "action": queued.get("action"),
            "correlation_id": correlation_id
        }),
    )?;

    Ok(Json(queued))
}

pub async fn approve_job(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    principal: Option<Extension<Principal>>,
    Path(job_id): Path<String>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let principal = request_principal(&state.config, &headers, principal)?;

    // Generate or extract correlation ID for this request
    let correlation_id = headers
        .get("X-Correlation-Id")
        .and_then(|h| h.to_str().ok())
        .map(|s| s.to_string())
        .unwrap_or_else(|| safe_endpoint_shared::random_hex(16));

    require_permission(&principal, "jobs.approve")?;
    let data = parse_body(body)?;
    let mut actor = actor_fields(&data, "human", &principal.id);
    if principal.is_ai_agent() || actor.requester_type == "ai_agent" {
        return Err(ApiError::forbidden(
            "AI agents cannot approve mutating actions",
        ));
    }
    // The authenticated principal is the canonical approver. Caller-supplied
    // names are never trusted for attribution.
    actor.requested_by = principal.id.clone();
    if !principal.bootstrap {
        actor.requester_type = principal.requester_type().to_string();
    }
    let conn = db_lock(&state)?;
    let meta = job_meta(&conn, &job_id)?
        .ok_or_else(|| ApiError::not_found("job not found"))?;
    if meta.status != "awaiting_approval" {
        return Err(ApiError::conflict("job is not awaiting approval"));
    }
    if meta.requester_type.as_deref() == Some("ai_agent")
        && meta.requested_by.as_deref() == Some(actor.requested_by.as_str())
    {
        return Err(ApiError::forbidden(
            "an action proposed by an AI agent requires a human approver",
        ));
    }
    conn.execute(
        "UPDATE jobs SET status = 'approved', approved_by = ?1, approved_at = ?2 WHERE id = ?3",
        params![actor.requested_by, now(), job_id],
    )?;
    let mut details = Map::new();
    details.insert("job_id".to_string(), Value::String(job_id.clone()));
    details.insert(
        "approver".to_string(),
        Value::String(actor.requested_by.clone()),
    );
    details.insert(
        "approver_type".to_string(),
        Value::String(actor.requester_type.clone()),
    );
    details.insert("action".to_string(), Value::String(meta.action.clone()));
    merge_json(&mut details, job_meta_actor_fields(&meta));
    audit(
        &*conn,
        "job_approved",
        &json!({
            "job_id": job_id,
            "approver": actor.requested_by,
            "correlation_id": correlation_id
        }),
    )?;
    Ok(Json(json!({
        "job_id": job_id,
        "status": "approved",
        "approved_by": actor.requested_by
    })))
}

pub async fn pending_approvals(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    require_api_key(&state.config, &headers)?;
    let conn = db_lock(&state)?;
    let mut jobs = Vec::new();
    {
        let mut stmt = conn.prepare(
            "SELECT * FROM jobs WHERE status = 'awaiting_approval' ORDER BY submitted_at",
        )?;
        let rows = stmt.query_map([], |row| job_dict(row))?;
        for row in rows {
            jobs.push(row?);
        }
    }
    Ok(Json(json!({"jobs": jobs})))
}

pub async fn job_result(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(job_id): Path<String>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let data = parse_body(body)?;
    let conn = db_lock(&state)?;
    let meta: JobMeta = job_meta(&conn, &job_id)?
        .ok_or_else(|| ApiError::not_found("job not found"))?;
    if !agent_authorized(&conn, &headers, meta.agent_id.as_deref())? {
        return Err(ApiError::unauthorized("invalid agent token"));
    }
    if meta.status != "dispatched" && meta.status != "approved" {
        return Err(ApiError::conflict("job is not awaiting a result"));
    }
    let status = string_or(data.get("status"), "completed");
    if !matches!(
        status.as_str(),
        "completed" | "success" | "failed" | "refused" | "rolled_back" | "ok"
    ) {
        return Err(ApiError::bad_request("unsupported job result status"));
    }
    let result = data.get("result").cloned().unwrap_or(json!({}));
    let result_json = serde_json::to_string(&result)?;
    conn.execute(
        "UPDATE jobs SET status = ?1, result = ?2, completed_at = ?3 WHERE id = ?4",
        params![status, result_json, now(), job_id],
    )?;
    if result
        .get("snapshot")
        .map(truthy)
        .unwrap_or(false)
    {
        let patch_id = meta
            .patch_id
            .clone()
            .filter(|value| !value.is_empty())
            .or_else(|| get_truthy_string(&result, "patch_id"))
            .unwrap_or_default();
        let method = string_or(result.get("method"), "package_upgrade");
        let snapshot = serde_json::to_string(result.get("snapshot").unwrap())?;
        conn.execute(
            "INSERT INTO applied_patches
                (patch_id, job_id, asset_id, method, status, snapshot, applied_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(patch_id, job_id) DO UPDATE SET
                status = excluded.status,
                snapshot = excluded.snapshot,
                applied_at = excluded.applied_at",
            params![
                patch_id,
                job_id,
                meta.agent_id.clone().unwrap_or_default(),
                method,
                status,
                snapshot,
                now()
            ],
        )?;
    }
    if result.get("upatch_id").map(truthy).unwrap_or(false) {
        update_shirudo_state(
            &conn,
            &job_id,
            meta.agent_id.as_deref().unwrap_or_default(),
            &result,
        )?;
    }
    let mut details = Map::new();
    details.insert("job_id".to_string(), Value::String(job_id));
    details.insert("status".to_string(), Value::String(status));
    details.insert("action".to_string(), Value::String(meta.action.clone()));
    details.insert(
        "approved_by".to_string(),
        json_string(meta.approved_by.clone()),
    );
    merge_json(&mut details, job_meta_actor_fields(&meta));
    audit(&conn, "job_completed", &Value::Object(details))?;
    Ok(Json(json!({"status": "ok"})))
}

pub async fn jobs_list(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    require_api_key(&state.config, &headers)?;
    let conn = db_lock(&state)?;
    let mut jobs = Vec::new();
    {
        let mut stmt = conn.prepare(
            "SELECT * FROM jobs ORDER BY submitted_at DESC LIMIT 100",
        )?;
        let rows = stmt.query_map([], |row| job_dict(row))?;
        for row in rows {
            jobs.push(row?);
        }
    }
    jobs.reverse();
    Ok(Json(json!({"jobs": jobs})))
}

pub async fn mcp_tools(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    require_api_key(&state.config, &headers)?;
    Ok(Json(json!({"tools": tools::tools()})))
}

pub async fn mcp_call(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    principal: Option<Extension<Principal>>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let principal = request_principal(&state.config, &headers, principal)?;
    let data = parse_body(body)?;
    let tool_name = first_string(&data, &["tool"]).unwrap_or_default();
    let tool = tools::find_tool(&tool_name)
        .ok_or_else(|| ApiError::not_found(format!("Unknown tool: {tool_name}")))?;
    require_permission(&principal, tools::required_permission(&tool_name))?;
    let mut arguments = data
        .get("arguments")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    if let Some(key) = tools::missing_required(&tool, &arguments) {
        return Err(ApiError::bad_request(format!(
            "Missing required argument: {key}"
        )));
    }
    let agent_id = first_string(&data, &["agent_id"])
        .or_else(|| map_truthy_string(&arguments, "asset_id"));
    if let Some(agent_id) = agent_id.as_ref() {
        if !arguments.contains_key("asset_id") && !arguments.contains_key("agent_id") {
            arguments.insert(
                "agent_id".to_string(),
                Value::String(agent_id.clone()),
            );
        }
    }
    let mut actor = actor_fields(&data, "ai_agent", "mcp-client");
    // With RBAC enabled the authenticated identity decides whether this is an
    // AI agent; a caller cannot downgrade itself to "human" in the body.
    if !principal.bootstrap {
        actor.requester_type = principal.requester_type().to_string();
        actor.requested_by = principal.id.clone();
    }
    actor.source = get_truthy_string(&data, "source").unwrap_or_else(|| "mcp".to_string());
    match tool_name.as_str() {
        "assess_vulnerabilities" => {
            let asset_id = map_truthy_string(&arguments, "asset_id").or(agent_id.clone());
            let severity = map_truthy_string(&arguments, "severity");
            let payload = assess_value(&state, asset_id, severity)?;
            let mut response = Map::new();
            response.insert("tool".to_string(), Value::String(tool_name));
            response.insert("status".to_string(), Value::String("completed".to_string()));
            response.insert("approval_required".to_string(), Value::Bool(false));
            merge_json(&mut response, payload);
            actor.insert_into(&mut response);
            Ok(Json(Value::Object(response)))
        }
        "shirudo_status" => {
            let target = map_truthy_string(&arguments, "asset_id").or(agent_id.clone());
            let payload = shirudo_status_value(&state, target)?;
            let mut response = Map::new();
            response.insert("tool".to_string(), Value::String(tool_name));
            response.insert("status".to_string(), Value::String("completed".to_string()));
            response.insert("approval_required".to_string(), Value::Bool(false));
            merge_json(&mut response, payload);
            actor.insert_into(&mut response);
            Ok(Json(Value::Object(response)))
        }
        "attest_upatch" => {
            let target = map_truthy_string(&arguments, "asset_id")
                .or(agent_id.clone())
                .ok_or_else(|| ApiError::bad_request("asset_id is required"))?;
            let payload = attestation_value(&state, &target)?;
            let mut response = Map::new();
            response.insert("tool".to_string(), Value::String(tool_name));
            response.insert("approval_required".to_string(), Value::Bool(false));
            merge_json(&mut response, payload);
            actor.insert_into(&mut response);
            Ok(Json(Value::Object(response)))
        }
        "deploy_upatch" => {
            let upatch_id = map_truthy_string(&arguments, "upatch_id").unwrap_or_default();
            let conn = db_lock(&state)?;
            let manifest = upatch_by_id(&conn, &upatch_id)?
                .ok_or_else(|| ApiError::not_found("upatch not found"))?;
            arguments.insert("manifest".to_string(), manifest);
            let queued = queue_tool(&conn, &tool_name, &mut arguments, &actor, "mcp")?
                .ok_or_else(|| ApiError::bad_request("agent not enrolled"))?;
            Ok(Json(queued))
        }
        "apply_patch" => {
            let patch_id = map_truthy_string(&arguments, "patch_id").unwrap_or_default();
            let conn = db_lock(&state)?;
            let patch = patch_by_id(&conn, &patch_id)?
                .ok_or_else(|| ApiError::not_found("patch not found"))?;
            setdefault_string(
                &mut arguments,
                "method",
                recommended_method(&patch).to_string(),
            );
            setdefault_string(
                &mut arguments,
                "package",
                get_truthy_string(&patch, "package").unwrap_or_default(),
            );
            setdefault_string(
                &mut arguments,
                "fixed_version",
                get_truthy_string(&patch, "fixed_version").unwrap_or_default(),
            );
            setdefault_string(
                &mut arguments,
                "cve_id",
                get_truthy_string(&patch, "cve_id").unwrap_or_default(),
            );
            setdefault_string(&mut arguments, "scope", "security".to_string());
            let queued = queue_tool(&conn, &tool_name, &mut arguments, &actor, "mcp")?
                .ok_or_else(|| ApiError::bad_request("agent not enrolled"))?;
            Ok(Json(queued))
        }
        "rollback_patch" => {
            let conn = db_lock(&state)?;
            if !arguments
                .get("snapshot")
                .map(truthy)
                .unwrap_or(false)
            {
                let job_id = map_truthy_string(&arguments, "job_id").unwrap_or_default();
                if !job_id.is_empty() {
                    let source_job: Option<(String, Option<String>, Option<String>, Option<String>, Option<String>)> = conn
                        .query_row(
                            "SELECT status, result, patch_id, agent_id, cve_id FROM jobs WHERE id = ?1",
                            params![job_id],
                            |row| {
                                Ok((
                                    row.get(0)?,
                                    row.get(1)?,
                                    row.get(2)?,
                                    row.get(3)?,
                                    row.get(4)?,
                                ))
                            },
                        )
                        .optional()?;
                    let (status, result, patch_id, agent_id, cve_id) =
                        source_job.ok_or_else(|| ApiError::not_found("source job not found"))?;
                    if status != "completed" && status != "success" {
                        return Err(ApiError::conflict(
                            "source job did not complete successfully",
                        ));
                    }
                    let requested_patch = map_truthy_string(&arguments, "patch_id").unwrap_or_default();
                    if !requested_patch.is_empty() && patch_id.as_deref() != Some(requested_patch.as_str()) {
                        return Err(ApiError::bad_request(
                            "source job does not apply to this patch",
                        ));
                    }
                    let requested_asset = map_truthy_string(&arguments, "asset_id")
                        .or(agent_id.clone())
                        .unwrap_or_default();
                    if !requested_asset.is_empty() && agent_id.as_deref() != Some(requested_asset.as_str()) {
                        return Err(ApiError::bad_request(
                            "source job does not belong to this asset",
                        ));
                    }
                    let result = crate::app::json_load_str(result.as_deref(), json!({}));
                    let snapshot = result.get("snapshot").cloned().unwrap_or(json!({}));
                    if snapshot.as_object().map(|map| map.is_empty()).unwrap_or(true) {
                        return Err(ApiError::bad_request("source job has no rollback snapshot"));
                    }
                    arguments.insert("snapshot".to_string(), snapshot);
                    if let Some(patch_id) = patch_id.filter(|value| !value.is_empty()) {
                        setdefault_string(&mut arguments, "patch_id", patch_id);
                    }
                    if let Some(cve_id) = cve_id.filter(|value| !value.is_empty()) {
                        setdefault_string(&mut arguments, "cve_id", cve_id);
                    }
                }
            }
            if !arguments
                .get("snapshot")
                .map(truthy)
                .unwrap_or(false)
            {
                return Err(ApiError::bad_request(
                    "a completed source job or snapshot is required for rollback",
                ));
            }
            let queued = queue_tool(&conn, &tool_name, &mut arguments, &actor, "mcp")?
                .ok_or_else(|| ApiError::bad_request("agent not enrolled"))?;
            Ok(Json(queued))
        }
        "deploy_agent" => {
            let conn = db_lock(&state)?;
            let outcome = crate::deployments::deploy_by_address(
                &conn,
                &state.config,
                &arguments,
            )?;
            let mut response = Map::new();
            response.insert("tool".to_string(), Value::String(tool_name));
            response.insert("status".to_string(), Value::String("completed".to_string()));
            merge_json(&mut response, outcome);
            actor.insert_into(&mut response);
            Ok(Json(Value::Object(response)))
        }
        "list_users" => {
            let conn = db_lock(&state)?;
            let mut stmt = conn.prepare(
                "SELECT u.user_id, u.username, COALESCE(GROUP_CONCAT(ur.role_id), '')
                 FROM users u LEFT JOIN user_roles ur ON ur.user_id = u.user_id
                 GROUP BY u.user_id ORDER BY u.username",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok(json!({
                    "user_id": row.get::<_, String>(0)?,
                    "username": row.get::<_, String>(1)?,
                    "roles": row.get::<_, String>(2)?,
                }))
            })?;
            let mut users = Vec::new();
            for row in rows {
                users.push(row?);
            }
            let mut response = Map::new();
            response.insert("tool".to_string(), Value::String(tool_name));
            response.insert("status".to_string(), Value::String("completed".to_string()));
            response.insert("users".to_string(), Value::Array(users));
            actor.insert_into(&mut response);
            Ok(Json(Value::Object(response)))
        }
        "create_backup" => {
            let label = map_truthy_string(&arguments, "label").unwrap_or_else(|| "mcp".to_string());
            let conn = db_lock(&state)?;
            let outcome = crate::ops::create_backup(&conn, &label)?;
            let mut response = Map::new();
            response.insert("tool".to_string(), Value::String(tool_name));
            response.insert("status".to_string(), Value::String("completed".to_string()));
            merge_json(&mut response, outcome);
            actor.insert_into(&mut response);
            Ok(Json(Value::Object(response)))
        }
        _ => {
            let conn = db_lock(&state)?;
            let queued = queue_tool(&conn, &tool_name, &mut arguments, &actor, "mcp")?
                .ok_or_else(|| ApiError::bad_request("agent not enrolled"))?;
            Ok(Json(queued))
        }
    }
}

pub async fn mcp_result(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(job_id): Path<String>,
) -> ApiResult<Json<Value>> {
    require_api_key(&state.config, &headers)?;
    let conn = db_lock(&state)?;
    let mut stmt = conn.prepare("SELECT * FROM jobs WHERE id = ?1")?;
    let job = stmt
        .query_row(params![job_id], |row| job_dict(row))
        .optional()?
        .ok_or_else(|| ApiError::not_found("job not found"))?;
    Ok(Json(job))
}

pub async fn assets(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    require_api_key(&state.config, &headers)?;
    let conn = db_lock(&state)?;
    let mut result = Vec::new();
    {
        let mut stmt = conn.prepare(
            "SELECT a.*,
                (SELECT COUNT(*) FROM asset_vulnerabilities av
                 WHERE av.asset_id = a.agent_id AND av.status = 'open') AS vulnerability_count,
                (SELECT COUNT(*) FROM applied_patches ap
                 WHERE ap.asset_id = a.agent_id) AS patch_count
             FROM agents a
             ORDER BY a.last_heartbeat DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            let agent_id: String = row.get("agent_id")?;
            let hostname: String = row.get("hostname")?;
            let vulnerability_count: i64 = row.get("vulnerability_count")?;
            let patch_count: i64 = row.get("patch_count")?;
            let package_count: i64 = row.get("package_count")?;
            Ok(obj(vec![
                ("agent_id", Value::String(agent_id.clone())),
                (
                    "hostname",
                    Value::String(if hostname.is_empty() { agent_id } else { hostname }),
                ),
                ("cpe", Value::String(row.get("cpe")?)),
                ("role", Value::String(row.get("role")?)),
                ("env", Value::String(row.get("env")?)),
                (
                    "last_heartbeat",
                    serde_json::Number::from_f64(row.get("last_heartbeat")?)
                        .map(Value::Number)
                        .unwrap_or(Value::Null),
                ),
                ("vulnerability_count", Value::Number(vulnerability_count.into())),
                ("patch_count", Value::Number(patch_count.into())),
                ("package_count", Value::Number(package_count.into())),
            ]))
        })?;
        for row in rows {
            result.push(row?);
        }
    }
    Ok(Json(json!({"assets": result})))
}

pub async fn asset_vulnerabilities(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(asset_id): Path<String>,
) -> ApiResult<Json<Value>> {
    require_api_key(&state.config, &headers)?;
    let conn = db_lock(&state)?;
    let mut vulnerabilities = Vec::new();
    {
        let mut stmt = conn.prepare(
            "SELECT v.* FROM vulnerabilities v
             JOIN asset_vulnerabilities av ON av.cve_id = v.cve_id
             WHERE av.asset_id = ?1
             ORDER BY v.score DESC, v.cve_id",
        )?;
        let rows = stmt.query_map(params![asset_id], |row| vulnerability_dict(&conn, row))?;
        for row in rows {
            vulnerabilities.push(row?);
        }
    }
    Ok(Json(json!({
        "asset_id": asset_id,
        "vulnerabilities": vulnerabilities
    })))
}

pub async fn vulnerabilities_list(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    require_api_key(&state.config, &headers)?;
    let conn = db_lock(&state)?;
    let mut vulnerabilities = Vec::new();
    {
        let mut stmt = conn.prepare(
            "SELECT * FROM vulnerabilities ORDER BY score DESC, cve_id",
        )?;
        let rows = stmt.query_map([], |row| vulnerability_dict(&conn, row))?;
        for row in rows {
            vulnerabilities.push(row?);
        }
    }
    Ok(Json(json!({"vulnerabilities": vulnerabilities})))
}

pub async fn refresh_vulnerabilities(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    require_api_key(&state.config, &headers)?;
    let data = parse_body(body)?;
    let actor = actor_fields(&data, "human", "operator");
    let outcome = crate::nvd::refresh(&state.config).await?;
    let conn = db_lock(&state)?;
    let timestamp = now();
    for item in &outcome.items {
        let cve_id = get_truthy_string(item, "cve_id").unwrap_or_default();
        if cve_id.is_empty() {
            continue;
        }
        let cpe = get_truthy_string(item, "cpe").unwrap_or_default();
        let severity = get_truthy_string(item, "severity").unwrap_or_else(|| "UNKNOWN".to_string());
        let score = item.get("score").and_then(Value::as_f64).unwrap_or(0.0);
        let description = get_truthy_string(item, "description").unwrap_or_default();
        let published = get_truthy_string(item, "published").unwrap_or_default();
        let source = get_truthy_string(item, "source").unwrap_or_else(|| "nvd".to_string());
        let references = serde_json::to_string(item.get("references").unwrap_or(&json!([])))?;
        conn.execute(
            "INSERT INTO vulnerabilities
                (cve_id, cpe, severity, score, description, published, source, reference_urls, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(cve_id, cpe) DO UPDATE SET
                severity = excluded.severity,
                score = excluded.score,
                description = excluded.description,
                published = excluded.published,
                source = excluded.source,
                reference_urls = excluded.reference_urls,
                updated_at = excluded.updated_at",
            params![
                cve_id,
                cpe,
                severity,
                score,
                description,
                published,
                source,
                references,
                timestamp
            ],
        )?;
    }
    let total: i64 = conn.query_row("SELECT COUNT(*) FROM vulnerabilities", [], |row| row.get(0))?;
    let mut result = Map::new();
    result.insert("refreshed".to_string(), Value::Number(outcome.refreshed.into()));
    result.insert("cves".to_string(), Value::Number(outcome.cves.into()));
    result.insert("total".to_string(), Value::Number(total.into()));
    if outcome.disabled {
        result.insert("disabled".to_string(), Value::Bool(true));
    }
    let mut details = result.clone();
    actor.insert_into(&mut details);
    audit(&conn, "vulnerability_refresh", &Value::Object(details))?;
    Ok(Json(Value::Object(result)))
}

pub async fn patches_list(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    require_api_key(&state.config, &headers)?;
    let conn = db_lock(&state)?;
    let mut patches = Vec::new();
    {
        let mut stmt = conn.prepare(
            "SELECT * FROM patches ORDER BY hot_patch_available DESC, patch_id",
        )?;
        let rows = stmt.query_map([], |row| patch_dict(row))?;
        for row in rows {
            patches.push(row?);
        }
    }
    Ok(Json(json!({"patches": patches})))
}

pub async fn patch_apply(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(patch_id): Path<String>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    require_api_key(&state.config, &headers)?;
    let data = parse_body(body)?;
    let actor = actor_fields(&data, "human", "operator");
    let conn = db_lock(&state)?;
    let patch = patch_by_id(&conn, &patch_id)?
        .ok_or_else(|| ApiError::not_found("patch not found"))?;
    let mut arguments = Map::new();
    arguments.insert(
        "asset_id".to_string(),
        Value::String(get_truthy_string(&data, "asset_id").unwrap_or_default()),
    );
    arguments.insert("patch_id".to_string(), Value::String(patch_id));
    arguments.insert(
        "method".to_string(),
        Value::String(string_or(
            data.get("method"),
            recommended_method(&patch),
        )),
    );
    arguments.insert(
        "package".to_string(),
        Value::String(get_truthy_string(&patch, "package").unwrap_or_default()),
    );
    arguments.insert(
        "fixed_version".to_string(),
        Value::String(get_truthy_string(&patch, "fixed_version").unwrap_or_default()),
    );
    arguments.insert(
        "cve_id".to_string(),
        Value::String(get_truthy_string(&patch, "cve_id").unwrap_or_default()),
    );
    arguments.insert("scope".to_string(), Value::String("security".to_string()));
    let queued = queue_tool(&conn, "apply_patch", &mut arguments, &actor, "console")?
        .ok_or_else(|| ApiError::bad_request("no active agent available"))?;
    Ok(Json(queued))
}

pub async fn patch_rollback(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(patch_id): Path<String>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    require_api_key(&state.config, &headers)?;
    let data = parse_body(body)?;
    let actor = actor_fields(&data, "human", "operator");
    let conn = db_lock(&state)?;
    let mut arguments = Map::new();
    arguments.insert(
        "asset_id".to_string(),
        Value::String(get_truthy_string(&data, "asset_id").unwrap_or_default()),
    );
    arguments.insert("patch_id".to_string(), Value::String(patch_id.clone()));
    let job_id = get_truthy_string(&data, "job_id").unwrap_or_default();
    arguments.insert("job_id".to_string(), Value::String(job_id.clone()));
    let mut snapshot = data
        .get("snapshot")
        .filter(|value| truthy(value))
        .cloned()
        .unwrap_or(json!({}));
    if snapshot.as_object().map(|map| map.is_empty()).unwrap_or(true) && !job_id.is_empty() {
        let source: Option<(String, Option<String>, Option<String>, Option<String>)> = conn
            .query_row(
                "SELECT status, result, patch_id, agent_id FROM jobs WHERE id = ?1",
                params![job_id],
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
        let (source_status, result, source_patch, source_agent) =
            source.ok_or_else(|| ApiError::not_found("source job not found"))?;
        if source_status != "completed" && source_status != "success" {
            return Err(ApiError::conflict(
                "source job did not complete successfully",
            ));
        }
        if source_patch.as_deref() != Some(patch_id.as_str()) {
            return Err(ApiError::bad_request(
                "source job does not apply to this patch",
            ));
        }
        let requested_asset = get_truthy_string(&data, "asset_id").unwrap_or_default();
        if !requested_asset.is_empty() && source_agent.as_deref() != Some(requested_asset.as_str()) {
            return Err(ApiError::bad_request(
                "source job does not belong to this asset",
            ));
        }
        if let Some(result) = result {
            let result = crate::app::json_load_str(Some(&result), json!({}));
            snapshot = result.get("snapshot").cloned().unwrap_or(json!({}));
        }
    }
    if snapshot.as_object().map(|map| map.is_empty()).unwrap_or(true) {
        return Err(ApiError::bad_request(
            "a completed source job or snapshot is required for rollback",
        ));
    }
    arguments.insert("snapshot".to_string(), snapshot);
    let queued = queue_tool(&conn, "rollback_patch", &mut arguments, &actor, "console")?
        .ok_or_else(|| ApiError::bad_request("no active agent available"))?;
    Ok(Json(queued))
}

pub async fn shirudo_upatches(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    require_api_key(&state.config, &headers)?;
    let conn = db_lock(&state)?;
    let mut upatches = Vec::new();
    {
        let mut stmt = conn.prepare("SELECT * FROM shirudo_upatches ORDER BY upatch_id")?;
        let rows = stmt.query_map([], |row| {
            crate::catalog::upatch_dict(row)
        })?;
        for row in rows {
            upatches.push(row?);
        }
    }
    Ok(Json(json!({"upatches": upatches})))
}

pub async fn shirudo_status_endpoint(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    require_api_key(&state.config, &headers)?;
    let asset_id = params
        .get("asset_id")
        .filter(|value| !value.is_empty())
        .cloned();
    Ok(Json(shirudo_status_value(&state, asset_id)?))
}

pub async fn shirudo_attestation(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(asset_id): Path<String>,
) -> ApiResult<Json<Value>> {
    require_api_key(&state.config, &headers)?;
    Ok(Json(attestation_value(&state, &asset_id)?))
}

pub async fn shirudo_deploy(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(upatch_id): Path<String>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    require_api_key(&state.config, &headers)?;
    let data = parse_body(body)?;
    let actor = actor_fields(&data, "human", "operator");
    let conn = db_lock(&state)?;
    let manifest = upatch_by_id(&conn, &upatch_id)?
        .ok_or_else(|| ApiError::not_found("upatch not found"))?;
    let mut arguments = Map::new();
    arguments.insert(
        "asset_id".to_string(),
        Value::String(get_truthy_string(&data, "asset_id").unwrap_or_default()),
    );
    arguments.insert("upatch_id".to_string(), Value::String(upatch_id));
    arguments.insert("manifest".to_string(), manifest);
    let queued = queue_tool(&conn, "deploy_upatch", &mut arguments, &actor, "console")?
        .ok_or_else(|| ApiError::bad_request("no active agent available"))?;
    Ok(Json(queued))
}

pub async fn audit_log(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    require_api_key(&state.config, &headers)?;
    let conn = db_lock(&state)?;
    let mut events = Vec::new();
    {
        let mut stmt = conn.prepare(
            "SELECT event, timestamp, details FROM audit_log ORDER BY id DESC LIMIT 100",
        )?;
        let rows = stmt.query_map([], |row| {
            let event: String = row.get("event")?;
            let timestamp: f64 = row.get("timestamp")?;
            let details: String = row.get("details")?;
            let mut value = Map::new();
            value.insert("event".to_string(), Value::String(event));
            value.insert(
                "timestamp".to_string(),
                serde_json::Number::from_f64(timestamp)
                    .map(Value::Number)
                    .unwrap_or(Value::Null),
            );
            merge_json(
                &mut value,
                crate::app::json_load_str(Some(&details), json!({})),
            );
            Ok(Value::Object(value))
        })?;
        for row in rows {
            events.push(row?);
        }
    }
    events.reverse();
    Ok(Json(json!({"events": events})))
}

pub async fn agents_list(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    require_api_key(&state.config, &headers)?;
    let conn = db_lock(&state)?;
    let mut agents = Map::new();
    {
        let mut stmt = conn.prepare(
            "SELECT agent_id, public_key, env, role, enrolled_at, last_heartbeat,
                    hostname, cpe, package_count
             FROM agents ORDER BY last_heartbeat DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            let agent_id: String = row.get("agent_id")?;
            Ok((
                agent_id.clone(),
                obj(vec![
                    ("public_key", Value::String(row.get("public_key")?)),
                    ("env", Value::String(row.get("env")?)),
                    ("role", Value::String(row.get("role")?)),
                    (
                        "enrolled_at",
                        serde_json::Number::from_f64(row.get("enrolled_at")?)
                            .map(Value::Number)
                            .unwrap_or(Value::Null),
                    ),
                    (
                        "last_heartbeat",
                        serde_json::Number::from_f64(row.get("last_heartbeat")?)
                            .map(Value::Number)
                            .unwrap_or(Value::Null),
                    ),
                    ("hostname", Value::String(row.get("hostname")?)),
                    ("cpe", Value::String(row.get("cpe")?)),
                    (
                        "package_count",
                        Value::Number(row.get::<_, i64>("package_count")?.into()),
                    ),
                ]),
            ))
        })?;
        for row in rows {
            let (agent_id, value) = row?;
            agents.insert(agent_id, value);
        }
    }
    Ok(Json(json!({"agents": agents})))
}
