use crate::app::{json_load_str, json_string, obj, Actor, ApiResult};
use crate::db::audit;
use rusqlite::{params, Connection, OptionalExtension, Result as SqliteResult, Row};
use safe_endpoint_shared::{now, random_hex};
use serde_json::{json, Map, Value};

pub const MUTATING_TOOLS: [&str; 5] = [
    "patch_host",
    "restart_service",
    "apply_patch",
    "rollback_patch",
    "deploy_upatch",
];

#[derive(Clone)]
pub struct JobMeta {
    pub agent_id: Option<String>,
    pub action: String,
    pub status: String,
    pub patch_id: Option<String>,
    pub approved_by: Option<String>,
    pub requested_by: Option<String>,
    pub requester_type: Option<String>,
    pub on_behalf_of: Option<String>,
    pub source: Option<String>,
}

pub fn is_mutating(tool: &str) -> bool {
    MUTATING_TOOLS.contains(&tool)
}

pub fn new_job_id() -> String {
    format!("job-{}", random_hex(6))
}

pub fn job_dict(row: &Row<'_>) -> SqliteResult<Value> {
    let payload: String = row.get("payload")?;
    let result: Option<String> = row.get("result")?;
    let approval_required: i64 = row.get("approval_required")?;
    let submitted_at: f64 = row.get("submitted_at")?;
    let submitted_value = serde_json::Number::from_f64(submitted_at)
        .map(Value::Number)
        .unwrap_or(Value::Null);
    Ok(obj(vec![
        ("id", Value::String(row.get("id")?)),
        ("action", Value::String(row.get("action")?)),
        ("payload", json_load_str(Some(&payload), json!({}))),
        ("agent_id", json_string(row.get("agent_id")?)),
        ("status", Value::String(row.get("status")?)),
        ("submitted_at", submitted_value),
        ("dispatched_at", number_or_null(row.get("dispatched_at")?)),
        ("completed_at", number_or_null(row.get("completed_at")?)),
        (
            "result",
            match result {
                Some(result) if !result.trim().is_empty() => {
                    json_load_str(Some(&result), Value::Null)
                }
                _ => Value::Null,
            },
        ),
        ("approved_by", json_string(row.get("approved_by")?)),
        ("approved_at", number_or_null(row.get("approved_at")?)),
        ("requested_by", json_string(row.get("requested_by")?)),
        ("requester_type", json_string(row.get("requester_type")?)),
        ("on_behalf_of", json_string(row.get("on_behalf_of")?)),
        ("source", json_string(row.get("source")?)),
        ("approval_required", Value::Bool(approval_required != 0)),
        ("patch_id", json_string(row.get("patch_id")?)),
        ("asset_id", json_string(row.get("asset_id")?)),
        ("cve_id", json_string(row.get("cve_id")?)),
    ]))
}

fn number_or_null(value: Option<f64>) -> Value {
    value
        .and_then(|value| serde_json::Number::from_f64(value))
        .map(Value::Number)
        .unwrap_or(Value::Null)
}

pub fn job_meta(conn: &Connection, id: &str) -> ApiResult<Option<JobMeta>> {
    let mut stmt = conn.prepare("SELECT * FROM jobs WHERE id = ?1")?;
    let result = stmt
        .query_row(params![id], |row| {
            Ok(JobMeta {
                agent_id: row.get("agent_id")?,
                action: row.get("action")?,
                status: row.get("status")?,
                patch_id: row.get("patch_id")?,
                approved_by: row.get("approved_by")?,
                requested_by: row.get("requested_by")?,
                requester_type: row.get("requester_type")?,
                on_behalf_of: row.get("on_behalf_of")?,
                source: row.get("source")?,
            })
        })
        .optional()?;
    Ok(result)
}

pub fn job_meta_actor_fields(meta: &JobMeta) -> Value {
    obj(vec![
        ("requested_by", json_string(meta.requested_by.clone())),
        ("requester_type", json_string(meta.requester_type.clone())),
        ("on_behalf_of", json_string(meta.on_behalf_of.clone())),
        ("source", json_string(meta.source.clone())),
    ])
}

pub fn queue_tool(
    conn: &Connection,
    tool: &str,
    arguments: &mut Map<String, Value>,
    actor: &Actor,
    source: &str,
) -> ApiResult<Option<Value>> {
    let explicit_agent_id = arguments
        .get("asset_id")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .or_else(|| {
            arguments
                .get("agent_id")
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty())
        })
        .map(str::to_string);
    let agent = match explicit_agent_id {
        Some(agent_id) => conn
            .query_row(
                "SELECT agent_id, env FROM agents WHERE agent_id = ?1",
                params![agent_id],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()?,
        None => conn
            .query_row(
                "SELECT agent_id, env FROM agents WHERE last_heartbeat >= ?1 ORDER BY last_heartbeat DESC LIMIT 1",
                params![now() - 30.0],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()?,
    };
    let (agent_id, env) = match agent {
        Some(agent) => agent,
        None => return Ok(None),
    };
    let mut catalog_cve = None;
    if let Some(patch_id) = arguments
        .get("patch_id")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
    {
        catalog_cve = conn
            .query_row(
                "SELECT cve_id FROM patches WHERE patch_id = ?1",
                params![patch_id],
                |row| row.get::<_, String>(0),
            )
            .optional()?;
    }
    let cve_id = arguments
        .get("cve_id")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .or(catalog_cve);
    let patch_id = arguments
        .get("patch_id")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    let asset_id = arguments
        .get("asset_id")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| agent_id.clone());
    let requires_approval = is_mutating(tool);
    let status = if requires_approval {
        "awaiting_approval"
    } else {
        "pending"
    };
    let id = new_job_id();
    let submitted_at = now();
    let mut job_actor = actor.clone();
    job_actor.source = source.to_string();
    conn.execute(
        "INSERT INTO jobs (
            id, action, payload, agent_id, status, submitted_at,
            requested_by, requester_type, on_behalf_of, source, approval_required,
            patch_id, asset_id, cve_id
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
        params![
            id,
            tool,
            serde_json::to_string(&Value::Object(arguments.clone()))?,
            agent_id,
            status,
            submitted_at,
            job_actor.requested_by,
            job_actor.requester_type,
            job_actor.on_behalf_of,
            job_actor.source,
            if requires_approval { 1 } else { 0 },
            patch_id,
            asset_id,
            cve_id
        ],
    )?;
    let mut details = Map::new();
    details.insert("job_id".to_string(), Value::String(id.clone()));
    details.insert("agent_id".to_string(), Value::String(agent_id.clone()));
    details.insert("action".to_string(), Value::String(tool.to_string()));
    details.insert("env".to_string(), Value::String(env));
    details.insert("read_only".to_string(), Value::Bool(!requires_approval));
    job_actor.insert_into(&mut details);
    audit(
        conn,
        if requires_approval {
            "job_approval_required"
        } else {
            "job_submitted"
        },
        &Value::Object(details),
    )?;
    let mut response = Map::new();
    response.insert("job_id".to_string(), Value::String(id));
    response.insert("status".to_string(), Value::String(status.to_string()));
    response.insert("agent_id".to_string(), Value::String(agent_id));
    response.insert("requires_approval".to_string(), Value::Bool(requires_approval));
    response.insert("approval_required".to_string(), Value::Bool(requires_approval));
    job_actor.insert_into(&mut response);
    Ok(Some(Value::Object(response)))
}
