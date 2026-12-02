use crate::app::{db_lock, get_truthy_string, parse_body, require_api_key, ApiError, ApiResult, AppState};
use crate::db::audit;
use axum::{body::Bytes, extract::State, http::HeaderMap, response::{IntoResponse, Response}, Json};
use rusqlite::Connection;
use safe_endpoint_shared::{env_or, now};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::Path;
use std::sync::Arc;

pub const BACKUP_TABLES: [&str; 19] = [
    "agents",
    "jobs",
    "audit_log",
    "vulnerabilities",
    "patches",
    "asset_vulnerabilities",
    "applied_patches",
    "shirudo_upatches",
    "shirudo_target_state",
    "organizations",
    "roles",
    "permissions",
    "role_permissions",
    "users",
    "user_roles",
    "user_organizations",
    "api_keys",
    "deployment_targets",
    "deployments",
];

pub async fn health_ready(State(state): State<Arc<AppState>>) -> ApiResult<Json<Value>> {
    let conn = db_lock(&state)?;
    let agents: i64 = conn.query_row("SELECT COUNT(*) FROM agents", [], |row| row.get(0))?;
    Ok(Json(json!({
        "status": "ready",
        "agents": agents,
        "time": now()
    })))
}

fn metric_lines(conn: &Connection) -> ApiResult<Vec<String>> {
    let mut counts: BTreeMap<&str, i64> = BTreeMap::new();
    for (name, table) in [
        ("agents", "agents"),
        ("jobs", "jobs"),
        ("vulnerabilities", "vulnerabilities"),
        ("patches", "patches"),
        ("assets_vulnerabilities", "asset_vulnerabilities"),
        ("applied_patches", "applied_patches"),
        ("audit_events", "audit_log"),
        ("users", "users"),
        ("api_keys", "api_keys"),
        ("deployments", "deployments"),
    ] {
        let sql = format!("SELECT COUNT(*) FROM {}", table);
        let count: i64 = conn.query_row(&sql, [], |row| row.get(0))?;
        counts.insert(name, count);
    }
    let mut lines = vec!["# HELP safe_endpoint_records Number of records by table.".to_string()];
    lines.push("# TYPE safe_endpoint_records gauge".to_string());
    for (name, count) in counts {
        lines.push(format!("safe_endpoint_records{{table=\"{}\"}} {}", name, count));
    }
    Ok(lines)
}

pub async fn metrics(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    require_api_key(&state.config, &headers)?;
    let conn = db_lock(&state)?;
    let body = metric_lines(&conn)?.join("\n") + "\n";
    Ok((
        [(axum::http::header::CONTENT_TYPE, "text/plain; version=0.0.4")],
        body,
    )
        .into_response())
}

fn backup_dir() -> String {
    env_or("BACKUP_DIR", "/app/control-plane/data/backups")
}

fn dump_tables(conn: &Connection) -> ApiResult<Value> {
    let mut dump = serde_json::Map::new();
    dump.insert("created_at".to_string(), json!(now()));
    dump.insert("version".to_string(), json!(1));
    for table in BACKUP_TABLES {
        let sql = format!("SELECT * FROM {}", table);
        let mut stmt = conn.prepare(&sql)?;
        let columns: Vec<String> = stmt
            .column_names()
            .into_iter()
            .map(str::to_string)
            .collect();
        let rows = stmt.query_map([], |row| {
            let mut object = serde_json::Map::new();
            for (index, column) in columns.iter().enumerate() {
                let value: Value = match row.get_ref(index)? {
                    rusqlite::types::ValueRef::Null => Value::Null,
                    rusqlite::types::ValueRef::Integer(value) => json!(value),
                    rusqlite::types::ValueRef::Real(value) => json!(value),
                    rusqlite::types::ValueRef::Text(value) => {
                        json!(String::from_utf8_lossy(value).to_string())
                    }
                    rusqlite::types::ValueRef::Blob(value) => json!(value),
                };
                object.insert(column.clone(), value);
            }
            Ok(Value::Object(object))
        })?;
        let mut records = Vec::new();
        for row in rows {
            records.push(row?);
        }
        dump.insert(table.to_string(), json!(records));
    }
    Ok(Value::Object(dump))
}

fn sanitize_label(label: &str) -> String {
    let cleaned: String = label
        .chars()
        .filter(|character| character.is_ascii_alphanumeric() || *character == '-' || *character == '_')
        .take(64)
        .collect();
    if cleaned.is_empty() {
        "manual".to_string()
    } else {
        cleaned
    }
}

fn table_columns(conn: &Connection, table: &str) -> ApiResult<HashSet<String>> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let rows = stmt.query_map([], |row| row.get::<_, String>(1))?;
    let mut columns = HashSet::new();
    for row in rows {
        columns.insert(row?);
    }
    Ok(columns)
}

pub fn create_backup(conn: &Connection, label: &str) -> ApiResult<Value> {
    let dump = dump_tables(conn)?;
    let directory = backup_dir();
    fs::create_dir_all(&directory).map_err(|error| ApiError::internal(error.to_string()))?;
    let label = sanitize_label(label);
    let filename = format!("backup-{}-{}.json", label, now() as i64);
    let path = Path::new(&directory).join(&filename);
    let contents = serde_json::to_string_pretty(&dump)?;
    fs::write(&path, contents).map_err(|error| ApiError::internal(error.to_string()))?;
    let mut details = serde_json::Map::new();
    details.insert("filename".to_string(), json!(filename));
    audit(conn, "backup_created", &Value::Object(details))?;
    Ok(json!({"backup": filename, "path": path.to_string_lossy()}))
}

pub async fn backup(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    require_api_key(&state.config, &headers)?;
    let data = parse_body(body)?;
    let label = get_truthy_string(&data, "label").unwrap_or_else(|| "manual".to_string());
    let conn = db_lock(&state)?;
    Ok(Json(create_backup(&conn, &label)?))
}

pub async fn restore(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    require_api_key(&state.config, &headers)?;
    let data = parse_body(body)?;
    let filename = get_truthy_string(&data, "backup")
        .ok_or_else(|| ApiError::bad_request("backup filename required"))?;
    if filename.contains("..") || filename.contains('/') || filename.contains('\\') {
        return Err(ApiError::bad_request("invalid backup filename"));
    }
    let path = Path::new(&backup_dir()).join(&filename);
    let contents = fs::read_to_string(&path)
        .map_err(|error| ApiError::not_found(format!("backup not found: {}", error)))?;
    let dump: Value = serde_json::from_str(&contents)?;
    let conn = db_lock(&state)?;
    let mut restored = 0usize;
    if let Some(object) = dump.as_object() {
        for (table, records) in object {
            let rows = match records.as_array() {
                Some(rows) => rows,
                None => continue,
            };
            if !BACKUP_TABLES.contains(&table.as_str()) {
                return Err(ApiError::bad_request(format!(
                    "unsupported backup table: {table}"
                )));
            }
            if rows.is_empty() {
                continue;
            }
            let allowed_columns = table_columns(&conn, table)?;
            let columns: Vec<String> = rows[0]
                .as_object()
                .map(|object| {
                    object
                        .keys()
                        .filter(|column| allowed_columns.contains(*column))
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();
            if columns.is_empty() {
                continue;
            }
            let marks = (1..=columns.len())
                .map(|index| format!("?{}", index))
                .collect::<Vec<_>>()
                .join(", ");
            let sql = format!(
                "INSERT OR REPLACE INTO {} ({}) VALUES ({})",
                table,
                columns.join(", "),
                marks
            );
            for row in rows {
                let mut stmt = conn.prepare(&sql)?;
                let values: Vec<Value> = columns
                    .iter()
                    .map(|column| row.get(column).cloned().unwrap_or(Value::Null))
                    .collect();
                stmt.execute(rusqlite::params_from_iter(values.iter().map(json_to_sql)))?;
                restored += 1;
            }
        }
    }
    let mut details = serde_json::Map::new();
    details.insert("backup".to_string(), json!(filename));
    details.insert("records".to_string(), json!(restored));
    audit(&conn, "backup_restored", &Value::Object(details))?;
    Ok(Json(json!({"restored": restored})))
}

fn json_to_sql(value: &Value) -> rusqlite::types::Value {
    match value {
        Value::Null => rusqlite::types::Value::Null,
        Value::Bool(value) => rusqlite::types::Value::Integer(if *value { 1 } else { 0 }),
        Value::Number(value) => {
            if let Some(integer) = value.as_i64() {
                rusqlite::types::Value::Integer(integer)
            } else {
                rusqlite::types::Value::Real(value.as_f64().unwrap_or(0.0))
            }
        }
        Value::String(value) => rusqlite::types::Value::Text(value.clone()),
        Value::Array(_) | Value::Object(_) => {
            rusqlite::types::Value::Text(value.to_string())
        }
    }
}
