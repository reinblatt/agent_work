use crate::catalog::{seed_patches, seed_upatches, seed_vulnerabilities};
use anyhow::Result;
use rusqlite::{params, Connection};
use safe_endpoint_shared::{now, sign_manifest};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::path::Path;
use std::time::Duration;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS agents (
    agent_id TEXT PRIMARY KEY,
    token TEXT NOT NULL,
    public_key TEXT NOT NULL DEFAULT '',
    env TEXT NOT NULL DEFAULT 'staging',
    role TEXT NOT NULL DEFAULT 'endpoint',
    enrolled_at REAL NOT NULL,
    last_heartbeat REAL NOT NULL,
    hostname TEXT NOT NULL DEFAULT '',
    cpe TEXT NOT NULL DEFAULT '',
    inventory TEXT,
    package_count INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS jobs (
    id TEXT PRIMARY KEY,
    action TEXT NOT NULL,
    payload TEXT NOT NULL,
    agent_id TEXT,
    status TEXT NOT NULL,
    submitted_at REAL NOT NULL,
    dispatched_at REAL,
    completed_at REAL,
    result TEXT,
    approved_by TEXT,
    approved_at REAL,
    requested_by TEXT,
    requester_type TEXT,
    on_behalf_of TEXT,
    source TEXT NOT NULL DEFAULT 'operator',
    approval_required INTEGER NOT NULL DEFAULT 0,
    patch_id TEXT,
    asset_id TEXT,
    cve_id TEXT
);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event TEXT NOT NULL,
    timestamp REAL NOT NULL,
    details TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS vulnerabilities (
    cve_id TEXT NOT NULL,
    cpe TEXT NOT NULL,
    severity TEXT NOT NULL,
    score REAL NOT NULL,
    description TEXT NOT NULL,
    published TEXT NOT NULL,
    source TEXT NOT NULL,
    reference_urls TEXT NOT NULL,
    updated_at REAL NOT NULL,
    PRIMARY KEY(cve_id, cpe)
);
CREATE TABLE IF NOT EXISTS patches (
    patch_id TEXT PRIMARY KEY,
    cve_id TEXT NOT NULL,
    cpe TEXT NOT NULL,
    package TEXT NOT NULL,
    fixed_version TEXT NOT NULL,
    hot_patch_available INTEGER NOT NULL,
    reboot_required INTEGER NOT NULL,
    summary TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS asset_vulnerabilities (
    asset_id TEXT NOT NULL,
    cve_id TEXT NOT NULL,
    cpe TEXT NOT NULL,
    first_seen REAL NOT NULL,
    last_seen REAL NOT NULL,
    status TEXT NOT NULL,
    PRIMARY KEY(asset_id, cve_id)
);
CREATE TABLE IF NOT EXISTS applied_patches (
    patch_id TEXT NOT NULL,
    job_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    method TEXT NOT NULL,
    status TEXT NOT NULL,
    snapshot TEXT NOT NULL,
    applied_at REAL NOT NULL,
    PRIMARY KEY(patch_id, job_id)
);
CREATE TABLE IF NOT EXISTS shirudo_upatches (
    upatch_id TEXT PRIMARY KEY,
    cve_id TEXT NOT NULL,
    package TEXT NOT NULL,
    architecture TEXT NOT NULL,
    hook TEXT NOT NULL,
    mitigation TEXT NOT NULL,
    summary TEXT NOT NULL,
    signed_at TEXT NOT NULL,
    signature TEXT NOT NULL,
    manifest TEXT NOT NULL,
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS shirudo_target_state (
    asset_id TEXT PRIMARY KEY,
    enforcement TEXT NOT NULL,
    loaded_upatches TEXT NOT NULL,
    pcr TEXT NOT NULL DEFAULT '',
    tpm_quote TEXT NOT NULL DEFAULT '',
    last_update REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS organizations (
    org_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS roles (
    role_id TEXT PRIMARY KEY,
    role_name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS permissions (
    permission_id TEXT PRIMARY KEY,
    permission_name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS role_permissions (
    role_id TEXT NOT NULL,
    permission_id TEXT NOT NULL,
    PRIMARY KEY(role_id, permission_id)
);
CREATE TABLE IF NOT EXISTS users (
    user_id TEXT PRIMARY KEY,
    username TEXT NOT NULL,
    email TEXT NOT NULL DEFAULT '',
    password_hash TEXT NOT NULL,
    created_at REAL NOT NULL,
    is_active INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS user_roles (
    user_id TEXT NOT NULL,
    role_id TEXT NOT NULL,
    PRIMARY KEY(user_id, role_id)
);
CREATE TABLE IF NOT EXISTS user_organizations (
    user_id TEXT NOT NULL,
    org_id TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'member',
    PRIMARY KEY(user_id, org_id)
);
CREATE TABLE IF NOT EXISTS api_keys (
    key_id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    api_key TEXT NOT NULL,
    name TEXT NOT NULL DEFAULT '',
    scopes TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL,
    expires_at REAL,
    is_active INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS deployment_targets (
    target_id TEXT PRIMARY KEY,
    hostname TEXT NOT NULL,
    address TEXT NOT NULL,
    os_type TEXT NOT NULL DEFAULT 'linux',
    arch TEXT NOT NULL DEFAULT 'x86_64',
    auth_method TEXT NOT NULL DEFAULT 'ssh',
    credentials_ref TEXT NOT NULL DEFAULT '',
    labels TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'unknown',
    last_seen REAL NOT NULL DEFAULT 0,
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS deployments (
    deployment_id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL,
    agent_version TEXT NOT NULL DEFAULT 'latest',
    method TEXT NOT NULL DEFAULT 'ssh',
    status TEXT NOT NULL DEFAULT 'pending',
    log TEXT NOT NULL DEFAULT '',
    requested_by TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL,
    completed_at REAL
);
CREATE INDEX IF NOT EXISTS idx_deployments_target ON deployments(target_id, created_at);
CREATE TABLE IF NOT EXISTS rate_limits (
    key TEXT PRIMARY KEY,
    hits INTEGER NOT NULL,
    window_start REAL NOT NULL
);
";

fn table_columns(conn: &Connection, table: &str) -> Result<HashSet<String>> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let rows = stmt.query_map([], |row| row.get::<_, String>(1))?;
    let mut columns = HashSet::new();
    for row in rows {
        columns.insert(row?);
    }
    Ok(columns)
}

fn migrate(conn: &Connection) -> Result<()> {
    let agent_columns = table_columns(conn, "agents")?;
    for (column, declaration) in [
        ("env", "TEXT NOT NULL DEFAULT 'staging'"),
        ("role", "TEXT NOT NULL DEFAULT 'endpoint'"),
        ("hostname", "TEXT NOT NULL DEFAULT ''"),
        ("cpe", "TEXT NOT NULL DEFAULT ''"),
        ("inventory", "TEXT"),
        ("package_count", "INTEGER NOT NULL DEFAULT 0"),
    ] {
        if !agent_columns.contains(column) {
            conn.execute(
                &format!("ALTER TABLE agents ADD COLUMN {column} {declaration}"),
                [],
            )?;
        }
    }
    let job_columns = table_columns(conn, "jobs")?;
    for (column, declaration) in [
        ("approved_by", "TEXT"),
        ("approved_at", "REAL"),
        ("requested_by", "TEXT"),
        ("requester_type", "TEXT"),
        ("on_behalf_of", "TEXT"),
        ("source", "TEXT NOT NULL DEFAULT 'operator'"),
        ("approval_required", "INTEGER NOT NULL DEFAULT 0"),
        ("patch_id", "TEXT"),
        ("asset_id", "TEXT"),
        ("cve_id", "TEXT"),
    ] {
        if !job_columns.contains(column) {
            conn.execute(
                &format!("ALTER TABLE jobs ADD COLUMN {column} {declaration}"),
                [],
            )?;
        }
    }
    Ok(())
}

fn text(value: &Value, key: &str) -> String {
    value
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string()
}

fn integer(value: &Value, key: &str) -> i64 {
    if value
        .get(key)
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        1
    } else {
        0
    }
}

fn seed_rbac(conn: &Connection, timestamp: f64) -> Result<()> {
    for (org_id, name, description) in [(
        "default",
        "Default Organization",
        "Default tenant created during initialization",
    )] {
        conn.execute(
            "INSERT INTO organizations (org_id, name, description, created_at)
             VALUES (?1, ?2, ?3, ?4) ON CONFLICT(org_id) DO NOTHING",
            params![org_id, name, description, timestamp],
        )?;
    }
    for (role_id, role_name, description) in [
        ("admin", "Administrator", "Full system access"),
        ("operator", "Operator", "Operational and approval access"),
        ("viewer", "Viewer", "Read-only access"),
        ("ai_agent", "AI Agent", "MCP tool execution access"),
    ] {
        conn.execute(
            "INSERT INTO roles (role_id, role_name, description, created_at)
             VALUES (?1, ?2, ?3, ?4) ON CONFLICT(role_id) DO NOTHING",
            params![role_id, role_name, description, timestamp],
        )?;
    }
    let permissions = [
        "agents.read",
        "agents.write",
        "jobs.read",
        "jobs.write",
        "jobs.approve",
        "vulnerabilities.read",
        "vulnerabilities.write",
        "patches.read",
        "patches.write",
        "audit.read",
        "users.read",
        "users.write",
        "deployments.read",
        "deployments.write",
        "mcp.call",
    ];
    for permission_id in permissions {
        conn.execute(
            "INSERT INTO permissions (permission_id, permission_name, description, created_at)
             VALUES (?1, ?2, ?3, ?4) ON CONFLICT(permission_id) DO NOTHING",
            params![permission_id, permission_id, "", timestamp],
        )?;
    }
    let grants: &[(&str, &[&str])] = &[
        ("admin", &permissions),
        (
            "operator",
            &[
                "agents.read",
                "agents.write",
                "jobs.read",
                "jobs.write",
                "jobs.approve",
                "vulnerabilities.read",
                "vulnerabilities.write",
                "patches.read",
                "patches.write",
                "audit.read",
                "deployments.read",
                "deployments.write",
                "mcp.call",
            ],
        ),
        (
            "viewer",
            &[
                "agents.read",
                "jobs.read",
                "vulnerabilities.read",
                "patches.read",
                "audit.read",
                "deployments.read",
            ],
        ),
        (
            "ai_agent",
            &[
                "agents.read",
                "jobs.read",
                "jobs.write",
                "vulnerabilities.read",
                "patches.read",
                "mcp.call",
            ],
        ),
    ];
    for (role_id, granted) in grants {
        for permission_id in *granted {
            conn.execute(
                "INSERT INTO role_permissions (role_id, permission_id)
                 VALUES (?1, ?2) ON CONFLICT(role_id, permission_id) DO NOTHING",
                params![role_id, permission_id],
            )?;
        }
    }
    Ok(())
}

fn seed(conn: &Connection) -> Result<()> {
    let timestamp = now();
    seed_rbac(conn, timestamp)?;
    for item in seed_vulnerabilities() {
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
                text(&item, "cve_id"),
                text(&item, "cpe"),
                text(&item, "severity"),
                item.get("score").and_then(Value::as_f64).unwrap_or(0.0),
                text(&item, "description"),
                text(&item, "published"),
                text(&item, "source"),
                references,
                timestamp
            ],
        )?;
    }
    for patch in seed_patches() {
        conn.execute(
            "INSERT INTO patches
                (patch_id, cve_id, cpe, package, fixed_version, hot_patch_available, reboot_required, summary)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(patch_id) DO UPDATE SET
                cve_id = excluded.cve_id,
                cpe = excluded.cpe,
                package = excluded.package,
                fixed_version = excluded.fixed_version,
                hot_patch_available = excluded.hot_patch_available,
                reboot_required = excluded.reboot_required,
                summary = excluded.summary",
            params![
                text(&patch, "patch_id"),
                text(&patch, "cve_id"),
                text(&patch, "cpe"),
                text(&patch, "package"),
                text(&patch, "fixed_version"),
                integer(&patch, "hot_patch_available"),
                integer(&patch, "reboot_required"),
                text(&patch, "summary")
            ],
        )?;
    }
    for item in seed_upatches() {
        let manifest = sign_manifest(&item)?;
        let manifest_json = serde_json::to_string(&manifest)?;
        conn.execute(
            "INSERT INTO shirudo_upatches
                (upatch_id, cve_id, package, architecture, hook, mitigation, summary,
                 signed_at, signature, manifest, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(upatch_id) DO UPDATE SET
                cve_id = excluded.cve_id,
                package = excluded.package,
                architecture = excluded.architecture,
                hook = excluded.hook,
                mitigation = excluded.mitigation,
                summary = excluded.summary,
                signed_at = excluded.signed_at,
                signature = excluded.signature,
                manifest = excluded.manifest,
                created_at = excluded.created_at",
            params![
                text(&manifest, "upatch_id"),
                text(&manifest, "cve_id"),
                text(&manifest, "package"),
                text(&manifest, "architecture"),
                text(&manifest, "hook"),
                text(&manifest, "mitigation"),
                text(&manifest, "summary"),
                text(&manifest, "signed_at"),
                text(&manifest, "signature"),
                manifest_json,
                timestamp
            ],
        )?;
    }
    Ok(())
}

pub fn open_and_init(db_path: &str) -> Result<Connection> {
    if let Some(parent) = Path::new(db_path).parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let conn = Connection::open(db_path)?;
    conn.busy_timeout(Duration::from_secs(10))?;
    conn.execute_batch(SCHEMA)?;
    migrate(&conn)?;
    conn.execute_batch(
        "CREATE INDEX IF NOT EXISTS idx_jobs_agent_status ON jobs(agent_id, status);
         CREATE INDEX IF NOT EXISTS idx_jobs_status_submitted ON jobs(status, submitted_at);
         CREATE INDEX IF NOT EXISTS idx_asset_vulns_asset ON asset_vulnerabilities(asset_id);
         CREATE INDEX IF NOT EXISTS idx_applied_patches_asset ON applied_patches(asset_id);
         CREATE INDEX IF NOT EXISTS idx_audit_log_timestamp ON audit_log(timestamp);
         CREATE INDEX IF NOT EXISTS idx_api_keys_key ON api_keys(api_key);
         CREATE INDEX IF NOT EXISTS idx_user_roles_user ON user_roles(user_id);",
    )?;
    seed(&conn)?;
    Ok(conn)
}

pub fn audit(conn: &Connection, event: &str, details: &Value) -> Result<()> {
    let details_json = serde_json::to_string(details)?;
    conn.execute(
        "INSERT INTO audit_log (event, timestamp, details) VALUES (?1, ?2, ?3)",
        params![event, now(), details_json],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use safe_endpoint_shared::random_hex;

    #[test]
    fn initializes_rbac_seed_data() {
        let directory = std::env::temp_dir().join(format!("safe-endpoint-rbac-{}", random_hex(6)));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("controlplane.db");
        let conn = open_and_init(path.to_str().unwrap()).unwrap();
        let roles: i64 = conn.query_row("SELECT COUNT(*) FROM roles", [], |row| row.get(0)).unwrap();
        let permissions: i64 = conn
            .query_row("SELECT COUNT(*) FROM permissions", [], |row| row.get(0))
            .unwrap();
        let admin_permissions: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM role_permissions WHERE role_id = 'admin'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(roles >= 4);
        assert!(permissions >= 15);
        assert_eq!(admin_permissions, permissions);
        std::fs::remove_dir_all(&directory).ok();
    }

    #[test]
    fn audit_writes_events() {
        let directory = std::env::temp_dir().join(format!("safe-endpoint-audit-{}", random_hex(6)));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("controlplane.db");
        let conn = open_and_init(path.to_str().unwrap()).unwrap();
        audit(&conn, "test_event", &json!({"ok": true})).unwrap();
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM audit_log WHERE event = 'test_event'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, 1);
        std::fs::remove_dir_all(&directory).ok();
    }
}
