use crate::app::{json_load_str, obj, ApiResult};
use rusqlite::{params, Connection, OptionalExtension, Result as SqliteResult, Row};
use serde_json::{json, Value};

pub const SEED_CPES: [&str; 3] = [
    "cpe:2.3:o:canonical:ubuntu_linux:24.04:*:*::*:*:*:*",
    "cpe:2.3:o:debian:debian_linux:12:*:*::*:*:*:*",
    "cpe:2.3:a:safe-endpoint-lab:safe-endpoint-lab-patch:1.0:*:*:*:*:*:*:*",
];

pub fn seed_vulnerabilities() -> Vec<Value> {
    vec![
        json!({
            "cve_id": "CVE-2024-3094",
            "cpe": SEED_CPES[0],
            "severity": "CRITICAL",
            "score": 10.0,
            "description": "Malicious code in xz Utils build artifacts could allow remote code execution.",
            "published": "2024-03-29T00:00:00.000",
            "source": "seed-catalog",
            "references": []
        }),
        json!({
            "cve_id": "CVE-2023-4863",
            "cpe": SEED_CPES[1],
            "severity": "HIGH",
            "score": 8.8,
            "description": "Heap buffer overflow in libwebp could allow arbitrary code execution.",
            "published": "2023-09-12T00:00:00.000",
            "source": "seed-catalog",
            "references": []
        }),
        json!({
            "cve_id": "CVE-2024-6387",
            "cpe": SEED_CPES[2],
            "severity": "HIGH",
            "score": 8.1,
            "description": "Race condition in OpenSSH server could allow unauthenticated remote code execution.",
            "published": "2024-07-01T00:00:00.000",
            "source": "seed-catalog",
            "references": []
        }),
    ]
}

pub fn seed_patches() -> Vec<Value> {
    vec![
        json!({
            "patch_id": "PATCH-UBUNTU-2404-001",
            "cve_id": "CVE-2024-3094",
            "cpe": SEED_CPES[0],
            "package": "xz-utils",
            "fixed_version": "5.6.1-3ubuntu1",
            "hot_patch_available": true,
            "reboot_required": false,
            "summary": "Lab hot patch for xz-utils until the fixed Ubuntu 24.04 package is available."
        }),
        json!({
            "patch_id": "PATCH-DEBIAN-12-001",
            "cve_id": "CVE-2023-4863",
            "cpe": SEED_CPES[1],
            "package": "libwebp7",
            "fixed_version": "1.2.4-1",
            "hot_patch_available": false,
            "reboot_required": false,
            "summary": "Upgrade libwebp7 to the fixed Debian 12 package version."
        }),
        json!({
            "patch_id": "PATCH-LAB-PATCH-001",
            "cve_id": "CVE-2024-6387",
            "cpe": SEED_CPES[2],
            "package": "safe-endpoint-lab-patch",
            "fixed_version": "2.0",
            "hot_patch_available": true,
            "reboot_required": false,
            "summary": "Apply hot patch for safe-endpoint-lab-patch 1.0 to 2.0 without reboot."
        }),
    ]
}

pub fn seed_upatches() -> Vec<Value> {
    vec![
        json!({
            "upatch_id": "UPATCH-XZ-3094",
            "cve_id": "CVE-2024-3094",
            "package": "xz-utils",
            "architecture": "x86_64",
            "hook": "security_file_open",
            "mitigation": "Block execution of tampered xz backend symbols",
            "summary": "Deny malicious xz symbol resolution at file open",
            "signed_at": "2026-01-01T00:00:00Z"
        }),
        json!({
            "upatch_id": "UPATCH-SSH-6387",
            "cve_id": "CVE-2024-6387",
            "package": "openssh-server",
            "architecture": "x86_64",
            "hook": "bpf_prog_type_socket",
            "mitigation": "Rate-limit pre-auth socket handlers",
            "summary": "Mitigate unauthenticated SSH race condition",
            "signed_at": "2026-01-01T00:00:00Z"
        }),
    ]
}

pub fn recommended_method(patch: &Value) -> &'static str {
    let hot = patch.get("hot_patch_available").and_then(Value::as_bool).unwrap_or(false);
    let reboot = patch.get("reboot_required").and_then(Value::as_bool).unwrap_or(false);
    if hot && !reboot {
        "hot_patch"
    } else {
        "package_upgrade"
    }
}

pub fn patch_dict(row: &Row<'_>) -> SqliteResult<Value> {
    let hot: i64 = row.get("hot_patch_available")?;
    let reboot: i64 = row.get("reboot_required")?;
    let patch = obj(vec![
        ("patch_id", Value::String(row.get("patch_id")?)),
        ("cve_id", Value::String(row.get("cve_id")?)),
        ("cpe", Value::String(row.get("cpe")?)),
        ("package", Value::String(row.get("package")?)),
        ("fixed_version", Value::String(row.get("fixed_version")?)),
        ("hot_patch_available", Value::Bool(hot != 0)),
        ("reboot_required", Value::Bool(reboot != 0)),
        ("summary", Value::String(row.get("summary")?)),
    ]);
    let method = recommended_method(&patch);
    if let Value::Object(mut map) = patch {
        map.insert("method".to_string(), Value::String(method.to_string()));
        Ok(Value::Object(map))
    } else {
        unreachable!()
    }
}

pub fn patch_by_id(conn: &Connection, patch_id: &str) -> ApiResult<Option<Value>> {
    let mut stmt = conn.prepare("SELECT * FROM patches WHERE patch_id = ?1")?;
    let result = stmt
        .query_row(params![patch_id], |row| patch_dict(row))
        .optional()?;
    Ok(result)
}

pub fn upatch_dict(row: &Row<'_>) -> SqliteResult<Value> {
    let manifest: Option<String> = row.get("manifest")?;
    let manifest = json_load_str(manifest.as_deref(), json!({}));
    if manifest.is_object() && manifest.as_object().map(|map| !map.is_empty()).unwrap_or(false) {
        return Ok(manifest);
    }
    Ok(obj(vec![
        ("upatch_id", Value::String(row.get("upatch_id")?)),
        ("cve_id", Value::String(row.get("cve_id")?)),
        ("package", Value::String(row.get("package")?)),
        ("architecture", Value::String(row.get("architecture")?)),
        ("hook", Value::String(row.get("hook")?)),
        ("mitigation", Value::String(row.get("mitigation")?)),
        ("summary", Value::String(row.get("summary")?)),
        ("signed_at", Value::String(row.get("signed_at")?)),
        ("signature", Value::String(row.get("signature")?)),
    ]))
}

pub fn upatch_by_id(conn: &Connection, upatch_id: &str) -> ApiResult<Option<Value>> {
    let mut stmt = conn.prepare("SELECT * FROM shirudo_upatches WHERE upatch_id = ?1")?;
    let result = stmt
        .query_row(params![upatch_id], |row| upatch_dict(row))
        .optional()?;
    Ok(result)
}

pub fn vulnerability_dict(conn: &Connection, row: &Row<'_>) -> SqliteResult<Value> {
    let cve_id: String = row.get("cve_id")?;
    let references: String = row.get("reference_urls")?;
    let score: f64 = row.get("score")?;
    let score_value = serde_json::Number::from_f64(score)
        .map(Value::Number)
        .unwrap_or(Value::Null);
    let mut assets = Vec::new();
    {
        let mut stmt = conn.prepare(
            "SELECT asset_id FROM asset_vulnerabilities WHERE cve_id = ?1 ORDER BY asset_id",
        )?;
        let rows = stmt.query_map(params![cve_id], |row| row.get::<_, String>(0))?;
        for asset in rows {
            assets.push(Value::String(asset?));
        }
    }
    let recommended = {
        let mut stmt = conn.prepare(
            "SELECT * FROM patches WHERE cve_id = ?1 ORDER BY hot_patch_available DESC, reboot_required ASC, patch_id LIMIT 1",
        )?;
        let result = stmt.query_row(params![cve_id], |row| patch_dict(row)).optional()?;
        result.unwrap_or(Value::Null)
    };
    Ok(obj(vec![
        ("cve_id", Value::String(cve_id)),
        ("cpe", Value::String(row.get("cpe")?)),
        ("severity", Value::String(row.get("severity")?)),
        ("score", score_value),
        ("description", Value::String(row.get("description")?)),
        ("published", Value::String(row.get("published")?)),
        ("source", Value::String(row.get("source")?)),
        ("references", json_load_str(Some(&references), json!([]))),
        ("assets", Value::Array(assets)),
        ("recommended_patch", recommended),
    ]))
}
