use crate::app::{first_value, truthy, value_to_string};
use anyhow::Result;
use rusqlite::{params, Connection};
use serde_json::Value;

#[derive(Default, Clone)]
pub struct NormalizedInventory {
    pub hostname: String,
    pub os_cpe: String,
    pub cpes: Vec<String>,
    pub package_count: usize,
}

fn installed_entries(inventory: &Value) -> Vec<&Value> {
    inventory
        .get("packages")
        .and_then(Value::as_object)
        .and_then(|packages| packages.get("installed"))
        .and_then(Value::as_array)
        .map(|entries| entries.iter().collect())
        .unwrap_or_default()
}

fn package_name_version(entry: &Value) -> (String, String) {
    if let Some(object) = entry.as_object() {
        let name = object
            .get("name")
            .filter(|value| truthy(value))
            .or_else(|| object.get("package").filter(|value| truthy(value)))
            .map(value_to_string)
            .unwrap_or_default()
            .trim()
            .to_string();
        let version = object
            .get("version")
            .filter(|value| truthy(value))
            .map(value_to_string)
            .unwrap_or_default()
            .trim()
            .to_string();
        (name, version)
    } else if let Some(text) = entry.as_str() {
        let mut parts = text.split_whitespace();
        let name = parts.next().unwrap_or_default().trim().to_string();
        let version = parts.collect::<Vec<&str>>().join(" ").trim().to_string();
        (name, version)
    } else {
        (String::new(), String::new())
    }
}

fn os_cpe(inventory: &Value) -> String {
    let distro = match inventory.get("distro").and_then(Value::as_object) {
        Some(distro) => distro,
        None => return String::new(),
    };
    let distro_id = distro
        .get("id")
        .filter(|value| truthy(value))
        .map(value_to_string)
        .unwrap_or_default()
        .trim()
        .to_lowercase();
    let version = distro
        .get("version")
        .filter(|value| truthy(value))
        .map(value_to_string)
        .unwrap_or_default()
        .trim()
        .to_string();
    if distro_id.is_empty() || version.is_empty() {
        return String::new();
    }
    let (vendor, product) = match distro_id.as_str() {
        "ubuntu" => ("canonical", "ubuntu_linux"),
        "debian" => ("debian", "debian_linux"),
        "rhel" => ("redhat", "redhat_enterprise_linux"),
        "centos" => ("centos", "centos_linux"),
        _ => (distro_id.as_str(), distro_id.as_str()),
    };
    format!("cpe:2.3:o:{vendor}:{product}:{version}:*:*::*:*:*:*")
}

fn is_os_cpe(cpe: &str) -> bool {
    let parts: Vec<&str> = cpe.split(':').collect();
    parts.len() >= 3 && parts[0] == "cpe" && parts[2] == "o"
}

pub fn normalize(inventory: Option<&Value>) -> NormalizedInventory {
    let inventory = match inventory.filter(|value| value.is_object()) {
        Some(inventory) => inventory,
        None => return NormalizedInventory::default(),
    };
    let hostname = first_value(inventory, &["hostname", "host"])
        .map(value_to_string)
        .or_else(|| {
            inventory
                .get("platform")
                .and_then(Value::as_object)
                .and_then(|platform| platform.get("hostname"))
                .filter(|value| truthy(value))
                .map(value_to_string)
        })
        .unwrap_or_default();
    let mut cpes = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut add = |cpe: String| {
        if !cpe.is_empty() && seen.insert(cpe.clone()) {
            cpes.push(cpe);
        }
    };
    let os = os_cpe(inventory);
    if !os.is_empty() {
        add(os);
    }
    let installed = installed_entries(inventory);
    for entry in &installed {
        let (name, version) = package_name_version(entry);
        if name.is_empty() {
            continue;
        }
        if name == "safe-endpoint-lab-patch" && version == "1.0" {
            add(crate::catalog::SEED_CPES[2].to_string());
            continue;
        }
        let cpe_version = if version.is_empty() { "*" } else { &version };
        add(format!(
            "cpe:2.3:a:{name}:{name}:{cpe_version}:*:*:*:*:*:*:*"
        ));
    }
    let os_cpe_value = cpes
        .iter()
        .find(|cpe| is_os_cpe(cpe))
        .cloned()
        .unwrap_or_default();
    NormalizedInventory {
        hostname,
        os_cpe: os_cpe_value,
        cpes,
        package_count: installed.len(),
    }
}

pub fn cpe_matches(candidate: &str, target: &str) -> bool {
    if candidate.is_empty() || target.is_empty() {
        return false;
    }
    if candidate == target {
        return true;
    }
    let candidate_parts: Vec<&str> = candidate.split(':').collect();
    let target_parts: Vec<&str> = target.split(':').collect();
    if candidate_parts.len() < 6 || target_parts.len() < 6 {
        return false;
    }
    if candidate_parts[..5] != target_parts[..5] {
        return false;
    }
    candidate_parts[5] == "*" || target_parts[5] == "*"
}

pub fn sync_asset_vulnerabilities(
    conn: &Connection,
    asset_id: &str,
    cpes: &[String],
) -> Result<()> {
    let mut vulnerabilities = Vec::new();
    {
        let mut stmt = conn.prepare("SELECT cve_id, cpe FROM vulnerabilities")?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        for row in rows {
            vulnerabilities.push(row?);
        }
    }
    let timestamp = safe_endpoint_shared::now();
    for (cve_id, vulnerability_cpe) in vulnerabilities {
        if !cpes
            .iter()
            .any(|cpe| cpe_matches(&vulnerability_cpe, cpe))
        {
            continue;
        }
        conn.execute(
            "INSERT INTO asset_vulnerabilities
                (asset_id, cve_id, cpe, first_seen, last_seen, status)
             VALUES (?1, ?2, ?3, ?4, ?5, 'open')
             ON CONFLICT(asset_id, cve_id) DO UPDATE SET
                cpe = excluded.cpe,
                last_seen = excluded.last_seen,
                status = 'open'",
            params![asset_id, cve_id, vulnerability_cpe, timestamp, timestamp],
        )?;
    }
    Ok(())
}
