use serde_json::{json, Value};
use std::sync::OnceLock;

static TOOL_CATALOG: OnceLock<Vec<Value>> = OnceLock::new();

pub fn tools() -> &'static [Value] {
    TOOL_CATALOG.get_or_init(|| {
        vec![
        json!({
            "name": "diagnose_host",
            "description": "Collect read-only host evidence: service status, resources, recent changes.",
            "input_schema": {
                "type": "object",
                "properties": {
                    "symptom": {
                        "type": "string",
                        "description": "Optional symptom description to focus on."
                    }
                },
                "required": []
            },
            "read_only": true
        }),
        json!({
            "name": "patch_host",
            "description": "Apply security updates with automatic rollback on failure.",
            "input_schema": {
                "type": "object",
                "properties": {
                    "scope": {"type": "string", "enum": ["security", "all"]},
                    "window": {"type": "string"}
                },
                "required": ["scope"]
            },
            "read_only": false
        }),
        json!({
            "name": "restart_service",
            "description": "Restart a single named service. Only allowlisted services are permitted.",
            "input_schema": {
                "type": "object",
                "properties": {"service_name": {"type": "string"}},
                "required": ["service_name"]
            },
            "read_only": false
        }),
        json!({
            "name": "fetch_file",
            "description": "Read a single allowlisted file from the host.",
            "input_schema": {
                "type": "object",
                "properties": {"path": {"type": "string"}},
                "required": ["path"]
            },
            "read_only": true
        }),
        json!({
            "name": "assess_vulnerabilities",
            "description": "Assess NVD-backed vulnerabilities for an asset and recommend patches.",
            "input_schema": {
                "type": "object",
                "properties": {
                    "asset_id": {"type": "string"},
                    "severity": {"type": "string"}
                },
                "required": []
            },
            "read_only": true
        }),
        json!({
            "name": "apply_patch",
            "description": "Apply a catalog patch to an asset, preferring hot patch when no reboot is needed.",
            "input_schema": {
                "type": "object",
                "properties": {
                    "asset_id": {"type": "string"},
                    "patch_id": {"type": "string"}
                },
                "required": ["asset_id", "patch_id"]
            },
            "read_only": false
        }),
        json!({
            "name": "rollback_patch",
            "description": "Roll back a previously applied patch on an asset.",
            "input_schema": {
                "type": "object",
                "properties": {
                    "asset_id": {"type": "string"},
                    "patch_id": {"type": "string"},
                    "job_id": {"type": "string"}
                },
                "required": ["asset_id"]
            },
            "read_only": false
        }),
        json!({
            "name": "shirudo_status",
            "description": "Read simulated Shirudo enforcement state and loaded upatches for an asset.",
            "input_schema": {
                "type": "object",
                "properties": {"asset_id": {"type": "string"}},
                "required": []
            },
            "read_only": true
        }),
        json!({
            "name": "deploy_upatch",
            "description": "Deploy a signed Shirudo upatch to a target after approval.",
            "input_schema": {
                "type": "object",
                "properties": {
                    "asset_id": {"type": "string"},
                    "upatch_id": {"type": "string"}
                },
                "required": ["asset_id", "upatch_id"]
            },
            "read_only": false
        }),
        json!({
            "name": "attest_upatch",
            "description": "Read simulated TPM-signed attestation evidence for an asset.",
            "input_schema": {
                "type": "object",
                "properties": {"asset_id": {"type": "string"}},
                "required": []
            },
            "read_only": true
        }),
        json!({
            "name": "deploy_agent",
            "description": "Deploy the endpoint agent to a remote VM over SSH.",
            "input_schema": {
                "type": "object",
                "properties": {
                    "address": {"type": "string"},
                    "user": {"type": "string"},
                    "key_path": {"type": "string"},
                    "agent_id": {"type": "string"},
                    "dry_run": {"type": "boolean"}
                },
                "required": ["address"]
            },
            "read_only": false
        }),
        json!({
            "name": "list_users",
            "description": "List RBAC users and their role assignments.",
            "input_schema": {"type": "object", "properties": {}, "required": []},
            "read_only": true
        }),
        json!({
            "name": "create_backup",
            "description": "Create a point-in-time backup of control-plane state.",
            "input_schema": {
                "type": "object",
                "properties": {"label": {"type": "string"}},
                "required": []
            },
            "read_only": false
        }),
        ]
    })
}

pub fn find_tool(name: &str) -> Option<Value> {
    tools()
        .iter()
        .find(|tool| tool.get("name").and_then(Value::as_str) == Some(name))
        .cloned()
}

pub fn required_permission(tool: &str) -> &'static str {
    match tool {
        "diagnose_host" | "fetch_file" => "agents.read",
        "assess_vulnerabilities" => "vulnerabilities.read",
        "shirudo_status" | "attest_upatch" => "patches.read",
        "patch_host" | "restart_service" | "apply_patch" | "rollback_patch"
        | "deploy_upatch" => "jobs.write",
        "deploy_agent" => "deployments.write",
        "list_users" => "users.read",
        "create_backup" => "users.write",
        _ => "mcp.call",
    }
}

pub fn missing_required(tool: &Value, arguments: &serde_json::Map<String, Value>) -> Option<String> {
    let required = tool
        .get("input_schema")
        .and_then(|schema| schema.get("required"))
        .and_then(Value::as_array)?;
    for key in required {
        if let Some(key) = key.as_str() {
            if !arguments.contains_key(key) {
                return Some(key.to_string());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn tool_names_are_unique() {
        let names: Vec<&str> = tools()
            .iter()
            .filter_map(|tool| tool.get("name").and_then(Value::as_str))
            .collect();
        assert_eq!(names.len(), tools().len());
        assert_eq!(names.iter().collect::<HashSet<_>>().len(), names.len());
    }

    #[test]
    fn required_arguments_are_declared_properties() {
        for tool in tools() {
            let schema = tool.get("input_schema").unwrap();
            let properties = schema.get("properties").unwrap().as_object().unwrap();
            let required = schema
                .get("required")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            for required in required {
                let name = required.as_str().unwrap();
                assert!(properties.contains_key(name), "missing property {}", name);
            }
        }
    }

    #[test]
    fn finds_tool_by_name() {
        let tool = find_tool("deploy_agent").expect("deploy_agent tool");
        assert_eq!(tool.get("read_only"), Some(&Value::Bool(false)));
        assert!(find_tool("does_not_exist").is_none());
    }

    #[test]
    fn privileged_tools_require_write_permissions() {
        assert_eq!(required_permission("deploy_agent"), "deployments.write");
        assert_eq!(required_permission("create_backup"), "users.write");
        assert_eq!(required_permission("list_users"), "users.read");
        assert_eq!(required_permission("diagnose_host"), "agents.read");
        assert_eq!(required_permission("patch_host"), "jobs.write");
        assert_eq!(required_permission("unknown_tool"), "mcp.call");
    }

    #[test]
    fn read_only_tools_do_not_require_write_permissions() {
        for tool in tools() {
            let name = tool.get("name").and_then(Value::as_str).unwrap();
            if tool.get("read_only") == Some(&Value::Bool(true)) {
                let permission = required_permission(name);
                assert!(
                    !permission.ends_with(".write"),
                    "read-only tool {} requires write permission {}",
                    name,
                    permission
                );
            }
        }
    }
}
