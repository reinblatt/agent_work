use crate::util;
use safe_endpoint_shared::{as_string, canonical_bytes, sha256_hex, verify_manifest};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::fs;

const SHIRUDO_STATE_FILE: &str = "/tmp/safe-endpoint-agent/shirudo-state.json";

pub fn deploy(payload: &Value, agent_id: &str) -> Value {
    let upatch_id = as_string(payload.get("upatch_id")).unwrap_or_default();
    let manifest = payload
        .get("manifest")
        .filter(|value| value.is_object())
        .cloned()
        .unwrap_or_else(|| json!({}));
    if !verify_manifest(&manifest) {
        return json!({
            "status": "failed",
            "action": "deploy_upatch",
            "reason": "invalid upatch signature",
            "signature_verified": false,
            "upatch_id": upatch_id
        });
    }

    let state = load_state();
    let mut loaded = Vec::new();
    let mut seen = HashSet::new();
    if let Some(values) = state.get("loaded_upatches").and_then(Value::as_array) {
        for value in values {
            if let Some(id) = value.as_str() {
                if seen.insert(id.to_string()) {
                    loaded.push(id.to_string());
                }
            }
        }
    }
    if !upatch_id.is_empty() && seen.insert(upatch_id.clone()) {
        loaded.push(upatch_id.clone());
    }

    let enforcement = state
        .get("enforcement")
        .and_then(|value| as_string(Some(value)))
        .filter(|value| value.starts_with("boot-attached"))
        .unwrap_or_else(|| "active".to_string());

    let mut sorted = loaded.clone();
    sorted.sort();
    let pcr = canonical_bytes(&json!(sorted))
        .map(|bytes| sha256_hex(&bytes))
        .unwrap_or_default();

    let next_state = json!({
        "loaded_upatches": loaded,
        "enforcement": enforcement,
        "pcr": pcr,
        "tpm_quote": format!("sha256:{}", pcr),
        "last_update": safe_endpoint_shared::now()
    });
    let _ = util::write_file(SHIRUDO_STATE_FILE, &next_state.to_string());

    json!({
        "status": "success",
        "action": "deploy_upatch",
        "upatch_id": upatch_id,
        "signature_verified": true,
        "asset_id": agent_id,
        "state": next_state,
        "changes": [
            "verified upatch manifest signature",
            format!("loaded upatch {}", upatch_id),
            "updated enforcement, PCR, and TPM quote",
            format!("wrote {}", SHIRUDO_STATE_FILE)
        ]
    })
}

fn load_state() -> Value {
    let content = match fs::read_to_string(SHIRUDO_STATE_FILE) {
        Ok(value) => value,
        Err(_) => return json!({}),
    };
    match serde_json::from_str::<Value>(&content) {
        Ok(value) if value.is_object() => value,
        _ => json!({}),
    }
}
