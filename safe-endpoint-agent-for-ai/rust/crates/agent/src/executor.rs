use crate::actions;
use crate::audit::AuditLog;
use crate::diagnose;
use crate::patch;
use crate::shirudo;
use safe_endpoint_shared::{as_string, verify_job};
use serde_json::{json, Map, Value};

const ACTOR_FIELDS: [&str; 5] = [
    "requested_by",
    "requester_type",
    "on_behalf_of",
    "approved_by",
    "approver",
];

const MUTATING_ACTIONS: [&str; 5] = [
    "patch_host",
    "restart_service",
    "apply_patch",
    "rollback_patch",
    "deploy_upatch",
];

pub async fn execute(job: &Value, agent_id: &str, audit: &AuditLog) -> Value {
    let action = as_string(job.get("action")).unwrap_or_default();
    let payload = job
        .get("payload")
        .filter(|value| value.is_object())
        .cloned()
        .unwrap_or_else(|| json!({}));
    let job_id = as_string(job.get("id"));

    // The endpoint is the last line of defence: never execute a job that was
    // not signed by the control plane, and never trust actor/approval fields
    // supplied by the caller.
    let denial = if !verify_job(job) {
        Some((
            "refused",
            "invalid_job_signature",
            "job was not signed by the control plane",
        ))
    } else if MUTATING_ACTIONS.contains(&action.as_str()) {
        let approved_by = as_string(job.get("approved_by")).unwrap_or_default();
        let requested_by = as_string(job.get("requested_by")).unwrap_or_default();
        let requester_type = as_string(job.get("requester_type")).unwrap_or_default();
        if approved_by.is_empty() {
            Some(("refused", "approval_required", "job has no approver"))
        } else if requester_type == "ai_agent" && approved_by == requested_by {
            Some((
                "refused",
                "independent_approval_required",
                "an AI agent cannot approve its own mutating action",
            ))
        } else {
            None
        }
    } else {
        None
    };
    if let Some((status, reason, message)) = denial {
        let result = json!({
            "status": status,
            "action": action,
            "reason": reason,
            "message": message
        });
        audit.log_action(
            &action,
            &result,
            &json!({"requested_by": job.get("requested_by").cloned().unwrap_or(Value::Null)}),
            "policy-engine",
            job_id.as_deref(),
        );
        return result;
    }

    let result = match action.as_str() {
        "diagnose_host" => diagnose::diagnose(as_string(payload.get("symptom"))),
        "patch_host" => patch::patch(&payload),
        "apply_patch" => {
            let mut result = patch::patch(&payload);
            if let Some(object) = result.as_object_mut() {
                if let Some(cve) = payload.get("cve_id") {
                    object.insert("cve_id".to_string(), cve.clone());
                }
            }
            result
        }
        "restart_service" => {
            let service = as_string(payload.get("service_name")).unwrap_or_default();
            actions::restart_service(&service).await
        }
        "fetch_file" => {
            let path = as_string(payload.get("path")).unwrap_or_default();
            actions::fetch_file(&path)
        }
        "rollback_patch" => {
            let snapshot = payload
                .get("snapshot")
                .filter(|value| value.is_object())
                .cloned()
                .unwrap_or_else(|| json!({}));
            patch::rollback_patch(&snapshot)
        }
        "deploy_upatch" => shirudo::deploy(&payload, agent_id),
        _ => json!({"status": "refused", "reason": "unknown_action", "action": action}),
    };

    let actor = actor_metadata(job);
    let approver = approver(&actor);
    let mut audit_result = result.clone();
    if let Some(object) = audit_result.as_object_mut() {
        if let Some(actor_object) = actor.as_object() {
            for (key, value) in actor_object {
                object.insert(key.clone(), value.clone());
            }
        }
        object.insert("approver".to_string(), Value::String(approver.clone()));
    }
    audit.log_action(
        &action,
        &audit_result,
        &actor,
        &approver,
        job_id.as_deref(),
    );
    result
}

fn actor_metadata(job: &Value) -> Value {
    let payload = job.get("payload");
    let mut object = Map::new();
    for key in ACTOR_FIELDS {
        if let Some(value) = job.get(key).filter(|value| !value.is_null()) {
            object.insert(key.to_string(), value.clone());
        } else if let Some(value) = payload.and_then(|value| value.get(key)).filter(|value| !value.is_null()) {
            object.insert(key.to_string(), value.clone());
        }
    }
    object.insert(
        "approver".to_string(),
        Value::String(approver(&Value::Object(object.clone()))),
    );
    Value::Object(object)
}

fn approver(actor: &Value) -> String {
    let approved = actor
        .get("approved_by")
        .and_then(|value| as_string(Some(value)))
        .or_else(|| actor.get("approver").and_then(|value| as_string(Some(value))));
    approved.unwrap_or_else(|| "not-required".to_string())
}
