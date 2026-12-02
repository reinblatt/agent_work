use crate::util;
use safe_endpoint_shared::now;
use serde_json::{Map, Value};
use std::fs::OpenOptions;
use std::io::Write;

const AUDIT_PATH: &str = "/app/logs/agent_audit.log";

pub struct AuditLog {
    path: String,
    agent_id: String,
}

impl AuditLog {
    pub fn new(agent_id: &str) -> Self {
        Self {
            path: AUDIT_PATH.to_string(),
            agent_id: agent_id.to_string(),
        }
    }

    pub fn log(&self, entry: Value) -> bool {
        let mut object = match entry {
            Value::Object(map) => map,
            _ => return false,
        };
        object.insert("timestamp".to_string(), Value::from(now()));
        object.insert("agent_id".to_string(), Value::String(self.agent_id.clone()));
        let line = match serde_json::to_string(&Value::Object(object)) {
            Ok(value) => value,
            Err(_) => return false,
        };
        if !util::ensure_parent(&self.path) {
            return false;
        }
        let mut file = match OpenOptions::new().create(true).append(true).open(&self.path) {
            Ok(value) => value,
            Err(_) => return false,
        };
        writeln!(file, "{}", line).is_ok()
    }

    pub fn log_inventory(&self, inventory: &Value) {
        self.log(json_event("inventory", vec![("inventory", inventory.clone())]));
    }

    pub fn log_action(
        &self,
        action: &str,
        result: &Value,
        actor: &Value,
        approver: &str,
        job_id: Option<&str>,
    ) {
        let mut audit_result = result.clone();
        if let Some(object) = audit_result.as_object_mut() {
            apply_fields(object, actor);
            object.insert("approver".to_string(), Value::String(approver.to_string()));
        }
        let mut fields = vec![
            ("action", Value::String(action.to_string())),
            ("result", audit_result),
            ("approver", Value::String(approver.to_string())),
        ];
        if let Some(id) = job_id {
            fields.push(("job_id", Value::String(id.to_string())));
        }
        self.log(json_event(&format!("action_{}", action), fields));

        let mut actor_fields = vec![("action", Value::String(action.to_string()))];
        if let Some(id) = job_id {
            actor_fields.push(("job_id", Value::String(id.to_string())));
        }
        actor_fields.push(("approver", Value::String(approver.to_string())));
        if let Some(object) = actor.as_object() {
            for (key, value) in object {
                actor_fields.push((key.as_str(), value.clone()));
            }
        }
        self.log(json_event(&format!("action_{}_actor", action), actor_fields));
    }
}

fn json_event(event: &str, fields: Vec<(&str, Value)>) -> Value {
    let mut object = Map::new();
    object.insert("event".to_string(), Value::String(event.to_string()));
    for (key, value) in fields {
        object.insert(key.to_string(), value);
    }
    Value::Object(object)
}

fn apply_fields(target: &mut Map<String, Value>, fields: &Value) {
    if let Some(source) = fields.as_object() {
        for (key, value) in source {
            target.insert(key.clone(), value.clone());
        }
    }
}
