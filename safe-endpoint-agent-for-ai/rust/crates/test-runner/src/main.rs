use anyhow::{anyhow, bail, ensure, Context, Result};
use reqwest::{Certificate, Client, ClientBuilder, Method, StatusCode};
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::env;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::time::sleep;

const REQUIRED_TOOLS: [&str; 10] = [
    "diagnose_host",
    "patch_host",
    "restart_service",
    "fetch_file",
    "assess_vulnerabilities",
    "apply_patch",
    "rollback_patch",
    "shirudo_status",
    "deploy_upatch",
    "attest_upatch",
];
const MUTATING_TOOLS: [&str; 5] = [
    "patch_host",
    "restart_service",
    "apply_patch",
    "rollback_patch",
    "deploy_upatch",
];
const TERMINAL_STATUSES: [&str; 3] = ["pending", "approved", "dispatched"];
const QUEUED_ACTOR_FIELDS: [&str; 5] = [
    "requested_by",
    "requester_type",
    "on_behalf_of",
    "source",
    "approval_required",
];
const UI_STRINGS: [&str; 12] = [
    "Endpoint operations, without the raw shell.",
    "Waiting on your approval",
    "Enrolled agents",
    "Vulnerabilities",
    "Patch catalog",
    "Shirudo",
    "Recent jobs",
    "Audit trail",
    "Signed upatch catalog",
    "Target enforcement",
    "Attestation evidence",
    "Connect to the control plane",
];
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const POLL_INTERVAL: Duration = Duration::from_secs(1);
const AGENT_TIMEOUT: Duration = Duration::from_secs(30);
const JOB_TIMEOUT: Duration = Duration::from_secs(120);

struct Runner {
    client: Client,
    base_url: String,
    api_key: String,
}

impl Runner {
    async fn new(base_url: String, ca_pem: &str, api_key: String) -> Result<Self> {
        let mut builder = ClientBuilder::new().timeout(REQUEST_TIMEOUT);
        if base_url.to_ascii_lowercase().starts_with("https://") {
            let pem = std::fs::read(ca_pem)
                .with_context(|| format!("unable to read CA bundle {}", ca_pem))?;
            let certificate = Certificate::from_pem(&pem)
                .with_context(|| format!("unable to parse CA bundle {}", ca_pem))?;
            builder = builder.add_root_certificate(certificate);
        }
        let client = builder.build().context("unable to build HTTP client")?;
        Ok(Self {
            client,
            base_url: base_url.trim_end_matches('/').to_string(),
            api_key,
        })
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.base_url, path)
    }

    async fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
        api_key: Option<&str>,
    ) -> Result<(StatusCode, Value)> {
        let mut request = self.client.request(method, self.url(path));
        if let Some(key) = api_key {
            request = request.header("X-API-Key", key);
        }
        if let Some(body) = body {
            request = request.json(body);
        }
        let response = request
            .send()
            .await
            .with_context(|| format!("request to {} failed", path))?;
        let status = response.status();
        let bytes = response
            .bytes()
            .await
            .with_context(|| format!("unable to read response from {}", path))?;
        let payload = if bytes.is_empty() {
            Value::Object(Map::new())
        } else {
            serde_json::from_slice(&bytes).unwrap_or_else(|_| {
                json!({"raw": String::from_utf8_lossy(&bytes).to_string()})
            })
        };
        Ok((status, payload))
    }

    async fn get_with_key(
        &self,
        path: &str,
        api_key: Option<&str>,
    ) -> Result<(StatusCode, Value)> {
        self.request(Method::GET, path, None, api_key).await
    }

    async fn post_with_key(
        &self,
        path: &str,
        body: &Value,
        api_key: Option<&str>,
    ) -> Result<(StatusCode, Value)> {
        self.request(Method::POST, path, Some(body), api_key).await
    }

    async fn get(&self, path: &str) -> Result<(StatusCode, Value)> {
        self.get_with_key(path, Some(&self.api_key)).await
    }

    async fn post(&self, path: &str, body: &Value) -> Result<(StatusCode, Value)> {
        self.post_with_key(path, body, Some(&self.api_key)).await
    }

    async fn get_text(&self, path: &str) -> Result<(StatusCode, String)> {
        let response = self
            .client
            .get(self.url(path))
            .send()
            .await
            .with_context(|| format!("request to {} failed", path))?;
        let status = response.status();
        let text = response
            .text()
            .await
            .with_context(|| format!("unable to read text from {}", path))?;
        Ok((status, text))
    }

    async fn get_expected(&self, path: &str, expected: u16) -> Result<Value> {
        let (status, payload) = self.get(path).await?;
        ensure_status(status, expected, path, &payload)?;
        Ok(payload)
    }

    async fn post_expected(&self, path: &str, body: &Value, expected: u16) -> Result<Value> {
        let (status, payload) = self.post(path, body).await?;
        ensure_status(status, expected, path, &payload)?;
        Ok(payload)
    }

    async fn list_endpoint(&self, path: &str, key: &str) -> Result<Value> {
        let payload = self.get_expected(path, 200).await?;
        ensure!(
            payload.get(key).and_then(Value::as_array).is_some(),
            "{} missing {} array: {}",
            path,
            key,
            payload
        );
        Ok(payload)
    }

    async fn check_tools(&self) -> Result<()> {
        let payload = self.get_expected("/mcp/tools", 200).await?;
        let tools = payload
            .get("tools")
            .and_then(Value::as_array)
            .ok_or_else(|| anyhow!("/mcp/tools missing tools array: {}", payload))?;
        let names: HashSet<&str> = tools
            .iter()
            .filter_map(|tool| tool.get("name").and_then(Value::as_str))
            .collect();
        let missing: Vec<&str> = REQUIRED_TOOLS
            .iter()
            .copied()
            .filter(|tool| !names.contains(tool))
            .collect();
        ensure!(missing.is_empty(), "missing tools: {}", missing.join(", "));
        Ok(())
    }

    async fn wait_for_active_agent(
        &self,
        role: Option<&str>,
        env: Option<&str>,
        exclude: Option<&str>,
        timeout: Duration,
    ) -> Result<String> {
        let deadline = Instant::now() + timeout;
        loop {
            let payload = self.get_expected("/agents", 200).await?;
            let agents = payload
                .get("agents")
                .and_then(Value::as_object)
                .ok_or_else(|| anyhow!("/agents missing agents object: {}", payload))?;
            let current = now_f64();
            let mut selected: Option<(f64, String)> = None;
            for (agent_id, metadata) in agents {
                let heartbeat = metadata
                    .get("last_heartbeat")
                    .and_then(Value::as_f64)
                    .unwrap_or(0.0);
                if current - heartbeat > 30.0 {
                    continue;
                }
                if let Some(role) = role {
                    if metadata.get("role").and_then(Value::as_str) != Some(role) {
                        continue;
                    }
                }
                if let Some(env) = env {
                    if metadata.get("env").and_then(Value::as_str) != Some(env) {
                        continue;
                    }
                }
                if let Some(exclude) = exclude {
                    if agent_id == exclude {
                        continue;
                    }
                }
                if selected
                    .as_ref()
                    .map(|(best, _)| heartbeat > *best)
                    .unwrap_or(true)
                {
                    selected = Some((heartbeat, agent_id.clone()));
                }
            }
            if let Some((_, agent_id)) = selected {
                return Ok(agent_id);
            }
            if Instant::now() >= deadline {
                bail!(
                    "no active agent found for role={} env={}",
                    role.unwrap_or("any"),
                    env.unwrap_or("any")
                );
            }
            sleep(POLL_INTERVAL).await;
        }
    }

    async fn call_tool(
        &self,
        tool: &str,
        arguments: &Value,
        agent_id: &str,
        actor: Option<&Value>,
    ) -> Result<Value> {
        let mut body = json!({
            "tool": tool,
            "arguments": arguments,
            "agent_id": agent_id
        });
        if let Some(actor) = actor {
            body["actor"] = actor.clone();
        }
        let payload = self.post_expected("/mcp/call", &body, 200).await?;
        check_queued_job(&payload, tool, actor)?;
        Ok(payload)
    }

    async fn approve_job_if_needed(&self, queued: &Value) -> Result<Value> {
        if queued.get("status").and_then(Value::as_str) != Some("awaiting_approval") {
            return Ok(queued.clone());
        }
        ensure!(
            queued.get("approval_required").and_then(Value::as_bool) == Some(true),
            "job was held without approval_required: {}",
            queued
        );
        let job_id = require_str(queued, "job_id", "queued job")?;
        let body = json!({"approver": "smoke-test"});
        let approved = self
            .post_expected(&format!("/agent/jobs/{}/approve", job_id), &body, 200)
            .await?;
        ensure!(
            approved.get("status").and_then(Value::as_str) == Some("approved"),
            "approval for {} did not queue job: {}",
            job_id,
            approved
        );
        Ok(approved)
    }

    async fn wait_for_job(&self, job_id: &str) -> Result<Value> {
        let deadline = Instant::now() + JOB_TIMEOUT;
        loop {
            let job = self
                .get_expected(&format!("/mcp/result/{}", job_id), 200)
                .await?;
            let status = job.get("status").and_then(Value::as_str).unwrap_or_default();
            if !TERMINAL_STATUSES.contains(&status) {
                return Ok(job);
            }
            if Instant::now() >= deadline {
                bail!("job {} did not finish", job_id);
            }
            sleep(POLL_INTERVAL).await;
        }
    }

    async fn audit_events(&self) -> Result<Vec<Value>> {
        let payload = self.list_endpoint("/audit/log", "events").await?;
        Ok(payload
            .get("events")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default())
    }
}

fn ensure_status(status: StatusCode, expected: u16, path: &str, payload: &Value) -> Result<()> {
    ensure!(
        status.as_u16() == expected,
        "{} returned {} (expected {}): {}",
        path,
        status.as_u16(),
        expected,
        payload
    );
    Ok(())
}

fn now_f64() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs_f64())
        .unwrap_or(0.0)
}

fn require_str<'a>(value: &'a Value, key: &str, label: &str) -> Result<String> {
    value
        .get(key)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .ok_or_else(|| anyhow!("{} missing {}", label, key))
}

fn event_actor_value<'a>(event: &'a Value, key: &str) -> Option<&'a Value> {
    event
        .get(key)
        .or_else(|| event.get("actor").and_then(Value::as_object)?.get(key))
}

fn check_queued_job(queued: &Value, tool: &str, actor: Option<&Value>) -> Result<()> {
    for field in QUEUED_ACTOR_FIELDS {
        ensure!(
            queued.get(field).is_some(),
            "/mcp/call {} queued job missing {}",
            tool,
            field
        );
    }
    let job_id = require_str(queued, "job_id", &format!("/mcp/call {} queued job", tool))?;
    let approval_expected = MUTATING_TOOLS.contains(&tool);
    ensure!(
        queued.get("approval_required").and_then(Value::as_bool) == Some(approval_expected),
        "{} approval_required was {:?}, expected {}",
        tool,
        queued.get("approval_required").and_then(Value::as_bool),
        approval_expected
    );
    let status = queued.get("status").and_then(Value::as_str);
    if approval_expected {
        ensure!(
            status == Some("awaiting_approval"),
            "{} status was {:?}, expected awaiting_approval",
            tool,
            status
        );
    } else {
        ensure!(
            status != Some("awaiting_approval"),
            "read-only {} was held for approval",
            tool
        );
    }
    if let Some(actor) = actor {
        let actor_id = require_str(actor, "id", "actor")?;
        let actor_type = require_str(actor, "type", "actor")?;
        ensure!(
            queued.get("requested_by").and_then(Value::as_str) == Some(actor_id.as_str()),
            "queued job requested_by did not match actor id"
        );
        ensure!(
            queued.get("requester_type").and_then(Value::as_str) == Some(actor_type.as_str()),
            "queued job requester_type did not match actor type"
        );
        ensure!(
            queued
                .get("on_behalf_of")
                .and_then(Value::as_str)
                .unwrap_or("")
                == actor
                    .get("on_behalf_of")
                    .and_then(Value::as_str)
                    .unwrap_or(""),
            "queued job on_behalf_of did not match actor"
        );
        ensure!(
            queued
                .get("source")
                .and_then(Value::as_str)
                .map(str::is_empty)
                .unwrap_or(true)
                == false,
            "queued job source was empty: {}",
            job_id
        );
    }
    Ok(())
}

fn check_diagnose(result: &Value) -> Result<()> {
    ensure!(result.get("host").is_some(), "diagnose result missing host");
    let network = result
        .get("network")
        .and_then(Value::as_object)
        .ok_or_else(|| anyhow!("diagnose result missing network"))?;
    ensure!(
        network
            .get("listening_ports")
            .and_then(Value::as_array)
            .is_some(),
        "diagnose listening_ports is not a list"
    );
    Ok(())
}

fn check_patch_success(result: &Value) -> Result<()> {
    ensure!(
        result.get("status").and_then(Value::as_str) == Some("success"),
        "patch status was {:?}",
        result.get("status")
    );
    ensure!(
        result.get("scope").and_then(Value::as_str) == Some("security"),
        "patch scope was not security"
    );
    ensure!(
        result.get("mode").and_then(Value::as_str) == Some("real"),
        "patch mode was {:?}",
        result.get("mode")
    );
    let package = result
        .get("package")
        .and_then(Value::as_object)
        .ok_or_else(|| anyhow!("patch result missing package details"))?;
    ensure!(
        package.get("changed").and_then(Value::as_bool) == Some(true),
        "package version did not change"
    );
    Ok(())
}

fn check_restart(result: &Value) -> Result<()> {
    ensure!(
        result.get("status").and_then(Value::as_str) == Some("ok"),
        "restart status was {:?}",
        result.get("status")
    );
    ensure!(
        result.get("returncode").and_then(Value::as_i64) == Some(0),
        "restart returncode was not 0"
    );
    Ok(())
}

fn check_fetch(result: &Value) -> Result<()> {
    ensure!(
        result.get("status").and_then(Value::as_str) == Some("ok"),
        "fetch status was {:?}",
        result.get("status")
    );
    ensure!(
        result
            .get("content")
            .and_then(Value::as_str)
            .map(str::is_empty)
            .unwrap_or(true)
            == false,
        "fetch content was empty"
    );
    Ok(())
}

fn check_apply(result: &Value, patch_id: &str) -> Result<()> {
    ensure!(
        result.get("patch_id").and_then(Value::as_str) == Some(patch_id),
        "apply_patch result had the wrong patch_id"
    );
    ensure!(
        result.get("method").and_then(Value::as_str) == Some("hot_patch"),
        "apply_patch did not use the hot-patch method"
    );
    Ok(())
}

fn check_deploy(result: &Value) -> Result<()> {
    ensure!(
        result.get("signature_verified").and_then(Value::as_bool) == Some(true),
        "upatch signature was not verified"
    );
    let state = result
        .get("state")
        .and_then(Value::as_object)
        .ok_or_else(|| anyhow!("upatch result missing state"))?;
    ensure!(
        state
            .get("pcr")
            .and_then(Value::as_str)
            .map(str::is_empty)
            .unwrap_or(true)
            == false,
        "upatch result missing PCR"
    );
    Ok(())
}

fn check_rollback(result: &Value) -> Result<()> {
    ensure!(
        result.get("status").and_then(Value::as_str) == Some("rolled_back"),
        "patch status was {:?}",
        result.get("status")
    );
    let health = result
        .get("health")
        .and_then(Value::as_object)
        .ok_or_else(|| anyhow!("rollback result missing health"))?;
    ensure!(
        health.get("injected_failure").and_then(Value::as_bool) == Some(true),
        "failure was not injected"
    );
    let rollback = result
        .get("rollback")
        .and_then(Value::as_object)
        .ok_or_else(|| anyhow!("rollback result missing rollback"))?;
    ensure!(
        rollback.get("status").and_then(Value::as_str) == Some("completed"),
        "rollback did not complete"
    );
    let restored = rollback
        .get("files_restored")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("rollback files_restored is not a list"))?;
    ensure!(!restored.is_empty(), "no files restored");
    ensure!(
        restored
            .iter()
            .any(|item| item.as_str().map(|value| value.starts_with("package:")) == Some(true)),
        "package rollback not recorded"
    );
    let package = result
        .get("package")
        .and_then(Value::as_object)
        .ok_or_else(|| anyhow!("rollback result missing package details"))?;
    ensure!(
        package.get("changed").and_then(Value::as_bool) == Some(true),
        "rollback host package did not change"
    );
    Ok(())
}

fn check_job_target(job: &Value, agent_id: &str, expected_status: &str, tool: &str) -> Result<Value> {
    let status = job.get("status").and_then(Value::as_str).unwrap_or_default();
    ensure!(
        status == expected_status,
        "{} job status was {}, expected {}",
        tool,
        status,
        expected_status
    );
    ensure!(
        job.get("agent_id").and_then(Value::as_str) == Some(agent_id),
        "{} ran on the wrong agent",
        tool
    );
    ensure!(
        job.get("asset_id").and_then(Value::as_str) == Some(agent_id),
        "{} targeted the wrong asset",
        tool
    );
    let result = job
        .get("result")
        .and_then(Value::as_object)
        .ok_or_else(|| anyhow!("{} job result missing", tool))?;
    Ok(Value::Object(result.clone()))
}

async fn check_actor_attribution(
    runner: &Runner,
    job_id: &str,
    actor: &Value,
    source: &str,
) -> Result<()> {
    let events = runner.audit_events().await?;
    let actor_id = require_str(actor, "id", "actor")?;
    let actor_type = require_str(actor, "type", "actor")?;
    let on_behalf_of = actor.get("on_behalf_of").cloned().unwrap_or(Value::Null);
    let found = events.iter().any(|event| {
        event.get("job_id").and_then(Value::as_str) == Some(job_id)
            && event_actor_value(event, "requested_by")
                .and_then(Value::as_str)
                == Some(actor_id.as_str())
            && event_actor_value(event, "requester_type")
                .and_then(Value::as_str)
                == Some(actor_type.as_str())
            && event_actor_value(event, "on_behalf_of") == Some(&on_behalf_of)
            && event_actor_value(event, "source").and_then(Value::as_str) == Some(source)
    });
    ensure!(
        found,
        "missing actor attribution audit event for {}",
        job_id
    );
    Ok(())
}

fn ok(message: impl std::fmt::Display) {
    println!("[ok] {}", message);
}

async fn run_simple(runner: &Runner) -> Result<()> {
    let (status, body) = runner.get_text("/").await?;
    ensure_status(status, 200, "/", &json!({}))?;
    ensure!(
        !body.trim().is_empty(),
        "index page returned an empty body"
    );
    ok("index page returned 200");

    let agents = runner.get_expected("/agents", 200).await?;
    ensure!(
        agents.get("agents").and_then(Value::as_object).is_some(),
        "/agents missing agents object: {}",
        agents
    );
    ok("valid API key accepted on /agents");

    let (status, payload) = runner
        .get_with_key("/agents", Some("definitely-wrong"))
        .await?;
    ensure_status(status, 401, "/agents with invalid API key", &payload)?;
    ok("invalid API key rejected on /agents");

    let body = json!({"agent_id": "test-agent-001", "token": "test-token-12345"});
    let enrolled = runner
        .post_with_key("/agent/enroll", &body, None)
        .await?;
    ensure_status(status_from_pair(&enrolled), 200, "/agent/enroll", &enrolled.1)?;
    ensure!(
        enrolled.1.get("agent_id").and_then(Value::as_str) == Some("test-agent-001"),
        "enrollment returned the wrong agent_id: {}",
        enrolled.1
    );
    ensure!(
        enrolled
            .1
            .get("token")
            .and_then(Value::as_str)
            .map(str::is_empty)
            .unwrap_or(true)
            == false,
        "enrollment returned no agent token"
    );
    ok("test agent enrolled");

    runner.check_tools().await?;
    ok("/mcp/tools includes required tools");
    Ok(())
}

fn status_from_pair(pair: &(StatusCode, Value)) -> StatusCode {
    pair.0
}

async fn run_ui(runner: &Runner) -> Result<()> {
    let (status, body) = runner.get_text("/").await?;
    ensure_status(status, 200, "/", &json!({}))?;
    for expected in UI_STRINGS {
        ensure!(body.contains(expected), "UI missing text: {}", expected);
    }
    ok("UI index contains all expected sections");
    Ok(())
}

async fn run_e2e(runner: &Runner) -> Result<()> {
    let body = json!({"agent_id": "test-agent-001", "token": "test-token-12345"});
    let (status, enrolled) = runner.post_with_key("/agent/enroll", &body, None).await?;
    ensure_status(status, 200, "/agent/enroll", &enrolled)?;
    let enrolled_id = require_str(&enrolled, "agent_id", "enrollment response")?;
    ok(format!("enrolled agent {}", enrolled_id));

    runner.check_tools().await?;
    ok("/mcp/tools includes required tools");

    let staging_agent = runner
        .wait_for_active_agent(
            Some("staging"),
            Some("staging"),
            Some(enrolled_id.as_str()),
            AGENT_TIMEOUT,
        )
        .await?;
    let queued = runner
        .call_tool(
            "diagnose_host",
            &json!({"symptom": "e2e test"}),
            &staging_agent,
            None,
        )
        .await?;
    runner.approve_job_if_needed(&queued).await?;
    let job_id = require_str(&queued, "job_id", "queued job")?;
    let job = runner.wait_for_job(&job_id).await?;
    ensure!(
        job.get("status").and_then(Value::as_str) == Some("completed"),
        "e2e diagnose did not complete: {}",
        job
    );
    ok(format!("e2e job {} completed on {}", job_id, staging_agent));

    let events = runner.audit_events().await?;
    let enrolled_event = events.iter().any(|event| {
        event.get("event").and_then(Value::as_str) == Some("agent_enrolled")
            && event.get("agent_id").and_then(Value::as_str) == Some(enrolled_id.as_str())
    });
    let dispatched_event = events.iter().any(|event| {
        event.get("event").and_then(Value::as_str) == Some("job_dispatched")
            && event.get("job_id").and_then(Value::as_str) == Some(job_id.as_str())
    });
    let completed_event = events.iter().any(|event| {
        event.get("event").and_then(Value::as_str) == Some("job_completed")
            && event.get("job_id").and_then(Value::as_str) == Some(job_id.as_str())
    });
    ensure!(enrolled_event, "missing enrollment audit event");
    ensure!(dispatched_event, "missing dispatch audit event");
    ensure!(completed_event, "missing completion audit event");
    ok("audit log contains enrollment, dispatch, and completion events");
    Ok(())
}

async fn run_smoke(runner: &Runner) -> Result<()> {
    let (status, health) = runner.get_with_key("/health", None).await?;
    ensure_status(status, 200, "/health", &health)?;
    ensure!(
        health.get("tls").and_then(Value::as_bool) == Some(true),
        "TLS is not enabled"
    );
    ensure!(
        health.get("api_key_required").and_then(Value::as_bool) == Some(true),
        "API key auth is not enabled"
    );
    ok("HTTPS and API-key auth enabled");

    let (status, payload) = runner
        .get_with_key("/agents", Some("definitely-wrong"))
        .await?;
    ensure_status(status, 401, "/agents with invalid API key", &payload)?;
    ok("invalid operator API key rejected");

    let agents = runner.get_expected("/agents", 200).await?;
    let agent_map = agents
        .get("agents")
        .and_then(Value::as_object)
        .ok_or_else(|| anyhow!("/agents missing agents object: {}", agents))?;
    ensure!(
        agent_map
            .values()
            .all(|metadata| metadata.get("token").is_none()),
        "agent tokens exposed by /agents"
    );
    ok("agent tokens not exposed");

    let (status, payload) = runner
        .get_with_key("/agent/jobs?agent_id=invalid-token-smoke", None)
        .await?;
    ensure_status(status, 401, "/agent/jobs without agent token", &payload)?;
    ok("missing agent token rejected on /agent/jobs");

    runner.check_tools().await?;
    ok("/mcp/tools includes typed and vulnerability tools");

    let body = json!({
        "agent_id": "invalid-token-smoke",
        "token": "definitely-wrong"
    });
    let (status, payload) = runner.post_with_key("/agent/enroll", &body, None).await?;
    ensure_status(status, 401, "/agent/enroll with invalid token", &payload)?;
    ok("invalid enrollment token rejected");

    runner.list_endpoint("/assets", "assets").await?;
    runner
        .list_endpoint("/vulnerabilities", "vulnerabilities")
        .await?;
    let patches = runner.list_endpoint("/patches", "patches").await?;
    let patch_list = patches
        .get("patches")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("/patches missing patches array"))?;
    let ubuntu_patch = patch_list
        .iter()
        .find(|patch| patch.get("patch_id").and_then(Value::as_str) == Some("PATCH-UBUNTU-2404-001"))
        .cloned()
        .ok_or_else(|| anyhow!("Ubuntu patch missing from catalog"))?;
    ensure!(
        ubuntu_patch.get("method").and_then(Value::as_str) == Some("hot_patch"),
        "Ubuntu patch method was {:?}, expected hot_patch",
        ubuntu_patch.get("method")
    );
    ok("/assets, /vulnerabilities, and /patches shapes");

    let upatches = runner.list_endpoint("/shirudo/upatches", "upatches").await?;
    let upatch_list = upatches
        .get("upatches")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("/shirudo/upatches missing upatches array"))?;
    let upatch = upatch_list
        .iter()
        .find(|item| item.get("upatch_id").and_then(Value::as_str) == Some("UPATCH-XZ-3094"))
        .cloned()
        .ok_or_else(|| anyhow!("shirudo upatch catalog missing UPATCH-XZ-3094"))?;
    ensure!(
        upatch
            .get("signature")
            .and_then(Value::as_str)
            .map(str::is_empty)
            .unwrap_or(true)
            == false,
        "shirudo upatch signature missing"
    );
    runner.list_endpoint("/shirudo/status", "statuses").await?;
    ok("/shirudo/upatches and /shirudo/status shapes");

    let refreshed = runner
        .post_expected("/vulnerabilities/refresh", &json!({}), 200)
        .await?;
    ensure!(refreshed.is_object(), "/vulnerabilities/refresh did not return an object");
    ok("/vulnerabilities/refresh");

    let mut job_ids = HashMap::new();

    let staging_agent = runner
        .wait_for_active_agent(Some("staging"), Some("staging"), Some("test-agent-001"), AGENT_TIMEOUT)
        .await?;
    ok(format!("staging agent {}", staging_agent));
    runner
        .list_endpoint(
            &format!("/assets/{}/vulnerabilities", staging_agent),
            "vulnerabilities",
        )
        .await?;
    ok(format!("asset vulnerabilities for {}", staging_agent));

    let staging_cases = [
        (
            "diagnose_host",
            json!({"symptom": "smoke test"}),
            "completed",
            0,
        ),
        (
            "patch_host",
            json!({"scope": "security"}),
            "success",
            1,
        ),
        (
            "restart_service",
            json!({"service_name": "nginx"}),
            "ok",
            2,
        ),
        (
            "fetch_file",
            json!({"path": "/etc/os-release"}),
            "ok",
            3,
        ),
    ];
    for (tool, arguments, expected_status, validator) in staging_cases {
        let queued = runner
            .call_tool(tool, &arguments, &staging_agent, None)
            .await?;
        runner.approve_job_if_needed(&queued).await?;
        let job_id = require_str(&queued, "job_id", "queued job")?;
        let job = runner.wait_for_job(&job_id).await?;
        let result = check_job_target(&job, &staging_agent, expected_status, tool)?;
        match validator {
            0 => check_diagnose(&result)?,
            1 => check_patch_success(&result)?,
            2 => check_restart(&result)?,
            _ => check_fetch(&result)?,
        }
        job_ids.insert(tool.to_string(), job_id.clone());
        ok(format!(
            "staging {}: {}",
            tool,
            job.get("status").and_then(Value::as_str).unwrap_or_default()
        ));
    }

    let apply_arguments = json!({
        "asset_id": staging_agent,
        "patch_id": ubuntu_patch.get("patch_id"),
        "method": ubuntu_patch.get("method"),
        "package": ubuntu_patch.get("package"),
        "fixed_version": ubuntu_patch.get("fixed_version"),
        "cve_id": ubuntu_patch.get("cve_id"),
        "scope": "security"
    });
    let queued = runner
        .call_tool("apply_patch", &apply_arguments, &staging_agent, None)
        .await?;
    runner.approve_job_if_needed(&queued).await?;
    let apply_job_id = require_str(&queued, "job_id", "queued job")?;
    let apply_job = runner.wait_for_job(&apply_job_id).await?;
    let apply_result = check_job_target(&apply_job, &staging_agent, "success", "apply_patch")?;
    let patch_id = require_str(&ubuntu_patch, "patch_id", "Ubuntu patch")?;
    check_apply(&apply_result, &patch_id)?;
    job_ids.insert("apply_patch".to_string(), apply_job_id);
    ok("staging apply_patch: success");

    let upatch_id = require_str(&upatch, "upatch_id", "shirudo upatch")?;
    let deploy_arguments = json!({
        "asset_id": staging_agent,
        "upatch_id": upatch_id,
        "manifest": upatch
    });
    let queued = runner
        .call_tool("deploy_upatch", &deploy_arguments, &staging_agent, None)
        .await?;
    runner.approve_job_if_needed(&queued).await?;
    let deploy_job_id = require_str(&queued, "job_id", "queued job")?;
    let deploy_job = runner.wait_for_job(&deploy_job_id).await?;
    let deploy_result = check_job_target(&deploy_job, &staging_agent, "success", "deploy_upatch")?;
    check_deploy(&deploy_result)?;
    job_ids.insert("deploy_upatch".to_string(), deploy_job_id);
    ok("staging deploy_upatch: success");

    let target_status = runner
        .get_expected(
            &format!("/shirudo/status?asset_id={}", staging_agent),
            200,
        )
        .await?;
    let loaded = target_status
        .get("loaded_upatches")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("/shirudo/status missing loaded_upatches"))?;
    ensure!(
        loaded
            .iter()
            .any(|item| item.as_str() == Some(upatch_id.as_str())),
        "deployed upatch missing from target status"
    );
    let attestation = runner
        .get_expected(
            &format!("/shirudo/attestation/{}", staging_agent),
            200,
        )
        .await?;
    ensure!(
        attestation.get("verified").and_then(Value::as_bool) == Some(true),
        "shirudo attestation was not verified"
    );
    ensure!(
        attestation
            .get("quote")
            .and_then(Value::as_str)
            .map(str::is_empty)
            .unwrap_or(true)
            == false,
        "shirudo attestation missing quote"
    );
    let tool_status = runner
        .post_expected(
            "/mcp/call",
            &json!({
                "tool": "shirudo_status",
                "arguments": {"asset_id": staging_agent},
                "agent_id": staging_agent
            }),
            200,
        )
        .await?;
    ensure!(
        tool_status.get("status").and_then(Value::as_str) == Some("completed"),
        "shirudo_status tool failed: {}",
        tool_status
    );
    ensure!(
        tool_status.get("approval_required").and_then(Value::as_bool) == Some(false),
        "read-only shirudo_status required approval"
    );
    ok("shirudo target status and attestation");

    let actor = json!({
        "type": "ai_agent",
        "id": "smoke-ai",
        "on_behalf_of": "smoke-human"
    });
    let actor_job = runner
        .call_tool(
            "diagnose_host",
            &json!({"symptom": "ai actor smoke"}),
            &staging_agent,
            Some(&actor),
        )
        .await?;
    let actor_job_id = require_str(&actor_job, "job_id", "queued job")?;
    let actor_source = require_str(&actor_job, "source", "queued job")?;
    let actor_result = runner.wait_for_job(&actor_job_id).await?;
    ensure!(
        actor_result.get("status").and_then(Value::as_str) == Some("completed"),
        "AI actor diagnose did not complete: {}",
        actor_result
    );
    ensure!(
        actor_result.get("requested_by").and_then(Value::as_str) == Some("smoke-ai"),
        "AI actor job requested_by did not match"
    );
    ensure!(
        actor_result.get("requester_type").and_then(Value::as_str) == Some("ai_agent"),
        "AI actor job requester_type did not match"
    );
    ensure!(
        actor_result.get("on_behalf_of").and_then(Value::as_str) == Some("smoke-human"),
        "AI actor job on_behalf_of did not match"
    );
    ensure!(
        actor_result.get("source").and_then(Value::as_str) == Some(actor_source.as_str()),
        "AI actor job source changed"
    );
    check_actor_attribution(&runner, &actor_job_id, &actor, &actor_source).await?;
    job_ids.insert("ai_diagnose_host".to_string(), actor_job_id);
    ok("AI actor attribution on read-only call");

    let prod_agent = runner
        .wait_for_active_agent(Some("production"), None, None, AGENT_TIMEOUT)
        .await?;
    ok(format!("production agent {}", prod_agent));
    let queued = runner
        .call_tool(
            "patch_host",
            &json!({"scope": "security"}),
            &prod_agent,
            None,
        )
        .await?;
    ensure!(
        queued.get("status").and_then(Value::as_str) == Some("awaiting_approval"),
        "prod status was {:?}",
        queued.get("status")
    );
    ensure!(
        queued.get("approval_required").and_then(Value::as_bool) == Some(true),
        "prod job did not require approval"
    );
    let prod_job_id = require_str(&queued, "job_id", "queued job")?;
    sleep(Duration::from_secs(6)).await;
    let held = runner
        .get_expected(&format!("/mcp/result/{}", prod_job_id), 200)
        .await?;
    ensure!(
        held.get("status").and_then(Value::as_str) == Some("awaiting_approval"),
        "prod job was not held: {}",
        held
    );
    let approvals = runner
        .get_expected("/agent/jobs/pending-approvals", 200)
        .await?;
    let approval_jobs = approvals
        .get("jobs")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("/agent/jobs/pending-approvals missing jobs array"))?;
    ensure!(
        approval_jobs
            .iter()
            .any(|job| job.get("id").and_then(Value::as_str) == Some(prod_job_id.as_str())),
        "prod job missing from pending approvals"
    );
    ok("production approval gate held job");

    runner.approve_job_if_needed(&queued).await?;
    let prod_job = runner.wait_for_job(&prod_job_id).await?;
    let prod_result = check_job_target(&prod_job, &prod_agent, "success", "patch_host")?;
    check_patch_success(&prod_result)?;
    job_ids.insert("prod_patch_host".to_string(), prod_job_id);
    ok("approved production patch completed");

    let rollback_agent = runner
        .wait_for_active_agent(Some("rollback"), None, None, AGENT_TIMEOUT)
        .await?;
    ok(format!("rollback agent {}", rollback_agent));
    let queued = runner
        .call_tool(
            "patch_host",
            &json!({"scope": "security"}),
            &rollback_agent,
            None,
        )
        .await?;
    runner.approve_job_if_needed(&queued).await?;
    let rollback_job_id = require_str(&queued, "job_id", "queued job")?;
    let rollback_job = runner.wait_for_job(&rollback_job_id).await?;
    let rollback_result =
        check_job_target(&rollback_job, &rollback_agent, "rolled_back", "patch_host")?;
    check_rollback(&rollback_result)?;
    job_ids.insert("rollback_patch_host".to_string(), rollback_job_id);
    ok("rollback host restored state");

    let events = runner.audit_events().await?;
    for (tool, job_id) in &job_ids {
        ensure!(
            events.iter().any(|event| {
                event.get("event").and_then(Value::as_str) == Some("job_completed")
                    && event.get("job_id").and_then(Value::as_str) == Some(job_id.as_str())
            }),
            "missing completion audit event for {}",
            tool
        );
    }
    ensure!(
        events
            .iter()
            .any(|event| event.get("event").and_then(Value::as_str) == Some("job_approval_required")),
        "missing approval-required audit event"
    );
    ensure!(
        events
            .iter()
            .any(|event| event.get("event").and_then(Value::as_str) == Some("job_approved")),
        "missing approval audit event"
    );
    ok("audit events recorded");
    Ok(())
}

async fn wait_for_control_plane(runner: &Runner) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Ok((status, _)) = runner.get_with_key("/health", None).await {
            if status.is_success() {
                return Ok(());
            }
        }
        if Instant::now() >= deadline {
            bail!("control plane did not become ready at {}", runner.base_url);
        }
        sleep(POLL_INTERVAL).await;
    }
}

async fn run() -> Result<()> {
    let args: Vec<String> = env::args().skip(1).collect();
    ensure!(
        args.len() <= 3,
        "usage: test-runner [all|smoke|simple|e2e|ui] [base_url] [ca_pem]"
    );
    let mode = args.first().map(String::as_str).unwrap_or("all");
    ensure!(
        ["all", "smoke", "simple", "e2e", "ui"].contains(&mode),
        "unknown test mode: {}",
        mode
    );
    let base_url = args
        .get(1)
        .cloned()
        .or_else(|| env::var("CONTROL_PLANE_URL").ok())
        .unwrap_or_else(|| "https://localhost:9443".to_string());
    let ca_pem = args
        .get(2)
        .cloned()
        .or_else(|| env::var("SMOKE_CA_BUNDLE").ok())
        .unwrap_or_else(|| "certs/ca.crt".to_string());
    let api_key = env::var("CONTROL_PLANE_API_KEY")
        .unwrap_or_else(|_| "operator-api-key-12345".to_string());
    let runner = Runner::new(base_url, &ca_pem, api_key).await?;
    wait_for_control_plane(&runner).await?;

    match mode {
        "simple" => run_simple(&runner).await?,
        "smoke" => run_smoke(&runner).await?,
        "e2e" => run_e2e(&runner).await?,
        "ui" => run_ui(&runner).await?,
        _ => {
            run_simple(&runner).await?;
            run_smoke(&runner).await?;
            run_ui(&runner).await?;
            run_e2e(&runner).await?;
        }
    }
    Ok(())
}

#[tokio::main]
async fn main() {
    if let Err(error) = run().await {
        eprintln!("RUST TEST RUNNER FAILED: {:#}", error);
        std::process::exit(1);
    }
    println!("RUST TEST RUNNER PASSED");
}
