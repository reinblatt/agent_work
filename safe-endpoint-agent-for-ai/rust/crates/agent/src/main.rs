mod actions;
mod audit;
mod diagnose;
mod executor;
mod inventory;
mod patch;
mod shirudo;
mod util;
mod vm_deploy;

use anyhow::{anyhow, Result};
use audit::AuditLog;
use reqwest::{Certificate, Client};
use safe_endpoint_shared::{as_string, env_or, now, random_hex};
use serde_json::{json, Value};
use std::fs;
use std::time::Duration;
use tokio::time::sleep;

const DEFAULT_CONTROL_PLANE_URL: &str = "https://localhost:8443";
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(10);
const LOOP_INTERVAL: Duration = Duration::from_secs(5);
const ENROLLMENT_DEADLINE: Duration = Duration::from_secs(120);
const MAX_BACKOFF: u32 = 5;

#[tokio::main]
async fn main() -> Result<()> {
    let control_plane_url = env_or("CONTROL_PLANE_URL", DEFAULT_CONTROL_PLANE_URL);
    let control_plane_url = control_plane_url.trim_end_matches('/').to_string();

    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("install-script") => {
            let output_dir = arg_value(&args, "--out").unwrap_or_else(|| ".".to_string());
            let token = arg_value(&args, "--token")
                .unwrap_or_else(|| env_or("ENROLLMENT_TOKEN", ""));
            let id = arg_value(&args, "--agent-id")
                .unwrap_or_else(|| env_or("AGENT_ID", "endpoint"));
            let path = vm_deploy::install_local(&control_plane_url, &token, &id, &output_dir)?;
            println!("{}", path.display());
            return Ok(());
        }
        Some("deploy") => {
            let address = args
                .get(1)
                .cloned()
                .ok_or_else(|| anyhow!("deploy requires a target address"))?;
            let user = arg_value(&args, "--user").unwrap_or_else(|| "root".to_string());
            let key = arg_value(&args, "--key");
            let url = arg_value(&args, "--url").unwrap_or(control_plane_url);
            let token = arg_value(&args, "--token")
                .unwrap_or_else(|| env_or("ENROLLMENT_TOKEN", ""));
            let id = arg_value(&args, "--agent-id")
                .unwrap_or_else(|| env_or("AGENT_ID", "endpoint"));
            let dry_run = args.iter().any(|value| value == "--dry-run");
            let result = vm_deploy::deploy_remote(
                &address, &user, key.as_deref(), &url, &token, &id, dry_run,
            )?;
            println!("{}", serde_json::to_string_pretty(&result)?);
            return Ok(());
        }
        _ => {}
    }

    let client = build_client()?;
    let start = std::time::Instant::now();
    let (mut agent_id, mut agent_token) = enroll(&client, &control_plane_url).await?;
    let mut audit = AuditLog::new(&agent_id);
    let mut inventory = inventory::collect();
    audit.log_inventory(&inventory);
    eprintln!("agent {} started", agent_id);

    let mut consecutive_failures = 0u32;
    let mut last_heartbeat = std::time::Instant::now() - HEARTBEAT_INTERVAL;
    loop {
        if last_heartbeat.elapsed() >= HEARTBEAT_INTERVAL {
            heartbeat(
                &client,
                &control_plane_url,
                &agent_id,
                &agent_token,
                &inventory,
                start.elapsed().as_secs_f64(),
            )
            .await;
            last_heartbeat = std::time::Instant::now();
        }

        match fetch_jobs(&client, &control_plane_url, &agent_id, &agent_token).await {
            Ok(jobs) => {
                consecutive_failures = 0;
                for job in jobs {
                    let job_id = match as_string(job.get("id")) {
                        Some(value) if !value.is_empty() => value,
                        _ => continue,
                    };
                    let result = executor::execute(&job, &agent_id, &audit).await;
                    report_result(
                        &client,
                        &control_plane_url,
                        &job_id,
                        &agent_token,
                        &result,
                    )
                    .await;
                }
            }
            Err(error) => {
                consecutive_failures = consecutive_failures.saturating_add(1);
                eprintln!("job loop error ({}): {}", consecutive_failures, error);
                if consecutive_failures >= 4 {
                    match enroll(&client, &control_plane_url).await {
                        Ok((new_id, new_token)) => {
                            agent_id = new_id;
                            agent_token = new_token;
                            audit = AuditLog::new(&agent_id);
                            inventory = inventory::collect();
                            audit.log_inventory(&inventory);
                            consecutive_failures = 0;
                            eprintln!("agent re-enrolled as {}", agent_id);
                        }
                        Err(error) => eprintln!("re-enrollment failed: {}", error),
                    }
                }
            }
        }

        let exponent = consecutive_failures.min(MAX_BACKOFF);
        let backoff = LOOP_INTERVAL.checked_mul(1u32 << exponent).unwrap_or(LOOP_INTERVAL);
        sleep(backoff).await;
    }
}

fn arg_value(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|value| value == name)
        .and_then(|index| args.get(index + 1))
        .cloned()
}

fn build_client() -> Result<Client> {
    let ca_path = env_or("REQUESTS_CA_BUNDLE", "/app/certs/ca.crt");
    let mut builder = Client::builder().timeout(Duration::from_secs(30));
    match fs::read(&ca_path) {
        Ok(pem) => match Certificate::from_pem(&pem) {
            Ok(certificate) => builder = builder.add_root_certificate(certificate),
            Err(error) => eprintln!("failed to parse CA bundle: {}", error),
        },
        Err(error) => eprintln!("failed to read CA bundle: {}", error),
    }
    Ok(builder.build()?)
}

async fn enroll(client: &Client, base_url: &str) -> Result<(String, String)> {
    let configured_id = env_or("AGENT_ID", "");
    let fallback_token = env_or("AGENT_TOKEN", "");
    if !configured_id.is_empty() && !fallback_token.is_empty() {
        return Ok((configured_id, fallback_token));
    }

    let enrollment_token = env_or("ENROLLMENT_TOKEN", "");
    if enrollment_token.is_empty() {
        return Err(anyhow!(
            "ENROLLMENT_TOKEN is required unless AGENT_ID and AGENT_TOKEN are both set"
        ));
    }
    let requested_id = if configured_id.is_empty() {
        random_hex(8)
    } else {
        configured_id
    };

    let deadline = std::time::Instant::now() + ENROLLMENT_DEADLINE;
    loop {
        let body = json!({
            "agent_id": requested_id,
            "token": enrollment_token,
            "env": env_or("ENV", "staging"),
            "role": env_or("AGENT_ROLE", "endpoint")
        });
        match client
            .post(format!("{}/agent/enroll", base_url))
            .json(&body)
            .send()
            .await
        {
            Ok(response) if response.status().is_success() => {
                let data: Value = response.json().await?;
                let agent_id = as_string(data.get("agent_id"))
                    .ok_or_else(|| anyhow!("enroll response missing agent_id"))?;
                let token = as_string(data.get("token")).unwrap_or_default();
                let agent_token = if token.is_empty() {
                    fallback_token
                } else {
                    token
                };
                return Ok((agent_id, agent_token));
            }
            Ok(response) => eprintln!("enrollment rejected: status {}", response.status()),
            Err(error) => eprintln!("enrollment request failed: {}", error),
        }

        if std::time::Instant::now() >= deadline {
            return Err(anyhow!("enrollment failed after 120s"));
        }
        sleep(Duration::from_secs(5)).await;
    }
}

async fn heartbeat(
    client: &Client,
    base_url: &str,
    agent_id: &str,
    agent_token: &str,
    inventory: &Value,
    uptime_s: f64,
) {
    let body = json!({
        "agent_id": agent_id,
        "last_heartbeat": now(),
        "uptime_s": uptime_s,
        "inventory": inventory
    });
    let mut request = client
        .post(format!("{}/agent/heartbeat", base_url))
        .json(&body);
    if !agent_token.is_empty() {
        request = request.header("X-Agent-Token", agent_token);
    }
    match request.send().await {
        Ok(response) if response.status().is_success() => {}
        Ok(response) => eprintln!("heartbeat failed: status {}", response.status()),
        Err(error) => eprintln!("heartbeat failed: {}", error),
    }
}

async fn fetch_jobs(
    client: &Client,
    base_url: &str,
    agent_id: &str,
    agent_token: &str,
) -> Result<Vec<Value>> {
    let mut request = client
        .get(format!("{}/agent/jobs", base_url))
        .query(&[("agent_id", agent_id)]);
    if !agent_token.is_empty() {
        request = request.header("X-Agent-Token", agent_token);
    }
    let response = request.send().await?;
    if !response.status().is_success() {
        return Err(anyhow!("jobs status {}", response.status()));
    }
    let data: Value = response.json().await?;
    Ok(data.as_array().cloned().unwrap_or_default())
}

async fn report_result(
    client: &Client,
    base_url: &str,
    job_id: &str,
    agent_token: &str,
    result: &Value,
) {
    let status = as_string(result.get("status")).unwrap_or_else(|| "completed".to_string());
    let body = json!({"status": status, "result": result});
    let mut request = client
        .post(format!("{}/agent/jobs/{}/result", base_url, job_id))
        .json(&body);
    if !agent_token.is_empty() {
        request = request.header("X-Agent-Token", agent_token);
    }
    match request.send().await {
        Ok(response) if response.status().is_success() => {}
        Ok(response) => eprintln!("result report failed: status {}", response.status()),
        Err(error) => eprintln!("result report failed: {}", error),
    }
}
