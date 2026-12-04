use crate::app::Config;
use crate::catalog::SEED_CPES;
use anyhow::Result;
use reqwest::Client;
use safe_endpoint_shared::{env_or, now};
use serde_json::{json, Map, Value};
use std::path::Path;
use std::time::Duration;
use tokio::time::timeout;

#[derive(Default)]
pub struct RefreshOutcome {
    pub refreshed: usize,
    pub cves: usize,
    pub items: Vec<Value>,
    pub disabled: bool,
}

fn load_cache(path: &str) -> Value {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|content| serde_json::from_str::<Value>(&content).ok())
        .filter(|value| value.is_object())
        .unwrap_or_else(|| Value::Object(Map::new()))
}

fn save_cache(path: &str, cache: &Value) {
    if let Some(parent) = Path::new(path).parent() {
        if !parent.as_os_str().is_empty() && std::fs::create_dir_all(parent).is_err() {
            return;
        }
    }
    if let Ok(content) = serde_json::to_string(cache) {
        let _ = std::fs::write(path, content);
    }
}

fn number_value(value: Option<&Value>) -> f64 {
    match value {
        Some(Value::Number(number)) => number.as_f64().unwrap_or(0.0),
        Some(Value::String(text)) => text.parse::<f64>().unwrap_or(0.0),
        _ => 0.0,
    }
}

fn metric(metrics: Option<&Value>) -> (String, f64) {
    let mut candidates: Vec<&Value> = Vec::new();
    if let Some(object) = metrics.and_then(Value::as_object) {
        for key in ["cvssMetricV31", "cvssMetricV30", "cvssData"] {
            match object.get(key) {
                Some(Value::Array(values)) => candidates.extend(values.iter()),
                Some(value @ Value::Object(_)) => candidates.push(value),
                _ => {}
            }
        }
    }
    for candidate in candidates {
        let data = candidate
            .get("cvssData")
            .filter(|value| value.is_object())
            .unwrap_or(candidate);
        let severity = data
            .get("baseSeverity")
            .or_else(|| candidate.get("baseSeverity"))
            .and_then(Value::as_str)
            .unwrap_or("UNKNOWN")
            .to_string();
        let score = number_value(
            data.get("baseScore")
                .or_else(|| candidate.get("baseScore")),
        );
        if severity != "UNKNOWN" || score > 0.0 {
            return (severity, score);
        }
    }
    ("UNKNOWN".to_string(), 0.0)
}

fn description(cve: &Value) -> String {
    if let Some(descriptions) = cve.get("descriptions").and_then(Value::as_array) {
        for item in descriptions {
            if item.get("lang").and_then(Value::as_str) == Some("en") {
                if let Some(value) = item.get("value").and_then(Value::as_str) {
                    if !value.is_empty() {
                        return value.to_string();
                    }
                }
            }
        }
        for item in descriptions {
            if let Some(value) = item.get("value").and_then(Value::as_str) {
                if !value.is_empty() {
                    return value.to_string();
                }
            }
            if let Some(value) = item.as_str() {
                if !value.is_empty() {
                    return value.to_string();
                }
            }
        }
    }
    String::new()
}

fn references(cve: &Value) -> Vec<Value> {
    let mut result: Vec<Value> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    if let Some(items) = cve.get("references").and_then(Value::as_array) {
        for item in items {
            let url = item
                .get("url")
                .and_then(Value::as_str)
                .or_else(|| item.as_str());
            if let Some(url) = url {
                if !url.is_empty() && seen.insert(url.to_string()) {
                    result.push(Value::String(url.to_string()));
                }
            }
        }
    }
    result
}

const EGRESS_ALLOWLIST: &[&str] = &[
    "https://services.nvd.nist.gov/rest/json/cves/2.0",
    "https://services.nvd.nist.gov/rest/json/cves/1.0",
];

fn validate_egress_url(url: &str) -> Result<(), String> {
    let normalized = url.trim_end_matches('/');
    if !EGRESS_ALLOWLIST.contains(&normalized) {
        return Err(format!("egress to {url} is not in the allowlist"));
    }
    Ok(())
}

async fn fetch_cves(client: &Client, base: &str, api_key: &str, cpe: &str) -> Vec<Value> {
    let params = [("virtualMatchString", cpe), ("resultsPerPage", "20")];
    let mut request = client.get(base).query(&params);
    if !api_key.is_empty() {
        request = request.header("apiKey", api_key);
    }
    let response = match request.send().await {
        Ok(response) => response,
        Err(_) => return Vec::new(),
    };
    let payload = match response.json::<Value>().await {
        Ok(payload) => payload,
        Err(_) => return Vec::new(),
    };
    let items = match payload.get("vulnerabilities").and_then(Value::as_array) {
        Some(items) => items,
        None => return Vec::new(),
    };
    let mut results = Vec::new();
    for item in items {
        let cve = item.get("cve").filter(|value| value.is_object()).unwrap_or(item);
        let cve_id = cve
            .get("id")
            .and_then(Value::as_str)
            .or_else(|| cve.get("cve_id").and_then(Value::as_str))
            .unwrap_or_default();
        if cve_id.is_empty() {
            continue;
        }
        let (severity, score) = metric(cve.get("metrics"));
        let score_value = serde_json::Number::from_f64(score)
            .map(Value::Number)
            .unwrap_or(Value::Null);
        results.push(json!({
            "cve_id": cve_id,
            "cpe": cpe,
            "severity": severity,
            "score": score_value,
            "description": description(cve),
            "published": cve.get("published").and_then(Value::as_str).unwrap_or_default(),
            "source": "nvd",
            "references": references(cve)
        }));
    }
    results
}

pub async fn refresh(config: &Config) -> Result<RefreshOutcome> {
    if config.nvd_disabled {
        return Ok(RefreshOutcome {
            disabled: true,
            ..RefreshOutcome::default()
        });
    }
    validate_egress_url(&config.nvd_base_url).map_err(anyhow::Error::msg)?;
    let api_key = env_or("NVD_API_KEY", "");
    let fetch = async {
        let client = Client::builder()
            .timeout(Duration::from_secs(2))
            .connect_timeout(Duration::from_secs(2))
            .build()?;
        let mut cache = load_cache(&config.nvd_cache_file);
        let mut refreshed = 0usize;
        let mut collected = 0usize;
        let mut all_items = Vec::new();
        for cpe in SEED_CPES.iter() {
            let current = now();
            let cached = cache.get(*cpe).and_then(Value::as_object);
            let timestamp = cached
                .and_then(|entry| entry.get("timestamp"))
                .and_then(Value::as_f64)
                .unwrap_or(0.0);
            let items = if timestamp > 0.0
                && current - timestamp < config.nvd_cache_ttl_s as f64
            {
                cached
                    .and_then(|entry| entry.get("cves"))
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default()
            } else {
                let items =
                    fetch_cves(&client, config.nvd_base_url.as_str(), &api_key, cpe).await;
                if let Some(cache_map) = cache.as_object_mut() {
                    cache_map.insert(
                        (*cpe).to_string(),
                        json!({"timestamp": now(), "cves": items.clone()}),
                    );
                }
                refreshed += 1;
                items
            };
            collected += items.len();
            all_items.extend(items);
        }
        Ok::<_, anyhow::Error>((refreshed, collected, all_items, cache))
    };
    let result = match timeout(Duration::from_secs(6), fetch).await {
        Ok(Ok(result)) => result,
        _ => {
            return Ok(RefreshOutcome {
                refreshed: 0,
                cves: 0,
                items: Vec::new(),
                disabled: false,
            })
        }
    };
    let (refreshed, collected, items, cache) = result;
    save_cache(&config.nvd_cache_file, &cache);
    Ok(RefreshOutcome {
        refreshed,
        cves: collected,
        items,
        disabled: false,
    })
}
