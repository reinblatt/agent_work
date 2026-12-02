use serde_json::Value;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use std::process::{Command, Output};

#[derive(Clone, Debug)]
pub struct ListenSocket {
    pub ipv6: bool,
    pub address: String,
    pub port: u16,
}

pub fn run(program: &str, args: &[&str]) -> String {
    match Command::new(program).args(args).output() {
        Ok(output) => stdout_text(&output),
        Err(_) => String::new(),
    }
}

pub fn run_env(program: &str, args: &[&str], key: &str, value: &str) -> Option<Output> {
    Command::new(program)
        .args(args)
        .env(key, value)
        .output()
        .ok()
}

pub fn stdout_text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

pub fn stderr_text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).trim().to_string()
}

pub fn exit_code(output: &Output) -> i32 {
    output.status.code().unwrap_or(-1)
}

pub fn tail_lines(text: &str, limit: usize) -> Vec<String> {
    let lines: Vec<String> = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_string)
        .collect();
    let start = lines.len().saturating_sub(limit);
    lines[start..].to_vec()
}

pub fn ensure_parent(path: &str) -> bool {
    match Path::new(path).parent() {
        Some(parent) if !parent.as_os_str().is_empty() => fs::create_dir_all(parent).is_ok(),
        _ => true,
    }
}

pub fn write_file(path: &str, content: &str) -> std::io::Result<()> {
    ensure_parent(path);
    fs::write(path, content)
}

pub fn read_file(path: &str) -> Option<String> {
    fs::read_to_string(path).ok()
}

pub fn os_release_field(name: &str) -> String {
    let content = match read_file("/etc/os-release") {
        Some(value) => value,
        None => return "unknown".to_string(),
    };
    let prefix = format!("{}=", name);
    for line in content.lines() {
        if let Some(value) = line.trim().strip_prefix(&prefix) {
            let trimmed = value.trim().trim_matches('"').trim_matches('\'');
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    "unknown".to_string()
}

pub fn local_users() -> Vec<String> {
    let content = match read_file("/etc/passwd") {
        Some(value) => value,
        None => return Vec::new(),
    };
    let mut users = Vec::new();
    for line in content.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() < 3 {
            continue;
        }
        if let Ok(uid) = fields[2].parse::<u32>() {
            if (1000..60000).contains(&uid) {
                users.push(fields[0].to_string());
            }
        }
    }
    users
}

pub fn df_data_line(text: &str) -> Option<Vec<String>> {
    for line in text.lines().skip(1) {
        let fields: Vec<String> = line.split_whitespace().map(str::to_string).collect();
        if fields.len() >= 5 {
            return Some(fields);
        }
    }
    None
}

pub fn parse_listen_sockets(text: &str) -> Vec<ListenSocket> {
    let mut result = Vec::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4 || fields[0] != "LISTEN" {
            continue;
        }
        let endpoint = match fields[3].rsplit_once(':') {
            Some((address, port)) => (address, port),
            None => continue,
        };
        let port = match endpoint.1.parse::<u16>() {
            Ok(port) => port,
            Err(_) => continue,
        };
        result.push(ListenSocket {
            ipv6: endpoint.0.contains(':'),
            address: endpoint.0.to_string(),
            port,
        });
    }
    result
}

pub fn string_or_null(value: Option<String>) -> Value {
    value.map(Value::String).unwrap_or(Value::Null)
}

pub fn string_array(values: Vec<String>) -> Value {
    Value::Array(values.into_iter().map(Value::String).collect())
}

pub fn file_exists(path: &str) -> bool {
    Path::new(path).exists()
}

pub fn remove_file_if_present(path: &str) -> std::io::Result<bool> {
    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}
