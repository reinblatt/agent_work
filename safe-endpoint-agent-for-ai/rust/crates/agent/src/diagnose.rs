use crate::util;
use safe_endpoint_shared::now;
use serde_json::{json, Value};

pub fn diagnose(symptom: Option<String>) -> Value {
    let host = {
        let value = util::run("hostname", &[]);
        if value.is_empty() {
            "unknown".to_string()
        } else {
            value
        }
    };
    let kernel = {
        let value = util::run("uname", &["-r"]);
        if value.is_empty() {
            "unknown".to_string()
        } else {
            value
        }
    };

    json!({
        "action": "diagnose_host",
        "symptom": util::string_or_null(symptom),
        "timestamp": now(),
        "host": host,
        "kernel": kernel,
        "uptime": uptime(),
        "services": failed_services(),
        "resources": resources(),
        "recent_changes": recent_changes(),
        "logs": [{"source": "journalctl", "entries": journal_entries()}],
        "network": {"listening_ports": listening_ports()}
    })
}

fn uptime() -> f64 {
    let content = match util::read_file("/proc/uptime") {
        Some(value) => value,
        None => return 0.0,
    };
    content
        .split_whitespace()
        .next()
        .and_then(|value| value.parse::<f64>().ok())
        .unwrap_or(0.0)
}

fn failed_services() -> Vec<Value> {
    let output = util::run(
        "systemctl",
        &["list-units", "--type=service", "--state=failed", "--no-pager"],
    );
    let mut services = Vec::new();
    for line in output.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 2 || !fields[0].ends_with(".service") {
            continue;
        }
        services.push(json!({
            "name": fields[0].trim_end_matches(".service"),
            "status": "failed"
        }));
    }
    services
}

fn resources() -> Value {
    json!({
        "memory": memory(),
        "disk": disk(),
        "inodes": inodes()
    })
}

fn memory() -> Value {
    let output = util::run("free", &["-m"]);
    for line in output.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.first() != Some(&"Mem:") || fields.len() < 3 {
            continue;
        }
        let total = fields[1].parse::<f64>().unwrap_or(0.0);
        let used = fields[2].parse::<f64>().unwrap_or(0.0);
        let percent = if total > 0.0 {
            ((used / total * 1000.0).round()) / 10.0
        } else {
            0.0
        };
        return json!({
            "total_mb": total as i64,
            "used_mb": used as i64,
            "percent": percent
        });
    }
    json!({"total_mb": 0, "used_mb": 0, "percent": 0})
}

fn disk() -> Value {
    let output = util::run("df", &["-h", "/"]);
    match util::df_data_line(&output) {
        Some(fields) => json!({
            "total": fields[1],
            "used": fields[2],
            "avail": fields[3],
            "percent": fields[4]
        }),
        None => json!({"total": "0", "used": "0", "avail": "0", "percent": "0"}),
    }
}

fn inodes() -> Value {
    let output = util::run("df", &["-i", "/"]);
    match util::df_data_line(&output) {
        Some(fields) => json!({
            "total": fields[1],
            "used": fields[2],
            "percent": fields[4]
        }),
        None => json!({"total": 0, "used": 0, "percent": 0}),
    }
}

fn recent_changes() -> Value {
    let sockets = util::parse_listen_sockets(&util::run("ss", &["-tln"]));
    let ports: Vec<u16> = sockets.iter().map(|socket| socket.port).collect();
    json!({
        "apt_updates": command_lines("apt", &["list", "--upgradable"], false),
        "rpm_updates": command_lines("rpm", &["-qa", "--rebuild"], false),
        "new_users": util::local_users(),
        "cron_jobs": command_lines("crontab", &["-l"], true),
        "listening_ports": ports
    })
}

fn command_lines(program: &str, args: &[&str], skip_comments: bool) -> Vec<String> {
    util::run(program, args)
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && (!skip_comments || !line.starts_with('#')))
        .map(str::to_string)
        .collect()
}

fn journal_entries() -> Vec<String> {
    let output = util::run(
        "journalctl",
        &["--since", "1 hour ago", "--no-pager", "-p", "err"],
    );
    util::tail_lines(&output, 50)
}

fn listening_ports() -> Vec<Value> {
    util::parse_listen_sockets(&util::run("ss", &["-tln"]))
        .into_iter()
        .map(|socket| {
            json!({
                "ipv6": socket.ipv6,
                "address": socket.address,
                "port": socket.port
            })
        })
        .collect()
}
